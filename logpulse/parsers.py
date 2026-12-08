"""Multi-format streaming log parser for Nginx/Apache, Syslog/journalctl, Windows Event Logs, and JSONL."""

from __future__ import annotations

import csv
from datetime import datetime, timezone
import io
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import stat
from typing import Any, Dict, Iterator, List, Optional, Tuple

from .models import LogEntry, LogFormat, Severity
from .redactor import _coerce_safe_path_str, has_symlink_or_reparse_ancestor, is_symlink_or_reparse

# Nginx / Apache access log (Common, Combined, and optional latency suffixes)
_ACCESS_LOG_RE = re.compile(
    r"^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+"
    r"\[(?P<time>[^\]]+)\]\s+"
    r"\"(?P<request>[^\"]*)\"\s+"
    r"(?P<status>\d{3})\s+(?P<bytes>\S+)"
    r"(?P<rest>.*)$"
)

# Nginx error log: 2026/12/05 03:15:20 [error] 1234#0: *56 message...
_NGINX_ERROR_RE = re.compile(
    r"^(?P<time>\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"\[(?P<level>[a-zA-Z]+)\]\s+"
    r"(?P<pid>\d+#\d+):\s*(?P<message>.+)$"
)

# Apache error log: [Sat Dec 05 03:15:20.123456 2026] [core:error] [pid 1234] [client 1.2.3.4:5678] msg
_APACHE_ERROR_RE = re.compile(
    r"^\[(?P<time>[A-Za-z]{3}\s+[A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?\s+\d{4})\]\s+"
    r"\[(?:[^:\]]+:)?(?P<level>[a-zA-Z]+)\]\s+"
    r"(?:\[pid\s+[^\]]+\]\s*)?"
    r"(?:\[client\s+(?P<client>(?:\[[^\]]+\][^\]]*|[^\]]+))\]\s*)?"
    r"(?P<message>.+)$"
)

# Syslog / journalctl ISO (optional <PRI>, comma or dot fractional seconds)
_SYSLOG_ISO_RE = re.compile(
    r"^(?:<\d{1,3}>)?(?P<time>\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<proc>[^\s:\[]+)(?:\[[^\]]+\])?:\s*"
    r"(?P<message>.+)$"
)

# Syslog RFC 5424: <34>1 2026-12-05T03:15:20Z host app 1234 ID47 - message
_SYSLOG_RFC5424_RE = re.compile(
    r"^(?:<\d{1,3}>)?1\s+"
    r"(?P<time>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<proc>\S+)\s+"
    r"\S+\s+\S+\s+(?:\[(?:[^\]\\]|\\.)*\]|-)\s*(?P<message>.+)$"
)

# Syslog / journalctl RFC 3164 (optional <PRI>): <34>Dec  5 03:15:20 host proc[123]: message
_SYSLOG_BSD_RE = re.compile(
    r"^(?:<\d{1,3}>)?(?P<time>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<proc>[^\s:\[]+)(?:\[[^\]]+\])?:\s*"
    r"(?P<message>.+)$"
)

# Windows Event text formats (key=value or pipe-separated)
_WIN_KV_EVENTID_RE = re.compile(r"\bEventID\s*[:=]\s*(\d+)\b", re.IGNORECASE)
_WIN_KV_LEVEL_RE = re.compile(r"\bLevel\s*[:=]\s*([A-Za-z]+)\b", re.IGNORECASE)
_WIN_KV_SOURCE_RE = re.compile(
    r"\b(?:Source|ProviderName)\s*[:=]\s*([^|\r\n]+?)(?=\s+(?:EventID|Level|Message|TimeCreated)\s*[:=]|\s*\||$)",
    re.IGNORECASE,
)
_WIN_KV_TIME_RE = re.compile(
    r"\b(?:TimeCreated|Timestamp|Time)\s*[:=]\s*([^|\r\n]+?)(?=\s+(?:EventID|Level|Source|Message)\s*[:=]|\s*\||$)",
    re.IGNORECASE,
)
_WIN_KV_MSG_RE = re.compile(r"\bMessage\s*[:=]\s*(.+)$", re.IGNORECASE)

# Generic latency extractors
_LATENCY_MS_RE = re.compile(
    r"\b(?:latency_ms|duration_ms|response_time_ms|elapsed_ms)\s*[:=]\s*(\d+(?:\.\d+)?)\b"
    r"|\b(?:latency|took|duration)\s*[:=]?\s*(\d+(?:\.\d+)?)\s*ms\b",
    re.IGNORECASE,
)
_LATENCY_SEC_RE = re.compile(
    r"\b(?:rt|request_time|upstream_response_time)\s*[:=]\s*(\d+(?:\.\d+)?)\b",
    re.IGNORECASE,
)
_IPV4_EXTRACT_RE = re.compile(
    r"(?<!\d)(?<!\d\.)((?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r"(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})(?!\d|\.\d)"
)


def _normalize_dt(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def parse_timestamp(raw: str) -> Optional[datetime]:
    """Parse common log timestamps into UTC-aware datetime objects."""
    if not raw:
        return None
    s = raw.strip()
    if not s:
        return None

    # Normalize comma decimal separator in timestamps (e.g. 2026-12-05 03:15:20,123)
    s_norm = re.sub(r"(\d{2}:\d{2}:\d{2}),(\d+)", r"\1.\2", s)

    # ISO-8601 (Python 3.9 requires replacing trailing Z with +00:00)
    iso_candidate = s_norm
    if iso_candidate.endswith("Z"):
        iso_candidate = iso_candidate[:-1] + "+00:00"
    # Handle +0000 offset without colon (e.g. +0000 -> +00:00)
    if re.search(r"[+-]\d{4}$", iso_candidate):
        iso_candidate = iso_candidate[:-2] + ":" + iso_candidate[-2:]
    try:
        return _normalize_dt(datetime.fromisoformat(iso_candidate))
    except ValueError:
        pass

    formats = (
        "%d/%b/%Y:%H:%M:%S %z",
        "%d/%b/%Y:%H:%M:%S",
        "%Y/%m/%d %H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M:%S.%f",
        "%a %b %d %H:%M:%S.%f %Y",
        "%a %b %d %H:%M:%S %Y",
        "%m/%d/%Y %I:%M:%S %p",
        "%Y-%m-%dT%H:%M:%S",
    )
    for fmt in formats:
        try:
            return _normalize_dt(datetime.strptime(s_norm, fmt))
        except ValueError:
            continue

    # BSD syslog without year: "Dec  5 03:15:20"
    try:
        now = datetime.now(timezone.utc)
        cleaned = " ".join(s_norm.split())
        try:
            dt = datetime.strptime(f"{now.year} {cleaned}", "%Y %b %d %H:%M:%S")
        except ValueError:
            # Handle Feb 29 if current year isn't a leap year
            dt = datetime.strptime(f"{now.year - 1} {cleaned}", "%Y %b %d %H:%M:%S")
        dt = _normalize_dt(dt)
        if (dt - now).total_seconds() > 48 * 3600:
            try:
                dt = dt.replace(year=dt.year - 1)
            except ValueError:
                pass
        return dt
    except ValueError:
        return None


def map_severity(
    level_str: Optional[str],
    status_code: Optional[int] = None,
    message: str = "",
    windows_numeric: bool = False,
) -> Severity:
    """Normalize severity labels and infer severity from HTTP status or message keywords."""
    if level_str:
        norm = level_str.strip().upper()
        if windows_numeric:
            if norm == "1":
                return Severity.CRITICAL
            if norm == "2":
                return Severity.ERROR
            if norm == "3":
                return Severity.WARNING
            if norm in ("0", "4"):
                return Severity.INFO
            if norm == "5":
                return Severity.DEBUG
        if norm in ("CRIT", "CRITICAL", "EMERG", "ALERT", "FATAL", "PANIC"):
            return Severity.CRITICAL
        if norm in ("ERR", "ERROR", "SEVERE"):
            return Severity.ERROR
        if norm in ("WARN", "WARNING", "NOTICE"):
            return Severity.WARNING
        if norm in ("DEBUG", "TRACE"):
            return Severity.DEBUG
        if norm in ("INFO", "INFORMATION"):
            return Severity.INFO

    if status_code is not None:
        if status_code >= 500:
            return Severity.ERROR
        if status_code >= 400:
            return Severity.WARNING
        return Severity.INFO

    low = message.lower()
    if any(k in low for k in ("critical", "fatal", "panic", "emerg", "out of memory")):
        return Severity.CRITICAL
    if any(k in low for k in ("error", "failed", "failure", "exception", "traceback", "refused", "timeout", "timed out")):
        return Severity.ERROR
    if any(k in low for k in ("warn", "warning", "denied", "unauthorized", "invalid user", "forbidden")):
        return Severity.WARNING
    return Severity.INFO


def _extract_latency_ms(text: str) -> Optional[float]:
    m_ms = _LATENCY_MS_RE.search(text)
    if m_ms:
        val = m_ms.group(1) or m_ms.group(2)
        if val is not None:
            return float(val)
    m_sec = _LATENCY_SEC_RE.search(text)
    if m_sec:
        return float(m_sec.group(1)) * 1000.0
    return None


def _extract_ip(text: str) -> Optional[str]:
    m = _IPV4_EXTRACT_RE.search(text)
    if m:
        return m.group(1)
    for tok in re.findall(r"\[?[0-9A-Fa-f:]{3,45}(?:\.[0-9]{1,3}){0,3}(?:%[A-Za-z0-9._-]+)?\]?", text):
        cand = _clean_client_addr(tok)
        if cand and ":" in cand:
            bare = cand.split("%", 1)[0]
            try:
                ipaddress.IPv6Address(bare)
                return bare
            except ValueError:
                continue
    return None


def _parse_jsonl(line: str, source_file: str, line_number: int) -> Optional[LogEntry]:
    if not (line.startswith("{") and line.endswith("}")):
        return None
    try:
        data = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None

    raw_ts = ""
    for key in ("timestamp", "@timestamp", "ts", "time", "datetime", "created_at"):
        if key in data and data[key] is not None:
            raw_ts = str(data[key])
            break
    dt = parse_timestamp(raw_ts)

    level = None
    for key in ("level", "severity", "lvl", "log_level"):
        if key in data and data[key] is not None:
            level = str(data[key])
            break

    msg = ""
    for key in ("message", "msg", "event", "error", "detail"):
        if key in data and data[key] is not None:
            msg = str(data[key])
            break
    if not msg:
        msg = line

    src = "app"
    for key in ("service", "logger", "source", "app", "component", "host"):
        if key in data and data[key] is not None:
            src = str(data[key])
            break

    status_code = None
    for key in ("status_code", "status", "http_status"):
        if key in data and data[key] is not None and not isinstance(data[key], bool):
            try:
                status_code = int(data[key])
                break
            except (TypeError, ValueError):
                pass

    latency_ms = None
    for key in ("latency_ms", "duration_ms", "response_time_ms", "elapsed_ms"):
        if key in data and data[key] is not None and not isinstance(data[key], bool):
            try:
                cand = float(data[key])
                if math.isfinite(cand) and cand >= 0:
                    latency_ms = cand
                    break
            except (TypeError, ValueError):
                pass
    if latency_ms is None:
        for key in ("latency", "duration", "request_time", "response_time", "upstream_response_time"):
            if key in data and data[key] is not None and not isinstance(data[key], bool):
                val_str = str(data[key]).strip().lower()
                try:
                    if val_str.endswith("ms"):
                        cand = float(val_str[:-2].strip())
                    elif val_str.endswith("s"):
                        cand = float(val_str[:-1].strip()) * 1000.0
                    elif key in ("request_time", "upstream_response_time"):
                        cand = float(val_str) * 1000.0
                    else:
                        cand = float(val_str)
                    if math.isfinite(cand) and cand >= 0:
                        latency_ms = cand
                        break
                except ValueError:
                    pass

    client_ip = None
    for key in ("client_ip", "remote_addr", "ip", "src_ip"):
        if key in data and data[key] is not None:
            raw_cand = str(data[key]).strip()
            if raw_cand and raw_cand != "-":
                client_ip = _clean_client_addr(raw_cand) or raw_cand
                break
    if client_ip is None:
        client_ip = _extract_ip(msg)

    event_id = None
    for key in ("event_id", "EventID", "id"):
        if key in data and data[key] is not None and not isinstance(data[key], bool):
            try:
                event_id = int(data[key])
                break
            except (TypeError, ValueError):
                pass

    method = str(data["method"]) if data.get("method") else None
    path = str(data["path"]) if data.get("path") else (str(data["uri"]) if data.get("uri") else None)

    return LogEntry(
        timestamp=dt,
        raw_timestamp=raw_ts,
        source_file=source_file,
        line_number=line_number,
        log_format=LogFormat.JSONL,
        severity=map_severity(level, status_code, msg),
        source=src,
        message=msg,
        client_ip=client_ip,
        status_code=status_code,
        latency_ms=latency_ms,
        event_id=event_id,
        method=method,
        path=path,
        raw_line=line,
        extra=data,
    )


def _parse_nginx_apache_access(line: str, source_file: str, line_number: int) -> Optional[LogEntry]:
    m = _ACCESS_LOG_RE.match(line)
    if not m:
        return None
    raw_ts = m.group("time")
    dt = parse_timestamp(raw_ts)
    status = int(m.group("status"))
    req = m.group("request")
    parts = req.split()
    method = parts[0] if len(parts) >= 1 else None
    path = parts[1] if len(parts) >= 2 else None
    rest = m.group("rest") or ""
    latency_ms = _extract_latency_ms(rest)
    raw_ip = m.group("ip")
    ip = None if raw_ip == "-" else (_clean_client_addr(raw_ip) or raw_ip)
    msg = f'{req} -> {status}'
    if rest.strip():
        msg = f"{msg} ({rest.strip()})"

    return LogEntry(
        timestamp=dt,
        raw_timestamp=raw_ts,
        source_file=source_file,
        line_number=line_number,
        log_format=LogFormat.NGINX_ACCESS,
        severity=map_severity(None, status, req),
        source="http-access",
        message=msg,
        client_ip=ip,
        status_code=status,
        latency_ms=latency_ms,
        method=method,
        path=path,
        raw_line=line,
    )


def _parse_nginx_error(line: str, source_file: str, line_number: int) -> Optional[LogEntry]:
    m = _NGINX_ERROR_RE.match(line)
    if not m:
        return None
    raw_ts = m.group("time")
    msg = m.group("message").strip()
    return LogEntry(
        timestamp=parse_timestamp(raw_ts),
        raw_timestamp=raw_ts,
        source_file=source_file,
        line_number=line_number,
        log_format=LogFormat.NGINX_ERROR,
        severity=map_severity(m.group("level"), None, msg),
        source="nginx-error",
        message=msg,
        client_ip=_extract_ip(msg),
        latency_ms=_extract_latency_ms(msg),
        raw_line=line,
    )


def _clean_client_addr(raw: Optional[str]) -> Optional[str]:
    if not raw:
        return None
    s = raw.strip()
    if not s:
        return None
    if s.startswith("[") and "]" in s:
        return s[1 : s.index("]")] or None
    try:
        ipaddress.ip_address(s.split("%", 1)[0])
        return s
    except ValueError:
        pass
    if ":" in s:
        host_part, port_part = s.rsplit(":", 1)
        if port_part.isdigit():
            try:
                ipaddress.ip_address(host_part.split("%", 1)[0])
                return host_part
            except ValueError:
                pass
    return s.split(":", 1)[0]


def _parse_apache_error(line: str, source_file: str, line_number: int) -> Optional[LogEntry]:
    m = _APACHE_ERROR_RE.match(line)
    if not m:
        return None
    raw_ts = m.group("time")
    msg = m.group("message").strip()
    ip = _clean_client_addr(m.group("client")) or _extract_ip(msg)
    return LogEntry(
        timestamp=parse_timestamp(raw_ts),
        raw_timestamp=raw_ts,
        source_file=source_file,
        line_number=line_number,
        log_format=LogFormat.APACHE_ERROR,
        severity=map_severity(m.group("level"), None, msg),
        source="apache-error",
        message=msg,
        client_ip=ip,
        latency_ms=_extract_latency_ms(msg),
        raw_line=line,
    )


def _parse_windows_text(line: str, source_file: str, line_number: int) -> Optional[LogEntry]:
    m_id = _WIN_KV_EVENTID_RE.search(line)
    if not m_id:
        return None
    event_id = int(m_id.group(1))
    m_lvl = _WIN_KV_LEVEL_RE.search(line)
    level = m_lvl.group(1) if m_lvl else None
    m_src = _WIN_KV_SOURCE_RE.search(line)
    src = m_src.group(1).strip() if m_src else "WindowsEvent"

    raw_ts = ""
    m_time = _WIN_KV_TIME_RE.search(line)
    if m_time:
        raw_ts = m_time.group(1).strip()
    else:
        # Check leading one-token or two-token timestamp (e.g. "2026-12-05T03:12:10Z" or "2026-12-05 03:12:10")
        tokens = line.split(None, 2)
        if tokens:
            if parse_timestamp(tokens[0]) is not None:
                raw_ts = tokens[0]
            elif len(tokens) >= 2:
                two_tok = f"{tokens[0]} {tokens[1]}"
                if parse_timestamp(two_tok) is not None:
                    raw_ts = two_tok
    dt = parse_timestamp(raw_ts)

    m_msg = _WIN_KV_MSG_RE.search(line)
    msg = m_msg.group(1).strip() if m_msg else line

    return LogEntry(
        timestamp=dt,
        raw_timestamp=raw_ts,
        source_file=source_file,
        line_number=line_number,
        log_format=LogFormat.WINDOWS_EVENT,
        severity=map_severity(level, None, msg, windows_numeric=True),
        source=src,
        message=msg,
        client_ip=_extract_ip(msg),
        latency_ms=_extract_latency_ms(msg),
        event_id=event_id,
        raw_line=line,
    )


def _parse_syslog(line: str, source_file: str, line_number: int) -> Optional[LogEntry]:
    m = (
        _SYSLOG_RFC5424_RE.match(line)
        or _SYSLOG_ISO_RE.match(line)
        or _SYSLOG_BSD_RE.match(line)
    )
    if not m:
        return None
    raw_ts = m.group("time")
    msg = m.group("message").strip()
    proc = m.group("proc")
    return LogEntry(
        timestamp=parse_timestamp(raw_ts),
        raw_timestamp=raw_ts,
        source_file=source_file,
        line_number=line_number,
        log_format=LogFormat.SYSLOG,
        severity=map_severity(None, None, msg),
        source=proc,
        message=msg,
        client_ip=_extract_ip(msg),
        latency_ms=_extract_latency_ms(msg),
        raw_line=line,
    )


def parse_line(
    line: str,
    source_file: str = "<stdin>",
    line_number: int = 1,
    format_hint: str = "auto",
) -> Optional[LogEntry]:
    """Parse a single non-empty log line using format_hint or auto-detection."""
    stripped = line.strip()
    if not stripped:
        return None

    hint = (format_hint or "auto").lower()

    if hint == "jsonl":
        return _parse_jsonl(stripped, source_file, line_number)
    if hint in ("nginx", "apache", "http"):
        return (
            _parse_nginx_apache_access(stripped, source_file, line_number)
            or _parse_nginx_error(stripped, source_file, line_number)
            or _parse_apache_error(stripped, source_file, line_number)
        )
    if hint in ("syslog", "journalctl"):
        return _parse_syslog(stripped, source_file, line_number)
    if hint in ("windows", "win", "evtx"):
        return _parse_windows_text(stripped, source_file, line_number)

    # Auto-detection order: JSONL -> Nginx/Apache -> Windows text -> Syslog
    return (
        _parse_jsonl(stripped, source_file, line_number)
        or _parse_nginx_apache_access(stripped, source_file, line_number)
        or _parse_nginx_error(stripped, source_file, line_number)
        or _parse_apache_error(stripped, source_file, line_number)
        or _parse_windows_text(stripped, source_file, line_number)
        or _parse_syslog(stripped, source_file, line_number)
    )


def _normalize_csv_header(headers: List[str]) -> Dict[str, int]:
    """Map canonical Windows Event Log column names to CSV indices."""
    col_map: Dict[str, int] = {}
    fallback_task_cat: Optional[int] = None
    for idx, raw_name in enumerate(headers):
        name = raw_name.strip().lstrip("\ufeff").lower().replace(" ", "").replace("_", "")
        if name in ("timecreated", "timestamp", "dateandtime", "time", "datetime") and "time" not in col_map:
            col_map["time"] = idx
        elif name in ("eventid", "id") and "event_id" not in col_map:
            col_map["event_id"] = idx
        elif name in ("level", "leveldisplayname", "severity") and "level" not in col_map:
            col_map["level"] = idx
        elif name in ("source", "providername", "provider", "logname") and "source" not in col_map:
            col_map["source"] = idx
        elif name in ("message", "description", "details") and "message" not in col_map:
            col_map["message"] = idx
        elif name == "taskcategory" and fallback_task_cat is None:
            fallback_task_cat = idx
    if "message" not in col_map and fallback_task_cat is not None:
        col_map["message"] = fallback_task_cat
    return col_map


def _is_windows_csv_header(first_line: str) -> Optional[Dict[str, int]]:
    if "," not in first_line:
        return None
    try:
        row = next(csv.reader(io.StringIO(first_line)))
    except csv.Error:
        return None
    col_map = _normalize_csv_header(row)
    if "event_id" in col_map and ("level" in col_map or "source" in col_map or "message" in col_map):
        return col_map
    return None


_MAX_CONTINUATION_LINES = 16
_MAX_CONTINUATION_CHARS = 4096
_TRACE_PREFIXES = (
    "traceback (most recent call last):",
    "caused by:",
    "during handling of the above exception",
    "the above exception was the direct cause",
    "at ",
    "... ",
)


def _is_continuation_line(raw_line: str) -> bool:
    """Return True if raw_line looks like an indented stack frame or traceback continuation."""
    if not raw_line or not raw_line.strip():
        return False
    if raw_line[0] in (" ", "\t"):
        return True
    low = raw_line.lstrip().lower()
    return any(low.startswith(prefix) for prefix in _TRACE_PREFIXES)


def _attach_continuation(pending: LogEntry, raw_line: str) -> None:
    """Merge a multi-line stack/continuation line into an existing LogEntry."""
    clean_part = raw_line.strip()
    pending.message = f"{pending.message}\n{clean_part}"
    pending.raw_line = f"{pending.raw_line}\n{raw_line.rstrip()}"
    if pending.client_ip is None:
        pending.client_ip = _extract_ip(clean_part)
    if pending.latency_ms is None:
        pending.latency_ms = _extract_latency_ms(clean_part)


def iter_parse_file(
    path: Path,
    format_hint: str = "auto",
) -> Iterator[Tuple[bool, Optional[LogEntry]]]:
    """Stream-parse a regular local log file enforcing symlink/ancestor, S_ISREG, and dev/ino TOCTOU guards.

    Yields (is_non_empty, LogEntry_or_None).
    """
    raw = _coerce_safe_path_str(path)
    if raw is None:
        raise ValueError("Invalid log path (empty, non-path, or contains control characters)")
    if is_symlink_or_reparse(raw) or has_symlink_or_reparse_ancestor(raw):
        raise ValueError(f"Unsafe symlink/reparse log path refused: {raw}")
    st_pre = os.lstat(raw)
    if not stat.S_ISREG(getattr(st_pre, "st_mode", 0)):
        raise ValueError(f"Refusing non-regular log file: {raw}")

    def _stream_rows() -> Iterator[Tuple[bool, Optional[LogEntry]]]:
        if is_symlink_or_reparse(raw) or has_symlink_or_reparse_ancestor(raw):
            raise ValueError(f"Unsafe symlink/reparse log path refused: {raw}")
        source_file = str(path)
        with open(raw, "r", encoding="utf-8-sig", errors="replace") as fh:
            st_fd = os.fstat(fh.fileno())
            if not stat.S_ISREG(getattr(st_fd, "st_mode", 0)):
                raise ValueError(f"Refusing non-regular log file descriptor: {raw}")
            l_dev = getattr(st_pre, "st_dev", None)
            l_ino = getattr(st_pre, "st_ino", None)
            f_dev = getattr(st_fd, "st_dev", None)
            f_ino = getattr(st_fd, "st_ino", None)
            if (
                l_dev is not None
                and l_ino is not None
                and f_dev is not None
                and f_ino is not None
                and (l_dev or l_ino or f_dev or f_ino)
                and (f_dev, f_ino) != (l_dev, l_ino)
            ):
                raise ValueError(f"Log file changed during open (TOCTOU mismatch): {raw}")
            # Probe first non-blank / non-#TYPE line for Windows Event CSV headers
            preamble: List[Tuple[int, str]] = []
            header_line: Optional[str] = None
            header_line_num = 0
            for line_num, raw_line in enumerate(fh, start=1):
                stripped = raw_line.strip()
                if not stripped:
                    continue
                if stripped.startswith("#TYPE "):
                    preamble.append((line_num, raw_line))
                    continue
                header_line = raw_line
                header_line_num = line_num
                break

            if header_line is None:
                return

            col_map = _is_windows_csv_header(header_line)
            if col_map is not None and format_hint.lower() in ("auto", "windows", "win", "evtx"):
                reader = csv.reader(fh)
                for row_num, row in enumerate(reader, start=header_line_num + 1):
                    if not row or not any(cell.strip() for cell in row):
                        continue
                    raw_ts = row[col_map["time"]].strip() if "time" in col_map and col_map["time"] < len(row) else ""
                    raw_id = row[col_map["event_id"]].strip() if col_map["event_id"] < len(row) else ""
                    level = row[col_map["level"]].strip() if "level" in col_map and col_map["level"] < len(row) else None
                    src = row[col_map["source"]].strip() if "source" in col_map and col_map["source"] < len(row) else "WindowsEvent"
                    msg = row[col_map["message"]].strip() if "message" in col_map and col_map["message"] < len(row) else " | ".join(row)
                    try:
                        event_id = int(raw_id) if raw_id else None
                    except ValueError:
                        event_id = None
                    row_buf = io.StringIO()
                    csv.writer(row_buf, lineterminator="").writerow(row)
                    entry = LogEntry(
                        timestamp=parse_timestamp(raw_ts),
                        raw_timestamp=raw_ts,
                        source_file=source_file,
                        line_number=row_num,
                        log_format=LogFormat.WINDOWS_EVENT,
                        severity=map_severity(level, None, msg, windows_numeric=True),
                        source=src or "WindowsEvent",
                        message=msg,
                        client_ip=_extract_ip(msg),
                        latency_ms=_extract_latency_ms(msg),
                        event_id=event_id,
                        raw_line=row_buf.getvalue(),
                    )
                    yield True, entry
                return

            # Standard line-by-line streaming with stateful multi-line continuation merging
            pending: Optional[LogEntry] = None
            cont_lines = 0
            cont_chars = 0

            def _consume_line(
                l_num: int,
                raw_txt: str,
            ) -> Iterator[Tuple[bool, Optional[LogEntry]]]:
                nonlocal pending, cont_lines, cont_chars
                parsed = parse_line(raw_txt, source_file=source_file, line_number=l_num, format_hint=format_hint)
                if parsed is not None:
                    if pending is not None:
                        yield True, pending
                    pending = parsed
                    cont_lines = 0
                    cont_chars = 0
                    return
                if (
                    pending is not None
                    and cont_lines < _MAX_CONTINUATION_LINES
                    and cont_chars + len(raw_txt) <= _MAX_CONTINUATION_CHARS
                    and _is_continuation_line(raw_txt)
                ):
                    _attach_continuation(pending, raw_txt)
                    cont_lines += 1
                    cont_chars += len(raw_txt.strip())
                    return
                if pending is not None:
                    yield True, pending
                    pending = None
                    cont_lines = 0
                    cont_chars = 0
                yield True, None

            for p_num, p_line in preamble:
                yield from _consume_line(p_num, p_line)
            yield from _consume_line(header_line_num, header_line)
            for line_num, line in enumerate(fh, start=header_line_num + 1):
                if not line.strip():
                    continue
                yield from _consume_line(line_num, line)
            if pending is not None:
                yield True, pending

    return _stream_rows()
