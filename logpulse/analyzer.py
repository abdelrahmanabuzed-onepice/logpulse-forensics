"""Streaming anomaly detection and forensic triage engine."""

from __future__ import annotations

import base64
import binascii
from collections import Counter, deque
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
import re
from typing import Deque, Dict, Iterable, List, Optional, Tuple
import uuid

from .config import (
    DEFAULT_AUTH_THRESHOLD,
    DEFAULT_AUTH_WINDOW_SECONDS,
    DEFAULT_BURST_THRESHOLD,
    DEFAULT_BURST_WINDOW_SECONDS,
    DEFAULT_LATENCY_PERCENTILE,
    DEFAULT_LATENCY_THRESHOLD_MS,
    MAX_EVIDENCE_PER_ANOMALY,
    MAX_TIMELINE_SAMPLES,
    MAX_TOP_ERRORS,
)
from .models import AnalysisSummary, Anomaly, HyperLogLogSketch, LogEntry, Severity
from .parsers import iter_parse_file
from .redactor import Redactor

_AUTH_FAILURE_PHRASES = (
    "failed password",
    "authentication failure",
    "invalid user",
    "failed logon",
    "failed to log on",
    "an account failed to log on",
    "unauthorized",
    "access denied",
    "bad credentials",
    "invalid credentials",
    "too many authentication failures",
    "authentication failed",
)


_RECON_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("lsass_credential_dump", re.compile(r"(?i)(?:procdump(?:64)?(?:\.exe)?\b[^\r\n]*\blsass|rundll32(?:\.exe)?\b[^\r\n]*comsvcs\.dll[^\r\n]*minidump|sekurlsa::|\bmimikatz\b|reg(?:\.exe)?\s+save\s+hklm\\(?:sam|system|security)\b|ntdsutil(?:\.exe)?\b[^\r\n]*\bifm\b|vssadmin(?:\.exe)?\s+create\s+shadow\b)")),
    ("defender_tamper", re.compile(r"(?i)\b(?:Set-MpPreference\s+.*-Disable(?:Realtime|Behavior|IOAV)Monitoring|Add-MpPreference\s+.*-Exclusion(?:Path|Process)|vssadmin(?:\.exe)?\s+delete\s+shadows|wbadmin(?:\.exe)?\s+delete\s+catalog|bcdedit(?:\.exe)?\s+.*recoveryenabled\s+no|wevtutil(?:\.exe)?\s+(?:cl|clear-log)\b|Clear-EventLog\b|netsh(?:\.exe)?\s+advfirewall\s+set\s+[^\r\n]*state\s+off)")),
    ("wmi_persistence", re.compile(r"(?i)\b(?:__EventFilter|CommandLineEventConsumer|ActiveScriptEventConsumer|__FilterToConsumerBinding)\b")),
    ("log4j_jndi_probe", re.compile(r"(?i)\$\{jndi:(?:ldap|ldaps|rmi|dns|iiop|nis)://")),
    ("ssrf_cloud_metadata", re.compile(r"(?i)(?:(?:::ffff:)?169\.254\.169\.254|169\.254\.170\.2|100\.100\.100\.200|fd00:ec2::254|/latest/meta-data\b|metadata\.google\.internal\b|metadata\.goog\b|instance-data\b)")),
    ("sensitive_file_probe", re.compile(r"(?i)(?:/\.env\b|/\.git/|/wp-config|/web\.config|/\.htpasswd|/\.aws/credentials|/id_rsa|/actuator/env|/phpinfo(?:\.php)?)")),
    ("path_traversal", re.compile(r"(?i)(?:\.\./|\.\.%2f|%2e%2e/|/etc/passwd\b|win\.ini\b)")),
    ("admin_scanner_sweep", re.compile(r"(?i)(?:/wp-login\.php|/wp-admin\b|/phpmyadmin\b|/xmlrpc\.php|/cgi-bin/|/shell\.php|/cmd\.php)")),
    ("sqli_probe", re.compile(r"(?i)\bunion(?:\s+|%20|\+)select\b")),
    ("xss_probe", re.compile(r"(?i)(?:<script|%3cscript|\bonerror\s*=|\bonload\s*=)")),
    ("lolbin_staging_exec", re.compile(r"(?i)\b(?:certutil(?:\.exe)?\s+.*-urlcache|mshta(?:\.exe)?\s+https?:|bitsadmin(?:\.exe)?\s+.*\/transfer|forfiles(?:\.exe)?\s+.*\/c\s+|schtasks(?:\.exe)?\s+/create|reg(?:\.exe)?\s+add\s+[^\r\n]*\\(?:Run|RunOnce)\b)")),
    ("linux_shell_cradle", re.compile(r"(?i)(?:(?:curl|wget)\b[^\r\n|]*\|\s*(?:/usr/bin/|/bin/)?(?:ba?sh|dash|zsh|python3?)\b|/dev/(?:tcp|udp)/[^\s]+)")),
    ("powershell_encoded_exec", re.compile(r"(?i)(?:powershell|pwsh)(?:\.exe)?\b.*(?:-enc\b|-encodedcommand\b|\biex\s*\(|downloadstring|invoke-restmethod|\birm\b)")),
    ("smtp_relay_abuse", re.compile(r"(?i)(?:relay\s+access\s+denied|sasl\s+login\s+authentication\s+failed|too\s+many\s+recipients\s+rejected)")),
)

_PS_ENC_RE = re.compile(
    r"(?i)(?:^|\s)-(?:e|en|enc|enco|encodedcommand)\s+[\"']?([A-Za-z0-9+/]{8,}={0,2})[\"']?"
)
_CARET_ESCAPE_RE = re.compile(r"\^([A-Za-z0-9_.:/\\-])")
_ANTI_FORENSICS_EVENT_TITLES: Dict[int, str] = {
    1102: "Windows Security Audit Log Cleared (Event 1102)",
    1100: "Windows Event Log Service Shutdown (Event 1100)",
    104: "Windows System Event Log Cleared (Event 104)",
    5001: "Microsoft Defender Real-Time Protection Disabled (Event 5001)",
    5007: "Microsoft Defender Configuration Changed (Event 5007)",
    1116: "Microsoft Defender Malware Detection Alert (Event 1116)",
    4697: "Service Installed in System Security Log (Event 4697)",
    4720: "Local User Account Created (Event 4720)",
    4728: "Privilege Escalation: User Added to Global Security Group (Event 4728)",
    4732: "Privilege Escalation: User Added to Security Group (Event 4732)",
}
_CRITICAL_RECON_TITLES: Dict[str, str] = {
    "defender_tamper": "Defender / Shadow-Copy / Event-Log Tampering Detected",
    "lsass_credential_dump": "LSASS / Credential Store Dump Activity Detected",
    "wmi_persistence": "Fileless WMI Event Subscription Persistence Detected",
}


def normalize_obfuscated_command(text: str) -> str:
    """Strip CMD caret (^) and PowerShell decoy backtick (`) obfuscation."""
    if not text:
        return ""
    cleaned = _CARET_ESCAPE_RE.sub(r"\1", text)
    return re.sub(r"`(?![nrt0`\"'abfv])([A-Za-z_])", r"\1", cleaned)


def decode_encoded_ps(command_text: str) -> Optional[str]:
    """Safely decode PowerShell -EncodedCommand base64 payloads offline."""
    if not command_text:
        return None
    m = _PS_ENC_RE.search(command_text)
    if not m:
        return None
    b64 = m.group(1)
    padded = b64 + ("=" * ((4 - len(b64) % 4) % 4))
    try:
        raw_bytes = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return None
    decoded = ""
    if len(raw_bytes) >= 2 and len(raw_bytes) % 2 == 0 and raw_bytes[1::2].count(0) >= max(1, len(raw_bytes) // 8):
        try:
            decoded = raw_bytes.decode("utf-16-le")
        except UnicodeDecodeError:
            decoded = ""
    if not decoded:
        try:
            decoded = raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            decoded = raw_bytes.decode("utf-16-le", errors="replace")
    cleaned = "".join(ch for ch in decoded if ch.isprintable() or ch in "\r\n\t").strip()
    return cleaned or None


@dataclass
class AnalyzerConfig:
    format_hint: str = "auto"
    burst_window_seconds: int = DEFAULT_BURST_WINDOW_SECONDS
    burst_threshold: int = DEFAULT_BURST_THRESHOLD
    auth_window_seconds: int = DEFAULT_AUTH_WINDOW_SECONDS
    auth_threshold: int = DEFAULT_AUTH_THRESHOLD
    latency_threshold_ms: float = DEFAULT_LATENCY_THRESHOLD_MS
    latency_percentile: float = DEFAULT_LATENCY_PERCENTILE
    probe_window_seconds: int = 120
    probe_threshold: int = 3


def is_error_event(entry: LogEntry) -> bool:
    return entry.severity in (Severity.ERROR, Severity.CRITICAL) or (
        entry.status_code is not None and entry.status_code >= 500
    )


def is_auth_failure(entry: LogEntry) -> bool:
    if entry.status_code in (401, 403):
        return True
    if entry.event_id in (4625, 4771):
        return True
    low = entry.message.lower()
    return any(phrase in low for phrase in _AUTH_FAILURE_PHRASES)


def classify_recon_probe(entry: LogEntry) -> Optional[str]:
    """Return highest-priority probe label across raw, de-obfuscated, and decoded -EncodedCommand text."""
    haystack = f"{entry.path or ''} {entry.message or ''}".strip()
    if not haystack:
        return None
    variants: List[str] = [haystack]
    deobf = normalize_obfuscated_command(haystack)
    if deobf and deobf != haystack:
        variants.append(deobf)
    decoded = decode_encoded_ps(deobf or haystack)
    if decoded:
        variants.append(decoded)
    for label, pattern in _RECON_PATTERNS:
        if any(pattern.search(variant) for variant in variants):
            return label
    return None


def is_recon_probe(entry: LogEntry) -> bool:
    return classify_recon_probe(entry) is not None


def compute_percentile(sorted_values: List[float], percentile: float) -> float:
    """Compute linear-interpolated percentile from an already-sorted non-empty list."""
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return round(sorted_values[0], 2)
    rank = (percentile / 100.0) * (len(sorted_values) - 1)
    low_idx = int(rank)
    high_idx = min(low_idx + 1, len(sorted_values) - 1)
    frac = rank - low_idx
    val = sorted_values[low_idx] + frac * (sorted_values[high_idx] - sorted_values[low_idx])
    return round(val, 2)


def _format_evidence(entry: LogEntry, redacted_msg: str) -> str:
    ts = entry.timestamp.isoformat() if entry.timestamp else (entry.raw_timestamp or "unknown-time")
    return (
        f"[{ts}] ({entry.log_format.value}/{entry.severity.value}) "
        f"{entry.source}: {redacted_msg}"
    )


def _detect_sliding_window_episodes(
    events: List[Tuple[datetime, str]],
    window_seconds: int,
    threshold: int,
    kind: str,
    title_prefix: str,
    severity_label: str,
) -> List[Anomaly]:
    """Group overlapping sliding-window threshold breaches into discrete Anomaly episodes."""
    if not events or threshold <= 0 or window_seconds <= 0:
        return []

    events_sorted = sorted(events, key=lambda item: item[0])
    window: Deque[Tuple[datetime, str]] = deque()
    episodes: List[Dict[str, object]] = []
    active: Optional[Dict[str, object]] = None

    for ts, evidence in events_sorted:
        window.append((ts, evidence))
        while window and (ts - window[0][0]).total_seconds() > window_seconds:
            window.popleft()

        if len(window) >= threshold:
            win_start = window[0][0]
            win_end = ts
            if active is not None and win_start <= active["end_dt"]:  # type: ignore[operator]
                active["end_dt"] = win_end
                if len(window) > active["peak_count"]:  # type: ignore[operator]
                    active["peak_count"] = len(window)
                ev_list: List[str] = active["evidence"]  # type: ignore[assignment]
                if evidence not in ev_list and len(ev_list) < MAX_EVIDENCE_PER_ANOMALY:
                    ev_list.append(evidence)
            else:
                if active is not None:
                    episodes.append(active)
                active = {
                    "start_dt": win_start,
                    "end_dt": win_end,
                    "peak_count": len(window),
                    "evidence": [ev for _, ev in list(window)[:MAX_EVIDENCE_PER_ANOMALY]],
                }
        else:
            if active is not None and (ts - active["end_dt"]).total_seconds() > window_seconds:  # type: ignore[operator]
                episodes.append(active)
                active = None

    if active is not None:
        episodes.append(active)

    anomalies: List[Anomaly] = []
    for idx, ep in enumerate(episodes, start=1):
        start_dt: datetime = ep["start_dt"]  # type: ignore[assignment]
        end_dt: datetime = ep["end_dt"]  # type: ignore[assignment]
        peak: int = ep["peak_count"]  # type: ignore[assignment]
        ev_list = list(dict.fromkeys(ep["evidence"]))[:MAX_EVIDENCE_PER_ANOMALY]  # type: ignore[arg-type]
        anomalies.append(
            Anomaly(
                kind=kind,
                severity="CRITICAL" if peak >= threshold * 2 else severity_label,
                title=f"{title_prefix} #{idx} ({peak} events / {window_seconds}s window)",
                description=(
                    f"Detected {peak} matching events within a {window_seconds}s sliding window "
                    f"(threshold={threshold}) between {start_dt.isoformat()} and {end_dt.isoformat()}."
                ),
                start_time=start_dt.isoformat(),
                end_time=end_dt.isoformat(),
                count=peak,
                metric_value=float(peak),
                evidence=ev_list,
            )
        )
    return anomalies


def analyze_paths(
    paths: Iterable[Path],
    config: Optional[AnalyzerConfig] = None,
) -> AnalysisSummary:
    """Stream-parse log files, redact secrets/public IPs, and run anomaly detectors."""
    cfg = config or AnalyzerConfig()
    redactor = Redactor()

    resolved_paths = [Path(p) for p in paths]
    total_lines = 0
    parsed_lines = 0
    skipped_lines = 0

    format_counts: Counter[str] = Counter()
    severity_counts: Counter[str] = Counter()
    error_message_counts: Counter[str] = Counter()
    ip_sketch = HyperLogLogSketch(precision=8)

    error_events: List[Tuple[datetime, str]] = []
    auth_events: List[Tuple[datetime, str]] = []
    recon_events: List[Tuple[datetime, str]] = []
    critical_security_evidence: List[str] = []
    critical_security_titles: List[str] = []
    critical_security_times: List[datetime] = []
    latency_samples: List[Tuple[float, str, Optional[datetime]]] = []
    timeline_samples: List[Dict[str, str]] = []

    for path in resolved_paths:
        for is_non_empty, entry in iter_parse_file(path, format_hint=cfg.format_hint):
            if not is_non_empty:
                continue
            total_lines += 1
            if entry is None:
                skipped_lines += 1
                continue

            parsed_lines += 1
            format_counts[entry.log_format.value] += 1
            severity_counts[entry.severity.value] += 1

            redacted_src = redactor.redact(entry.source)
            redacted_msg = redactor.redact(entry.message)
            decoded_ps = decode_encoded_ps(normalize_obfuscated_command(entry.message or ""))
            decoded_suffix = f" [decoded: {redactor.redact(decoded_ps)[:160]}]" if decoded_ps else ""
            ip_suffix = ""
            if entry.client_ip:
                ip_sketch.add(entry.client_ip)
                if entry.client_ip not in entry.message:
                    redacted_ip = redactor.redact(entry.client_ip)
                    ip_suffix = f" [client={redacted_ip}]"
            ts_str = (
                entry.timestamp.isoformat()
                if entry.timestamp
                else redactor.redact(entry.raw_timestamp or "unknown-time")
            )
            evidence_line = (
                f"[{ts_str}] ({entry.log_format.value}/{entry.severity.value}) "
                f"{redacted_src}{ip_suffix}: {redacted_msg}{decoded_suffix}"
            )

            recon_label = classify_recon_probe(entry)

            if entry.event_id in _ANTI_FORENSICS_EVENT_TITLES or recon_label in _CRITICAL_RECON_TITLES:
                label_title = _ANTI_FORENSICS_EVENT_TITLES.get(
                    entry.event_id or -1,
                    _CRITICAL_RECON_TITLES.get(recon_label or "", "Critical Host Security Signal"),
                )
                if label_title not in critical_security_titles:
                    critical_security_titles.append(label_title)
                if len(critical_security_evidence) < MAX_EVIDENCE_PER_ANOMALY:
                    critical_security_evidence.append(evidence_line)
                if entry.timestamp is not None:
                    critical_security_times.append(entry.timestamp)

            if len(timeline_samples) < MAX_TIMELINE_SAMPLES and (
                is_error_event(entry)
                or is_auth_failure(entry)
                or recon_label is not None
                or entry.event_id in _ANTI_FORENSICS_EVENT_TITLES
                or (entry.latency_ms or 0) > cfg.latency_threshold_ms
            ):
                timeline_samples.append(
                    {
                        "timestamp": ts_str,
                        "format": entry.log_format.value,
                        "severity": entry.severity.value,
                        "source": redacted_src,
                        "message": f"{redacted_msg}{ip_suffix}",
                    }
                )

            if is_error_event(entry):
                error_key = f"[{redacted_src}] {redacted_msg[:180]}"
                error_message_counts[error_key] += 1
                if entry.timestamp is not None:
                    error_events.append((entry.timestamp, evidence_line))

            if is_auth_failure(entry) and entry.timestamp is not None:
                auth_events.append((entry.timestamp, evidence_line))

            if recon_label is not None and entry.timestamp is not None:
                recon_events.append((entry.timestamp, f"[probe={recon_label}] {evidence_line}"))

            if entry.latency_ms is not None:
                latency_samples.append((entry.latency_ms, evidence_line, entry.timestamp))

    anomalies: List[Anomaly] = []
    anomalies.extend(
        _detect_sliding_window_episodes(
            error_events,
            window_seconds=cfg.burst_window_seconds,
            threshold=cfg.burst_threshold,
            kind="error_burst",
            title_prefix="Error Burst",
            severity_label="HIGH",
        )
    )
    anomalies.extend(
        _detect_sliding_window_episodes(
            auth_events,
            window_seconds=cfg.auth_window_seconds,
            threshold=cfg.auth_threshold,
            kind="auth_spike",
            title_prefix="Auth Failure / Brute-Force Spike",
            severity_label="HIGH",
        )
    )
    anomalies.extend(
        _detect_sliding_window_episodes(
            recon_events,
            window_seconds=cfg.probe_window_seconds,
            threshold=cfg.probe_threshold,
            kind="web_recon_probe",
            title_prefix="Web Reconnaissance / Attack Probe Burst",
            severity_label="HIGH",
        )
    )

    if critical_security_evidence:
        anomalies.append(
            Anomaly(
                kind="anti_forensics_event",
                severity="CRITICAL",
                title=f"Critical Host Security / Anti-Forensics Event ({len(critical_security_evidence)} signal(s))",
                description="High-signal anti-forensics or defense-tampering activity: " + "; ".join(critical_security_titles),
                start_time=min(critical_security_times).isoformat() if critical_security_times else None,
                end_time=max(critical_security_times).isoformat() if critical_security_times else None,
                count=len(critical_security_evidence),
                metric_value=float(len(critical_security_evidence)),
                evidence=critical_security_evidence,
            )
        )

    # Latency outlier computation
    latency_values = sorted(item[0] for item in latency_samples)
    if latency_values:
        p95 = compute_percentile(latency_values, cfg.latency_percentile)
        min_ms = round(latency_values[0], 2)
        max_ms = round(latency_values[-1], 2)
        avg_ms = round(sum(latency_values) / len(latency_values), 2)
        outliers = [
            item for item in latency_samples
            if item[0] > cfg.latency_threshold_ms
            or (len(latency_values) >= 10 and p95 > 0 and item[0] > p95 * 2.0)
        ]
        outliers.sort(key=lambda item: item[0], reverse=True)
        outlier_count = len(outliers)
        latency_stats = {
            "count": float(len(latency_values)),
            "min_ms": min_ms,
            "avg_ms": avg_ms,
            "p95_ms": p95,
            "max_ms": max_ms,
            "outlier_count": float(outlier_count),
        }
        if outlier_count > 0 or p95 > cfg.latency_threshold_ms:
            outlier_times = [item[2] for item in outliers if item[2] is not None]
            start_t = min(outlier_times).isoformat() if outlier_times else None
            end_t = max(outlier_times).isoformat() if outlier_times else None
            anomalies.append(
                Anomaly(
                    kind="latency_outlier",
                    severity="CRITICAL" if max_ms >= cfg.latency_threshold_ms * 3 else "MEDIUM",
                    title=f"Slow-Request Latency Outliers ({outlier_count} outliers, threshold={cfg.latency_threshold_ms:.0f}ms, p95={p95:.1f}ms)",
                    description=(
                        f"Observed {outlier_count} latency outliers across {len(latency_values)} timed requests "
                        f"(p95={p95:.2f}ms, avg={avg_ms:.2f}ms, max={max_ms:.2f}ms, threshold={cfg.latency_threshold_ms:.2f}ms)."
                    ),
                    start_time=start_t,
                    end_time=end_t,
                    count=outlier_count,
                    metric_value=max_ms,
                    evidence=[f"[{lat:.1f}ms] {ev}" for lat, ev, _ in outliers[:MAX_EVIDENCE_PER_ANOMALY]],
                )
            )
    else:
        latency_stats = {
            "count": 0.0,
            "min_ms": 0.0,
            "avg_ms": 0.0,
            "p95_ms": 0.0,
            "max_ms": 0.0,
            "outlier_count": 0.0,
        }

    top_errors = [
        {"signature": sig, "count": cnt}
        for sig, cnt in error_message_counts.most_common(MAX_TOP_ERRORS)
    ]

    now = datetime.now(timezone.utc)
    run_id = f"lp-{now.strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"

    redacted_files = [redactor.redact(str(p)) for p in resolved_paths]

    return AnalysisSummary(
        run_id=run_id,
        created_at=now.isoformat(),
        input_files=redacted_files,
        total_lines=total_lines,
        parsed_lines=parsed_lines,
        skipped_lines=skipped_lines,
        format_counts=dict(format_counts),
        severity_counts=dict(severity_counts),
        redaction_stats=dict(redactor.stats),
        anomalies=anomalies,
        latency_stats=latency_stats,
        top_errors=top_errors,
        sample_timeline=timeline_samples,
        estimated_unique_ips=ip_sketch.estimate(),
    )
