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
    ("lsass_credential_dump", re.compile(r"(?i)(?:procdump(?:64)?(?:\.exe)?\b[^\r\n]*\blsass|rundll32(?:\.exe)?\b[^\r\n]*comsvcs\.dll[^\r\n]*minidump|sekurlsa::|\bmimikatz\b|reg(?:\.exe)?\s+save\s+hklm\\(?:sam|system|security)\b|ntdsutil(?:\.exe)?\b[^\r\n]*\bifm\b|vssadmin(?:\.exe)?\s+create\s+shadow\b|reg(?:\.exe)?\s+add\s+[^\r\n]*\\Control\\SecurityProviders\\WDigest[^\r\n]*UseLogonCredential\s+/t\s+REG_DWORD\s+/d\s+1\b|reg(?:\.exe)?\s+add\s+[^\r\n]*\\Control\\Lsa[^\r\n]*RunAsPPL\s+/t\s+REG_DWORD\s+/d\s+0\b)")),
    ("defender_tamper", re.compile(r"(?i)(?:\b(?:Set-MpPreference\s+.*-(?:Disable(?:Realtime|Behavior|IOAV)Monitoring|Disable(?:RealtimeMonitoring|BehaviorMonitoring|IOAVProtection|ArchiveScanning|ScriptScanning)|PUAProtection\s+(?:0|Disabled)\b|EnableControlledFolderAccess\s+(?:0|Disabled)\b|MAPSReporting\s+0|SubmitSamplesConsent\s+2)|Add-MpPreference\s+.*-Exclusion(?:Path|Process|Extension|IpAddress)|Stop-Service\s+[^\r\n]*WinDefend|sc(?:\.exe)?\s+(?:stop|config)\s+WinDefend|taskkill(?:\.exe)?\s+[^\r\n]*MsMpEng\.exe|vssadmin(?:\.exe)?\s+delete\s+shadows|wbadmin(?:\.exe)?\s+delete\s+catalog|bcdedit(?:\.exe)?\s+.*recoveryenabled\s+no|wevtutil(?:\.exe)?\s+(?:cl|clear-log)\b|Clear-EventLog\b|netsh(?:\.exe)?\s+advfirewall\s+set\s+[^\r\n]*state\s+off)|reg(?:\.exe)?\s+add\s+[^\r\n]*Windows\s+Defender[^\r\n]*\b(?:Disable(?:RealtimeMonitoring|AntiSpyware|BehaviorMonitoring|IOAVProtection|ScriptScanning|ArchiveScanning)|TamperProtection)\b)")),
    ("wmi_persistence", re.compile(r"(?i)\b(?:__EventFilter|CommandLineEventConsumer|ActiveScriptEventConsumer|__FilterToConsumerBinding)\b")),
    ("log4j_jndi_probe", re.compile(r"(?i)\$\{jndi:(?:ldap|ldaps|rmi|dns|iiop|nis)://")),
    ("ssrf_cloud_metadata", re.compile(r"(?i)(?:(?:::ffff:)?(?:169\.254\.169\.254|169\.254\.170\.2|100\.100\.100\.200|168\.63\.129\.16|192\.0\.0\.192)|fd00:ec2::254|\b0xa9fea9fe\b|\b2852039166\b|\b0251\.0376\.0251\.0376\b|/latest/meta-data\b|/computeMetadata/v1\b|/metadata/instance\b|metadata\.google\.internal\b|metadata\.azure\.internal\b|metadata\.tencentyun\.com\b|metadata\.goog\b|instance-data\b)")),
    ("lolbin_staging_exec", re.compile(r"(?i)(?:ms-appinstaller:|ms-msdt:|ms-cxh:|ms-cxh-full:|ms-officecmd:|search-ms:|powershell:|jscript:|\b(?:certutil(?:\.exe)?\s+.*-urlcache|mshta(?:\.exe)?\s+https?:|bitsadmin(?:\.exe)?\s+.*\/transfer|regsvr32(?:\.exe)?\s+.*(?:/i:|-i:)|rundll32(?:\.exe)?\s+.*(?:javascript:|http)|wmic(?:\.exe)?\s+process\s+call\s+create|installutil(?:\.exe)?\s+.*\/logfile|cmstp(?:\.exe)?\s+\/s\b|forfiles(?:\.exe)?\s+.*\/c\s+|schtasks(?:\.exe)?\s+/create|msbuild(?:\.exe)?\s+.*(?:https?:|\\temp\\|\.csproj|\.proj\b)|csc(?:\.exe)?\s+.*-out:|odbcconf(?:\.exe)?\s+.*regsvr|pcalua(?:\.exe)?\s+.*-a\b|mavinject(?:\.exe)?\s+.*\/injectrunning|syncappvpublishingserver(?:\.exe)?\b|reg(?:\.exe)?\s+add\s+[^\r\n]*\\(?:Run|RunOnce)\b|sc(?:\.exe)?\s+(?:create|config)\s+[^\r\n]*binpath=|net(?:\.exe)?\s+(?:user\b[^\r\n]*\/add|localgroup\s+administrators\b[^\r\n]*\/add)))")),
    ("amsi_bypass", re.compile(r"(?i)\b(?:amsiInitFailed|AmsiUtils|AmsiScanBuffer|amsiContext|Set-ExecutionPolicy\s+(?:Unrestricted|Bypass))\b")),
    ("network_tunneling", re.compile(r"(?i)\b(?:netsh(?:\.exe)?\s+interface\s+portproxy\s+add\b|(?:chisel|plink)(?:\.exe)?\b[^\r\n]*\s-[RL]\s|ssh(?:\.exe)?\b[^\r\n]*\s-[RLD]\s|Net\.Sockets\.TCPClient\b)")),
    ("sensitive_file_probe", re.compile(r"(?i)(?:/\.env\b|/\.git/|/\.DS_Store\b|/docker-compose\.ya?ml\b|/server-status\b|/wp-config|/web\.config|/\.htpasswd|/\.aws/credentials|/id_(?:rsa|ed25519)|/actuator/env|/phpinfo(?:\.php)?)")),
    ("path_traversal", re.compile(r"(?i)(?:\.\./|\.\.%2f|%2e%2e/|/etc/passwd\b|win\.ini\b)")),
    ("admin_scanner_sweep", re.compile(r"(?i)(?:/wp-login\.php|/wp-admin\b|/phpmyadmin\b|/xmlrpc\.php|/cgi-bin/|/shell\.php|/cmd\.php)")),
    ("sqli_probe", re.compile(r"(?i)(?:\bunion(?:\s+|%20|\+)select\b|(?:'|%27)(?:\s|%20|\+)*(?:or|and)(?:\s|%20|\+)+(?:(?:'|%27)([a-z0-9]{1,8})(?:'|%27)\s*=\s*(?:'|%27)\1(?:'|%27)?|1\s*=\s*1\b)|\bor(?:\s|%20|\+)+1\s*=\s*1\s*(?:--|\#|/\*)|\b(?:waitfor\s+delay\b|benchmark\(|sleep\()|\binformation_schema\.(?:tables|columns)\b)")),
    ("xss_probe", re.compile(r"(?i)(?:<script|%3cscript|\bonerror\s*=|\bonload\s*=)")),
    ("linux_shell_cradle", re.compile(r"(?i)(?:(?:curl|wget)\b[^\r\n|]*\|\s*(?:/usr/bin/|/bin/)?(?:ba?sh|dash|zsh|python3?)\b|/dev/(?:tcp|udp)/[^\s]+|\b(?:nc|ncat|netcat)\b[^\r\n]*(?:\s-[ec]\s)|\bsocat\b[^\r\n]*(?:exec:|system:))")),
    ("powershell_encoded_exec", re.compile(r"(?i)(?:powershell|pwsh)(?:\.exe)?\b.*(?:-e\b|-ec\b|-en\b|-enc\b|-encodedcommand\b|\biex\s*\(|downloadstring|invoke-restmethod|\birm\b)")),
    ("smtp_relay_abuse", re.compile(r"(?i)(?:relay\s+access\s+denied|sasl\s+login\s+authentication\s+failed|too\s+many\s+recipients\s+rejected)")),
)

_PS_ENC_RE = re.compile(
    r"(?i)(?:^|[\s\"'])-(?:encodedcommand|encoded|encode|encod|enco|enc|en|ec|e)[\s=:]+[\"']?([A-Za-z0-9+/]{8,}={0,2})[\"']?"
)
_CARET_ESCAPE_RE = re.compile(r"\^([A-Za-z0-9_.:/\\=-])")
_EMPTY_QUOTE_EVASION_RE = re.compile(r"(?<=[A-Za-z0-9-])(?:''|\"\")(?=[A-Za-z0-9])")
_ANTI_FORENSICS_EVENT_TITLES: Dict[int, str] = {
    1102: "Windows Security Audit Log Cleared (Event 1102)",
    1100: "Windows Event Log Service Shutdown (Event 1100)",
    104: "Windows System Event Log Cleared (Event 104)",
    5001: "Microsoft Defender Real-Time Protection Disabled (Event 5001)",
    5007: "Microsoft Defender Configuration Changed (Event 5007)",
    5010: "Scanning for Malware and Unwanted Software Disabled (Event 5010)",
    5012: "Scanning for Viruses Disabled (Event 5012)",
    1116: "Microsoft Defender Malware Detection Alert (Event 1116)",
    1117: "Microsoft Defender Threat Action Taken (Event 1117)",
    1118: "Microsoft Defender Threat Remediation Failed (Event 1118)",
    1119: "Microsoft Defender Threat Remediation Critical Failure (Event 1119)",
    4648: "Logon Using Explicit Credentials (Event 4648)",
    4657: "Registry Value Modified in Security Log (Event 4657)",
    4697: "Service Installed in System Security Log (Event 4697)",
    4698: "Scheduled Task Created in Security Log (Event 4698)",
    4699: "Scheduled Task Deleted in Security Log (Event 4699)",
    4702: "Scheduled Task Updated in Security Log (Event 4702)",
    4719: "System Audit Policy Changed (Event 4719)",
    4720: "Local User Account Created (Event 4720)",
    4722: "Local User Account Enabled (Event 4722)",
    4726: "Local User Account Deleted (Event 4726)",
    4728: "Privilege Escalation: User Added to Global Security Group (Event 4728)",
    4732: "Privilege Escalation: User Added to Security Group (Event 4732)",
    4740: "User Account Locked Out (Event 4740)",
    4756: "Privilege Escalation: Member Added to Universal Security Group (Event 4756)",
    5004: "Microsoft Defender Configuration Updated (Event 5004)",
    7034: "Windows Service Terminated Unexpectedly (Event 7034)",
    7040: "Service Start Type Changed (Event 7040)",
    7045: "New Windows Service Installed in System Log (Event 7045)",
}
_CRITICAL_RECON_TITLES: Dict[str, str] = {
    "defender_tamper": "Defender / Shadow-Copy / Event-Log Tampering Detected",
    "lsass_credential_dump": "LSASS / Credential Store Dump Activity Detected",
    "wmi_persistence": "Fileless WMI Event Subscription Persistence Detected",
    "amsi_bypass": "AMSI Bypass / PowerShell Security Evasion Detected",
    "network_tunneling": "Covert Port-Proxy / Tunneling Activity Detected",
}


def normalize_obfuscated_command(text: str) -> str:
    """Strip CMD caret (^), PowerShell backtick (`), and intra-token empty quote evasion."""
    if not isinstance(text, str) or not text:
        return ""
    cleaned = _CARET_ESCAPE_RE.sub(r"\1", text)
    cleaned = re.sub(r"`(.)", r"\1", cleaned)
    return _EMPTY_QUOTE_EVASION_RE.sub("", cleaned)


def decode_encoded_ps(command_text: str, _depth: int = 0) -> Optional[str]:
    """Safely decode PowerShell -EncodedCommand base64 payloads offline."""
    if not isinstance(command_text, str) or not command_text or _depth > 2:
        return None
    m = _PS_ENC_RE.search(command_text)
    if not m:
        m = _PS_ENC_RE.search(normalize_obfuscated_command(command_text))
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
    if not cleaned:
        return None
    if _depth < 2:
        nested = decode_encoded_ps(cleaned, _depth=_depth + 1)
        if nested:
            return f"{cleaned}\n[nested-decoded] {nested}"
    return cleaned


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


def _truncate_redacted_text(text: str, limit: int) -> str:
    """Truncate text without splitting an inserted [REDACTED...] token."""
    if limit <= 0:
        return ""
    if len(text) <= limit:
        return text
    snippet = text[:limit]
    last_open = snippet.rfind("[")
    if last_open != -1 and "]" not in snippet[last_open:] and text[last_open:].startswith("[REDACTED"):
        snippet = snippet[:last_open]
    return snippet.rstrip() + "..."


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
    from .redactor import has_control_chars, has_symlink_or_reparse_ancestor, is_symlink_or_reparse

    cfg = config or AnalyzerConfig()
    redactor = Redactor()

    resolved_paths = []
    for p in paths:
        raw_p = str(p)
        if not raw_p.strip() or has_control_chars(raw_p):
            raise ValueError("Invalid log path (empty or contains control characters)")
        path_obj = Path(p)
        if is_symlink_or_reparse(path_obj) or has_symlink_or_reparse_ancestor(path_obj):
            raise ValueError(f"Unsafe symlink/reparse log path refused: {path_obj}")
        resolved_paths.append(path_obj)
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
    critical_security_total = 0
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
            ps_haystack = f"{entry.path or ''} {entry.message or ''}".strip()
            decoded_ps = decode_encoded_ps(normalize_obfuscated_command(ps_haystack))
            decoded_suffix = f" [decoded: {_truncate_redacted_text(redactor.redact(decoded_ps), 160)}]" if decoded_ps else ""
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
                critical_security_total += 1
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

            valid_latency = (
                isinstance(entry.latency_ms, (int, float))
                and not isinstance(entry.latency_ms, bool)
                and entry.latency_ms == entry.latency_ms
                and 0.0 <= entry.latency_ms < float("inf")
            )
            if len(timeline_samples) < MAX_TIMELINE_SAMPLES and (
                is_error_event(entry)
                or is_auth_failure(entry)
                or recon_label is not None
                or entry.event_id in _ANTI_FORENSICS_EVENT_TITLES
                or (valid_latency and entry.latency_ms > cfg.latency_threshold_ms)  # type: ignore[operator]
            ):
                timeline_samples.append(
                    {
                        "timestamp": ts_str,
                        "format": entry.log_format.value,
                        "severity": entry.severity.value,
                        "source": redacted_src,
                        "message": f"{redacted_msg}{ip_suffix}{decoded_suffix}",
                    }
                )

            if is_error_event(entry):
                error_key = f"[{redacted_src}] {_truncate_redacted_text(redacted_msg, 180)}"
                error_message_counts[error_key] += 1
                if entry.timestamp is not None:
                    error_events.append((entry.timestamp, evidence_line))

            if is_auth_failure(entry) and entry.timestamp is not None:
                auth_events.append((entry.timestamp, evidence_line))

            if recon_label is not None and entry.timestamp is not None:
                recon_events.append((entry.timestamp, f"[probe={recon_label}] {evidence_line}"))

            if valid_latency:
                latency_samples.append((float(entry.latency_ms), evidence_line, entry.timestamp))  # type: ignore[arg-type]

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

    if critical_security_total > 0:
        anomalies.append(
            Anomaly(
                kind="anti_forensics_event",
                severity="CRITICAL",
                title=f"Critical Host Security / Anti-Forensics Event ({critical_security_total} signal(s))",
                description="High-signal anti-forensics or defense-tampering activity: " + "; ".join(critical_security_titles),
                start_time=min(critical_security_times).isoformat() if critical_security_times else None,
                end_time=max(critical_security_times).isoformat() if critical_security_times else None,
                count=critical_security_total,
                metric_value=float(critical_security_total),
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
