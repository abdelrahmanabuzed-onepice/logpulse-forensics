"""Streaming anomaly detection and forensic triage engine."""

from __future__ import annotations

from collections import Counter, deque
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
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
from .models import AnalysisSummary, Anomaly, LogEntry, Severity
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


@dataclass
class AnalyzerConfig:
    format_hint: str = "auto"
    burst_window_seconds: int = DEFAULT_BURST_WINDOW_SECONDS
    burst_threshold: int = DEFAULT_BURST_THRESHOLD
    auth_window_seconds: int = DEFAULT_AUTH_WINDOW_SECONDS
    auth_threshold: int = DEFAULT_AUTH_THRESHOLD
    latency_threshold_ms: float = DEFAULT_LATENCY_THRESHOLD_MS
    latency_percentile: float = DEFAULT_LATENCY_PERCENTILE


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

    error_events: List[Tuple[datetime, str]] = []
    auth_events: List[Tuple[datetime, str]] = []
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
            ip_suffix = ""
            if entry.client_ip:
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
                f"{redacted_src}{ip_suffix}: {redacted_msg}"
            )

            if len(timeline_samples) < MAX_TIMELINE_SAMPLES and (
                is_error_event(entry) or is_auth_failure(entry) or (entry.latency_ms or 0) > cfg.latency_threshold_ms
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
    )
