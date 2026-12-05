"""Tests for sliding-window error bursts, auth spikes, and latency outlier detection."""

from __future__ import annotations

from pathlib import Path

from logpulse.analyzer import AnalyzerConfig, analyze_paths, compute_percentile

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def test_detects_all_three_anomaly_classes_and_scrubs_secrets() -> None:
    files = [
        FIXTURES / "nginx_access_error.log",
        FIXTURES / "syslog_journal.log",
        FIXTURES / "windows_events.csv",
        FIXTURES / "app_events.jsonl",
    ]
    cfg = AnalyzerConfig(
        burst_window_seconds=60,
        burst_threshold=5,
        auth_window_seconds=120,
        auth_threshold=5,
        latency_threshold_ms=1000.0,
    )
    summary = analyze_paths(files, config=cfg)

    assert summary.total_lines == 33
    assert summary.parsed_lines == 33
    assert summary.skipped_lines == 0

    kinds = {a.kind for a in summary.anomalies}
    assert "error_burst" in kinds
    assert "auth_spike" in kinds
    assert "latency_outlier" in kinds

    assert summary.latency_stats["p95_ms"] > 1000.0
    assert summary.latency_stats["outlier_count"] >= 5

    # Verify zero secret/public IP leaks inside the summary dictionary
    serialized = str(summary.to_dict())
    for forbidden in (
        "45.33.32.156",
        "93.184.216.34",
        "198.51.100.42",
        "203.0.113.77",
        "SuperSecret99",
        "DbPassWord42!",
        "RootPass123",
        "mySecret",
        "sk-proj-testkey1234567890abcdef",
        "ghp_TestSecretToken1234567890abcdef",
        "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
    ):
        assert forbidden not in serialized

    assert "[REDACTED-IP]" in serialized
    assert summary.redaction_stats["ip_redactions"] > 0


def test_no_false_positive_anomalies_when_below_threshold(tmp_path: Path) -> None:
    clean_log = tmp_path / "clean.jsonl"
    clean_log.write_text(
        '{"timestamp": "2026-12-05T03:00:00Z", "level": "INFO", "service": "api", "message": "ok", "latency_ms": 20}\n'
        '{"timestamp": "2026-12-05T03:01:00Z", "level": "ERROR", "service": "api", "message": "minor hiccup", "latency_ms": 45}\n',
        encoding="utf-8",
    )
    summary = analyze_paths([clean_log], config=AnalyzerConfig(burst_threshold=5, auth_threshold=5, latency_threshold_ms=500.0))
    assert summary.anomalies == []
    assert summary.latency_stats["outlier_count"] == 0.0


def test_empty_file_edge_case(tmp_path: Path) -> None:
    empty_log = tmp_path / "empty.log"
    empty_log.write_text("", encoding="utf-8")
    summary = analyze_paths([empty_log])
    assert summary.total_lines == 0
    assert summary.parsed_lines == 0
    assert summary.anomalies == []
    assert compute_percentile([], 95.0) == 0.0
    assert compute_percentile([42.0], 95.0) == 42.0


def test_access_log_client_ip_scrubbed_in_evidence(tmp_path: Path) -> None:
    access_log = tmp_path / "access.log"
    access_log.write_text(
        '93.184.216.34 - - [05/Dec/2026:03:10:10 +0000] "POST /login HTTP/1.1" 401 312 "-" "curl/8.0"\n' * 5,
        encoding="utf-8",
    )
    summary = analyze_paths([access_log])
    assert summary.redaction_stats["ip_redactions"] == 5
    assert len(summary.anomalies) == 1
    assert summary.anomalies[0].kind == "auth_spike"
    evidence_joined = "\n".join(summary.anomalies[0].evidence)
    assert "93.184.216.34" not in evidence_joined
    assert "[REDACTED-IP]" in evidence_joined
