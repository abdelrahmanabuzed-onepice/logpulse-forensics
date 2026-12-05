"""Tests for multi-format streaming log parsers."""

from __future__ import annotations

from pathlib import Path

from logpulse.models import LogFormat, Severity
from logpulse.parsers import iter_parse_file, parse_line

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def test_parse_nginx_and_apache_fixture() -> None:
    entries = [
        entry
        for _, entry in iter_parse_file(FIXTURES / "nginx_access_error.log")
        if entry is not None
    ]
    assert len(entries) == 12
    formats = {e.log_format for e in entries}
    assert LogFormat.NGINX_ACCESS in formats
    assert LogFormat.NGINX_ERROR in formats
    assert LogFormat.APACHE_ERROR in formats

    slow_504 = [e for e in entries if e.status_code == 504][0]
    assert slow_504.latency_ms == 3120.0
    assert slow_504.severity == Severity.ERROR


def test_parse_syslog_fixture() -> None:
    entries = [
        entry
        for _, entry in iter_parse_file(FIXTURES / "syslog_journal.log")
        if entry is not None
    ]
    assert len(entries) == 8
    assert all(e.log_format == LogFormat.SYSLOG for e in entries)
    assert entries[1].source == "sshd"
    assert "Failed password" in entries[1].message
    assert entries[-1].severity == Severity.ERROR


def test_parse_windows_csv_and_text_formats() -> None:
    csv_entries = [
        entry
        for _, entry in iter_parse_file(FIXTURES / "windows_events.csv")
        if entry is not None
    ]
    assert len(csv_entries) == 7
    assert all(e.log_format == LogFormat.WINDOWS_EVENT for e in csv_entries)
    assert sum(1 for e in csv_entries if e.event_id == 4625) == 5

    text_line = (
        "2026-12-05T03:12:10Z EventID=4625 Level=Error "
        "Source=Microsoft-Windows-Security-Auditing "
        "Message=An account failed to log on from 203.0.113.77"
    )
    parsed = parse_line(text_line, source_file="win.txt", line_number=1)
    assert parsed is not None
    assert parsed.log_format == LogFormat.WINDOWS_EVENT
    assert parsed.event_id == 4625
    assert parsed.severity == Severity.ERROR


def test_parse_jsonl_fixture() -> None:
    entries = [
        entry
        for _, entry in iter_parse_file(FIXTURES / "app_events.jsonl")
        if entry is not None
    ]
    assert len(entries) == 6
    assert all(e.log_format == LogFormat.JSONL for e in entries)
    assert entries[1].status_code == 500
    assert entries[1].latency_ms == 1450.0
    assert entries[3].severity == Severity.CRITICAL


def test_parse_handles_blank_and_unrecognized_lines() -> None:
    assert parse_line("   \n") is None
    assert parse_line("completely unstructured random text without headers") is None


def test_parse_windows_numeric_levels_and_bom(tmp_path: Path) -> None:
    win_csv = tmp_path / "win_num.csv"
    win_csv.write_text(
        "\ufeffTimeCreated,EventID,Level,Source,Message\n"
        "2026-12-05T03:20:00Z,1001,1,Kernel-Power,Critical unexpected shutdown\n"
        "2026-12-05T03:20:05Z,1002,2,AppCrash,Service crashed\n",
        encoding="utf-8",
    )
    entries = [e for _, e in iter_parse_file(win_csv) if e is not None]
    assert len(entries) == 2
    assert entries[0].severity == Severity.CRITICAL
    assert entries[1].severity == Severity.ERROR
