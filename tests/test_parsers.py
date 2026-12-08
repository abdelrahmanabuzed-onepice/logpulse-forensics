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


def test_parse_syslog_pri_rfc5424_and_comma_timestamps() -> None:
    pri_bsd = parse_line("<34>Dec  5 03:15:20 host sshd[123]: Failed password for root from 8.8.8.8")
    assert pri_bsd is not None
    assert pri_bsd.log_format == LogFormat.SYSLOG
    assert pri_bsd.timestamp is not None
    assert pri_bsd.source == "sshd"

    comma_iso = parse_line("2026-12-05 03:15:20,123 host app[1]: ERROR boom")
    assert comma_iso is not None
    assert comma_iso.log_format == LogFormat.SYSLOG
    assert comma_iso.timestamp is not None
    assert comma_iso.severity == Severity.ERROR

    rfc5424 = parse_line("<165>1 2026-12-05T03:15:20.500Z app-01 worker 4321 ID47 - ERROR worker died")
    assert rfc5424 is not None
    assert rfc5424.log_format == LogFormat.SYSLOG
    assert rfc5424.source == "worker"
    assert rfc5424.severity == Severity.ERROR


def test_parse_jsonl_latency_units_monotonic() -> None:
    fast = parse_line('{"timestamp":"2026-12-05T03:00:00Z","duration":25,"msg":"fast"}')
    slow = parse_line('{"timestamp":"2026-12-05T03:00:00Z","duration":120,"msg":"slow"}')
    req_sec = parse_line('{"timestamp":"2026-12-05T03:00:00Z","request_time":0.45,"msg":"nginx"}')
    assert fast is not None and slow is not None and req_sec is not None
    assert fast.latency_ms == 25.0
    assert slow.latency_ms == 120.0
    assert fast.latency_ms < slow.latency_ms
    assert req_sec.latency_ms == 450.0


def test_parse_windows_csv_task_category_ps_type_and_multiline(tmp_path: Path) -> None:
    ps_csv = tmp_path / "ps_events.csv"
    ps_csv.write_text(
        "\n#TYPE System.Diagnostics.Eventing.Reader.EventLogRecord\n"
        "TimeCreated,EventID,Level,Source,Task Category,Message\n"
        '2026-12-05T03:12:10Z,4625,Error,Security,Logon,"An account failed to log on.\nSource Network Address: 203.0.113.77"\n',
        encoding="utf-8",
    )
    entries = [e for _, e in iter_parse_file(ps_csv) if e is not None]
    assert len(entries) == 1
    assert entries[0].event_id == 4625
    assert "An account failed to log on" in entries[0].message
    assert entries[0].client_ip == "203.0.113.77"

    win_two_tok = parse_line("2026-12-05 03:12:10 | EventID=4625 | Level=Warning | Source=Security | Message=Failed logon")
    assert win_two_tok is not None
    assert win_two_tok.timestamp is not None
    assert win_two_tok.event_id == 4625


def test_iter_parse_file_merges_multiline_stack_traces_preserving_redaction(tmp_path: Path) -> None:
    syslog_trace = tmp_path / "trace.log"
    syslog_trace.write_text(
        "2026-12-05T03:15:20Z app-01 worker[42]: ERROR request crash\n"
        "Traceback (most recent call last):\n"
        '  File "/srv/app/auth.py", line 19, in login\n'
        "    connect(203.0.113.55)\n"
        "  ValueError: bad token\n"
        "2026-12-05T03:15:22Z app-01 worker[42]: INFO recovered cleanly\n",
        encoding="utf-8",
    )
    rows = list(iter_parse_file(syslog_trace))
    entries = [entry for _, entry in rows if entry is not None]
    assert len(entries) == 2
    assert entries[0].severity == Severity.ERROR
    assert "Traceback (most recent call last):" in entries[0].message
    assert "ValueError: bad token" in entries[0].message
    assert entries[0].client_ip == "203.0.113.55"
    assert entries[1].severity == Severity.INFO


def test_iter_parse_file_handles_utf8_bom_nonfinite_latency_and_trailing_dot_ip(tmp_path: Path) -> None:
    bom_jsonl = tmp_path / "bom_events.jsonl"
    bom_jsonl.write_bytes(
        b"\xef\xbb\xbf"
        + '{"timestamp":"2026-12-07T10:00:00Z","level":"ERROR","message":"Denied from 203.0.113.5. oid=1.2.3.4.5","latency_ms":"nan"}\n'.encode("utf-8")
        + '{"timestamp":"2026-12-07T10:00:01Z","level":"INFO","message":"ok","duration":"inf"}\n'.encode("utf-8")
    )
    entries = [e for _, e in iter_parse_file(bom_jsonl) if e is not None]
    assert len(entries) == 2
    assert entries[0].client_ip == "203.0.113.5"
    assert entries[0].latency_ms is None
    assert entries[1].latency_ms is None

    bom_win = tmp_path / "bom_win.csv"
    bom_win.write_bytes(
        b"\xef\xbb\xbf"
        + (
            "#TYPE System.Diagnostics.Eventing.Reader.EventLogRecord\n"
            "TimeCreated,EventID,Level,Source,Message\n"
            '2026-12-07T10:00:05Z,4625,Error,Security,"Failed logon from oid 1.2.3.4.5"\n'
        ).encode("utf-8")
    )
    win_entries = [e for _, e in iter_parse_file(bom_win) if e is not None]
    assert len(win_entries) == 1
    assert win_entries[0].event_id == 4625
    assert win_entries[0].client_ip is None
