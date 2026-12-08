"""End-to-end CLI tests for `python -m logpulse`."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys

FIXTURES = Path(__file__).resolve().parent / "fixtures"
REPO_ROOT = Path(__file__).resolve().parent.parent


def test_cli_analyze_and_history_e2e(tmp_path: Path) -> None:
    out_dir = tmp_path / "cli_out"
    db_path = tmp_path / "cli_store.db"

    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "logpulse",
            "analyze",
            str(FIXTURES / "nginx_access_error.log"),
            str(FIXTURES / "syslog_journal.log"),
            str(FIXTURES / "windows_events.csv"),
            str(FIXTURES / "app_events.jsonl"),
            "--out-dir",
            str(out_dir),
            "--db",
            str(db_path),
            "--json-stdout",
        ],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    payload = json.loads(proc.stdout)
    assert payload["parsed_lines"] == 33
    assert len(payload["anomalies"]) >= 3
    assert (out_dir / "report.html").is_file()
    assert (out_dir / "ai_prompt_bundle.md").is_file()
    assert (out_dir / "summary.json").is_file()
    assert db_path.is_file()

    hist_proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "logpulse",
            "history",
            "--db",
            str(db_path),
        ],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert hist_proc.returncode == 0, hist_proc.stderr
    runs = json.loads(hist_proc.stdout)
    assert len(runs) == 1
    assert runs[0]["run_id"] == payload["run_id"]


def test_cli_missing_file_returns_nonzero(tmp_path: Path) -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "logpulse", "analyze", str(tmp_path / "missing.log")],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert proc.returncode == 2


def test_cli_history_invalid_limit_returns_nonzero(tmp_path: Path) -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "logpulse", "history", "--db", str(tmp_path / "db.sqlite"), "--limit", "0"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert proc.returncode == 2


def test_cli_directory_recursive_and_fail_on_anomalies(tmp_path: Path) -> None:
    logs_dir = tmp_path / "logs"
    nested = logs_dir / "nested"
    nested.mkdir(parents=True)
    (logs_dir / "top.log").write_text((FIXTURES / "syslog_journal.log").read_text(encoding="utf-8"), encoding="utf-8")
    (nested / "deep.log").write_text((FIXTURES / "nginx_access_error.log").read_text(encoding="utf-8"), encoding="utf-8")
    (nested / "ignore.bin").write_bytes(b"\x00\x01\x02")

    out_dir = tmp_path / "out_dir"
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "logpulse",
            "analyze",
            str(logs_dir),
            "--recursive",
            "--out-dir",
            str(out_dir),
            "--db",
            "none",
            "--json-stdout",
            "--fail-on-anomalies",
        ],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert proc.returncode == 3, proc.stderr
    payload = json.loads(proc.stdout)
    assert len(payload["input_files"]) == 2
    assert len(payload["anomalies"]) >= 1
    assert (out_dir / "report.html").is_file()

    # Non-recursive scan sees only top.log (nested/deep.log excluded)
    out_nonrec = tmp_path / "out_nonrec"
    proc_nonrec = subprocess.run(
        [
            sys.executable,
            "-m",
            "logpulse",
            "analyze",
            str(logs_dir),
            "--out-dir",
            str(out_nonrec),
            "--db",
            "none",
            "--json-stdout",
        ],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert proc_nonrec.returncode == 0, proc_nonrec.stderr
    payload_nonrec = json.loads(proc_nonrec.stdout)
    assert len(payload_nonrec["input_files"]) == 1


def test_cli_rejects_nan_latency_and_scrubs_error_paths(capsys) -> None:
    from logpulse.cli import main

    rc_nan = main(["analyze", str(FIXTURES / "app_events.jsonl"), "--latency-ms", "nan"])
    assert rc_nan == 2
    assert "finite non-negative" in capsys.readouterr().err

    rc_missing = main(["analyze", r"C:\Users\Abdelrahman\missing_trace.log"])
    assert rc_missing == 2
    err = capsys.readouterr().err
    assert "Abdelrahman" not in err
    assert "[REDACTED-USER]" in err

    rc_hist = main(["history", "--db", r"C:\Users\Abdelrahman\nope.db"])
    assert rc_hist == 2
    hist_err = capsys.readouterr().err
    assert "Abdelrahman" not in hist_err
    assert "[REDACTED-USER]" in hist_err


def test_cli_cp1252_console_survives_arabic_logs_and_writes_utf8_reports(tmp_path: Path) -> None:
    import os

    bom_arabic = tmp_path / "arabic_bom.jsonl"
    bom_arabic.write_bytes(
        b"\xef\xbb\xbf"
        + '{"timestamp":"2026-12-07T10:30:00Z","level":"ERROR","service":"auth","message":"فشل تسجيل الدخول من 203.0.113.99"}\n'.encode("utf-8")
    )
    out_dir = tmp_path / "ar_out"
    db_path = tmp_path / "ar_store.db"
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "cp1252"

    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "logpulse",
            "analyze",
            str(bom_arabic),
            "--out-dir",
            str(out_dir),
            "--db",
            str(db_path),
            "--json-stdout",
        ],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        encoding="cp1252",
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    stdout_payload = json.loads(proc.stdout)
    assert stdout_payload["parsed_lines"] == 1
    report_html = (out_dir / "report.html").read_text(encoding="utf-8")
    summary_json = (out_dir / "summary.json").read_text(encoding="utf-8")
    assert "فشل تسجيل الدخول" in report_html
    assert "فشل تسجيل الدخول" in summary_json
    assert "203.0.113.99" not in report_html
    assert "203.0.113.99" not in summary_json
    assert "[REDACTED-IP]" in summary_json

