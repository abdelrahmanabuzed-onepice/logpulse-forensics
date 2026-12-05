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
