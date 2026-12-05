"""Tests for SQLite WAL summary store persistence and query safety."""

from __future__ import annotations

from pathlib import Path
import sqlite3

from logpulse.analyzer import analyze_paths
from logpulse.storage import SummaryStore

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def test_sqlite_wal_mode_and_persistence(tmp_path: Path) -> None:
    db_path = tmp_path / "forensics.db"
    store = SummaryStore(db_path)

    # Verify WAL journal mode and busy_timeout=5000
    conn = sqlite3.connect(str(db_path))
    try:
        mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
        assert str(mode).lower() == "wal"
    finally:
        conn.close()

    with store._connect() as sconn:
        timeout_val = sconn.execute("PRAGMA busy_timeout;").fetchone()[0]
        assert int(timeout_val) == 5000

    summary = analyze_paths([FIXTURES / "nginx_access_error.log", FIXTURES / "app_events.jsonl"])
    store.save_summary(summary)

    loaded = store.get_run(summary.run_id)
    assert loaded is not None
    assert loaded["run_id"] == summary.run_id
    assert loaded["parsed_lines"] == summary.parsed_lines
    assert len(loaded["anomalies"]) == len(summary.anomalies)

    runs = store.list_runs(limit=10)
    assert len(runs) == 1
    assert runs[0]["run_id"] == summary.run_id

    # Parameterized lookup with SQL-injection-like string must safely return None
    assert store.get_run("x' OR '1'='1") is None

    # Confirm no public IP or secret is persisted inside SQLite
    raw_db_text = str(loaded)
    assert "45.33.32.156" not in raw_db_text
    assert "SuperSecret99" not in raw_db_text
