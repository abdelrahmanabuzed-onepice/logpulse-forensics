"""SQLite WAL summary store for persisted forensic analysis runs."""

from __future__ import annotations

import json
from pathlib import Path
import sqlite3
from typing import Any, Dict, List, Optional

from .config import SQLITE_BUSY_TIMEOUT_MS
from .models import AnalysisSummary
from .redactor import Redactor

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS analysis_runs (
    run_id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    input_files_json TEXT NOT NULL,
    total_lines INTEGER NOT NULL,
    parsed_lines INTEGER NOT NULL,
    skipped_lines INTEGER NOT NULL,
    anomaly_count INTEGER NOT NULL,
    p95_latency_ms REAL NOT NULL,
    summary_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS anomalies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    start_time TEXT,
    end_time TEXT,
    event_count INTEGER NOT NULL,
    metric_value REAL NOT NULL,
    evidence_json TEXT NOT NULL,
    FOREIGN KEY(run_id) REFERENCES analysis_runs(run_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_anomalies_run_id ON anomalies(run_id);
"""


class SummaryStore:
    """Thread-safe SQLite WAL persistence layer using parameterized queries."""

    def __init__(self, db_path: Path) -> None:
        from .redactor import has_control_chars, has_symlink_or_reparse_ancestor, is_symlink_or_reparse

        raw_db = str(db_path)
        if not raw_db.strip() or has_control_chars(raw_db):
            raise ValueError("Invalid database path (empty or contains control characters)")
        candidate = Path(db_path)
        if (
            is_symlink_or_reparse(candidate)
            or is_symlink_or_reparse(candidate.parent)
            or has_symlink_or_reparse_ancestor(candidate)
        ):
            raise ValueError(f"Unsafe symlink/reparse database path refused: {candidate}")
        self.db_path = candidate
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        if (
            is_symlink_or_reparse(self.db_path)
            or is_symlink_or_reparse(self.db_path.parent)
            or has_symlink_or_reparse_ancestor(self.db_path)
        ):
            raise ValueError(f"Unsafe symlink/reparse database path refused: {self.db_path}")
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        from .redactor import has_symlink_or_reparse_ancestor, is_symlink_or_reparse

        if (
            is_symlink_or_reparse(self.db_path)
            or is_symlink_or_reparse(self.db_path.parent)
            or has_symlink_or_reparse_ancestor(self.db_path)
        ):
            raise ValueError(f"Unsafe symlink/reparse database path refused: {self.db_path}")
        conn = sqlite3.connect(str(self.db_path), timeout=SQLITE_BUSY_TIMEOUT_MS / 1000.0)
        conn.row_factory = sqlite3.Row
        conn.execute(f"PRAGMA busy_timeout={int(SQLITE_BUSY_TIMEOUT_MS)};")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def _init_db(self) -> None:
        conn = self._connect()
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.executescript(_SCHEMA_SQL)
            conn.commit()
        finally:
            conn.close()

    def save_summary(self, summary: AnalysisSummary) -> None:
        """Persist a redacted AnalysisSummary and its anomalies into SQLite."""
        redactor = Redactor()
        safe_dict: Dict[str, Any] = redactor.redact_obj(summary.to_dict())

        conn = self._connect()
        try:
            conn.execute(
                """
                INSERT OR REPLACE INTO analysis_runs (
                    run_id, created_at, input_files_json, total_lines,
                    parsed_lines, skipped_lines, anomaly_count,
                    p95_latency_ms, summary_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    safe_dict["run_id"],
                    safe_dict["created_at"],
                    json.dumps(safe_dict["input_files"], ensure_ascii=False),
                    int(safe_dict["total_lines"]),
                    int(safe_dict["parsed_lines"]),
                    int(safe_dict["skipped_lines"]),
                    len(safe_dict["anomalies"]),
                    float(safe_dict["latency_stats"].get("p95_ms", 0.0)),
                    json.dumps(safe_dict, ensure_ascii=False),
                ),
            )
            conn.execute("DELETE FROM anomalies WHERE run_id = ?", (safe_dict["run_id"],))
            for anomaly in safe_dict["anomalies"]:
                conn.execute(
                    """
                    INSERT INTO anomalies (
                        run_id, kind, severity, title, description,
                        start_time, end_time, event_count, metric_value, evidence_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        safe_dict["run_id"],
                        anomaly["kind"],
                        anomaly["severity"],
                        anomaly["title"],
                        anomaly["description"],
                        anomaly.get("start_time"),
                        anomaly.get("end_time"),
                        int(anomaly["count"]),
                        float(anomaly["metric_value"]),
                        json.dumps(anomaly.get("evidence", []), ensure_ascii=False),
                    ),
                )
            conn.commit()
        finally:
            conn.close()

    def get_run(self, run_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve a full persisted run summary by run_id."""
        if not isinstance(run_id, str) or not run_id.strip():
            return None
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT summary_json FROM analysis_runs WHERE run_id = ?",
                (run_id,),
            ).fetchone()
            if row is None:
                return None
            return json.loads(row["summary_json"])
        finally:
            conn.close()

    def list_runs(self, limit: int = 20) -> List[Dict[str, Any]]:
        """List recent analysis runs ordered newest-first."""
        if isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0:
            raise ValueError("limit must be a positive integer")
        bounded_limit = min(int(limit), 1000)
        conn = self._connect()
        try:
            rows = conn.execute(
                """
                SELECT run_id, created_at, total_lines, parsed_lines,
                       skipped_lines, anomaly_count, p95_latency_ms
                FROM analysis_runs
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (bounded_limit,),
            ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()
