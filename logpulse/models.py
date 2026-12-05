"""Typed data models for parsed log entries, anomalies, and forensic summaries."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional


class LogFormat(str, Enum):
    NGINX_ACCESS = "nginx_access"
    NGINX_ERROR = "nginx_error"
    APACHE_ERROR = "apache_error"
    SYSLOG = "syslog"
    WINDOWS_EVENT = "windows_event"
    JSONL = "jsonl"
    UNKNOWN = "unknown"


class Severity(str, Enum):
    DEBUG = "DEBUG"
    INFO = "INFO"
    WARNING = "WARNING"
    ERROR = "ERROR"
    CRITICAL = "CRITICAL"


@dataclass
class LogEntry:
    timestamp: Optional[datetime]
    raw_timestamp: str
    source_file: str
    line_number: int
    log_format: LogFormat
    severity: Severity
    source: str
    message: str
    client_ip: Optional[str] = None
    status_code: Optional[int] = None
    latency_ms: Optional[float] = None
    event_id: Optional[int] = None
    method: Optional[str] = None
    path: Optional[str] = None
    raw_line: str = ""
    extra: Dict[str, Any] = field(default_factory=dict)


@dataclass
class Anomaly:
    kind: str
    severity: str
    title: str
    description: str
    start_time: Optional[str]
    end_time: Optional[str]
    count: int
    metric_value: float
    evidence: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "kind": self.kind,
            "severity": self.severity,
            "title": self.title,
            "description": self.description,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "count": self.count,
            "metric_value": self.metric_value,
            "evidence": list(self.evidence),
        }


@dataclass
class AnalysisSummary:
    run_id: str
    created_at: str
    input_files: List[str]
    total_lines: int
    parsed_lines: int
    skipped_lines: int
    format_counts: Dict[str, int]
    severity_counts: Dict[str, int]
    redaction_stats: Dict[str, int]
    anomalies: List[Anomaly]
    latency_stats: Dict[str, float]
    top_errors: List[Dict[str, Any]]
    sample_timeline: List[Dict[str, Any]]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "run_id": self.run_id,
            "created_at": self.created_at,
            "input_files": list(self.input_files),
            "total_lines": self.total_lines,
            "parsed_lines": self.parsed_lines,
            "skipped_lines": self.skipped_lines,
            "format_counts": dict(self.format_counts),
            "severity_counts": dict(self.severity_counts),
            "redaction_stats": dict(self.redaction_stats),
            "anomalies": [a.to_dict() for a in self.anomalies],
            "latency_stats": dict(self.latency_stats),
            "top_errors": list(self.top_errors),
            "sample_timeline": list(self.sample_timeline),
        }
