"""Central configuration and palette constants for logpulse-forensics."""

from __future__ import annotations

from pathlib import Path

APP_NAME = "logpulse-forensics"
APP_VERSION = "0.1.0"

# Dark Obsidian & Gold visual identity
THEME_BG = "#0f172a"
THEME_SURFACE = "#1e293b"
THEME_ACCENT = "#d4af37"
THEME_TEXT = "#e2e8f0"
THEME_MUTED = "#94a3b8"
THEME_DANGER = "#f87171"
THEME_WARN = "#fbbf24"
THEME_OK = "#34d399"

# Anomaly detection defaults
DEFAULT_BURST_WINDOW_SECONDS = 60
DEFAULT_BURST_THRESHOLD = 5
DEFAULT_AUTH_WINDOW_SECONDS = 120
DEFAULT_AUTH_THRESHOLD = 5
DEFAULT_LATENCY_THRESHOLD_MS = 1000.0
DEFAULT_LATENCY_PERCENTILE = 95.0

# SQLite WAL settings
SQLITE_BUSY_TIMEOUT_MS = 5000

# Reporting limits
MAX_EVIDENCE_PER_ANOMALY = 10
MAX_TOP_ERRORS = 15
MAX_TIMELINE_SAMPLES = 25

# Paths
PACKAGE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = PACKAGE_DIR.parent
TEMPLATES_DIR = PROJECT_ROOT / "templates"
