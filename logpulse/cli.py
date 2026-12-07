"""CLI entrypoint for logpulse-forensics (`python -m logpulse`)."""

from __future__ import annotations

import argparse
import json
import math
import os
from pathlib import Path
import sys
from typing import Iterable, List, Optional, Tuple

from .analyzer import AnalyzerConfig, analyze_paths
from .config import (
    APP_NAME,
    APP_VERSION,
    DEFAULT_AUTH_THRESHOLD,
    DEFAULT_AUTH_WINDOW_SECONDS,
    DEFAULT_BURST_THRESHOLD,
    DEFAULT_BURST_WINDOW_SECONDS,
    DEFAULT_LATENCY_THRESHOLD_MS,
)
from .reporter import export_bundle
from .redactor import Redactor
from .storage import SummaryStore

DEFAULT_LOG_EXTENSIONS: Tuple[str, ...] = (".log", ".txt", ".jsonl", ".ndjson", ".csv")


def _parse_extensions(raw: str) -> Tuple[str, ...]:
    exts: List[str] = []
    for part in raw.split(","):
        cleaned = part.strip().lower()
        if not cleaned:
            continue
        if not cleaned.startswith("."):
            cleaned = f".{cleaned}"
        exts.append(cleaned)
    return tuple(exts) or DEFAULT_LOG_EXTENSIONS


def _is_symlink_or_reparse(path: Path) -> bool:
    """Return True if path is a symlink or a Windows NTFS reparse point / junction."""
    if path.is_symlink():
        return True
    try:
        attrs = getattr(path.lstat(), "st_file_attributes", 0)
        return bool(attrs & 0x400)
    except OSError:
        return False


def resolve_input_paths(
    raw_paths: Iterable[str],
    *,
    recursive: bool = False,
    extensions: Tuple[str, ...] = DEFAULT_LOG_EXTENSIONS,
) -> List[Path]:
    """Resolve explicit files and directories into a sorted, deduplicated list of log files."""
    resolved: List[Path] = []
    seen: set[Path] = set()

    for raw in raw_paths:
        p = Path(raw)
        if not p.exists():
            raise FileNotFoundError(f"log path not found: {p}")
        if _is_symlink_or_reparse(p):
            continue
        if p.is_file():
            rp = p.resolve()
            if rp not in seen:
                seen.add(rp)
                resolved.append(p)
            continue
        if p.is_dir():
            if recursive:
                for root, dirs, files in os.walk(p, followlinks=False):
                    dirs[:] = sorted(d for d in dirs if not _is_symlink_or_reparse(Path(root) / d))
                    for fname in sorted(files):
                        candidate = Path(root) / fname
                        if _is_symlink_or_reparse(candidate):
                            continue
                        if candidate.suffix.lower() in extensions:
                            rc = candidate.resolve()
                            if rc not in seen:
                                seen.add(rc)
                                resolved.append(candidate)
            else:
                for candidate in sorted(p.iterdir(), key=lambda x: x.name.lower()):
                    if _is_symlink_or_reparse(candidate) or not candidate.is_file():
                        continue
                    if candidate.suffix.lower() in extensions:
                        rc = candidate.resolve()
                        if rc not in seen:
                            seen.add(rc)
                            resolved.append(candidate)
            continue
        raise FileNotFoundError(f"unsupported path type: {p}")

    return resolved


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="logpulse",
        description=f"{APP_NAME} v{APP_VERSION} — System & server log analyzer and AI-ready diagnostic bundler.",
    )
    parser.add_argument("--version", action="version", version=f"{APP_NAME} {APP_VERSION}")
    subparsers = parser.add_subparsers(dest="command")

    analyze_p = subparsers.add_parser("analyze", help="Analyze one or more log files or directories and generate forensic outputs.")
    analyze_p.add_argument("paths", nargs="+", help="Log file or directory paths to scan.")
    analyze_p.add_argument(
        "-r",
        "--recursive",
        action="store_true",
        help="Recursively scan subdirectories when directory paths are provided.",
    )
    analyze_p.add_argument(
        "--extensions",
        default=",".join(DEFAULT_LOG_EXTENSIONS),
        help="Comma-separated file extensions to include when scanning directories (default: .log,.txt,.jsonl,.ndjson,.csv).",
    )
    analyze_p.add_argument(
        "--format",
        default="auto",
        choices=["auto", "nginx", "apache", "syslog", "windows", "jsonl"],
        help="Optional log format hint (default: auto).",
    )
    analyze_p.add_argument(
        "--out-dir",
        default="logpulse_out",
        help="Directory for report.html, ai_prompt_bundle.md, and summary.json (default: logpulse_out).",
    )
    analyze_p.add_argument(
        "--db",
        default=None,
        help="Optional SQLite WAL database path (defaults to <out-dir>/logpulse.db; pass 'none' to disable).",
    )
    analyze_p.add_argument("--burst-window", type=int, default=DEFAULT_BURST_WINDOW_SECONDS, help="Error burst window in seconds.")
    analyze_p.add_argument("--burst-threshold", type=int, default=DEFAULT_BURST_THRESHOLD, help="Error count threshold per burst window.")
    analyze_p.add_argument("--auth-window", type=int, default=DEFAULT_AUTH_WINDOW_SECONDS, help="Auth spike window in seconds.")
    analyze_p.add_argument("--auth-threshold", type=int, default=DEFAULT_AUTH_THRESHOLD, help="Auth failure count threshold per window.")
    analyze_p.add_argument("--probe-window", type=int, default=120, help="Web recon probe window in seconds.")
    analyze_p.add_argument("--probe-threshold", type=int, default=3, help="Web recon probe count threshold per window.")
    analyze_p.add_argument("--latency-ms", type=float, default=DEFAULT_LATENCY_THRESHOLD_MS, help="Slow-request latency threshold in ms.")
    analyze_p.add_argument("--json-stdout", action="store_true", help="Print redacted JSON summary to stdout.")
    analyze_p.add_argument(
        "--fail-on-anomalies",
        action="store_true",
        help="Exit with code 3 after writing forensic reports if one or more anomalies are detected.",
    )

    hist_p = subparsers.add_parser("history", help="List persisted analysis runs from the SQLite WAL store.")
    hist_p.add_argument("--db", default="logpulse_out/logpulse.db", help="Path to SQLite WAL database.")
    hist_p.add_argument("--limit", type=int, default=20, help="Maximum number of runs to display.")
    return parser


def _run_analyze(args: argparse.Namespace) -> int:
    if args.burst_window <= 0 or args.burst_threshold <= 0:
        print("Error: --burst-window and --burst-threshold must be positive integers.", file=sys.stderr)
        return 2
    if args.auth_window <= 0 or args.auth_threshold <= 0:
        print("Error: --auth-window and --auth-threshold must be positive integers.", file=sys.stderr)
        return 2
    if args.probe_window <= 0 or args.probe_threshold <= 0:
        print("Error: --probe-window and --probe-threshold must be positive integers.", file=sys.stderr)
        return 2
    if not math.isfinite(args.latency_ms) or args.latency_ms < 0:
        print("Error: --latency-ms must be a finite non-negative number.", file=sys.stderr)
        return 2

    extensions = _parse_extensions(args.extensions)
    try:
        input_paths = resolve_input_paths(
            args.paths,
            recursive=args.recursive,
            extensions=extensions,
        )
    except FileNotFoundError as exc:
        print(Redactor().redact(f"Error: {exc}"), file=sys.stderr)
        return 2

    if not input_paths:
        print("Error: no matching log files found in the specified path(s).", file=sys.stderr)
        return 2

    cfg = AnalyzerConfig(
        format_hint=args.format,
        burst_window_seconds=args.burst_window,
        burst_threshold=args.burst_threshold,
        auth_window_seconds=args.auth_window,
        auth_threshold=args.auth_threshold,
        probe_window_seconds=args.probe_window,
        probe_threshold=args.probe_threshold,
        latency_threshold_ms=args.latency_ms,
    )
    summary = analyze_paths(input_paths, config=cfg)

    out_dir = Path(args.out_dir)
    outputs = export_bundle(summary, out_dir=out_dir)

    db_arg = args.db
    if db_arg is None:
        db_path: Optional[Path] = out_dir / "logpulse.db"
    elif not str(db_arg).strip():
        print("Error: --db cannot be empty.", file=sys.stderr)
        return 2
    elif str(db_arg).lower() == "none":
        db_path = None
    else:
        db_path = Path(db_arg)

    if db_path is not None:
        store = SummaryStore(db_path)
        store.save_summary(summary)

    if args.json_stdout:
        safe_payload = Redactor().redact_obj(summary.to_dict())
        print(json.dumps(safe_payload, indent=2, ensure_ascii=False))
    else:
        print(f"[{APP_NAME}] Run {summary.run_id} completed")
        print(f"  Lines: total={summary.total_lines}, parsed={summary.parsed_lines}, skipped={summary.skipped_lines}")
        print(f"  Anomalies: {len(summary.anomalies)}")
        print(f"  HTML Report: {outputs['html']}")
        print(f"  AI Bundle:   {outputs['markdown']}")
        print(f"  JSON:        {outputs['json']}")
        print(f"  SARIF 2.1.0: {outputs['sarif']}")
        if db_path is not None:
            print(f"  SQLite WAL:  {db_path}")
    if args.fail_on_anomalies and summary.anomalies:
        return 3
    return 0


def _run_history(args: argparse.Namespace) -> int:
    if args.limit <= 0:
        print("Error: --limit must be a positive integer.", file=sys.stderr)
        return 2
    db_path = Path(args.db)
    if not db_path.exists():
        print(Redactor().redact(f"Error: database not found: {db_path}"), file=sys.stderr)
        return 2
    store = SummaryStore(db_path)
    runs = store.list_runs(limit=args.limit)
    print(json.dumps(runs, indent=2, ensure_ascii=False))
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "analyze":
        return _run_analyze(args)
    if args.command == "history":
        return _run_history(args)
    parser.print_help()
    return 0
