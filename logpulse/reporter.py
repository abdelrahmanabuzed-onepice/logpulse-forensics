"""HTML forensic report, AI-ready Markdown bundle, and JSON summary exporters."""

from __future__ import annotations

import html
import json
from pathlib import Path
import re
from string import Template
from typing import Any, Dict, List

from .config import APP_NAME, APP_VERSION, TEMPLATES_DIR
from .models import AnalysisSummary
from .redactor import Redactor, read_safe_text_file


def _load_template(name: str, templates_dir: Path = TEMPLATES_DIR) -> Template:
    path = templates_dir / name
    return Template(read_safe_text_file(path, max_bytes=2 * 1024 * 1024))


def _render_kv_rows(mapping: Dict[str, Any], empty_label: str = "None") -> str:
    if not mapping:
        return f'<tr><td colspan="2" class="muted">{html.escape(empty_label)}</td></tr>'
    rows = []
    for k, v in mapping.items():
        rows.append(f"<tr><td>{html.escape(str(k))}</td><td>{html.escape(str(v))}</td></tr>")
    return "\n".join(rows)


def _safe_float(val: object, default: float = 0.0) -> float:
    if val is None or isinstance(val, bool):
        return default
    try:
        num = float(val)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return default
    return num if (num == num and abs(num) != float("inf")) else default


def _safe_int(val: object, default: int = 0) -> int:
    if val is None or isinstance(val, bool):
        return default
    try:
        return int(float(val)) if isinstance(val, str) and "." in val else int(val)  # type: ignore[arg-type,call-overload]
    except (TypeError, ValueError, OverflowError):
        return default


def _md_inline(value: object) -> str:
    """Flatten newlines and replace backticks so inline Markdown code spans cannot break out."""
    text = re.sub(r"[\r\n]+", " ", str(value if value is not None else ""))
    return text.replace("`", "'")


def render_html_report(summary: AnalysisSummary, templates_dir: Path = TEMPLATES_DIR) -> str:
    """Render the Dark Obsidian & Gold HTML forensic report from template."""
    guard = Redactor()
    safe: Dict[str, Any] = guard.redact_obj(summary.to_dict())
    tmpl = _load_template("report.html", templates_dir=templates_dir)

    anomalies: List[Dict[str, Any]] = safe["anomalies"]
    if anomalies:
        blocks = []
        for anom in anomalies:
            sev = str(anom.get("severity", "MEDIUM"))
            ev_lines = "\n".join(str(line) for line in anom.get("evidence", []))
            blocks.append(
                f'<div class="anomaly sev-{html.escape(sev)}">'
                f'  <div class="anomaly-header">'
                f'    <span class="anomaly-title">{html.escape(str(anom["title"]))}</span>'
                f'    <span class="badge badge-{html.escape(sev)} badge-heuristic">HEURISTIC &bull; {html.escape(sev)} &bull; {html.escape(str(anom["kind"]))}</span>'
                f'  </div>'
                f'  <p class="muted">{html.escape(str(anom["description"]))}</p>'
                f'  <pre>{html.escape(ev_lines)}</pre>'
                f'</div>'
            )
        anomalies_html = "\n".join(blocks)
    else:
        anomalies_html = '<p class="muted">No anomalies triggered under current thresholds.</p>'

    top_errors: List[Dict[str, Any]] = safe["top_errors"]
    if top_errors:
        top_errors_rows = "\n".join(
            f'<tr><td>{html.escape(str(item["count"]))}</td><td><code>{html.escape(str(item["signature"]))}</code></td></tr>'
            for item in top_errors
        )
    else:
        top_errors_rows = '<tr><td colspan="2" class="muted">No error events observed.</td></tr>'

    timeline: List[Dict[str, Any]] = safe["sample_timeline"]
    if timeline:
        timeline_rows = "\n".join(
            "<tr>"
            f'<td><code>{html.escape(str(item.get("timestamp", "")))}</code></td>'
            f'<td>{html.escape(str(item.get("format", "")))}</td>'
            f'<td>{html.escape(str(item.get("severity", "")))}</td>'
            f'<td>{html.escape(str(item.get("source", "")))}</td>'
            f'<td><code>{html.escape(str(item.get("message", "")))}</code></td>'
            "</tr>"
            for item in timeline
        )
    else:
        timeline_rows = '<tr><td colspan="5" class="muted">No critical/warning timeline samples recorded.</td></tr>'

    red_stats = safe["redaction_stats"]
    ip_red = _safe_int(red_stats.get("ip_redactions", 0))
    sec_tok_red = (
        _safe_int(red_stats.get("secret_redactions", 0))
        + _safe_int(red_stats.get("token_redactions", 0))
        + _safe_int(red_stats.get("userinfo_redactions", 0))
    )
    lat = safe["latency_stats"]

    rendered = tmpl.safe_substitute(
        run_id=html.escape(str(safe["run_id"])),
        created_at=html.escape(str(safe["created_at"])),
        total_lines=html.escape(str(safe["total_lines"])),
        parsed_lines=html.escape(str(safe["parsed_lines"])),
        skipped_lines=html.escape(str(safe["skipped_lines"])),
        anomaly_count=html.escape(str(len(anomalies))),
        p95_ms=html.escape(f'{_safe_float(lat.get("p95_ms", 0.0)):.1f}'),
        max_ms=html.escape(f'{_safe_float(lat.get("max_ms", 0.0)):.1f}'),
        outlier_count=html.escape(str(_safe_int(lat.get("outlier_count", 0)))),
        total_redactions=html.escape(str(ip_red + sec_tok_red)),
        estimated_unique_ips=html.escape(str(_safe_int(safe.get("estimated_unique_ips", 0)))),
        ip_redactions=html.escape(str(ip_red)),
        secret_token_redactions=html.escape(str(sec_tok_red)),
        anomalies_html=anomalies_html,
        formats_rows=_render_kv_rows(safe["format_counts"], "No parsed formats"),
        severities_rows=_render_kv_rows(safe["severity_counts"], "No severities"),
        top_errors_rows=top_errors_rows,
        timeline_rows=timeline_rows,
        app_name=html.escape(APP_NAME),
        app_version=html.escape(APP_VERSION),
        input_files_text=html.escape(", ".join(safe["input_files"])),
    )
    return guard.redact(rendered)


def render_prompt_bundle(summary: AnalysisSummary, templates_dir: Path = TEMPLATES_DIR) -> str:
    """Render the AI-ready root-cause diagnostic Markdown prompt bundle."""
    guard = Redactor()
    safe: Dict[str, Any] = guard.redact_obj(summary.to_dict())
    tmpl = _load_template("prompt_bundle.md", templates_dir=templates_dir)

    anomalies: List[Dict[str, Any]] = safe["anomalies"]
    if anomalies:
        anom_parts = []
        for idx, anom in enumerate(anomalies, start=1):
            ev_lines = "\n".join(f"  - `{_md_inline(line)}`" for line in anom.get("evidence", []))
            anom_parts.append(
                f"### 2.{idx} [{_md_inline(anom['severity'])}] {_md_inline(anom['title'])}\n"
                f"- **Kind:** `{_md_inline(anom['kind'])}`\n"
                f"- **Window:** `{_md_inline(anom.get('start_time'))}` -> `{_md_inline(anom.get('end_time'))}`\n"
                f"- **Summary:** {_md_inline(anom['description'])}\n"
                f"- **Evidence:**\n{ev_lines}"
            )
        anomalies_section = "\n\n".join(anom_parts)
    else:
        anomalies_section = "_No anomalies triggered under current detection thresholds._"

    top_errors: List[Dict[str, Any]] = safe["top_errors"]
    if top_errors:
        top_errors_section = "\n".join(
            f"- `({item['count']}x)` `{_md_inline(item['signature'])}`" for item in top_errors
        )
    else:
        top_errors_section = "_No error events observed._"

    timeline: List[Dict[str, Any]] = safe["sample_timeline"]
    if timeline:
        timeline_section = "\n".join(
            f"- `[{_md_inline(item.get('timestamp', ''))}]` **{_md_inline(item.get('severity', ''))}** "
            f"({_md_inline(item.get('format', ''))}/{_md_inline(item.get('source', ''))}): `{_md_inline(item.get('message', ''))}`"
            for item in timeline
        )
    else:
        timeline_section = "_No high-signal timeline events captured._"

    lat = safe["latency_stats"]
    red = safe["redaction_stats"]

    rendered = tmpl.safe_substitute(
        run_id=_md_inline(str(safe["run_id"])),
        created_at=_md_inline(str(safe["created_at"])),
        input_files=", ".join(_md_inline(str(f)) for f in safe["input_files"]),
        total_lines=safe["total_lines"],
        parsed_lines=safe["parsed_lines"],
        skipped_lines=safe["skipped_lines"],
        format_breakdown=json.dumps(safe["format_counts"], ensure_ascii=False),
        severity_breakdown=json.dumps(safe["severity_counts"], ensure_ascii=False),
        lat_count=_safe_int(lat.get("count", 0)),
        lat_min_ms=f'{_safe_float(lat.get("min_ms", 0.0)):.2f}',
        lat_avg_ms=f'{_safe_float(lat.get("avg_ms", 0.0)):.2f}',
        lat_p95_ms=f'{_safe_float(lat.get("p95_ms", 0.0)):.2f}',
        lat_max_ms=f'{_safe_float(lat.get("max_ms", 0.0)):.2f}',
        lat_outliers=_safe_int(lat.get("outlier_count", 0)),
        estimated_unique_ips=_safe_int(safe.get("estimated_unique_ips", 0)),
        ip_redactions=_safe_int(red.get("ip_redactions", 0)),
        secret_redactions=_safe_int(red.get("secret_redactions", 0)),
        token_redactions=_safe_int(red.get("token_redactions", 0)),
        userinfo_redactions=_safe_int(red.get("userinfo_redactions", 0)),
        anomalies_section=anomalies_section,
        top_errors_section=top_errors_section,
        timeline_section=timeline_section,
    )
    return guard.redact(rendered)


def export_bundle(
    summary: AnalysisSummary,
    out_dir: Path,
    templates_dir: Path = TEMPLATES_DIR,
) -> Dict[str, Path]:
    """Write HTML report, AI-ready Markdown prompt bundle, and JSON summary to out_dir."""
    from .redactor import (
        atomic_write_text,
        has_control_chars,
        has_symlink_or_reparse_ancestor,
        is_symlink_or_reparse,
    )

    raw_out = str(out_dir)
    if not raw_out.strip() or has_control_chars(raw_out):
        raise ValueError("Invalid out_dir (empty or contains control characters)")
    out_path = Path(out_dir)
    if is_symlink_or_reparse(out_path) or has_symlink_or_reparse_ancestor(out_path):
        raise ValueError(f"Unsafe symlink/reparse output directory refused: {out_path}")
    out_path.mkdir(parents=True, exist_ok=True)
    if is_symlink_or_reparse(out_path) or has_symlink_or_reparse_ancestor(out_path):
        raise ValueError(f"Unsafe symlink/reparse output directory refused: {out_path}")

    guard = Redactor()
    safe_dict = guard.redact_obj(summary.to_dict())

    json_file = atomic_write_text(
        out_path / "summary.json",
        json.dumps(safe_dict, indent=2, ensure_ascii=False),
    )

    html_content = render_html_report(summary, templates_dir=templates_dir)
    html_file = atomic_write_text(out_path / "report.html", html_content)

    md_content = render_prompt_bundle(summary, templates_dir=templates_dir)
    md_file = atomic_write_text(out_path / "ai_prompt_bundle.md", md_content)

    sarif_obj = render_sarif_report(summary)
    sarif_file = atomic_write_text(
        out_path / "triage.sarif.json",
        json.dumps(sarif_obj, indent=2, ensure_ascii=False),
    )

    return {
        "json": json_file,
        "html": html_file,
        "markdown": md_file,
        "sarif": sarif_file,
    }


def render_sarif_report(summary: AnalysisSummary) -> Dict[str, Any]:
    """Render detected forensic anomalies as a redacted SARIF v2.1.0 document."""
    guard = Redactor()
    safe: Dict[str, Any] = guard.redact_obj(summary.to_dict())
    sev_map = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}

    rules: List[Dict[str, Any]] = []
    seen_rules: set[str] = set()
    results: List[Dict[str, Any]] = []
    default_uri = str((safe.get("input_files") or ["logs/input.log"])[0])

    for anom in safe.get("anomalies") or []:
        rule_id = str(anom.get("kind") or "logpulse_anomaly")
        title = str(anom.get("title") or rule_id)
        desc = str(anom.get("description") or title)
        sev = str(anom.get("severity") or "MEDIUM").upper()
        level = sev_map.get(sev, "warning")

        if rule_id not in seen_rules:
            seen_rules.add(rule_id)
            rules.append(
                {
                    "id": rule_id,
                    "name": title,
                    "shortDescription": {"text": title},
                    "fullDescription": {"text": desc},
                    "defaultConfiguration": {"level": level},
                }
            )

        ev = " | ".join(re.sub(r"[\r\n]+", " ", str(x)) for x in (anom.get("evidence") or [])[:3])
        clean_title = re.sub(r"[\r\n]+", " ", title)
        clean_desc = re.sub(r"[\r\n]+", " ", desc)
        msg_text = f"{clean_title}: {clean_desc}" + (f" [Evidence: {ev}]" if ev else "")
        results.append(
            {
                "ruleId": rule_id,
                "level": level,
                "message": {"text": guard.redact(msg_text)},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": guard.redact(default_uri).replace("\\", "/")},
                        }
                    }
                ],
                "properties": {
                    "severity": sev,
                    "window_start": anom.get("start_time"),
                    "window_end": anom.get("end_time"),
                },
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": APP_NAME,
                        "version": APP_VERSION,
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
