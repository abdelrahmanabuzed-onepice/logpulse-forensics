"""Tests for Dark Obsidian & Gold HTML report, AI-Ready Markdown bundle, and JSON export."""

from __future__ import annotations

from pathlib import Path

from logpulse.analyzer import analyze_paths
from logpulse.reporter import export_bundle

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def test_export_bundle_html_markdown_json_and_xss_safety(tmp_path: Path) -> None:
    xss_log = tmp_path / "xss_secret.jsonl"
    xss_log.write_text(
        '{"timestamp": "2026-12-05T03:15:00Z", "level": "ERROR", "service": "edge", '
        '"message": "<script>alert(1)</script> failed connecting to https://bob:pw123@8.8.8.8/api", '
        '"latency_ms": 2500}\n',
        encoding="utf-8",
    )

    summary = analyze_paths([FIXTURES / "windows_events.csv", xss_log])
    out_dir = tmp_path / "out"
    paths = export_bundle(summary, out_dir=out_dir)

    html_text = paths["html"].read_text(encoding="utf-8")
    md_text = paths["markdown"].read_text(encoding="utf-8")
    json_text = paths["json"].read_text(encoding="utf-8")

    # Dark Obsidian & Gold palette
    assert "#0f172a" in html_text
    assert "#1e293b" in html_text
    assert "#d4af37" in html_text
    assert "#e2e8f0" in html_text

    # XSS payload must be escaped in HTML
    assert "<script>alert(1)</script>" not in html_text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_text

    # Secrets and public IPs must never appear in any output artifact
    for artifact in (html_text, md_text, json_text):
        assert "pw123" not in artifact
        assert "8.8.8.8" not in artifact
        assert "203.0.113.77" not in artifact
        assert "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk" not in artifact
        assert "[REDACTED-IP]" in artifact

    # AI-ready prompt sections present
    assert "AI-Ready Root-Cause Forensic Bundle" in md_text
    assert "Prompt for Root-Cause Triage LLM" in md_text

    # SARIF v2.1.0 export present and strictly redacted
    sarif_text = paths["sarif"].read_text(encoding="utf-8")
    assert '"version": "2.1.0"' in sarif_text
    assert "pw123" not in sarif_text
    assert "8.8.8.8" not in sarif_text
    assert "[REDACTED-IP]" in sarif_text or '"results": []' in sarif_text


def test_markdown_bundle_sanitizes_backticks_and_newlines(tmp_path: Path) -> None:
    from logpulse.reporter import render_prompt_bundle

    injected_log = tmp_path / "md_inject.jsonl"
    injected_log.write_text(
        '{"timestamp": "2026-12-07T08:00:00Z", "level": "ERROR", "service": "api`srv", '
        '"message": "bad `backtick`\\nheading injection probe"}\n',
        encoding="utf-8",
    )
    summary = analyze_paths([injected_log])
    md = render_prompt_bundle(summary)
    assert "`backtick`" not in md
    assert "api`srv" not in md
    assert "'backtick'" in md

