"""Playwright Chromium visual/DOM verification for the Obsidian Dark HTML report."""

from __future__ import annotations

from pathlib import Path

import pytest

playwright_sync = pytest.importorskip("playwright.sync_api")
sync_playwright = playwright_sync.sync_playwright

from logpulse.analyzer import AnalyzerConfig, analyze_paths
from logpulse.reporter import export_bundle


def test_report_html_obsidian_ui_xss_and_privacy_in_chromium(tmp_path: Path) -> None:
    nginx_log = tmp_path / "nginx.log"
    nginx_log.write_text(
        '198.51.100.42 - - [05/Dec/2026:03:10:01 +0000] "GET /login?next=<script>window.__xss=1;alert(1)</script> HTTP/1.1" 504 512 "-" "curl/8.0" duration_ms=2450\n'
        '2001:4860:4860::8888 - - [05/Dec/2026:03:10:02 +0000] "POST /api/v1/' + ("a" * 200) + ' HTTP/1.1" 500 256 "-" "curl/8.0" duration_ms=1900\n'
        '::ffff:8.8.8.8 - - [05/Dec/2026:03:10:03 +0000] "POST /auth HTTP/1.1" 401 128 "-" "curl/8.0"\n'
        '10.0.0.5 - - [05/Dec/2026:03:10:04 +0000] "GET /health HTTP/1.1" 200 64 "-" "kube-probe/1.29"\n'
        '::1 - - [05/Dec/2026:03:10:05 +0000] "GET /metrics HTTP/1.1" 502 128 "-" "Prometheus" duration_ms=1300\n',
        encoding="utf-8",
    )

    syslog_file = tmp_path / "syslog.log"
    syslog_file.write_text(
        "2026-12-05T03:10:10Z edge-01 sshd[101]: Failed password for invalid user admin from host:2001:4860:4860::8888 port 51001 ssh2\n"
        "2026-12-05T03:10:11Z edge-01 sshd[102]: Failed password for root from ::ffff:8.8.8.8 port 51002 ssh2\n"
        "2026-12-05T03:10:12Z edge-01 sshd[103]: Failed password for admin from 203.0.113.77 port 51003 ssh2\n"
        "2026-12-05T03:10:13Z edge-01 app[200]: ERROR namespace::Class ollama::llama <svg onload=\"window.__xss=2\"> internal=10.0.0.5 link=fe80::1 ula=fc00::1\n",
        encoding="utf-8",
    )

    win_csv = tmp_path / "windows.csv"
    win_csv.write_text(
        "TimeCreated,EventID,Level,Source,Message\n"
        '2026-12-05T03:10:14Z,4625,Error,Microsoft-Windows-Security-Auditing,"An account failed to log on from 203.0.113.77 <b onmouseover=\'window.__xss=4\'>xss</b>"\n',
        encoding="utf-8",
    )

    jsonl_file = tmp_path / "app.jsonl"
    jsonl_file.write_text(
        '{"timestamp":"2026-12-05T03:10:15Z","level":"CRITICAL","service":"auth-api","message":"<img src=x onerror=\\"window.__xss=3\\"> token=Bearer SecretBearerXYZ999 api_key=sk-proj-testkey1234567890abcdef url=https://alice:TopSecretPass99!@[2001:4860:4860::8888]:8443/v1 password=\\"SuperSecretPw!\\" jwt=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjMifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c","latency_ms":3100}\n'
        '{"timestamp":"2026-12-05T03:10:16Z","level":"ERROR","service":"auth-api","message":"Upstream route 2001:4860:4860::8888->fe80::1 from 45.33.32.156","latency_ms":1800}\n',
        encoding="utf-8",
    )

    cfg = AnalyzerConfig(
        burst_window_seconds=60,
        burst_threshold=3,
        auth_window_seconds=60,
        auth_threshold=3,
        latency_threshold_ms=1000.0,
    )
    summary = analyze_paths([nginx_log, syslog_file, win_csv, jsonl_file], config=cfg)
    paths = export_bundle(summary, out_dir=tmp_path / "out")
    report_url = paths["html"].resolve().as_uri()

    console_errors = []
    page_errors = []

    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        try:
            page = browser.new_page(viewport={"width": 1280, "height": 800})
            page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
            page.on("pageerror", lambda err: page_errors.append(str(err)))

            page.goto(report_url, wait_until="load")

            assert console_errors == []
            assert page_errors == []

            # Dark Obsidian & Gold palette checks
            body_styles = page.evaluate(
                """() => {
                    const cs = getComputedStyle(document.body);
                    const card = document.querySelector('.card');
                    const cardCs = card ? getComputedStyle(card) : null;
                    const brand = document.querySelector('.brand');
                    const brandCs = brand ? getComputedStyle(brand) : null;
                    return {
                        bg: cs.backgroundColor,
                        color: cs.color,
                        cardBg: cardCs ? cardCs.backgroundColor : null,
                        brandColor: brandCs ? brandCs.color : null,
                    };
                }"""
            )
            assert body_styles["bg"] == "rgb(15, 23, 42)"  # #0f172a
            assert body_styles["color"] == "rgb(226, 232, 240)"  # #e2e8f0
            assert body_styles["cardBg"] == "rgb(30, 41, 59)"  # #1e293b
            assert body_styles["brandColor"] == "rgb(212, 175, 55)"  # #d4af37

            # Zero horizontal overflow at desktop and mobile viewports
            for width, height in ((1280, 800), (390, 844)):
                page.set_viewport_size({"width": width, "height": height})
                overflow = page.evaluate(
                    "() => ({ scrollWidth: document.documentElement.scrollWidth, innerWidth: window.innerWidth })"
                )
                assert overflow["scrollWidth"] <= overflow["innerWidth"], (
                    f"Horizontal overflow at {width}x{height}: {overflow}"
                )

            # XSS payload rendered strictly as literal text, never executed or parsed into DOM nodes
            assert page.evaluate("() => Boolean(window.__xss)") is False
            assert page.locator("script").count() == 0
            assert page.locator("img").count() == 0
            assert page.locator("svg").count() == 0
            assert page.locator("b").count() == 0
            assert page.locator("[onload], [onerror], [onmouseover]").count() == 0

            dom_text = page.locator("body").inner_text()
            raw_dom_html = page.content()

            assert "<script>window.__xss=1;alert(1)</script>" in dom_text
            assert '<svg onload="window.__xss=2">' in dom_text
            assert '<img src=x onerror="window.__xss=3">' in dom_text
            assert "<b onmouseover='window.__xss=4'>xss</b>" in dom_text
            assert "Privacy Guard Active: Secrets, authentication tokens" in dom_text

            # Zero secrets or public IPv4/IPv6 addresses in rendered DOM text or HTML
            for forbidden in (
                "198.51.100.42",
                "203.0.113.77",
                "45.33.32.156",
                "8.8.8.8",
                "2001:4860:4860::8888",
                "::ffff:8.8.8.8",
                "SecretBearerXYZ999",
                "sk-proj-testkey1234567890abcdef",
                "TopSecretPass99!",
                "SuperSecretPw!",
                "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
                "alice",
            ):
                assert forbidden not in dom_text
                assert forbidden not in raw_dom_html

            assert "[REDACTED-IP]" in dom_text
            assert "[REDACTED-SECRET]" in dom_text
            assert "[REDACTED-TOKEN]" in dom_text
            assert "[REDACTED-CREDENTIAL]" in dom_text

            # Private IPv4/IPv6 and non-IP :: strings preserved
            assert "10.0.0.5" in dom_text
            assert "::1" in dom_text
            assert "fe80::1" in dom_text
            assert "fc00::1" in dom_text
            assert "namespace::Class" in dom_text
            assert "ollama::llama" in dom_text
            assert "OBSERVED FACTS" in dom_text
            assert "HEURISTIC ALERTS" in dom_text
            assert "Unique IPs (HLL):" in dom_text
            assert "prefers-reduced-motion: reduce" in raw_dom_html
            assert "font-variant-numeric: tabular-nums" in raw_dom_html
        finally:
            browser.close()
