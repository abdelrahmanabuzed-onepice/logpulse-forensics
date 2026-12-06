# logpulse-forensics

[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776ab)](https://www.python.org/)
[![Zero Dependencies](https://img.shields.io/badge/Runtime-Stdlib_First-34d399)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

A dark **Obsidian & Gold** (`#0f172a` / `#1e293b` / `#d4af37` / `#e2e8f0`) system and server log analyzer & AI-ready diagnostic bundler inspired by `PCMan`'s Log Scanner and `windows-forensics-toolkit`.

Zero external runtime dependencies — pure Python 3.9+ standard library core with streaming parsers, SQLite WAL persistence, and decoupled HTML/Markdown templates.

## Key Capabilities

- **Multi-Format Streaming Parsers**
  - **Nginx & Apache** access logs (Common/Combined + `rt=` / `request_time` / `duration_ms` latencies) and error logs
  - **Syslog / Linux `journalctl`** (BSD RFC 3164 and ISO-8601 / RFC 5424 lines)
  - **Windows Event Log** CSV exports (`TimeCreated`, `EventID`, `Level`, `Source`, `Message`) and structured text exports
  - **Structured JSONL** application logs
- **Anomaly & Triage Engine**
  - **Sliding-Window Error Burst Detector** (`ERROR` / `CRITICAL` / HTTP `5xx` clusters)
  - **Failed Authentication / Brute-Force Spike Detector** (HTTP `401`/`403`, SSH `Failed password` / `Invalid user`, Windows `EventID 4625` / `4771`, and auth failure signatures)
  - **Slow-Request Latency Outlier Detector** (`p95` and configurable `> threshold ms` outliers)
- **Strict Privacy & Secret Scrubbing**
  - Automatically redacts passwords, bearer tokens, JWTs, API keys (`sk-...`, `ghp_...`, `AKIA...`, etc.), and URL userinfo (`scheme://user:pass@host`)
  - Automatically redacts all non-private/public IPv4 and IPv6 addresses (including IPv4-mapped `::ffff:a.b.c.d`, bracketed, and host-prefixed IPv6) as `[REDACTED-IP]` while preserving private/loopback/link-local addresses (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `127.0.0.0/8`, `169.254.0.0/16`, `::1`, `fe80::/10`, `fc00::/7`)
- **Forensic Outputs & Persistence**
  - `report.html` — Dark Obsidian & Gold forensic HTML report
  - `ai_prompt_bundle.md` — AI-ready root-cause prompt bundle safe to paste into any LLM
  - `summary.json` — Machine-readable redacted telemetry summary
  - `logpulse.db` — SQLite WAL summary store (`busy_timeout=5000`, parameterized queries)

## Quick Start

```bash
# Analyze one or more log files (auto-detects formats)
python -m logpulse analyze /var/log/nginx/access.log /var/log/auth.log --out-dir logpulse_out

# Customize detection thresholds
python -m logpulse analyze app.jsonl win_events.csv \
  --burst-window 60 --burst-threshold 5 \
  --auth-window 120 --auth-threshold 5 \
  --latency-ms 1000 \
  --out-dir forensic_bundle

# View persisted runs from SQLite WAL store
python -m logpulse history --db logpulse_out/logpulse.db --limit 10
```

## Development & Tests

```bash
pip install -r requirements.txt
pytest -v
```

## Author

**Abdelrahman Abouzed**
- GitHub Profile: [Abdelrahman Abouzed (`@abdelrahmanabuzed-onepice`)](https://github.com/abdelrahmanabuzed-onepice)
- Engineering Portfolio: [LogPulse Forensics Overview](https://abdelrahmanabuzed-onepice.github.io/#logpulse-forensics)
- Related Tools: [Windows Forensics Toolkit](https://github.com/abdelrahmanabuzed-onepice/windows-forensics-toolkit) • [Sysadmin Telemetry Toolkit](https://github.com/abdelrahmanabuzed-onepice/sysadmin-telemetry-toolkit)
- LinkedIn: [Abdelrahman Abouzed on LinkedIn](https://www.linkedin.com/in/abdelrahman-abouzed/)

**بالعربية:** محلل سجلات السيرفرات ونظام ويندوز بدون تبعيات خارجية لكشف هجمات القوة الغاشمة وحقن الأوامر مع حجب العناوين العامة والأسرار تلقائياً.

## License

MIT — see [LICENSE](LICENSE).
