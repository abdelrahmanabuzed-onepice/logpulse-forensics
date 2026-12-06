# AI-Ready Root-Cause Forensic Bundle (`$run_id`)

> **Privacy Notice:** All passwords, authentication tokens, API keys, URL userinfo (`scheme://user:pass@host`), and non-private/public IPv4/IPv6 addresses have been scrubbed prior to bundle generation (`[REDACTED-IP]`, `[REDACTED-SECRET]`, `[REDACTED-TOKEN]`, `[REDACTED-CREDENTIAL]`).

## 1. Incident Telemetry Overview
- **Run ID:** `$run_id`
- **Generated (UTC):** `$created_at`
- **Input Files:** `$input_files`
- **Total Lines:** `$total_lines` (Parsed: `$parsed_lines`, Skipped: `$skipped_lines`)
- **Estimated Unique Client IPs (HLL O(1) Sketch):** `$estimated_unique_ips`
- **Format Breakdown:** `$format_breakdown`
- **Severity Breakdown:** `$severity_breakdown`
- **Latency Stats:** count=`$lat_count`, min=`$lat_min_ms ms`, avg=`$lat_avg_ms ms`, p95=`$lat_p95_ms ms`, max=`$lat_max_ms ms`, outliers=`$lat_outliers`
- **Privacy Redactions:** public IPs=`$ip_redactions`, secrets=`$secret_redactions`, tokens=`$token_redactions`, URL credentials=`$userinfo_redactions`

## 2. Detected Anomalies
$anomalies_section

## 3. Top Error Signatures
$top_errors_section

## 4. Redacted Evidence Timeline Sample
$timeline_section

## 5. Prompt for Root-Cause Triage LLM
Analyze the telemetry, anomalies, and redacted evidence above and provide:
1. **Primary Root Cause Hypothesis** (linking error bursts, auth spikes, and latency outliers across log sources).
2. **Blast Radius & Affected Components** (services, endpoints, EventIDs).
3. **Immediate Containment & Remediation Steps** (ranked by urgency).
4. **Follow-up Forensic Queries** to confirm whether the auth spikes and error bursts share a common trigger.
