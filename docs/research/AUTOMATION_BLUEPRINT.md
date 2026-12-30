# WhiteDNS Continuous Automation & Autonomous Operations Blueprint

Actionable automation architecture derived from [ARXIV_CLUSTER_AUTOMATION_OPS.md](ARXIV_CLUSTER_AUTOMATION_OPS.md), [SANS_DNS_DEFENSE.md](SANS_DNS_DEFENSE.md), [NIST_AND_GOV_STANDARDS.md](NIST_AND_GOV_STANDARDS.md), and [MITRE_ATTACK_AND_DETECTION_BLUEPRINT.md](MITRE_ATTACK_AND_DETECTION_BLUEPRINT.md), mapped directly onto WhiteDNS's existing modules (`Monitor`, `QueryControl`, `Store`, `StateMachine`, `FrameworkAudit`, `ThreatFeeds`, `SiemExport`, `ci/scan.sh`, and `.github/workflows/`).

> **Safety Invariant:** Every automated loop enforces authorized scope lists, strict per-resolver rate limiting (`QueryControl`), zero unauthorized AXFR/RFC 2136 `UPDATE` traffic, and epistemic gating (`OBSERVATION → ANOMALY → FINDING → CONFIRMED`, with 3/3 gates required for poison confirmation and `INCONCLUSIVE` on missing passive telemetry).

---

## 1. End-to-End Automation Pipeline

```mermaid
flowchart LR
  SC["Scheduler / Cron / CI"] --> QC["QueryControl (Scope & Rate Limit)"]
  QC --> COLL["Active Collectors (Wire / DoH / ODoH / DNSSEC)"]
  FEEDS["ThreatFeeds (URLhaus / MISP / STIX)"] --> CORR
  COLL --> STORE["Store + SQLite (schema/observations.sql)"]
  STORE --> BASE["Baseline & Drift Engine (DnsMath / StatDetect)"]
  BASE --> CORR["Correlation (ThreatEngine / GraphIntel / PoisonProof)"]
  CORR --> SM["StateMachine + Suppression & Sinkhole Policy"]
  SM --> EXP["Outputs: GRC Workpaper v2 / Zeek / Sigma / STIX 2.1 / RPZ / Prometheus"]
  EXP --> ALERT["Webhook / GitHub PR Gate / Grafana Alerts"]
```

---

## 2. Core Automated Workflows

### A. Continuous Multi-Vantage Audit & Diff Gate (CI / Scheduled)
- **Existing foundation:** `ci/scan.sh`, `.github/workflows/domain-scan.yml`, `whitedns audit --format json --diff last`.
- **Upgrades:**
  1. Emit `whitedns.grc.workpaper.v2` (`source_audit_digest` SHA-256) on every run and persist into `grc_workpapers` (`schema/observations.sql`).
  2. Enforce unified exit codes (`0=ok`, `4=warning`, `2=degraded`, `3=exposed`) matching `posture_from_score()`.
  3. Trigger `diff` alerting only when `status` **regresses** (e.g., `pass → warning` or `warning → fail`) or `source_audit_digest` changes unexpectedly.
  4. Never suppress empty/timeout responses as "clean" — record timeouts as `inconclusive` (aligned with `2511.02559` / differential-testing invariants).

### B. Automated DNSSEC Health & `CD=0`/`CD=1` + EDE Triage Loop
- **Existing foundation:** `DnssecPath`, `FaultReport::run_cd_differential()`.
- **Loop (hourly for critical zones, daily for standard):**
  1. Run `dnssec-path <domain>` + `diagnose_dnssec_path()`.
  2. On any `SERVFAIL` or missing `AD`, automatically execute `run_cd_differential()` (`CD=0` vs `CD=1`) and record RFC 8914 Option 15 `ede_code`/`ede_text`.
  3. Classify automatically:
     - `dnssec_validation_failure` → high-priority operator alert (RRSIG expiry, DS mismatch, rollover break, SHA-1 deprecation per RFC 9905).
     - `upstream_or_network_outage` → infra/reachability alert (do **not** blame DNSSEC!).
  4. Flag `max_udp_response_bytes > 1232` proactively for fragmentation/PQC readiness.

### C. Concept-Drift-Aware Baseline & Anomaly Pipeline
- **Existing foundation:** `StatDetect`, `DnsMath` (`median_value`, `mad_value`, `robust_z_score`, `page_cusum`, `kl_divergence`, `jensen_shannon_divergence`), `baselines` table.
- **Loop:**
  1. Store rolling `(target, vantage_point)` baselines: `nxdomain_ratio`, `median_rtt_ms`, `mad_rtt_ms`, `entropy_p95`, `fqdn_len_p95`, `median_ttl`, `qtype_mix_json`.
  2. Apply **Page's two-sided CUSUM** and **robust MAD z-score** instead of raw mean/stddev (resistant to transient spikes and resolver outliers).
  3. On sustained distribution shift (`js_divergence > 0.15` over ≥ 3 consecutive windows), mark baseline as **drifted** and schedule human-reviewed baseline rotation rather than flooding SOC alerts.
  4. Keep `single_vantage_inconclusive = true` for C2/flood/amplification indicators without passive telemetry.

### D. Automated Threat Feed Sync, Suppression Expiry & Policy Export
- **Existing foundation:** `ThreatFeeds`, `SiemExport`, `suppression_rules` & `authorized_sinkholes` tables, `whitedns.yaml`.
- **Daily cron automation:**
  1. Refresh authorized local feed snapshots (URLhaus / MISP / STIX 2.1) with size/timeout caps and atomic temp-file swap.
  2. Automatically prune or alert on expired entries in `suppression_rules` (`expires_utc < now_utc` — `SiemExport::is_suppressed()` already fails safe and resumes alerting on expiry!).
  3. Export **confirmed-only** indicators (`confirmed_only = true`) to:
     - **STIX 2.1 JSON bundle** (`export_stix21_bundle`) for TAXII / TIP ingestion.
     - **BIND RPZ snippet** (`export_bind_rpz`) for authorized DNS firewall review (human-in-the-loop before production push!).
  4. Stream observations as **Zeek `dns.log` JSON** (`--format zeek-json`) or **Sigma/ECS JSON** (`--format sigma-json`) to SIEM.

### E. Safe Query Rate-Limiting & Differential Fuzzing Regression Gate
- **Existing foundation:** `QueryControl`, `tests/test_wire.cpp`, `tests/test_odoh.cpp`, `tests/test_dns_math.cpp`, `tests/test_research_suite.cpp`, `ctest`.
- **Automation rules:**
  1. Bound active scans per `(domain, resolver)` with token-bucket QPS caps, jitter, and exponential backoff on `SERVFAIL`/`REFUSED`/timeout.
  2. Run `ctest --output-on-failure` on **every PR** across Linux, macOS, and Windows (plus optional nightly ASan/UBSan + fuzz corpus built from `test_wire.cpp` vectors).
  3. Stop weekly Dependabot noise by auditing `.github/dependabot.yml` (keep history documented; disable only when explicitly approved).

---

## 3. Recommended Automation Cadence & SLOs

| Job | Cadence | Command / Hook | Gate / Escalation |
|---|---|---|---|
| Parser, math, ODoH, SIEM unit tests | Every PR & push | `ctest --output-on-failure` | Block merge on any failure |
| Authorized domain posture audit | Daily / PR | `whitedns audit --format json --workpaper out.json` | Exit `3` (exposed) pages; `2` (degraded) opens issue; `4` (warning) logs |
| `CD=0`/`CD=1` + EDE DNSSEC triage | Hourly (critical zones) | `whitedns dnssec-path <zone> diff` | Escalate `dnssec_validation_failure` immediately |
| Baseline drift & DGA lexical screen | Every 6 hours | `stat` / `dga` + `baselines` table | Require 3 consecutive windows before drift alert |
| Suppression expiry & RPZ review | Weekly | `SiemExport::is_suppressed` + `export_bind_rpz` | Auto-unsuppress expired entries; PR review for RPZ |
| Cross-cluster `knowledge_graph.json` rebuild | On doc updates | `python3 build_kg.py` | Fail if any duplicate/unverified ID or broken link |
| CodeQL & security scanning | Weekly + PR | `.github/workflows/codeql.yml` | 0 open high/critical alerts |

---

## 4. Safe Webhook / Alert Payload Rules

- Never include raw credentials, API keys, or unauthorized third-party zone contents.
- Always include: `schema`, `target`, `stage`, `telemetry_mode`, `posture`, `fault_score`, `source_audit_digest`, `ede_code` (when present), `gates_passed` (`0..3`), and `suppression_checked: true`.
- Deduplicate alert storms by `(target, rule_id, stage)` within a configurable cooldown window before dispatching webhooks or emails.
