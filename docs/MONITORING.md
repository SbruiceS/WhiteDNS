# Monitoring, Observability & Alerting Guide

WhiteDNS produces structured metrics, audit snapshots, and SIEM/SOAR events for continuous DNS security monitoring.

> **Epistemic rule:** A change in DNS state is **not** automatically a confirmed incident. Poisoning confirmation still requires all three independent gates (`confirmed == true` or `gates_passed >= 3`).

---

## 1. Local Snapshots & History

```bash
whitedns monitor <name>           # Sample resolvers and write a snapshot
whitedns monitor <name> status    # Print last status fields under ~/.whitedns/history/
whitedns monitor <name> history   # Print historical transition log
```

Check local environment health with `whitedns doctor` (also allowlisted in the Rust GUI runner).

## 2. Prometheus Metrics

The Prometheus exporter emits metrics matching [docs/grafana/whitedns-dashboard.json](grafana/whitedns-dashboard.json):

| Metric | Type | Labels | Description |
| --- | --- | --- | --- |
| `whitedns_fault_score` | gauge | `domain` | Composite fault score (`0–100`) |
| `whitedns_posture` | gauge | `domain` | Posture enum: `0=ok`, `1=warning`, `2=degraded`, `3=exposed` |
| `whitedns_findings` | gauge | `domain`, `status` | Count of findings grouped by status (`pass`, `warning`, `fail`, `inconclusive`) |
| `whitedns_scan_last_success_timestamp_seconds` | gauge | `domain` | Unix timestamp of last successful scan *(recommended for staleness alerting)* |
| `whitedns_audit_chain_valid` | gauge | `stream` | `1` when hash chain verifies cleanly, `0` on break/tampering *(SOAR/audit exporter)* |
| `whitedns_probe_timeout_total` | counter | `domain`, `resolver` | Cumulative timed-out DNS/TLS probes *(recommended for SLO tracking)* |
| `whitedns_probe_total` | counter | `domain`, `resolver` | Cumulative DNS/TLS probes issued |

> **Security note:** Sanitize and escape all label values (especially `domain`) before writing Prometheus text exposition format, and keep high-cardinality per-query data out of metric labels.

## 3. Grafana Dashboard & Alert Rules

1. **Dashboard:** Import [docs/grafana/whitedns-dashboard.json](grafana/whitedns-dashboard.json) into Grafana (`uid: whitedns`, schema v39). It visualizes:
   - `Fault score` (`whitedns_fault_score`)
   - `Posture` (`whitedns_posture` with `ok / warning / degraded / exposed` mappings)
   - `Findings` (`whitedns_findings` broken down by `{{status}}`)
2. **Prometheus Alert Rules:** Load [docs/grafana/prometheus-alerts.yml](grafana/prometheus-alerts.yml) into Prometheus (`rule_files:`) or Alertmanager:

| Alert | Severity | Condition | Action |
| --- | --- | --- | --- |
| `WhiteDnsDegradedPersistent` | `warning` | `whitedns_posture == 2` for `15m` | Check resolver health, DNSSEC RRSIG TTLs, and upstream packet loss |
| `WhiteDnsExposedCritical` | `critical` | `whitedns_posture == 3` for `5m` | Page on-call; verify all 3 confirmation gates before SOAR enforcement |
| `WhiteDnsScanStale` | `warning` | No successful scan in `> 30m` | Inspect scheduler (`domain-scan.yml` / cron / systemd timer) and `whitedns` exit status |
| `WhiteDnsAuditChainBreak` | `critical` | `whitedns_audit_chain_valid == 0` | Freeze automated enforcement, preserve JSONL log copy, investigate tampering |
| `WhiteDnsHighTimeoutRate` | `warning` | Timeout ratio `> 10%` over `10m` | Verify egress/firewall, rate limits, and resolver reachability (avoid false clean verdicts) |

## 4. OpenTelemetry & Tracing Integration

For enterprise pipelines wrapping WhiteDNS CLI or SOAR runs, propagate structured correlation fields:
- `schema_version` (e.g. `whitedns.automation.event.v1`)
- `event_id` (CSPRNG UUIDv4 — never a truncated hash)
- `trace_id` / `span_id` (W3C Trace Context for correlating CLI scan -> SOAR decision -> SR Linux ACL push)
- `source_audit_digest` (canonical 64-hex SHA-256 linking evidence to downstream response)
- `telemetry_mode` (`active_single`, `active_multi`, `passive`)

Export collector signals via OTLP/gRPC over mTLS to your OpenTelemetry Collector, mapping `whitedns.*` metrics to Prometheus and JSONL events to Loki/SIEM.

## 5. SIEM Ingestion

WhiteDNS emits structured JSON events suitable for Splunk, Elastic, Sentinel, or Wazuh:
- Use `whitedns audit <domain> --format json` (or `--format sarif` for code/posture scanning portals).
- Forward SOAR controller decisions from the append-only hash-chained audit JSONL (`--audit-log`).
- Ensure secret redaction is active on all exported summaries and webhook payloads (strip Bearer tokens, JWTs, API keys, URL userinfo, and passwords).

## 6. SOAR Closed-Loop Guardrails

When connecting alerts to [labs/soar/respond.py](../labs/soar/README.md):
1. Keep **dry-run** as default until allowlists and protected CIDRs are verified.
2. Enforce the **3-gate confirmation invariant** — fail closed when `gates_passed` is missing or `< 3`.
3. Cap rule TTLs (`max_ttl_sec`, default `3600s`) and verify rollback scripts (`--rollback-srl`).
4. Alert immediately on `WhiteDnsAuditChainBreak` and verify hash chain integrity after every batch.
5. Remember that timeouts, `SERVFAIL`, `REFUSED`, and parse errors are `INCONCLUSIVE`, **never** clean.

## 7. Quick Validation Commands

```bash
# Validate Prometheus alert rules syntax (if promtool is installed)
promtool check rules docs/grafana/prometheus-alerts.yml

# Verify dashboard JSON syntax
python3 -m json.tool docs/grafana/whitedns-dashboard.json > /dev/null
```
