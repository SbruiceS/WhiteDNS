# WhiteDNS MITRE ATT&CK & Detection Engineering Blueprint

**Product:** WhiteDNS  
**Schema Alignment:** `whitedns.rules.v1` ([rules/catalog.json](file:///e:/WhiteDNS/rules/catalog.json))  
**Taxonomy Alignment:** [THREAT_TAXONOMY.md](file:///e:/WhiteDNS/docs/THREAT_TAXONOMY.md)  

---

## 1. High-Level MITRE ATT&CK Tactic Mapping

WhiteDNS aligns DNS defensive telemetry to three primary high-level MITRE ATT&CK Enterprise tactics:

| Tactic ID | Tactic Name | Official URL | WhiteDNS Scope |
| :--- | :--- | :--- | :--- |
| **TA0043** | Reconnaissance | https://attack.mitre.org/tactics/TA0043/ | Active DNS posture, delegation, dangling records, and exposed zone hygiene. |
| **TA0042** | Resource Development | https://attack.mitre.org/tactics/TA0042/ | Authoritative infrastructure integrity, DS/DNSKEY mismatch, and registrar/TI signals. |
| **TA0011** | Command and Control | https://attack.mitre.org/tactics/TA0011/ | Covert DNS transport, dynamic resolution, and anomalous query patterns (passive telemetry required). |

---

## 2. ATT&CK-to-WhiteDNS Detection Matrix

Evaluators are gated by vantage capability. Rules requiring passive stream, volume, or packet-header telemetry remain **`INCONCLUSIVE`** during single-vantage active scans.

| WhiteDNS Rule Family | High-Level Tactic | Single-Vantage Active | Passive Telemetry Required | Default State (Active Only) |
| :--- | :--- | :---: | :---: | :--- |
| `WDNS-DNSSEC-*` | TA0042 | Yes | No | Evaluated (`ANOMALY` / `PASS`) |
| `WDNS-DELEG-*` | TA0043 | Yes | No | Evaluated (`ANOMALY` / `PASS`) |
| `WDNS-CNAME-*` | TA0043 | Yes | No | Evaluated (`SUSPICIOUS` / `PASS`) |
| `WDNS-POISON-*` | TA0042 | Partial (multi-resolver compare) | Yes (DNSSEC + auth contradiction) | `INCONCLUSIVE` unless corroborated |
| `WDNS-C2-*` | TA0011 | No | Yes (beacon interval, entropy, volume) | `INCONCLUSIVE` |
| `WDNS-DGA-*` | TA0011 | No | Yes (NXDOMAIN ratio, query burst) | `INCONCLUSIVE` |
| `WDNS-EXFIL-*` | TA0011 | No | Yes (label length, TXT/NULL volume) | `INCONCLUSIVE` |
| `WDNS-AMP-*` | TA0043 | No | Yes (packet amplification ratio) | `INCONCLUSIVE` |

---

## 3. Evidence-Gated Detection Model

To minimize false positives, WhiteDNS enforces strict stage separation:

```text
Observation  -->  Anomaly  -->  Security Finding  -->  Confirmed Attack
(raw RR/log)     (deviation)   (corroborated risk)    (multi-signal proof)
```

| Stage | Definition | Gate Requirement |
| :--- | :--- | :--- |
| **Observation** | Raw DNS record, header flag, or lookup result. | Single query or log line. |
| **Anomaly** | Deviation from RFC/policy baseline (e.g., mismatched DS). | Deterministic rule match on active or passive data. |
| **Security Finding** | Actionable exposure or suspicious behavior. | Baseline anomaly + context (e.g., external exposure, TI match, or allowlist miss). |
| **Confirmed Attack** | Verified malicious activity or active compromise. | Multi-vantage corroboration + authoritative/DNSSEC contradiction (never single-vantage alone). |

### Confidence & Suppression Patterns
- **Confidence scoring:** Start at `low` for single-signal heuristics; elevate to `medium` with TI/context enrichment; elevate to `high` only with deterministic RFC contradiction or multi-vantage agreement.
- **Allowlists / suppression:** Maintain scoped suppressions for known CDNs, split-horizon internal zones, DNSSEC rollover windows, and legitimate SaaS TXT records (e.g., verification tokens).

---

## 4. Rule Catalog Extensions (`whitedns.rules.v1`)

Candidate rules matching the existing [rules/catalog.json](file:///e:/WhiteDNS/rules/catalog.json) schema:

```json
{
  "schema": "whitedns.rules.v1",
  "owner": "Cosinfotech Solutions",
  "author": "S. Bruice Singh",
  "rules": [
    {
      "id": "WDNS-POISON-001",
      "version": 1,
      "severity": "critical",
      "confidence": "high",
      "class": "FINDING",
      "description": "Divergent answers across resolvers combined with DNSSEC validation failure and authoritative mismatch.",
      "remediation": "Validate resolver integrity, verify upstream delegation, and enforce DNSSEC validation.",
      "references": ["RFC4035", "RFC5452"]
    },
    {
      "id": "WDNS-C2-001",
      "version": 1,
      "severity": "high",
      "confidence": "medium",
      "class": "SUSPICIOUS",
      "description": "Passive telemetry indicates anomalous DNS transport patterns consistent with covert C2.",
      "remediation": "Inspect originating host, correlate with endpoint telemetry, and restrict unauthorized external resolvers.",
      "references": ["MITRE-TA0011", "RFC1035"]
    },
    {
      "id": "WDNS-DGA-001",
      "version": 1,
      "severity": "medium",
      "confidence": "low",
      "class": "SUSPICIOUS",
      "description": "Elevated NXDOMAIN ratio from a single source suggests potential dynamic resolution.",
      "remediation": "Review client process activity and check resolved domains against threat intelligence feeds.",
      "references": ["MITRE-TA0011", "RFC2308"]
    }
  ]
}
```

---

## 5. SIEM Interoperability Field Mapping (Sigma / Zeek / Suricata)

Mapping WhiteDNS JSON outputs to standard passive sensor schemas enables direct SIEM correlation:

| Concept | WhiteDNS JSON | Zeek (`dns.log`) | Suricata (`eve.json`) | Sigma (`dns` logsource) |
| :--- | :--- | :--- | :--- | :--- |
| Event time | `timestamp` | `ts` | `timestamp` | `@timestamp` |
| Client IP | `client_ip` | `id.orig_h` | `src_ip` | `src_ip` |
| Resolver / Server IP | `resolver_ip` | `id.resp_h` | `dest_ip` | `dest_ip` |
| Queried name | `query.name` | `query` | `dns.queries[].rrname` | `query` |
| Record type | `query.type` | `qtype_name` | `dns.queries[].rrtype` | `record_type` |
| Response code | `response.rcode` | `rcode_name` | `dns.rcode` | `rcode` |
| Answers | `response.answers[]` | `answers` | `dns.answers[].rdata` | `answer` |
| Rule identifier | `rule.id` | — | `alert.signature_id` | `id` |

### Minimal Sigma Correlation Example (Zeek)

```yaml
title: Anomalous DNS Z-Flag Usage (Zeek)
id: b589f812-4c21-4f11-9a10-e73cd8f12111
status: experimental
logsource:
  product: zeek
  service: dns
detection:
  selection:
    Z|gt: 0
  condition: selection
falsepositives:
  - Legitimate DNSSEC infrastructure edge cases.
level: medium
tags:
  - attack.command-and-control
```

---

## 6. Threat Intelligence Standards & Feed Integration

| Standard / Feed | Primary Format | Role in WhiteDNS Pipeline |
| :--- | :--- | :--- |
| **STIX 2.1 / TAXII 2.1** | JSON bundles / REST API | Structured indicator exchange (`domain-name:value`) and automated polling. |
| **MISP** | JSON / CSV / STIX export | Central TIP aggregation and correlation across internal/external feeds. |
| **RPZ (Response Policy Zones)** | BIND zone syntax (`CNAME .`) | Downstream enforcement on recursive resolvers to sinkhole confirmed domains. |
| **URLhaus (abuse.ch)** | CSV / JSON / Plain text | Malware-hosting domain enrichment. |
| **Spamhaus** | RPZ / DNSBL / Text | Botnet and abusive infrastructure reputation. |
| **OpenPhish** | Plain text / JSON | Active phishing domain enrichment. |

---

## 7. Top 5 Detection-Engineering Upgrades for WhiteDNS

1. **Formalize Vantage Gating:** Add an explicit `telemetry_mode` (`active_single`, `active_multi`, `passive`) field to rule metadata so passive-only rules automatically emit `INCONCLUSIVE` instead of silent passes.
2. **Add Evidence-Stage Output Field:** Emit `stage` (`OBSERVATION`, `ANOMALY`, `FINDING`, `CONFIRMED`) alongside `class` and `confidence` in JSON results to align directly with SOC triage workflows.
3. **Standardize SIEM Export:** Provide an optional JSON serializer using the Zeek/Sigma field mapping table above for drop-in correlation with existing log pipelines.
4. **Integrate Pluggable Allowlists & Suppression:** Support a local suppression config (domain, rule ID, expiration, justification) to eliminate recurring false positives from CDNs and DNSSEC rollovers.
5. **STIX 2.1 / RPZ Export Hooks:** Add lightweight exporters to translate confirmed `FINDING` domains into STIX 2.1 indicators or BIND RPZ sinkhole entries for automated containment.
