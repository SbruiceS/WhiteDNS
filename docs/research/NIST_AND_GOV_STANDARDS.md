# NIST & Allied Government DNS Security Standards

**Project:** WhiteDNS (C++17 DNS security, forensics, and reconnaissance CLI)  
**Target Feature:** `whitedns audit <name>` and `whitedns audit <name> --workpaper out.json`  
**Research Scope:** NIST SP 800-81, NIST SP 800-53 Rev. 5, NIST CSF 2.0, NIST SP 800-207, CISA Protective DNS (PDNS) & Federal Mandates, CIS Controls v8/v8.1, ENISA / NIS2, and ITU-T X.800 / X.805  
**Research Date:** 2026-12-30

---

## 1. Executive Summary

WhiteDNS already maps live DNS observations to SANS classes, MITRE ATT&CK techniques, RFCs, IANA DNS parameter registries, and ISACA COBIT 2019 management objectives via [FrameworkAudit.h](file:///e:/WhiteDNS/include/whitedns/FrameworkAudit.h) and [FrameworkAudit.cpp](file:///e:/WhiteDNS/src/FrameworkAudit.cpp). This document establishes the authoritative federal, international, and industry control baseline needed to extend `whitedns audit` and `whitedns.isaca.workpaper.v1` into a multi-framework GRC/SOC audit artifact.

Key takeaways:
- **NIST SP 800-81 Rev. 3** (published March 19, 2026) supersedes SP 800-81-2 (September 2013) and reframes DNS from network "plumbing" into a **Zero Trust Policy Enforcement Point (PEP)**, emphasizing Protective DNS (PDNS), DNSSEC, encrypted DNS (DoT/DoH/DoQ), QNAME minimization, and stale-record hygiene (dangling CNAMEs, lame delegations).
- **17 existing WhiteDNS findings** (`RFC-SOA-001` through `RFC-CNAME-017`) map cleanly onto NIST SP 800-53 Rev. 5 (`SC-20`, `SC-21`, `SC-22`, `SC-7`, `SC-8`, `SI-3`, `SI-4`, `AU-2`, `AU-3`, `AU-6`, `CM-6`, `CM-7`, `RA-5`), NIST CSF 2.0, CIS Controls v8/v8.1, and ENISA/NIS2 DNS resilience requirements.
- **External CLI probes cannot prove internal operational controls** (such as SI-3 malware blocking, AU-2/AU-6 SIEM retention, or internal recursive resolver DNSSEC validation under SC-21). The audit workpaper must explicitly distinguish *automated external evidence* from *manual/internal attestations*.

---

## 2. Authoritative Standards Catalog & Status

| Standard / Directive | Status / Revision | Issuer | Key DNS Security Focus | Verified Official Reference |
| :--- | :--- | :--- | :--- | :--- |
| **NIST SP 800-81-2** | Superseded (September 2013) | NIST | Legacy *Secure Domain Name System (DNS) Deployment Guide*; foundational DNSSEC, split-horizon, and BIND-era operational hardening. | https://doi.org/10.6028/NIST.SP.800-81-2 |
| **NIST SP 800-81r3 (Rev. 3)** | **Final / Current** (March 19, 2026) | NIST | Streamlined (~50-page) *Secure Domain Name System (DNS) Deployment Guide*. Adds Zero Trust PEP role, Protective DNS (PDNS), encrypted DNS (DoT/DoH/DoQ), QNAME minimization, recursive/authoritative hardening, and DNS hygiene (dangling CNAMEs, lame delegations). | https://csrc.nist.gov/pubs/sp/800/81/r3/final <br> https://doi.org/10.6028/NIST.SP.800-81r3 |
| **NIST SP 800-53 Rev. 5** | Current (Rev. 5, Update 1) | NIST | Federal security & privacy control catalog. Direct DNS controls: `SC-20`, `SC-21`, `SC-22`. Supporting controls: `SC-7`, `SC-8`, `SI-3`, `SI-4`, `AU-2`, `AU-3`, `AU-6`, `CM-6`, `CM-7`, `RA-5`. | https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final |
| **NIST CSF 2.0 (CSWP 29)** | Final / Current | NIST | Voluntary enterprise cybersecurity risk framework with 6 Functions: **Govern (GV)**, **Identify (ID)**, **Protect (PR)**, **Detect (DE)**, **Respond (RS)**, **Recover (RC)**. Adds enterprise-wide governance and supply-chain (C-SCRM) focus. | https://doi.org/10.6028/NIST.CSWP.29 |
| **NIST SP 800-207** | Final / Current (August 2020) | NIST | *Zero Trust Architecture (ZTA)*. Tenets require securing all communications regardless of location, per-session authorization, and continuous asset/posture monitoring—creating both the mandate for encrypted DNS and the enterprise visibility challenge when unmanaged DoH bypasses corporate resolvers. | https://csrc.nist.gov/pubs/sp/800/207/final <br> https://doi.org/10.6028/NIST.SP.800-207 |
| **CISA Protective DNS (PDNS)** | Active Federal Service | CISA | Upstream recursive DNS resolver service blocking known/suspected malicious domains (phishing, malware, C2) across on-prem, cloud, SASE, and roaming endpoints; statutory authority under 6 U.S.C. § 663. | https://www.cisa.gov/ (PDNS program) |
| **OMB M-22-09** | Active Federal Memo (January 2022) | OMB | *Moving the U.S. Government Toward Zero Trust Cybersecurity Principles*. Network Pillar Action 1 mandates **encrypted DNS** where technically supported and egress resolution through **CISA PDNS** (supported by CISA's *Encrypted Domain Name System (DNS) Implementation Guidance*). | Referenced via CISA & Federal Register / White House archives |
| **OMB M-08-23** | Legacy Benchmark (August 2008); technical intent carried forward | OMB | *Securing the Federal Government's Domain Name System Infrastructure*. Mandated DNSSEC across federal `.gov` zones; core origin-authentication/integrity requirements remain enforced via **NIST SP 800-53 SC-20/SC-21** and **OMB Circular A-130**. | Referenced via Federal Register & CISA DNSSEC policy |
| **CISA BODs** | Active Compulsory Directives | CISA | Binding Operational Directives govern FCEB vulnerability remediation and federal infrastructure posture (e.g., BOD 22-01, BOD 23-01, BOD 25-01), complementing TIC, PDNS, and `.gov` DNSSEC mandates. | https://www.cisa.gov/ (Binding Operational Directives) |
| **CIS Controls v8 / v8.1** | Current | CIS | Prescriptive safeguards covering DNS filtering (**9.2**, IG1), DNS query audit logging (**8.6**, IG2), general audit log collection (**8.2**), and asset inventory (**1.1**). | https://www.cisecurity.org/ |
| **ENISA & EU NIS2** | Active EU Regulatory Framework | ENISA / EU | NIS2 Directive & Commission Implementing Regulation (EU) 2024/2690 mandate DNS security best practices for DNS service providers, TLD registries, cloud providers, and data centers. Supported by ENISA's *NIS2 Technical Implementation Guidance* and *Good Practices Guide for deploying DNSSEC*. | https://www.enisa.europa.eu |
| **ITU-T X.800 & X.805** | International Standards | ITU-T | **X.800** defines OSI security services & threats (destruction, corruption, theft, disclosure, interruption). **X.805** defines a 3D end-to-end architecture matrix: **3 Layers** (Infrastructure, Services, Applications) × **3 Planes** (End-User, Control/Signaling, Management) × **8 Dimensions** (Access Control, Authentication, Non-repudiation, Data Confidentiality, Communication Security, Data Integrity, Availability, Privacy). | https://www.itu.int/ |

---

## 3. Deep-Dive Summaries by Framework

### 3.1 NIST SP 800-81r3 vs. SP 800-81-2
SP 800-81r3 (March 19, 2026) represents a 13-year modernization of SP 800-81-2 (September 2013):
- **Shift from config manual to architecture guide:** Condensed to ~50 pages focused on durable architectural outcomes rather than legacy software syntax.
- **Zero Trust & PDNS:** Explicitly positions DNS as a **Policy Enforcement Point (PEP)** feeding context/telemetry into ZTA policy engines and SIEM/IR pipelines.
- **Recursive server guidance:** Centralized internal recursion, blocking unauthorized public recursion, QNAME minimization, and DNSSEC validation.
- **Authoritative server & hygiene guidance:** Hardening the management plane, minimizing information leakage, mitigating typosquatting/look-alike risk, and removing **dangling CNAMEs** and **lame delegations**.
- **Encrypted DNS:** Guidance on DoT (RFC 7858), DoH (RFC 8484), and DoQ (RFC 9250), including monitoring and controlling application-level bypasses.

### 3.2 NIST SP 800-53 Rev. 5 DNS Control Families
- **Direct DNS Controls:**
  - `SC-20`: *Secure Name/Address Resolution Service (Authoritative Source)* — cryptographic origin authentication & integrity (DNSSEC signing, `DNSKEY`, `RRSIG`, parent `DS` chain of trust).
  - `SC-21`: *Secure Name/Address Resolution Service (Recursive or Caching Resolver)* — validating DNSSEC responses or reaching a trusted validating resolver over an authenticated channel.
  - `SC-22`: *Architecture and Provisioning for Name/Address Resolution Service* — fault tolerance (≥2 topologically/geographically diverse authoritative NS) and strict internal/external role separation (split-horizon).
- **Supporting Controls:**
  - `SC-7`: *Boundary Protection* — restricting `AXFR`, open recursion, and unauthorized outbound DNS egress.
  - `SC-8`: *Transmission Confidentiality and Integrity* — encrypted DNS transport (DoT/DoH/DoQ) and TSIG/zone-transfer protection.
  - `SI-3`: *Malicious Code Protection* — PDNS/RPZ blocking of malware delivery and phishing domains.
  - `SI-4`: *Information System Monitoring* — detecting tunneling (`T1071.004`), fast-flux (`T1568.001`), cache poisoning/hijacking, and anomalous `RCODE` spikes.
  - `AU-2`: *Event Logging* / `AU-3`: *Content of Audit Records* / `AU-6`: *Audit Record Review, Analysis, and Reporting* — capturing query logs with timestamp, source, domain, type, `RCODE`, and outcome, then correlating in SIEM.
  - `CM-6`: *Configuration Settings* — DNS policy/baseline records (`SOA`, `SPF`, `DMARC`, `CAA`, `NS` glue).
  - `CM-7`: *Least Functionality* — disabling unnecessary zone transfers (`AXFR`), unused record exposure, and legacy features.
  - `RA-5`: *Vulnerability Monitoring and Scanning* — recurring external checks for dangling CNAMEs, broken DNSSEC chains, lame delegations, and wildcard exposure.

### 3.3 NIST CSF 2.0 Mapped to DNS Security
| CSF 2.0 Function | DNS Security Outcome | WhiteDNS Alignment |
| :--- | :--- | :--- |
| **Govern (GV)** | Establish DNS security policy, registrar/provider supply-chain oversight (C-SCRM), and accountability. | Workpaper export (`whitedns audit --workpaper`), framework mapping, change-required statements. |
| **Identify (ID)** | Inventory authoritative domains, NS providers, mail exchangers, aliases, and third-party SaaS targets. | `RFC-SOA-001`, `IANA-NS-002`, `RFC-ADDR-003`, `RFC-MX-004`, `RFC-GLUE-016`, `RFC-CNAME-017`. |
| **Protect (PR)** | Enforce DNSSEC signing/validation, CAA, SPF/DMARC, AXFR restrictions, encrypted DNS, and PDNS filtering. | `SANS-DNSSEC-009`, `RFC-MAILAUTH-005`, `RFC-CAA-010`, `RFC-AXFR-014`, `SANS-WILD-013`. |
| **Detect (DE)** | Detect cache poisoning, hijacking, tunneling, fast-flux, NXDOMAIN redirection, and `SERVFAIL`/`FORMERR` spikes. | `SANS-POISON-007`, `MITRE-T1071-006`, `SANS-FLUX-008`, `SANS-NX-012`, `IANA-RCODE-011`. |
| **Respond (RS)** | Triage DNS incidents (hijack, C2 beacon, broken DS rollover) using reproducible multi-vantage query evidence. | Raw `queries[]` forensic array in JSON audit output with IANA `rcode_name` and RFC tags. |
| **Recover (RC)** | Maintain resilient secondary NS architecture and verify clean zone restoration after an outage or takeover. | `IANA-NS-002`, `RFC-LAME-015`, `RFC-GLUE-016`, `RFC-CNAME-017`, `RFC-SOA-001`. |

### 3.4 NIST SP 800-207 (Zero Trust Architecture) & Encrypted DNS
Under SP 800-207, implicit trust based on network location is prohibited. DNS interacts with ZTA in two critical ways:
1. **Control-Plane & Data-in-Transit Protection:** Plaintext UDP/TCP 53 exposes metadata and permits interception/spoofing. Managed **DoT (port 853)** and **DoH (port 443)** fulfill ZTA encryption requirements.
2. **Preventing the Visibility Gap:** Default browser/OS DoH to public resolvers bypasses internal logging and filtering, violating SP 800-207's continuous monitoring tenet. Organizations reconcile this by enforcing **enterprise-managed encrypted resolvers (or PDNS/SASE PEPs)**, blocking unmanaged public DoH endpoints, and using canary domains where policy dictates.

### 3.5 ITU-T X.800 / X.805 DNS Architectural Placement
In ITU-T X.805's 3D model, DNS primarily occupies:
- **Layers:** *Services Layer* and *Infrastructure Layer*
- **Plane:** *Control / Signaling Plane* (with zone admin/AXFR touching the *Management Plane*)
- **Key Dimensions:**
  - **Data Integrity & Authentication** → DNSSEC (`DS`/`DNSKEY`/`RRSIG`) countering X.800 *corruption/modification*
  - **Availability** → Multi-NS diversity, no lame delegations, DDoS resilience countering *interruption*
  - **Access Control** → `AXFR` ACL/TSIG restrictions and closed recursion countering *theft/unauthorized access*
  - **Privacy & Confidentiality** → DoT/DoH/DoQ and QNAME minimization countering *disclosure*

---

## 4. Control-to-Check Mapping Matrix

This matrix maps all **17 current checks** in [FrameworkAudit.cpp](file:///e:/WhiteDNS/src/FrameworkAudit.cpp) plus key **external/manual controls** across NIST SP 800-53 Rev. 5, SP 800-81r3, CSF 2.0, CIS v8/v8.1, and COBIT 2019.

| Control ID (Primary) | Allied Crosswalk | Requirement | How WhiteDNS Checks It | Evidence Collected | Gap / Manual Review Required |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **SC-20** | SP 800-81r3; OMB M-08-23; CSF `PR.DS`; ENISA DNSSEC; COBIT `DSS05.02` | Authoritative DNS provides cryptographic origin authentication and integrity (`DS` → `DNSKEY` chain of trust). | `SANS-DNSSEC-009` harvests `DS`, `DNSKEY`, `RRSIG` (with DoH fallback) and runs `validate_ds_dnskey_chain()`. | `ds_present`, `dnskey_present`, `cryptographic_ds_match`, `ds_count`, `dnskey_count`, chain validation JSON. | Verify full `RRSIG` expiration/algorithm compliance (no deprecated algos), KSK/ZSK rollover procedures, and automated key storage controls. |
| **SC-21** | SP 800-81r3; OMB M-08-23; CSF `PR.DS`; COBIT `DSS05.02` | Recursive/caching resolvers request and validate DNSSEC signatures. | Partial external signal via `SANS-POISON-007` (multi-resolver consistency) and `SANS-NX-012` (`NXDOMAIN` integrity). | `resolver_count`, `exact_disagreement`, `poison_signal`, `analyzer` name. | **Manual/Internal Gap:** External CLI cannot inspect internal resolver configs (`dnssec-validation yes` / SERVFAIL-on-bogus test). Add bogus-domain probe (e.g., `dnssec-failed.org`) for resolver audits. |
| **SC-22** | SP 800-81r3; CSF `PR.IR` / `RC.RP`; X.805 Availability; COBIT `DSS01.03` / `DSS04.03` | Fault-tolerant NS architecture (≥2 diverse servers) and internal/external role separation. | `IANA-NS-002` checks NS count, provider-label diversity, and in-bailiwick hosting. `RFC-LAME-015` queries each NS for `SOA`+`AA`. `RFC-GLUE-016` checks in-bailiwick `A`/`AAAA`. | `ns[]`, `provider_labels`, `servers[]` (`aa`, `rcode`, `lame`), glue resolution status. | Confirm geographic/ASN/power diversity for in-bailiwick anycast sets and verify internal/external split-horizon DNS separation. |
| **SC-7** | SP 800-81r3; OMB M-22-09; CIS `9.2`; X.805 Access Control; COBIT `DSS05.02` | Monitor and control communications at managed boundaries; restrict zone transfers and bypasses. | `RFC-AXFR-014` attempts TCP `AXFR` against an authoritative NS and checks for leaked zone records vs. `REFUSED`/`NOTIMP`. | `target`, `rcode`, `error`. | **Manual/Internal Gap:** Confirm firewall blocks outbound UDP/TCP 53 to unauthorized public resolvers and blocks unmanaged DoH endpoints; test *all* NS hosts, not just the first. |
| **SC-8** | SP 800-207; SP 800-81r3; OMB M-22-09; X.805 Confidentiality/Privacy | Protect DNS confidentiality and integrity in transit (DoT/DoH/DoQ; TSIG for zone transfers). | WhiteDNS uses DoH (`core::doh_lookup`) as fallback for DNSSEC queries and supports `-s https://` DoH lookups, **but `audit` does not yet score target/resolver DoT/DoH/DoQ support**. | DoH fallback endpoint recorded in `queries[].server` when invoked. | **Gap:** Add dedicated check probing DoT (853), DoH (443), and checking whether CISA PDNS / managed encrypted DNS is enforced on enterprise endpoints. |
| **SI-3** | CISA PDNS; CIS `9.2` (IG1); CSF `PR.PS` / `DE.CM` | Block malicious domains (phishing, malware, C2) via Protective DNS / RPZ filtering. | Not directly observable against an authoritative domain audit. | None in current `audit`. | **Manual/Internal Gap:** Attest PDNS/RPZ enrollment, threat-feed freshness, and endpoint coverage (on-prem, cloud, SASE/roaming). |
| **SI-4** | SP 800-81r3; CSF `DE.CM` / `DE.AE`; CIS `8.6`; COBIT `DSS05.07` / `MEA01.03` | Continuously monitor DNS for anomalies, poisoning, tunneling, fast-flux, and availability faults. | `MITRE-T1071-006` (apex TXT length/entropy), `SANS-FLUX-008` (sub-60s TTL), `SANS-POISON-007` (cross-resolver `/16` mismatch), `IANA-RCODE-011` (`SERVFAIL`/`FORMERR` count), `SANS-NX-012`. | `max_txt_entropy`, `long_txt`, `sample_ttl_count`, `noerror`/`servfail`/`formerr`/`refused`, `poison_signal`. | **Manual/Internal Gap:** Apex-only TXT check does not detect live subdomain tunneling queries. Confirm continuous SIEM alerting and DGA/beacon analytics on recursive resolver logs. |
| **AU-2 / AU-3 / AU-6** | CIS `8.2`, `8.6` (IG2); CSF `DE.CM` / `RS.AN`; COBIT `MEA01.03` | Log DNS queries with required fields (time, source, qname, qtype, RCODE, outcome) and review/correlate regularly. | WhiteDNS outputs structured query records (`queries[]`) with `rcode_name`, `rfc`, and `architecture_role`—providing **point-in-time audit evidence**, not continuous org logging. | Full `queries[]` array in JSON report and workpaper `source_audit`. | **Manual/Internal Gap:** Verify recursive DNS query logging is enabled, centralized in SIEM, retained per policy, and reviewed on a documented cadence. |
| **CM-6** | SP 800-81r3; CSF `PR.PS`; COBIT `BAI10.02` | Maintain hardened baseline DNS configuration settings and policy records. | `RFC-SOA-001` (authority), `RFC-ADDR-003` (`A`/`AAAA`), `RFC-MX-004` (`MX`), `RFC-MAILAUTH-005` (`SPF`/`DMARC`), `RFC-CAA-010` (`CAA`). | `soa[]`, `a[]`, `aaaa[]`, `mx[]`, `spf`, `dmarc`, `caa[]`. | Verify registrar lock, MFA on DNS control plane, IaC/GitOps change approval for SOA serial changes, and strict `DMARC` policy (`p=reject`/`quarantine`, not just presence). |
| **CM-7** | SP 800-81r3; CSF `PR.PS`; COBIT `DSS05.02` | Least functionality: disable unneeded DNS capabilities, open recursion, and broad catch-alls. | `RFC-AXFR-014` (`AXFR` exposure), `SANS-WILD-013` (wildcard DNS detection). | `axfr` `rcode`/`error`, wildcard check result. | **Manual/Internal Gap:** Verify authoritative servers disable recursion, chaos/version disclosure (`version.bind`), and unnecessary RR types. |
| **RA-5** | SP 800-81r3; CISA BOD 22-01/23-01; CSF `ID.RA`; COBIT `BAI09.01` / `APO12.02` | Scan for stale/vulnerable DNS records, dangling targets, and subdomain takeover exposure. | `RFC-CNAME-017` checks apex and `www` for dangling `CNAME` targets. `RFC-LAME-015` checks dead/unreachable NS. | `cnames[]` (`owner`, `target`, `target_rcode`, `dangling`), `servers[]`. | **Gap:** Extend `CNAME` checks beyond apex and `www` to full enumerated subdomain inventory (linked to CIS `1.1`) and run on a scheduled CI/CD cadence. |

---

## 5. Enhanced Workpaper JSON Schema Recommendation

Currently, `framework_workpaper_to_json()` in [FrameworkAudit.cpp](file:///e:/WhiteDNS/src/FrameworkAudit.cpp#L759-L833) emits `whitedns.isaca.workpaper.v1` covering only `ISACA COBIT 2019`. To support **SOC 2 / ISACA / FedRAMP / NIST CSF 2.0 / CISA** audits without breaking backward compatibility, introduce **`whitedns.grc.workpaper.v2`** (retaining `source_audit` and COBIT `controls[]`):

```json
{
  "schema": "whitedns.grc.workpaper.v2",
  "tool": "WhiteDNS",
  "tool_version": "string",
  "generated_at_utc": "2026-12-30T12:00:00Z",
  "engagement": {
    "subject": "example.com",
    "scope": "external-authoritative | internal-resolver | hybrid",
    "vantage_points": ["8.8.8.8", "1.1.1.1"],
    "posture": "ok | warning | degraded | exposed",
    "fault_score": 0,
    "exit_code": 0,
    "procedure": "Automated RFC/IANA DNS control tests mapped to NIST, CISA, CIS, ITU-T, and ISACA COBIT.",
    "evidence_integrity": {
      "algorithm": "sha256",
      "source_audit_digest": "hex-string"
    },
    "attestation_notice": "Automated external probes cannot verify internal controls (e.g., SI-3 PDNS, AU-2/AU-6 logging, SC-21 internal validation)."
  },
  "frameworks_mapped": [
    "NIST SP 800-81r3",
    "NIST SP 800-53 Rev. 5",
    "NIST CSF 2.0",
    "NIST SP 800-207",
    "CISA PDNS / OMB M-22-09",
    "CIS Controls v8.1",
    "ISACA COBIT 2019",
    "ENISA / NIS2",
    "ITU-T X.805"
  ],
  "controls": [
    {
      "control_id": "SC-20",
      "title": "Secure Name/Address Resolution Service (Authoritative Source)",
      "evidence_mode": "automated_external",
      "crosswalk": {
        "nist_800_53": ["SC-20"],
        "nist_800_81r3": ["Authoritative DNSSEC"],
        "nist_csf_2_0": ["PR.DS-02"],
        "cobit_2019": ["DSS05.02"],
        "cis_v8": [],
        "enisa_nis2": ["DNSSEC Chain of Trust"],
        "itu_x805": ["Services/Control/DataIntegrity"]
      },
      "test_procedure": "Validate DS-to-DNSKEY cryptographic hash match and inspect RRSIG presence.",
      "conclusion": "effective | partially_effective | ineffective | manual_review_required",
      "tests": [
        {
          "finding_id": "SANS-DNSSEC-009",
          "result": "pass",
          "severity": "info",
          "observation": "...",
          "corrective_action": "...",
          "rfc": "RFC4033/4034/4035",
          "mitre": "T1557"
        }
      ],
      "manual_attestations_required": [
        "Confirm KSK/ZSK key-rollover schedule and HSM/key-storage policy.",
        "Confirm validating resolvers enforce DNSSEC in production (SC-21)."
      ]
    }
  ],
  "source_audit": { "...existing framework_audit_to_json() payload..." }
}
```

Key auditability additions in v2:
1. **`generated_at_utc` + `evidence_integrity.source_audit_digest`:** Required by ISACA/SOC auditors to establish chain of custody and tamper evidence for point-in-time test outputs.
2. **`evidence_mode` (`automated_external` | `automated_internal` | `manual_review_required`):** Prevents auditors from mistaking a missing check for a passing control.
3. **`crosswalk` object per control:** Allows a single DNS test run to populate NIST 800-53 SSPs, CSF 2.0 Profiles, COBIT workpapers, CIS IG1/IG2 checklists, and NIS2 evidence binders.
4. **`manual_attestations_required[]`:** Explicitly surfaces the internal/operational review items that CLI reconnaissance cannot observe.

---

## 6. Scoring Guidance & Exit Code Alignment

In [main.cpp](file:///e:/WhiteDNS/src/main.cpp#L365-L367), WhiteDNS defines four posture states and corresponding CLI exit codes (`1` is reserved for usage/CLI errors). However, [FrameworkAudit.cpp](file:///e:/WhiteDNS/src/FrameworkAudit.cpp#L707-L710) currently outputs `resilient` (<30), `degraded` (30–59), and `exposed` (≥60), omitting a distinct `warning` band.

The recommended unified mapping for CI/CD gates and compliance reporting:

| Posture | `fault_score` Range | Typical Finding Triggers | Exit Code | Audit / GRC Interpretation |
| :--- | :--- | :--- | :--- | :--- |
| **`ok`** *(replace `resilient` or alias)* | `0` – `9` | Only `pass` / `info` findings (optional single `low` hygiene note, e.g., missing `CAA` = 8 pts). | **`0`** | **Effective:** Automated external DNS controls meet baseline; proceed with normal periodic review. |
| **`warning`** | `10` – `29` | One `medium` gap (15 pts, e.g., missing SPF/DMARC, missing DNSSEC chain, dangling CNAME, or single-provider third-party NS) or multiple `low` items. | **`4`** | **Partially Effective (Advisory):** Non-critical configuration or hygiene gap; log in POA&M/risk register with scheduled remediation. |
| **`degraded`** | `30` – `59` | One `high` + `low`/`medium` (e.g., lame NS + missing DNSSEC) or ≥2 `medium` gaps. | **`2`** | **Ineffective / Degraded:** Material weakness affecting integrity, availability, or anti-spoofing posture; requires prioritized remediation ticket. |
| **`exposed`** | `60` – `100` | Multiple `high` failures (e.g., public `AXFR` leak + missing `SOA` + lame NS) or any `critical` finding (40 pts) plus compounding gaps. | **`3`** | **Critical Failure / Exposed:** Immediate remediation required; fail CI/CD gate (`--fail-on exposed`) and escalate to incident response / security engineering. |

*(Severity point weights retained from `FrameworkAudit.cpp`: `pass`/`info` = `0`, `low` = `8`, `medium` = `15`, `high` = `25`, `critical` = `40`, capped at `100`.)*

---

## 7. Top 5 Compliance & Audit Upgrades for WhiteDNS

1. **Upgrade Workpaper Schema to `whitedns.grc.workpaper.v2`:** Add UTC timestamp, SHA-256 `source_audit_digest`, `evidence_mode`, `manual_attestations_required[]`, and multi-framework `crosswalk` mappings (NIST 800-53 Rev. 5, SP 800-81r3, CSF 2.0, CIS v8.1, ENISA/NIS2, ITU-T X.805) alongside COBIT 2019.
2. **Unify Posture Labels & Exit Codes:** Align `FrameworkAuditReport::posture` (`resilient` → `ok`, add `warning` band at `10–29`) directly with `main.cpp` exit codes (`0`, `4`, `2`, `3`) so `--fail-on warning|degraded|exposed` behaves predictably in CI/CD.
3. **Add Encrypted DNS & Resolver Validation Probes (`SC-8` / `SC-21` / SP 800-207):** Add checks for DoT (853), DoH (443), and optionally a bogus-DNSSEC validation check against target recursive resolvers to bridge federal OMB M-22-09 / SP 800-81r3 requirements.
4. **Harden `AXFR` & `CNAME` Coverage (`SC-7` / `CM-7` / `RA-5`):** Test **every** authoritative NS in the `NS` set for `AXFR` exposure (not just the first) and allow `--workpaper` / `audit` to ingest discovered subdomains for dangling-`CNAME` hygiene checks.
5. **Deepen `DMARC` & `DNSSEC` Policy Checks (`CM-6` / `SC-20`):** Evaluate `DMARC` enforcement level (`p=none` vs. `p=quarantine`/`p=reject`) rather than mere record presence, and flag deprecated DNSSEC signing algorithms per NIST SP 800-81r3 / ENISA guidance.
