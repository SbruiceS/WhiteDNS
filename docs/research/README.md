# WhiteDNS Security Research Suite

Comprehensive, citation-backed DNS security research compiled across **arXiv**, **SANS Institute**, **NIST & government standards**, **OWASP / cloud security**, **IETF RFCs (through 2026)**, and **MITRE ATT&CK / detection engineering**.

These documents serve as the engineering blueprint for upgrading **WhiteDNS** (C++17 DNS security, forensics, and reconnaissance CLI) while preserving its core safety and epistemic principles:

- **Epistemic Discipline:** `Observation ≠ Anomaly ≠ Security Finding ≠ Confirmed Attack`
- **Poisoning Confirmation Theorem:** Confirmed only when all **3 gates** fire simultaneously: (1) DNSSEC contradiction, (2) disjoint recursive answers, and (3) authoritative disagreement.
- **Safe Authorized Profile:** No unauthorized AXFR dumps, RFC 2136 `UPDATE` traffic, spoofing, amplification, or cloud resource claiming.
- **Single-Vantage Honesty:** Passive/telemetry-dependent rules (floods, C2 beacons, amplification ratios, registrar RDAP, packet-level TXID/port attacks) remain `INCONCLUSIVE` without multi-vantage or passive telemetry.

---

## Research Index

| Document | Scope | Key Outputs for WhiteDNS |
|---|---|---|
| [ARXIV_RESEARCH.md](ARXIV_RESEARCH.md) | 24 verified arXiv papers (foundational + 2020–2026) | C++17 math specs (entropy, KL-divergence, Jaccard, `/24` Jaccard, Laplace n-gram perplexity, SPRT, Bayesian posterior, Kalman filter), PQC DNSSEC fragmentation warnings, RFC 8467 padding models |
| [SANS_DNS_DEFENSE.md](SANS_DNS_DEFENSE.md) | SANS Reading Room, ISC Diaries, whitepapers, SOC playbooks | 5 practical detection playbooks, RFC 8914 Option 15 + `CD=0/1` fault diagnostics, `schema/observations.sql` telemetry extensions, offline `freq.py`-style bigram DGA scoring, SOC KPIs |
| [NIST_AND_GOV_STANDARDS.md](NIST_AND_GOV_STANDARDS.md) | NIST SP 800-81r3 (final, Mar 2026), SP 800-53r5, CSF 2.0, SP 800-207, CISA PDNS, OMB M-22-09, CIS v8.1, ENISA/NIS2, ITU-T X.800/X.805 | Control-to-check matrix for all 17 `FrameworkAudit` findings, `whitedns.grc.workpaper.v2` JSON schema, `ok`/`warning`/`degraded`/`exposed` exit-code alignment |
| [OWASP_OWSC_SECURITY.md](OWASP_OWSC_SECURITY.md) | OWASP Top 10 (2021 & 2025), WSTG, ASVS, API Top 10 (2023), Cheat Sheets, CSA, CIS BIND, OpenSSF + factual clarification of "OWSC" | 16 safe, non-destructive `WDNS-*` rules covering dangling cloud takeovers, DNS rebinding/metadata IP exposure, split-horizon leaks, email auth (`SPF`/`DMARC`/`MTA-STS`/`TLS-RPT`/`BIMI`), `CAA`, wildcards, and IDN homographs |
| [IETF_RFC_MATRIX.md](IETF_RFC_MATRIX.md) | Core, hardening, DNSSEC, encrypted DNS, and auth/policy RFCs through 2026 (`9824`, `9904`, `9905`, `9989–9991` DMARCbis, `10026`) + active DNSOP/DELEG drafts | Master compliance matrix against `Wire.cpp` and `Odoh.cpp`, exact EDNS0/pointer/TXT parser bugs identified, deterministic wire & RFC 9230 test vectors |
| [MITRE_ATTACK_AND_DETECTION_BLUEPRINT.md](MITRE_ATTACK_AND_DETECTION_BLUEPRINT.md) | MITRE ATT&CK (`TA0043`, `TA0042`, `TA0011`), Sigma, Zeek (`dns.log`), Suricata (`eve.json`), STIX 2.1/TAXII 2.1, MISP, RPZ | Active vs. passive gating matrix, `whitedns.rules.v1` rule templates, SIEM field crosswalk, suppression/allowlist patterns |
| [WHITEDNS_UPGRADE_ROADMAP.md](WHITEDNS_UPGRADE_ROADMAP.md) | Consolidated P0–P3 engineering plan | Prioritized changes mapped directly to WhiteDNS C++17 source files, tests, CI workflows, and acceptance criteria |

---

## Key Architectural Note on "OWSC"

"OWSC" is not a recognized global DNS or web-application security standard; in application security contexts it is commonly a conflation with **OWASP** (Open Worldwide Application Security Project). See [OWASP_OWSC_SECURITY.md](OWASP_OWSC_SECURITY.md) for the factual breakdown and how OWASP pairs with **CSA**, **CIS**, **OpenSSF**, and **NIST SP 800-81r3**.
