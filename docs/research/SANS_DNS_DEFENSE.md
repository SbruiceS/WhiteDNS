# SANS Institute & Enterprise DNS Defense Research

> **Project alignment:** WhiteDNS (C++17 DNS security, forensics, and reconnaissance CLI)
> **Scope:** Blue Team / SOC architecture, detection engineering, DFIR, DNSSEC auditing, threat hunting, and concrete schema/CLI extensions grounded in SANS Institute literature and SANS Internet Storm Center (ISC) operational diaries.

---

## 0. Core Safety & Epistemological Discipline

WhiteDNS operates strictly under **safe passive and authorized DNS query discipline**:

- **No intrusive operations:** No unauthorized zone transfers (`AXFR`/`IXFR`), no dynamic updates (RFC 2136), no query flooding, and no active exploitation or bypass probes.
- **Evidence ladder:** Every signal produced by WhiteDNS must stay explicitly labeled along four distinct tiers:
  1. **Observation** — Raw, timestamped DNS wire/telemetry fact captured from a named vantage point (e.g., `rcode=NXDOMAIN`, `ttl=60`, `qtype=TXT`, `packet_sha256`).
  2. **Anomaly** — Statistical or structural deviation from a local baseline or protocol norm (e.g., elevated subdomain Shannon entropy, low `freq.py`-style bigram score, `SERVFAIL` spike).
  3. **Finding** — Rule-based correlation meeting defined preconditions and confidence thresholds (e.g., multiple observations linked to `rule_id`, severity, confidence, and evidence gate status).
  4. **Confirmed attack** — Multi-gate corroboration (e.g., WhiteDNS poison confirmation requires all three gates: **DNSSEC contradiction**, **disjoint recursive answers**, and **authoritative disagreement**; similarly, tunneling/exfiltration confirmation requires endpoint or packet/flow corroboration beyond a single DNS vantage point).

---

## 1. Enterprise DNS Security Architecture & Defense-in-Depth

SANS Institute guidance (including *SEC530: Defensible Security Architecture and Engineering* and John Pescatore's *"A DNS Security Architecture as SecOps Force Multiplier"*) frames DNS as both a critical operational dependency and an early-warning SecOps control plane—because virtually all phishing, ransomware, and Command-and-Control (C2) lifecycles initiate resolution before establishing TCP/UDP sessions.

### 1.1 Recursive vs. Authoritative Split
- **Architectural boundary:** Public-facing authoritative name servers must be isolated from internal recursive resolvers servicing enterprise clients.
- **Security rationale:** Prevents internal namespace enumeration, reduces cache-poisoning blast radius, enforces distinct patch/ACL policies, and ensures internal recursive caches are never reachable as open resolvers from the Internet.
- **Auditor check:** Confirm authoritative servers refuse recursion (`RA=0`), and internal recursive resolvers are non-authoritative for external zones except where explicit policy (RPZ / split-horizon) applies.

### 1.2 Split-Horizon (Split-Brain) DNS
- **Mechanism:** Authoritative servers serve distinct views based on client source network—internal clients receive RFC 1918/private addresses for corporate assets, while external clients receive only public DMZ/proxy records or `NXDOMAIN`/`REFUSED`.
- **Defense-in-depth value:** Stops external reconnaissance from mapping internal topology/naming conventions and avoids hair-pinning internal traffic through public edge firewalls.
- **Operational caveat:** In split-horizon deployments, identical hostnames resolving to different IPs across internal vs. external vantage points are **expected policy**, not cache poisoning.

### 1.3 Response Policy Zones (RPZ)
- **Mechanism:** Popularized in BIND and enterprise resolvers (e.g., Infoblox), RPZ applies local threat-intelligence policies dynamically during resolution—allowing resolvers to return `NXDOMAIN`, `NODATA`, `PASSTHRU`, `DROP`, or a rewritten record (`CNAME`/walled-garden IP) before an endpoint connects to malicious infrastructure.
- **Defense-in-depth value:** Provides network-wide interception for phishing, ransomware C2, and exploit-kit domains independent of endpoint EDR coverage.

### 1.4 DNS Sinkholing
- As detailed in Guy Bruneau's SANS/GIAC paper *"DNS Sinkhole"*, pairing RPZ with a **DNS sinkhole** redirects malicious or policy-violating domain lookups to an internal, controlled collector IP rather than simply returning `NXDOMAIN`.
- **Telemetry & containment value:**
  - Firewall/proxy/sinkhole HTTP logs immediately expose the **source IP** of compromised endpoints attempting to phone home (high-fidelity IoC for isolation).
  - Browsers redirected to an internal warning page can notify users of policy violations or potential infection.
- **Safety note for auditors:** Sinkhole responses intentionally synthesize answers from an internal vantage point; WhiteDNS `compare` / `poison` workflows must recognize authorized RPZ/sinkhole overrides to avoid false-positive cache-poisoning findings.

### 1.5 Egress DNS Restrictions & Encrypted DNS (DoH/DoT)
- **Egress chokepoint:** Block direct outbound UDP/TCP port 53 to arbitrary external resolvers (e.g., `8.8.8.8`, `1.1.1.1`) for all internal endpoints except sanctioned corporate recursive forwarders.
- **Encrypted DNS visibility gap:** Standard *DNS over HTTPS (DoH)* and *DNS over TLS (DoT)* bypass legacy port-53 recursive forwarders and blind network taps. Mitigations include enterprise browser policies disabling unmanaged DoH, managing internal DoT/DoH resolvers, and egress firewall filtering on port 853 and known public DoH resolver IPs.

---

## 2. Detecting DNS Tunneling, C2 Beacons & Data Exfiltration

SANS Reading Room research—notably **Greg Farnham's *"Detecting DNS Tunneling"*** (March 2013, GIAC GCIA Gold paper, advised by Antonios Atlasis) and **Steve Jaworski's *"Using Splunk to Detect DNS Tunneling"*** (June 2016)—establishes a two-pillar detection taxonomy:

1. **Payload analysis** (per-query inspection): High accuracy against known tools (`dnscat2`, `iodine`), though potentially evaded by custom formatting/padding.
2. **Traffic analysis** (aggregate behavior over time): Tool-agnostic detection across query volume, uniqueness, response codes, and timing.

### 2.1 Core Detection Vectors

| Vector | Pillar | Mechanism / Indicator |
|---|---|---|
| **Query & label length** | Payload | RFC 1035 caps individual labels at 63 octets and total FQDNs at 255 octets. Tunneling tools pack encoded data (Base32, Base64, Hex) into subdomains pushing lengths toward these limits. |
| **Shannon entropy** | Payload | Human-readable names and English acronyms have lower entropy; compressed, encrypted, or Base32/Base64/Hex-encoded payloads exhibit elevated character randomness. |
| **Unusual record types** | Payload | Standard browsing favors `A`, `AAAA`, and `HTTPS`. Tunnels rely heavily on `TXT`, `NULL`, and deep `CNAME` chains to carry larger downstream payloads per response. |
| **Unique subdomains per apex** | Traffic | Normal domains show bounded subdomain diversity per client; a tunnel or DGA produces hundreds to thousands of unique subdomains under a single apex domain (`eTLD+1`). |
| **Volume & ratio spikes** | Traffic | Sudden surges in queries/minute, request-to-response byte asymmetry, or repeated misses from a single internal source host. |
| **NXDOMAIN ratios** | Traffic | Mis-synchronized tunnels, fragmented sequence ACKs, or DGA loops trigger elevated `NXDOMAIN` rates relative to host/subnet baselines. |
| **Time-series beaconing** | Traffic | Automated C2 callbacks generate periodic query intervals (even with randomized jitter) directed at an attacker-controlled authoritative zone. |

### 2.2 SIEM / Hunting Query Patterns (Illustrative)

```text
# High FQDN length hunting (Zeek dns.log)
index=network sourcetype=zeek:dns
| eval query_len=len(query)
| where query_len > 50
| stats count by src_ip, query
| sort - count

# Elevated NXDOMAIN volume per source (Windows DNS analytical logs)
index=network sourcetype=windows:dns rcode="NXDOMAIN"
| stats count by src_ip, query
| where count > 100
| sort - count
```

> **False-positive caution:** High-entropy subdomains and long labels appear legitimately in CDN cache-busting, DKIM/SPF/DMARC verification, cloud telemetry, and security vendors' DNS-based reputation lookups (e.g., RBL/URIBL, EDR hashes). Always correlate **length + entropy + unique-subdomain-per-apex + qtype + host baseline** rather than alerting on a single metric.

---

## 3. DNS Forensics & Incident Response

Drawing from SANS DFIR curricula (*FOR498: Digital Acquisition and Rapid Triage*, *FOR589: Cybercrime Investigations*, *FOR668: Threat Hunting and Data Analysis*), DNS evidence is frequently ephemeral: malicious domains are quickly suspended, sinkholed, or rotated, causing live queries to return `NXDOMAIN` or sanitized answers.

### 3.1 Evidence Collection & Preservation (Order of Volatility)
1. **Volatile endpoint state:** Local OS DNS resolver cache (before TTL expiration or reboot) and client-side DNS transaction logs (e.g., Windows DNS-Client operational/analytical logging).
2. **Authoritative / recursive resolver logs:** Query/response logs capturing `timestamp`, `src_ip`, `qname`, `qtype`, `rcode`, `flags`, and returned `rdata`.
3. **Network security monitoring (NSM):** Full PCAP for wire-level integrity and **Zeek `dns.log`** for structured, queryable transaction telemetry.
4. **Integrity hashing:** Preserve cryptographic hashes of captured packets/artifacts (aligned with WhiteDNS's `packet_sha256` column in `schema/observations.sql`).

### 3.2 Timeline Correlation & Passive DNS (pDNS)
- **Overcoming ephemeral evidence:** Passive DNS databases store historical `domain -> IP`, `IP -> domain`, `MX`, `NS`, and `TXT` mappings over time, allowing responders to reconstruct what a malicious hostname resolved to *at the moment of compromise*.
- **Infrastructure pivoting:** Pivot from a single IoC (domain or IP) to co-hosted domains, shared nameservers, registrar clusters, and ASN footprints to scope campaign breadth and attribute related activity.
- **Hypothesis-driven hunting (PEAK):** Integrate DNS and pDNS baselines within structured hunting models such as **PEAK** (*Prepare, Execute, and Act with Knowledge*) to test specific hypotheses (beaconing, tunneling, unauthorized external resolution).
- **Asset enrichment:** Map internal source IPs from DNS logs to user accounts, hostnames, and asset criticality tiers during triage to measure blast radius rapidly.

---

## 4. DNSSEC Operations & Common Deployment Failures

DNSSEC enforces cryptographic integrity along the chain of trust (`Root -> TLD -> Zone`) and instructs validating resolvers to **fail closed** with `SERVFAIL` rather than serve unverifiable data.

### 4.1 Common Failure Modes

| Failure Mode | Root Cause | Operational Impact |
|---|---|---|
| **Orphaned / mismatched `DS` records** | Child zone signed or migrated to a new provider without updating the parent/registrar `DS` record. | Validating resolvers return `SERVFAIL`; non-validating resolvers continue working ("partial outage"). |
| **Expired `RRSIG` / rollover timing errors** | Signing daemon halted or KSK/ZSK rollover did not respect cached TTL windows. | Validating resolvers reject expired/unmatchable signatures with `SERVFAIL`. |
| **Clock desynchronization (NTP drift)** | Severe clock skew on validating resolver or authoritative server. | Valid signatures evaluated as "expired" or "not yet valid" locally. |
| **Unsupported / deprecated algorithms** | Older resolver builds encountering modern curves, or zones using deprecated algorithms. | Validation fallback to bogus/indeterminate depending on RFC/resolver behavior. |

### 4.2 Role Perspectives: Operator vs. Resolver vs. Auditor
- **Authoritative operator:** Manages key storage, automates signing/rollovers, coordinates parent `DS` updates with registrars, and monitors zone serial consistency and `RRSIG` remaining lifetime.
- **Recursive resolver operator:** Enables validation to mitigate cache poisoning, monitors `SERVFAIL` rates, and distinguishes cryptographic rejections from upstream timeouts.
- **Auditor:** Verifies governance, key management lifecycle, separation of duties, continuous monitoring of signature expiration, and documented rollback/recovery procedures—not merely whether a "DNSSEC Enabled" checkbox is set.

### 4.3 Diagnostic Triage (`+cd` & RFC 8914 Option 15 EDE)
- **Checking Disabled (`+cd`) differential test:**
  ```bash
  dig example.com @8.8.8.8
  dig example.com @8.8.8.8 +cd
  ```
  - Standard query `SERVFAIL` + `+cd` returns `NOERROR` with answer → **likely DNSSEC validation failure** (not basic routing/reachability).
  - Both return `SERVFAIL` or timeout → **routing, firewall, or authoritative availability fault**.
- **RFC 8914 Extended DNS Errors (EDNS0 Option 15):** As documented in the SANS ISC handler diary *"DNS Option 15: Debugging DNSSEC Errors"*, resolvers supporting RFC 8914 (e.g., `1.1.1.1`) attach an `OPT=15` pseudo-record containing a 16-bit `info-code` and optional human-readable UTF-8 text (e.g., failed signature verification or opt-out proof) directly alongside `SERVFAIL`, eliminating blind guesswork.
- **Chain inspection tools:** `DNSViz`, `delv`, and `dig +dnssec` pinpoint the exact delegation link (`DS`/`DNSKEY`/`RRSIG`) where validation breaks.

---

## 5. Threat Hunting: Fast-Flux, DGA, NRD/NOD & Lookalike Domains

Drawing from SANS threat hunting courses (*SEC555*, *FOR572*) and ISC diaries:

### 5.1 Fast-Flux DNS
- **Mechanism:** Single domain rapidly rotates resolved A/AAAA IPs (often residential/compromised botnet relay nodes) with very short TTLs (minutes or seconds). **Single-flux** rotates A records; **double-flux** rotates both A records and authoritative `NS` records.
- **Hunting signals:** Abnormally low TTLs paired with high distinct-IP churn per domain over short windows, plus geographic or ASN dispersion anomalies (e.g., sudden shifts across consumer residential ISPs globally).

### 5.2 Domain Generation Algorithms (DGA)
- **Mechanism:** Malware families (e.g., GameOver Zeus, CryptoLocker, WannaCry) generate hundreds or thousands of pseudo-random domains daily to locate active C2 while bypassing static blocklists.
- **Hunting signals:**
  - Elevated Shannon entropy in second-level domain (SLD) labels.
  - High `NXDOMAIN` burst volume from a single host cycling through unregistered DGA candidates.
  - **Bigram character-frequency scoring (`freq.py`):** Created by SANS Senior Instructor **Mark Baggett** and featured on SANS ISC diaries, `freq.py` uses lightweight character-pair transition frequencies trained on normal language/domain corpora rather than heavy ML. Legitimate/pronounceable domains score high; algorithmic gibberish scores low. (`freq_server.py` exposes this as a local REST service for SIEM/Logstash enrichment.)

### 5.3 Newly Registered / Newly Observed Domains (NRD / NOD)
- **Mechanism:** Adversaries spin up fresh domains for phishing, malware delivery, or short-lived C2 before reputation feeds classify them.
- **Hunting signals:** Correlate DNS logs against WHOIS creation dates (flagging domains aged < 7–30 days, with heightened scrutiny at < 14 days) and first-seen timestamps in local passive DNS (*Newly Observed Domains* within the enterprise).

### 5.4 Typosquatting & Homograph (IDN) Lookalikes
- **Typosquatting:** Edit-distance variations, adjacent-key swaps, omitted/doubled characters targeting corporate brands (e.g., `exampel.com`).
- **Homograph attacks:** Internationalized Domain Names (IDNs) substituting visually similar Unicode scripts (e.g., Cyrillic/Greek characters for Latin), represented on the wire as Punycode (`xn--...`).
- **Hunting signals:** Monitor brand variations, Punycode prefixes (`xn--`) on internal lookups, and Certificate Transparency (CT) logs for TLS certificates issued against lookalike domains.

---

## 6. Logging, Monitoring & Blue Team SOC KPIs

### 6.1 Collection Points & Visibility
Centralize and normalize DNS telemetry from:
- Internal recursive DNS resolvers (BIND, Unbound, Windows DNS analytical logs, Infoblox)
- Cloud DNS query logs (e.g., AWS Route 53, Azure DNS)
- Passive network sensors (Zeek `dns.log`)
- Endpoint DNS telemetry (critical when DoH/DoT bypasses network forwarders)

Enrich core fields (`Timestamp`, `Client IP`, `Query Name`, `Query Type`, `Response Code`) with asset ownership, subnet/department, and criticality tier.

### 6.2 SOC / Blue Team Metrics & KPIs

| Category | Metric / KPI | Purpose / Formula |
|---|---|---|
| **Visibility & Coverage** | DNS Log Source Coverage Ratio | $\frac{\text{Active Endpoints/Subnets Forwarding DNS Logs}}{\text{Total Enterprise Endpoints/Subnets}} \times 100$ (target: 100%) |
| **Visibility & Coverage** | Shadow / Unmonitored DNS Volume | Count/bytes of outbound port 53 / 853 traffic hitting external destinations outside sanctioned internal resolvers. |
| **Detection Engineering** | DGA / Tunneling Detection Latency | Time delta from initial anomalous DNS queries to high-fidelity alert generation. |
| **Detection Engineering** | False Positive Rate (FPR) | $\frac{\text{False Positive DNS Alerts}}{\text{Total Generated DNS Alerts}} \times 100$ (drives allowlist/baseline tuning). |
| **Detection Engineering** | RPZ / Blocklist Efficacy | Volume of malicious domains blocked at DNS layer vs. reaching perimeter firewalls/proxies. |
| **Operational Process** | MTTT / MTTR (DNS Incidents) | Mean Time to Triage / Respond from suspicious DNS alert to host isolation/remediation. |
| **Operational Process** | Asset Identification Speed | Elapsed time to map an anomalous query to the responsible host and user account. |

---

## 7. Practical Blue Team / SOC Detection Playbooks

Each playbook explicitly separates **what to query**, **evaluation thresholds**, and **what is conclusive vs. inconclusive from a single vantage point**.

### Playbook A: DNS Tunneling & Exfiltration Triage
- **What to query:** Group DNS logs by `(src_ip, apex_domain)` over 5m / 1h sliding windows; compute `fqdn_len`, max label length, subdomain Shannon entropy, `unique_subdomain_count`, `qtype` distribution (`TXT`, `NULL`, `CNAME`, `A`), and `NXDOMAIN` ratio.
- **Thresholds to evaluate (tune to local baseline):**
  - `fqdn_len > 50` or label length approaching 63 octets
  - Sustained high subdomain entropy relative to normal apex baseline
  - `unique_subdomain_count` spiking for a single apex from one host (e.g., > 50–100 unique labels/window)
  - Disproportionate `TXT` / `NULL` share on outbound queries
  - `NXDOMAIN` count > 100 per source host/window (baseline-relative)
- **Conclusive vs. Inconclusive (Single Vantage Point):**
  - *Inconclusive:* Single long/high-entropy query, isolated `TXT` lookup (SPF/DKIM/DMARC), or CDN/security-product encoded lookup observed from one resolver without host/flow context.
  - *Requires corroboration / Conclusive:* Sustained multi-window pattern of unique high-entropy subdomains + anomalous qtype/byte ratio **corroborated by** endpoint process lineage, PCAP payload inspection, or egress firewall telemetry showing no corresponding benign software.

### Playbook B: DNSSEC `SERVFAIL` Outage vs. Network Fault
- **What to query:** Query the failing `(qname, qtype)` across multiple validating resolvers (including RFC 8914 Option 15 / EDE capture) and compare standard query (`CD=0`) against Checking Disabled (`CD=1`).
- **Thresholds / decision matrix:**
  - `CD=0` returns `SERVFAIL` with `OPT=15` EDE code **AND** `CD=1` returns `NOERROR` + answer → DNSSEC validation failure (check `DS` match, `RRSIG` expiration, key rollover, NTP).
  - `CD=0` and `CD=1` both fail/timeout → authoritative server reachability, routing, or ACL fault.
- **Conclusive vs. Inconclusive (Single Vantage Point):**
  - *Inconclusive:* Single validating resolver returning `SERVFAIL` without EDE or `+cd` comparison (could be local resolver clock skew or cache corruption).
  - *Conclusive (for validation fault):* Multi-resolver agreement showing `SERVFAIL` (`CD=0`) vs. `NOERROR` (`CD=1`) plus consistent delegation chain break across `DNSKEY`/`DS`/`RRSIG` trace.

### Playbook C: DGA & Newly Observed Domain Hunting
- **What to query:** Filter `NXDOMAIN` responses and first-seen apex domains; score SLD strings with Shannon entropy and bigram frequency (`freq.py`-style table trained on benign corporate/dictionary domains).
- **Thresholds to evaluate:**
  - Low bigram frequency score combined with elevated entropy
  - Single host generating bursts of distinct unregistered SLDs across 1h window
  - First-seen apex domain with WHOIS age < 14 days (or < 30 days for broader hunt)
- **Conclusive vs. Inconclusive (Single Vantage Point):**
  - *Inconclusive:* A single gibberish-looking domain or a single `NXDOMAIN` (could be user typo, internal search suffix, or Chromium/browser captive-portal randomization).
  - *Conclusive:* Repeated algorithmic SLD burst from an identified host + high `NXDOMAIN` rate + eventual `NOERROR` connection to a newly registered domain, corroborated with endpoint process/EDR telemetry.

### Playbook D: Fast-Flux & Lookalike Domain Assessment
- **What to query:** Repeatedly sample A/AAAA/NS records over time (respecting TTLs, no flooding) from authorized/passive datasets; track distinct IP count, distinct ASNs, TTL values, Punycode (`xn--`), and edit distance against protected corporate apexes.
- **Thresholds to evaluate:**
  - TTLs consistently very low (e.g., ≤ 60–300 s) with high churn of distinct IPs across unrelated/residential ASNs
  - Concurrent rotation of `NS` records (potential double-flux)
  - Edit distance ≤ 2 or mixed-script / `xn--` homograph targeting protected brand domains
- **Conclusive vs. Inconclusive (Single Vantage Point):**
  - *Inconclusive:* Low TTL alone or multi-IP A records (standard for major CDNs, cloud load balancers, and GeoDNS).
  - *Conclusive:* Rapid IP/NS churn across heterogeneous consumer/compromised ASNs outside known CDN/cloud ranges, corroborated by passive DNS history and threat intel.

### Playbook E: Cache Poisoning vs. Expected Policy (WhiteDNS 3-Gate Discipline)
- **What to query:** Cross-check suspect `(qname, qtype)` across multiple independent validating resolvers, DNSSEC chain verification, and direct authoritative query (authorized vantage points only).
- **Conclusive vs. Inconclusive (Single Vantage Point):**
  - *Inconclusive:* Discrepancy between internal and external resolvers alone (commonly caused by split-horizon DNS, GeoDNS, CDN routing, or authorized RPZ/sinkholing).
  - *Conclusive:* WhiteDNS requires **all three gates** before confirming poisoning:
    1. DNSSEC contradiction
    2. Disjoint recursive answers
    3. Authoritative disagreement

---

## 8. Concrete Extensions Recommended for WhiteDNS

Aligned directly with [CLI.md](file:///e:/WhiteDNS/docs/CLI.md) and [observations.sql](file:///e:/WhiteDNS/schema/observations.sql).

### 8.1 Extensions to `schema/observations.sql`
Current `observations`, `records`, and `findings` tables provide a clean core. To support SANS-aligned detection, DNSSEC diagnostics, and baseline-relative hunting without breaking existing columns, add:

```sql
-- Suggested additive columns / tables (SQLite/Postgres compatible)

-- 1. Enrich observations with vantage, DNSSEC EDE (RFC 8914), and lexical metrics
ALTER TABLE observations ADD COLUMN vantage_point TEXT;      -- e.g. 'internal-rec-1', 'public-1.1.1.1', 'auth'
ALTER TABLE observations ADD COLUMN cd_flag INTEGER DEFAULT 0; -- 0 or 1 (Checking Disabled differential)
ALTER TABLE observations ADD COLUMN ede_code INTEGER;        -- RFC 8914 EDNS(0) Option 15 info-code
ALTER TABLE observations ADD COLUMN ede_text TEXT;           -- RFC 8914 human-readable diagnostic text
ALTER TABLE observations ADD COLUMN apex_domain TEXT;        -- eTLD+1 for unique-subdomain aggregation
ALTER TABLE observations ADD COLUMN fqdn_len INTEGER;        -- total query length (RFC 1035 <= 255)
ALTER TABLE observations ADD COLUMN max_label_len INTEGER;   -- max single label length (RFC 1035 <= 63)
ALTER TABLE observations ADD COLUMN shannon_entropy REAL;    -- computed on subdomain/SLD
ALTER TABLE observations ADD COLUMN bigram_score REAL;       -- freq.py-style character-pair score
ALTER TABLE observations ADD COLUMN baseline_id TEXT;        -- reference to baseline snapshot used

-- 2. Enrich findings with evidence ladder & corroboration gates
ALTER TABLE findings ADD COLUMN tier TEXT;                   -- 'observation' | 'anomaly' | 'finding' | 'confirmed'
ALTER TABLE findings ADD COLUMN gates_passed TEXT;           -- JSON array e.g. ["dnssec_contradiction","disjoint_recursive","auth_disagreement"]
ALTER TABLE findings ADD COLUMN single_vantage INTEGER;      -- 1 if derived from single vantage (caps confidence)
ALTER TABLE findings ADD COLUMN evidence_ref TEXT;           -- comma-separated observation IDs or packet_sha256

-- 3. Optional baseline summary table for monitor/drift detection
CREATE TABLE IF NOT EXISTS baselines (
  id INTEGER PRIMARY KEY,
  baseline_id TEXT NOT NULL UNIQUE,
  target TEXT NOT NULL,
  vantage_point TEXT,
  nxdomain_ratio REAL,
  avg_fqdn_len REAL,
  avg_entropy REAL,
  median_ttl INTEGER,
  qtype_dist_json TEXT,
  created_at INTEGER NOT NULL
);
```

### 8.2 `whitedns audit`
Add structured SANS defense-in-depth posture checks (safe, passive/authorized only):
- **Recursive vs. authoritative separation:** Verify `RA=0` on authoritative targets and check for unintended open recursion on authorized endpoints.
- **Split-horizon / RPZ awareness:** Accept an optional policy/allowlist file (`--policy` or `--sinkhole-ips`) so expected internal overrides and sinkholes are labeled `policy_override` rather than anomalies.
- **DNSSEC lifecycle audit:** Check `DS` ↔ `DNSKEY` alignment, `RRSIG` remaining validity window (warn on nearing expiration), algorithm status, and capture RFC 8914 `OPT=15` EDE metadata.
- **Egress / encrypted DNS readiness:** Document configured resolver scope and flag unexpected public resolver bypasses when fed local/passive log inputs.

### 8.3 `whitedns faults`
Upgrade fault diagnosis from generic `SERVFAIL`/timeout reporting to root-cause classification:
- **Automatic `CD=0` vs. `CD=1` differential:** Whenever a validating resolver returns `SERVFAIL`, perform a single paired `+cd` query to distinguish DNSSEC validation faults from reachability/routing faults.
- **RFC 8914 Option 15 (EDE) extraction:** Parse and surface `ede_code` and `ede_text` directly in CLI output and JSONL/SQL records.
- **Delegation-chain pinpointing:** Pair with `dnssec-path` to identify the exact broken link (orphaned `DS`, expired `RRSIG`, missing glue, or clock-skew indicator).

### 8.4 `whitedns monitor` / `baseline` Workflows (and `dga`, `detect`)
*(Note: `baseline` exists today in `collect`; `monitor` represents a natural recurring/scheduled extension built on top of `baseline` snapshots.)*
- **Baseline creation (`whitedns baseline`):** Compute and persist per-target/per-vantage distributions in the `baselines` table: `nxdomain_ratio`, `fqdn_len` percentiles, `shannon_entropy` baseline, `qtype` mix (`A`/`AAAA`/`HTTPS`/`TXT`/`NULL`/`CNAME`), and median TTLs.
- **Drift & beacon evaluation (`whitedns monitor` / `detect`):** Compare new observation windows against the stored `baseline_id` using Farnham's two pillars—flagging:
  - Sudden `unique_subdomain_count` spikes per `apex_domain`
  - Sustained `fqdn_len` / `shannon_entropy` outliers
  - Disproportionate `TXT`/`NULL` shifts and `NXDOMAIN` ratio spikes
  - TTL collapse + multi-IP/ASN churn (fast-flux indicator)
- **Lightweight DGA scoring (`whitedns dga`):** Support an optional local bigram frequency table (inspired by Mark Baggett's `freq.py`) alongside Shannon entropy so `whitedns dga` remains fast, offline-capable, and explainable in C++17.
- **Evidence-gate enforcement:** Cap findings marked `single_vantage=1` at `tier="anomaly"` or low/medium-confidence `finding`—never `confirmed`.

---

## 9. Sources & References

All sources below were retrieved via `search_web` during this research session (titles, authors, dates, and URLs reflect verified search results):

1. **Greg Farnham** (advised by Antonios Atlasis), *"Detecting DNS Tunneling"*, SANS Institute Reading Room / GIAC GCIA Gold Certification Technical Paper (March 2013) — [SANS Whitepaper Archive](https://www.sans.org/white-papers/)
2. **Steve Jaworski**, *"Using Splunk to Detect DNS Tunneling"*, SANS Institute Whitepaper (June 2016) — [SANS Whitepaper Archive](https://www.sans.org/white-papers/)
3. **John Pescatore**, *"A DNS Security Architecture as SecOps Force Multiplier"*, SANS Institute Whitepaper & Webcast — [SANS Whitepaper Archive](https://www.sans.org/white-papers/)
4. **Guy Bruneau**, *"DNS Sinkhole"*, SANS Institute / GIAC Technical Paper — [SANS Whitepaper Archive](https://www.sans.org/white-papers/)
5. **SANS Internet Storm Center (ISC)**, *"DNS Option 15: Debugging DNSSEC Errors"* (RFC 8914 Extended DNS Errors / `SERVFAIL` diagnostics) — [RFC 8914 (RFC Editor)](https://www.rfc-editor.org/rfc/rfc8914.html) (referenced alongside ISC diary coverage at `isc.sans.edu`)
6. **Mark Baggett** (SANS Senior Instructor), `freq.py` / `freq_server.py` (bigram character-frequency randomness & DGA detection tool publicized via SANS ISC diaries) — [MarkBaggett/freq (GitHub)](https://github.com/MarkBaggett/freq) and [sans-blue-team/freq.py (GitHub)](https://github.com/sans-blue-team/freq.py)
7. **SANS Institute Curricula Referenced in Search Results:**
   - *SEC530: Defensible Security Architecture and Engineering* (split-horizon, RPZ, sinkholing, egress DNS filtering)
   - *SEC555 / FOR572* (DNS threat hunting, Zeek/NSM, Fast-Flux, DGA, NRD)
   - *SEC573: Automating Information Security with Python* (Mark Baggett)
   - *FOR498: Digital Acquisition and Rapid Triage*, *FOR589: Cybercrime Investigations*, *FOR668: Threat Hunting and Data Analysis* (DNS cache preservation, transaction logging, pDNS, PEAK hypothesis-driven hunting)
