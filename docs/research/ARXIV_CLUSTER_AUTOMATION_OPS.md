# WhiteDNS arXiv Cluster Survey: Security Automation, Autonomous SOC, Formal Verification, Anomaly Pipelines & Internet-Scale Measurement

> **Scope:** 22 unique new verified arXiv papers (2021–2026) extending the baseline survey in [`ARXIV_RESEARCH.md`](ARXIV_RESEARCH.md) with zero arXiv ID overlap. Covers formal verification & differential testing, open resolvers / anycast / transport measurement, dangling-DNS automation, autonomous SOC & alert-triage agents, CTI knowledge graphs, concept-drift resilience, and DoH exfiltration pipelines.  
> **Verification note:** Every arXiv paper below was verified via `search_web` against `arxiv.org` records in this session. Non-arXiv seminal venue papers (`GRoot`, SIGCOMM 2020; `DNSMaude`, SIGCOMM 2023) are explicitly marked as companion references and excluded from the arXiv count and `[arxiv:...]` knowledge graph edges.

---

## 1. Summary Table (22 Unique New Verified arXiv Papers)

| arXiv ID | Year | Title | Sub-domain | Core Method | Key Metric/Result | WhiteDNS Module |
|---|---|---|---|---|---|---|
| [2512.11431](https://arxiv.org/abs/2512.11431) | 2025 | *Mind the Gap: Cross-RFC Formal Analysis Exposes DNSSEC's Hidden Vulnerabilities* | Formal Verification & DNSSEC | SAPIC+ symbolic cross-RFC model + active scan | Found cross-zone wildcard cache poisoning (`AD=1`), 4/4 major optimizing resolvers affected, 2 availability flaws, 3 rediscovered attacks, 4 RFC updates proposed; >2.2M open resolvers measured | `DnssecPath`, `PoisonProof`, `PoisonClassifier`, `StateMachine` |
| [2310.03202](https://arxiv.org/abs/2310.03202) | 2023 | *ResolverFuzz: Automated Discovery of DNS Resolver Vulnerabilities with Query-Response Fuzzing* | Differential Testing & Fuzzing | Constrained stateful PCFG + byte-mutation query-response fuzzing + differential testing | 6 DNS implementations × 4 modes; 23 vulnerabilities found, 19 confirmed/fixed, 15 CVEs assigned | `ci/scan.sh`, `PoisonClassifier`, `ResolverEngine`, `ProtocolEngine` |
| [2511.02559](https://arxiv.org/abs/2511.02559) | 2025 | *Janus: Leveraging Incremental Computation for Efficient DNS Verification* | Incremental Formal Verification | Match-action table modeling, label-compressed BDD Local Equivalence Classes (LECs), incremental re-verification | Evaluated on >6M resource records; up to 255.7× peak speedup and 6,046× LEC reduction | `FrameworkAudit`, `Store`, `Monitor` |
| [2411.10188](https://arxiv.org/abs/2411.10188) | 2024 | *Reachability Analysis of the Domain Name System* | Formal Verification & Decidability | Recursive communicating processes with timers, semigroup prefix-testable alphabet abstraction, generalized bisimulation → pushdown systems | First decision procedure for DNS verification; `2ExpTime` complexity; models amplification & rewrite blackholing | `StateMachine`, `ChainTools`, `FrameworkAudit` |
| [2110.02224](https://arxiv.org/abs/2110.02224) | 2021 | *Transparent Forwarders: An Unnoticed Component of the Open DNS Infrastructure* | Open Resolver Measurement | Internet-scale ODNS scanning distinguishing source-IP-preserving transparent forwarders | Transparent forwarders = 26% (~563K) of ODNS (vs. 72% recursive ~1.5M, 2% other ~32K); 80% of India's ODNS | `ResolverIntel`, `Monitor`, `ThreatEngine` |
| [2510.18572](https://arxiv.org/abs/2510.18572) | 2025 | *Forward to Hell? On the Potentials of Misusing Transparent DNS Forwarders in Reflective Amplification Attacks* | Open Resolver Amplification | Empirical amplification measurement of transparent forwarders relaying into anycast resolvers | Conservative 40× BAF (80×+ in DNSSEC rollover cases); >14× more traffic vs. recursive forwarders; up to 14× anycast scaling; 1.43 Gbit/s from one forwarder | `StatDetect`, `FrameworkAudit`, `ResolverIntel` |
| [2503.20554](https://arxiv.org/abs/2503.20554) | 2025 | *LACeS: An Open, Fast, Responsible, and Efficient Longitudinal Anycast Census System* | Anycast DNS Measurement | Distributed multi-protocol probing (DNS/UDP, TCP SYN/ACK, IPv6) with latency & TP/TN/FP/FN validation | 17+ months of daily censuses; 32-node global testbed; >60% of detected anycast IPs cross-checked against operator ground truth | `Monitor`, `QueryControl`, `Topology` |
| [2502.05763](https://arxiv.org/abs/2502.05763) | 2025 | *Public DNS Resolvers Meet Content Delivery Networks: A Performance Assessment of the Interplay* | Resolver / CDN / ECS Measurement | Active measurement of Google, OpenDNS, Cloudflare, Quad9 vs. ISP resolvers across IPv4/IPv6 & ECS | Google/OpenDNS closed CDN mapping gap (lower raw cache hit rates vs. Cloudflare/Quad9); Quad9 lagged on 3/4 CDNs; IPv6 penalty stayed just below Happy Eyeballs fallback | `QueryControl`, `Monitor`, `PoisonClassifier` |
| [2208.04999](https://arxiv.org/abs/2208.04999) | 2022 (rev. 2025) | *Global Measurements of the Availability and Response Times of Public Encrypted DNS Resolvers* | Encrypted Resolver Measurement | Longitudinal global probing of mainstream vs. non-mainstream DoH/encrypted resolvers | Non-mainstream resolvers suffer high distant-vantage latency due to lack of anycast/geo-replication | `QueryControl`, `DohClient`, `Monitor` |
| [2205.00746](https://arxiv.org/abs/2205.00746) | 2022 | *Measuring DNS over TCP in the Era of Increasing DNS Response Sizes: A View from the Edge* | Transport / DoTCP Measurement | Edge-to-recursive DoTCP vs. DoUDP latency, failure rate, and TCP optimization survey | DoTCP relative latency increase <37% for most resolvers; quantifies fallback timeouts & TCP Fast Open/reuse | `QueryControl`, `Transport`, `DnssecPath` |
| [2403.19368](https://arxiv.org/abs/2403.19368) | 2024 | *Cloudy with a Chance of Cyberattacks: Dangling Resources Abuse on Cloud Platforms* | Dangling DNS Longitudinal Abuse | Multi-year longitudinal DNS & cloud-asset tracking of dangling resource lifecycles | 20,904 real-life hijacked cloud resources; 33% persisted >65 days (others up to 15 days); 75% abused for Blackhat SEO | `Monitor`, `Store`, `ThreatFeeds`, `FrameworkAudit` |
| [2409.01887](https://arxiv.org/abs/2409.01887) | 2024 | *Detecting and Measuring Security Implications of Entangled Domain Verification in CDN* | Subdomain Takeover / CDN Automation | Automated `DVAHunter` crawler/detector for Absence/Entangled Domain Verification (DVA) in CDNs | 39/45 major CDNs lacked proper verification; >332,700 vulnerable subdomains across ~89M Tranco Top-1M subdomains | `SubdomainScanner`, `FrameworkAudit`, `ThreatEngine` |
| [2604.27321](https://arxiv.org/abs/2604.27321) | 2026 | *Toward Autonomous SOC Operations: End-to-End LLM Framework for Threat Detection, Query Generation, and Resolution in Security Operations* | Autonomous SOC / SOAR | Ensemble LLM threat detection + syntax-constrained query generation (AQL / YARA-L) + RAG resolution | Evaluated on recall/F1 and SOC KPIs (MTTD/MTTR); compressed manual triage from hours to <10 minutes | `SiemExport`, `ThreatEngine`, `FrameworkAudit` |
| [2610.10608](https://arxiv.org/abs/2610.10608) | 2026 | *From Investigation Failures to Reliable SOC Agents: Understanding and Improving LLM-Based Alert Triage* | Reliable SOC Agent Triage | `Alert-Bench` failure analysis + multi-agent `AIDA` (Adversarial Investigation & Dialectical Analysis) with explicit audit ledger | Unconstrained single agents missed 40–70% of real threats (empty searches → premature dismissal); `AIDA` achieved F1 = 0.958 | `StateMachine`, `PoisonProof`, `SiemExport` |
| [2605.08316](https://arxiv.org/abs/2605.08316) | 2026 | *AI-Driven Security Alert Screening and Alert Fatigue Mitigation in Security Operations Centers: A Survey* | Alert Screening & Fatigue Survey | Taxonomy across filtering, triage, correlation, and GenAI augmentation | Finds algorithmic work outpaces operational validation; calls for standardized datasets, adversarial & governance controls | `SiemExport`, `StateMachine`, `FrameworkAudit` |
| [2510.00311](https://arxiv.org/abs/2510.00311) | 2025 | *CORTEX: Collaborative LLM Agents for High-Stakes Alert Triage* | Multi-Agent Alert Triage | Role-split collaborative agents (behavior-analysis, evidence-gathering, reasoning) + production SOC trace dataset | Cuts false positives vs. single-agent LLMs against ~99% baseline SIEM noise while preserving auditable step traces | `SiemExport`, `StateMachine`, `Monitor` |
| [2505.09843](https://arxiv.org/abs/2505.09843) | 2025 (rev. 2026) | *Automated Alert Classification and Triage (AACT): An Intelligent System for the Prioritisation of Cybersecurity Alerts* | Automated Alert Triage | Real-time supervised learning from historical analyst dispositions for auto-closure/prioritization | Evaluated across millions of production alerts; 61% analyst queue reduction with 1.36% false-negative rate | `SiemExport`, `Store`, `StateMachine` |
| [2604.25846](https://arxiv.org/abs/2604.25846) | 2026 | *Towards Agentic Investigation of Security Alerts* | Agentic Alert Investigation | Tool-constrained LLM querying structured Suricata logs via SQL + grep instead of raw unstructured blobs | Structured query tooling sharply improves accuracy over raw log parsing | `SiemExport`, `Store`, `Monitor` |
| [2212.10388](https://arxiv.org/abs/2212.10388) | 2022 | *ThreatKG: An AI-Powered System for Automated Open-Source Cyber Threat Intelligence Gathering and Management* | CTI Knowledge Graph Automation | AI-powered OSINT ingestion + NER/relation extraction with data programming | Relation extraction F1 = 85% (up from 79% w/o data programming); >347K entities, >1.73M relations; daily updates <30 s | `ThreatFeeds`, `GraphIntel`, `Store` |
| [2606.01208](https://arxiv.org/abs/2606.01208) | 2026 | *ANCHOR: Schema-Agnostic Threat Knowledge Graph Construction via Hybrid Ontology Discovery for Cyber Threat Intelligence* | Schema-Agnostic CTI KG | Search-and-navigate hybrid ontology discovery (UCO/STIX/MALOnt) + SHACL schema validation | Substantially improves entity/predicate ontology typing across local & API LLMs with formal SHACL compliance | `SiemExport`, `ThreatFeeds`, `GraphIntel` |
| [2605.10436](https://arxiv.org/abs/2605.10436) | 2026 | *DRIFT: Drift-Resilient Invariant-Feature Transformer for DGA Detection* | Concept Drift / Longitudinal DGA | Hybrid char + subword tokenization + multi-task self-supervised pre-training; forward-chaining eval | 9-year DGArchive study (2017–2025); outperforms baselines against temporal concept drift | `StatDetect`, `Intelligence`, `Monitor` |
| [2512.20423](https://arxiv.org/abs/2512.20423) | 2025 | *Evasion-Resilient Detection of DNS-over-HTTPS Data Exfiltration: A Practical Evaluation and Toolkit* | DoH Anomaly Detection Pipeline | Containerized `DoHExfTlk` toolkit benchmarking threshold rules vs. ML under chunking/padding/resolver rotation | Fixed thresholds & logistic regression degrade under evasion; tree/ensemble ML more robust except low-and-slow evasion | `OdohLeakModels`, `StatDetect`, `ci/scan.sh` |

> **Companion non-arXiv formal-verification references (for context only; not counted above):**  
> - **GRoot:** Kakarla et al., *"GRoot: Proactive Verification of DNS Configurations"*, ACM SIGCOMM 2020, DOI: [10.1145/3387514.3405871](https://doi.org/10.1145/3387514.3405871) — Static zone-file verification via query equivalence classes and symbolic execution (abstracts caching/recursion).  
> - **DNSMaude:** Liu et al., *"A Formal Framework for End-to-End DNS Resolution"*, ACM SIGCOMM 2023, DOI: [10.1145/3603269.3604870](https://doi.org/10.1145/3603269.3604870) — Executable Maude rewrite-logic model covering caching, recursion, and quantitative amplification via bounded/statistical model checking.

---

## 2. Detailed Technical Notes per Paper

### 2.1 Formal Verification & Differential Testing

#### [arXiv:2512.11431](https://arxiv.org/abs/2512.11431) — *Mind the Gap: Cross-RFC Formal Analysis Exposes DNSSEC's Hidden Vulnerabilities* (2025)
- **Authors:** Qifan Zhang, Zilin Shen, Imtiaz Karim, Elisa Bertino, Daiping Liu, Zhou Li.
- **Verification invariants:** Formalizes DNSSEC stateful caching, fine-grained concurrency, and crypto primitives in **SAPIC+** to verify four core properties: data origin authenticity, integrity, chain of trust, and authenticated denial of existence.
- **Key gap discovered:** A **cross-RFC interaction flaw** in **wildcard expansion** enables *Cross-Zone Wildcard Cache Poisoning*—a malicious zone operator injects forged answers for unrelated zones that resolvers cache and return as `AD=1` (authentic). All 4 major resolvers implementing the affected caching optimization accepted the malformed wildcard material. Also found 2 cross-RFC availability flaws, rediscovered 3 known attack classes, and proposed updates across 4 RFCs, alongside active IPv4 scanning of >2.2M open resolvers.
- **WhiteDNS operational lesson:** Do **not** treat a single resolver's `AD=1` bit as unconditional ground truth. `PoisonProof` and `DnssecPath` should record whether an answer originated from wildcard synthesis (label count mismatch between `RRSIG.labels` and owner name labels) and cross-check independently against authoritative `AA=1` responses and signature chains.

#### [arXiv:2310.03202](https://arxiv.org/abs/2310.03202) — *ResolverFuzz: Automated Discovery of DNS Resolver Vulnerabilities with Query-Response Fuzzing* (2023)
- **Authors:** Qifan Zhang, Xuesong Bai, Xiang Li, Haixin Duan, Qi Li, Zhou Li.
- **Differential testing loop:** Uses constrained stateful fuzzing over *short query-response sequences* (informed by historical CVE analysis), combining Probabilistic Context-Free Grammars (PCFGs) with byte-level mutations. Detects non-crash logic bugs (cache poisoning, DoS/resource exhaustion) via **differential comparison and response clustering** across implementations.
- **Results:** Across 6 mainstream DNS implementations in 4 resolver modes, uncovered 23 vulnerabilities (19 confirmed/fixed, 15 CVEs).
- **WhiteDNS operational lesson:** Adapt ResolverFuzz's short-sequence differential oracle as a CI regression harness (`ci/scan.sh` / unit test corpus) comparing WhiteDNS's wire parser (`Wire.cpp`), `DnssecPath`, and `PoisonClassifier` outputs against golden fixtures and multi-resolver disagreement clusters.

#### [arXiv:2511.02559](https://arxiv.org/abs/2511.02559) — *Janus: Leveraging Incremental Computation for Efficient DNS Verification* (2025)
- **Authors:** Yao Wang, Kexin Yu, Wenyun Xu, Kaiqiang Hu, Ziyi Wang, Lizhao You, Qiang Su, Dong Guo, Haizhou Du, Wanjian Feng, Qingyu Song, Linghe Kong, Qiao Xiang, Jiwu Shu.
- **Continuous verification & drift:** Models each nameserver as a match-action table, compresses variable-length domain labels via hashmap integer IDs to shrink BDD encodings from `255×8` bits down to `n·⌈log₂(m)⌉ + r`, and partitions queries into **Local Equivalence Classes (LECs)**. On config updates, **incremental verification** re-checks only impacted LECs.
- **Results:** Across real-world datasets (>6M resource records), achieved up to **255.7× peak speedup** and **6,046× LEC reduction**.
- **WhiteDNS operational lesson:** In continuous `Monitor` / `FrameworkAudit` runs, hash normalized zone/RRset slices in `Store` and re-run expensive deep checks (full DNSSEC chain walks, multi-resolver diffs, GRC workpaper rebuilds) only when RRset digests or delegation edges change.

#### [arXiv:2411.10188](https://arxiv.org/abs/2411.10188) — *Reachability Analysis of the Domain Name System* (2024)
- **Authors:** Dhruv Nevatia, Si Liu, David Basin.
- **Verification invariants:** Formalizes DNS as recursive communicating processes with **timers** and an infinite message alphabet; applies semigroup prefix-testable algebraic abstraction + generalized bisimulation to reduce verification to pushdown systems. Establishes **decidability** with `2ExpTime` complexity and models amplification and rewrite blackholing.
- **WhiteDNS operational lesson:** Explicitly model **bounded timer/TTL expiration** and **rewrite-loop / delegation-cycle termination** in `ChainTools` and `StateMachine` so `Timeout` / `NetworkError` execution states never masquerade as resolved or benign security states.

---

### 2.2 Open Resolvers, Anycast, CDN Interplay & Transport Measurement

#### [arXiv:2110.02224](https://arxiv.org/abs/2110.02224) — *Transparent Forwarders: An Unnoticed Component of the Open DNS Infrastructure* (2021)
- **Authors:** Marcin Nawrocki, Maynard Koch, Thomas C. Schmidt, Matthias Wählisch.
- **Measurement methodology:** Differentiates recursive resolvers from **transparent DNS forwarders**, which relay packets *without* rewriting the source IP address—causing standard IP-matching scanners (Shadowserver, Shodan) to undercount them.
- **Results:** Out of the measured ODNS population, recursive resolvers comprised 72% (~1.5M), **transparent forwarders 26% (~563K)**, and other forwarders 2% (~32K). Concentration varies drastically by geography (80% in India).
- **WhiteDNS operational lesson:** Do not rely purely on queried endpoint IP matching during resolver discovery/auditing; flag responses whose effective resolver identity or EDNS/NSID metadata diverges from the target IP as potential transparent forwarders.

#### [arXiv:2510.18572](https://arxiv.org/abs/2510.18572) — *Forward to Hell? On the Potentials of Misusing Transparent DNS Forwarders in Reflective Amplification Attacks* (2025)
- **Authors:** Maynard Koch, Florian Dolzmann, Thomas C. Schmidt, Matthias Wählisch.
- **Measurement & threat model:** Shows transparent forwarders funnel spoofed queries straight into powerful backend anycast resolvers, bypassing local rate limits and firewall shielding.
- **Results:** Conservative **40×** amplification baseline (80×+ during DNSSEC key rollovers); transparent forwarders generated **>14× more traffic** than recursive forwarders under equivalent conditions; anycast scaling added **up to a 14× factor**; a single forwarder achieved **1.43 Gbit/s** toward a victim.
- **WhiteDNS operational lesson:** Extend `StatDetect` and `FrameworkAudit` to flag both high byte-level BAF (`resp_bytes / req_bytes ≥ 40` warning, `≥ 80` critical during dual-key DNSSEC windows) and anycast-backed forwarder amplification paths.

#### [arXiv:2503.20554](https://arxiv.org/abs/2503.20554) — *LACeS: An Open, Fast, Responsible, and Efficient Longitudinal Anycast Census System* (2025)
- **Authors:** Remi Hendriks, Matthew Luckie, Mattijs Jonker, Raffaele Sommese, Roland van Rijswijk-Deij.
- **Continuous monitoring loop:** Distributed multi-protocol probing across **DNS over UDP**, TCP SYN/ACK, and IPv6 with latency triangulation; explicitly tracks TP/TN/FP/FN (accounting for ECMP and route churn) across 17+ months of daily censuses.
- **Validation:** 32-node global testbed + RIPE Atlas latency checks + >60% of detected anycast addresses cross-checked against operator ground truth.
- **WhiteDNS operational lesson:** When `Monitor` tracks RTT shifts on public resolvers, record **anycast catchment stability** and transport protocol (`udp`/`tcp`/`ipv6`) alongside RTT so route/ECMP flips are suppressed rather than flagged as poisoning anomalies.

#### [arXiv:2502.05763](https://arxiv.org/abs/2502.05763) — *Public DNS Resolvers Meet Content Delivery Networks: A Performance Assessment of the Interplay* (2025)
- **Authors:** Nicholas Kernan, Joey Li, Rami Al-Dalky, Michael Rabinovich.
- **False-positive suppression insight:** Evaluates Google, OpenDNS, Cloudflare, and Quad9 vs. ISP resolvers across IPv4/IPv6 and EDNS Client Subnet (ECS). Google and OpenDNS lagged Cloudflare/Quad9 on raw DNS latency due to lower cache hit rates, yet matched ISP resolvers on CDN edge mapping; Quad9 lagged on 3/4 CDNs. Crucially, **IPv6 mapping penalties** stayed just below Happy Eyeballs fallback thresholds.
- **WhiteDNS operational lesson:** Separate **resolver cache-miss latency** and **IPv6/ECS CDN steering variance** from anomaly scoring inside `QueryControl` and `PoisonClassifier`, preventing false divergence/latency alarms on dual-stack CDN domains.

#### [arXiv:2208.04999](https://arxiv.org/abs/2208.04999) — *Global Measurements of the Availability and Response Times of Public Encrypted DNS Resolvers* (2022, rev. 2025)
- **Authors:** Ranya Sharma, Nick Feamster.
- **Longitudinal monitoring:** Measures global availability and response times of mainstream vs. non-mainstream public encrypted DNS (DoH) resolvers from distributed vantage points.
- **Key finding:** Non-mainstream encrypted resolvers show sharply elevated response latency from distant vantage points because they typically lack anycast/geo-replication.
- **WhiteDNS operational lesson:** `QueryControl` should apply **per-resolver, transport-aware RTT targets** (separating unicast vs. anycast DoH resolvers) instead of a single global latency threshold.

#### [arXiv:2205.00746](https://arxiv.org/abs/2205.00746) — *Measuring DNS over TCP in the Era of Increasing DNS Response Sizes: A View from the Edge* (2022)
- **Authors:** Mike Kosek, Trinh Viet Doan, Simon Huber, Vaibhav Bajpai.
- **Edge transport telemetry:** Benchmarks DoTCP vs. DoUDP response time, failure rates, and TCP optimizations (Fast Open, connection reuse) as DNSSEC/modern RRsets push responses past UDP caps.
- **Key finding:** Relative DoTCP latency increase was **<37%** for most resolvers, but timeout/failure pockets persist at the edge.
- **WhiteDNS operational lesson:** Treat `TC=1` (truncation) → TCP fallback latency deltas up to ~37% as expected baseline inside `QueryControl` and `Monitor`; alert only on **TCP fallback failures** (`ExecStatus::Timeout` / `NetworkError`) that break large DNSSEC or future PQC responses.

---

### 2.3 Dangling DNS & Subdomain Takeover Automation

#### [arXiv:2403.19368](https://arxiv.org/abs/2403.19368) — *Cloudy with a Chance of Cyberattacks: Dangling Resources Abuse on Cloud Platforms* (2024)
- **Authors:** Jens Frieß, Tobias Gattermayer, Nethanel Gelernter, Haya Schulmann, Michael Waidner.
- **Longitudinal tracking:** Tracks DNS records and cloud-hosted targets over multi-year windows to measure real-world dangling resource exploitation lifecycles.
- **Results:** **20,904 hijacked cloud resources**; while some hijacks lasted up to 15 days, **33% persisted >65 days**; **75%** of observed abuse involved Blackhat SEO.
- **WhiteDNS operational lesson:** Persisting historical `CNAME`/`A`/`AAAA` targets in `Store` enables **drift-over-time dangling-record detection**—escalating records whose cloud target flips to unassigned/NXDOMAIN/error banners or changes owner fingerprint, instead of relying on single-snapshot scans.

#### [arXiv:2409.01887](https://arxiv.org/abs/2409.01887) — *Detecting and Measuring Security Implications of Entangled Domain Verification in CDN* (2024)
- **Authors:** Ziyu Lin, Zhiwei Lin, Ronghai Guo, Jiaming Chen, Min Zhang, Xiapu Luo, Tao Yang, Zhenkai Cao, Robert H. Deng.
- **Automated detection loop:** Introduces `DVAHunter` to systematically probe CDN onboarding and forwarding workflows for Absence/Entangled Domain Verification (DVA) vulnerabilities.
- **Results:** **39 of 45 major CDNs** lacked proper domain verification (and existing checks were bypassable); **>332,700 vulnerable subdomains** found across ~89M Tranco Top-1M subdomains, enabling domain fronting / hijacking.
- **WhiteDNS operational lesson:** Add an automated check in `SubdomainScanner` / `FrameworkAudit` that flags subdomains pointing via `CNAME` to shared multi-tenant CDN edges lacking active origin/verification TXT binding or presenting orphan CDN host-header responses.

---

### 2.4 Autonomous SOC, Alert Triage, False-Positive Suppression & CTI Knowledge Graphs

#### [arXiv:2604.27321](https://arxiv.org/abs/2604.27321) — *Toward Autonomous SOC Operations: End-to-End LLM Framework for Threat Detection, Query Generation, and Resolution in Security Operations* (2026)
- **Authors:** Md Hasan Saju, Akramul Azim.
- **Automation loop:** Combines ensemble threat detection, **syntax-constrained query generation** (AQL for QRadar, YARA-L for Google SecOps), and RAG-grounded incident resolution.
- **Results:** Evaluated on recall/F1 and SOC KPIs (MTTD/MTTR); reduced average manual incident triage from **hours to under 10 minutes**.
- **WhiteDNS operational lesson:** Pair `SiemExport` (`format_zeek_dns_json`, `format_sigma_json`) with **syntax-validated query templates** (Sigma / AQL / YARA-L) emitted strictly from deterministic WhiteDNS fields (`wdns_*`), eliminating hand-translated detection rules.

#### [arXiv:2610.10608](https://arxiv.org/abs/2610.10608) — *From Investigation Failures to Reliable SOC Agents: Understanding and Improving LLM-Based Alert Triage* (2026)
- **Authors:** Saimon Amanuel Tsegai, Alex Kantchelian, Danfeng (Daphne) Yao, Peng Gao.
- **Failure-mode discovery:** Via `Alert-Bench`, shows unconstrained single-agent LLM triage systems suffer **40–70% false-negative rates** because **empty query results prematurely trigger alert dismissal**!
- **Architectural fix:** **AIDA** (Adversarial Investigation and Dialectical Analysis) introduces an **explicit audit ledger** and an adversarial challenge step before closing any alert, reaching **F1 = 0.958**.
- **WhiteDNS operational lesson:** Directly validates WhiteDNS's epistemic invariant: **`ExecStatus::Timeout` / empty answer / `INCONCLUSIVE` must NEVER auto-transition a finding to `FindingState::Resolved` or `Suppressed`!** Encode an explicit `audit_ledger` transition log in `StateMachine` / `Store` distinguishing "checked & clean" from "no telemetry returned."

#### [arXiv:2605.08316](https://arxiv.org/abs/2605.08316) — *AI-Driven Security Alert Screening and Alert Fatigue Mitigation in Security Operations Centers: A Survey* (2026)
- **Authors:** Samuel Ndichu, Tao Ban, et al.
- **Taxonomy & governance:** Structures SOC alert-fatigue defenses across **filtering → triage → correlation → GenAI augmentation**. Warns that algorithmic novelty has outpaced operational validation, recommending standardized benchmarks, adversarial testing, and governance controls.
- **WhiteDNS operational lesson:** Map WhiteDNS's pipeline explicitly to those four stages (`FilterEngine` + `SuppressionRule` → `StateMachine` / `PoisonClassifier` → `GraphIntel` / `Intelligence` → structured `SiemExport` / `grc.workpaper.v2` for human/agent review) with mandatory suppression expiry (`expires_utc`) and justification fields already modeled in `SiemExport.h`.

#### [arXiv:2510.00311](https://arxiv.org/abs/2510.00311) — *CORTEX: Collaborative LLM Agents for High-Stakes Alert Triage* (2025)
- **Authors:** Bowen Wei, Yuan-Shen Tay, Howard Liu, Jinhao Pan, Kun Luo, Ziwei Zhu, Christopher T. Jordan.
- **Multi-agent separation of duties:** Splits triage across specialized **behavior-analysis**, **evidence-gathering**, and **reasoning** agents operating over real tool outputs, targeting ~99% SIEM false-positive noise while keeping auditable step traces. Also releases a production-grade dataset of step-by-step analyst investigations.
- **WhiteDNS operational lesson:** Mirror this role separation inside WhiteDNS exports: emit separate evidence blocks for (a) temporal/behavioral signals (`Monitor` RTT/churn/SPRT), (b) active verification outputs (`DnssecPath`, `aa_sets`, `ThreatFeeds`), and (c) deterministic verdict gates (`PoisonProof`) so downstream SOC automation cannot conflate inference with evidence.

#### [arXiv:2505.09843](https://arxiv.org/abs/2505.09843) — *Automated Alert Classification and Triage (AACT): An Intelligent System for the Prioritisation of Cybersecurity Alerts* (2025, rev. 2026)
- **Authors:** Melissa Turcotte, François Labrèche, Serge-Olivier Paquette.
- **Production false-positive suppression:** Learns from historical analyst dispositions to auto-close recurring benign noise in real time inside MDR/SOC pipelines.
- **Results:** Evaluated on millions of production alerts; achieved **61% analyst queue reduction** with only **1.36% false-negative rate**.
- **WhiteDNS operational lesson:** Persist analyst/CI disposition outcomes (`Resolved`, `Suppressed` with `rule_id`, `domain_pattern`, `expires_utc`, `justification`) in `Store` so repeated benign findings (e.g., authorized CDN geo-steering or sinkholes via `is_authorized_sinkhole`) can be safely triaged while auditing FN drift periodically.

#### [arXiv:2604.25846](https://arxiv.org/abs/2604.25846) — *Towards Agentic Investigation of Security Alerts* (2026)
- **Authors:** Even Eilertsen, Vasileios Mavroeidis, Gudmund Grov.
- **Structured tool-use invariant:** Constrains LLM investigation agents to **structured SQL queries** over Suricata logs and targeted grep rather than raw unstructured log ingestion, substantially increasing analytical accuracy.
- **WhiteDNS operational lesson:** Maintain strict machine-readable JSON/JSONL schemas (`whitedns.framework.v1`, `whitedns.grc.workpaper.v2`, Zeek/ECS `SiemEvent`) and deterministic Prometheus text output rather than free-text logs as the contract for any downstream SOC agent or SOAR playbook.

#### [arXiv:2212.10388](https://arxiv.org/abs/2212.10388) — *ThreatKG: An AI-Powered System for Automated Open-Source Cyber Threat Intelligence Gathering and Management* (2022)
- **Authors:** Peng Gao, Xiaoyuan Liu, Edward Choi, Sibo Ma, Xinyu Yang, Zhengjie Ji, Zilin Zhang, Dawn Song.
- **Automated CTI pipeline:** End-to-end OSINT CTI ingestion with NER and relation extraction enhanced by weak supervision / data programming.
- **Results:** Relation extraction F1 = **85%** (vs. 79% without data programming); graph scaled to **>347K entities** and **>1.73M relations** with daily incremental pipeline updates in **<30 seconds**.
- **WhiteDNS operational lesson:** Expand `ThreatFeeds` beyond a single `local_urlhaus` lookup into a versioned, incrementally refreshed local indicator store (`Store` + TTL expiration) feeding `GraphIntel` so indicators link `domain → IP → ASN → campaign/feed`.

#### [arXiv:2606.01208](https://arxiv.org/abs/2606.01208) — *ANCHOR: Schema-Agnostic Threat Knowledge Graph Construction via Hybrid Ontology Discovery for Cyber Threat Intelligence* (2026)
- **Authors:** Seonwoo Kim, Jinwoo Kim, Daegyu Kang, Daeseong Kim, Insup Lee.
- **Schema validation invariant:** Decouples CTI extraction from brittle hard-coded schemas via search-and-navigate hybrid ontology discovery over **UCO / STIX / MALOnt**, paired with **SHACL validation** to enforce formal semantic compliance.
- **WhiteDNS operational lesson:** Validate `export_stix21_bundle()` outputs in CI (`ci/scan.sh`) against STIX 2.1 JSON schema / semantic constraints (valid `valid_from_utc`, pattern syntax, confirmed-only gating, sanitized domain indicators) before publishing feeds downstream.

---

### 2.5 Concept Drift & Continuous Anomaly Detection Pipelines

#### [arXiv:2605.10436](https://arxiv.org/abs/2605.10436) — *DRIFT: Drift-Resilient Invariant-Feature Transformer for DGA Detection* (2026)
- **Authors:** Chaeyoung Lee, Chaeri Jung, Seonghoon Jeong.
- **Longitudinal drift handling:** 9-year longitudinal evaluation on **DGArchive (2017–2025)** using **forward-chaining splits** (never random k-fold, which leaks future families!). Combines character-level + subword-level tokenization with multi-task self-supervised pre-training.
- **Result:** Consistently outperforms baseline DGA detectors under multi-year temporal concept drift.
- **WhiteDNS operational lesson:** Even for lightweight C++17 lexical heuristics (`Intelligence::print_dga`, `StatDetect`), **evaluate threshold calibration using forward-chaining time windows** against dated benign/malicious domain snapshots, and monitor alert-rate drift continuously in Prometheus.

#### [arXiv:2512.20423](https://arxiv.org/abs/2512.20423) — *Evasion-Resilient Detection of DNS-over-HTTPS Data Exfiltration: A Practical Evaluation and Toolkit* (2025)
- **Authors:** Adam Elaoumari.
- **Pipeline & evasion benchmarking:** Releases containerized `DoHExfTlk` toolkit evaluating fixed heuristic thresholds (`DoHxP`-style) vs. ML classifiers under chunking, encoding, padding, jittered timing, and **resolver/domain rotation**.
- **Result:** Fixed volume/length thresholds and logistic regression degrade sharply under adaptive evasion; tree/ensemble ML models are more robust on high-rate exfiltration but remain challenged by low-and-slow evasion.
- **WhiteDNS operational lesson:** Ensure `OdohLeakModels` and `StatDetect` track **cross-resolver query-volume dispersion** (catching resolver-rotation evasion) and run an automated **synthetic evasion test suite** (chunked, padded, jittered test vectors) in CI rather than testing only naive high-entropy bursts.

---

## 3. Concrete Automation & Continuous-Operations Improvements for WhiteDNS

Mapped directly to existing WhiteDNS headers/scripts (`include/whitedns/core/*`, `include/whitedns/FrameworkAudit.h`, `ci/scan.sh`, `.github/workflows/domain-scan.yml`, `.github/workflows/ci.yml`):

| WhiteDNS Component | Concrete Improvement | Grounding Papers | Implementation Sketch / Acceptance Criteria |
|---|---|---|---|
| **`Monitor`** (`Monitor.h`, `Monitor.cpp`) | Track **anycast catchment/transport tags** (`udp`/`tcp`/`ipv6`), **ECMP-aware RTT baselines**, and **RRset digest diffs** across samples under `~/.whitedns/history/`. Suppress single-sample route flips; record DNSKEY/CNAME drift events. | [2503.20554], [2502.05763], [2208.04999], [2511.02559] | Emit `whitedns_monitor_rrset_changed{domain,qtype}`, `whitedns_monitor_transport{transport}` and `whitedns_monitor_inconclusive_total` metrics; never alert solely on cache-miss RTT delta. |
| **`QueryControl`** (`QueryControl.h`, `QueryControl.cpp`) | Replace one-size-fits-all `target_ms` with **per-resolver, transport-aware RTT envelopes** (unicast vs. anycast DoH; +37% allowance for DoTCP fallback) and separate `ipv6` vs `ipv4` latency tracking (detecting sub-Happy-Eyeballs penalties). | [2502.05763], [2208.04999], [2205.00746] | `ControlReport` tracks `transport` + `ip_family` + `tcp_fallback_ratio`; sustained TCP fallback failures raise `ExecStatus::Timeout`/`NetworkError` rather than silently degrading. |
| **`Store`** (`Store.h`, `Store.cpp`) | Add namespaced **incremental verification cache** (`digest:<domain>:<qtype>`), **historical CNAME/cloud-target snapshots** for multi-week dangling-DNS aging (>15 d / >65 d thresholds), and an append-only **disposition/suppression audit log** plus webhook retry/backoff metadata. | [2511.02559], [2403.19368], [2505.09843], [2212.10388] | Atomic temp-file rename writes (prevent partial reads during cron runs); `store_put` records UTC timestamp + schema version; skip unchanged deep audits when RRset digest matches and cache TTL is valid. |
| **`StateMachine`** (`StateMachine.h`, `StateMachine.cpp`) | Enforce **non-dismissal-on-empty** invariant from `AIDA` (`Alert-Bench`): `ExecStatus ∈ {Timeout, NetworkError, ParseError, Cancelled}` can transition a finding to `Inconclusive`, **never** to `Resolved` or `Suppressed`. Add explicit `TransitionReason` ledger entries (`gd`, `gr`, `ga`, `exec_status`, `wildcard_expanded`, `expires_utc`). | [2610.10608], [2510.00311], [2512.11431], [2411.10188] | Unit tests: `next_poison_state(Suspected, true, true, false) != Confirmed`; empty/timeout sample leaves state `Suspected`/`Inconclusive`, never `Resolved`. |
| **`FrameworkAudit`** (`FrameworkAudit.h`, `FrameworkAudit.cpp`) | Add deterministic audit checks for: (1) **wildcard-expanded `AD=1` anomalies** (label count mismatch vs `RRSIG.labels`), (2) **dangling multi-tenant CDN CNAME / DVA risk**, (3) **transparent forwarder detection**, (4) **byte-level BAF ≥ 40× / ≥ 80× rollover amplification**. Preserve `build_grc_workpaper_v2` deterministic SHA-256 digest & exit codes (`0/2/3/4`). | [2512.11431], [2409.01887], [2110.02224], [2510.18572] | Each new `FrameworkFinding` includes non-empty `rfc_ref`, `mitre_id`, `change_required`, and explicit false-positive guidance; `whitedns.grc.workpaper.v2` remains backward-compatible. |
| **`ThreatFeeds`** (`ThreatFeeds.h`, `ThreatFeeds.cpp`) | Upgrade from single `local_urlhaus` check to **versioned multi-feed local cache** under `~/.whitedns/store/` with freshness/staleness timestamp tracking, SHA-256 integrity hash, and indicator expiry so stale feeds emit `warning` instead of silent misses. | [2212.10388], [2606.01208], [2403.19368] | `feed_match` returns match source + feed age (`feed_age_seconds`); CI/cron refreshes feeds daily (matching ThreatKG <30 s incremental model) without blocking offline CLI usage. |
| **`SiemExport`** (`SiemExport.h`, `SiemExport.cpp`) | Keep Zeek (`format_zeek_dns_json`), Sigma/ECS (`format_sigma_json`), STIX 2.1 (`export_stix21_bundle`), and BIND RPZ (`export_bind_rpz`) outputs strictly schema-validated; add **role-separated evidence blocks** (`behavioral`, `verification`, `verdict_gates`), mandatory `expires_utc` lint on `SuppressionRule`, and optional AQL/YARA-L query templates referencing `wdns_*` fields. | [2604.27321], [2510.00311], [2604.25846], [2606.01208], [2605.08316] | `export_stix21_bundle(..., confirmed_only=true)` passes STIX 2.1 structural check in CI; `is_suppressed()` rejects expired or blank-justification rules when strict mode is enabled. |
| **`ci/scan.sh` & GitHub Actions** (`domain-scan.yml`, `ci.yml`) | 1. **Diff-gated PR / scheduled multi-domain matrix:** Accept a domain allowlist file in `domain-scan.yml`, run `ci/scan.sh`, and diff `build/audit.json` against the prior artifact (posting delta-only posture regressions, avoiding alert fatigue).<br>2. **Differential fixture & STIX/JSON validation:** Add a unit-test job running ResolverFuzz-style short query-response fixtures + STIX 2.1 schema validation + forward-chaining DGA drift benchmark.<br>3. **Webhook + SARIF/email dedup:** Gate `action-send-mail` / `webhook_post` on *state transition* (e.g., `ok → degraded/exposed`), not repeated identical failures. | [2310.03202], [2511.02559], [2605.08316], [2605.10436], [2512.20423], [2606.01208] | Zero noise on unchanged weekly Monday `cron: "0 6 * * 1"` runs; PRs run `WHITEDNS_FAIL_ON=never` plus differential regression fixtures; release/main runs validate `metrics.prom` syntax. |
| **Prometheus / Grafana Alerting** (`build/metrics.prom`) | Emit & alert on **epistemic-safe SLI metrics** instead of raw anomaly counts:<br>• `whitedns_posture_code` (`0` ok, `4` warning, `2` degraded, `3` exposed)<br>• `whitedns_fault_score` (delta alert if `Δ ≥ 15` over 2 consecutive runs)<br>• `whitedns_poison_confirmed` (`== 1` → **Page**; `suspected == 1` → **Ticket/Warn** only)<br>• `whitedns_exec_errors_total{status}` (alerts on telemetry blindness — prevents AIDA empty-result dismissal)<br>• `whitedns_suppressed_active{rule_id}` & `whitedns_suppression_expiring_soon` (prevents silent drift)<br>• `whitedns_feed_age_seconds` (`> 172800` → stale CTI warning)<br>• `whitedns_dangling_age_days` (`> 15` warn, `> 65` high). | [2610.10608], [2605.08316], [2403.19368], [2510.18572], [2205.00746] | Alert rules use `for:` hysteresis windows (suppress transient ECMP/anycast blips); separate routing channels for *telemetry failure* (`exec_errors_total`), *posture drift* (`fault_score`), and *confirmed security events* (`poison_confirmed == 1`). |

---

## 4. Prioritized Rollout Roadmap (Low-Effort / High-Impact)

1. **Immediate (CI & Alerting hygiene — zero C++ ABI break):** Extend `ci/scan.sh` to validate `metrics.prom` line format + STIX 2.1 bundle output; add state-transition deduplication in `domain-scan.yml`; configure Grafana/Prometheus rules separating `whitedns_exec_errors_total` (blindness) from `whitedns_poison_confirmed` (3-gate attack).
2. **Near-Term (Epistemic hardening in `StateMachine`, `Store`, `SiemExport`):** Add `TransitionReason` audit ledger ensuring `Timeout`/`NetworkError` never auto-close findings (per `AIDA`, [arXiv:2610.10608](https://arxiv.org/abs/2610.10608)); add RRset digest caching & dangling-target first-seen timestamps in `Store`.
3. **Medium-Term (Active audit & differential testing):** Implement wildcard-`AD=1` label-count verification (`DnssecPath`), transparent-forwarder & 40×/80× amplification flags (`FrameworkAudit` / `StatDetect`), CDN DVA checks (`SubdomainScanner`), and short-sequence differential test fixtures inspired by `ResolverFuzz` ([arXiv:2310.03202](https://arxiv.org/abs/2310.03202)).
4. **Longer-Term (Drift & multi-feed intelligence):** Adopt forward-chaining DGA threshold calibration ([arXiv:2605.10436](https://arxiv.org/abs/2605.10436)), synthetic DoH evasion benchmarks ([arXiv:2512.20423](https://arxiv.org/abs/2512.20423)), and incremental multi-feed CTI ingestion with schema checks ([arXiv:2212.10388](https://arxiv.org/abs/2212.10388), [arXiv:2606.01208](https://arxiv.org/abs/2606.01208)).

---

## Knowledge Graph Edges

- [arxiv:2512.11431] --INFORMS_INVARIANT--> [target:DnssecPath] | Cross-RFC wildcard expansion can synthesize AD=1 poisoned answers; check RRSIG label count vs owner labels
- [arxiv:2512.11431] --STRENGTHENS_GATE--> [target:PoisonProof] | Never trust single-resolver AD=1 alone without independent authoritative AA and chain checks
- [arxiv:2512.11431] --MEASURES_ECOSYSTEM--> [target:OpenResolvers] | Active IPv4 scan evaluated >2.2M open resolvers for DNSSEC cross-RFC flaws
- [arxiv:2310.03202] --INSPIRES_TEST_HARNESS--> [target:ci/scan.sh] | Short-sequence PCFG + differential testing oracle catches non-crash resolver logic bugs
- [arxiv:2310.03202] --EVALUATES--> [target:PoisonClassifier] | Differential clustering across 6 implementations exposed 23 vulnerabilities and 15 CVEs
- [arxiv:2511.02559] --OPTIMIZES--> [target:FrameworkAudit] | Incremental LEC-based re-verification achieves up to 255.7x speedup on >6M RR datasets
- [arxiv:2511.02559] --INFORMS_CACHE--> [target:Store] | Store normalized RRset digests to re-verify only changed delegation/record slices
- [arxiv:2411.10188] --FORMALIZES--> [target:StateMachine] | Decidable DNS model (2ExpTime) explicitly incorporates timers, recursion, and rewrite blackholing
- [arxiv:2411.10188] --MAPS_TO--> [target:ChainTools] | Model delegation-loop termination and TTL expiry bounds explicitly
- [arxiv:2110.02224] --EXTENDS_VISIBILITY--> [target:ResolverIntel] | Transparent forwarders account for 26% (~563K) of ODNS and bypass source-IP scanner heuristics
- [arxiv:2510.18572] --QUANTIFIES_RISK--> [target:StatDetect] | Transparent forwarders yield >=40x BAF (80x+ in DNSSEC rollover) and >14x traffic vs recursive forwarders
- [arxiv:2510.18572] --MAPS_TO--> [target:FrameworkAudit] | Flag anycast-amplified transparent forwarder exposure (up to 14x anycast scaling, 1.43 Gbit/s/forwarder)
- [arxiv:2503.20554] --GUIDES_TELEMETRY--> [target:Monitor] | Multi-protocol longitudinal anycast probing (UDP/TCP/IPv6) separates ECMP flips from anomalies
- [arxiv:2502.05763] --SUPPRESSES_FP--> [target:PoisonClassifier] | Account for ECS/CDN edge steering and sub-Happy-Eyeballs IPv6 penalties to cut false divergence alerts
- [arxiv:2502.05763] --CALIBRATES--> [target:QueryControl] | Distinguish resolver cache-miss latency from network anomalies across Google/OpenDNS/Cloudflare/Quad9
- [arxiv:2208.04999] --CALIBRATES--> [target:QueryControl] | Use per-resolver RTT envelopes because non-mainstream encrypted resolvers often lack anycast
- [arxiv:2205.00746] --CALIBRATES--> [target:QueryControl] | Allow <37% baseline latency increase for DoTCP fallback while alerting on TCP failure pockets
- [arxiv:2205.00746] --SUPPORTS--> [target:DnssecPath] | Large DNSSEC/PQC responses depend on reliable edge DoTCP fallback after UDP truncation
- [arxiv:2403.19368] --INFORMS_AGING--> [target:Store] | Track CNAME/cloud-target history over time (33% of 20,904 hijacks persisted >65 days)
- [arxiv:2403.19368] --MAPS_TO--> [target:ThreatFeeds] | Flag persistent dangling cloud targets (75% abused for Blackhat SEO)
- [arxiv:2409.01887] --AUTOMATES_CHECK--> [target:SubdomainScanner] | DVAHunter found 39/45 CDNs lacking proper verification and >332.7K vulnerable subdomains
- [arxiv:2409.01887] --MAPS_TO--> [target:FrameworkAudit] | Add CDN entangled/absent domain verification checks for shared multi-tenant CNAME edges
- [arxiv:2604.27321] --EXTENDS_EXPORT--> [target:SiemExport] | Syntax-constrained AQL/YARA-L query templates cut SOC triage from hours to <10 minutes
- [arxiv:2610.10608] --ENFORCES_INVARIANT--> [target:StateMachine] | Empty/failed searches cause 40-70% missed threats; never auto-resolve on Timeout or Inconclusive
- [arxiv:2610.10608] --STRENGTHENS_GATE--> [target:PoisonProof] | Explicit audit ledger and adversarial challenge (AIDA) reached F1=0.958 in alert triage
- [arxiv:2605.08316] --STRUCTURES_PIPELINE--> [target:SiemExport] | Four-stage taxonomy (filtering, triage, correlation, GenAI) with governance and expiry controls
- [arxiv:2510.00311] --INSPIRES_ARCHITECTURE--> [target:SiemExport] | Role-split evidence blocks (behavior, verification, verdict) cut false positives vs ~99% SIEM noise
- [arxiv:2505.09843] --SUPPRESSES_FP--> [target:Store] | Disposition-backed suppression reduced production queues 61% at 1.36% FN rate
- [arxiv:2604.25846] --VALIDATES_CONTRACT--> [target:SiemExport] | Structured queryable schemas outperform raw log text for agentic security investigation
- [arxiv:2212.10388] --INSPIRES_PIPELINE--> [target:ThreatFeeds] | Incremental OSINT CTI ingestion reached 85% RE F1 and <30s daily updates across >347K entities
- [arxiv:2212.10388] --FEEDS--> [target:GraphIntel] | Link domain, IP, ASN, and campaign entities from versioned threat feeds
- [arxiv:2606.01208] --VALIDATES_SCHEMA--> [target:SiemExport] | Enforce STIX 2.1 / SHACL-style schema compliance on exported indicator bundles
- [arxiv:2605.10436] --HANDLES_DRIFT--> [target:Intelligence] | Forward-chaining 9-year DGArchive eval (2017-2025) exposes temporal drift in static DGA rules
- [arxiv:2605.10436] --INFORMS_MONITORING--> [target:Monitor] | Track DGA/entropy alert-rate drift continuously in Prometheus rather than static calibration
- [arxiv:2512.20423] --BENCHMARKS_EVASION--> [target:OdohLeakModels] | Test chunking, padding, jitter, and resolver-rotation evasion against DoH exfiltration detectors
- [arxiv:2512.20423] --MAPS_TO--> [target:StatDetect] | Fixed thresholds degrade under adaptive DoH evasion; monitor cross-resolver query dispersion
