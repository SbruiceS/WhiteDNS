# WhiteDNS arXiv Research Cluster: Protocols, Encrypted DNS, Cache Poisoning, DNSSEC & Post-Quantum DNS

> **Cluster Scope:** Off-path attacks & cache poisoning, resolver fuzzing, encrypted DNS (DoT, DoH, DoH/3, DoQ, ODoH, ODoQ, PIR-DNS), DNSSEC validation/misconfiguration/formal verification/DoS (KeyTrap, NSEC3-encloser), and post-quantum DNSSEC transition.  
> **Verification Status:** All **22** papers below are **unique new arXiv IDs** verified individually via `arxiv.org` web search in this session, with **zero overlap** against the 24 papers already cataloged in [ARXIV_RESEARCH.md](file:///e:/WhiteDNS/docs/research/ARXIV_RESEARCH.md).  
> **Companion Context Note:** Seminal papers already covered in `ARXIV_RESEARCH.md` (e.g., [1205.4011](https://arxiv.org/abs/1205.4011), [1906.09682](https://arxiv.org/abs/1906.09682), [1907.01317](https://arxiv.org/abs/1907.01317), [2011.10121](https://arxiv.org/abs/2011.10121), [2109.08783](https://arxiv.org/abs/2109.08783), [2203.07806](https://arxiv.org/abs/2203.07806), [2205.06085](https://arxiv.org/abs/2205.06085), [2211.14196](https://arxiv.org/abs/2211.14196), [2507.09301](https://arxiv.org/abs/2507.09301), [2509.11123](https://arxiv.org/abs/2509.11123)) are excluded from the new count below to maximize unique coverage. Non-arXiv companion work *DNS Cache Poisoning Attack: Resurrections with Side Channels* (Man, Zhou, Qian, ACM CCS '21, `doi:10.1145/3460120.3486219`) is cited only as contextual reference and not counted as an arXiv ID.

---

## 1. Summary Table (22 New Verified Unique arXiv Papers)

| arXiv ID | Year | Title | Sub-domain | Core Method | Key Metric / Result | WhiteDNS Module |
|---|---|---|---|---|---|---|
| [1305.0854](https://arxiv.org/abs/1305.0854) | 2013 | *Off-Path Hacking: The Illusion of Challenge-Response Authentication* | Off-Path / Poisoning | Security analysis of TCP/DNS header-field challenge-response defenses | Shows practical off-path TCP injection & DNS poisoning bypass ad-hoc challenge-response; advocates DNSSEC/TLS/IPsec | `PoisonClassifier`, `Wire`, `Dnssec` |
| [1711.05696](https://arxiv.org/abs/1711.05696) | 2017 | *An approach to evaluation of common DNS misconfigurations* | DNS Misconfiguration | Automated testing methodology across popular, academic, and ccTLD zones | Quantifies notable misconfiguration rates; fixing a small NS subset improves stability & security broadly | `FaultReport`, `DnssecPath` |
| [1909.11601](https://arxiv.org/abs/1909.11601) | 2019 | *PDoT: Private DNS-over-TLS with TEE Support* | Encrypted DNS (DoT) | Recursive resolver inside a TEE (e.g., Intel SGX) with remote attestation | Latency & throughput comparable to Unbound while enabling cryptographic resolver verification | `Transport`, `OdohLeakModels` |
| [2102.08332](https://arxiv.org/abs/2102.08332) | 2021 | *Domain Name Encryption Is Not Enough: Privacy Leakage via IP-based Website Fingerprinting* | Encrypted DNS / WF | IP-based WF using multi-domain resource-loading structures despite DoT/DoH/ECH | Identifies visited websites at scale from destination IPs even with full domain-name encryption | `OdohLeakModels`, `DohClient` |
| [2104.13785](https://arxiv.org/abs/2104.13785) | 2021 | *Mutualized oblivious DNS ($\mu$ODNS): Hiding a tree in the wild forest* | Oblivious DNS | Multi-relay anonymization routing through dedicated + mutually shared relays | Hides user identity even when an unknown subset of relays colludes with the target resolver; PoC matches relay baselines | `Odoh`, `OdohLeakModels` |
| [2204.03975](https://arxiv.org/abs/2204.03975) | 2022 | *Measurement and characterization of DNS over HTTPS traffic* | Encrypted DNS (DoH) | Empirical survey of DoH deployments, overhead, and traffic pattern traits | Measures DoH protocol overhead and demonstrates flow-level detectability via communication patterns | `DohClient`, `Transport` |
| [2305.00790](https://arxiv.org/abs/2305.00790) | 2023 | *DNS Privacy with Speed? Evaluating DNS over QUIC and its Impact on Web Performance* | Encrypted DNS (DoQ) | Distributed multi-vantage-point measurement of DoQ vs. DoH vs. DoUDP | Up to 10% faster page loads than DoH on simple pages; only ~2% slower than plaintext DoUDP on complex pages | `Transport`, `Odoh` |
| [2310.03202](https://arxiv.org/abs/2310.03202) | 2023 | *ResolverFuzz: Automated Discovery of DNS Resolver Vulnerabilities with Query-Response Fuzzing* | Cache Poisoning / Fuzzing | Constrained stateful fuzzing + PCFG/byte mutation + differential testing | Found 23 vulnerabilities across 6 mainstream resolvers, yielding 15 assigned CVEs (incl. non-crash poisoning bugs) | `Wire`, `PoisonClassifier`, `FaultReport` |
| [2310.11325](https://arxiv.org/abs/2310.11325) | 2023 | *Detection of Malicious DNS-over-HTTPS Traffic: An Anomaly Detection Approach using Autoencoders* | Encrypted DNS (DoH) | Unsupervised autoencoder anomaly detection on encrypted DoH traffic | Detects anomalous/malicious tunneling behavior hidden inside encrypted DoH channels | `DohClient`, `OdohLeakModels` |
| [2403.15233](https://arxiv.org/abs/2403.15233) | 2024 | *Attacking with Something That Does Not Exist: 'Proof of Non-Existence' Can Exhaust DNS Resolver CPU* | DNSSEC / DoS (NSEC3) | First comprehensive evaluation of NSEC3-encloser attack (CVE-2023-50868) | Up to 72× CPU instruction spike despite RFC 5155 limits; 150 records/s causes 2.7%–30% benign request loss | `DnssecPath`, `Dnssec`, `FaultReport` |
| [2405.19851](https://arxiv.org/abs/2405.19851) | 2024 | *Guardians of DNS Integrity: A Remote Method for Identifying DNSSEC Validators Across the Internet* | DNSSEC Measurement | Internet-scale IPv4/IPv6 probing (1 valid + 7 deliberately misconfigured zones) | Open resolvers: <18% IPv4 & <38% IPv6 actually validate; closed validators: 37.4% IPv4 & 42.9% IPv6 | `DnssecPath`, `FaultReport`, `PoisonClassifier` |
| [2406.03133](https://arxiv.org/abs/2406.03133) | 2024 | *The Harder You Try, The Harder You Fail: The KeyTrap Denial-of-Service Algorithmic Complexity Attacks on DNSSEC* | DNSSEC / DoS (KeyTrap) | Algorithmic complexity DoS exploiting multi-key/signature retries (CVE-2023-50387) | Single DNS packet causes up to 2,000,000× CPU instruction spike, stalling resolvers up to 16 hours | `Dnssec`, `DnssecPath`, `FaultReport` |
| [2411.07535](https://arxiv.org/abs/2411.07535) | 2024 | *Double-Signed Fragmented DNSSEC for Countering Quantum Threat* | Post-Quantum DNSSEC | Dual classical + PQC signatures with application-layer RR fragmentation on OQS-BIND | Demonstrates viable interim dual-signed transition without prohibitive resolution overhead | `Dnssec`, `DnssecPath`, `Wire` |
| [2411.09895](https://arxiv.org/abs/2411.09895) | 2024 | *Exploiting Cross-Layer Vulnerabilities: Off-Path Attacks on the TCP/IP Protocol Suite* | Off-Path / Cross-Layer | Systematic analysis of IP/ICMP/TCP cross-layer interactions (CACM '25) | Shows how crafted ICMP errors, fragmentation, and IPID side-channels enable off-path hijacking & poisoning | `Wire`, `PoisonClassifier`, `Transport` |
| [2501.13540](https://arxiv.org/abs/2501.13540) | 2025 | *POPS: From History to Mitigation of DNS Cache Poisoning Attacks* | Cache Poisoning Defense | IPS module with 3 detection rules + DNS `TC`-flag mitigation | Cuts attack success rate to 0.0076%; 20%–50% runtime & 5%–10% packets vs. Snort/Suricata; 0 FP/FN after mitigation trigger | `Wire`, `Transport`, `PoisonClassifier`, `PoisonProof` |
| [2504.09200](https://arxiv.org/abs/2504.09200) | 2025 | *A Datagram Extension to DNS over QUIC: Proven Resource Conservation in the Internet of Things* | Encrypted DNS (DoQ) | Datagram-based delivery mode extension to DoQ for constrained IoT devices | Empirically reduces memory, CPU, signaling, and power usage while preserving DoQ functionality | `Transport`, `Wire` |
| [2506.19943](https://arxiv.org/abs/2506.19943) | 2025 | *Quantum-Resistant Domain Name System: A Comprehensive System-Level Study* | Post-Quantum DNS | Unified `PQC-DNS` framework across DNSSEC, DoT, and DoH (BIND9 + TLS 1.3 + OQS) | Contrasts lattice primitives (practical latency) vs. hash-based SPHINCS+ (severe size/overhead); flags downgrade & amp risks | `DnssecPath`, `Transport`, `DohClient`, `Wire` |
| [2507.20806](https://arxiv.org/abs/2507.20806) | 2025 | *Collusion Resistant DNS With Private Information Retrieval* | Oblivious / PIR DNS | `PDNS`: single-server PIR integrated into recursive DNS | Removes proxy–resolver non-collusion trust assumption; privacy comparable to DoH-over-Tor at higher speed | `Odoh`, `OdohLeakModels` |
| [2512.11431](https://arxiv.org/abs/2512.11431) | 2025/2026 | *Mind the Gap: Cross-RFC Formal Analysis Exposes DNSSEC's Hidden Vulnerabilities* | DNSSEC Formal Analysis | `DnssecVerif` (SAPIC+) modeling 10 core DNSSEC RFCs, caching, & concurrency | Uncovered Cross-Zone Wildcard Cache Poisoning (AD=1 forged records) across 4 major resolvers; 2.2M+ open-resolver study | `Dnssec`, `DnssecPath`, `PoisonClassifier`, `PoisonProof` |
| [2606.24105](https://arxiv.org/abs/2606.24105) | 2026 | *DoHFuse: A Dual-Branch Architecture with DMAGLSTM for Website Fingerprinting over DNS over HTTPS/3* | Encrypted DNS (DoH/3) | Dual-branch WF model combining inter-arrival sequences + statistical features | Shows DoH/3 (HTTP/3 over QUIC) still leaks burst-aligned temporal fingerprints in IoT/edge settings | `OdohLeakModels`, `DohClient`, `Transport` |
| [2609.09345](https://arxiv.org/abs/2609.09345) | 2026 | *Cross User/App Network Attacks - Hijacking TCP Connections and DNS Cache Poisoning via a Malicious User/App (Extended Version)* | Off-Path / Poisoning | Unprivileged local app + remote off-path attacker via shared OS network telemetry | Collapses randomized TCP ISN & UDP DNS source-port entropy across Linux, Android, Windows, macOS, iOS | `Wire`, `PoisonClassifier`, `Transport` |
| [2612.01665](https://arxiv.org/abs/2612.01665) | 2026 | *Revisiting the Performance of Privacy-Preserving DNS Resolution: An Evaluation of ODoQ* | Oblivious DNS (ODoQ) | Comparative evaluation of ODoQ vs. ODoH (HTTP/2 & HTTP/3) | Relay adds <1.5 ms compute; ODoH/H2 95th-pct latency up to 2.3× higher under 5% loss; ODoQ wire size ~406 B vs. ~216 B | `Odoh`, `OdohLeakModels`, `Transport` |

---

## 2. Detailed Technical Notes by Sub-domain

### A. Off-Path Attacks, Cache Poisoning & Resolver Fuzzing

#### 1. [arXiv:1305.0854](https://arxiv.org/abs/1305.0854) — *Off-Path Hacking: The Illusion of Challenge-Response Authentication* (2013)
- **Authors:** Yossi Gilad, Amir Herzberg, Haya Shulman.
- **Threat Model & Findings:** Critiques internet reliance on unencrypted protocols protected only by header-field "challenge-response" entropy (TCP sequence numbers, UDP source ports, DNS transaction IDs). Demonstrates that practical off-path TCP injection and DNS poisoning bypass these heuristic defenses, undermining Same-Origin Policy (SOP) and enabling persistent caching of malicious scripts.
- **Defenses Recommended:** Move from off-path threat assumptions to Monster-in-the-Middle (MitM) threat models backed by cryptographic authentication (DNSSEC, TLS, IPsec) rather than ad-hoc pseudo-random header fields.
- **Limitations:** Pre-dates modern DoH/DoQ/QUIC and OS-level hardening, though the core thesis remains valid whenever plaintext UDP DNS lacks cryptographic validation (reinforced by 2024–2026 side-channel work below).

#### 2. [arXiv:2310.03202](https://arxiv.org/abs/2310.03202) — *ResolverFuzz: Automated Discovery of DNS Resolver Vulnerabilities with Query-Response Fuzzing* (2023)
- **Authors:** Qifan Zhang, Xuesong Bai, Xiang Li, Haixin Duan, Qi Li, Zhou Li.
- **Methodology:** Targets **non-crash** resolver logic bugs (such as cache poisoning and resource exhaustion) invisible to standard memory sanitizers. Combines constrained stateful fuzzing over short query-response sequences, Probabilistic Context-Free Grammar (PCFG) + byte-level mutations, and differential testing with clustering.
- **Key Results:** Discovered **23 vulnerabilities** across **6 mainstream DNS resolver implementations**, resulting in **15 assigned CVEs**. Also documents how randomization defenses (TXID and port randomization) are bypassed via brute force, birthday attacks, and ICMP-based side-channels.
- **Relevance to WhiteDNS:** Validates differential testing across resolvers and strict query-response echo checks (`validate_response_echo` in `Wire.h`) as essential non-crash anomaly detectors.

#### 3. [arXiv:2411.09895](https://arxiv.org/abs/2411.09895) — *Exploiting Cross-Layer Vulnerabilities: Off-Path Attacks on the TCP/IP Protocol Suite* (2024; CACM 2025)
- **Authors:** Xuewei Feng, Qi Li, Kun Sun, Ke Xu, Jianping Wu.
- **Methodology & Findings:** Systematically analyzes security gaps arising between TCP/IP layers rather than within a single layer in isolation. Demonstrates how off-path adversaries manipulate network-layer behavior (crafted ICMP error messages forcing IP fragmentation, shared IPID assignment states, semantic gaps) to leak upper-layer transport state and execute stealthy hijacking, connection resets, and poisoning against real-world infrastructure (HTTP, SSH, BGP).
- **Defenses / Implications:** Single-layer hardening (e.g., DNS-layer randomization alone) cannot neutralize cross-layer side-channels; encrypted transport (DoT/DoH/DoQ) and cryptographic authentication (DNSSEC) are required.
- **Limitations:** Broad TCP/IP suite focus; DNS-specific cache poisoning dynamics are treated alongside TCP/BGP rather than as the sole target.

#### 4. [arXiv:2501.13540](https://arxiv.org/abs/2501.13540) — *POPS: From History to Mitigation of DNS Cache Poisoning Attacks* (2025)
- **Authors:** Yehuda Afek, Harel Berger, Anat Bremler-Barr.
- **Core Defense:** Introduces **POPS** (DNS cache POisoning Prevention System), a lightweight IPS module protecting against statistical cache poisoning attacks spanning 2002 through contemporary threats. Pairs **3 simple detection rules** with a **mitigation module leveraging the DNS header Truncated (`TC`) flag** to force clean TCP retry.
- **Key Metrics:** Reduces attacker success rate to **0.0076%**; achieves **zero false positives/negatives** once mitigation triggers; runs in **20%–50%** of the time and inspects **5%–10%** of the packet volume compared to Snort/Suricata, while detecting fragmentation attacks missed by legacy IDS rules.
- **Limitations:** Relies on on-path IPS placement and reliable client TCP fallback when `TC=1` is injected; middleboxes blocking TCP/53 can degrade availability.

#### 5. [arXiv:2609.09345](https://arxiv.org/abs/2609.09345) — *Cross User/App Network Attacks - Hijacking TCP Connections and DNS Cache Poisoning via a Malicious User/App (Extended Version)* (2026)
- **Authors:** Tamir Shahar, Amit Klein.
- **Threat Model & Findings:** Breaks the assumption that randomized UDP DNS source ports and TCP ISNs defeat off-path attacks. Shows that an **unprivileged local malicious user/app** collaborating with a remote off-path attacker can read shared OS network-stack telemetry to infer DNS source ports and TCP ISNs—collapsing effective randomization entropy across **Linux, Android, Windows, macOS, and iOS** and stub resolvers, resulting in vendor disclosures and patches.
- **Implications:** Even without network-layer ICMP side-channels, local multi-tenant or mobile app telemetry undermines plaintext UDP DNS authentication. Strengthens the case for DNSSEC validation and encrypted/authenticated transports (DoT/DoH/DoQ) on endpoints.

---

### B. Encrypted DNS: DoT, DoH, DoH/3 & Traffic Analysis / Fingerprinting

#### 6. [arXiv:1909.11601](https://arxiv.org/abs/1909.11601) — *PDoT: Private DNS-over-TLS with TEE Support* (2019)
- **Authors:** Yoshimichi Nakatsuka, Andrew Paverd, Gene Tsudik.
- **Architecture:** Addresses two DoT gaps: scalable client authentication of DoT endpoints and **trust in the resolver operator** not to log or inspect queries. Runs the recursive resolver inside a Trusted Execution Environment (TEE, e.g., Intel SGX) paired with **remote attestation** so clients cryptographically verify resolver code integrity before transmitting queries.
- **Performance:** Open-source PoC shows latency and throughput comparable to Unbound.
- **Limitations:** Depends on TEE hardware availability and enclave side-channel resilience; does not eliminate network-layer traffic analysis outside the enclave.

#### 7. [arXiv:2102.08332](https://arxiv.org/abs/2102.08332) — *Domain Name Encryption Is Not Enough: Privacy Leakage via IP-based Website Fingerprinting* (2021)
- **Authors:** Nguyen Phong Hoang, Arian Akhavan Niaki, Phillipa Gill, Michalis Polychronakis.
- **Key Insight:** Even with universal deployment of DoT, DoH, and Encrypted Client Hello (ECH), **destination IP addresses remain visible** to on-path observers. Although CDNs, load balancing, and co-hosting destabilize 1:1 domain–IP mappings, multi-domain resource-loading structures enable **IP-based website fingerprinting** at scale using only destination IP traces.
- **Implications for WhiteDNS:** In `OdohLeakModels`, encrypting DNS alone (or even hiding it behind an oblivious proxy) never seals destination-IP exposure once the client connects to resolved IPs—this must be explicitly modeled as a `residual` side-channel.

#### 8. [arXiv:2204.03975](https://arxiv.org/abs/2204.03975) — *Measurement and characterization of DNS over HTTPS traffic* (2022)
- **Authors:** Kamil Jeřábek, Ondřej Ryšavý, Ivana Burgetová.
- **Scope & Findings:** Surveys real-world DoH deployment implementations, quantifies DoH protocol overhead relative to plaintext DNS, and evaluates the feasibility of **identifying DoH flows** amidst general HTTPS traffic using structural communication patterns.
- **Implications:** Highlights the dual-use reality of DoH: protocol overhead and distinct request/response patterns make DoH streams distinguishable to network observers/classifiers unless carefully padded and shaped.

#### 9. [arXiv:2310.11325](https://arxiv.org/abs/2310.11325) — *Detection of Malicious DNS-over-HTTPS Traffic: An Anomaly Detection Approach using Autoencoders* (2023)
- **Authors:** Sergio Salinas Monroy, Aman Kumar Gupta, Garrett Wahlstedt.
- **Methodology:** Uses unsupervised autoencoder-based anomaly detection to distinguish benign DoH flows from malicious/anomalous DoH traffic (e.g., encrypted DNS tunneling/exfiltration) without inspecting plaintext payloads.
- **Limitations:** Anomaly-based classifiers require calibration against benign baseline drift and cannot distinguish authorized high-frequency tooling from covert channels without context (matching WhiteDNS's `Observation != Security Finding` invariant).

#### 10. [arXiv:2606.24105](https://arxiv.org/abs/2606.24105) — *DoHFuse: A Dual-Branch Architecture with DMAGLSTM for Website Fingerprinting over DNS over HTTPS/3* (2026)
- **Authors:** ZunDong Zhang, Yanan Cheng, Zhaoxin Zhang, Xueyang Huo, Changjiang Wu.
- **Methodology & Findings:** Investigates whether **DNS over HTTP/3 (DoH/3 over QUIC)** mitigates website fingerprinting in IoT and edge-network environments. Introduces a real-world DoH/3 benchmark dataset and **DoHFuse**, a dual-branch model combining **inter-arrival time sequences** and refined statistical features via an improved DMAG-LSTM to capture burst-aligned temporal patterns.
- **Implications:** Confirms that moving from DoH/2 (TCP) to DoH/3 (QUIC) still leaves burst-aligned timing/statistical leakage intact—directly reinforcing WhiteDNS's `PaddingLeakEstimate::timing_residual = true` invariant in `OdohLeakModels.h`.

---

### C. DoQ, ODoH/ODoQ & Collusion-Resistant Privacy

#### 11. [arXiv:2104.13785](https://arxiv.org/abs/2104.13785) — *Mutualized oblivious DNS ($\mu$ODNS): Hiding a tree in the wild forest* (2021)
- **Authors:** Jun Kurihara, Takeshi Kubo.
- **Architecture:** Addresses the core flaw of single-relay oblivious DNS (RFC 9230 ODoH): if the sole relay colludes with the target resolver, client identity and query content are trivially linked. **$\mu$ODNS** routes queries through a sequence of relays—first the user's own trusted/dedicated relay, then zero or more mutually shared relays—hiding identity even if an **unknown subset of relays colludes** with the target.
- **Performance:** Proof-of-concept achieves performance comparable to single-relay baselines.
- **Limitations:** Operational trust bootstrapping requires each user or community to maintain a dedicated relay and participate in a shared relay pool.

#### 12. [arXiv:2305.00790](https://arxiv.org/abs/2305.00790) — *DNS Privacy with Speed? Evaluating DNS over QUIC and its Impact on Web Performance* (2023)
- **Authors:** Mike Kosek, Luca Schumann, Robin Marx, Trinh Viet Doan, Vaibhav Bajpai.
- **Methodology & Metrics:** Distributed multi-vantage-point measurements comparing DoQ (1-RTT combined transport + crypto handshake, or 0-RTT resumption) against TCP/TLS-based DoT/DoH and plaintext DoUDP. Shows DoQ achieves up to **10% faster page load times than DoH** on simple webpages, and is only **~2% slower than unencrypted DoUDP** on complex pages as encryption overhead amortizes.
- **Implications:** Makes QUIC-based DNS (DoQ) a strong candidate future `TransportKind` in `Transport.h` without sacrificing interactive latency.

#### 13. [arXiv:2504.09200](https://arxiv.org/abs/2504.09200) — *A Datagram Extension to DNS over QUIC: Proven Resource Conservation in the Internet of Things* (2025)
- **Authors:** Darius Saif, Ashraf Matrawy.
- **Contribution:** Standard DoQ uses dedicated QUIC streams per query, which adds state/signaling overhead on constrained devices. Proposes a **datagram-based delivery mode extension to DoQ** and empirically measures memory, CPU, signaling, power consumption, and processing time on real traffic patterns, proving meaningful resource conservation while preserving DoQ performance.
- **Limitations:** Requires standardization/interop support on both stub and recursive resolver; datagram loss handling shifts reliability expectations back toward application retry logic.

#### 14. [arXiv:2507.20806](https://arxiv.org/abs/2507.20806) — *Collusion Resistant DNS With Private Information Retrieval* (2025)
- **Authors:** Yunming Xiao, Peizhi Liu, Ruijie Yu, Chenkai Weng, Matteo Varvello, Aleksandar Kuzmanovic.
- **Contribution:** Eliminates the **proxy–resolver non-collusion assumption** altogether by introducing **PDNS**, integrating **single-server Private Information Retrieval (PIR)** into hierarchical recursive DNS query processing.
- **Key Result:** Achieves privacy protections comparable to **DoH over Tor** at significantly higher operational speeds without requiring a trusted non-colluding relay.
- **Limitations:** Higher cryptographic compute and bandwidth costs than standard DoH/ODoH; requires server-side PIR database encoding of zone/cache records.

#### 15. [arXiv:2612.01665](https://arxiv.org/abs/2612.01665) — *Revisiting the Performance of Privacy-Preserving DNS Resolution: An Evaluation of ODoQ* (2026)
- **Authors:** Prakriti Tripathi, Aditya Kulkarni, Tamal Das.
- **Methodology & Metrics:** Head-to-head benchmark of **ODoQ** vs. **ODoH over HTTP/2 and HTTP/3**:
  - Oblivious relay computation adds **<1.5 ms** over standard DoQ.
  - At 50 ms and 100 ms RTTs under **5% packet loss**, ODoH over HTTP/2 suffers up to **2.3× higher 95th-percentile latency** due to extra TCP/TLS round-trips.
  - Wire payload trade-off: ODoQ queries average **~406 bytes** vs. **~216 bytes** for ODoH (due to RSA-OAEP key transport overhead), and ODoQ proxies must maintain persistent connections to recursive resolvers.
- **Implications:** Directly informs `Odoh.h` / `OdohLeakModels.h` modeling of wire-size expansion, persistent relay connection overhead, and QUIC vs. HTTP/2 tail-latency trade-offs.

---

### D. DNSSEC Deployment, Formal Verification & Algorithmic Complexity DoS

#### 16. [arXiv:1711.05696](https://arxiv.org/abs/1711.05696) — *An approach to evaluation of common DNS misconfigurations* (2017)
- **Authors:** Petar D. Bojović, Slavko Gajin.
- **Methodology & Findings:** Develops a systematic testing tool to quantify server-side DNS misconfigurations impacting availability, performance, and security across three heterogeneous populations: popular internet domains, academic domains, and a national ccTLD. Finds elevated misconfiguration rates especially in academic and national zones, and shows that remediating a small subset of authoritative nameservers yields outsized improvements in global stability and security.
- **Relevance to WhiteDNS:** Supports automated health/fault triage (`FaultReport`) prioritizing authoritative server hygiene before escalating operational errors as attacks.

#### 17. [arXiv:2403.15233](https://arxiv.org/abs/2403.15233) — *Attacking with Something That Does Not Exist: 'Proof of Non-Existence' Can Exhaust DNS Resolver CPU* (2024)
- **Vulnerability Tracked:** **CVE-2023-50868** (NSEC3-encloser attack).
- **Methodology & Metrics:** First comprehensive evaluation of the NSEC3-encloser attack against DNS resolvers. Even when resolvers enforce RFC 5155 hash-iteration limits, crafted NSEC3 responses trigger up to a **72× increase in CPU instruction count**. At just **150 malicious records/second**, benign request packet loss reaches **2.7%–30%** depending on resolver implementation.
- **Relevance to WhiteDNS:** Directly validates `DnssecPath.h`'s existing `nsec3_max_iterations` and `nsec3_high_iterations` telemetry fields and justifies surfacing CVE-2023-50868 CPU-exhaustion risk diagnostics (without mislabeling them as poisoning).

#### 18. [arXiv:2405.19851](https://arxiv.org/abs/2405.19851) — *Guardians of DNS Integrity: A Remote Method for Identifying DNSSEC Validators Across the Internet* (2024)
- **Authors:** Yevheniya Nosyk et al.
- **Methodology:** Active Internet-scale IPv4/IPv6 scanning without restricted data or remote vantage points. Probes non-forwarding open resolvers using **1 correctly configured domain + 7 deliberately misconfigured domains** to build a validator classifier; extends classification to closed resolvers in networks lacking inbound Source Address Validation (SAV) and cross-validates with RIPE Atlas.
- **Key Findings:** Although most scanned open resolvers advertise DNSSEC awareness, **<18% (IPv4) and <38% (IPv6)** actually validate responses; among closed resolvers tested, **37.4% (IPv4) and 42.9% (IPv6)** validate.
- **Implications:** Critical epistemic reminder for WhiteDNS: `DO=1` or `dnssec_ok = true` on a query does **not** prove the upstream resolver validates signatures—explicit differential probing (such as `CD=0` vs. `CD=1` in `FaultReport.h` plus invalid-chain sanity checks) is required.

#### 19. [arXiv:2406.03133](https://arxiv.org/abs/2406.03133) — *The Harder You Try, The Harder You Fail: The KeyTrap Denial-of-Service Algorithmic Complexity Attacks on DNSSEC* (2024)
- **Authors:** Elias Heftrig, Haya Schulmann, Niklas Vogel, Michael Waidner.
- **Vulnerability Tracked:** **CVE-2023-50387** (KeyTrap).
- **Mechanism & Metrics:** Exploits Postel's Law-driven DNSSEC behavior where validating resolvers exhaustively try combinations of colliding/multiple DNSKEYs and RRSIGs. A **single maliciously crafted DNS packet** induces up to a **2,000,000× spike in CPU instruction count**, stalling vulnerable resolvers for up to **16 hours** and denying DNS service to downstream clients.
- **Relevance to WhiteDNS:** Directly justifies adding KeyTrap complexity counters/warnings to `Dnssec.h` / `DnssecPath.h` (key-tag collisions, `dnskey_count × rrsig_count` validation work-factor caps, and max signature-verification attempts per RRset).

#### 20. [arXiv:2512.11431](https://arxiv.org/abs/2512.11431) — *Mind the Gap: Cross-RFC Formal Analysis Exposes DNSSEC's Hidden Vulnerabilities* (2025/2026)
- **Authors:** Qifan Zhang, Zilin Shen, Imtiaz Karim, Elisa Bertino, Zhou Li *(also indexed under earlier title "Proving DNSSEC Correctness: A Formal Approach to Secure Domain Name Resolution")*.
- **Methodology:** Introduces **`DnssecVerif`**, built on the **SAPIC+** symbolic verifier, modeling **10 core DNSSEC RFCs** together—including cryptographic operations, stateful caching, and fine-grained concurrency.
- **Key Findings:**
  - Formally proves four core properties under modeled assumptions (Data Origin Authentication, Data Integrity, Chain of Trust Verification, Authenticated Denial of Existence).
  - Uncovers spec ambiguities including **insecure NSEC/NSEC3 coexistence** and automatically rediscovers 3 known attack classes (zone enumeration, DNSSEC downgrade, etc.).
  - Discovers **Cross-Zone Wildcard Cache Poisoning**: a malicious signed child zone abuses interactions between wildcard expansion (RFC 4034/4035) and aggressive NSEC/NSEC3 cache synthesis (RFC 8198) to inject forged positive records for out-of-bailiwick domains with **`AD=1` set**.
  - All **4 tested major resolvers** (BIND, Unbound, Knot Resolver, PowerDNS Recursor) accepted malformed wildcard material under default configs and released patches; accompanied by a **2.2M+ open-resolver** measurement study and concrete updates proposed to 4 RFCs.
- **Epistemic Impact for WhiteDNS:** Proves that **`AD=1` alone from a resolver is NOT infallible**—WhiteDNS's independent local `Dnssec.h` verification + multi-resolver + `AA=1` three-gate `PoisonProof` theorem is architecturally right to distrust a single upstream `AD` bit.

---

### E. Post-Quantum DNSSEC & System-Level PQC Transition

#### 21. [arXiv:2411.07535](https://arxiv.org/abs/2411.07535) — *Double-Signed Fragmented DNSSEC for Countering Quantum Threat* (2024)
- **Authors:** Syed W. Shah, Lei Pan, Dinh Duc Nha Nguyen, Robin Doss, Warren Armstrong, Praveen Gauravaram.
- **Contribution:** Proposes an interim quantum-transition scheme pairing **dual classical + post-quantum signatures** ("double-signed") with **application-layer resource record fragmentation and reassembly**, implemented on top of **OQS-BIND**.
- **Key Result:** Shows that dual-signing + application-layer fragmentation preserves backward compatibility and cryptographic hedge security during PQC migration without prohibitive resolution overhead, avoiding IP-layer fragmentation vulnerabilities triggered when combined classical+PQC records exceed UDP safe limits.
- **Limitations:** Increases zone size and authoritative/resolver complexity; requires coordinated signaling/reassembly support between peers.

#### 22. [arXiv:2506.19943](https://arxiv.org/abs/2506.19943) — *Quantum-Resistant Domain Name System: A Comprehensive System-Level Study* (2025)
- **Contribution:** Introduces **`PQC-DNS`**, a unified system-level evaluation framework benchmarking legacy, post-quantum, and hybrid cryptography across **DNSSEC, DoT, and DoH** using **BIND9** and **TLS 1.3** integrated with **Open Quantum Safe (OQS)**.
- **Key Trade-offs:**
  - **Lattice-based primitives** (e.g., ML-KEM, Falcon, ML-DSA variants) deliver practical latency and resource overhead profiles.
  - **Hash-based primitives** (e.g., SPHINCS+) sharply inflate message sizes and processing overhead.
- **Security Risks Highlighted:** Protocol downgrade risks during hybrid/PQC transition, UDP-to-TCP fallback & fragmentation vulnerabilities from larger payloads, and elevated DoS amplification exposure.

---

## 3. Actionable Protocol & Cryptographic Improvements for WhiteDNS

All recommendations below map directly to existing symbols verified in `include/whitedns/` and preserve WhiteDNS's strict epistemic hierarchy (`Observation != Anomaly != Security Finding != Confirmed Attack`).

### 3.1 `Wire.h` ([Wire.h](file:///e:/WhiteDNS/include/whitedns/core/Wire.h))
- **Source Papers:** [2310.03202], [2411.09895], [2501.13540], [2609.09345], [2411.07535], [2506.19943]
- **Existing Strengths:** `Message` already parses `has_edns`, `edns_udp_payload`, `dnssec_ok`, `edns_extended_rcode`, `EdeInfo`, `has_cookie`, `client_cookie`, `server_cookie`, `SvcbData`, `CaaData`, and exposes `validate_response_echo(query, response, reason)`.
- **Actionable Upgrades:**
  1. Track **raw wire response byte length** (`size_t wire_bytes = 0`) and **IP/TC truncation state** (`flags.tc` paired with whether a TCP retry occurred) directly on `Message` so downstream analyzers (`PoisonClassifier`, `DnssecPath`) can evaluate POPS-style `TC`-flag mitigation ([2501.13540]) and fragmentation/PQC size risk ([2411.09895], [2506.19943]).
  2. Strengthen `validate_response_echo` diagnostics with explicit mismatch tags (TXID mismatch, QNAME/case mismatch, QTYPE/QCLASS mismatch, unexpected `QR=0`, unsolicited authority/additional records) aligned with ResolverFuzz differential bug classes ([2310.03202]).
  3. Add optional **DNSSEC/PQC algorithm registry helpers** to label hybrid/PQC or experimental algorithm numbers cleanly without rejecting unknown algorithms as parse errors (keeping forward compatibility for [2411.07535], [2506.19943]).

### 3.2 `Transport.h` ([Transport.h](file:///e:/WhiteDNS/include/whitedns/core/Transport.h))
- **Source Papers:** [2305.00790], [2504.09200], [2501.13540], [2609.09345], [2612.01665]
- **Existing Strengths:** Clean virtual `DnsTransport` interface with `TransportKind { Udp, Tcp, Tls, Https }`, `TransportResult` (including `rtt` and `endpoint`), `UdpTransport`, and `TcpTransport`.
- **Actionable Upgrades:**
  1. Extend `TransportKind` with `Quic` (DoQ, RFC 9250) and optional metadata `bool used_tcp_fallback = false` plus `uint16_t source_port = 0` on `TransportResult` to enable auditing of `TC=1` TCP retries ([2501.13540]) and client ephemeral-port entropy diagnostics ([2609.09345]).
  2. Add optional `bool quic_datagram_mode = false` flag / capability note when modeling constrained/IoT DoQ transports ([2504.09200]), and compare observed DoQ vs. DoH/2 vs. DoUDP latency distributions ([2305.00790], [2612.01665]).

### 3.3 `DohClient.h` ([DohClient.h](file:///e:/WhiteDNS/include/whitedns/core/DohClient.h))
- **Source Papers:** [2204.03975], [2310.11325], [2102.08332], [2606.24105], [2506.19943]
- **Existing Strengths:** Provides `doh_lookup` / `doh_lookup_url` HTTPS DNS-JSON fallback when UDP resolvers strip or hide `DS`/`DNSKEY`.
- **Actionable Upgrades:**
  1. Add timing (`rtt_ms`), HTTP version (`h2` vs. `h3`), and payload byte-size telemetry (`request_bytes`, `response_bytes`) to `DohQueryResult` so WhiteDNS can quantify DoH/2 vs. DoH/3 overhead ([2204.03975], [2612.01665]) and feed burst/size features to privacy analysis ([2606.24105], [2310.11325]).
  2. Note explicitly when DNS-JSON fallback is used vs. RFC 8484 wire-format DoH, and flag TLS downgrade / non-PQC cipher negotiation risks when auditing endpoints ([2506.19943]).

### 3.4 `Odoh.h` ([Odoh.h](file:///e:/WhiteDNS/include/whitedns/core/Odoh.h))
- **Source Papers:** [2104.13785], [2507.20806], [2612.01665]
- **Existing Strengths:** Full RFC 9230 `odoh_encrypt_query`, `parse_odoh_configs`, `fetch_odoh_configs`, `OdohResult` with `oblivious`, `proxy`, `target`, `ciphertext_bytes`, `qname_len`, `kem_id`, `kdf_id`, `aead_id`.
- **Actionable Upgrades:**
  1. Add **operator-independence check** helper (flagging when `proxy` and `target` share an organizational domain/ASN or when `proxy_url_template == "direct"`), directly documenting the single-relay non-collusion assumption addressed by $\mu$ODNS ([2104.13785]) and PIR-based PDNS ([2507.20806]).
  2. Add optional **wire-overhead & transport metadata** fields (`relay_rtt_ms`, `transport_protocol` e.g. `h2`/`h3`/`doq`, `estimated_odoq_wire_bytes`) so comparisons between ODoH and ODoQ reflect empirical RSA-OAEP/payload inflation (~406 B vs. ~216 B) and tail-latency gaps under loss ([2612.01665]).

### 3.5 `OdohLeakModels.h` ([OdohLeakModels.h](file:///e:/WhiteDNS/include/whitedns/core/OdohLeakModels.h))
- **Source Papers:** [1909.11601], [2102.08332], [2104.13785], [2507.20806], [2606.24105], [2612.01665]
- **Existing Strengths:** Already models `sealed`, `residual`, `leak`, `info` findings and includes `PaddingLeakEstimate` with `timing_residual = true` and `mi_upper_bound_bits`.
- **Actionable Upgrades:**
  1. Add explicit leak-model IDs for:
     - **Destination-IP WF residual** (`status = "residual"`): even under encrypted DNS/ECH/ODoH, connecting to returned IPs leaks multi-domain site structure ([2102.08332]).
     - **DoH/3 burst-timing residual** (`status = "residual"`): HTTP/3 over QUIC does not eliminate inter-arrival/statistical WF ([2606.24105]).
     - **Single-relay collusion risk** (`status = "residual"` when proxy/target are independent, `"leak"` when same operator or `"direct"`): notes that only multi-relay ($\mu$ODNS, [2104.13785]), TEE remote attestation (PDoT, [1909.11601]), or single-server PIR (PDNS, [2507.20806]) removes the single-relay trust assumption.
  2. Expose `burst_variance_ms` or `sequence_count` in `PaddingLeakEstimate` to connect RFC 8467 size buckets with temporal sequence features ([2606.24105]).

### 3.6 `Dnssec.h` ([Dnssec.h](file:///e:/WhiteDNS/include/whitedns/Dnssec.h))
- **Source Papers:** [2406.03133], [2403.15233], [2512.11431], [2411.07535], [1305.0854]
- **Existing Strengths:** Implements cryptographic parent–child `validate_ds_dnskey_chain`, `verify_dnskey_rrsig`, and `verify_rrsig_over` with structured `Json::Value evidence`.
- **Actionable Upgrades:**
  1. Enforce **KeyTrap algorithmic complexity guards** ([2406.03133], CVE-2023-50387) in `verify_dnskey_rrsig` / `verify_rrsig_over`: cap `keytag` collisions, total signature verification attempts per RRset, and record `sig_checks_attempted`, `sig_checks_capped`, and `keytag_collisions` in `DnssecChainResult::evidence`.
  2. Add **owner-name / wildcard bailiwick checks** inside `verify_rrsig_over` (verifying `labels` count in RRSIG vs. owner name and rejecting out-of-bailiwick wildcard synthesis) informed by Cross-Zone Wildcard Cache Poisoning ([2512.11431]).
  3. Design algorithm dispatch table to accept **dual-signature / hybrid RRsets** cleanly (evaluating classical validation independently while recording unrecognized PQC algorithm tags as informational rather than failing closed, per [2411.07535]).

### 3.7 `DnssecPath.h` ([DnssecPath.h](file:///e:/WhiteDNS/include/whitedns/core/DnssecPath.h))
- **Source Papers:** [2403.15233], [2405.19851], [2406.03133], [2512.11431], [2411.07535], [2506.19943]
- **Existing Strengths:** Already collects `algorithms`, `ds_digests`, `ksk_count`, `zsk_count`, `nsec3_max_iterations`, `has_nxname`, `max_udp_response_bytes` and computes `DnssecDiagnostic` flags (`sha1_deprecated`, `nsec3_high_iterations`, `compact_denial_nxname`, `oversized_udp_risk`, `rollover_in_progress`).
- **Actionable Upgrades:**
  1. Add **KeyTrap complexity score** (`int keytag_collision_count`, `int validation_work_product = dnskey_count * rrsig_count`, `bool keytrap_risk`) to `DnssecPathReport` / `DnssecDiagnostic` ([2406.03133]).
  2. Annotate `nsec3_high_iterations` explicitly with **CVE-2023-50868** (NSEC3-encloser CPU exhaustion risk, noting up to 72× CPU spike at low packet rates, [2403.15233]).
  3. Add **`bool nsec_nsec3_coexist`** warning flag to detect insecure/ambiguous coexistence of NSEC and NSEC3 records in the same zone/response ([2512.11431]).
  4. Add **`bool wildcard_expansion_seen`** (comparing RRSIG `labels` field against owner-name label count) to flag potential Cross-Zone Wildcard Cache Poisoning surfaces ([2512.11431]).
  5. Add **`bool resolver_validation_verified`** / probe note warning users not to equate `DO=1` support with actual validation (<18% IPv4 / <38% IPv6 open resolvers validate, [2405.19851]).
  6. Extend `oversized_udp_risk` notes with **PQC readiness sizing** comparing `max_udp_response_bytes` against classical vs. dual-signed/PQC thresholds ([2411.07535], [2506.19943]).

### 3.8 `PoisonClassifier.h` ([PoisonClassifier.h](file:///e:/WhiteDNS/include/whitedns/core/PoisonClassifier.h))
- **Source Papers:** [1305.0854], [2310.03202], [2411.09895], [2501.13540], [2512.11431], [2609.09345]
- **Existing Strengths:** Multi-resolver `a_sets`, `sets_agree`, `dnssec_match`, `aa_sets`, 3 gates, `/24` Jaccard `slash24_overlap`, `cdn_geo_steering_likely`, `sinkhole_match`.
- **Actionable Upgrades:**
  1. Add **resolver `AD`-bit distrust note / local-crypto gate verification**: per [2512.11431], a resolver can return `AD=1` on a forged wildcard record; `gate_dnssec` should prefer **independent local `Dnssec.h` validation** over trusting upstream `AD=1` alone.
  2. Add optional **response-anomaly indicators** (`bool echo_mismatch`, `bool saw_truncation_retry`, `bool large_udp_fragment_risk`) linked to `Wire::Message` so POPS-like `TC`-flag mitigation ([2501.13540]), ResolverFuzz anomalies ([2310.03202]), and cross-layer fragmentation risks ([2411.09895]) are surfaced cleanly as `ANOMALY`/`SUSPICIOUS` (never jumping straight to `CONFIRMED_BY_VALIDATION` without all three gates).
  3. Add advisory warning when plaintext UDP resolves diverge on multi-tenant/endpoint environments regarding cross-user/app source-port leakage ([2609.09345]).

### 3.9 `PoisonProof.h` ([PoisonProof.h](file:///e:/WhiteDNS/include/whitedns/core/PoisonProof.h))
- **Source Papers:** [2512.11431], [2405.19851], [2501.13540]
- **Existing Strengths:** Strict conjunction `confirmed = gate_dnssec && gate_resolver && gate_aa`; statistical `posterior` never confirms poisoning alone.
- **Actionable Upgrades:**
  1. Preserve the strict 3-gate theorem unchanged.
  2. Clarify in `ProofResult::proof` text **how `gate_dnssec` was established** (local cryptographic verification vs. upstream `AD=1` claim), citing [2405.19851] (most open resolvers do not validate) and [2512.11431] (even validating resolvers can emit false `AD=1` under Cross-Zone Wildcard Cache Poisoning).
  3. Treat high `posterior` or POPS-style `TC=1` rule triggers ([2501.13540]) strictly as supporting evidence strength (`confirmed == false` if any deterministic gate fails).

### 3.10 `FaultReport.h` ([FaultReport.h](file:///e:/WhiteDNS/include/whitedns/core/FaultReport.h))
- **Source Papers:** [1711.05696], [2310.03202], [2403.15233], [2405.19851], [2406.03133]
- **Existing Strengths:** Clean pure classifier `classify_cd_differential` handling `CD=0` vs. `CD=1` + optional RFC 8914 `EDE` codes (`dnssec_validation_failure`, `upstream_or_network_outage`, `nxdomain_or_nodata`, `healthy`, `inconclusive`).
- **Actionable Upgrades:**
  1. Add **active validator sanity check** mode (inspired by [2405.19851]) documenting whether a resolver returns `SERVFAIL` on known-bogus DNSSEC test zones—distinguishing a *non-validating resolver returning `NOERROR`* from a genuinely healthy signed lookup.
  2. Map RFC 8914 EDE codes and timeouts to operational fault classes informed by [1711.05696] (authoritative misconfiguration), [2406.03133] (validation timeout / possible KeyTrap complexity exhaustion), and [2403.15233] (NSEC3 verification exhaustion / `SERVFAIL` under load).
  3. Include non-crash differential inconsistency hints (e.g., `CD=0` succeeds while `CD=1` fails, or inconsistent rcodes across retries) as ResolverFuzz-class anomalies ([2310.03202]).

---

## Knowledge Graph Edges

- [arxiv:1305.0854] --ANALYZES--> [target:OffPathChallengeResponse] | Critiques TCP/DNS header-field challenge-response defenses against off-path attackers
- [arxiv:1305.0854] --TARGETS_MODULE--> [target:PoisonClassifier] | Motivates cryptographic DNSSEC validation over heuristic TXID/port checks
- [arxiv:1305.0854] --TARGETS_MODULE--> [target:Dnssec] | Advocates cryptographic authentication (DNSSEC/TLS/IPsec)
- [arxiv:1711.05696] --ANALYZES--> [target:DnsMisconfiguration] | Evaluates server-side DNS misconfigurations across popular, academic, and ccTLD zones
- [arxiv:1711.05696] --TARGETS_MODULE--> [target:FaultReport] | Guides triage of operational misconfigurations before escalating as attacks
- [arxiv:1909.11601] --PROPOSES--> [target:PDoT] | Runs recursive DoT resolver inside a TEE with remote attestation
- [arxiv:1909.11601] --TARGETS_MODULE--> [target:OdohLeakModels] | Defines TEE-attested baseline contrasting trust assumptions in ODoH/DoT
- [arxiv:1909.11601] --REFERENCES_RFC--> [target:RFC7858] | Extends DNS-over-TLS privacy with hardware attestation
- [arxiv:2102.08332] --DETECTS--> [target:IpWebsiteFingerprinting] | Identifies visited sites from destination IPs despite DoT/DoH/ECH encryption
- [arxiv:2102.08332] --TARGETS_MODULE--> [target:OdohLeakModels] | Motivates modeling destination-IP exposure as a residual leak
- [arxiv:2104.13785] --PROPOSES--> [target:MuODNS] | Multi-relay mutualized oblivious DNS mitigating single-relay collusion
- [arxiv:2104.13785] --MITIGATES--> [target:RelayResolverCollusion] | Conceals client identity even if an unknown relay subset colludes with target
- [arxiv:2104.13785] --TARGETS_MODULE--> [target:Odoh] | Informs relay-independence and collusion risk checks
- [arxiv:2204.03975] --ANALYZES--> [target:DohTrafficCharacterization] | Measures DoH protocol overhead and flow detectability patterns
- [arxiv:2204.03975] --TARGETS_MODULE--> [target:DohClient] | Motivates payload/overhead telemetry in DoH client results
- [arxiv:2204.03975] --REFERENCES_RFC--> [target:RFC8484] | Characterizes deployed DNS-over-HTTPS traffic
- [arxiv:2305.00790] --ANALYZES--> [target:DoqWebPerformance] | Benchmarks DoQ vs DoH (up to 10% faster) and DoUDP (~2% slower)
- [arxiv:2305.00790] --TARGETS_MODULE--> [target:Transport] | Motivates adding Quic TransportKind for low-latency encrypted DNS
- [arxiv:2305.00790] --REFERENCES_RFC--> [target:RFC9250] | Evaluates standardized DNS-over-QUIC performance
- [arxiv:2310.03202] --PROPOSES--> [target:ResolverFuzz] | Stateful PCFG/differential fuzzer for non-crash DNS resolver bugs (23 vulns, 15 CVEs)
- [arxiv:2310.03202] --DETECTS--> [target:DnsCachePoisoning] | Discovers non-crash logic flaws including cache poisoning across 6 resolvers
- [arxiv:2310.03202] --TARGETS_MODULE--> [target:Wire] | Reinforces strict validate_response_echo diagnostics
- [arxiv:2310.11325] --PROPOSES--> [target:DohAutoencoderDetection] | Unsupervised autoencoder anomaly detection for malicious DoH traffic
- [arxiv:2310.11325] --TARGETS_MODULE--> [target:DohClient] | Motivates flow-level size/timing telemetry without plaintext inspection
- [arxiv:2403.15233] --ANALYZES--> [target:Nsec3EncloserAttack] | Evaluates CVE-2023-50868 (up to 72x CPU spike; 2.7%-30% benign loss at 150 rec/s)
- [arxiv:2403.15233] --REFERENCES_RFC--> [target:RFC5155] | Shows CPU exhaustion occurs even within RFC 5155 iteration limits
- [arxiv:2403.15233] --TARGETS_MODULE--> [target:DnssecPath] | Validates nsec3_max_iterations and nsec3_high_iterations risk diagnostics
- [arxiv:2405.19851] --PROPOSES--> [target:RemoteValidatorClassifier] | Probes open/closed resolvers with 1 valid + 7 misconfigured domains
- [arxiv:2405.19851] --ANALYZES--> [target:DnssecValidationDeployment] | Finds <18% IPv4 and <38% IPv6 open resolvers actually validate DNSSEC
- [arxiv:2405.19851] --TARGETS_MODULE--> [target:FaultReport] | Justifies active validator sanity checks beyond DO=1 advertisement
- [arxiv:2406.03133] --DETECTS--> [target:KeyTrapDoS] | Discloses CVE-2023-50387 single-packet DNSSEC CPU DoS (up to 2,000,000x spike, 16h stall)
- [arxiv:2406.03133] --TARGETS_MODULE--> [target:Dnssec] | Motivates keytag-collision and verification work-factor caps in RRSIG verification
- [arxiv:2406.03133] --TARGETS_MODULE--> [target:DnssecPath] | Adds KeyTrap complexity risk score to DnssecDiagnostic
- [arxiv:2411.07535] --PROPOSES--> [target:DoubleSignedFragmentedDnssec] | Dual classical+PQC signatures with application-layer RR fragmentation on OQS-BIND
- [arxiv:2411.07535] --MITIGATES--> [target:PqcDnssecPacketBloat] | Avoids IP fragmentation during interim quantum-safe DNSSEC transition
- [arxiv:2411.07535] --TARGETS_MODULE--> [target:Dnssec] | Recommends hybrid/dual-signature-tolerant algorithm dispatch
- [arxiv:2411.09895] --ANALYZES--> [target:CrossLayerOffPathAttacks] | Surveys IP/ICMP/TCP cross-layer side-channels enabling off-path hijacking and poisoning
- [arxiv:2411.09895] --TARGETS_MODULE--> [target:Wire] | Tracks fragmentation and truncation signals across layers
- [arxiv:2501.13540] --PROPOSES--> [target:POPS] | IPS cache poisoning defense with 3 rules + TC-flag TCP fallback mitigation
- [arxiv:2501.13540] --MITIGATES--> [target:DnsCachePoisoning] | Reduces statistical poisoning success rate to 0.0076% at 5%-10% packet inspection
- [arxiv:2501.13540] --TARGETS_MODULE--> [target:PoisonProof] | Frames TC-flag rule alerts as supporting evidence, preserving 3-gate proof
- [arxiv:2504.09200] --PROPOSES--> [target:DoqDatagramExtension] | Datagram delivery mode for DoQ conserving CPU/memory/power in IoT
- [arxiv:2504.09200] --REFERENCES_RFC--> [target:RFC9250] | Extends stream-based DoQ with datagram transport option
- [arxiv:2504.09200] --TARGETS_MODULE--> [target:Transport] | Informs DoQ transport mode metadata
- [arxiv:2506.19943] --PROPOSES--> [target:PqcDnsFramework] | Benchmarks DNSSEC, DoT, and DoH with OQS/BIND9/TLS 1.3 hybrid and PQC primitives
- [arxiv:2506.19943] --ANALYZES--> [target:PqcDowngradeAndAmplification] | Quantifies lattice vs hash-based (SPHINCS+) overhead, fragmentation, and amp risks
- [arxiv:2506.19943] --TARGETS_MODULE--> [target:DnssecPath] | Guides PQC readiness thresholds alongside max_udp_response_bytes
- [arxiv:2507.20806] --PROPOSES--> [target:PdnsPir] | Integrates single-server PIR into recursive DNS eliminating non-collusion assumptions
- [arxiv:2507.20806] --MITIGATES--> [target:RelayResolverCollusion] | Removes trust dependency on non-colluding ODoH relays
- [arxiv:2507.20806] --TARGETS_MODULE--> [target:OdohLeakModels] | Contrasts single-relay trust residuals against PIR-based privacy
- [arxiv:2512.11431] --PROPOSES--> [target:DnssecVerif] | Automated SAPIC+ formal verifier covering 10 core DNSSEC RFCs
- [arxiv:2512.11431] --DETECTS--> [target:CrossZoneWildcardCachePoisoning] | Forged out-of-bailiwick records with AD=1 across 4 major resolvers
- [arxiv:2512.11431] --REFERENCES_RFC--> [target:RFC8198] | Exposes interaction between aggressive cache synthesis and wildcard expansion
- [arxiv:2512.11431] --REFERENCES_RFC--> [target:RFC4034] | Identifies wildcard/NSEC/NSEC3 specification ambiguities
- [arxiv:2512.11431] --TARGETS_MODULE--> [target:PoisonProof] | Proves upstream AD=1 alone is insufficient; validates independent local gate_dnssec
- [arxiv:2512.11431] --TARGETS_MODULE--> [target:DnssecPath] | Motivates nsec_nsec3_coexist and wildcard_expansion_seen checks
- [arxiv:2606.24105] --PROPOSES--> [target:DoHFuse] | Dual-branch DMAG-LSTM website fingerprinting attack over DoH/3 (HTTP/3/QUIC)
- [arxiv:2606.24105] --TARGETS_MODULE--> [target:OdohLeakModels] | Reinforces timing_residual=true even under HTTP/3/QUIC encrypted DNS
- [arxiv:2609.09345] --DETECTS--> [target:CrossUserAppPortLeak] | Local unprivileged app + remote attacker collapse DNS source-port/ISN entropy across 5 OSes
- [arxiv:2609.09345] --TARGETS_MODULE--> [target:Transport] | Motivates auditing ephemeral source-port entropy and encrypted transports
- [arxiv:2612.01665] --ANALYZES--> [target:OdoqPerformance] | ODoQ relay <1.5 ms; ODoH/H2 95th-pct up to 2.3x slower under 5% loss; ODoQ ~406B vs ~216B
- [arxiv:2612.01665] --REFERENCES_RFC--> [target:RFC9230] | Compares ODoQ directly against ODoH over HTTP/2 and HTTP/3
- [arxiv:2612.01665] --TARGETS_MODULE--> [target:Odoh] | Guides ODoH vs ODoQ wire-size and tail-latency modeling
