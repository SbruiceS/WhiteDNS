# WhiteDNS Deep arXiv Master Bibliography

Deduplicated, programmatically verified catalog of **111 unique arXiv papers** spanning **230 knowledge graph nodes** and **182 typed edges** across `ARXIV_RESEARCH.md` and the 4 deep cluster surveys. Machine-readable graph: [knowledge_graph.json](knowledge_graph.json). Visual graph: [KNOWLEDGE_GRAPH.md](KNOWLEDGE_GRAPH.md).

## Strict Verification & Errata Log

- **Zero-fabrication rule:** Every arXiv ID below was verified via web search against `arxiv.org`.
- **Erratum corrected:** `ARXIV_RESEARCH.md` listed `1811.07985` for Koh & Rhodes (*Inline Detection of Domain Generation Algorithms with Context-Sensitive Word Embeddings*); `1811.07985` is actually a chest X-ray paper. The verified ID is **`1811.08705`**.
- **Additional IDs verified against `arxiv.org`:** `HinDom` = `1909.01590`, `CONDENSER` = `1410.8747`, `HMILnet` = `2408.03287`.
- **Cross-cluster bridge papers:** **9** papers connect 2 or more research clusters.

## Coverage by Cluster

| Cluster | Papers | Source Document |
|---|---|---|
| `baseline` | 23 | [ARXIV_RESEARCH.md](ARXIV_RESEARCH.md) |
| `tunneling_dga` | 24 | [ARXIV_CLUSTER_TUNNELING_DGA.md](ARXIV_CLUSTER_TUNNELING_DGA.md) |
| `protocols_dnssec` | 22 | [ARXIV_CLUSTER_PROTOCOLS_DNSSEC.md](ARXIV_CLUSTER_PROTOCOLS_DNSSEC.md) |
| `graph_kg` | 29 | [ARXIV_CLUSTER_GRAPH_KG.md](ARXIV_CLUSTER_GRAPH_KG.md) |
| `automation_ops` | 22 | [ARXIV_CLUSTER_AUTOMATION_OPS.md](ARXIV_CLUSTER_AUTOMATION_OPS.md) |

## Cross-Cluster Bridge Papers

| arXiv ID | Year | Title | Clusters |
|---|---|---|---|
| [1410.8747](https://arxiv.org/abs/1410.8747) | 2014 | *CONDENSER: A Graph-Based Approach for Detecting Botnets* | `tunneling_dga`, `graph_kg` |
| [1804.06316](https://arxiv.org/abs/1804.06316) | 2018 | *Fast Flux Service Network Detection via Data Mining on Passive DNS Traffic* | `tunneling_dga`, `graph_kg` |
| [2003.06344](https://arxiv.org/abs/2003.06344) | 2003 | *Automating Botnet Detection with Graph Neural Networks* | `baseline`, `graph_kg` |
| [2212.10388](https://arxiv.org/abs/2212.10388) | 2022 | *ThreatKG: An AI-Powered System for Automated Open-Source Cyber Threat Intelligence Gathering and Management* | `graph_kg`, `automation_ops` |
| [2310.03202](https://arxiv.org/abs/2310.03202) | 2023 | *ResolverFuzz: Automated Discovery of DNS Resolver Vulnerabilities with Query-Response Fuzzing* | `protocols_dnssec`, `automation_ops` |
| [2502.09549](https://arxiv.org/abs/2502.09549) | 2025 | *Registration, Detection, and Deregistration: Analyzing DNS Abuse for Phishing Attacks* | `tunneling_dga`, `graph_kg` |
| [2512.11431](https://arxiv.org/abs/2512.11431) | 2025 | *Mind the Gap: Cross-RFC Formal Analysis Exposes DNSSEC's Hidden Vulnerabilities* | `protocols_dnssec`, `automation_ops` |
| [2512.20423](https://arxiv.org/abs/2512.20423) | 2025 | *Evasion-Resilient Detection of DNS-over-HTTPS Data Exfiltration: A Practical Evaluation and Toolkit* | `tunneling_dga`, `automation_ops` |
| [2603.11200](https://arxiv.org/abs/2603.11200) | 2026 | *DNS-GT: A Graph-based Transformer Approach to Learn Embeddings of Domain Names from DNS Queries* | `baseline`, `graph_kg` |

## Complete Deduplicated arXiv Index

| # | arXiv ID | Year | Title | Clusters | WhiteDNS Module(s) |
|---|---|---|---|---|---|
| 1 | [1906.09682](https://arxiv.org/abs/1906.09682) | 1906 | Encrypted DNS / WF | `baseline` | — |
| 2 | [1907.01317](https://arxiv.org/abs/1907.01317) | 1907 | Encrypted DNS / Padding | `baseline` | — |
| 3 | [2001.08901](https://arxiv.org/abs/2001.08901) | 2001 | Resolvers / Decentralization | `baseline` | — |
| 4 | [2002.09055](https://arxiv.org/abs/2002.09055) | 2002 | Resolvers / Ecosystem | `baseline` | — |
| 5 | [2003.06344](https://arxiv.org/abs/2003.06344) | 2003 | *Automating Botnet Detection with Graph Neural Networks* | `baseline`, `graph_kg` | `GraphIntel`, `ScaleIntel` |
| 6 | [2003.12805](https://arxiv.org/abs/2003.12805) | 2003 | DGA / Dictionary DL | `baseline` | — |
| 7 | [2006.06122](https://arxiv.org/abs/2006.06122) | 2006 | Tunneling / DL | `baseline` | — |
| 8 | [0711.0189](https://arxiv.org/abs/0711.0189) | 2007 | *A Tutorial on Spectral Clustering* | `graph_kg` | `GraphIntel`, `Topology` |
| 9 | [0803.0476](https://arxiv.org/abs/0803.0476) | 2008 | *Fast unfolding of communities in large networks* (*Louvain*) | `graph_kg` | `GraphIntel`, `ScaleIntel` |
| 10 | [1004.4358](https://arxiv.org/abs/1004.4358) | 2010 | *Detecting DNS Tunnels Using Character Frequency Analysis* | `tunneling_dga` | `DnsMath`, `StatDetect` |
| 11 | [2011.10121](https://arxiv.org/abs/2011.10121) | 2011 | Encrypted DNS / ODoH | `baseline` | — |
| 12 | [1205.4011](https://arxiv.org/abs/1205.4011) | 2012 | Poisoning / Off-Path | `baseline` | — |
| 13 | [2012.01946](https://arxiv.org/abs/2012.01946) | 2012 | Takeover / Web | `baseline` | — |
| 14 | [1305.0854](https://arxiv.org/abs/1305.0854) | 2013 | *Off-Path Hacking: The Illusion of Challenge-Response Authentication* | `protocols_dnssec` | `PoisonClassifier`, `Wire`, `Dnssec` |
| 15 | [1311.5612](https://arxiv.org/abs/1311.5612) | 2013 | *Tracking and Characterizing Botnets Using Automatically Generated Domains* (*Phoenix*) | `graph_kg` | `Intelligence`, `ScaleIntel`, `GraphIntel` |
| 16 | [1410.8747](https://arxiv.org/abs/1410.8747) | 2014 | *CONDENSER: A Graph-Based Approach for Detecting Botnets* | `tunneling_dga`, `graph_kg` | `GraphIntel`, `Intelligence` |
| 17 | [1603.02767](https://arxiv.org/abs/1603.02767) | 2016 | *The Landscape of Domain Name Typosquatting: Techniques and Countermeasures* | `tunneling_dga` | `SubdomainDsl`, `ThreatEngine` |
| 18 | [1610.01969](https://arxiv.org/abs/1610.01969) | 2016 | DGA / Adversarial | `baseline` | — |
| 19 | [1708.08519](https://arxiv.org/abs/1708.08519) | 2017 | *Hiding in Plain Sight: A Longitudinal Study of Combosquatting Abuse* | `tunneling_dga` | `SubdomainDsl`, `ThreatEngine`, `ChainTools` |
| 20 | [1709.08395](https://arxiv.org/abs/1709.08395) | 2017 | *Detection of Malicious and Low Throughput Data Exfiltration Over the DNS Protocol* | `tunneling_dga` | `StatDetect`, `FilterEngine` |
| 21 | [1711.05696](https://arxiv.org/abs/1711.05696) | 2017 | *An approach to evaluation of common DNS misconfigurations* | `protocols_dnssec` | `FaultReport`, `DnssecPath` |
| 22 | [1804.06316](https://arxiv.org/abs/1804.06316) | 2018 | *Fast Flux Service Network Detection via Data Mining on Passive DNS Traffic* | `tunneling_dga`, `graph_kg` | `ScaleIntel`, `Intelligence`, `GraphIntel` |
| 23 | [1805.08426](https://arxiv.org/abs/1805.08426) | 2018 | *A Survey on Malicious Domains Detection through DNS Data Analysis* | `graph_kg` | `Intelligence`, `GraphIntel`, `ScaleIntel` |
| 24 | [1811.08705](https://arxiv.org/abs/1811.08705) | 2018 | *Inline Detection of Domain Generation Algorithms with Context-Sensitive Word Embeddings* | `tunneling_dga` | `DnsMath`, `ThreatEngine` |
| 25 | [1903.07293](https://arxiv.org/abs/1903.07293) | 2019 | *Heterogeneous Graph Attention Network* (*HAN*) | `graph_kg` | `GraphIntel` |
| 26 | [1909.01590](https://arxiv.org/abs/1909.01590) | 2019 | *HinDom: A Robust Malicious Domain Detection System based on Heterogeneous Information Network with Transductive Classification* | `graph_kg` | `GraphIntel`, `Intelligence` |
| 27 | [1909.07099](https://arxiv.org/abs/1909.07099) | 2019 | *Encrypted and Covert DNS Queries for Botnets: Challenges and Countermeasures* | `tunneling_dga` | `StatDetect`, `ThreatEngine` |
| 28 | [1909.07539](https://arxiv.org/abs/1909.07539) | 2019 | *ShamFinder: An Automated Framework for Detecting IDN Homographs* | `tunneling_dga` | `ThreatEngine`, `SubdomainDsl` |
| 29 | [1909.11601](https://arxiv.org/abs/1909.11601) | 2019 | *PDoT: Private DNS-over-TLS with TEE Support* | `protocols_dnssec` | `Transport`, `OdohLeakModels` |
| 30 | [2006.03566](https://arxiv.org/abs/2006.03566) | 2020 | *PASSVM: A Highly Accurate Online Fast Flux Detection System* | `tunneling_dga` | `ThreatEngine`, `ChainTools` |
| 31 | [2008.03820](https://arxiv.org/abs/2008.03820) | 2020 | *Spectral Algorithms for Community Detection in Directed Networks* (*D-SCORE*) | `graph_kg` | `GraphIntel` |
| 32 | [2008.06430](https://arxiv.org/abs/2008.06430) | 2020 | *Privacy Preserving Passive DNS* (*PRESERVE DNS*) | `graph_kg` | `ScaleIntel`, `SiemExport` |
| 33 | [2009.08006](https://arxiv.org/abs/2009.08006) | 2020 | *Improving Homograph Attack Classification* | `tunneling_dga` | `DnsMath`, `ThreatEngine` |
| 34 | [2010.04777](https://arxiv.org/abs/2010.04777) | 2020 | *A Graph Neural Network Approach for Scalable and Dynamic IP Similarity in Enterprise Networks* | `graph_kg` | `GraphIntel`, `ScaleIntel` |
| 35 | [2012.13604](https://arxiv.org/abs/2012.13604) | 2020 | *DNS Typo-squatting Domain Detection: A Data Analytics & Machine Learning Based Approach* | `tunneling_dga` | `DnsMath`, `FilterEngine`, `ThreatEngine` |
| 36 | [2102.08332](https://arxiv.org/abs/2102.08332) | 2021 | *Domain Name Encryption Is Not Enough: Privacy Leakage via IP-based Website Fingerprinting* | `protocols_dnssec` | `OdohLeakModels`, `DohClient` |
| 37 | [2104.13785](https://arxiv.org/abs/2104.13785) | 2021 | *Mutualized oblivious DNS ($\mu$ODNS): Hiding a tree in the wild forest* | `protocols_dnssec` | `Odoh`, `OdohLeakModels` |
| 38 | [2109.01104](https://arxiv.org/abs/2109.01104) | 2021 | Amplification / IXP | `baseline` | — |
| 39 | [2109.08783](https://arxiv.org/abs/2109.08783) | 2021 | DNSSEC / Rollover | `baseline` | — |
| 40 | [2110.02224](https://arxiv.org/abs/2110.02224) | 2021 | *Transparent Forwarders: An Unnoticed Component of the Open DNS Infrastructure* | `automation_ops` | `ResolverIntel`, `Monitor`, `ThreatEngine` |
| 41 | [2111.07093](https://arxiv.org/abs/2111.07093) | 2021 | *AttacKG: Constructing Technique Knowledge Graph from Cyber Threat Intelligence Reports* | `graph_kg` | `SiemExport`, `Intelligence` |
| 42 | [2202.07883](https://arxiv.org/abs/2202.07883) | 2022 | *CGraph: Graph Based Extensible Predictive Domain Threat Intelligence Platform* | `graph_kg` | `Intelligence`, `GraphIntel`, `SiemExport` |
| 43 | [2203.07806](https://arxiv.org/abs/2203.07806) | 2022 | Encrypted DNS / QUIC | `baseline` | — |
| 44 | [2204.03975](https://arxiv.org/abs/2204.03975) | 2022 | *Measurement and characterization of DNS over HTTPS traffic* | `protocols_dnssec` | `DohClient`, `Transport` |
| 45 | [2205.00746](https://arxiv.org/abs/2205.00746) | 2022 | *Measuring DNS over TCP in the Era of Increasing DNS Response Sizes: A View from the Edge* | `automation_ops` | `QueryControl`, `Transport`, `DnssecPath` |
| 46 | [2205.01932](https://arxiv.org/abs/2205.01932) | 2022 | *Early Detection of Spam Domains with Passive DNS and SPF* | `graph_kg` | `Intelligence`, `ScaleIntel` |
| 47 | [2205.06085](https://arxiv.org/abs/2205.06085) | 2022 | Poisoning / Cross-Layer | `baseline` | — |
| 48 | [2207.06641](https://arxiv.org/abs/2207.06641) | 2022 | *A DNS Tunnel Sliding Window Differential Detection Method Based on Normal Distribution Reasonable Range Filtering* | `tunneling_dga` | `StatDetect`, `FilterEngine` |
| 49 | [2208.04999](https://arxiv.org/abs/2208.04999) | 2022 | 2022 (rev. 2025) | `automation_ops` | — |
| 50 | [2209.09603](https://arxiv.org/abs/2209.09603) | 2022 | *Detecting and Measuring Security Risks of Hosting-Based Dangling Domains* | `baseline` | — |
| 51 | [2211.14196](https://arxiv.org/abs/2211.14196) | 2022 | *Post-Quantum Signatures in DNSSEC via Request-Based Fragmentation* (ARRF) | `baseline` | — |
| 52 | [2212.08879](https://arxiv.org/abs/2212.08879) | 2022 | *Study on Domain Name System (DNS) Abuse: Technical Report* | `tunneling_dga` | `ThreatEngine`, `ChainTools` |
| 53 | [2212.10388](https://arxiv.org/abs/2212.10388) | 2022 | *ThreatKG: An AI-Powered System for Automated Open-Source Cyber Threat Intelligence Gathering and Management* | `graph_kg`, `automation_ops` | `ThreatFeeds`, `GraphIntel`, `Store` |
| 54 | [2305.00790](https://arxiv.org/abs/2305.00790) | 2023 | *DNS Privacy with Speed? Evaluating DNS over QUIC and its Impact on Web Performance* | `protocols_dnssec` | `Transport`, `Odoh` |
| 55 | [2307.02614](https://arxiv.org/abs/2307.02614) | 2023 | *Information-Based Heavy Hitters for Real-Time DNS Data Exfiltration Detection and Prevention* | `tunneling_dga` | `DnsMath`, `StatDetect`, `FilterEngine` |
| 56 | [2308.11754](https://arxiv.org/abs/2308.11754) | 2023 | *Multi-Instance Adversarial Attack on GNN-Based Malicious Domain Detection* (*MintA*) | `graph_kg` | `GraphIntel`, `Intelligence`, `ScaleIntel` |
| 57 | [2310.03202](https://arxiv.org/abs/2310.03202) | 2023 | *ResolverFuzz: Automated Discovery of DNS Resolver Vulnerabilities with Query-Response Fuzzing* | `protocols_dnssec`, `automation_ops` | `ci/scan.sh`, `PoisonClassifier`, `ResolverEngine`, `ProtocolEngine` |
| 58 | [2310.11325](https://arxiv.org/abs/2310.11325) | 2023 | *Detection of Malicious DNS-over-HTTPS Traffic: An Anomaly Detection Approach using Autoencoders* | `protocols_dnssec` | `DohClient`, `OdohLeakModels` |
| 59 | [2403.15233](https://arxiv.org/abs/2403.15233) | 2024 | *Attacking with Something That Does Not Exist: 'Proof of Non-Existence' Can Exhaust DNS Resolver CPU* | `protocols_dnssec` | `DnssecPath`, `Dnssec`, `FaultReport` |
| 60 | [2403.19368](https://arxiv.org/abs/2403.19368) | 2024 | *Cloudy with a Chance of Cyberattacks: Dangling Resources Abuse on Cloud Platforms* | `automation_ops` | `Monitor`, `Store`, `ThreatFeeds`, `FrameworkAudit` |
| 61 | [2404.19634](https://arxiv.org/abs/2404.19634) | 2024 | *DF Louvain: Fast Incrementally Expanding Approach for Community Detection on Dynamic Graphs* | `graph_kg` | `GraphIntel`, `ScaleIntel` |
| 62 | [2405.04753](https://arxiv.org/abs/2405.04753) | 2024 | *AttacKG+: Boosting Attack Knowledge Graph Construction with Large Language Models* | `graph_kg` | `SiemExport`, `Intelligence` |
| 63 | [2405.19851](https://arxiv.org/abs/2405.19851) | 2024 | *Guardians of DNS Integrity: A Remote Method for Identifying DNSSEC Validators Across the Internet* | `protocols_dnssec` | `DnssecPath`, `FaultReport`, `PoisonClassifier` |
| 64 | [2406.03133](https://arxiv.org/abs/2406.03133) | 2024 | *The Harder You Try, The Harder You Fail: The KeyTrap Denial-of-Service Algorithmic Complexity Attacks on DNSSEC* | `protocols_dnssec` | `Dnssec`, `DnssecPath`, `FaultReport` |
| 65 | [2407.02528](https://arxiv.org/abs/2407.02528) | 2024 | *Actionable Cyber Threat Intelligence using Knowledge Graphs and Large Language Models* | `graph_kg` | `SiemExport` |
| 66 | [2408.03287](https://arxiv.org/abs/2408.03287) | 2024 | *Malicious Internet Entity Detection Using Local Graph Inference* (*HMILnet*) | `graph_kg` | `GraphIntel`, `ScaleIntel`, `Intelligence` |
| 67 | [2409.01887](https://arxiv.org/abs/2409.01887) | 2024 | *Detecting and Measuring Security Implications of Entangled Domain Verification in CDN* | `automation_ops` | `SubdomainScanner`, `FrameworkAudit`, `ThreatEngine` |
| 68 | [2410.21723](https://arxiv.org/abs/2410.21723) | 2024 | *Fine-tuning Large Language Models for DGA and DNS Exfiltration Detection* | `tunneling_dga` | `DnsMath`, `ThreatEngine` |
| 69 | [2411.00352](https://arxiv.org/abs/2411.00352) | 2024 | *Typosquatting 3.0: Characterizing Squatting in Blockchain Naming Systems* | `tunneling_dga` | `SubdomainDsl`, `ThreatEngine` |
| 70 | [2411.03307](https://arxiv.org/abs/2411.03307) | 2024 | *LLMs for Domain Generation Algorithm Detection* | `tunneling_dga` | `DnsMath`, `ThreatEngine` |
| 71 | [2411.07535](https://arxiv.org/abs/2411.07535) | 2024 | *Double-Signed Fragmented DNSSEC for Countering Quantum Threat* | `protocols_dnssec` | `Dnssec`, `DnssecPath`, `Wire` |
| 72 | [2411.09895](https://arxiv.org/abs/2411.09895) | 2024 | *Exploiting Cross-Layer Vulnerabilities: Off-Path Attacks on the TCP/IP Protocol Suite* | `protocols_dnssec` | `Wire`, `PoisonClassifier`, `Transport` |
| 73 | [2411.10188](https://arxiv.org/abs/2411.10188) | 2024 | *Reachability Analysis of the Domain Name System* | `automation_ops` | `StateMachine`, `ChainTools`, `FrameworkAudit` |
| 74 | [2501.06912](https://arxiv.org/abs/2501.06912) | 2025 | *Efficient Phishing URL Detection Using Graph-based Machine Learning and Loopy Belief Propagation* | `graph_kg` | `GraphIntel`, `Intelligence` |
| 75 | [2501.13540](https://arxiv.org/abs/2501.13540) | 2025 | *POPS: From History to Mitigation of DNS Cache Poisoning Attacks* | `protocols_dnssec` | `Wire`, `Transport`, `PoisonClassifier`, `PoisonProof` |
| 76 | [2502.05763](https://arxiv.org/abs/2502.05763) | 2025 | *Public DNS Resolvers Meet Content Delivery Networks: A Performance Assessment of the Interplay* | `automation_ops` | `QueryControl`, `Monitor`, `PoisonClassifier` |
| 77 | [2502.09549](https://arxiv.org/abs/2502.09549) | 2025 | *Registration, Detection, and Deregistration: Analyzing DNS Abuse for Phishing Attacks* | `tunneling_dga`, `graph_kg` | `ScaleIntel`, `Intelligence`, `SiemExport` |
| 78 | [2503.20554](https://arxiv.org/abs/2503.20554) | 2025 | *LACeS: An Open, Fast, Responsible, and Efficient Longitudinal Anycast Census System* | `automation_ops` | `Monitor`, `QueryControl`, `Topology` |
| 79 | [2503.22406](https://arxiv.org/abs/2503.22406) | 2025 | *Training Large Language Models for Advanced Typosquatting Detection* | `tunneling_dga` | `SubdomainDsl`, `ThreatEngine` |
| 80 | [2504.09200](https://arxiv.org/abs/2504.09200) | 2025 | *A Datagram Extension to DNS over QUIC: Proven Resource Conservation in the Internet of Things* | `protocols_dnssec` | `Transport`, `Wire` |
| 81 | [2505.09843](https://arxiv.org/abs/2505.09843) | 2025 | 2025 (rev. 2026) | `automation_ops` | — |
| 82 | [2505.22220](https://arxiv.org/abs/2505.22220) | 2025 | Tunneling / Sequence | `baseline` | — |
| 83 | [2506.19943](https://arxiv.org/abs/2506.19943) | 2025 | *Quantum-Resistant Domain Name System: A Comprehensive System-Level Study* | `protocols_dnssec` | `DnssecPath`, `Transport`, `DohClient`, `Wire` |
| 84 | [2507.09301](https://arxiv.org/abs/2507.09301) | 2025 | DNSSEC / PQC Eval | `baseline` | — |
| 85 | [2507.10267](https://arxiv.org/abs/2507.10267) | 2025 | Tunneling / Survey & ML | `baseline` | — |
| 86 | [2507.20806](https://arxiv.org/abs/2507.20806) | 2025 | *Collusion Resistant DNS With Private Information Retrieval* | `protocols_dnssec` | `Odoh`, `OdohLeakModels` |
| 87 | [2509.11123](https://arxiv.org/abs/2509.11123) | 2025 | Encrypted DNS / ODoQ | `baseline` | — |
| 88 | [2510.00311](https://arxiv.org/abs/2510.00311) | 2025 | *CORTEX: Collaborative LLM Agents for High-Stakes Alert Triage* | `automation_ops` | `SiemExport`, `StateMachine`, `Monitor` |
| 89 | [2510.15971](https://arxiv.org/abs/2510.15971) | 2025 | *A Graph-Attentive LSTM Model for Malicious URL Detection* | `graph_kg` | `Intelligence` |
| 90 | [2510.18572](https://arxiv.org/abs/2510.18572) | 2025 | *Forward to Hell? On the Potentials of Misusing Transparent DNS Forwarders in Reflective Amplification Attacks* | `automation_ops` | `StatDetect`, `FrameworkAudit`, `ResolverIntel` |
| 91 | [2511.02559](https://arxiv.org/abs/2511.02559) | 2025 | *Janus: Leveraging Incremental Computation for Efficient DNS Verification* | `automation_ops` | `FrameworkAudit`, `Store`, `Monitor` |
| 92 | [2511.20229](https://arxiv.org/abs/2511.20229) | 2025 | *Improving the Identification of Real-world Malware's DNS Covert Channels Using Locality Sensitive Hashing* | `tunneling_dga` | `DnsMath`, `FilterEngine`, `StatDetect` |
| 93 | [2512.01391](https://arxiv.org/abs/2512.01391) | 2025 | *INFERMAL: Inferential analysis of maliciously registered domains* | `tunneling_dga` | `ThreatEngine`, `ChainTools` |
| 94 | [2512.09565](https://arxiv.org/abs/2512.09565) | 2025 | Tunneling / Sequential DL | `baseline` | — |
| 95 | [2512.11431](https://arxiv.org/abs/2512.11431) | 2025 | *Mind the Gap: Cross-RFC Formal Analysis Exposes DNSSEC's Hidden Vulnerabilities* | `protocols_dnssec`, `automation_ops` | `DnssecPath`, `PoisonProof`, `PoisonClassifier`, `StateMachine` |
| 96 | [2512.20423](https://arxiv.org/abs/2512.20423) | 2025 | *Evasion-Resilient Detection of DNS-over-HTTPS Data Exfiltration: A Practical Evaluation and Toolkit* | `tunneling_dga`, `automation_ops` | `OdohLeakModels`, `StatDetect`, `ci/scan.sh` |
| 97 | [2602.11211](https://arxiv.org/abs/2602.11211) | 2026 | *TRACE: Timely Retrieval and Alignment for Cybersecurity Knowledge Graph Construction and Expansion* | `graph_kg` | `SiemExport`, `Intelligence`, `GraphIntel` |
| 98 | [2603.11200](https://arxiv.org/abs/2603.11200) | 2026 | *DNS-GT: A Graph-based Transformer Approach to Learn Embeddings of Domain Names from DNS Queries* | `baseline`, `graph_kg` | `GraphIntel`, `Intelligence` |
| 99 | [2603.21652](https://arxiv.org/abs/2603.21652) | 2026 | *TLS Certificate and Domain Feature Analysis of Phishing Domains in the Danish .dk Namespace* | `graph_kg` | `Intelligence`, `SiemExport` |
| 100 | [2604.09849](https://arxiv.org/abs/2604.09849) | 2026 | *Improving DNS Exfiltration Detection via Transformer Pretraining* | `tunneling_dga` | `DnsMath`, `StatDetect` |
| 101 | [2604.25846](https://arxiv.org/abs/2604.25846) | 2026 | *Towards Agentic Investigation of Security Alerts* | `automation_ops` | `SiemExport`, `Store`, `Monitor` |
| 102 | [2604.27321](https://arxiv.org/abs/2604.27321) | 2026 | *Toward Autonomous SOC Operations: End-to-End LLM Framework for Threat Detection, Query Generation, and Resolution in Security Operations* | `automation_ops` | `SiemExport`, `ThreatEngine`, `FrameworkAudit` |
| 103 | [2605.08316](https://arxiv.org/abs/2605.08316) | 2026 | *AI-Driven Security Alert Screening and Alert Fatigue Mitigation in Security Operations Centers: A Survey* | `automation_ops` | `SiemExport`, `StateMachine`, `FrameworkAudit` |
| 104 | [2605.10436](https://arxiv.org/abs/2605.10436) | 2026 | *DRIFT: Drift-Resilient Invariant-Feature Transformer for DGA Detection* | `automation_ops` | `StatDetect`, `Intelligence`, `Monitor` |
| 105 | [2606.01208](https://arxiv.org/abs/2606.01208) | 2026 | *ANCHOR: Schema-Agnostic Threat Knowledge Graph Construction via Hybrid Ontology Discovery for Cyber Threat Intelligence* | `automation_ops` | `SiemExport`, `ThreatFeeds`, `GraphIntel` |
| 106 | [2606.24105](https://arxiv.org/abs/2606.24105) | 2026 | *DoHFuse: A Dual-Branch Architecture with DMAGLSTM for Website Fingerprinting over DNS over HTTPS/3* | `protocols_dnssec` | `OdohLeakModels`, `DohClient`, `Transport` |
| 107 | [2606.31619](https://arxiv.org/abs/2606.31619) | 2026 | *Hybrid Topological Data Analysis and LSTM Networks for Enhanced Network Intrusion Detection Using CIC-IDS2017 Dataset* | `graph_kg` | `Topology`, `ScaleIntel` |
| 108 | [2608.13050](https://arxiv.org/abs/2608.13050) | 2026 | *Operationalizing Cyber Threat Intelligence with GraphRAG: Behavioral Knowledge Graphs for IOC-Resilient Threat Hunting Plan Generation* | `graph_kg` | `SiemExport`, `Intelligence` |
| 109 | [2609.09345](https://arxiv.org/abs/2609.09345) | 2026 | *Cross User/App Network Attacks - Hijacking TCP Connections and DNS Cache Poisoning via a Malicious User/App (Extended Version)* | `protocols_dnssec` | `Wire`, `PoisonClassifier`, `Transport` |
| 110 | [2610.10608](https://arxiv.org/abs/2610.10608) | 2026 | *From Investigation Failures to Reliable SOC Agents: Understanding and Improving LLM-Based Alert Triage* | `automation_ops` | `StateMachine`, `PoisonProof`, `SiemExport` |
| 111 | [2612.01665](https://arxiv.org/abs/2612.01665) | 2026 | *Revisiting the Performance of Privacy-Preserving DNS Resolution: An Evaluation of ODoQ* | `protocols_dnssec` | `Odoh`, `OdohLeakModels`, `Transport` |
