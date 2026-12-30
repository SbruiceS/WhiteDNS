# WhiteDNS Deep arXiv Research — Cluster: Graph Intelligence, Heterogeneous DNS Graphs, Knowledge Graphs, GNNs & Passive DNS Threat Correlation

> **Cluster Scope:** Heterogeneous DNS graphs, passive DNS (pDNS) graph inference, Graph Neural Networks (GNNs) & Graph Transformers, community detection & spectral clustering, topological data analysis (TDA), adversarial robustness on DNS graphs, and Cybersecurity Knowledge Graphs (CKGs) / GraphRAG.  
> **Verification Guarantee:** Every arXiv ID, URL, title, author list, year, methodology, and reported metric in this document was retrieved and verified directly against `arxiv.org` records during this research session. Where search previews omitted an exact secondary figure, that omission is explicitly noted rather than estimated.  
> **Epistemic Constraint (WhiteDNS):** Per `docs/GRAPH_INTELLIGENCE.md` and `docs/INTELLIGENCE.md`, graph centrality, community membership, belief-propagation posteriors, Betti numbers, and Euler characteristics are **research indicators / anomalies** — never standalone confirmation of compromise (`Observation != Anomaly != Security Finding != Confirmed Attack`).

---

## 0. Verification & Deduplication Count

- **New unique verified arXiv papers (not in `ARXIV_RESEARCH.md`):** **27**
- **Enriched cross-references (IDs already listed in `ARXIV_RESEARCH.md`, updated here with full authors & metrics):** **2** (`2003.06344`, `2603.11200`)
- **Total arXiv papers synthesized in this cluster report:** **29**
- **Note on corrected IDs verified during session:** `HinDom` = `1909.01590`, `CONDENSER` = `1410.8747`, `HMILnet` = `2408.03287` (each verified directly against its `arxiv.org/abs/` record).

---

## 1. Structured Summary Table

| arXiv ID | Year | Title | Sub-domain | Core Method | Key Metric / Result | WhiteDNS Module |
|---|---|---|---|---|---|---|
| [1805.08426](https://arxiv.org/abs/1805.08426) | 2018 | *A Survey on Malicious Domains Detection through DNS Data Analysis* | Survey / Taxonomy | 3-axis taxonomy: DNS data sources & enrichment, analysis methods (incl. graph/pDNS), evaluation metrics | Systematizes TPR/FPR, precision, F-measure, ground-truth & validation pitfalls | `Intelligence`, `GraphIntel`, `ScaleIntel` |
| [1909.01590](https://arxiv.org/abs/1909.01590) | 2019 | *HinDom: A Robust Malicious Domain Detection System based on Heterogeneous Information Network with Transductive Classification* | Heterogeneous DNS Graph | HIN (client, domain, IP) + 6 meta-paths + transductive classification | 90% labels: ACC **0.9960**, F1 **0.9902**; 10% labels: ACC **0.9626**, F1 **0.9116** | `GraphIntel`, `Intelligence` |
| [2202.07883](https://arxiv.org/abs/2202.07883) | 2022 | *CGraph: Graph Based Extensible Predictive Domain Threat Intelligence Platform* | Predictive DNS KG | On-the-fly heterogeneous DNS graph (A, NS, MX, SOA, CNAME) + pDNS + belief propagation | Real-time graph construction & predictive inference from sparse seeds (exact table in PDF) | `Intelligence`, `GraphIntel`, `SiemExport` |
| [2308.11754](https://arxiv.org/abs/2308.11754) | 2023 | *Multi-Instance Adversarial Attack on GNN-Based Malicious Domain Detection* (*MintA*) | Adversarial Graph Security | Black-box inference-time multi-instance feature/edge perturbation on Domain Maliciousness Graphs | Attack Success Rate (ASR) **> 80%** against GNN-based MDD models | `GraphIntel`, `Intelligence`, `ScaleIntel` |
| [2408.03287](https://arxiv.org/abs/2408.03287) | 2024 | *Malicious Internet Entity Detection Using Local Graph Inference* (*HMILnet*) | Heterogeneous Graph / Local Inference | Hierarchical Multiple Instance Learning (HMILnet) over local vertex neighborhoods | Up to **3× accuracy improvement** over Probabilistic Threat Propagation (PTP) when adding rich local attributes | `GraphIntel`, `ScaleIntel`, `Intelligence` |
| [2501.06912](https://arxiv.org/abs/2501.06912) | 2025 | *Efficient Phishing URL Detection Using Graph-based Machine Learning and Loopy Belief Propagation* | Phishing / Belief Propagation | Heterogeneous graph (URL, domain, IP, auth NS) + damped LBP + adaptive edge potentials | **F1 up to 98.77%** on real-world phishing datasets | `GraphIntel`, `Intelligence` |
| [2502.09549](https://arxiv.org/abs/2502.09549) | 2025 | *Registration, Detection, and Deregistration: Analyzing DNS Abuse for Phishing Attacks* | Longitudinal DNS Abuse | 39-month lifecycle tracking via 30-min DNS crawler across 1,258 TLDs | **690,502** phishing domains; **66.1%** maliciously registered; avg **11.5 days** active post-detection | `ScaleIntel`, `Intelligence`, `SiemExport` |
| [2603.21652](https://arxiv.org/abs/2603.21652) | 2026 | *TLS Certificate and Domain Feature Analysis of Phishing Domains in the Danish .dk Namespace* | Cert–DNS Correlation | Registry + Netlas TLS cert + DNS record + lexical entropy feature analysis | Distinguishes `.dk` phishing vs. benign domains via CA, SAN, validity & lexical traits (exact scores in PDF) | `Intelligence`, `SiemExport` |
| [1804.06316](https://arxiv.org/abs/1804.06316) | 2018 | *Fast Flux Service Network Detection via Data Mining on Passive DNS Traffic* | Passive DNS / Fast-Flux | Normalized [0,1] static (e.g. IP-dispersion $d_{IP}$) + history-based rotation/TTL metrics | Detected all target FFSNs w/ very low FPR; uncovered **Dark Cloud** & **SandiFlux** | `ScaleIntel`, `Intelligence`, `GraphIntel` |
| [2205.01932](https://arxiv.org/abs/2205.01932) | 2022 | *Early Detection of Spam Domains with Passive DNS and SPF* | Passive DNS / Early Warning | Near-real-time pDNS + TXT/SPF configuration profiles on newly registered domains | Flags spam domains from as little as **1 DNS query** pre-campaign w/ low FPR | `Intelligence`, `ScaleIntel` |
| [2008.06430](https://arxiv.org/abs/2008.06430) | 2020 | *Privacy Preserving Passive DNS* (*PRESERVE DNS*) | Secure pDNS Storage | Hyperledger Fabric permissioned ledger for immutable historical pDNS records | Stable read/query latency from **10 to 1,000,000** records vs. linear PostgreSQL growth | `ScaleIntel`, `SiemExport` |
| [2010.04777](https://arxiv.org/abs/2010.04777) | 2020 | *A Graph Neural Network Approach for Scalable and Dynamic IP Similarity in Enterprise Networks* | Inductive Network GNN | GNN node embeddings over raw enterprise flow graphs (incl. local/root DNS) | Inductive embeddings generalize to unseen (OOV) IPs & group local/root DNS roles | `GraphIntel`, `ScaleIntel` |
| [1410.8747](https://arxiv.org/abs/1410.8747) | 2014 | *CONDENSER: A Graph-Based Approach for Detecting Botnets* | Botnet / Graph DB | DGA classifier + NXDOMAIN/C2 clustering + graph knowledge base | Unifies sinkhole/NXDOMAIN streams into queryable botnet infrastructure graphs (exact rates in PDF) | `GraphIntel`, `Intelligence` |
| [1311.5612](https://arxiv.org/abs/1311.5612) | 2013 | *Tracking and Characterizing Botnets Using Automatically Generated Domains* (*Phoenix*) | Botnet / DGA–IP Correlation | Linguistic AGD screening + domain-to-IP relation grouping + family fingerprinting | **1,153,516** domains; isolated DGA families & unlabeled *Conficker.B* zero-day validation | `Intelligence`, `ScaleIntel`, `GraphIntel` |
| [2510.15971](https://arxiv.org/abs/2510.15971) | 2025 | *A Graph-Attentive LSTM Model for Malicious URL Detection* | Hybrid GNN–Sequence | Character-graph GNN + GAT + LSTM (651,191 URLs, 4 classes) | Test ACC **98.06%**, weighted F1 **98.04%**, macro F1 **97.15%** (phishing R **91.27%**) | `Intelligence` |
| [2111.07093](https://arxiv.org/abs/2111.07093) | 2021 | *AttacKG: Constructing Technique Knowledge Graph from Cyber Threat Intelligence Reports* | CTI Knowledge Graph | Dependency-graph extraction + MITRE ATT&CK alignment + TKG aggregation | Entity F1 **0.887**, Relation F1 **0.896**, Technique F1 **0.789**; **1,515** reports → **28,262** TTPs, **8,393** IOCs | `SiemExport`, `Intelligence` |
| [2405.04753](https://arxiv.org/abs/2405.04753) | 2024 | *AttacKG+: Boosting Attack Knowledge Graph Construction with Large Language Models* | LLM CTI Knowledge Graph | 4-module LLM pipeline (Rewriter, Parser, Identifier, Summarizer) w/ ICL | Entity/behavior F1 **~0.698** (vs. EXTRACTOR ~0.039); Technique F1 **~0.566** (vs. AttacKG ~0.258) | `SiemExport`, `Intelligence` |
| [2212.10388](https://arxiv.org/abs/2212.10388) | 2022 | *ThreatKG: An AI-Powered System for Automated Open-Source Cyber Threat Intelligence Gathering and Management* | OSCTI Knowledge Graph | Hierarchical threat ontology + DL extraction + data programming | w/ data programming: **85%** P/R/ACC/F1 (vs. 80/78/78/79% without) | `SiemExport`, `Intelligence` |
| [2407.02528](https://arxiv.org/abs/2407.02528) | 2024 | *Actionable Cyber Threat Intelligence using Knowledge Graphs and Large Language Models* | LLM CTI Knowledge Graph | Open-source LLMs (Llama 2, Mistral 7B, Zephyr) + guidance/fine-tuning for triples | Fine-tuning & guidance outperform few-shot prompting; highlights KG link-prediction noise limits | `SiemExport` |
| [2602.11211](https://arxiv.org/abs/2602.11211) | 2026 | *TRACE: Timely Retrieval and Alignment for Cybersecurity Knowledge Graph Construction and Expansion* | Dynamic CKG Alignment | Fuses 24 structured DBs + 3 unstructured sources; LLM extraction & alignment | **56** node types, **112** edge types; **1.8×** coverage; P **86.08%**, R **76.92%**, F1 **81.24%** (+7.8% vs. baseline) | `SiemExport`, `Intelligence`, `GraphIntel` |
| [2608.13050](https://arxiv.org/abs/2608.13050) | 2026 | *Operationalizing Cyber Threat Intelligence with GraphRAG: Behavioral Knowledge Graphs for IOC-Resilient Threat Hunting Plan Generation* | GraphRAG / CTI Ops | Microsoft GraphRAG (local/global) vs. Naive Vector RAG on Pyramid of Pain | **100%** detection survival after full IOC rotation (APT28) vs. **29%** for Naive RAG | `SiemExport`, `Intelligence` |
| [1903.07293](https://arxiv.org/abs/1903.07293) | 2019 | *Heterogeneous Graph Attention Network* (*HAN*) | Heterogeneous GNN | Dual-level attention: node-level + semantic (meta-path) attention | Outperforms DeepWalk, metapath2vec, GCN, GAT on Micro-F1, Macro-F1, NMI (ACM/DBLP/IMDB) | `GraphIntel` |
| [0803.0476](https://arxiv.org/abs/0803.0476) | 2008 | *Fast unfolding of communities in large networks* (*Louvain*) | Community Detection | Greedy hierarchical modularity ($Q$) optimization | Near-linear scaling on **118M nodes / >1B links** web graph & 2.6M-user telecom graph | `GraphIntel`, `ScaleIntel` |
| [2404.19634](https://arxiv.org/abs/2404.19634) | 2024 | *DF Louvain: Fast Incrementally Expanding Approach for Community Detection on Dynamic Graphs* | Dynamic Communities | Parallel Dynamic Frontier (DF) Louvain incremental degree/weight updates | **179×** faster than static, **7.2×** vs. ND, **5.3×** vs. DS Louvain (real dynamic graphs); **183×** on batch updates | `GraphIntel`, `ScaleIntel` |
| [2008.03820](https://arxiv.org/abs/2008.03820) | 2020 | *Spectral Algorithms for Community Detection in Directed Networks* (*D-SCORE*) | Directed Spectral Clustering | Directed-DCBM singular-vector ratio embeddings + core-node attachment | First theoretical guarantees for D-SCORE under degree heterogeneity | `GraphIntel` |
| [0711.0189](https://arxiv.org/abs/0711.0189) | 2007 | *A Tutorial on Spectral Clustering* | Spectral Graph Theory | Unnormalized $L$ & normalized $L_{\text{sym}}, L_{\text{rw}}$ graph Laplacians + Fiedler vector | Canonical eigenvalue/Cheeger-cut foundation for spectral partitioning | `GraphIntel`, `Topology` |
| [2606.31619](https://arxiv.org/abs/2606.31619) | 2026 | *Hybrid Topological Data Analysis and LSTM Networks for Enhanced Network Intrusion Detection Using CIC-IDS2017 Dataset* | TDA / Persistent Homology | Persistent homology (Betti curves, persistence diagrams) + LSTM | Hybrid AUC **1.000**, F1 **1.000** (5-fold F1 **0.999 ± 0.001**); TDA-only F1 **0.990**; vs. IsoForest **0.835** | `Topology`, `ScaleIntel` |
| [2003.06344](https://arxiv.org/abs/2003.06344) *(enrich)* | 2020 | *Automating Botnet Detection with Graph Neural Networks* | Botnet Topology GNN | Deep multi-layer GNN capturing hierarchical C2 & fast-mixing P2P structures | C2 DET **99.03%** (FP 0.01); P2P DET **99.51%** (FP 0.01); vs. LR C2 DET 3.18% | `GraphIntel`, `ScaleIntel` |
| [2603.11200](https://arxiv.org/abs/2603.11200) *(enrich)* | 2026 | *DNS-GT: A Graph-based Transformer Approach to Learn Embeddings of Domain Names from DNS Queries* | DNS Graph Transformer | Self-supervised MLM pre-training on DNS query sequences + graph transformer | Outperforms static Word2Vec baselines on 4,000+ host DNS classification & botnet tasks | `GraphIntel`, `Intelligence` |

---

## 2. Detailed Technical Notes by Sub-Cluster

### 2.1 Heterogeneous DNS Graphs & Graph Inference

#### [1805.08426](https://arxiv.org/abs/1805.08426) — Zhauniarovich, Khalil, Yu, Dacier (2018)
*A Survey on Malicious Domains Detection through DNS Data Analysis* (*ACM Computing Surveys*)
- **Taxonomy:** Organizes DNS detection along (1) DNS data sources and enrichment (active, passive, upper-hierarchy/TLD, WHOIS, BGP/ASN, reputation feeds), (2) analysis methods (knowledge/heuristic, ML/statistical, **graph/association inference**), and (3) evaluation strategies & ground-truth quality.
- **Graph insight:** Graph-based pDNS methods exploit infrastructure reuse (shared IPs, NS, client query co-occurrence) which is harder for attackers to randomize than domain strings.
- **False-positive / evaluation warning:** Emphasizes label staleness, class imbalance, shared-hosting collisions, and cross-dataset leakage — directly motivating WhiteDNS's separation of observation tiers from confirmed attacks.

#### [1909.01590](https://arxiv.org/abs/1909.01590) — Sun, Tong, Yang, Liu, Liu (2019)
*HinDom: A Robust Malicious Domain Detection System based on Heterogeneous Information Network with Transductive Classification* (*RAID 2019*)
- **Node/edge schema:** Models DNS as a **Heterogeneous Information Network (HIN)** with node types `{Client, Domain, IP}` (and associated relations capturing query & resolution interactions) rather than flattening to homogeneous bipartite graphs.
- **Algorithm:** Defines **6 meta-paths** combining semantic proximity across client, domain, and IP hops; performs **transductive classification** via graph similarity/propagation over the meta-path matrices.
- **Metrics & threshold:** At **90% labeled seeds**: ACC `0.9960`, F1 `0.9902`. At **10% labeled seeds**: ACC `0.9626`, F1 `0.9116`. Notably identifies **10% label fraction as a critical knee/breakpoint**, below which transductive performance degrades sharply. Individual top meta-path combinations reach F1 `~0.9487`.
- **Scalability & FPs:** Matrix-based meta-path multiplication can become dense on super-hub nodes (popular CDNs, public resolvers, corporate NATs); pruning or IDF/degree-normalizing hub nodes is essential.

#### [2202.07883](https://arxiv.org/abs/2202.07883) — Daluwatta, De Silva, Kariyawasam, Nabeel, Elvitigala, De Zoysa, Keppitiyagama (2022)
*CGraph: Graph Based Extensible Predictive Domain Threat Intelligence Platform*
- **Node/edge schema:** Heterogeneous DNS knowledge graph incorporating DNS resource records `{A, NS, MX, SOA, CNAME}`, enriched with passive DNS (e.g. Farsight), VirusTotal, and geolocation data.
- **Algorithm:** **On-the-fly local subgraph construction** around a queried domain followed by **belief propagation** from sparse known malicious/benign seed nodes, avoiding full-internet static graph materialization.
- **Operational relevance:** Directly maps to WhiteDNS's CLI query model (`whitedns graphintel <name>`), where a single target domain triggers bounded multi-hop enrichment rather than a global batch pipeline.
- **Note:** Exact numerical precision/recall tables were not in the retrieved abstract preview and are left uncited here.

#### [2408.03287](https://arxiv.org/abs/2408.03287) — Mandlík, Pevný, Šmídl, Bajer (2024)
*Malicious Internet Entity Detection Using Local Graph Inference* (*HMILnet*)
- **Node/edge schema:** Large heterogeneous network of interacting Internet entities (second-level domains, IPs, emails, nested telemetry attributes).
- **Algorithm:** **Local graph inference** — treats each target vertex and its bounded neighborhood subgraph as an independent sample, encoded via **Hierarchical Multiple Instance Learning (HMILnet)** to handle variable-length, nested record sets (e.g., variable numbers of A/AAAA/NS/TXT/cert records per domain).
- **Metrics:** Outperforms **Probabilistic Threat Propagation (PTP)**; when incorporating richer local attributes that pure label-propagation methods cannot absorb, yields **up to 3× accuracy improvement** and strong generalization to unseen entities when denylists age.
- **Scalability:** Embarrassingly parallel per vertex; avoids global message-passing synchronization and stale full-graph retraining.

#### [2501.06912](https://arxiv.org/abs/2501.06912) — Guo, Wang, Yue, Sun, Hu (2025)
*Efficient Phishing URL Detection Using Graph-based Machine Learning and Loopy Belief Propagation*
- **Node/edge schema:** Heterogeneous graph connecting `{URL, Domain, IP, Authoritative NS}` nodes, fusing lexical features with DNS-derived infrastructure topology.
- **Algorithm:** **Loopy Belief Propagation (LBP)** with an **enhanced convergence strategy** (mitigating oscillation on loopy graphs containing triangles/cycles) and **adaptive edge potentials** weighted by entity similarity and label compatibility.
- **Metrics:** Achieves **F1 up to 98.77%** on real-world phishing datasets, evaluated via accuracy, precision, recall, TPR/TNR, and ROC.
- **False positives:** Shared authoritative NS providers (e.g. Cloudflare, Route 53) and shared-hosting IPs create high-degree benign hubs; adaptive edge potentials down-weight uninformative edges so malicious labels do not flood benign tenants.

---

### 2.2 GNNs, Graph Transformers & Adversarial Robustness

#### [2308.11754](https://arxiv.org/abs/2308.11754) — Nazzal, Khalil, Khreishah, Phan, Ma (2023; IEEE S&P 2024)
*Multi-Instance Adversarial Attack on GNN-Based Malicious Domain Detection* (*MintA*)
- **Threat model:** Inference-time **black-box multi-instance evasion** against GNN-based Malicious Domain Detection (MDD) operating on **Domain Maliciousness Graphs (DMGs)** constructed from DNS logs.
- **Mechanism:** Attackers jointly perturb features and edges across *multiple simultaneously deployed domains* (mirroring real campaign infrastructure) without internal access to non-adversary nodes.
- **Metrics:** Achieves **ASR > 80%** against leading GNN-based MDD baselines; shows resistance to basic outlier detection and graph purification defenses.
- **WhiteDNS implication:** Any single graph-propagation or GNN risk score can be gamed if an attacker injects benign-looking co-hosted/co-queried edges across a cluster of domains. Reinforces WhiteDNS's **multi-evidence epistemic gate** — never promote a graph-propagated score alone to `CONFIRMED_BY_VALIDATION`.

#### [2010.04777](https://arxiv.org/abs/2010.04777) — Soliman, Salmon, Sovilj, Rao (2020; IEEE CloudNet)
*A Graph Neural Network Approach for Scalable and Dynamic IP Similarity in Enterprise Networks*
- **Node/edge schema:** Enterprise flow communication graphs including interactions with local and root DNS servers.
- **Algorithm:** Inductive GNN producing continuous IP embeddings (compared via cosine/Euclidean distance), overcoming out-of-vocabulary (OOV) failures of static `IP2vec`-style embeddings.
- **Key result:** Successfully captures functional equivalence between **unseen local and root DNS servers** omitted during training.

#### [2510.15971](https://arxiv.org/abs/2510.15971) — Hossain, Arafat, Shepard, Craig, Parvez (2025)
*A Graph-Attentive LSTM Model for Malicious URL Detection*
- **Architecture:** Hybrid `GNN-GAT-LSTM` converting URLs into character-level graphs to fuse structural attention with sequential dependencies.
- **Metrics (651,191 URLs, 4 classes):** Test ACC **98.06%**, weighted F1 **98.04%**, macro F1 **97.15%**. Per-class P/R: Benign `98.24% / 99.48%`, Defacement `99.35% / 99.24%`, Malware `98.83% / 95.48%`, Phishing `95.51% / 91.27%`.
- **Relevance:** Illustrates why phishing remains the hardest class (lower recall `91.27%`) when relying only on string patterns — motivating graph correlation with DNS/NS/TLS infrastructure (`2501.06912`, `2603.21652`).

#### [1903.07293](https://arxiv.org/abs/1903.07293) — Wang, Ji, Shi, Wang, Cui, Yu, Ye (2019; WWW 2019)
*Heterogeneous Graph Attention Network* (*HAN*)
- **Architecture:** Hierarchical attention combining **node-level attention** (weighting neighbors inside a single meta-path) and **semantic-level attention** (weighting different meta-paths such as `D→IP→D` vs. `D→NS→D` vs. `D→CNAME→D`).
- **Metrics:** Consistently outperforms DeepWalk, metapath2vec, HERec, GCN, and GAT on Micro-F1, Macro-F1, and NMI across ACM, DBLP, and IMDB heterogeneous benchmarks.
- **DNS design takeaway:** Even without deploying PyTorch inside WhiteDNS, HAN motivates **separate learnable/configurable weights per relation type** (`resolves-to`, `delegates-to`, `cname-to`, `observed-by`, `shares-asn`) rather than treating all graph edges identically.

#### [2003.06344](https://arxiv.org/abs/2003.06344) *(Enriched cross-ref)* — Zhou, Xu, Rush, Yu (2020)
*Automating Botnet Detection with Graph Neural Networks*
- **Method:** Deep multi-layer GNN over background traffic graphs (CAIDA-scale) with injected centralized (C2) and decentralized (P2P) botnets.
- **Verified metrics:**
  - **Centralized C2:** Full GNN **DET 99.03%** (`FP 0.01`, `FN 0.97`) vs. Logistic Regression `DET 3.18%` (`FN 96.82%`) and shallow 2-layer GNN-2 `DET 0.00%`.
  - **Decentralized P2P:** Full GNN **DET 99.51%** (`FP 0.01`, `FN 0.49`) vs. Logistic Regression `DET 0.98%` (`FN 99.02%`) and GNN-2 `DET 0.08%`.
- **Key lesson:** Shallow 2-hop heuristics miss global/hierarchical and fast-mixing botnet topologies — motivating spectral/community metrics and multi-hop BFS/Fiedler analysis in `GraphIntel`.

#### [2603.11200](https://arxiv.org/abs/2603.11200) *(Enriched cross-ref)* — Altieri, Hamon, Corizzo, Ceci, Sanchez (2026)
*DNS-GT: A Graph-based Transformer Approach to Learn Embeddings of Domain Names from DNS Queries*
- **Method:** Self-supervised masked-language-modeling pre-training over DNS query sequences combined with graph-transformer modeling across **4,000+ hosts**, fine-tuned for domain classification and botnet detection.
- **Result:** Outperforms static Word2Vec baselines on contextual DNS classification and botnet detection, especially in low-label regimes.

---

### 2.3 Passive DNS, Fast-Flux, Botnet & Phishing Lifecycle Correlation

#### [1804.06316](https://arxiv.org/abs/1804.06316) — Lombardo, Saeli, Bisio, Bernardi, Massa (2018; ISC 2018)
*Fast Flux Service Network Detection via Data Mining on Passive DNS Traffic*
- **Metrics:** Separates **static metrics** (point-in-time diversity/geography/network dispersion, including normalized **IP-dispersion** $d_{\text{IP}} \in [0,1]$) from **history-based metrics** (temporal rotation of `A`/`NS` records, TTL dynamics), all normalized to $[0,1]$ before aggregation.
- **Evaluation:** 1-month corporate network evaluation + injected real malware pcaps. Detected all target FFSNs with very low FPR and uncovered **Dark Cloud** and **SandiFlux** IP infrastructures.
- **False positives:** Explicitly targets separation of single-/double-flux botnets from legitimate **CDNs and Round-Robin DNS (RRDNS)** by combining dispersion with historical rotation stability.

#### [2205.01932](https://arxiv.org/abs/2205.01932) — Fernandez, Korczyński, Duda (2022; PAM 2022)
*Early Detection of Spam Domains with Passive DNS and SPF*
- **Signal:** Near-real-time pDNS (Farsight) monitoring `TXT`/SPF record configurations and query patterns on newly registered domains.
- **Result:** Can flag suspicious spam/BEC domains from **as little as a single DNS query** before mail campaigns launch, refining confidence as additional `TXT` traffic arrives, with low FPR.
- **WhiteDNS relevance:** Directly justifies adding `TXT`/`SPF` edge/attribute extraction into `Intelligence` and `ScaleIntel` enrichment rather than fusing only `A`/`AAAA` records.

#### [2008.06430](https://arxiv.org/abs/2008.06430) — Papadopoulos, Pitropakis, Buchanan, Lo, Katsikas (2020; *Computers*)
*Privacy Preserving Passive DNS* (*PRESERVE DNS*)
- **Architecture:** Permissioned **Hyperledger Fabric** distributed ledger providing immutable, access-controlled historical pDNS storage without altering legacy DNS server software.
- **Metrics:** Tested at **10, 1K, 10K, 100K, and 1M DNS records** against column-private PostgreSQL and Blockstack Gaia; indexed ledger read latency stayed stable while PostgreSQL query time grew linearly with dataset size.
- **Relevance:** Architectural reference for privacy-preserving federated pDNS sharing / provenance integrity across SIEM deployments.

#### [1410.8747](https://arxiv.org/abs/1410.8747) — Camelo, Moura, Krippahl (2014; BotConf 2014)
*CONDENSER: A Graph-Based Approach for Detecting Botnets*
- **Pipeline:** 3 layers — (1) ML DGA domain classifier, (2) behavioral clustering over DNS `NXDOMAIN` responses and sinkholed C2 packets, and (3) **graph-based knowledge representation** storing processed features for fast traversal and emerging-botnet tracking.
- **Takeaway:** Shows the classic deterministic synergy of pairing lexical DGA screening (`print_dga`) with `NXDOMAIN` clustering and a persistent entity graph (`GraphIntel`).

#### [1311.5612](https://arxiv.org/abs/1311.5612) — Schiavoni, Maggi, Cavallaro, Zanero (2013)
*Tracking and Characterizing Botnets Using Automatically Generated Domains* (*Phoenix*)
- **Method:** Combines **linguistic AGD features** with **domain-to-IP relation grouping** (bypassing invasive ISP-level DNS sensors) to fingerprint DGA families (*Bamital, Conficker, Torpig*) and track campaign evolution.
- **Scale & validation:** Evaluated on **1,153,516 domains**; accurately isolated distinct DGA families and correctly identified an unlabeled batch of AGDs as *Conficker.B* without prior threat intel.

#### [2502.09549](https://arxiv.org/abs/2502.09549) — Lim, Lee, Sommese, Jonker, Mok, claffy, Kim (2025)
*Registration, Detection, and Deregistration: Analyzing DNS Abuse for Phishing Attacks*
- **Scale:** 39-month longitudinal study (Jul 2021 – Oct 2024) across **690,502 unique phishing domains** (from 2.3M URLs / 765K domains across **1,258 TLDs**) monitored via a 30-min DNS crawler.
- **Key findings:** **66.1%** of phishing domains were maliciously registered (vs. compromised benign); threat actors favor low-cost TLDs (`.top`, `.tk`) to mimic brands on `.com`/`.ru`; phishing domains stay active on average **11.5 days post-detection**.
- **WhiteDNS relevance:** Highlights why **TLD/registrar context**, **lifecycle timestamps (`first_seen`, `last_seen`, `detected_at`)**, and **fast RPZ export** (`export_bind_rpz` in `SiemExport.h`) matter for operational defense.

#### [2603.21652](https://arxiv.org/abs/2603.21652) — Pelekoudas, Bolis, Lindner, Kyriakidis, Davidsen, Hansen, Reichkendler, Homayoun (2026)
*TLS Certificate and Domain Feature Analysis of Phishing Domains in the Danish .dk Namespace*
- **Data fusion:** Combines ccTLD registry metadata (`Punktum dk`), active phishing feeds, popularity rankings, **Netlas TLS certificate attributes** (CA, SAN structure, validity span), DNS records, and lexical properties (length, entropy).
- **Graph takeaway:** Extending DNS graphs with `Domain --presents-cert--> TLS_Cert` and `TLS_Cert --issued-by--> CA` edges bridges DNS-only blind spots for phishing campaigns that legitimately pass DNSSEC/HTTPS checks.

---

### 2.4 Community Detection, Spectral Algorithms & Topological Data Analysis (TDA)

#### [0803.0476](https://arxiv.org/abs/0803.0476) — Blondel, Guillaume, Lambiotte, Lefebvre (2008; *J. Stat. Mech.*)
*Fast unfolding of communities in large networks* (*Louvain*)
- **Method:** Two-phase greedy hierarchical **modularity ($Q$)** optimization (local node moves + community super-node contraction).
- **Scalability:** Near-linear empirical runtime; demonstrated on a **2.6M-customer** telecom graph and a **118M-node / >1B-link** web graph.
- **Limitation:** Resolution limit can merge small tightly-knit botnet/phishing clusters into giant hosting communities unless weighted/damped or run with resolution parameter $\gamma > 1$.

#### [2404.19634](https://arxiv.org/abs/2404.19634) — Sahu (2024)
*DF Louvain: Fast Incrementally Expanding Approach for Community Detection on Dynamic Graphs*
- **Method:** Parallel **Dynamic Frontier (DF) Louvain** incrementally expands affected vertex frontiers upon edge insertions/deletions, updating weighted degrees and community edge weights with minimal recomputation.
- **Metrics (64-core AMD EPYC-7742):**
  - Real dynamic graphs: **179×** vs. static Louvain, **7.2×** vs. Naive-Dynamic (ND), **5.3×** vs. Delta-Screening (DS).
  - Random batch updates on large graphs: **183×** vs. static, **13.8×** vs. ND, **8.7×** vs. DS.
  - Parallel scaling: **~1.6×** speedup per doubling of threads.
- **WhiteDNS relevance:** Ideal upgrade blueprint for streaming pDNS resolution graphs where short-TTL records constantly insert/expire edges.

#### [2008.03820](https://arxiv.org/abs/2008.03820) — Wang, Liang, Ji (2020; *JMLR*)
*Spectral Algorithms for Community Detection in Directed Networks* (*D-SCORE*)
- **Method:** Operates under the **Directed Degree-Corrected Block Model (Directed-DCBM)**; takes element-wise ratios of top singular vectors of the directed adjacency matrix $A$ to eliminate degree-heterogeneity distortion before $k$-means clustering, plus structural attachment for low-degree peripheral nodes.
- **Value for DNS:** DNS graphs are **inherently directed and severely degree-heterogeneous** (a domain resolves to an IP, a resolver observes a query, CDNs have degree $10^5$ while fresh DGA domains have degree $1$). Standard symmetric Laplacians distort directed delegation flows (`D1 → CNAME → D2 → A → IP`).

#### [0711.0189](https://arxiv.org/abs/0711.0189) — von Luxburg (2007; *Statistics and Computing*)
*A Tutorial on Spectral Clustering*
- **Foundations:** Defines unnormalized Laplacian $L = D - W$, symmetric normalized $L_{\text{sym}} = D^{-1/2} L D^{-1/2}$, and random-walk Laplacian $L_{\text{rw}} = D^{-1} L$; connects the multiplicity of eigenvalue 0 to connected components ($\beta_0$) and the **Fiedler value $\lambda_2$** to algebraic connectivity / normalized cuts (Ncut, RatioCut).
- **Direct link to WhiteDNS:** `GraphIntel.h` already declares `algebraic_connectivity` (Fiedler value) and `spectral_cluster(edges, k)`.

#### [2606.31619](https://arxiv.org/abs/2606.31619) — Jeet, Karn, Kumar (2026)
*Hybrid Topological Data Analysis and LSTM Networks for Enhanced Network Intrusion Detection Using CIC-IDS2017 Dataset*
- **Method:** Extracts **persistent homology** invariants (**persistence diagrams**, **Betti curves**) from network flow geometry and fuses them with temporal LSTM sequences on CIC-IDS2017 (>2.8M flows, 14 attack categories incl. botnet, DDoS, web).
- **Metrics:** Hybrid TDA+LSTM achieves **AUC 1.000, F1 1.000** (5-fold CV mean AUC `1.000 ± 0.000`, F1 `0.999 ± 0.001`). Ablation: **TDA-only F1 0.990**, temporal-only F1 `1.000`, TDA+RF F1 `0.994`, Isolation Forest F1 `0.835`.
- **Direct link to WhiteDNS:** `Topology.h` already implements 0-D persistence (`persistence_components`), flag-complex triangle counting, `betti0`, `betti1`, and `euler`. Adding **Betti curves** and **total persistence / persistence entropy** makes `TopologyReport` quantitatively comparable across time windows without needing an LSTM runtime.

---

### 2.5 Cybersecurity Knowledge Graphs (CKGs) & GraphRAG

#### [2111.07093](https://arxiv.org/abs/2111.07093) — Li, Zeng, Chen, Liang (2021)
*AttacKG: Constructing Technique Knowledge Graph from Cyber Threat Intelligence Reports*
- **Method:** Parses unstructured CTI reports into attack behavior dependency graphs, aligns subgraphs to MITRE ATT&CK techniques, and aggregates them into **Technique Knowledge Graphs (TKGs)**.
- **Metrics:** 16 manually labeled ground-truth reports: Entity **F1 0.887**, Relation **F1 0.896**, Technique **F1 0.789**. Over **1,515 real-world CTI reports**: extracted **28,262 techniques** and **8,393 unique IOCs**.

#### [2405.04753](https://arxiv.org/abs/2405.04753) — Zhang, Du, Ma, Wang, Xie, Yang, Lu, Chang (2024; *Computers & Security* 2025)
*AttacKG+: Boosting Attack Knowledge Graph Construction with Large Language Models*
- **Method:** 4-module LLM pipeline (**Rewriter, Parser, Identifier, Summarizer**) using instruction prompting and in-context learning.
- **Metrics:** Zero-shot complex CTI benchmark: Entity/behavior **F1 ~0.698** (vs. EXTRACTOR `~0.039`); Technique identification **F1 ~0.566** (vs. original AttacKG `~0.258`).

#### [2212.10388](https://arxiv.org/abs/2212.10388) — Gao, Liu, Choi, Ma, Yang, Song (2022; *ACM LAMPS 2024*)
*ThreatKG: An AI-Powered System for Automated Open-Source Cyber Threat Intelligence Gathering and Management*
- **Method:** Hierarchical threat knowledge ontology + DL extraction + **data programming** to denoise imbalanced OSCTI reports (separating real threat relations from `OTHER`/noise).
- **Metrics:** Without data programming: `80% P / 78% R / 78% ACC / 79% F1`. **With data programming: `85% P / 85% R / 85% ACC / 85% F1`.**

#### [2407.02528](https://arxiv.org/abs/2407.02528) — Fieblinger, Alam, Rastogi (2024; *IEEE EuroS&PW*)
*Actionable Cyber Threat Intelligence using Knowledge Graphs and Large Language Models*
- **Method:** Evaluates open-source LLMs (`Llama 2`, `Mistral 7B Instruct`, `Zephyr`) for extracting queryable CTI KG triples (ROUGE + human eval).
- **Key lesson:** Fine-tuning and constrained **guidance frameworks** outperform raw few-shot prompting (which breaks on formatting/hallucinations). Large-scale automated KG link prediction remains vulnerable to noise propagation and context limits.

#### [2602.11211](https://arxiv.org/abs/2602.11211) — Xu, Ning, Hu, Zhuge, Wang, Cao, Xu (2026)
*TRACE: Timely Retrieval and Alignment for Cybersecurity Knowledge Graph Construction and Expansion*
- **Scale & schema:** Integrates **24 structured DBs** + 3 unstructured sources (APT reports, academic papers, repair notices) into a CKG with **56 node types** and **112 edge types**.
- **Metrics:** **1.8× node coverage** vs. baseline CKGs; entity extraction **P 86.08%, R 76.92%, F1 81.24%** (**+7.8%** F1 over strongest LLM baseline).
- **Design relevance:** Directly validates explicit **typed entity-alignment & provenance** fields when fusing WhiteDNS DNS observations with external threat feeds (`ThreatFeeds.h` / `SiemExport.h`).

#### [2608.13050](https://arxiv.org/abs/2608.13050) — Kabra, Paliwal, Hanawal (2026)
*Operationalizing Cyber Threat Intelligence with GraphRAG: Behavioral Knowledge Graphs for IOC-Resilient Threat Hunting Plan Generation*
- **Evaluation:** Compares Microsoft **GraphRAG** (local/global) vs. Naive Vector RAG across an APT28 deep dive and 9 multi-vendor CTI reports using a multi-turn rubric aligned to the **Pyramid of Pain**.
- **Key metric:** After rotating/invalidating **100% of disclosed IPs, domains, and file hashes**, **GraphRAG hunting plans retained 100% of detection capability vs. only 29% for Naive RAG** — because behavioral graph structures capture TTP-level invariants rather than ephemeral IOCs.
- **WhiteDNS implication:** STIX 2.1 exports (`export_stix21_bundle` in `SiemExport.h`) should export **behavioral/structural relationship objects (SROs)** and graph pattern summaries alongside `indicator` SDOs — not just bare domain/IP blocklists.

---

## 3. Concrete Graph Schema & Algorithm Upgrade Specs for WhiteDNS

All specifications below are **pure C++17**, zero-ML-runtime-dependency upgrades anchored to real WhiteDNS headers (`GraphIntel.h`, `Topology.h`, `Intelligence.h`, `ScaleIntel.h`, `SiemExport.h`). *Note on `AgCode.h`:* `AgCode` (GF(2) syndromes and genus-1 elliptic evaluation codes) is an algebraic coding research module and is intentionally **not** conflated with DNS graph intelligence.

### 3.1 Heterogeneous DNS Graph Schema (`Intelligence.h` / `GraphIntel.h`)

Upgrade the flat untyped `Edge { from, to }` (`GraphIntel.h`) and string-typed `IntelEdge { from, rel, to, provenance }` (`Intelligence.h`) with typed nodes, typed relations, provenance, and temporal windows — directly reflecting `HinDom` (`1909.01590`), `cGraph` (`2202.07883`), `HAN` (`1903.07293`), `TRACE` (`2602.11211`), and `2603.21652`.

```cpp
// Proposed C++17 extension for include/whitedns/core/GraphIntel.h (additive, backwards-compatible)
enum class DnsNodeType {
    Domain,      // e.g., sub.example.com
    ApexDomain,  // eTLD+1 registrable domain
    Tld,         // e.g., .top, .dk (ref: 2502.09549)
    IpAddr,      // IPv4 / IPv6
    Prefix24,    // /24 (IPv4) or /48 (IPv6) bucket
    Asn,         // Autonomous System Number
    NameServer,  // Authoritative NS host
    MailServer,  // MX target
    Resolver,    // Recursive resolver vantage
    Client,      // Optional anonymized client/subnet (ref: 1909.01590)
    TlsCert,     // Cert SHA-256 fingerprint (ref: 2603.21652)
    CaIssuer,    // Certificate Authority
    SpfToken,    // Parsed SPF include/ip4 mechanism (ref: 2205.01932)
    SeedLabel    // External CTI feed / blocklist provenance (ref: 2602.11211)
};

enum class DnsEdgeType {
    ResolvesTo,    // Domain -> IpAddr (A/AAAA)
    CnameTo,       // Domain -> Domain (CNAME chain)
    DelegatesTo,   // Domain -> NameServer (NS)
    MailVia,       // Domain -> MailServer (MX)
    SoaOf,         // Domain -> NameServer (SOA MNAME)
    InPrefix,      // IpAddr -> Prefix24
    InAsn,         // Prefix24 -> Asn
    SubdomainOf,   // Domain -> ApexDomain
    UnderTld,      // ApexDomain -> Tld
    ObservedBy,    // Domain/IpAddr -> Resolver
    QueriedBy,     // Client -> Domain
    PresentsCert,  // Domain -> TlsCert
    IssuedBy,      // TlsCert -> CaIssuer
    DeclaresSpf,   // Domain -> SpfToken
    TaggedBy       // Domain/IpAddr -> SeedLabel
};

struct TypedEdge {
    std::string from;
    DnsNodeType from_type;
    std::string to;
    DnsNodeType to_type;
    DnsEdgeType rel;
    double base_weight = 1.0;   // relation prior weight (ref: HAN 1903.07293)
    uint64_t first_seen_s = 0;  // Unix epoch
    uint64_t last_seen_s = 0;
    uint32_t ttl_s = 0;
    std::string provenance;     // resolver / feed / capture ID
};
```

**Recommended relation prior weights** (preventing hub-flooding from shared NS/TLD/CDNs):
- `ResolvesTo` (exclusive IP): `1.0`; `CnameTo`: `0.9`; `PresentsCert` (non-wildcard DV): `0.85`; `SoaOf`: `0.6`; `DelegatesTo` (dedicated NS): `0.5`; `DeclaresSpf` (unique `ip4:`): `0.5`; shared public NS / CDN `/24` / `.com` TLD: dynamically attenuated by inverse log degree (below).

### 3.2 Mathematical & Algorithmic Specifications (Pure C++17)

#### (A) Temporal Decay & Hub-Attenuated Edge Weighting (`ScaleIntel` / `GraphIntel`)
Inspired by dynamic pDNS decay (`1804.06316`, `2502.09549`) and hub mitigation (`1909.01590`, `2501.06912`):

$$w_{\text{eff}}(e, t) = \frac{w_{\text{rel}}(e) \cdot \exp\!\big(-\lambda_e \cdot \max(0, t - t_{\text{last}}(e))\big)}{1 + \alpha \ln\!\big(1 + \deg_{\text{in}}(\text{to}(e))\big)}$$

- Suggested half-life $T_{1/2} = \ln(2)/\lambda_e$: `A`/`AAAA` fast-flux pool `6h–24h`; `NS`/`SOA` `7d`; `TLS` cert `30d`.
- The denominator suppresses false-positive contagion through giant hubs (Cloudflare NS, shared hosting `/24`, popular resolvers).

#### (B) Directed Damped PageRank & HITS (`GraphIntel.h`)
Keep existing `pagerank(edges, iters, d)` and add weighted PageRank + **HITS** (separating *hub domains* pointing to rotating IPs from *authority hosting infrastructure*):

$$PR^{(k+1)}(u) = \frac{1 - d}{|V|} + d \sum_{v \in N^-(u)} PR^{(k)}(v) \frac{w(v, u)}{\sum_{z \in N^+(v)} w(v, z)} + d \sum_{s \in \text{Dangling}} \frac{PR^{(k)}(s)}{|V|}$$

$$a^{(k+1)}(u) = \frac{\sum_{v \in N^-(u)} w(v,u)\, h^{(k)}(v)}{\|\cdot\|_2}, \qquad h^{(k+1)}(v) = \frac{\sum_{u \in N^+(v)} w(v,u)\, a^{(k+1)}(u)}{\|\cdot\|_2}$$

- Stop when $\|PR^{(k+1)} - PR^{(k)}\|_1 < 10^{-6}$ or `iters` reached; preserve dangling-mass redistribution (critical for sink nodes like `IpAddr` and `SeedLabel`).

#### (C) Damped Loopy Belief Propagation / Label Propagation (`GraphIntel` / `Intelligence`)
Direct pure-C++17 implementation of `2501.06912` (adaptive edge potentials + damping) and `2202.07883` (`cGraph`), outputting a **research risk score** $b_i(\text{mal}) \in [0,1]$ (never a confirmed verdict):

For states $x_i \in \{B, M\}$ with prior node potential $\phi_i(x_i)$ (e.g. from lexical DGA/perplexity/SPF features and **only** verified feed seeds fixed to $\phi_i(M) = 1 - \epsilon$ or $\epsilon$) and damped message passing ($\eta \in (0, 0.5]$):

$$\tilde{m}_{i \to j}^{(t+1)}(x_j) \propto \sum_{x_i \in \{B,M\}} \phi_i(x_i)\,\psi_{ij}(x_i, x_j) \prod_{k \in N(i)\setminus j} m_{k \to i}^{(t)}(x_i)$$

$$m_{i \to j}^{(t+1)}(x_j) = (1 - \eta)\, m_{i \to j}^{(t)}(x_j) + \eta\, \tilde{m}_{i \to j}^{(t+1)}(x_j), \qquad b_i(x_i) \propto \phi_i(x_i) \prod_{k \in N(i)} m_{k \to i}^{(T)}(x_i)$$

- **Adaptive edge potential $\psi_{ij}$:** Homophily strength $h_{ij} = 0.5 + 0.4 \cdot w_{\text{eff}}(e_{ij}) \in [0.5, 0.9]$ on diagonal $(B,B)/(M,M)$ and $1 - h_{ij}$ off-diagonal. Damping prevents oscillation on triangles/cycles.
- **Anti-MintA guard (`2308.11754`):** Require `>= 2` independent relation types (e.g., `ResolvesTo` AND `DelegatesTo` or `PresentsCert`) before escalating a propagated score from `OBSERVATION` to `ANOMALY`; cap total influence of unverified neighbor seeds.

#### (D) Louvain & Dynamic Frontier (DF) Louvain Community Detection (`GraphIntel` / `ScaleIntel`)
Grounded in `0803.0476` and `2404.19634`:

$$Q = \frac{1}{2m} \sum_{i,j} \left[ A_{ij} - \gamma \frac{k_i k_j}{2m} \right] \delta(c_i, c_j)$$

$$\Delta Q(i \to C) = \frac{k_{i,\text{in}}(C)}{m} - \gamma \frac{\Sigma_{\text{tot}}(C) \cdot k_i}{2m^2}$$

- Use configurable resolution $\gamma \in [1.0, 2.0]$ to avoid Louvain's resolution limit absorbing small phishing/DGA rings into giant ISP/CDN clusters.
- **DF Louvain incremental rule (`2404.19634`):** On batch edge delta $\Delta E = E^+ \cup E^-$, mark only incident vertices `{u, v}` as the initial active frontier $F$; update community weights `k_i`, `Σ_tot(C)` incrementally, and expand $F$ only to neighbors of nodes whose community assignment changed.

#### (E) Spectral Clustering & Directed D-SCORE (`GraphIntel`)
Upgrade `spectral_cluster(edges, k)` (`0711.0189`, `2008.03820`):
- **Undirected normalized Laplacian:** $L_{\text{sym}} = I - D^{-1/2} A D^{-1/2}$; report Fiedler value $\lambda_2$ (`GraphReport::algebraic_connectivity`) — low $\lambda_2 > 0$ signals a bridge/bottleneck between two clusters (e.g., a single shared CNAME or proxy linking a compromised domain to attacker infrastructure).
- **Directed D-SCORE ratio embeddings (`2008.03820`):** For directed degree-heterogeneous DNS graphs, compute top-$K$ left/right singular vectors $(U, V)$ of $A$ (power/subspace iteration in C++17), form degree-invariant ratios:
  $$R_i^{\text{out}}(r) = \frac{u_{i,r+1}}{\operatorname{sgn}(u_{i,1})\max(|u_{i,1}|, \tau)}, \qquad R_i^{\text{in}}(r) = \frac{v_{i,r+1}}{\operatorname{sgn}(v_{i,1})\max(|v_{i,1}|, \tau)}$$
  clip to $[-T, T]$ (e.g. $T = \ln|V|$), and run $k$-means on the concatenated core-node ratios.

#### (F) Persistent Homology, Betti Curves & Persistence Entropy (`Topology.h`)
Upgrade `TopologyReport` (`Topology.h`) per `2606.31619`:
- Given weighted undirected graph edges sorted by filtration threshold $\epsilon$ (e.g. $\epsilon = 1 - w_{\text{eff}}(e)$ or inter-query time delta):
  - **0-D persistence (`persistence_components`):** already computed via union-find; add **total persistence** $P_0 = \sum_{d_i < \infty} (d_i - b_i)$ and **persistence entropy**:
    $$E_p = -\sum_{i} \frac{L_i}{L_{\text{tot}}} \ln \frac{L_i}{L_{\text{tot}}}, \qquad L_i = d_i - b_i$$
  - **Betti curve vector:** Sample $\beta_0(\epsilon_m)$ across $M$ quantiles (e.g. $M=16$) to compare topology across consecutive time windows ($\|\beta_0^{(t)} - \beta_0^{(t-1)}\|_1$ flags sudden star-collapse or pool fragmentation).
  - **1-D Betti number & Euler check:** Maintain $\chi = V - E + F$ and flag $\beta_1 = E - V - F + \beta_0$ (for pure flag complexes without filled 3-cliques/tetrahedra, explicitly note upper-bound caveat unless 3-cliques $T$ are subtracted: $\chi = V - E + F - T$).

#### (G) Fast-Flux Static IP-Dispersion & Churn Score (`ScaleIntel.h`)
Grounded in `1804.06316` (Lombardo et al.):
- **Static IP dispersion** across distinct `/24` prefixes $P$ for a domain with $N_{\text{IP}}$ resolved IPs:
  $$d_{\text{IP}} = 1 - \frac{\sum_{p \in P} n_p (n_p - 1)}{N_{\text{IP}}(N_{\text{IP}} - 1)} \quad (N_{\text{IP}} \ge 2;\; 0 \text{ otherwise})$$
- **History-based churn:** Over rolling window $W$ with snapshots $S_1, \dots, S_K$, compute mean Jaccard turnover $\bar{\Delta}_J = \frac{1}{K-1}\sum_{t=2}^K (1 - J(S_{t-1}, S_t))$ combined with inverse median TTL factor $f_{\text{TTL}} = \operatorname{clamp}(1 - \text{TTL}_{\text{med}} / 3600, 0, 1)$.
- **False-positive filter:** High $d_{\text{IP}}$ **with** low $\bar{\Delta}_J$ and known CDN ASN indicates legitimate geo-distributed CDN/RRDNS, **not** fast-flux.

#### (H) CTI Knowledge Graph & IOC-Resilient STIX 2.1 Export (`SiemExport.h`)
Grounded in `2111.07093`, `2212.10388`, `2602.11211`, and `2608.13050`:
- Extend `export_stix21_bundle()` (`SiemExport.h`) to optionally emit STIX 2.1 **Relationship SROs** (`relationship`: `resolves-to`, `uses`, `attributed-to`, `related-to`), `infrastructure` SDOs, and `observed-data` graph context alongside `indicator` SDOs.
- Tag each exported indicator with lifecycle fields (`first_seen`, `last_seen`, `ttl_s`, `graph_community_id`, `evidence_tier`) and durable **behavior-level patterns** (e.g., `CNAME`-chain + NS-cluster + SPF anomaly signatures) so downstream SOC hunts survive IOC rotation (per GraphRAG finding: **100% vs. 29%** detection retention in `2608.13050`).

### 3.3 Key False-Positive & Robustness Safeguards
1. **CDN / Anycast / Cloud Shared Hosting:** Never propagate maliciousness across shared cloud `/24`s, public authoritative NS (`Cloudflare`, `Route 53`), or free DV CAs without hub attenuation (`1909.01590`, `2501.06912`).
2. **Corporate NAT / Proxy Resolvers:** A single NAT egress IP querying 1,000 domains inflates `Client` degree; normalize meta-path weights by inverse degree.
3. **Graph Poisoning / Multi-Instance Evasion (`MintA`, `2308.11754`):** Attackers can co-locate malicious domains with benign-looking records or manipulate lexical features across a batch; enforce independent multi-gate proof (`PoisonProof.h` / `ThreatEngine.h`) and multi-relation consensus.
4. **Louvain Resolution Limit (`0803.0476`):** Tune $\gamma > 1$ for phishing/DGA clusters; inspect community size distribution before alerting.
5. **Stale Blocklists / Seed Poisoning (`2502.09549`, `1805.08426`):** Apply temporal decay to feed seeds; expired or parked domains reassigned to benign owners must not permanently taint new co-hosted domains.

---

## 4. Knowledge Graph Edges

- [arxiv:1805.08426] --SURVEYS--> [target:DNS_GRAPH_DETECTION] | 3-axis taxonomy of DNS data sources, graph/ML analysis methods, and evaluation pitfalls
- [arxiv:1909.01590] --PROPOSES--> [target:HinDom_HIN] | Client-Domain-IP heterogeneous graph with 6 meta-paths (ACC 0.9960 / F1 0.9902 at 90% labels; 10% breakpoint)
- [arxiv:1909.01590] --INFORMS--> [target:GraphIntel] | Upgrade untyped Edge to typed heterogeneous meta-path graph with degree attenuation
- [arxiv:2202.07883] --PROPOSES--> [target:CGraph_Platform] | On-the-fly A/NS/MX/SOA/CNAME heterogeneous KG with belief propagation
- [arxiv:2202.07883] --INFORMS--> [target:Intelligence] | Bounded local subgraph construction per queried domain instead of global batch graph
- [arxiv:2308.11754] --ATTACKS--> [target:GNN_MDD] | MintA multi-instance black-box evasion achieves >80% ASR on Domain Maliciousness Graphs
- [arxiv:2308.11754] --CONSTRAINS--> [target:GraphIntel] | Never promote single graph-propagated score to confirmed verdict; require multi-relation consensus
- [arxiv:2408.03287] --PROPOSES--> [target:HMILnet] | Local graph inference over nested entity neighborhoods; up to 3x accuracy gain over PTP
- [arxiv:2408.03287] --INFORMS--> [target:ScaleIntel] | Parallel per-vertex local neighborhood scoring avoids global retraining lag
- [arxiv:2501.06912] --IMPROVES--> [target:Loopy_Belief_Propagation] | Adaptive edge potentials + convergence strategy on URL-Domain-IP-NS graph (F1 up to 98.77%)
- [arxiv:2501.06912] --INFORMS--> [target:GraphIntel] | Damped LBP specification with hub-aware edge potentials for pure C++17 implementation
- [arxiv:2502.09549] --MEASURES--> [target:Phishing_DNS_Lifecycle] | 690,502 phishing domains over 39 months; 66.1% maliciously registered; 11.5d avg active post-detection
- [arxiv:2502.09549] --INFORMS--> [target:SiemExport] | Fast RPZ export and lifecycle timestamps reduce post-detection exposure window
- [arxiv:2603.21652] --CORRELATES--> [target:TLS_Cert_DNS_Graph] | Fuses ccTLD registry, Netlas TLS cert CA/SAN metadata, DNS records, and lexical entropy
- [arxiv:2603.21652] --INFORMS--> [target:Intelligence] | Add TlsCert and CaIssuer node types to capture phishing passing DNSSEC/HTTPS
- [arxiv:1804.06316] --DETECTS--> [target:FastFlux_FFSN] | Normalized static IP-dispersion + history-based A/NS rotation & TTL metrics; uncovered Dark Cloud & SandiFlux
- [arxiv:1804.06316] --INFORMS--> [target:ScaleIntel] | Add d_IP dispersion and Jaccard churn metrics separating FFSN from CDN/RRDNS
- [arxiv:2205.01932] --DETECTS--> [target:Early_Spam_Domains] | Passive DNS + TXT/SPF profile flags newly registered spam domains from 1 query pre-campaign
- [arxiv:2205.01932] --INFORMS--> [target:Intelligence] | Extract TXT/SPF tokens as SpfToken nodes/edges alongside A/AAAA fusion
- [arxiv:2008.06430] --PROPOSES--> [target:PRESERVE_DNS] | Hyperledger Fabric permissioned pDNS ledger maintains stable read latency up to 1M records
- [arxiv:2008.06430] --INFORMS--> [target:SiemExport] | Reference architecture for immutable, access-controlled historical pDNS provenance
- [arxiv:2010.04777] --PROPOSES--> [target:Inductive_IP_GNN] | Flow-graph GNN embeds unseen (OOV) IPs and aligns local vs. root DNS roles
- [arxiv:2010.04777] --INFORMS--> [target:ScaleIntel] | Inductive structural role similarity complements exact-IP matching
- [arxiv:1410.8747] --PROPOSES--> [target:CONDENSER_Botnet] | DGA classifier + NXDOMAIN/C2 clustering + graph knowledge base
- [arxiv:1410.8747] --INFORMS--> [target:Intelligence] | Combine print_dga lexical screen with NXDOMAIN clusters in entity graph
- [arxiv:1311.5612] --PROPOSES--> [target:Phoenix_DGA_Tracker] | 1,153,516 domains; linguistic AGD + domain-to-IP grouping isolates Conficker.B zero-day
- [arxiv:1311.5612] --INFORMS--> [target:GraphIntel] | Link lexical DGA families via shared IP-prefix communities
- [arxiv:2510.15971] --PROPOSES--> [target:GNN_GAT_LSTM_URL] | 651,191 URLs; ACC 98.06%, weighted F1 98.04%, macro F1 97.15% (phishing R 91.27%)
- [arxiv:2510.15971] --MOTIVATES--> [target:TLS_Cert_DNS_Graph] | Lower string-only phishing recall justifies infrastructure graph fusion
- [arxiv:2111.07093] --PROPOSES--> [target:AttacKG_TKG] | Entity F1 0.887, Relation F1 0.896, Technique F1 0.789; 1,515 reports -> 28,262 TTPs / 8,393 IOCs
- [arxiv:2111.07093] --INFORMS--> [target:SiemExport] | Map graph-correlated findings to ATT&CK technique knowledge graph structures
- [arxiv:2405.04753] --EXTENDS--> [target:AttacKG_TKG] | 4-module LLM pipeline (AttacKG+) boosts Entity F1 (~0.698) and Technique F1 (~0.566)
- [arxiv:2212.10388] --PROPOSES--> [target:ThreatKG_OSCTI] | Hierarchical threat ontology + data programming raises OSCTI extraction to 85% P/R/ACC/F1
- [arxiv:2212.10388] --INFORMS--> [target:SiemExport] | Hierarchical ontology template for provenance-preserving STIX/CTI exports
- [arxiv:2407.02528] --EVALUATES--> [target:LLM_CTI_KG] | Fine-tuning/guidance outperform few-shot prompting; cautions against noisy KG link prediction
- [arxiv:2602.11211] --PROPOSES--> [target:TRACE_CKG] | 56 node / 112 edge types across 24 structured DBs + unstructured CTI; 1.8x coverage, F1 81.24%
- [arxiv:2602.11211] --INFORMS--> [target:SiemExport] | Explicit entity alignment and SeedLabel provenance when merging external threat feeds
- [arxiv:2608.13050] --PROVES--> [target:GraphRAG_CTI] | GraphRAG hunting plans retain 100% detection after full IOC rotation vs. 29% Naive RAG
- [arxiv:2608.13050] --INFORMS--> [target:SiemExport] | Export behavioral STIX SROs and graph patterns alongside volatile domain/IP indicators
- [arxiv:1903.07293] --PROPOSES--> [target:HAN_Attention] | Dual node-level and semantic meta-path attention on heterogeneous graphs
- [arxiv:1903.07293] --INFORMS--> [target:GraphIntel] | Assign distinct relation prior weights per DNS edge type instead of uniform edges
- [arxiv:0803.0476] --PROPOSES--> [target:Louvain_Modularity] | Near-linear greedy community unfolding validated on 118M-node / >1B-link web graph
- [arxiv:0803.0476] --INFORMS--> [target:GraphIntel] | Add Louvain modularity with tunable resolution gamma > 1 for cluster extraction
- [arxiv:2404.19634] --IMPROVES--> [target:Louvain_Modularity] | DF Louvain dynamic frontier achieves 179x speedup vs. static and 183x on batch updates
- [arxiv:2404.19634] --INFORMS--> [target:ScaleIntel] | Incremental community maintenance for streaming short-TTL pDNS updates
- [arxiv:2008.03820] --PROPOSES--> [target:D_SCORE_Spectral] | Directed-DCBM singular-vector ratio embeddings with theoretical recovery guarantees
- [arxiv:2008.03820] --INFORMS--> [target:GraphIntel] | Handle directed degree heterogeneity in spectral_cluster() on DNS delegation graphs
- [arxiv:0711.0189] --FOUNDATION_FOR--> [target:GraphIntel] | Normalized graph Laplacians L_sym/L_rw, Fiedler value lambda_2, and spectral cut theory
- [arxiv:2606.31619] --APPLIES--> [target:TDA_Persistent_Homology] | Persistent homology + Betti curves (TDA-only F1 0.990; TDA+LSTM F1 1.000 on CIC-IDS2017)
- [arxiv:2606.31619] --INFORMS--> [target:Topology] | Extend TopologyReport with Betti curves, total persistence, and persistence entropy
- [arxiv:2003.06344] --DETECTS--> [target:Botnet_Topologies] | Deep GNN reaches 99.03% C2 DET and 99.51% P2P DET (FP 0.01) vs. <4% LR baseline
- [arxiv:2003.06344] --INFORMS--> [target:GraphIntel] | Shallow 2-hop heuristics miss hierarchical/fast-mixing botnets; use spectral + multi-hop metrics
- [arxiv:2603.11200] --PROPOSES--> [target:DNS_GT_Transformer] | Self-supervised MLM + graph transformer learns DNS domain embeddings across 4,000+ hosts
- [arxiv:2603.11200] --INFORMS--> [target:Intelligence] | Contextual query-sequence neighborhoods outperform static bag-of-domains representations
