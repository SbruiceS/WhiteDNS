# WhiteDNS arXiv Security Research Survey

> **Scope:** Foundational and recent (2020–2026) arXiv research mapped directly to WhiteDNS C++17 modules, mathematical specifications, epistemic gates, and testable acceptance criteria.  
> **Verification note:** Every paper listed below was verified via web search against `arxiv.org` records. Non-arXiv seminal venue papers (such as SAD DNS, CCS 2020) are explicitly labeled as companion references where cited for context.

---

## 1. Epistemic Grounding in WhiteDNS

WhiteDNS enforces strict separation between evidence tiers (`docs/INTELLIGENCE.md`, `include/whitedns/core/PoisonClassifier.h`, `include/whitedns/core/PoisonProof.h`, `include/whitedns/core/ThreatEngine.h`):

1. **Hierarchy:** `Observation != Anomaly != Security Finding != Confirmed Attack`.
2. **Confidence is source agreement, not compromise probability:** In `Intelligence.h`, multi-resolver fusion uses 3 resolvers, computes the union address set, and flags contradiction when resolver answer sets differ.
3. **Three-gate poisoning proof:** `PoisonProof::prove_poison(dnssec, resolver, aa, posterior)` requires all three independent gates (`gate_dnssec && gate_resolver && gate_aa`) before declaring `confirmed = true`. Statistical posterior alone never confirms cache poisoning.

---

## 2. Structured Summary Table of Surveyed arXiv Papers

| # | Area | arXiv ID | Year | Title | Authors | Core Method / Key Finding |
|---|------|----------|------|-------|---------|---------------------------|
| 1 | Poisoning / Off-Path | [1205.4011](https://arxiv.org/abs/1205.4011) | 2012 | *Fragmentation Considered Poisonous* | Amir Herzberg, Haya Shulman | Off-path DNS poisoning & NS blocking via IP fragmentation of large (often DNSSEC) responses, bypassing port/IP/TxID randomization. |
| 2 | Poisoning / Cross-Layer | [2205.06085](https://arxiv.org/abs/2205.06085) | 2022 | *From IP to transport and beyond: cross-layer attacks against applications* | Tianxiang Dai, Philipp Jeitner, Haya Shulman, Michael Waidner | Evaluates off-path DNS cache poisoning via IP manipulation, BGP hijacks, and side-channel port probing; demonstrates bypassing RPKI-protected routing via poisoned DNS. |
| 3 | Tunneling / DL | [2006.06122](https://arxiv.org/abs/2006.06122) | 2020 | *DNS Tunneling: A Deep Learning based Lexicographical Detection Approach* | Franco Palau, Carlos Catania, Jorge Guerra, Sebastian Garcia, Maria Rigaki | Lightweight CNN operating directly on domain strings avoids manual feature engineering; >92% detection rate with low false positives. |
| 4 | Tunneling / Sequence | [2505.22220](https://arxiv.org/abs/2505.22220) | 2025 | *Domainator: Detecting and Identifying DNS-Tunneling Malware Using Metadata Sequences* | *(ARES '25 preprint; authors omitted in search snippet)* | Detects and fingerprints tunneling malware using metadata sequences rather than easily spoofed subdomain magic bytes. |
| 5 | Tunneling / Survey & ML | [2507.10267](https://arxiv.org/abs/2507.10267) | 2025 | *DNS Tunneling: Threat Landscape and Improved Detection Solutions* | Novruz Amirov, Baran Isik, Bilal Ihsan Tuncer, Şerif Bahtiyar | Maps DNS tunneling threat landscape and evaluates improved ML detection separating covert channels from normal traffic. |
| 6 | Tunneling / Sequential DL | [2512.09565](https://arxiv.org/abs/2512.09565) | 2025 | *From Graphs to Gates: DNS-HyXNet, A Lightweight and Deployable Sequential Model for Real-Time DNS Tunnel Detection* | *(authors omitted in search snippet)* | Hybrid xLSTM sequential model eliminates graph-construction latency (vs. GraphTunnel) for real-time multi-class tunnel detection. |
| 7 | DGA / Adversarial | [1610.01969](https://arxiv.org/abs/1610.01969) | 2016 | *DeepDGA: Adversarially-Tuned Domain Generation and Detection* | *(authors omitted in search snippet)* | Uses GANs to synthesize benign-looking DGA domains, showing pure entropy/static classifiers degrade under adversarial tuning. |
| 8 | DGA / Dictionary | [1811.07985](https://arxiv.org/abs/1811.07985) | 2018 | *Inline Detection of Domain Generation Algorithms with Context-Sensitive Word Embeddings* | Koh & Rhodes | Context-sensitive word embeddings detect dictionary-based DGAs where character entropy fails. |
| 9 | DGA / Dictionary DL | [2003.12805](https://arxiv.org/abs/2003.12805) | 2020 | *Real-Time Detection of Dictionary DGA Network Traffic using Deep Learning* (Bilbo) | *(authors omitted in search snippet)* | Parallel CNN + LSTM architecture captures both local character patterns and sub-word token sequences in real-time traffic. |
| 10 | Encrypted DNS / WF | [1906.09682](https://arxiv.org/abs/1906.09682) | 2019 | *Encrypted DNS → Privacy? A Traffic Analysis Perspective* | Sandra Siby et al. | Passive traffic analysis fingerprints websites over encrypted DNS with up to 124× fewer flows than HTTPS WF; Tor mitigates this leakage. |
| 11 | Encrypted DNS / Padding | [1907.01317](https://arxiv.org/abs/1907.01317) | 2019 | *Padding Ain't Enough: Assessing the Privacy Guarantees of Encrypted DNS* | Jonas Bushart, Christian Rossow | Standard RFC 8467 padding does not stop traffic analysis; packet sequences and inter-arrival timings still deanonymize queries. |
| 12 | Encrypted DNS / ODoH | [2011.10121](https://arxiv.org/abs/2011.10121) | 2020 | *Oblivious DNS over HTTPS (ODoH): A Practical Privacy Enhancement to DNS* | Sudheesh Singanamalla et al. | Decouples client IP from query content using an oblivious proxy so neither proxy nor target observes both. |
| 13 | Encrypted DNS / QUIC | [2203.07806](https://arxiv.org/abs/2203.07806) | 2022 | *You get PADDING, everybody gets PADDING! You get privacy? Evaluating practical QUIC website fingerprinting protections for the masses* | Sandra Siby, Ludovic Barman, Christopher Wood, Marwan Fayed, Nick Sullivan, Carmela Troncoso | Network-layer QUIC `PADDING` frames alone are ineffective against website fingerprinting for direct web browsing. |
| 14 | Encrypted DNS / ODoQ | [2509.11123](https://arxiv.org/abs/2509.11123) | 2025 | *ODoQ: Oblivious DNS-over-QUIC* | Aditya Kulkarni, Tamal Das, Vivek Balachandran | Combines low-latency DNS-over-QUIC transport with oblivious proxy separation of client identity and query payload. |
| 15 | DNSSEC / Rollover | [2109.08783](https://arxiv.org/abs/2109.08783) | 2021 (v2 2024) | *From the Beginning: Key Transitions in the First 15 Years of DNSSEC* | Eric Osterweil, Pouyan Fotouhi Tehrani, Thomas C. Schmidt, Matthias Wählisch | Formalizes key transition anatomy & classification model; reveals widespread divergence between RFC 6781/7583 guidelines and real-world rollovers. |
| 16 | DNSSEC / PQC | [2211.14196](https://arxiv.org/abs/2211.14196) | 2022 | *Post-Quantum Signatures in DNSSEC via Request-Based Fragmentation* (ARRF) | Goertzen & Stebila | Proposes application-layer request-based record fragmentation for Falcon, Dilithium, and SPHINCS+, outperforming UDP+TCP fallback. |
| 17 | DNSSEC / PQC Eval | [2507.09301](https://arxiv.org/abs/2507.09301) | 2025 | *Implementing and Evaluating Post-Quantum DNSSEC in CoreDNS* | Suela et al. | Benchmarks ML-DSA, FALCON, SPHINCS+, MAYO, and SNOVA in CoreDNS, quantifying signing overhead and packet-size/latency trade-offs. |
| 18 | Takeover / Web | [2012.01946](https://arxiv.org/abs/2012.01946) | 2020 | *Can I Take Your Subdomain? Exploring Related-Domain Attacks in the Modern Web* | Squarcina et al. | Large-scale Tranco measurement of related-domain attackers abusing hijacked subdomains (cookies, CORS, CSP bypasses). |
| 19 | Dangling DNS | [2209.09603](https://arxiv.org/abs/2209.09603) | 2022 | *Detecting and Measuring Security Risks of Hosting-Based Dangling Domains* | Jianjun Chen et al. | Introduces `HostingChecker` framework to detect thousands of hosting-based dangling subdomains across major cloud vendors. |
| 20 | Fast-Flux / Graph | [2003.06344](https://arxiv.org/abs/2003.06344) | 2020 | *Automating Botnet Detection with Graph Neural Networks* | *(authors omitted in search snippet)* | GNN message-passing learns centralized and P2P botnet topologies directly from network graph structure. |
| 21 | DNS Graph / Embeddings | [2603.11200](https://arxiv.org/abs/2603.11200) | 2026 | *DNS-GT: A Graph-based Transformer Approach to Learn Embeddings of Domain Names from DNS Queries* | *(authors omitted in search snippet)* | Combines sequence modeling and graph-informed structure to embed DNS domains for botnet and malicious domain detection. |
| 22 | Resolvers / Decentralization | [2001.08901](https://arxiv.org/abs/2001.08901) | 2020 | *K-resolver: Towards Decentralizing Encrypted DNS Resolution* | Nguyen Phong Hoang, Ivan Lin, Seyedhamed Ghavamnia, Michalis Polychronakis | Disperses DoH queries across multiple resolvers to prevent any single centralized provider from profiling a user's full browsing history. |
| 23 | Resolvers / Ecosystem | [2002.09055](https://arxiv.org/abs/2002.09055) | 2020 | *D-DNS: Towards Re-Decentralizing the DNS* | *(authors omitted in search snippet)* | Addresses DoH-driven resolver centralization and CDN locality loss via decentralized encrypted recursive resolution. |
| 24 | Amplification / IXP | [2109.01104](https://arxiv.org/abs/2109.01104) | 2021 | *The Far Side of DNS Amplification: Tracing the DDoS Attack Ecosystem from the Internet Core* | Marcin Nawrocki, Mattijs Jonker, Thomas C. Schmidt, Matthias Wählisch | IXP core monitoring shows 96% of amplification attacks are invisible to honeypots; links unmanaged DNSSEC key rollovers to amplification risk. |

> **Companion non-arXiv foundational references (for context only):** Man et al., *"DNS Cache Poisoning Attack: Resurrections with Side Channels"* (SAD DNS, ACM CCS 2020, CVE-2020-25705); Liu et al., *"All Your DNS Records Point to Us"* (CCS 2016); Borgolte et al., *"Cloud Strife"* (NDSS 2018); RFC 5452 (port/TxID randomization), RFC 7873 (DNS Cookies), RFC 8467 (DNS padding), RFC 9156 (QNAME minimization).

---

## 3. Thematic Findings

### 3.1 DNS Cache Poisoning & Off-Path Side-Channels
- **Legacy vs. modern vectors:** Kaminsky-era brute force was mitigated by source-port and TxID randomization (RFC 5452), but side-channels resurrect off-path attacks. IP fragmentation ([arXiv:1205.4011](https://arxiv.org/abs/1205.4011)) bypasses randomization by injecting forged second fragments into reassembly caches; cross-layer attacks ([arXiv:2205.06085](https://arxiv.org/abs/2205.06085)) combine IP/routing manipulation with ICMP/OS port-scanning side-channels (as popularized by SAD DNS, CVE-2020-25705).
- **Implication for WhiteDNS:** Single-resolver divergence is never proof of poisoning (could be CDN geo-steering or split-horizon). Only multi-resolver disagreement **plus** DNSSEC failure **plus** authoritative (`AA=1`) mismatch establishes a confirmed attack.

### 3.2 DNS Tunneling & Exfiltration Detection
- **Evolution:** Research has moved from single-label Shannon entropy toward lexical CNNs ([arXiv:2006.06122](https://arxiv.org/abs/2006.06122)), metadata sequence modeling ([arXiv:2505.22220](https://arxiv.org/abs/2505.22220)), and lightweight gated sequential models like xLSTM ([arXiv:2512.09565](https://arxiv.org/abs/2512.09565)) that avoid expensive real-time graph reconstruction.
- **Implication for WhiteDNS:** In a deterministic C++17 CLI without heavy GPU inference, the highest-value upgrade path is pairing existing Shannon entropy (`c2_entropy`) and Wald SPRT (`sprt_llr`) with **character n-gram perplexity**, **query-length/label-count features**, and **metadata sequence ratios** (e.g., unique subdomain ratio, TXT/NULL frequency, inter-arrival variance).

### 3.3 Domain Generation Algorithm (DGA) Detection
- **Dictionary DGA blind spot:** Adversarial tuning ([arXiv:1610.01969](https://arxiv.org/abs/1610.01969)) and dictionary DGAs ([arXiv:1811.07985](https://arxiv.org/abs/1811.07985), [arXiv:2003.12805](https://arxiv.org/abs/2003.12805)) defeat pure entropy thresholds (like WhiteDNS rule v1: entropy ≥ 3.0 and length ≥ 10).
- **Implication for WhiteDNS:** Keep rule v1 explicitly scoped as a *lexical screen*, and add complementary features: vowel/consonant ratio, digit ratio, max consonant cluster length, bigram/trigram perplexity, and optional dictionary-token segmentation.

### 3.4 Encrypted DNS (DoH, DoT, ODoH, DoQ) Privacy & Fingerprinting
- **Encryption ≠ anonymity:** Website fingerprinting succeeds on encrypted DNS with far fewer flows than full HTTPS traces ([arXiv:1906.09682](https://arxiv.org/abs/1906.09682)). Standard block padding (RFC 8467) and QUIC `PADDING` frames fail to conceal query sequences and timing ([arXiv:1907.01317](https://arxiv.org/abs/1907.01317), [arXiv:2203.07806](https://arxiv.org/abs/2203.07806)).
- **Oblivious architectures:** ODoH ([arXiv:2011.10121](https://arxiv.org/abs/2011.10121)) and ODoQ ([arXiv:2509.11123](https://arxiv.org/abs/2509.11123)) split trust between proxy and target, eliminating single-point correlation of client IP and QNAME — **unless** proxy and target collude or timing/size bursts leak through.
- **Implication for WhiteDNS:** `OdohLeakModels` should explicitly model `sealed`, `residual` (timing/size/padding side-channels per Bushart & Rossow), and `leak` (unencrypted fallback, colluding relay/target, or DNSKEY/ECS exposure).

### 3.5 DNSSEC Deployment, Rollover & Post-Quantum DNSSEC
- **Operational pitfalls:** Over 15 years of DNSSEC deployments, real-world operators routinely violate RFC 6781/7583 key rollover expectations ([arXiv:2109.08783](https://arxiv.org/abs/2109.08783)), creating stale DS/DNSKEY states, missing RRSIG coverage, or inflated responses that exacerbate amplification ([arXiv:2109.01104](https://arxiv.org/abs/2109.01104)).
- **Post-Quantum size crisis:** Lattice- and hash-based signatures exceed the 1232-byte UDP safe cap (ML-DSA ~2.4–4.6 KB, FALCON ~0.6–1.3 KB, SLH-DSA/SPHINCS+ ~7.8–50 KB). Application-layer fragmentation (ARRF, [arXiv:2211.14196](https://arxiv.org/abs/2211.14196)) and CoreDNS benchmarks ([arXiv:2507.09301](https://arxiv.org/abs/2507.09301)) provide concrete sizing baselines for future PQC readiness checks.

### 3.6 Subdomain Takeover, Dangling DNS, Fast-Flux & Graph Intelligence
- **Dangling records:** Deprovisioned cloud targets (`CNAME`/`A`) allow related-domain attackers to bypass cookie/CORS/CSP boundaries ([arXiv:2012.01946](https://arxiv.org/abs/2012.01946), [arXiv:2209.09603](https://arxiv.org/abs/2209.09603)).
- **Graph intelligence:** Representing `domain -> resolves-to -> IP` and `resolver -> observed-by -> answer` as graphs enables fast-flux detection, neighborhood risk propagation, and embedding-based clustering ([arXiv:2003.06344](https://arxiv.org/abs/2003.06344), [arXiv:2603.11200](https://arxiv.org/abs/2603.11200)).

### 3.7 Open Resolvers, Amplification & Centralization
- **Amplification reality:** Honeypot measurements miss 96% of amplification attacks visible at IXPs ([arXiv:2109.01104](https://arxiv.org/abs/2109.01104)), and poorly managed DNSSEC rollovers inadvertently create high-amplification targets.
- **Centralization risk:** Consolidating DoH traffic onto a few global resolvers trades ISP visibility for third-party concentration; K-resolver ([arXiv:2001.08901](https://arxiv.org/abs/2001.08901)) and D-DNS ([arXiv:2002.09055](https://arxiv.org/abs/2002.09055)) motivate multi-resolver diversity in both privacy and forensics.

---

## 4. Implementable Mathematical & Algorithmic Specifications

These definitions are pure C++17-implementable with no external ML runtime required.

### 4.1 Shannon Entropy & Normalized Entropy
For a domain label $s$ of length $n = |s|$ over character counts $c(x)$ with $p(x) = c(x)/n$:

$$H(s) = -\sum_{x:\, p(x) > 0} p(x) \log_2 p(x), \qquad H_{\text{norm}}(s) = \frac{H(s)}{\log_2 |\Sigma_{\text{eff}}|}$$

where $|\Sigma_{\text{eff}}|$ is the alphabet size (e.g., 37 for DNS LDH labels). High $H(s)$ alone is **an observation**, not a malware verdict (CDNs and base32/DKIM labels legitimately have high entropy).

### 4.2 Kullback–Leibler (KL) Divergence (Baseline vs. Observed)
To compare observed character or qtype distribution $P$ against a benign reference distribution $Q$ with Laplace smoothing $\epsilon > 0$:

$$D_{\text{KL}}(P \parallel Q) = \sum_{x \in \Sigma} P(x) \log_2 \frac{P(x)}{Q_{\epsilon}(x)}, \qquad Q_{\epsilon}(x) = \frac{c_Q(x) + \epsilon}{N_Q + \epsilon|\Sigma|}$$

Useful for detecting tunneling payloads whose byte/character distribution diverges from English DNS labels or whose `TXT`/`NULL`/`ANY` query mix diverges from baseline.

### 4.3 Jaccard Similarity & Multi-Resolver Contradiction
Given two resolvers' normalized answer sets $A_i$ and $A_j$:

$$J(A_i, A_j) = \frac{|A_i \cap A_j|}{|A_i \cup A_j|}, \qquad \text{disagree}(A_i, A_j) = 1 - J(A_i, A_j)$$

For $m$ resolvers, set `contradiction = true` when $\exists i,j$ with $J(A_i, A_j) < 1$. Distinguish *CDN prefix locality* from *contradiction* by also computing `/24` (IPv4) or `/48` (IPv6) bucket Jaccard similarity $J_{/24}(A_i, A_j)$.

### 4.4 Character $n$-gram Perplexity (Laplace-Smoothed Markov Model)
Given a benign corpus bigram/trigram transition probability $P(c_t \mid c_{t-k+1}\dots c_{t-1})$ with add-$\alpha$ smoothing:

$$\text{PP}_k(s) = \exp\!\left( -\frac{1}{L} \sum_{t=1}^{L} \ln P_{\alpha}(c_t \mid c_{t-k+1}\dots c_{t-1}) \right)$$

Random-looking DGAs and encoded tunneling labels yield markedly higher $\text{PP}_k(s)$ than pronounceable benign labels; combining $\text{PP}_k(s)$ with dictionary-token splitting reduces false negatives on dictionary DGAs.

### 4.5 Wald's Sequential Probability Ratio Test (SPRT)
For streaming RTT, query-rate, or entropy observations $x_1, \dots, x_m$ under $H_0$ (benign) vs. $H_1$ (anomalous/attack):

$$\Lambda_m = \sum_{i=1}^{m} \ln \frac{p(x_i \mid H_1)}{p(x_i \mid H_0)}$$

With target false-positive rate $\alpha$ and false-negative rate $\beta$:

$$A = \ln \frac{1 - \beta}{\alpha}, \qquad B = \ln \frac{\beta}{1 - \alpha}$$

Decision rule: accept $H_1$ (alert/anomaly) if $\Lambda_m \ge A$; accept $H_0$ if $\Lambda_m \le B$; continue sampling otherwise. Matches `StatReport::sprt_llr`.

### 4.6 Bayesian Posterior Update (Poisoning & Anomaly Evidence)
Given prior $P(H) = 0.01$ (matching `StatDetect.h`) and conditionally independent evidence likelihood ratios $\text{LR}_k = P(E_k \mid H) / P(E_k \mid \neg H)$:

$$\text{odds}(H \mid E_{1..K}) = \frac{P(H)}{1 - P(H)} \prod_{k=1}^{K} \text{LR}_k, \qquad P(H \mid E_{1..K}) = \frac{\text{odds}}{1 + \text{odds}}$$

This posterior is an **evidence strength score** fed into `PoisonProof::prove_poison`, never a standalone confirmation without the three deterministic gates.

### 4.7 Scalar Kalman Filter (RTT / TTL Smoothing)
Already present in `DnsMath.h` (`Kalman1`):

$$\hat{x}_{t|t-1} = \hat{x}_{t-1}, \quad p_{t|t-1} = p_{t-1} + q$$
$$K_t = \frac{p_{t|t-1}}{p_{t|t-1} + r}, \quad \nu_t = z_t - \hat{x}_{t|t-1}, \quad \hat{x}_t = \hat{x}_{t|t-1} + K_t \nu_t, \quad p_t = (1 - K_t) p_{t|t-1}$$

With confidence $c = 1 / (1 + \nu_t^2) \in (0, 1]$ (convex residual penalty).

### 4.8 Graph Centrality, BFS, Components & `/24` Clustering
On the directed intelligence graph $G = (V, E)$ with edge types `{resolves-to, observed-by, delegates-to}`:
- **Degree centrality:** $C_D(v) = \deg(v) / (|V| - 1)$ identifies shared hosting IPs or centralized resolvers.
- **BFS / shortest path:** Detects indirect CNAME/NS delegation chains and distance to authoritative servers.
- **Connected components:** Clusters co-hosted domains or rotating fast-flux pools.
- **`/24` prefix entropy:** Low IP diversity with high domain count flags shared hosting; high `/24` churn with low TTL flags fast-flux behavior.

---

## 5. Direct Mapping to WhiteDNS Modules

| WhiteDNS Module | Header Path | Current Capability | Recommended arXiv-Grounded Enhancements | Source Papers |
|-----------------|-------------|--------------------|-------------------------------------------|---------------|
| `DnsMath` | `include/whitedns/core/DnsMath.h` | `Kalman1`, `shannon_entropy`, `score_name`, `confidence = 1/(1+residual)` | Add `normalized_entropy()`, `kl_divergence()`, `ngram_perplexity()`, and `jaccard_similarity()`. | [2006.06122], [1811.07985], [2003.12805] |
| `StatDetect` | `include/whitedns/core/StatDetect.h` | `z_rtt`, `sprt_llr`, `poisson_p`, `amp_ratio`, `c2_entropy`, `poison_posterior` | Incorporate exact SPRT thresholds $(A, B)$, label-length + KL-divergence tunneling features, and byte-level amplification ratio (`resp_bytes / req_bytes`, not just answer count). | [2109.01104], [2505.22220], [2512.09565] |
| `OdohLeakModels` | `include/whitedns/core/OdohLeakModels.h` | `sealed`, `residual`, `leak`, `info` findings across `A`/`AAAA`/`NS` | Add residual side-channel rules for **RFC 8467 padding insufficiency** (sequence & timing burst leakage), **QUIC padding limits**, and **proxy-target collusion / ECS leakage**. | [1906.09682], [1907.01317], [2011.10121], [2203.07806], [2509.11123] |
| `PoisonClassifier` | `include/whitedns/core/PoisonClassifier.h` | Multi-resolver `a_sets`, `sets_agree`, `dnssec_match`, `aa_sets`, 3 gates, 5 classes | Add `/24`-bucket Jaccard check to downgrade benign CDN geo-steering from `ANOMALY` to `OBSERVATION`; flag fragmentation-eligible responses (>1232 B UDP). | [1205.4011], [2205.06085] |
| `PoisonProof` | `include/whitedns/core/PoisonProof.h` | `prove_poison(dnssec, resolver, aa, posterior)` with `confirmed` theorem | Keep strict conjunction `gate_dnssec && gate_resolver && gate_aa`; log exact Bayes posterior separately as supporting evidence strength. | [1205.4011], [2205.06085] |
| `DnssecPath` | `include/whitedns/core/DnssecPath.h` | `ds_present`, `dnskey_present`, `ds_matches_key`, `rrsig_in_window`, `rrsig_expired`, `sig_verified`, `nsec`/`nsec3` | Classify rollover anomalies using Osterweil et al. transition taxonomy (missing DS sync, stale keys, non-RFC transition); add advisory size warning for PQC readiness (>1232 B UDP / ARRF threshold). | [2109.08783], [2211.14196], [2507.09301], [2109.01104] |
| `ScaleIntel` | `include/whitedns/core/ScaleIntel.h` | Scale intelligence printer (`print_scale_intel`) | Add resolver diversity / centralization warnings (inspired by K-resolver & D-DNS) and `/24` churn metrics for fast-flux screening. | [2001.08901], [2002.09055], [2003.06344] |
| `Intelligence` | `include/whitedns/core/Intelligence.h` | 3-resolver fusion, dedup, union, contradiction flag, graph edges, `print_dga` rule v1 | Annotate `dga` output with explicit lexical-only caveat + add bigram perplexity and vowel/consonant features; add degree centrality & `/24` cluster summaries to `print_graph`. | [1610.01969], [2003.12805], [2603.11200] |
| `ThreatEngine` | `include/whitedns/core/ThreatEngine.h` | Rule catalog (`ThreatRule`), `OBSERVATION`/`ANOMALY`/`FINDING`/`INCONCLUSIVE`, SHA-256 evidence | Add catalog rules for dangling CNAME/hosting takeover indicators, DNSSEC rollover amplification risk, and RFC 8467 padding residual risk with explicit `fp` notes. | [2012.01946], [2209.09603], [2109.01104], [1907.01317] |

---

## 6. Testable Acceptance Criteria & False-Positive Considerations

### Acceptance Criteria
1. **`DnsMath` unit tests:**
   - `shannon_entropy("aaaa") == 0.0`, `shannon_entropy("abcd") == 2.0`, and `kl_divergence(P, P) == 0.0` (within `1e-9`).
   - `jaccard_similarity(A, A) == 1.0`, `jaccard_similarity(A, B) == 0.0` for disjoint sets.
   - `ngram_perplexity` strictly ranks a uniform random 20-char base32 string above an English dictionary domain (e.g., `example-docs`).
2. **`StatDetect` SPRT & amplification tests:**
   - Constant baseline RTT produces `sprt_llr <= 0` and does not cross $A$.
   - Byte-level `amp_ratio` handles empty/truncated responses without division by zero and distinguishes `resp_bytes / req_bytes` from answer count.
3. **`PoisonClassifier` & `PoisonProof` gate tests:**
   - `prove_poison(true, true, false, 0.999)` **must** return `confirmed == false`.
   - `prove_poison(true, true, true, 0.50)` **must** return `confirmed == true` only when all three gates are independently satisfied.
   - Resolver sets differing only by IPs in the same CDN `/24` (with valid DNSSEC) produce `OBSERVATION`, never `CONFIRMED_BY_VALIDATION`.
4. **`OdohLeakModels` tests:**
   - Unencrypted fallback or missing proxy separation emits `leak`.
   - Properly proxied ODoH still reports `residual` for traffic-analysis timing/size side-channels (never claims absolute anonymity).
5. **`DnssecPath` tests:**
   - Valid `DS` + `DNSKEY` + in-window `RRSIG` + `sig_verified > 0` yields `CONFIRMED_BY_VALIDATION`.
   - Expired `RRSIG` or `DS`/`DNSKEY` mismatch yields `ANOMALY`, with rollover/sync guidance rather than calling it an attack.
6. **`ThreatEngine` integrity:**
   - `validate_threat_rules()` passes with unique rule IDs, non-empty `fp` (false-positive) descriptions, and valid RFC/research citations.

### Key False-Positive Considerations
- **CDNs, GSLB, and Anycast:** Legitimate geo-distributed domains routinely cause multi-resolver `A`/`AAAA` set divergence and RTT variance.
- **Benign High-Entropy Labels:** `DKIM`, `SPF`, `TXT` verification tokens, CDN hashes, and ACME challenges trigger naive entropy thresholds.
- **Short-TTL Operations:** Low TTLs occur during planned migrations, failover, and cloud autoscaling — not exclusively during fast-flux botnet activity.
- **DNSSEC Rollover Windows:** Transient dual-key or unsigned states during maintenance trigger `ANOMALY` but are frequently benign misconfigurations ([arXiv:2109.08783](https://arxiv.org/abs/2109.08783)).
- **ODoH Padding Illusion:** Do not mark traffic as `sealed` against passive traffic analysis solely because padding is enabled ([arXiv:1907.01317](https://arxiv.org/abs/1907.01317)).

---

## 7. Top 5 Highest-Impact Recommendations for WhiteDNS

1. **Extend `DnsMath` with KL-divergence, Jaccard, and bigram perplexity** — Zero external dependencies, <150 lines of C++17, immediately upgrades DGA screening, tunneling detection, and multi-resolver contradiction scoring.
2. **Add `/24`-bucket Jaccard comparison inside `PoisonClassifier`** — Eliminates the #1 false positive in multi-resolver fusion (CDN geo-steering) while preserving the strict 3-gate `PoisonProof` theorem.
3. **Model RFC 8467 padding & timing residuals explicitly in `OdohLeakModels`** — Aligns ODoH privacy reporting with empirical traffic-analysis findings ([arXiv:1906.09682](https://arxiv.org/abs/1906.09682), [arXiv:1907.01317](https://arxiv.org/abs/1907.01317), [arXiv:2203.07806](https://arxiv.org/abs/2203.07806)).
4. **Upgrade `DnssecPath` with rollover-state & UDP-size/PQC diagnostics** — Captures real-world rollover misconfigurations ([arXiv:2109.08783](https://arxiv.org/abs/2109.08783)) and flags >1232-byte responses tied to fragmentation/amplification risk ([arXiv:1205.4011](https://arxiv.org/abs/1205.4011), [arXiv:2109.01104](https://arxiv.org/abs/2109.01104), [arXiv:2211.14196](https://arxiv.org/abs/2211.14196)).
5. **Expand `ThreatEngine` catalog with dangling-CNAME takeover & byte-level amplification rules** — Bridges the gap between DNS reconnaissance and actionable security posture using verified measurement work ([arXiv:2012.01946](https://arxiv.org/abs/2012.01946), [arXiv:2209.09603](https://arxiv.org/abs/2209.09603), [arXiv:2109.01104](https://arxiv.org/abs/2109.01104)).
