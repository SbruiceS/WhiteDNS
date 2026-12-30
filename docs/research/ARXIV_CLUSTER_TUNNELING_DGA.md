# WhiteDNS Deep arXiv Research — Cluster: Tunneling, Covert Channels, Exfiltration, DGA, Fast-Flux & Domain Lifecycle

> **Scope:** Deep survey of **24 newly verified arXiv IDs** (2010–2026) spanning DNS tunneling, covert channels, low-throughput and DoH data exfiltration, domain generation algorithms (DGAs), fast-flux service networks (FFSNs), combosquatting, typosquatting, IDN homographs, blockchain naming squatting, and domain registration/deregistration lifecycles.  
> **Verification policy:** Every paper below was directly returned and checked via `site:arxiv.org/abs/` search results in this session. Only metrics, datasets, and authors explicitly supported by verified search abstracts are reported; unstated numbers are explicitly noted as unreported rather than estimated.  
> **Non-modification note:** Existing survey [ARXIV_RESEARCH.md](file:///e:/WhiteDNS/docs/research/ARXIV_RESEARCH.md) was left untouched. Previously cataloged cluster papers (`2006.06122`, `2505.22220`, `2507.10267`, `2512.09565`, `1610.01969`, `2003.12805`, `2003.06344`, `2603.11200`) are cross-referenced below only for completeness and **excluded** from the new-ID count.

> [!WARNING]
> **ID Erratum Discovered in Existing Survey:** [ARXIV_RESEARCH.md](file:///e:/WhiteDNS/docs/research/ARXIV_RESEARCH.md) cites `arXiv:1811.07985` for Koh & Rhodes (*"Inline Detection of Domain Generation Algorithms with Context-Sensitive Word Embeddings"*). Direct verification against `arxiv.org/abs/` shows `1811.07985` is actually a chest X-ray classification paper (*Sathitratanacheewin & Pongpirul*). The verified arXiv ID for Koh & Rhodes is **`arXiv:1811.08705`** (included below).

---

## 1. Summary Table (24 Verified arXiv IDs)

| arXiv ID | Year | Title | Sub-domain | Core Method | Key Metric / Result | WhiteDNS Module |
|---|---|---|---|---|---|---|
| [1004.4358](https://arxiv.org/abs/1004.4358) | 2010 | *Detecting DNS Tunnels Using Character Frequency Analysis* | Tunneling | Unigram/bigram/trigram Zipf's-law character frequency analysis | Distinguishes Zipf-distributed legitimate names from flat tunneled payloads (qualitative anomaly scoring) | `DnsMath`, `StatDetect` |
| [1410.8747](https://arxiv.org/abs/1410.8747) | 2014 | *CONDENSER: A Graph-Based Approach for Detecting Botnets* | Botnet / DGA / Fast-Flux | Multi-source communication graph + ML over NXDOMAIN and C2 traffic | Graph correlation separates botnet/DGA/fast-flux topologies from CDNs | `ThreatEngine`, `FilterEngine` |
| [1603.02767](https://arxiv.org/abs/1603.02767) | 2016 | *The Landscape of Domain Name Typosquatting: Techniques and Countermeasures* | Typosquatting | Taxonomy of typo-generation models, monetization & defenses | Surveys ecosystem >294M registered domains (late 2015); highlights defense gaps | `SubdomainDsl`, `ThreatEngine` |
| [1708.08519](https://arxiv.org/abs/1708.08519) | 2017 | *Hiding in Plain Sight: A Longitudinal Study of Combosquatting Abuse* | Combosquatting / Lifecycle | 6-year active + passive DNS longitudinal measurement | >468B DNS records; 2.7M domains (100× typosquatting); ~60% live >1,000 days | `SubdomainDsl`, `ThreatEngine`, `ChainTools` |
| [1709.08395](https://arxiv.org/abs/1709.08395) | 2017 | *Detection of Malicious and Low Throughput Data Exfiltration Over the DNS Protocol* | Low-Rate Exfiltration | Per-domain sliding window + one-class anomaly model + rule filter | ≥99% tunneling recall, <0.01% FPR; evaluated up to 47M req/hr | `StatDetect`, `FilterEngine` |
| [1804.06316](https://arxiv.org/abs/1804.06316) | 2018 | *Fast Flux Service Network Detection via Data Mining on Passive DNS Traffic* | Fast-Flux | Passive DNS (`aramis`): static (TTL, IP/ASN/CC) + history-based metrics | <2 min mean detection time; >10,000 Dark Cloud & SandiFlux bot IPs identified | `StatDetect`, `FilterEngine`, `ThreatEngine` |
| [1811.08705](https://arxiv.org/abs/1811.08705) | 2018 | *Inline Detection of Domain Generation Algorithms with Context-Sensitive Word Embeddings* | Dictionary DGA | Pre-trained context-sensitive word embeddings + FC classifier | *matsnu*: 89.5% DR @ 0.1% FPR (30 samples); 91.2% DR @ 0.01% FPR (90 samples) | `DnsMath`, `ThreatEngine` |
| [1909.07099](https://arxiv.org/abs/1909.07099) | 2019 | *Encrypted and Covert DNS Queries for Botnets: Challenges and Countermeasures* | Covert / Encrypted DNS | Threat analysis of DGA & C2 over encrypted/covert DNS channels | Maps visibility loss from encrypted DNS and outlines traffic-analysis mitigations | `StatDetect`, `ThreatEngine` |
| [1909.07539](https://arxiv.org/abs/1909.07539) | 2019 | *ShamFinder: An Automated Framework for Detecting IDN Homographs* | IDN Homograph | Automated homoglyph database construction + active DNS probing | Automates detection of lookalike Unicode/Punycode brand homographs | `ThreatEngine`, `SubdomainDsl` |
| [2006.03566](https://arxiv.org/abs/2006.03566) | 2020 | *PASSVM: A Highly Accurate Online Fast Flux Detection System* | Fast-Flux | Online SVM (RBF) / MLP using DNS response + Censys + GeoIP | 99.557% accuracy, <18 ms detection latency | `ThreatEngine`, `ChainTools` |
| [2009.08006](https://arxiv.org/abs/2009.08006) | 2020 | *Improving Homograph Attack Classification* | IDN Homograph | Single-char SSIM visual features + N-gram features + ensemble | Combines visual similarity and lexical n-grams to cut homograph classification errors | `DnsMath`, `ThreatEngine` |
| [2012.13604](https://arxiv.org/abs/2012.13604) | 2020 | *DNS Typo-squatting Domain Detection: A Data Analytics & Machine Learning Based Approach* | Typosquatting | 8 lexical features + K-means + 5-model majority-vote ensemble | Cuts flagged false-positive suspicious domains by nearly 5× | `DnsMath`, `FilterEngine`, `ThreatEngine` |
| [2207.06641](https://arxiv.org/abs/2207.06641) | 2022 | *A DNS Tunnel Sliding Window Differential Detection Method Based on Normal Distribution Reasonable Range Filtering* | Tunneling | Normal-distribution range curve + sliding window differential | Detects unknown high-frequency DNS tunnels without labeled training data | `StatDetect`, `FilterEngine` |
| [2212.08879](https://arxiv.org/abs/2212.08879) | 2022 | *Study on Domain Name System (DNS) Abuse: Technical Report* | Domain Lifecycle / Abuse | Standardized DNS abuse taxonomy & empirical registrar/TLD study | Formalizes maliciously registered vs. compromised domain distinction | `ThreatEngine`, `ChainTools` |
| [2307.02614](https://arxiv.org/abs/2307.02614) | 2023 | *Information-Based Heavy Hitters for Real-Time DNS Data Exfiltration Detection and Prevention* | Real-Time Exfiltration | Streaming `ibHH` sketch estimating info transmitted per e2LD | >250B DNS queries; detects down to 0.7 B/s exfil at <0.004 FPR, O(1) memory/query | `DnsMath`, `StatDetect`, `FilterEngine` |
| [2410.21723](https://arxiv.org/abs/2410.21723) | 2024 | *Fine-tuning Large Language Models for DGA and DNS Exfiltration Detection* | DGA / Exfiltration | QLoRA fine-tuned Llama-3 8B on domain/exfiltration strings | ~2.5M domains (59 families); ~98.6% known DGA, 80%–99.5% unknown DGA | `DnsMath`, `ThreatEngine` |
| [2411.00352](https://arxiv.org/abs/2411.00352) | 2024 | *Typosquatting 3.0: Characterizing Squatting in Blockchain Naming Systems* | Squatting (Alt-DNS) | Cross-chain squatting measurement (ENS, Unstoppable, ADAHandles) | 4.9M names / 200M txs; targets 37% of top names; ~$1,790 avg loss/tx | `SubdomainDsl`, `ThreatEngine` |
| [2411.03307](https://arxiv.org/abs/2411.03307) | 2024 | *LLMs for Domain Generation Algorithm Detection* | DGA (incl. Word-Based) | Llama-3 8B ICL vs. SFT across 68 malware families | SFT: 94% accuracy, 4% FPR; outperforms attention-layer baselines on word DGAs | `DnsMath`, `ThreatEngine` |
| [2502.09549](https://arxiv.org/abs/2502.09549) | 2025 | *Registration, Detection, and Deregistration: Analyzing DNS Abuse for Phishing Attacks* | Domain Lifecycle | 39-month longitudinal study across registration→takedown | 690,502 phishing domains; 66.1% maliciously registered; favors `.top`/`.tk` | `ChainTools`, `ThreatEngine` |
| [2503.22406](https://arxiv.org/abs/2503.22406) | 2025 | *Training Large Language Models for Advanced Typosquatting Detection* | Typosquatting | Fine-tuned Phi-4 14B on char-level transforms & heuristics | ~98% accuracy detecting advanced typosquatting domain schemes | `SubdomainDsl`, `ThreatEngine` |
| [2511.20229](https://arxiv.org/abs/2511.20229) | 2025 | *Improving the Identification of Real-world Malware's DNS Covert Channels Using Locality Sensitive Hashing* | Covert Channel | LSH statistical similarity features on subdomains + Random Forest | Improves accuracy/FPR and classifies malware behavior (upload/download) | `DnsMath`, `FilterEngine`, `StatDetect` |
| [2512.01391](https://arxiv.org/abs/2512.01391) | 2025 | *INFERMAL: Inferential analysis of maliciously registered domains* | Domain Lifecycle | GLM regression over 73 registrar/TLD economic & policy variables | -$1 fee → +49% abuse; free host → +88%; API → +401%; verification → -63% | `ThreatEngine`, `ChainTools` |
| [2512.20423](https://arxiv.org/abs/2512.20423) | 2025 | *Evasion-Resilient Detection of DNS-over-HTTPS Data Exfiltration: A Practical Evaluation and Toolkit* | DoH Exfiltration | Containerized `DoHExfTlk` + DoHLyzer fork; RF/GB/LR vs. thresholds | Benchmarks chunking, encoding, padding & resolver-rotation evasions | `StatDetect`, `FilterEngine`, `ThreatEngine` |
| [2604.09849](https://arxiv.org/abs/2604.09849) | 2026 | *Improving DNS Exfiltration Detection via Transformer Pretraining* | Subdomain Exfiltration | In-domain MLM-pretrained char-level BERT, frozen ROC op-points | Significant gains in low-FPR left tail of ROC on national ISP 24-hr DNS log | `DnsMath`, `StatDetect` |

*(Count: **24 unique verified arXiv IDs** — 23 completely new papers plus `1811.08705`, which corrects the erroneous ID `1811.07985` in the prior survey.)*

---

## 2. Detailed Technical Notes per Paper

### 2.1 DNS Tunneling, Covert Channels & Data Exfiltration

#### [1004.4358](https://arxiv.org/abs/1004.4358) — *Detecting DNS Tunnels Using Character Frequency Analysis* (2010)
- **Authors:** Kenton Born, David M. Gustafson.
- **Problem:** Signature-free detection of encoded payloads hidden in DNS query/response domain names.
- **Algorithm / Features:** Extracts unigram, bigram, and trigram character frequencies across DNS labels. Exploits the empirical Zipf's-law decay of legitimate human-readable domain strings versus the flattened (more uniform) character distributions produced by base32/base64/hex tunneling encoders.
- **Dataset / Evaluation:** Background benign DNS traffic compared against multiple DNS tunneling tools (e.g., Ozyman, Iodine, Dns2tcp, DNScat). Qualitative anomaly separation rather than standardized accuracy/FPR benchmarks.
- **Limitations / False Positives:** Single-label frequency tests trigger false positives on legitimate CDN hashes, DKIM/SPF/TXT tokens, and ACME validation labels; vulnerable to low-entropy dictionary/English-mimicry encoding.

#### [1709.08395](https://arxiv.org/abs/1709.08395) — *Detection of Malicious and Low Throughput Data Exfiltration Over the DNS Protocol* (2017)
- **Authors:** Asaf Nadler, Avi Aminov, Asaf Shabtai *(extended version in Computers & Security 2019)*.
- **Problem:** Catching stealthy, "low and slow" data exfiltration malware over DNS that evades high-volume tunnel detectors.
- **Algorithm / Features:** Multi-stage streaming recursive-resolver pipeline: (1) per-domain long-term sliding-window aggregation; (2) feature extraction spanning character entropy, IP–hostname resource record type distribution, unique query volumes/ratios, average query lengths, and word-length heuristics; (3) supervised feature selection + one-class anomaly detection trained on legitimate baseline traffic; (4) rule-based post-filter to suppress benign high-entropy services.
- **Dataset / Evaluation:** Recursive DNS server logs (up to 47M requests/hour; >75,000 legitimate uses) injected with nearly 2,000 attacks from open-source tunneling tools and real-world *FrameworkPOS* malware. Achieved **≥99% tunneling recall** at **<0.01% FPR**.
- **Limitations / False Positives:** Requires stateful per-domain history over long windows (passive resolver vantage), not achievable from a single one-shot lookup. Legitimate cloud telemetry/AV reputation lookups over DNS (`*.av`, DNSBL) require explicit rule-filter allowlisting.

#### [1909.07099](https://arxiv.org/abs/1909.07099) — *Encrypted and Covert DNS Queries for Botnets: Challenges and Countermeasures* (2019)
- **Authors:** Constantinos Patsakis, Fran Casino, Vasilios Katos.
- **Problem:** Modern malware combining DGAs and covert C2 channels with encrypted DNS transports (DoH/DoT) blinds traditional plaintext DNS inspection.
- **Algorithm / Features:** Threat-landscape analysis mapping how encrypted/covert queries bypass middlebox lexical parsers, reviewing traffic-analysis features (packet size, inter-arrival timing, flow metadata) and resolver-level controls as countermeasures.
- **Dataset / Evaluation:** Conceptual/architectural security analysis (no single benchmark accuracy/FPR table reported in abstract).
- **Limitations / False Positives:** Traffic-analysis defenses over encrypted channels face higher false positives under multiplexed DoH connections where benign and malicious queries share a single TLS session.

#### [2207.06641](https://arxiv.org/abs/2207.06641) — *A DNS Tunnel Sliding Window Differential Detection Method Based on Normal Distribution Reasonable Range Filtering* (2022)
- **Authors:** Xin Ma, Shize Guo, Zhisong Pan, Bin Liu, Kaolin Jiang, Ming Chen, Shijiao Tang.
- **Problem:** Label-free detection of unknown/zero-day high-frequency DNS tunnels in live enterprise traffic.
- **Algorithm / Features:** Observes that legitimate DNS domain-name lengths and query frequencies approximately follow a normal distribution. Constructs a "reasonable range" fitting curve to remove outlier/burr points, then computes **differential changes across adjacent sliding windows** to spot sudden high-frequency anomalous bursts without pre-trained supervised models.
- **Dataset / Evaluation:** Real-world enterprise/unlabeled background DNS traffic and comparative test sets. Abstract reports high detection rates and low false positives without training labels (exact numeric percentages not present in abstract snippet).
- **Limitations / False Positives:** Assumes normality of benign traffic distributions; legitimate heavy-tailed bursts (e.g., software update storms, CDN cache-busting, health-check storms) and ultra-low-rate "low and slow" tunnels can violate assumptions or slip below window differentials.

#### [2307.02614](https://arxiv.org/abs/2307.02614) — *Information-Based Heavy Hitters for Real-Time DNS Data Exfiltration Detection and Prevention* (2023)
- **Authors:** Yarin Ozery, Asaf Nadler, Asaf Shabtai.
- **Problem:** Offline batch exfiltration detectors leak substantial data before alerting; naive per-domain tracking explodes memory at recursive-resolver scale.
- **Algorithm / Features:** Introduces **Information-Based Heavy Hitters (`ibHH`)**, a streaming probabilistic sketch that estimates cumulative *information content* (in bits/bytes, not raw query count) transmitted to each registered domain (e2LD) in **O(1) memory and O(1) per-query time**, deployable inline on recursive DNS servers.
- **Dataset / Evaluation:** Evaluated on real-world traffic datasets exceeding **250 billion DNS queries** (including the ZIZA dataset). Detects slow exfiltration rates down to **0.7 B/s** with **FPR < 0.004** and minimal resource overhead.
- **Limitations / False Positives:** Requires passive/recursive stream visibility across many queries over time. High-information benign DNS signaling (DNS-based telemetry, security product lookups, email DKIM/DMARC traffic) can become heavy hitters if not scored with novelty/deduplication discounts.

#### [2511.20229](https://arxiv.org/abs/2511.20229) — *Improving the Identification of Real-world Malware's DNS Covert Channels Using Locality Sensitive Hashing* (2025)
- **Authors:** Pascal Ruffing, Denis Petrov, Sebastian Zillien, Steffen Wendzel.
- **Problem:** High variability across real-world malware DNS covert channels makes family attribution and behavioral classification (upload vs. download) brittle.
- **Algorithm / Features:** Encodes sequences of DNS subdomains using **Locality Sensitive Hashing (LSH)** to derive statistical similarity features that remain stable under minor encoding mutations or unseen variants; pairs LSH features with a **Random Forest** classifier.
- **Dataset / Evaluation:** Real-world malware DNS covert-channel captures. Abstract reports improved accuracy, lower FPR, stronger generalization to modified/unseen variants, and sub-behavior identification (file upload vs. download) from subdomains alone (exact percentages omitted in abstract snippet).
- **Limitations / False Positives:** Sequence-level LSH requires collecting multiple subdomains per session/parent domain (passive or multi-query trace); single-query DNS checks cannot compute inter-subdomain similarity.

#### [2512.20423](https://arxiv.org/abs/2512.20423) — *Evasion-Resilient Detection of DNS-over-HTTPS Data Exfiltration: A Practical Evaluation and Toolkit* (2025)
- **Authors:** Adam Elaoumari *(Advisor: Dr. Darren Hurley-Smith)*.
- **Problem:** Quantifying how standard DoH exfiltration detectors degrade under deliberate attacker evasions (chunking, encoding, padding, resolver rotation).
- **Algorithm / Features:** Releases `DoHExfTlk`, an end-to-end containerized pipeline integrating traffic generation, capture, flow-feature extraction (fork of DoHLyzer), and side-by-side benchmarking of **Random Forest, Gradient Boosting, Logistic Regression**, and **threshold-based** baselines.
- **Dataset / Evaluation:** Public DoH datasets combined with simulated adversarial/evasive file-exfiltration captures across chunking, padding, encoding, and resolver-rotation regimes (exact per-classifier F1 numbers omitted in abstract snippet).
- **Limitations / False Positives:** Resolver rotation splits flows across multiple endpoints, degrading flow-duration and byte-count thresholds; padding inflates flow sizes toward benign distributions.

#### [2604.09849](https://arxiv.org/abs/2604.09849) — *Improving DNS Exfiltration Detection via Transformer Pretraining* (2026)
- **Authors:** Miloš Tomić, Aleksa Cvetanović, Predrag Tadić.
- **Problem:** Isolating the causal impact of in-domain pretraining on character-level Transformers for subdomain-level DNS exfiltration detection at operational **ultra-low FPR**.
- **Algorithm / Features:** Pretrains a character-level **BERT** encoder with in-domain Masked Language Modeling (MLM) over benign/domain strings, then evaluates under a strictly controlled pipeline freezing operating points on validation sets and transferring them to test sets across varying pretraining/label budgets.
- **Dataset / Evaluation:** Includes a **24-hour national ISP DNS request log**. Demonstrates significant detection gains in the **left tail (low-FPR regime) of the ROC curve** compared to randomly initialized baselines; extra pretraining steps help most when more labeled fine-tuning data is available.
- **Limitations / False Positives:** Requires GPU-class compute for inference/pretraining (unsuitable inside a zero-dependency C++17 CLI hot path); highlights that operational DNS evaluation must target left-tail ROC (low FPR), not headline accuracy.

---

### 2.2 Domain Generation Algorithms (DGAs) & Botnets

#### [1410.8747](https://arxiv.org/abs/1410.8747) — *CONDENSER: A Graph-Based Approach for Detecting Botnets* (2014)
- **Authors:** Pedro Camelo, João Moura, Ludwig Krippahl.
- **Problem:** Detecting diverse botnet topologies (DGA, fast-flux, double fast-flux) while avoiding confusion with legitimate CDNs.
- **Algorithm / Features:** Correlates multi-source telemetry (including DNS `NXDOMAIN` responses and C2 traffic feeds) into connected communication graphs and applies ML classification over graph topology features.
- **Dataset / Evaluation:** Multi-source DNS/network datasets (exact accuracy/FPR metrics omitted in abstract snippet).
- **Limitations / False Positives:** Requires passive/enterprise log aggregation across multiple hosts (`NXDOMAIN` waves, shared IPs); ineffective from isolated single-domain lookups.

#### [1811.08705](https://arxiv.org/abs/1811.08705) — *Inline Detection of Domain Generation Algorithms with Context-Sensitive Word Embeddings* (2018)
- **Authors:** Joewie J. Koh, Barton Rhodes *(corrects `1811.07985` in prior survey)*.
- **Problem:** Character-entropy and simple character-RNN detectors fail against **wordlist/dictionary-based DGAs** (e.g., *matsnu*, *suppobox*) that concatenate real dictionary words.
- **Algorithm / Features:** Feeds domains through pre-trained context-sensitive word embeddings paired with a lightweight fully-connected classifier, enabling inline classification with very few training samples.
- **Dataset / Evaluation:** Evaluated on wordlist DGA family *matsnu*: **89.5% detection rate at 1:1,000 (0.1%) FPR** with only 30 DGA training samples; **91.2% detection rate at 1:10,000 (0.01%) FPR** with 90 training samples.
- **Limitations / False Positives:** Dictionary/embedding models require an offline vocabulary/embedding matrix (not natively zero-dependency in tiny C++ binaries); legitimate compound brand/SaaS names (e.g., `cloudstoragehub.com`) resemble dictionary DGAs lexically.

#### [2410.21723](https://arxiv.org/abs/2410.21723) — *Fine-tuning Large Language Models for DGA and DNS Exfiltration Detection* (2024)
- **Authors:** Md Abu Sayed, Asif Rahman, Christopher Kiekintveld, Sebastian García.
- **Problem:** Generalizing DGA and DNS exfiltration detection to *unknown/novel* malware families where classical NLP and feature classifiers degrade.
- **Algorithm / Features:** Fine-tunes Meta's **Llama-3 8B** using **QLoRA** on domain strings and exfiltration payloads.
- **Dataset / Evaluation:** Combined corpus of **~2.5 million domains** (1.5M DGA across **59 malware families** + 1M benign from Alexa Top 1M, Bambenek Consulting, and 360 Lab) plus a DNS exfiltration dataset. Achieves **~98.6% accuracy** on known DGAs and **80%–99.5% accuracy** on unknown DGA families.
- **Limitations / False Positives:** Prohibitive latency/memory for inline C++17 DNS scanning; best used as an offline triage oracle or benchmark upper bound for lightweight lexical features.

#### [2411.03307](https://arxiv.org/abs/2411.03307) — *LLMs for Domain Generation Algorithm Detection* (2024)
- **Authors:** Reynier Leyva La O, Carlos A. Catania, Tatiana S. Parlanti.
- **Problem:** Benchmarking In-Context Learning (ICL) vs. Supervised Fine-Tuning (SFT) of LLMs against modern, hard-to-detect **word-based DGAs**.
- **Algorithm / Features:** Evaluates **Llama-3 8B** under ICL and SFT prompts, comparing against attention-layer baseline DGA detectors.
- **Dataset / Evaluation:** Custom dataset spanning **68 malware families** plus benign domains. **SFT achieved 94% accuracy at 4% FPR**, outperforming attention-layer baselines particularly on word-based DGAs.
- **Limitations / False Positives:** **4% FPR** is far too high for automated blocking on recursive resolvers (would block thousands of benign domains per hour); confirms that lexical DGA detectors remain **indicator/triage signals**, never unilateral block verdicts.

---

### 2.3 Fast-Flux Service Networks (FFSNs)

#### [1804.06316](https://arxiv.org/abs/1804.06316) — *Fast Flux Service Network Detection via Data Mining on Passive DNS Traffic* (2018)
- **Authors:** Pierangelo Lombardo, Salvatore Saeli, Federica Bisio, Davide Bernardi, Danilo Massa.
- **Problem:** Near-real-time detection of botnet-operated Fast Flux Service Networks (FFSNs) transparently from a single enterprise passive DNS sensor.
- **Algorithm / Features:** Platform `aramis` extracts two families of metrics: **static metrics** (TTL values, distinct IP count, distinct ASN count, distinct country count) and **history-based metrics** (temporal rate of change across DNS answers), combined via data mining and filtering.
- **Dataset / Evaluation:** Enterprise passive DNS traffic validated via active DNS probing. Mean fast-flux detection time **<2 minutes**; uncovered **>10,000 compromised bot host IPs** belonging to *Dark Cloud* and *SandiFlux* with very low FPR (exact FPR number omitted in abstract snippet).
- **Limitations / False Positives:** CDNs and GSLB services also return short TTLs and rotating IPs; differentiating CDN vs. FFSN requires ASN/country/hosting dispersion plus history-based churn—impossible from a single active lookup without temporal caching or multi-resolver sampling.

#### [2006.03566](https://arxiv.org/abs/2006.03566) — *PASSVM: A Highly Accurate Online Fast Flux Detection System* (2020)
- **Authors:** Basheer Al-Duwairi, Moath Jarrah, Ahmed Shatnawi.
- **Problem:** Eliminating the high latency of multi-hour passive DNS tracing for online fast-flux detection.
- **Algorithm / Features:** Combines three feature pillars: (1) **live DNS response message** features; (2) **Censys** host/service database attributes; (3) **IP geolocation** features. Evaluates MLP, RBF Network, and SVM classifiers.
- **Dataset / Evaluation:** SVM with RBF kernel achieved **99.557% accuracy** with **<18 ms detection latency** (dataset size omitted in abstract snippet).
- **Limitations / False Positives:** External Censys and GeoIP enrichment introduce third-party dependencies, API rate limits, and staleness—violating offline/air-gapped single-vantage constraints unless gated behind optional enrichment flags.

---

### 2.4 Squatting, IDN Homographs & Domain Lifecycle

#### [1603.02767](https://arxiv.org/abs/1603.02767) — *The Landscape of Domain Name Typosquatting: Techniques and Countermeasures* (2016)
- **Authors:** Jeffrey Spaulding, Shambhu Upadhyaya, Aziz Mohaisen.
- **Problem:** Comprehensive taxonomy of DNS typosquatting attacks, generation algorithms, monetization, and defense gaps.
- **Algorithm / Features:** Surveys typographical error models (**omission, insertion, substitution, transposition**, fat-finger adjacency) and evaluates defensive registration, filtering, and takedown mechanisms.
- **Dataset / Evaluation:** Reviews historical growth surpassing **294 million registered domains** (late 2015).
- **Limitations / False Positives:** Static blocklists and naive edit-distance rules flag benign short domains, abbreviations, and defensive brand registrations.

#### [1708.08519](https://arxiv.org/abs/1708.08519) — *Hiding in Plain Sight: A Longitudinal Study of Combosquatting Abuse* (2017)
- **Authors:** Panagiotis Kintis, Yizheng Chen et al.
- **Problem:** Measuring *combosquatting*—combining a popular trademark with extra words/tokens (e.g., `youtube-live[.]com`, `paypal-members[.]com`)—which evades edit-distance-1 typosquatting detectors.
- **Algorithm / Features:** Longitudinal active + passive DNS analysis characterizing lexical additions, lifetimes, and abuse categories (phishing, malware, affiliate fraud, APTs).
- **Dataset / Evaluation:** **>468 billion DNS records** spanning nearly **6 years**; found **2.7 million combosquatting domains** targeting 268 top US trademarks. Combosquatting is **100× more prevalent** than classic typosquatting; **~60% of abusive domains stayed live >1,000 days**; **50%** append ≤8 characters and **40%** append a single token.
- **Limitations / False Positives:** Many legitimate third-party integrations, fan sites, and authorized resellers contain brand tokens; trademark substring matching alone produces high false positives without hosting/CT/registrar corroboration.

#### [1909.07539](https://arxiv.org/abs/1909.07539) — *ShamFinder: An Automated Framework for Detecting IDN Homographs* (2019)
- **Authors:** Hiroaki Suzuki, Daiki Chiba, Yoshiro Yoneya, Tatsuya Mori, Shigeki Goto *(IMC 2019 preprint)*.
- **Problem:** Attackers register Internationalized Domain Names (IDNs) encoded via Punycode (`xn--...`) containing cross-script visual lookalikes (homoglyphs) to impersonate brands.
- **Algorithm / Features:** Automatically constructs a **homoglyph database** and couples it with active DNS probing to enumerate and identify registered IDN homographs.
- **Dataset / Evaluation:** Automated discovery across live DNS registrations (exact precision/recall numbers omitted in abstract snippet).
- **Limitations / False Positives:** Legitimate non-Latin TLDs and multilingual businesses use IDNs and Punycode legitimately; script-mixing (e.g., Cyrillic + Latin in the same label) is a far stronger anomaly indicator than `xn--` prefix presence alone.

#### [2009.08006](https://arxiv.org/abs/2009.08006) — *Improving Homograph Attack Classification* (2020)
- **Authors:** Tran Phuong Thao.
- **Problem:** Reducing classification error on visual homograph attacks beyond pure Unicode code-point lookup tables.
- **Algorithm / Features:** Combines **single-character Structural Similarity Index (SSIM)** visual features with **N-gram** lexical features inside ensemble learning classifiers.
- **Dataset / Evaluation:** Evaluated on homograph vs. benign domain pairs (exact F1/accuracy numbers omitted in abstract snippet).
- **Limitations / False Positives:** SSIM requires font rendering (heavy for CLI tools); font-dependent glyph similarity can vary across OS/browser renderers.

#### [2012.13604](https://arxiv.org/abs/2012.13604) — *DNS Typo-squatting Domain Detection: A Data Analytics & Machine Learning Based Approach* (2020)
- **Authors:** Abdallah Moubayed, MohammadNoor Injadat, Abdallah Shami, Hanan Lutfiyya.
- **Problem:** High false-positive volume when flagging potentially typosquatted domains in enterprise DNS logs.
- **Algorithm / Features:** Extracts **8 lightweight domain-name lexical features** (including domain length and unique character count), performs unsupervised K-means exploration on unlabeled data, and applies a **5-classifier majority-voting ensemble**.
- **Dataset / Evaluation:** Labeled and unlabeled DNS domain datasets. Majority-voting ensemble reduced flagged "potentially suspicious" false positives by **nearly 5×** while preserving accuracy, precision, and F-score.
- **Limitations / False Positives:** Purely lexical models cannot verify malicious intent (defensive brand registrations share identical lexical distances).

#### [2212.08879](https://arxiv.org/abs/2212.08879) — *Study on Domain Name System (DNS) Abuse: Technical Report* (2022)
- **Authors:** Jan Bayer, Yevheniya Nosyk, Olivier Hureau, Simon Fernandez, Ivett Paulovics, Andrzej Duda, Maciej Korczyński *(European Commission study)*.
- **Problem:** Lack of standardized definitions and measurement frameworks distinguishing **maliciously registered** domains from **compromised legitimate** domains.
- **Algorithm / Features:** Establishes formal DNS abuse taxonomy, registry/registrar concentration metrics, and lifecycle measurement methodology.
- **Dataset / Evaluation:** Global TLD/registrar ecosystem measurements (policy/technical report).
- **Limitations / False Positives:** Abuse concentration varies sharply across time, pricing promotions, and registrar takedown policy changes.

#### [2411.00352](https://arxiv.org/abs/2411.00352) — *Typosquatting 3.0: Characterizing Squatting in Blockchain Naming Systems* (2024)
- **Authors:** Muhammad Muzammil, Zhengyu Wu, Lalith Harisha, Brian Kondracki, Nick Nikiforakis.
- **Problem:** Extension of DNS typosquatting to decentralized Blockchain Naming Systems (BNS) where mistaken transfers are irreversible.
- **Algorithm / Features:** Cross-chain measurement of intra-BNS typosquatting, registration lag relative to victim name creation, and financial transaction tracing.
- **Dataset / Evaluation:** **4.9M BNS names** and **200M transactions** across ENS (Ethereum), Unstoppable Domains (Polygon), and ADAHandles (Cardano). Targets up to **37%** of top legitimate names; most squats registered within **100 days** of target; fraudulent transfers average **~$1,790** loss per tx.
- **Limitations / False Positives:** Separate namespace from ICANN DNS, though lexical squatting detection logic (`SubdomainDsl`, edit distance, homoglyphs) transfers directly.

#### [2502.09549](https://arxiv.org/abs/2502.09549) — *Registration, Detection, and Deregistration: Analyzing DNS Abuse for Phishing Attacks* (2025)
- **Authors:** Kyungchan Lim, Kiho Lee, Raffaele Sommese, Mattijs Jonker, Ricky K. P. Mok, K. C. Claffy, Doowon Kim.
- **Problem:** Understanding the complete phishing domain lifecycle from initial registration through blocklist detection to deregistration/takedown.
- **Algorithm / Features:** Longitudinal cross-referencing of phishing feeds, DNS/WHOIS/zone lifecycle records, and TLD choices.
- **Dataset / Evaluation:** **690,502 unique phishing domains** over **39 months**. **66.1%** were maliciously registered from the outset; attackers heavily favor low-cost/alternative TLDs such as `.top` and `.tk` over brand primary TLDs (`.com`, `.ru`).
- **Limitations / False Positives:** TLD risk priors (`.top`, `.tk`) carry legitimate-user false-positive risk if used as standalone block criteria; must act only as weak risk multipliers combined with age/CT/lexical evidence.

#### [2503.22406](https://arxiv.org/abs/2503.22406) — *Training Large Language Models for Advanced Typosquatting Detection* (2025)
- **Authors:** Jackson Welch.
- **Problem:** Catching sophisticated typosquatting schemes across proliferating TLDs that defeat fixed edit-distance rules.
- **Algorithm / Features:** Fine-tunes **Phi-4 (14B)** on character-level transformations and pattern-based typosquatting heuristics.
- **Dataset / Evaluation:** Abstract reports **~98% accuracy** detecting sophisticated typosquatting threats (dataset size omitted in abstract snippet).
- **Limitations / False Positives:** 14B-parameter inference is impractical inline; useful for offline corpus labeling and evaluating deterministic DSL/heuristic rules.

#### [2512.01391](https://arxiv.org/abs/2512.01391) — *INFERMAL: Inferential analysis of maliciously registered domains* (2025)
- **Authors:** Yevheniya Nosyk, Maciej Korczyński, Carlos Gañán, Sourena Maroofi, Jan Bayer, Zul Odgerel, Samaneh Tajalizadehkhoob, Andrzej Duda.
- **Problem:** Quantifying causal economic and operational drivers behind malicious domain registrations.
- **Algorithm / Features:** Generalized Linear Model (GLM) regression across **73 distinct registrar, TLD, hosting, and API variables** combining TLD registration records, benign domains, and phishing/malicious blocklists.
- **Dataset / Evaluation:** Large-scale multi-TLD measurement. Every **\$1 drop** in registration fee → **+49%** malicious registrations; **bundled free hosting** → **+88%** phishing; **direct registrar API access** → **+401%** abuse concentration; **strict verification/controls** → **-63%** abuse.
- **Limitations / False Positives:** Registrar-level priors are population statistics (ecological fallacy if applied to individual domains without corroborating evidence).

---

## 3. Actionable Algorithmic Improvements for WhiteDNS

Mapped directly to the existing WhiteDNS C++17 headers inspected in this session (preserving zero external ML runtime dependencies and strict `OBSERVATION != ANOMALY != FINDING != CONFIRMED` epistemic gating).

### 3.1 Epistemic & Telemetry-Mode Gating Matrix

| Telemetry Mode (`ThreatEngine.h`) | What Is Valid to Claim | What MUST Stay `INCONCLUSIVE` / `OBSERVATION` |
|---|---|---|
| **`active_single`** (single vantage / one-shot CLI query) | Lexical features (`DgaLexicalScore`, Zipf divergence, Punycode/mixed-script, edit distance, combosquat token suffix, TLD/TTL observation) | Tunneling volume, low-and-slow exfiltration, `ibHH` bit-rate, fast-flux IP churn, C2 periodicity, botnet confirmation |
| **`active_multi`** (≥3 resolvers + CT/CNAME probing) | Multi-resolver set disagreement, `/24` Jaccard, ASN/country dispersion snapshot, CT first-seen age proxy, dangling CNAME hint | Temporal fast-flux rate-of-change (needs repeat windows), sustained exfiltration rate, upload/download covert-channel attribution |
| **`passive`** (streaming resolver logs / time-series window) | `ibHH` information-rate heavy hitters, sliding-window normal-range differentials, per-domain unique-subdomain ratios, LSH inter-subdomain similarity, TTL+IP churn history (`aramis`), `NXDOMAIN` burst graphs | Confirmed malware family attribution without independent host/threat-intel corroboration |

### 3.2 Concrete Module Enhancements & Formulas

#### A. `DnsMath` ([DnsMath.h](file:///e:/WhiteDNS/include/whitedns/core/DnsMath.h))
Already provides `shannon_entropy`, `normalized_shannon_entropy`, `kl_divergence`, `jensen_shannon_divergence`, `bigram_perplexity`, `freq_bigram_score`, `chi_square_uniformity`, `robust_z_score`, `page_cusum`, `beacon_periodicity_score`, `score_dga_lexical`. Add four zero-dependency primitives:
1. **Zipf Character-Rank Divergence (`zipf_kl_divergence`)** — inspired by [1004.4358](https://arxiv.org/abs/1004.4358):
   Sort character counts of DNS LDH label $s$ in descending rank $r = 1 \dots k$ to form $P(r) = c_{(r)} / |s|$; compare via existing `kl_divergence(P, Q_{\text{Zipf}})` where:
   $$Q_{\text{Zipf}}(r) = \frac{r^{-s_0}}{\sum_{j=1}^{k} j^{-s_0}}, \qquad s_0 \approx 1.0$$
   Flat base32/hex payloads drive $D_{\text{KL}}(P \parallel Q_{\text{Zipf}})$ sharply upward vs. natural English labels.
2. **Damerau-Levenshtein Distance & Normalized Similarity (`damerau_levenshtein`)** — inspired by [1603.02767](https://arxiv.org/abs/1603.02767), [2012.13604](https://arxiv.org/abs/2012.13604), [2411.00352](https://arxiv.org/abs/2411.00352):
   Captures omission, insertion, substitution, **and** adjacent transposition in $O(|a||b|)$ time with normalized similarity $1 - d(a,b)/\max(|a|,|b|)$.
3. **Lightweight Char 3-gram MinHash / LSH Signature (`minhash_signature_64`)** — inspired by [2511.20229](https://arxiv.org/abs/2511.20229):
   Given a subdomain label $s$, hash all overlapping character 3-grams with $K=64$ independent splitmix64 salts $h_k$ and store $M_k(s) = \min_{g \in \text{3grams}(s)} h_k(g)$. Similarity between two queries $s_1, s_2$ under the same e2LD is estimated as:
   $$\hat{J}(s_1, s_2) = \frac{1}{K} \sum_{k=1}^{K} \mathbf{1}[M_k(s_1) = M_k(s_2)]$$
   Enables passive-stream clustering of mutated malware covert-channel subdomains in fixed 512 B/sample.
4. **Extended `DgaLexicalScore` Features** — inspired by [2012.13604](https://arxiv.org/abs/2012.13604), [1811.08705](https://arxiv.org/abs/1811.08705), [2411.03307](https://arxiv.org/abs/2411.03307):
   Add `unique_char_count`, `max_consonant_run`, `hyphen_count`, and `digit_transition_count`. Keep `lexical_indicator` explicitly annotated as *triage-only* (even LLM SFT reports 4% FPR in [2411.03307](https://arxiv.org/abs/2411.03307)).

#### B. `StatDetect` ([StatDetect.h](file:///e:/WhiteDNS/include/whitedns/core/StatDetect.h))
Already provides `sprt_llr`, `poisson_p`, `amp_ratio`, `c2_entropy`, `robust_z`, `cusum_max`, `beacon_score`, `dga_bigram_score`, `dga_perplexity`, `chi_square`, `single_vantage_inconclusive`. Add:
1. **`ibHH` Streaming Information Rate (`info_bits_per_sec`, `ibhh_heavy_hitter`)** — inspired by [2307.02614](https://arxiv.org/abs/2307.02614):
   For each unseen unique subdomain $u_i$ under registered domain $d$ observed over window $\Delta t$ (seconds), accumulate marginal Shannon information (in bytes):
   $$I(d) = \sum_{u_i \text{ unique}} \frac{|u_i| \cdot H(u_i)}{8}, \qquad R_{\text{exfil}}(d) = \frac{I(d)}{\Delta t}$$
   Flag `ANOMALY` (passive mode only!) if $R_{\text{exfil}}(d) \ge 0.7\text{ B/s}$ sustained after subtracting an allowlist/dedup discount. Gate `single_vantage_inconclusive = true` whenever query count $N < 10$ or $\Delta t \le 0$.
2. **Normal-Range Sliding-Window Differential (`window_length_diff`, `window_freq_diff`)** — inspired by [2207.06641](https://arxiv.org/abs/2207.06641):
   In adjacent windows $W_{t-1}, W_t$, trim outliers outside $[\mu - k\sigma, \mu + k\sigma]$ (or median ± $3 \cdot \text{MAD}$ for heavy-tailed robustness), then alert on positive jumps in `(mean_label_len, query_rate)` simultaneously.
3. **Low-Rate Unique-Subdomain & RR-Type Skew (`unique_q_ratio`, `non_ip_rr_ratio`)** — inspired by [1709.08395](https://arxiv.org/abs/1709.08395):
   $$\rho_{\text{uniq}}(d) = \frac{|\text{distinct QNAMEs}(d)|}{|\text{total queries}(d)|}, \qquad \rho_{\text{nonIP}}(d) = \frac{N_{\text{TXT}}+N_{\text{NULL}}+N_{\text{CNAME}}+N_{\text{MX}}}{N_{\text{total}}}$$
   Low-throughput tunnels often keep total $N$ low while driving $\rho_{\text{uniq}} \to 1.0$.

#### C. `FilterEngine` ([FilterEngine.h](file:///e:/WhiteDNS/include/whitedns/core/FilterEngine.h))
1. Add a **constant-memory Space-Saving / `ibHH` heavy-hitter table** (bounded by `peak_items` already tracked in `FilterReport`) ranking `FilterHit` entries by **cumulative unique entropy bytes** $I(d)$, not raw query count — directly implementing [2307.02614](https://arxiv.org/abs/2307.02614).
2. Add **normal-range burr filtering** ([2207.06641](https://arxiv.org/abs/2207.06641)) and an **allowlist rule-filter stage** ([1709.08395](https://arxiv.org/abs/1709.08395)) for known benign high-entropy namespaces (`_dmarc`, `_domainkey`, `_acme-challenge`, DNSBL zones) before emitting anomaly hits.
3. Track **LSH subdomain cluster counts** ([2511.20229](https://arxiv.org/abs/2511.20229)) per e2LD in passive stream mode to surface repeated encoded-command shapes without storing raw payload history.
4. For DoH/encrypted streams ([2512.20423](https://arxiv.org/abs/2512.20423), [1909.07099](https://arxiv.org/abs/1909.07099)), compute **cross-resolver fan-out count** (distinct DoH endpoints contacted in a short window) to catch resolver-rotation evasions.

#### D. `ThreatEngine` ([ThreatEngine.h](file:///e:/WhiteDNS/include/whitedns/core/ThreatEngine.h))
Existing helpers (`is_idn_punycode_risk`, `is_dangling_cloud_cname_hint`, `telemetry_mode`, `stage`) fit cleanly. Add catalog rules (with explicit `fp` notes and `telemetry_mode` tags):
1. **`combosquat_token_hint` (`active_single`, `OBSERVATION`/`ANOMALY`)** — [1708.08519](https://arxiv.org/abs/1708.08519): Checks whether e2LD contains a protected brand token plus 1 appended token or ≤8 extra chars (covers 40%–50% of measured combosquatting); requires explicit FP note for authorized partners/resellers.
2. **`idn_mixed_script_homoglyph` (`active_single`, `ANOMALY`)** — [1909.07539](https://arxiv.org/abs/1909.07539), [2009.08006](https://arxiv.org/abs/2009.08006): Upgrade `is_idn_punycode_risk` to decode Punycode (`xn--`) and distinguish **single-script legitimate IDNs** (downgrade to `OBSERVATION`) from **mixed-script confusable skeletons** (e.g., Cyrillic + Latin homoglyphs → `ANOMALY`).
3. **`fastflux_aramis_churn` (`passive`, `ANOMALY`)** — [1804.06316](https://arxiv.org/abs/1804.06316), [2006.03566](https://arxiv.org/abs/2006.03566): Computes static TTL + distinct IP/ASN/CC + temporal answer-set churn score:
   $$S_{\text{ff}}(d) = \mathbf{1}[\text{TTL} \le 300] \cdot \left(w_1 \frac{|IP_{\text{uniq}}|}{N} + w_2 \frac{|\text{ASN}_{\text{uniq}}|}{|\text{ASN}_{\text{base}}|} + w_3 \cdot \text{churn}_{\Delta t}\right)$$
   Single-vantage mode must return `INCONCLUSIVE` rather than accusing CDNs of fast-flux.
4. **`lifecycle_tld_age_risk` (`active_multi`, `OBSERVATION`)** — [2502.09549](https://arxiv.org/abs/2502.09549), [2512.01391](https://arxiv.org/abs/2512.01391), [2212.08879](https://arxiv.org/abs/2212.08879): Emits a *weak* risk multiplier (never a block verdict!) when newly observed age (via CT `notBefore`) coincides with high-abuse low-cost TLD priors (e.g., `.top`, `.tk`) or abuse-prone registration metadata.

#### E. `SubdomainDsl` ([SubdomainDsl.h](file:///e:/WhiteDNS/include/whitedns/SubdomainDsl.h))
1. Add **deterministic typosquatting/combosquatting defensive generators** inspired by [1603.02767](https://arxiv.org/abs/1603.02767), [1708.08519](https://arxiv.org/abs/1708.08519), [2411.00352](https://arxiv.org/abs/2411.00352), [2503.22406](https://arxiv.org/abs/2503.22406):
   - `generate_typosquats(brand, cap)` — omission, insertion, substitution, transposition (edit distance 1).
   - `generate_combosquats(brand, token_set, cap)` — `brand-token`, `token-brand`, `brandtoken` (matching the ≤8 char / 1-token empirical distribution of [1708.08519](https://arxiv.org/abs/1708.08519)).
   - `generate_homoglyphs(label, cap)` — bounded confusable substitution matrix emitting valid Punycode (`xn--`) candidates per [1909.07539](https://arxiv.org/abs/1909.07539) for authorized defensive brand monitoring and unit-testing `is_idn_punycode_risk`.

#### F. `ChainTools` ([ChainTools.h](file:///e:/WhiteDNS/include/whitedns/core/ChainTools.h))
1. **CT Age & Domain Lifecycle Correlation (`print_ct`)** — inspired by [2502.09549](https://arxiv.org/abs/2502.09549), [1708.08519](https://arxiv.org/abs/1708.08519), [2212.08879](https://arxiv.org/abs/2212.08879): Report earliest CT certificate `not_before` timestamp, certificate issuance burst count, and brand-token overlap as a **newly-observed-domain proxy** (explicitly noting CT first-seen ≠ WHOIS creation date).
2. **CNAME Chain TTL & Flux Diagnostics (`print_cname_chain`)** — inspired by [1804.06316](https://arxiv.org/abs/1804.06316), [2006.03566](https://arxiv.org/abs/2006.03566): Print per-hop minimum TTL, distinct leaf IP count, and `/24` diversity across the chain; emit a low-TTL note for CDN vs. fast-flux triage without inferring maliciousness from a single snapshot.

---

## Knowledge Graph Edges

- [arxiv:1004.4358] --PROPOSES--> [target:ZipfCharFreqAnalysis] | unigram/bigram/trigram character-frequency divergence from Zipf's law
- [arxiv:1004.4358] --DETECTS--> [target:DnsTunneling] | flat encoded payload character distributions in DNS labels
- [arxiv:1004.4358] --TARGETS_MODULE--> [target:DnsMath] | add zipf_kl_divergence over LDH label ranks
- [arxiv:1410.8747] --PROPOSES--> [target:CondenserGraphBotnet] | multi-source DNS/C2 communication graph correlation
- [arxiv:1410.8747] --DETECTS--> [target:FastFluxAndDgaBotnets] | separates centralized/P2P/fast-flux botnets from CDNs
- [arxiv:1410.8747] --TARGETS_MODULE--> [target:ThreatEngine] | graph-based botnet evidence gating for passive mode
- [arxiv:1603.02767] --PROPOSES--> [target:TyposquattingTaxonomy] | formalizes omission/insertion/substitution/transposition techniques
- [arxiv:1603.02767] --TARGETS_MODULE--> [target:SubdomainDsl] | deterministic edit-distance-1 defensive variant generator
- [arxiv:1708.08519] --USES_DATA--> [target:PassiveActiveDns468B] | 468B DNS records across 6 years measuring 2.7M combosquatting domains
- [arxiv:1708.08519] --DETECTS--> [target:Combosquatting] | trademark+token registrations 100x more prevalent than typosquatting
- [arxiv:1708.08519] --TARGETS_MODULE--> [target:SubdomainDsl] | combosquat token-append patterns (50% <=8 chars, 40% single token)
- [arxiv:1708.08519] --TARGETS_MODULE--> [target:ThreatEngine] | combosquat_token_hint rule with reseller FP note
- [arxiv:1709.08395] --PROPOSES--> [target:LowThroughputExfilDetector] | per-domain sliding window + one-class anomaly + rule filter
- [arxiv:1709.08395] --DETECTS--> [target:LowAndSlowDnsExfiltration] | >=99% recall at <0.01% FPR up to 47M req/hr including FrameworkPOS
- [arxiv:1709.08395] --TARGETS_MODULE--> [target:StatDetect] | unique_q_ratio and non_ip_rr_ratio passive telemetry features
- [arxiv:1709.08395] --TARGETS_MODULE--> [target:FilterEngine] | allowlist rule-filter stage suppressing benign high-entropy tokens
- [arxiv:1804.06316] --PROPOSES--> [target:AramisFastFlux] | static (TTL/IP/ASN/CC) + history-based passive DNS metrics
- [arxiv:1804.06316] --DETECTS--> [target:FastFluxServiceNetworks] | <2 min mean detection; >10,000 Dark Cloud and SandiFlux bot IPs
- [arxiv:1804.06316] --TARGETS_MODULE--> [target:ThreatEngine] | fastflux_aramis_churn gated strictly to passive telemetry
- [arxiv:1811.08705] --PROPOSES--> [target:ContextWordEmbeddingDga] | inline pre-trained word embeddings + FC classifier (corrects 1811.07985)
- [arxiv:1811.08705] --DETECTS--> [target:DictionaryDga] | matsnu 89.5% DR @ 0.1% FPR (30 samples), 91.2% @ 0.01% FPR (90 samples)
- [arxiv:1811.08705] --COMPLEMENTS--> [target:EntropyDgaRuleV1] | closes blind spot where pure Shannon entropy misses wordlist DGAs
- [arxiv:1909.07099] --DETECTS--> [target:EncryptedCovertDnsBotnets] | analyzes DGA and C2 visibility loss over encrypted DNS
- [arxiv:1909.07099] --TARGETS_MODULE--> [target:StatDetect] | separates lexical plaintext detection from encrypted traffic-analysis limits
- [arxiv:1909.07539] --PROPOSES--> [target:ShamFinder] | automated homoglyph database + active DNS homograph probing
- [arxiv:1909.07539] --DETECTS--> [target:IdnHomographAttacks] | Punycode/Unicode cross-script visual brand lookalikes
- [arxiv:1909.07539] --TARGETS_MODULE--> [target:ThreatEngine] | upgrade is_idn_punycode_risk to mixed-script confusable check
- [arxiv:2006.03566] --PROPOSES--> [target:PassvmOnlineFastFlux] | online SVM (RBF) using DNS response + Censys + GeoIP
- [arxiv:2006.03566] --DETECTS--> [target:FastFluxServiceNetworks] | 99.557% accuracy at <18 ms online detection latency
- [arxiv:2006.03566] --TARGETS_MODULE--> [target:ChainTools] | optional enrichment-gated fast-flux snapshot diagnostics
- [arxiv:2009.08006] --PROPOSES--> [target:SsimNgramHomographEnsemble] | single-char SSIM + n-gram features in ensemble classifier
- [arxiv:2009.08006] --DETECTS--> [target:IdnHomographAttacks] | combines visual similarity with lexical n-gram signals
- [arxiv:2009.08006] --COMPLEMENTS--> [target:ShamFinder] | improves classification beyond static homoglyph lookup tables
- [arxiv:2012.13604] --PROPOSES--> [target:TyposquatEnsemble8Feat] | 8 lexical features + K-means + 5-model majority-vote ensemble
- [arxiv:2012.13604] --MITIGATES--> [target:TyposquatFalsePositives] | cuts flagged suspicious FP volume by nearly 5x
- [arxiv:2012.13604] --TARGETS_MODULE--> [target:DnsMath] | add unique_char_count and length/transition lexical features
- [arxiv:2207.06641] --PROPOSES--> [target:NormalRangeSlidingWindow] | normal-distribution range curve + adjacent window differential
- [arxiv:2207.06641] --DETECTS--> [target:ZeroDayDnsTunneling] | label-free detection of unknown high-frequency DNS tunnels
- [arxiv:2207.06641] --TARGETS_MODULE--> [target:FilterEngine] | outlier burr filtering and sliding-window jump tracking
- [arxiv:2212.08879] --PROPOSES--> [target:DnsAbuseTaxonomy] | formalizes maliciously registered vs compromised domain classes
- [arxiv:2212.08879] --TARGETS_MODULE--> [target:ThreatEngine] | standardize domain-abuse provenance and FP documentation
- [arxiv:2307.02614] --PROPOSES--> [target:InfoBasedHeavyHitters] | O(1)-memory streaming sketch estimating info bytes per e2LD
- [arxiv:2307.02614] --USES_DATA--> [target:ZizaAnd250BDnsQueries] | evaluated on >250B real-world DNS queries
- [arxiv:2307.02614] --DETECTS--> [target:RealTimeDnsExfiltration] | catches 0.7 B/s exfiltration at <0.004 FPR inline on resolvers
- [arxiv:2307.02614] --TARGETS_MODULE--> [target:FilterEngine] | rank heavy-hitters by cumulative unique entropy bytes I(d)
- [arxiv:2410.21723] --PROPOSES--> [target:QloraLlama3DgaExfil] | QLoRA fine-tuned Llama-3 8B for DGA and DNS exfiltration
- [arxiv:2410.21723] --USES_DATA--> [target:Combined2Point5MDomains] | 1.5M DGA (59 families) + 1M benign (Alexa/Bambenek/360 Lab)
- [arxiv:2410.21723] --DETECTS--> [target:UnknownDgaFamilies] | ~98.6% known DGA and 80%-99.5% unknown DGA accuracy
- [arxiv:2411.00352] --USES_DATA--> [target:Bns4Point9MNames200MTxs] | ENS, Unstoppable Domains, and ADAHandles longitudinal corpus
- [arxiv:2411.00352] --DETECTS--> [target:BlockchainNameSquatting] | targets 37% of top names; ~$1,790 avg loss per mistaken tx
- [arxiv:2411.00352] --COMPLEMENTS--> [target:TyposquattingTaxonomy] | transfers lexical squatting defenses to alt-DNS namespaces
- [arxiv:2411.03307] --PROPOSES--> [target:SftLlama3WordDga] | SFT vs ICL Llama-3 8B across 68 malware families
- [arxiv:2411.03307] --DETECTS--> [target:WordBasedDga] | 94% accuracy at 4% FPR outperforming attention-layer baselines
- [arxiv:2411.03307] --MITIGATES--> [target:OverblockingRisk] | demonstrates 4% FPR requires lexical-indicator-only gating
- [arxiv:2502.09549] --USES_DATA--> [target:Phishing690K39Months] | 690,502 unique phishing domains over 39 months
- [arxiv:2502.09549] --DETECTS--> [target:MaliciouslyRegisteredPhishing] | 66.1% maliciously registered; favors low-cost TLDs (.top, .tk)
- [arxiv:2502.09549] --TARGETS_MODULE--> [target:ChainTools] | CT earliest not_before age correlation as NRD lifecycle proxy
- [arxiv:2503.22406] --PROPOSES--> [target:Phi4TyposquattingDetector] | fine-tuned Phi-4 14B on char-level transforms (~98% accuracy)
- [arxiv:2503.22406] --COMPLEMENTS--> [target:SubdomainDsl] | offline benchmark oracle for deterministic typo heuristic rules
- [arxiv:2511.20229] --PROPOSES--> [target:LshSubdomainCovertDetector] | LSH similarity features + Random Forest on DNS subdomains
- [arxiv:2511.20229] --DETECTS--> [target:MalwareDnsCovertChannels] | classifies unseen variants and upload/download behaviors
- [arxiv:2511.20229] --TARGETS_MODULE--> [target:DnsMath] | add 64-hash char 3-gram MinHash signature primitive
- [arxiv:2512.01391] --PROPOSES--> [target:InfermalGlmModel] | 73-variable GLM quantifying registrar/pricing abuse drivers
- [arxiv:2512.01391] --DETECTS--> [target:AbuseProneRegistrations] | -$1 fee +49%, free host +88%, API +401%, verification -63%
- [arxiv:2512.01391] --TARGETS_MODULE--> [target:ThreatEngine] | lifecycle_tld_age_risk as weak non-blocking risk multiplier
- [arxiv:2512.20423] --PROPOSES--> [target:DoHExfTlk] | reproducible containerized DoH exfiltration & evasion toolkit
- [arxiv:2512.20423] --DETECTS--> [target:EvasiveDohExfiltration] | evaluates RF/GB/LR vs thresholds under chunking/padding/rotation
- [arxiv:2512.20423] --TARGETS_MODULE--> [target:FilterEngine] | track cross-resolver fan-out for resolver-rotation evasions
- [arxiv:2604.09849] --PROPOSES--> [target:MlmCharBertDnsExfil] | in-domain MLM-pretrained char-level BERT with frozen ROC op-points
- [arxiv:2604.09849] --USES_DATA--> [target:NationalIsp24HrDnsLog] | 24-hour national ISP DNS query stream
- [arxiv:2604.09849] --DETECTS--> [target:LowFprSubdomainExfiltration] | improves left-tail (low-FPR) ROC detection over random init
- [arxiv:2604.09849] --MITIGATES--> [target:HeadlineAccuracyBias] | prioritizes operational left-tail FPR over raw accuracy
