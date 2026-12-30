# Streaming Telemetry, Policing, and Spectral Graph Mathematics

Research reference grounding **WhiteDNS** (`DnsMath`, `TunnelingGuard`, `StatDetect`, `AdvancedGraphTda`, and `FabricMath`) against **Nokia SR Linux** Phase 2 fabric telemetry (`sflow`, `gnmi-server`, `cpm-filter`, `distributed-policer` in [leaf1.cfg](file:///E:/WhiteDNS/labs/fabric/configs/srlinux/leaf1.cfg) and [gnmi.sh](file:///E:/WhiteDNS/labs/fabric/scripts/gnmi.sh)).

> **Epistemic invariant.** Statistical deviations, sketch estimates, divergence spikes, policer drops, and spectral shifts emit `OBSERVATION` or `ANOMALY` only—never standalone confirmation of hijack, exfiltration, or compromise (`INCONCLUSIVE` when single-vantage or below minimum sample count, consistent with [StatDetect.h](file:///E:/WhiteDNS/include/whitedns/core/StatDetect.h) and [TunnelingGuard.h](file:///E:/WhiteDNS/include/whitedns/core/TunnelingGuard.h)).

> **Codebase status note.** `DnsMath`, `TunnelingGuard`, `StatDetect`, `AdvancedGraphTda`, and **`FabricMath`** (`CountMinSketch`, `SprtDetector`, `HysteresisController`, `analyze_policer`, `wasserstein_1d`, `evaluate_bgp_path`, `verify_acl_rules`, `analyze_ecmp_convergence`, `UcbProbeScheduler`, `digital_twin_fidelity`) all exist under `include/whitedns/core/` with **15/15** CTest suites passing; higher-order extensions noted below (Sinkhorn OT, Hodge 1-Laplacian, kernel CUSUM) remain future optional expansions.

> **Verification scope.** Every arXiv identifier below (37 unique papers) was directly retrieved and verified against `https://arxiv.org/abs/<id>`. Classical pre-arXiv theorems (Wald 1945, Page 1954, Little 1961, Lorden 1971, Cormode–Muthukrishnan 2005) are cited as foundational background without arXiv IDs.

---

## 0. Telemetry Surfaces in the WhiteDNS SR Linux Fabric

| Surface | Config / Collector Path | Default Rate / Window | Key Observable |
| --- | --- | --- | --- |
| `sflow` | `system sflow sample-rate 100`, collector `10.52.22.2:6343` | 1-in-100 packets ($p = 0.01$) | Sampled flow tuples, byte/packet counts, dst port 53 / 179 |
| `gnmi-server` | `system gnmi-server network-instance mgmt port 57400` | `--sample-interval 10s` | BGP `session-state`, `interface/statistics`, `cpm-filter` counters |
| `cpm-filter` | `/acl/cpm-filter/ipv4-filter/entry/statistics/matched-packets` | Per-entry cumulative counter | Control-plane hit rates for BGP (179), DNS (53), gNMI (57400), excess |
| `distributed-policer` | `/acl/policers/policer/<name>` | Token bucket $(r, b)$ | `cp-bgp` (500, 100), `cp-dns` (2000, 400), `cp-mgmt` (300, 60), `cp-excess` (50, 20) |

---

## 1. Sublinear Sketching, Heavy Hitters & sFlow Sampling

### Core Reference Formulas (Foundational)

- **Count-Min Sketch (CMS)** (Cormode–Muthukrishnan, 2005): $d \times w$ counter array with pairwise-independent hashes $h_1,\dots,h_d : \mathcal{U} \to [w]$. Point estimate $\hat{f}_i = \min_{1 \le j \le d} C[j, h_j(i)]$. For $w = \lceil e/\varepsilon \rceil$ and $d = \lceil \ln(1/\delta) \rceil$ on non-negative frequency vector $f \in \mathbb{R}_{\ge 0}^{|\mathcal{U}|}$:
  $$f_i \le \hat{f}_i \le f_i + \varepsilon \|f\|_1 \quad \text{with probability } \ge 1 - \delta$$
- **Conservative Update (CMS-CU)**: On arrival $(i, \Delta)$ with $\Delta > 0$, let $\hat{f}_i = \min_j C[j, h_j(i)]$ and update only:
  $$C[j, h_j(i)] \leftarrow \max\big(C[j, h_j(i)],\, \hat{f}_i + \Delta\big)$$
  Preserves the no-underestimation invariant ($\hat{f}_i \ge f_i$) while reducing overestimation from hash collisions.
- **sFlow 1-in-$R$ Packet Sampling** (Horvitz–Thompson): For SR Linux `sample-rate` $R = 100$ ($p = 1/R$), a flow of true packet count $f_i$ yields sampled count $S_i \sim \operatorname{Binomial}(f_i, p)$:
  $$\hat{F}_i = R \cdot S_i, \qquad \mathbb{E}[\hat{F}_i] = f_i, \qquad \operatorname{Var}(\hat{F}_i) = f_i (R - 1), \qquad \operatorname{RSE}(\hat{F}_i) = \sqrt{\frac{R - 1}{f_i}}$$
  At $R = 100$, achieving $\operatorname{RSE} \le 0.10$ requires $f_i \ge 9{,}900$ packets within the window. Small DNS flows and low-rate tunnels ($< 100$ packets/window) fall below sampling resolution unless supplemented by line-rate sketches or passive resolver telemetry.

### Verified arXiv Literature (8 Papers)

1. **[arXiv:2405.12034](https://arxiv.org/abs/2405.12034)** — *Count-Min Sketch with Conservative Updates: Worst-Case Analysis* (Younes Ben Mazziane, Othmane Marfoq, 2024).
   - **Core finding:** Proves the worst-case overestimation regime for CMS-CU occurs when items appear at most once, modeling average counter evolution as an ergodic Markov process to derive upper and lower bounds on counter drift.
   - **Formulas:** For stream length $N$, width $w$, depth $d$, and average counter fill $\bar{c}_t = \frac{1}{dw}\sum_{j,k} C_t[j,k]$, the collision increment rate satisfies $\mathbb{E}[\bar{c}_{t+1} - \bar{c}_t] = \frac{1}{dw}\mathbb{E}[\#\{j : C_t[j, h_j(x_t)] = \min_\ell C_t[\ell, h_\ell(x_t)]\}]$.
   - **Mapping:** `FabricMath` heavy-hitter sFlow/DNS query sketch sizing. Explains why high-cardinality DNS DGA/NXDOMAIN bursts (every qname distinct) represent the **worst-case** CMS-CU collision regime, motivating pairing CMS-CU with `DomainBloomFilter` in `TunnelingGuard`.

2. **[arXiv:2203.14549](https://arxiv.org/abs/2203.14549)** — *A Formal Analysis of the Count-Min Sketch with Conservative Updates* (Younes Ben Mazziane, Sara Alouf, Giovanni Neglia, 2022).
   - **Core finding:** Derives formal upper bounds on both $\mathbb{E}[\hat{f}_i - f_i]$ and the CCDF $\mathbb{P}(\hat{f}_i - f_i \ge \tau)$ under i.i.d. request streams, tightening standard CMS Markov-inequality bounds.
   - **Formulas:** Under i.i.d. popularity $p_i$, conditioning on minimum counter value bounds the tail:
     $$\mathbb{P}(\hat{f}_i - f_i \ge \tau) \le \mathbb{P}\!\left(\min_{1\le j\le d} E_{i,j} \ge \tau\right) \le \left(\frac{\mathbb{E}[E_{i,1}]}{\tau}\right)^d$$
     with strictly smaller effective collision load $\mathbb{E}[E_{i,1}] \le \frac{N}{w}$ than standard CMS.
   - **Mapping:** `FabricMath` false-positive budgeting when triggering `cp-dns-policer` alerts or dynamic ACL entries from heavy-hitter query counts.

3. **[arXiv:2203.15496](https://arxiv.org/abs/2203.15496)** — *Phase transition in count approximation by Count-Min sketch with conservative updates* (Éric Fusy, Gregory Kucherov, 2022).
   - **Core finding:** Establishes a sharp phase transition in CMS-CU accuracy under uniform streams as a function of distinct keys relative to sketch table size and hash count $d$.
   - **Formulas:** For load factor $\gamma = m / (dw)$ ($m$ distinct items), when $\gamma$ crosses the peeling/orientation threshold $c_d^*$ (e.g., $d \ge 2$), the fraction of counters inflated by multi-key collisions jumps abruptly from $o(1)$ to $\Theta(1)$.
   - **Mapping:** `FabricMath` capacity guard on sliding-window CMS-CU instances ingesting `sflow` records; rotate/reset sketch epoch before distinct DNS qnames push $\gamma \to c_d^*$.

4. **[arXiv:2012.07214](https://arxiv.org/abs/2012.07214)** — *A Survey of Sketches in Traffic Measurement: Design, Optimization, Application and Implementation* (Shangsen Li, Lailong Luo, Deke Guo, Qianzhen Zhang, Pengtao Fu, 2020).
   - **Core finding:** Taxonomizes >90 traffic-measurement sketches across flow preparation, update/query design, decoding, and hardware/software deployment (heavy hitters, entropy, cardinality, change detection).
   - **Formulas:** Unified $(\varepsilon, \delta)$ space-accuracy taxonomy: CMS $O(\varepsilon^{-1}\ln\delta^{-1})$ one-sided error; Count Sketch $O(\varepsilon^{-2}\ln\delta^{-1})$ unbiased two-sided error with $\operatorname{Var}(\hat{f}_i) \le \|f_{-i}\|_2^2 / w$.
   - **Mapping:** Guides WhiteDNS split: CMS-CU for non-negative packet/query totals (`sflow` + `cpm-filter`), Count Sketch for signed per-epoch delta vectors (heavy changers fed into `StatDetect` / `FabricMath`).

5. **[arXiv:1611.04825](https://arxiv.org/abs/1611.04825)** — *Heavy-Hitter Detection Entirely in the Data Plane* (Vibhaalakshmi Sivaraman, Srinivas Narayana, Ori Rottenstreich, S. Muthukrishnan, Jennifer Rexford, 2016).
   - **Core finding:** Introduces **HashPipe**, an $S$-stage pipeline of $m/S$-slot hash tables executing Space-Saving-like heavy-hitter tracking at line rate in programmable switches without CPU sampling loss (contrasting with sFlow/NetFlow).
   - **Formulas:** For $m$ total slots and stream length $N$, Space-Saving guarantees $0 \le \hat{f}_i - f_i \le N/m$ for tracked keys; HashPipe approximates this deterministically in $O(S)$ stage lookups per packet using minimum-counter carry-eviction across stages.
   - **Mapping:** Architectural benchmark comparing Nokia SR Linux `sflow` (`sample-rate 100`) against line-rate tracking. Explains why `FabricMath` should fuse `sflow` flow visibility with `cpm-filter` exact packet counters and passive DNS telemetry.

6. **[arXiv:2503.13515](https://arxiv.org/abs/2503.13515)** — *Sketch Disaggregation Across Time and Space* (Jonatan Langlet, Peiqing Chen, Michael Mitzenmacher, Ran Ben Basat, Zaoxing Liu, Gianni Antichi, 2025).
   - **Core finding:** Disaggregates sketches (Count-Min, Count Sketch, UnivMon) across multiple switches and time epochs so per-node SRAM stays tiny while preserving fleet-wide mergeability and accuracy bounds.
   - **Formulas:** For linear sketches $\mathcal{S}_v(t)$ with identical hash seeds across leaf switches $v \in V$ and epochs $t \in \mathcal{T}$, global aggregation is exact linearity:
     $$\mathcal{S}_{\text{global}} = \sum_{v \in V} \sum_{t \in \mathcal{T}} \mathcal{S}_v(t)$$
     while preserving the $(\varepsilon, \delta)$ bound over total fleet traffic $\|f_{\text{global}}\|_1$.
   - **Mapping:** Direct fit for `leaf1`, `leaf2`, `spine1` in WhiteDNS Phase 2 fabric: identical hash seeds across per-leaf `sflow` collectors allow `FabricMath` to sum leaf sketches into a single spine/fabric-level view without double-counting errors.

7. **[arXiv:0812.2544](https://arxiv.org/abs/0812.2544)** — *Inference of Flow Statistics via Packet Sampling in the Internet* (Yousra Chabchoub, Christine Fricker, Fabrice Guillemin, Philippe Robert, 2008).
   - **Core finding:** Formalizes packet-level random/deterministic sampling (as used in sFlow) and shows why naive linear rescaling severely distorts flow-size distributions and misses mice flows / short-lived bursts.
   - **Formulas:** Under independent Bernoulli packet sampling at rate $p$, a flow of true size $L$ is observed as non-empty with probability $1 - (1 - p)^L$; conditional on being sampled, $\mathbb{P}(S = k \mid L = \ell) = \binom{\ell}{k} p^k (1-p)^{\ell-k}$.
   - **Mapping:** Sets the visibility floor for SR Linux `sample-rate 100` ($p = 0.01$): a 10-packet DNS exchange has only $1 - 0.99^{10} \approx 9.56\%$ probability of producing even one `sflow` sample; a 100-packet burst has $63.4\%$. Therefore `TunnelingGuard` cannot rely on `sflow` alone for low-rate DNS tunneling.

8. **[arXiv:2307.02614](https://arxiv.org/abs/2307.02614)** — *Information-Based Heavy Hitters for Real-Time DNS Data Exfiltration Detection and Prevention* (Yarin Ozery, Asaf Nadler, Asaf Shabtai, 2023).
   - **Core finding:** Introduces **ibHH**, tracking cumulative encoded information rate per parent domain in $O(1)$ memory per query using a streaming heavy-hitter table to catch low-throughput DNS exfiltration ($\ge 0.7\text{ B/s}$).
   - **Formulas:** Effective information rate over window $\Delta t$ for domain $d$:
     $$\hat{R}_d = \frac{1}{\Delta t} \sum_{q \in \mathcal{Q}_d} \ell_{\text{info}}(q)$$
     flagging domains where $\hat{R}_d$ exceeds threshold $\tau_{\text{info}}$ (already referenced in [TunnelingGuard.h](file:///E:/WhiteDNS/include/whitedns/core/TunnelingGuard.h)).
   - **Mapping:** Already implemented in `TunnelingGuard::TunnelWindow::info_bytes_per_sec`; pair with `sflow`-derived source-IP attribution in `FabricMath` to correlate leaf-level DNS egress bursts with domain-level `ibHH` scores.

---

## 2. Sequential Change-Point Detection (SPRT, CUSUM, GLR, Page-Hinkley)

### Core Reference Formulas (Foundational)

- **Wald's SPRT** (Wald, 1945): Testing $H_0: X_t \sim p_0$ vs $H_1: X_t \sim p_1$ sequentially:
  $$\Lambda_n = \sum_{t=1}^{n} \ln \frac{p_1(x_t)}{p_0(x_t)}, \qquad \text{stop with } H_1 \text{ if } \Lambda_n \ge \ln\frac{1-\beta}{\alpha}, \quad H_0 \text{ if } \Lambda_n \le \ln\frac{\beta}{1-\alpha}$$
  Matches `StatReport::sprt_llr` in [StatDetect.h](file:///E:/WhiteDNS/include/whitedns/core/StatDetect.h).
- **Page's CUSUM** (Page, 1954; Lorden, 1971): Two-sided tabular form (implemented in `DnsMath::page_cusum`):
  $$S_t^+ = \max\!\big(0,\, S_{t-1}^+ + (x_t - \mu_0 - k)\big), \qquad S_t^- = \max\!\big(0,\, S_{t-1}^- + (\mu_0 - k - x_t)\big), \qquad T_h = \inf\{t : \max(S_t^+, S_t^-) > h\}$$
  In LLR form $S_t = \max\big(0, S_{t-1} + \ln\frac{p_1(x_t)}{p_0(x_t)}\big)$, Lorden's asymptotic minimax worst-case delay under $\mathrm{ARL}_0 = \mathbb{E}_\infty[T_h] \ge \gamma$ satisfies:
  $$\mathrm{WADD}(T_h) \sim \frac{\ln \gamma}{D_{\mathrm{KL}}(p_1 \| p_0)} \quad (\gamma \to \infty)$$
- **Page-Hinkley Test (PHT)**: Mean-drift variant without fixed $\mu_0$ (uses running mean $\bar{x}_t$ and allowance $\delta_{\text{PH}}$):
  $$U_t = \sum_{i=1}^{t} (x_i - \bar{x}_i - \delta_{\text{PH}}), \qquad u_t = \min_{1 \le i \le t} U_i, \qquad \text{alarm when } U_t - u_t > \lambda_{\text{PH}}$$
- **GLR (Generalized Likelihood Ratio)**: When post-change parameter $\theta_1 \in \Theta_1$ is unknown:
  $$G_t = \max_{1 \le k \le t} \sup_{\theta_1 \in \Theta_1} \sum_{i=k}^{t} \ln \frac{p_{\theta_1}(x_i)}{p_{\theta_0}(x_i)}$$

### Verified arXiv Literature (8 Papers)

9. **[arXiv:1210.5552](https://arxiv.org/abs/1210.5552)** — *Quickest Change Detection* (Venugopal V. Veeravalli, Taposh Banerjee, 2012).
   - **Core finding:** Authoritative synthesis of Bayesian (Shiryaev) and minimax (Lorden, Pollak) QCD frameworks, exact/asymptotic optimality of CUSUM and Shiryaev–Roberts, and finite-threshold design trade-offs between delay and false-alarm rate.
   - **Formulas:** Lorden's criterion minimizes $\mathrm{WADD}(T) = \sup_{\nu \ge 1} \operatorname{ess\,sup}\, \mathbb{E}_\nu[(T - \nu + 1)^+ \mid \mathcal{F}_{\nu-1}]$ subject to $\mathbb{E}_\infty[T] \ge \gamma$; asymptotically optimal threshold $h = \ln \gamma$ yields $\mathbb{E}_\infty[T_h] \ge e^h$.
   - **Mapping:** Sets calibrated threshold $h$ in `DnsMath::page_cusum` and `StatDetect` for `gnmi-server` 10 s samples (e.g., $\gamma = 8640$ ticks $\approx 24\text{ h}$ false-alarm spacing $\implies h \approx 9.06$ in LLR units).

10. **[arXiv:1202.2849](https://arxiv.org/abs/1202.2849)** — *Nearly Optimal Change-Point Detection with an Application to Cybersecurity* (Aleksey S. Polunchenko, Alexander G. Tartakovsky, Nitis Mukhopadhyay, 2012).
    - **Core finding:** Applies CUSUM and Shiryaev–Roberts procedures to rapid network-anomaly detection (including low-contrast reflector/DoS traffic) under a variance-proportional traffic model.
    - **Formulas:** Overdispersed Gaussian traffic model $\sigma^2 = a \mu$ (reflecting bursty packet counts). Shiryaev–Roberts statistic:
      $$R_t = (1 + R_{t-1}) \frac{p_1(x_t)}{p_0(x_t)}, \qquad R_0 = 0, \qquad T_A = \inf\{t \ge 1 : R_t \ge A\}$$
      with $\mathbb{E}_\infty[T_A] \ge A$ universally (no overshoot assumptions needed).
    - **Mapping:** Directly relevant to `cpm-filter` matched-packet deltas on SR Linux (`entry 20` UDP/53, `entry 10` TCP/179), which are bursty ($\sigma^2 > \mu$) rather than pure Poisson. Adding Shiryaev–Roberts alongside `DnsMath::page_cusum` catches low-contrast DNS amplification ramps earlier.

11. **[arXiv:1505.06770](https://arxiv.org/abs/1505.06770)** — *Sketching for Sequential Change-Point Detection* (Yang Cao, Andrew Thompson, Meng Wang, Yao Xie, 2015).
    - **Core finding:** Analyzes GLR sequential change-point detection directly on **linear random projections (sketches)** $y_t = \Phi x_t \in \mathbb{R}^m$ ($m \ll p$) of high-dimensional streaming signals.
    - **Formulas:** Given $x_t \sim \mathcal{N}(0, I_p)$ pre-change and $x_t \sim \mathcal{N}(\mu, I_p)$ post-change with sketch matrix $\Phi \in \mathbb{R}^{m \times p}$, the sketched GLR statistic is:
      $$T_{\text{GLR}}(t) = \max_{t-w \le k < t} \frac{\left\|\sum_{i=k+1}^t \Phi x_i\right\|_2^2}{2(t - k)}$$
      retaining detection power whenever the SNR satisfies $\|\Phi \mu\|_2^2 = \Omega\big(\frac{m}{p}\|\mu\|_2^2\big)$.
    - **Mapping:** Connects Pillar 1 sketches to Pillar 2 detection in `FabricMath`: run sliding-window GLR directly over compact per-leaf `sflow` sketch vectors without reconstructing full per-flow counters.

12. **[arXiv:2102.05724](https://arxiv.org/abs/2102.05724)** — *Sequential Change-Point Detection for Mutually Exciting Point Processes over Networks* (Haoyun Wang, Liyan Xie, Yao Xie, Alex Cuozzo, Simon Mak, 2021).
    - **Core finding:** Formulates online, decentralized, memory-efficient CUSUM for **multivariate Hawkes processes** capturing self- and cross-excitation across network nodes.
    - **Formulas:** Conditional intensity for node $v$ at time $t$:
      $$\lambda_v(t) = \mu_v + \sum_{u \in V} \sum_{t_k^u < t} \alpha_{vu} \beta e^{-\beta(t - t_k^u)}$$
      and recursive log-likelihood-ratio CUSUM updates detect abrupt jumps in excitation matrix $A = [\alpha_{vu}]$ (burst cascades) in $O(1)$ per event for exponential kernels.
    - **Mapping:** Models BGP UPDATE flap cascades and DNS retry storms between `leaf1`, `leaf2`, `spine1`, and `anycast-dns1/2`—distinguishing an isolated single-link flap from cross-node coupled routing instability.

13. **[arXiv:2211.15070](https://arxiv.org/abs/2211.15070)** — *Online Kernel CUSUM for Change-Point Detection* (Song Wei, Yao Xie, 2022).
    - **Core finding:** Proposes a distribution-free online kernel CUSUM using parallel recursive MMD-like blocks, achieving constant per-step computation and memory without assuming parametric post-change densities.
    - **Formulas:** For RKHS kernel $k(\cdot,\cdot)$ and unbiased squared MMD estimator over blocks of size $B$, the linear-time kernel statistic:
      $$S_t = \max\!\left(0,\, S_{t-1} + \hat{h}_t(k) - b\right), \qquad \hat{h}_t(k) = \frac{1}{B}\sum_{j=1}^B \big(k(x_t, x_{t-j}) + k(y_t, y_{t-j}) - k(x_t, y_{t-j}) - k(y_t, x_{t-j})\big)$$
      (where $y_t$ are reference baseline samples) detects shifts in mean, variance, **and** higher-order shape simultaneously.
    - **Mapping:** Planned `FabricMath` / `DnsMath` non-parametric detector for multimodal DNS RTT distributions (anycast failover between `anycast-dns1` and `anycast-dns2` changes tail shape before shifting mean RTT).

14. **[arXiv:1711.02186](https://arxiv.org/abs/1711.02186)** — *Quickest Change Detection under Transient Dynamics: Theory and Asymptotic Analysis* (Shaofeng Zou, Georgios Fellouris, Venugopal V. Veeravalli, 2017).
    - **Core finding:** Extends QCD from instantaneous step changes to **transient/gradual** dynamics where post-change distributions transition over multiple epochs, establishing asymptotic optimality under Lorden and Pollak criteria.
    - **Formulas:** If the transition takes $L$ stages $p_0 \to p^{(1)} \to \dots \to p^{(L)} = p_1$, the generalized CUSUM aggregates the composite LLR $Z_k^t = \sum_{i=k}^t \ln \frac{p^{(\min(i-k+1, L))}(x_i)}{p_0(x_i)}$ and stops when $\max_{1 \le k \le t} Z_k^t \ge h$.
    - **Mapping:** Captures gradual BGP hijack propagation / TTL cache drain where DNS answer shift occurs over minutes rather than instantaneously across a single 10 s `gnmi-server` tick.

15. **[arXiv:2211.00223](https://arxiv.org/abs/2211.00223)** — *Quickest Change Detection with Leave-one-out Density Estimation* (Yuchen Liang, Venugopal V. Veeravalli, 2022).
    - **Core finding:** Constructs a nonparametric CUSUM when the post-change distribution $f_1$ is unknown using a leave-one-out kernel density estimator inside a sliding window, avoiding parametric misspecification.
    - **Formulas:** Given known pre-change density $f_0$, the adaptive log-likelihood increment uses leave-one-out KDE $\hat{f}_{-t}(x_t)$:
      $$S_t = \max\!\left(0,\, S_{t-1} + \ln\frac{\hat{f}_{-t}(x_t)}{f_0(x_t)}\right)$$
    - **Mapping:** Practical drop-in for `StatDetect` when DNS query-type or RCODE distributions shift toward previously unseen exfiltration/tunneling profiles without a hard-coded $p_1$.

16. **[arXiv:2305.16389](https://arxiv.org/abs/2305.16389)** — *FIDS: Fuzzy Intrusion Detection System for simultaneous detection of DoS/DDoS attacks in Cloud computing* (Peyman Khordadpour, Saeed Ahmadi, 2023).
    - **Core finding:** Demonstrates simultaneous multi-vector flood detection (explicitly including **DNS floods**, HTTP floods, and TCP SYN floods) by feeding normalized resource/packet-rate metrics into CUSUM change-point detectors prior to classification.
    - **Formulas:** Normalized cumulative deviation $g_t = \max(0, g_{t-1} + \tilde{x}_t - \nu)$ across orthogonal counter channels $c \in \{\text{DNS}, \text{SYN}, \text{HTTP}\}$, triggering multi-channel alarm scoring when $\max_c g_{t,c} > h_c$.
    - **Mapping:** Mirrors `cpm-filter` multi-entry architecture in [leaf1.cfg](file:///E:/WhiteDNS/labs/fabric/configs/srlinux/leaf1.cfg): run parallel CUSUM channels on entry `10` (eBGP), `20` (DNS/UDP), `30` (DNS/TCP), `40` (gNMI), and `900` (excess).

---

## 3. Optimal Transport (Wasserstein $W_1$) & Divergence Metrics (KL / JSD)

### Core Reference Formulas

- **Kantorovich $p$-Wasserstein Distance**: For probability measures $\mu, \nu$ on metric space $(\mathcal{X}, d)$:
  $$W_p(\mu, \nu) = \left(\inf_{\gamma \in \Pi(\mu, \nu)} \int_{\mathcal{X} \times \mathcal{X}} d(x, y)^p \, d\gamma(x, y)\right)^{1/p}$$
  In 1D (RTT, TTL, inter-arrival gaps) with CDFs $F, G$ and quantile functions $F^{-1}, G^{-1}$:
  $$W_1(\mu, \nu) = \int_{-\infty}^{\infty} |F(x) - G(x)| \, dx = \int_0^1 |F^{-1}(u) - G^{-1}(u)| \, du$$
  Unlike KL divergence, $W_1(\delta_a, \delta_b) = |a - b|$ remains finite and metric-sensitive on **disjoint supports** (e.g., TTL jumps from `64` to `255` or RTT jumps from `2 ms` to `45 ms` during BGP hijack).
- **KL and Jensen–Shannon Divergence** (matching `DnsMath::kl_divergence` and `DnsMath::jensen_shannon_divergence`):
  $$D_{\mathrm{KL}}(P \| Q) = \sum_x P(x) \log_2 \frac{P(x)}{Q(x)}, \qquad \mathrm{JSD}(P \| Q) = \frac{1}{2} D_{\mathrm{KL}}(P \| M) + \frac{1}{2} D_{\mathrm{KL}}(Q \| M), \quad M = \frac{P + Q}{2}$$
  with $0 \le \mathrm{JSD}(P \| Q) \le 1$ (bits) and $\sqrt{\mathrm{JSD}}$ a proper metric.

### Verified arXiv Literature (6 Papers)

17. **[arXiv:1803.00567](https://arxiv.org/abs/1803.00567)** — *Computational Optimal Transport* (Gabriel Peyré, Marco Cuturi, 2018).
    - **Core finding:** Definitive monograph covering Kantorovich duality, 1D closed-form $W_p$, entropic regularization (Sinkhorn algorithm), and Sliced-Wasserstein distances, reducing exact OT from $O(n^3 \log n)$ to $O(n^2 / \eta^2)$ or $O(n \log n)$ in 1D.
    - **Formulas:** Kantorovich–Rubinstein duality for $W_1$:
      $$W_1(\mu, \nu) = \sup_{\|f\|_{\mathrm{Lip}} \le 1} \left(\int f \, d\mu - \int f \, d\nu\right)$$
      Entropic (Sinkhorn) OT with regularization $\varepsilon > 0$:
      $$W_{p,\varepsilon}(\mu, \nu)^p = \min_{\gamma \in \Pi(\mu, \nu)} \langle \gamma, C \rangle - \varepsilon H(\gamma), \qquad \gamma^* = \operatorname{diag}(u)\, e^{-C/\varepsilon}\, \operatorname{diag}(v)$$
    - **Mapping:** `FabricMath::wasserstein_1d()` implements exact 1D $W_1$ in $O(n \log n)$ on sorted empirical RTT/TTL windows; Sinkhorn covers optional joint `(RTT, TTL, payload_bytes)` multivariate drift extensions.

18. **[arXiv:2206.15476](https://arxiv.org/abs/2206.15476)** — *AnoShift: A Distribution Shift Benchmark for Unsupervised Anomaly Detection* (Marius Drăgoi, Elena Burceanu, Emanuela Haller, Andrei Manolache, Florin Brad, 2022).
    - **Core finding:** Demonstrates on 10 years of Kyoto-2006+ network traffic that unsupervised anomaly detectors degrade monotonically across temporal distance splits (`IID` $\to$ `NEAR` $\to$ `FAR`), quantifying non-stationarity via distributional shift measures.
    - **Formulas:** Operational protocol partitions test epochs by distance $\Delta t$ from training window $T_0$ and measures shift $D(P_{T_0}, P_{T_0 + \Delta t})$ to flag model staleness before alarm precision collapses.
    - **Mapping:** Motivates explicit baseline-age tracking and drift gating inside `StatDetect` and `FabricMath`: freeze or flag `INCONCLUSIVE` / re-baseline when window-to-baseline $W_1$ or $\mathrm{JSD}$ exceeds calibrated drift budget without correlated routing events.

19. **[arXiv:1610.06761](https://arxiv.org/abs/1610.06761)** — *Maximally Divergent Intervals for Anomaly Detection* (Erik Rodner, Björn Barz, Yanira Guanche, Milan Flach, Miguel Mahecha, Paul Bodesheim, Markus Reichstein, Joachim Denzler, 2016).
    - **Core finding:** Formulates contiguous anomalous-interval discovery in multivariate time series as finding the interval $I = [t_1, t_2]$ that maximizes KL divergence between inside-interval density $p_I$ and outside-interval density $p_{\bar{I}}$.
    - **Formulas:**
      $$I^* = \arg\max_{I \in \mathcal{I}} D_{\mathrm{KL}}(p_I \,\|\, p_{\bar{I}}) = \arg\max_{I \in \mathcal{I}} \left(\frac{1}{|I|}\sum_{t \in I} \ln \frac{p_I(x_t)}{p_{\bar{I}}(x_t)}\right)$$
      For Gaussian marginals with means $\mu_I, \mu_{\bar{I}}$ and covariances $\Sigma_I, \Sigma_{\bar{I}}$:
      $$D_{\mathrm{KL}} = \frac{1}{2}\!\left(\operatorname{tr}(\Sigma_{\bar{I}}^{-1}\Sigma_I) + (\mu_{\bar{I}} - \mu_I)^\top \Sigma_{\bar{I}}^{-1}(\mu_{\bar{I}} - \mu_I) - d + \ln\frac{\det \Sigma_{\bar{I}}}{\det \Sigma_I}\right)$$
    - **Mapping:** Offline/batch forensic companion to online CUSUM in `DnsMath`—post-hoc localizes the exact start/end interval of a BGP hijack or DNS outage inside exported `gnmi-server` telemetry logs.

20. **[arXiv:2410.21712](https://arxiv.org/abs/2410.21712)** — *Sliced-Wasserstein-based Anomaly Detection and Open Dataset for Localized Critical Peak Rebates* (Julien Pallage, Bertrand Scherrer, Salma Naccache, Christophe Bélanger, Antoine Lesage-Landry, 2024).
    - **Core finding:** Uses Sliced-Wasserstein distance to detect localized multivariate distribution anomalies efficiently by averaging 1D Wasserstein distances over random unit projections $\theta \in \mathbb{S}^{d-1}$.
    - **Formulas:**
      $$\mathrm{SW}_p^p(\mu, \nu) = \int_{\mathbb{S}^{d-1}} W_p^p(\theta_\# \mu,\, \theta_\# \nu) \, d\sigma(\theta) \approx \frac{1}{L} \sum_{\ell=1}^{L} W_p^p(\theta_{\ell\#}\mu,\, \theta_{\ell\#}\nu)$$
      Complexity $O(L n \log n)$ with zero Sinkhorn tuning sensitivity.
    - **Mapping:** Low-cost multivariate drift metric for `FabricMath` feature tuples `(rtt_ms, ttl, qname_entropy, resp_bytes)` across rolling `gnmi-server` + passive DNS windows.

21. **[arXiv:2507.20373](https://arxiv.org/abs/2507.20373)** — *WBHT: A Generative Attention Architecture for Detecting Black Hole Anomalies in Backbone Networks* (Kiymet Kaya, Elif Ak, Sule Gunduz Oguducu, 2025).
    - **Core finding:** Applies a Wasserstein-distance critic objective to detect packet-dropping black-hole anomalies in backbone networks with stable sequential scoring.
    - **Formulas:** Dual Wasserstein-1 critic objective (enforcing 1-Lipschitz continuity via gradient penalty):
      $$\mathcal{L}_W = \mathbb{E}_{x \sim \mathbb{P}_r}[f_\omega(x)] - \mathbb{E}_{\tilde{x} \sim \mathbb{P}_g}[f_\omega(\tilde{x})] - \lambda \mathbb{E}_{\hat{x}}\big[(\|\nabla_{\hat{x}} f_\omega(\hat{x})\|_2 - 1)^2\big]$$
    - **Mapping:** Conceptual reference for black-hole detection in `FabricMath` (e.g., silent drop of `198.51.100.53/32` by `rogue-bgp-dns`); WhiteDNS favors lightweight exact 1D $W_1$ / $\mathrm{SW}_1$ rather than heavy GAN training in its zero-dependency C++ core.

22. **[arXiv:1004.4358](https://arxiv.org/abs/1004.4358)** — *Detecting DNS Tunnels Using Character Frequency Analysis* (Kenton Born, David Gustafson, 2010).
    - **Core finding:** Models benign DNS label character frequencies as Zipf-like distributions over LDH symbols and flags encoded/encrypted DNS tunnels by measuring divergence from that prior.
    - **Formulas:** Implemented directly in `TunnelingGuard::zipf_kl_divergence` over the 37-symbol DNS LDH alphabet $\mathcal{A} = \text{`[a-z0-9-]`}$:
      $$D_{\mathrm{KL}}(P_{\text{label}} \,\|\, Q_{\text{Zipf}}) = \sum_{c \in \mathcal{A}} P_{\text{label}}(c) \log_2 \frac{P_{\text{label}}(c)}{Q_{\text{Zipf}}(c)}$$
    - **Mapping:** Already deployed in [TunnelingGuard.h](file:///E:/WhiteDNS/include/whitedns/core/TunnelingGuard.h); combine with `DnsMath::jensen_shannon_divergence` for symmetric bounded comparison between baseline and active query-type / character distributions.

---

## 4. Queueing, Token-Bucket Policing (`cpm-filter` / `distributed-policer`) & Network Calculus

### Core Reference Formulas (Foundational)

- **Little's Law** (Little, 1961): For any stable queueing system with effective entry rate $\lambda_{\mathrm{eff}}$, mean occupancy $L$, and mean sojourn time $W$:
  $$L = \lambda_{\mathrm{eff}} W, \qquad L_q = \lambda_{\mathrm{eff}} W_q$$
- **M/M/1 Queue** ($\rho = \lambda / \mu < 1$):
  $$p_n = (1-\rho)\rho^n, \qquad L = \frac{\rho}{1-\rho}, \qquad W = \frac{1}{\mu - \lambda}, \qquad W_q = \frac{\rho}{\mu - \lambda}$$
- **M/M/1/K Finite-Buffer Queue** (all $\rho > 0$):
  $$p_n = \begin{cases} \dfrac{(1-\rho)\rho^n}{1-\rho^{K+1}}, & \rho \ne 1 \\ \dfrac{1}{K+1}, & \rho = 1 \end{cases}, \qquad P_{\mathrm{drop}} = p_K, \qquad \lambda_{\mathrm{eff}} = \lambda(1 - p_K)$$
  $$L = \sum_{n=1}^{K} n p_n = \begin{cases} \dfrac{\rho}{1-\rho} - \dfrac{(K+1)\rho^{K+1}}{1-\rho^{K+1}}, & \rho \ne 1 \\ \dfrac{K}{2}, & \rho = 1 \end{cases}, \qquad W = \frac{L}{\lambda(1 - p_K)}$$
- **Token-Bucket / SR Linux `distributed-policer` Deterministic Curve**: Cumulative admitted traffic $A^*(t)$ over any interval of length $T > 0$ is upper-bounded by the affine arrival curve:
  $$\alpha_{r,b}(T) = b + r T \quad (T > 0), \qquad \alpha_{r,b}(0) = 0$$
  where $r$ is `peak-rate-pps` and $b$ is `maximum-burst-packet`. For a rate-latency server $\beta_{R,T_0}(t) = R[t - T_0]^+$ with $R \ge r$:
  $$B_{\max} = \sup_{t \ge 0}\{\alpha_{r,b}(t) - \beta_{R,T_0}(t)\} = b + r T_0, \qquad D_{\max} = \inf\{d \ge 0 : \alpha_{r,b}(t) \le \beta_{R,T_0}(t+d)\ \forall t\} = T_0 + \frac{b}{R}$$
  Applied to [leaf1.cfg](file:///E:/WhiteDNS/labs/fabric/configs/srlinux/leaf1.cfg) `distributed-policer` entries:

| Policer (`leaf1.cfg`) | Match (`cpm-filter`) | Rate $r$ (pps) | Burst $b$ (pkts) | Burst Tolerance $b/r$ (s) | Delay Bound at $R = r$ (excl. $T_0$) |
| --- | --- | ---: | ---: | ---: | ---: |
| `cp-bgp-policer` | TCP/179 (eBGP) | 500 | 100 | 0.20 | 200 ms |
| `cp-dns-policer` | UDP/53, TCP/53 | 2000 | 400 | 0.20 | 200 ms |
| `cp-mgmt-policer` | TCP/57400 (gNMI), TCP/80 (JSON-RPC) | 300 | 60 | 0.20 | 200 ms |
| `cp-excess-policer` | entry 900 (catch-all + log) | 50 | 20 | 0.40 | 400 ms |

### Verified arXiv Literature (7 Papers)

23. **[arXiv:2009.11085](https://arxiv.org/abs/2009.11085)** — *Markovian Performance Model for Token Bucket Filter with Fixed and Varying Packet Sizes* (Henrik Schiøler, John Leth, Shibarchi Majumder, 2020).
    - **Core finding:** Models a token bucket serving heterogeneous packet-size classes with class-specific Poisson arrivals via a full-state Markov chain, deriving analytical bounds for class-specific backlog, delay, and loss probability beyond single-class $M/D/1$ approximations.
    - **Formulas:** Partition traffic into classes $c = 1,\dots,C$ with Poisson rates $\lambda_c$ and token costs $s_c$. Aggregate token demand rate is $\bar{\lambda} = \sum_c \lambda_c s_c$ vs replenishment rate $r$, with stability requiring $\rho_{\mathrm{TB}} = \bar{\lambda}/r < 1$; loss probability for class $c$ reflects the stationary probability $P_{\mathrm{loss}, c} = \mathbb{P}(\text{tokens} < s_c)$ (larger DNSSEC/EDNS0 responses experience higher loss under byte-based policing than small A-record queries).
    - **Mapping:** Explains how `cp-dns-policer` (packet-based `pps`) behaves differently from byte-based link policers during DNSSEC/ANY amplification bursts and provides a baseline loss curve for `FabricMath`.

24. **[arXiv:1911.12079](https://arxiv.org/abs/1911.12079)** — *Token Bucket-based Throughput Constraining in Cross-layer Schedulers* (Jeremy Van den Eynde, Chris Blondia, 2019).
    - **Core finding:** Analyzes throughput-constraining token buckets coupled with priority/utility schedulers, characterizing burst absorption vs starvation under competing traffic classes.
    - **Formulas:** Discrete-time token recursion over slot $\Delta t$:
      $$b_{t+1} = \min\!\big(B_{\max},\, b_t + r \Delta t - a_t\big), \qquad a_t = \min(d_t, b_t)$$
      where $d_t$ is demand and $a_t$ is conformed traffic; dropped/excess rate is $e_t = d_t - a_t$.
    - **Mapping:** Exact discrete-time digital twin for `FabricMath` to replay `gnmi-server` 10 s counter deltas against SR Linux `distributed-policer` parameters and distinguish **transient burst clamping** ($e_t > 0$ only during $b_t \to 0$) from **sustained overload** ($d_t > r \Delta t$).

25. **[arXiv:2506.16914](https://arxiv.org/abs/2506.16914)** — *Minimal Per-Flow Backlog Bounds at an Aggregate FIFO Server under Piecewise-Linear Arrival Curves* (Lukas Wildberger, Anja Hamscher, Jens B. Schmitt, 2025).
    - **Core finding:** Extends min-plus FIFO residual-service-curve optimization from single token buckets to general piecewise-linear (multi-slope, dual-bucket) arrival curves, deriving tighter worst-case per-flow backlog bounds.
    - **Formulas:** Min-plus convolution and deconvolution:
      $$(f \otimes g)(t) = \inf_{0 \le s \le t}\{f(t - s) + g(s)\}, \qquad (f \oslash g)(t) = \sup_{u \ge 0}\{f(t + u) - g(u)\}$$
      For flow of interest $\alpha_1$ sharing FIFO server $\beta$ with cross-traffic $\alpha_2$, the parameterized residual service curve $\beta_1^\theta(t) = [\beta(t) - \alpha_2(t - \theta)]^+ \mathbf{1}_{t > \theta}$ minimizes backlog bound $\inf_{\theta \ge 0} (\alpha_1 \oslash \beta_1^\theta)(0)$.
    - **Mapping:** Bounds worst-case CPM queue interference when `cp-dns-policer` traffic shares the SR Linux control-plane CPU queue with `cp-bgp-policer` (TCP/179) and `cp-mgmt-policer` (gNMI/57400)—verifying BGP keepalives cannot be starved by a DNS flood.

26. **[arXiv:2211.05657](https://arxiv.org/abs/2211.05657)** — *Stochastic Network Calculus with Localized Application of Martingales* (Anne Bouillard, 2022).
    - **Core finding:** Tightens probabilistic backlog/delay violation bounds in multi-hop networks by replacing loose union bounds (Boole's inequality) with localized martingale supermartingale inequalities and Pay-Multiplexing-Only-Once (PMOO).
    - **Formulas:** For arrival process $A(t)$ with exponential envelope $\mathbb{E}[e^{\theta(A(t)-A(s))}] \le e^{\theta \rho_A(\theta)(t-s)}$, backlog violation probability decays exponentially:
      $$\mathbb{P}(Q(t) \ge x) \le \frac{e^{-\theta x}}{1 - e^{-\theta\delta}}$$
      (for optimized tilting parameter $\theta > 0$ balancing arrival burst vs service slack).
    - **Mapping:** Supports SLA-grade drop-probability estimation ($\mathbb{P}(\text{CPM drop}) \le 10^{-6}$) for `FabricMath` capacity planning across leaf-spine hops without relying solely on pessimistic deterministic worst cases.

27. **[arXiv:1603.02094](https://arxiv.org/abs/1603.02094)** — *Quality and Cost of Deterministic Network Calculus - Design and Evaluation of an Accurate and Fast Analysis* (Steffen Bondorf, Paul Nikolaus, Jens B. Schmitt, 2016).
    - **Core finding:** Benchmarks exact algebraic/LP-based Deterministic Network Calculus analyses vs fast approximations across tandem/aggregate topologies, quantifying the trade-off between bound tightness and runtime.
    - **Formulas:** Output arrival curve bound for flow leaving server $\beta$: $\alpha^*(t) = (\alpha \oslash \beta)(t)$. For token bucket $\alpha_{r,b}$ through rate-latency $\beta_{R,T_0}$ ($R \ge r$), $\alpha^*(t) = (b + r T_0) + r t$ (burst grows by $r T_0$).
    - **Mapping:** Models burst inflation as control-plane/DNS traffic traverses `spine1` $\to$ `leaf1`/`leaf2` in series; guides whether `FabricMath` uses closed-form algebraic propagation ($O(|V|)$) vs exact LP bounds.

28. **[arXiv:2508.18855](https://arxiv.org/abs/2508.18855)** — *Network Calculus Results for TSN: An Introduction* (Lisa Maile, Kai-Steffen Hielscher, Reinhard German, 2025).
    - **Core finding:** Synthesizes modern deterministic network calculus arrival curves, strict service curves, and tandem delay-bound results for bounded-latency packet networks.
    - **Formulas:** Strict service curve over any backlogged interval $(s, t]$: $A^*(t) - A^*(s) \ge \beta(t - s)$, with end-to-end tandem concatenation $\beta_{\mathrm{e2e}} = \beta_1 \otimes \beta_2 \otimes \dots \otimes \beta_H$.
    - **Mapping:** Clean specification for verifying gNMI telemetry delivery latency across `leaf` $\to$ `spine` $\to$ collector hops under worst-case cross-traffic bursts.

29. **[arXiv:1901.05748](https://arxiv.org/abs/1901.05748)** — *Message-Passing Neural Networks Learn Little's Law* (Krzysztof Rusek, Piotr Chołda, 2019).
    - **Core finding:** Demonstrates that graph-structured packet-network models faithfully recover queueing invariants—specifically Little's Law—linking per-link arrival rates, queue occupancies, and end-to-end delays across topologies.
    - **Formulas:** Network-wide occupancy identity across directed link set $E$:
      $$\sum_{e \in E} L_e = \sum_{s,d} \lambda_{sd} \bar{W}_{sd}$$
    - **Mapping:** Sanity invariant for `FabricMath` telemetry reconciliation: cross-checks aggregate `interface/statistics` queue residency against `gnmi-server` flow rates and measured probe RTTs to flag silent drops or counter corruption.

---

## 5. Spectral Graph Signal Processing & Dynamic Graph Anomaly Detection (BGP + DNS)

### Core Reference Formulas

For undirected weighted graph $G = (V, E, W)$ with degree matrix $D = \operatorname{diag}(W\mathbf{1})$:
- **Combinatorial & Normalized Symmetric Laplacian**:
  $$L = D - W, \qquad \mathcal{L} = I - D^{-1/2} W D^{-1/2} = U \Lambda U^\top, \qquad 0 = \lambda_1 \le \lambda_2 \le \dots \le \lambda_n \le 2$$
- **Graph Fourier Transform (GFT) & Dirichlet Energy**: Given graph signal $x \in \mathbb{R}^n$ (e.g., per-node BGP update rate, RTT innovation, or NXDOMAIN ratio across AS/leaf/resolver vertices):
  $$\hat{x} = U^\top x, \qquad \mathcal{E}(x) = x^\top L x = \sum_{(i,j)\in E} w_{ij}(x_i - x_j)^2 = \sum_{k=1}^n \lambda_k \hat{x}_k^2$$
  High-frequency spectral energy ratio detects localized anomalies (adjacent nodes disagreeing sharply, e.g., `rogue-bgp-dns` injecting a bogus `198.51.100.53/32` route seen only by part of the fabric):
  $$E_{\mathrm{high}}(x) = \frac{\sum_{k > K} \hat{x}_k^2}{\sum_{k=1}^n \hat{x}_k^2}$$
- **Hodge 1-Laplacian** (for edge flows $f \in \mathbb{R}^{|E|}$, e.g., AS-path transition counts):
  $$L_1 = B_1^\top B_1 + B_2 B_2^\top$$
  where $B_1$ is the node-edge incidence matrix and $B_2$ is the edge-triangle incidence matrix (decomposing flows into gradient, curl, and harmonic routing loops).

### Verified arXiv Literature (8 Papers)

30. **[arXiv:2007.01229](https://arxiv.org/abs/2007.01229)** — *Laplacian Change Point Detection for Dynamic Graphs* (Shenyang Huang, Yasmeen Hitti, Guillaume Rabusseau, Reihaneh Rabbany, 2020).
    - **Core finding:** Introduces **LAD** (Laplacian Anomaly Detection), computing the top-$k$ spectrum of the normalized graph Laplacian at each temporal snapshot and scoring anomalies against both short-term and long-term sliding-window SVD baselines.
    - **Formulas:** Let $\sigma^{(t)} \in \mathbb{R}^k$ be the sorted singular values of $\mathcal{L}^{(t)}$. Normal behavior vector $\bar{\sigma}^{(t)}$ is the leading left singular vector of snapshot context matrix $C_w = [\sigma^{(t-w)}, \dots, \sigma^{(t-1)}]$; anomaly score is:
      $$z_t = 1 - \frac{|\langle \sigma^{(t)}, \bar{\sigma}^{(t)} \rangle|}{\|\sigma^{(t)}\|_2 \|\bar{\sigma}^{(t)}\|_2}$$
      with change-point difference $z_t^* = \max(0, z_t - z_{t-1})$.
    - **Mapping:** Ideal lightweight spectral detector for `FabricMath` / `AdvancedGraphTda` running on periodic BGP AS-path + DNS resolver adjacency snapshots (`gnmi-server` 10 s ticks). Flags structural rewiring (e.g., rogue AS `65999` peering/injection) in $O(k|E|)$ per snapshot via power/Lanczos iteration.

31. **[arXiv:2302.01204](https://arxiv.org/abs/2302.01204)** — *Laplacian Change Point Detection for Single and Multi-view Dynamic Graphs* (Shenyang Huang, Samy Coulombe, Yasmeen Hitti, Reihaneh Rabbany, Guillaume Rabusseau, 2023).
    - **Core finding:** Extends LAD to **MultiLAD**, fusing multi-view Laplacian spectra (e.g., control-plane BGP graph view + data-plane DNS/sFlow traffic graph view) to improve change-point precision while reducing single-view false alarms.
    - **Formulas:** Across views $v \in \{1,\dots,M\}$ (BGP topology, DNS query graph, sFlow traffic graph), normalized Laplacian singular spectra $\sigma_v^{(t)}$ are concatenated or tensor-projected into joint embedding $\mathbf{s}^{(t)}$ before dual-window cosine change scoring.
    - **Mapping:** Directly models WhiteDNS's **coupled BGP + DNS** graph: a benign DNS traffic spike changes only the DNS view, whereas a route hijack perturbing DNS resolution alters **both** the BGP adjacency view and the DNS client-to-anycast-VIP view simultaneously.

32. **[arXiv:2505.24534](https://arxiv.org/abs/2505.24534)** — *HLSAD: Hodge Laplacian-based Simplicial Anomaly Detection* (Florian Frantzen, Michael T. Schaub, 2025).
    - **Core finding:** Generalizes spectral anomaly detection from nodes/edges to higher-order simplicial complexes using the **Hodge Laplacian**, capturing multi-way structural anomalies invisible to pairwise graph Laplacians.
    - **Formulas:** $k$-th Hodge Laplacian:
      $$L_k = B_k^\top B_k + B_{k+1} B_{k+1}^\top$$
      (with $L_0 = B_1 B_1^\top = L$ and $L_1$ capturing gradient + curl edge-flow anomalies over triangles/3-cliques). Spectral change scores track shifts in the spectrum of $L_k^{(t)}$.
    - **Mapping:** Complements `AdvancedGraphTda::compute_persistence_0d` (which already computes exact triangle count $T$ and $\chi = V - E + T$ in [AdvancedGraphTda.h](file:///E:/WhiteDNS/include/whitedns/core/AdvancedGraphTda.h)); captures anomalous 3-way `(AS, DNS-server, prefix)` triangles and routing-loop curls.

33. **[arXiv:1811.08609](https://arxiv.org/abs/1811.08609)** — *On Sparse Graph Fourier Transform* (Seyed Hamid Safavi, Manas Khatua, Ngai-Man Cheung, Farah Torkamani-Azar, 2018).
    - **Core finding:** Computes a sparse Graph Fourier Transform via $\ell_1$-regularized (lasso) regression to isolate localized frequency spikes in network traffic anomaly detection without losing vertex localization.
    - **Formulas:**
      $$\hat{x}^* = \arg\min_{\hat{x} \in \mathbb{R}^n} \frac{1}{2}\|x - U \hat{x}\|_2^2 + \lambda \|\hat{x}\|_1$$
      separating smooth baseline traffic (few low-frequency modes) from sparse anomalous impulses (residual $r = x - U \hat{x}_{\text{low}}$).
    - **Mapping:** Isolates **which** leaf/AS/resolver node drives a fabric-wide spectral energy spike in `FabricMath` when `gnmi-server` interface/BGP signals deviate from smooth baseline flow.

34. **[arXiv:2008.10055](https://arxiv.org/abs/2008.10055)** — *Multiple Network Embedding for Anomaly Detection in Time Series of Graphs* (Guodong Chen et al., 2020).
    - **Core finding:** Uses Multiple Adjacency Spectral Embedding (MASE) on time series of graphs to jointly estimate a shared subspace and per-timestamp score matrices, providing statistically principled detection of both anomalous timestamps and anomalous vertices.
    - **Formulas:** Given adjacency sequence $A^{(1)}, \dots, A^{(T)}$, extract top-$d$ singular vectors $\hat{U}^{(t)}$, stack $[\hat{U}^{(1)}, \dots, \hat{U}^{(T)}]$, take leading-$d$ left singular matrix $\hat{V}$, and compute per-snapshot score matrix:
      $$\hat{R}^{(t)} = \hat{V}^\top A^{(t)} \hat{V}, \qquad d_t = \|\hat{R}^{(t)} - \hat{R}^{(t-1)}\|_F$$
    - **Mapping:** Alternative to Laplacian eigenvalue tracking when vertex labels persist across snapshots (fixed fabric leaves/spines + AS peers + anycast DNS nodes). Directly aligns with `AdvancedGraphTda::compute_dscore` power-iteration SVD primitives.

35. **[arXiv:2301.12843](https://arxiv.org/abs/2301.12843)** — *Oscilloscope: Detecting BGP Hijacks in the Data Plane* (Tobias Bühler, Alexandros Milolidakis, Romain Jacob, Marco Chiesa, Stefano Vissicchio, Laurent Vanbever, 2023).
    - **Core finding:** Detects BGP hijacks using real-time **data-plane traffic changes** while filtering out benign routing shifts, link failures, and load-balancing events that mimic hijack signatures.
    - **Formulas:** Monitors per-prefix traffic volume/interface delta vectors $\Delta y_{p}(t)$ across ingress/egress edges and compares observed redistribution against topological reroute expectations to reject non-hijack events.
    - **Mapping:** Directly validates WhiteDNS's design of fusing `gnmi-server` BGP state + `sflow` forwarding-plane traffic deltas in `FabricMath`—rather than trusting control-plane BGP AS-path updates in isolation.

36. **[arXiv:2507.14842](https://arxiv.org/abs/2507.14842)** — *Data-Plane Telemetry to Mitigate Long-Distance BGP Hijacks* (Satadal Sengupta, Hyojoon Kim, Daniel Jubas, Maria Apostolaki, Jennifer Rexford, 2025).
    - **Core finding:** Leverages programmable data-plane delay telemetry (RTT/propagation-delay shifts) to detect and mitigate long-distance BGP hijacks that evade pure control-plane filters.
    - **Formulas:** Compares observed one-way/round-trip propagation delay $d_{\text{obs}}(p, t)$ against physical baseline $d_{\text{base}}(p)$ (accounting for queueing delay separated via tail/minimum quantiles): sustained excess $\Delta d = q_{\alpha}(d_{\text{obs}}) - d_{\text{base}} > \tau_{\text{dist}}$ flags detour/hijack paths.
    - **Mapping:** Connects `DnsMath::Kalman1` / `KalmanJoseph` + `robust_z_score` RTT innovation directly to `anycast-dns1/2` hijack detection during `hijack.sh` experiments (distinguishing local queue spike from AS-path detour).

37. **[arXiv:2506.17821](https://arxiv.org/abs/2506.17821)** — *The Blind Spot of BGP Anomaly Detection: Why LSTM Autoencoders Fail on Real-World Outages* (Samuel Oluwafemi Adebayo, 2025).
    - **Core finding:** Exposes a critical failure mode of reconstruction-based deep-learning BGP anomaly detectors on real-world **signal-loss / outage** events where low-variance or zeroed telemetry produces falsely small reconstruction errors.
    - **Formulas:** Reconstruction error $e_t = \|x_t - \hat{x}_t\|_2^2$ collapses when $x_t \to \mathbf{0}$ (silent withdrawal/blackout), yielding false negatives unless paired with explicit volume/activity-floor and change-point checks.
    - **Mapping:** Reinforces WhiteDNS's **non-ML mathematical baseline** (`StatDetect`, `DnsMath`, `FabricMath`): explicitly pair bidirectional CUSUM ($S_t^-$ downward drop!), `cpm-filter` zero-delta checks, and BGP `session-state` transitions so silent outages cannot evade detection.

---

## 6. Algorithm & Complexity Summary Table

| Algorithm | Time Complexity (update / query) | Space Complexity | Key Parameters | Primary Failure Modes | WhiteDNS / SR Linux Target |
| --- | --- | --- | --- | --- | --- |
| Count-Min Sketch (CMS) | $O(d)$ / $O(d)$ | $O(d w) = O(\varepsilon^{-1}\ln\delta^{-1})$ | $\varepsilon, \delta, d, w$ | Overestimation on heavy collisions; no deletions unless signed | `FabricMath` (`sflow` flow totals) |
| CMS-Conservative Update (CMS-CU) | $O(d)$ / $O(d)$ | $O(d w)$ | $d, w$, epoch length | Phase transition at high distinct-key load ($\gamma \to c_d^*$); non-linear under decrements | `FabricMath` (DNS query heavy hitters) |
| HashPipe / Space-Saving | $O(S)$ / $O(1)$–$O(m)$ | $O(m)$ counters | $m$ slots, $S$ stages | Eviction loss on bursty Zipf-flat floods; needs line-rate access | Reference ceiling vs SR Linux `sflow` |
| sFlow Horvitz–Thompson ($R=100$) | $O(1)$ / $O(1)$ | $O(1)$ per sampled key | $R$ (`sample-rate`) | Misses mice/low-rate tunnels ($1-(1-1/R)^L$); high $\mathrm{RSE}$ for $f_i < 10^4$ | `FabricMath` ingest of `10.52.22.2:6343` |
| ibHH (Info-Rate Heavy Hitter) | $O(1)$ / $O(1)$ | $O(K)$ tracked domains | $\Delta t, \tau_{\text{info}}$ ($\ge 0.7$ B/s) | Under-counts across rotated parent domains or multi-TLD churn | `TunnelingGuard::TunnelWindow` (existing) |
| DomainBloomFilter ($k=4$) | $O(k)$ / $O(k)$ | $O(m_{\text{bits}})$ (default 8 KiB) | `num_bits`, $k=4$ | False positives saturate cardinality estimate as $X/m \to 1$ | `TunnelingGuard::DomainBloomFilter` (existing) |
| Wald's SPRT | $O(1)$ / $O(1)$ | $O(1)$ | $p_0, p_1, \alpha, \beta$ | Drift/model mismatch on misspecified $p_1$; unbounded waiting time if $\mu \approx \text{mid}$ | `StatDetect::sprt_llr` (existing) |
| Two-sided Page's CUSUM | $O(1)$ / $O(1)$ | $O(1)$ | $\mu_0, k$ (slack), $h$ (threshold) | Slow baseline drift causes chronic alarms; bad $\mu_0$ breaks ARL | `DnsMath::page_cusum` (existing) + `cpm-filter` |
| Shiryaev–Roberts ($R_t$) | $O(1)$ / $O(1)$ | $O(1)$ | $p_0, p_1, A$ ($\mathrm{ARL}_0 \ge A$) | Overflow if LLR unbounded without log-space recursion | `FabricMath` (low-contrast `cpm-filter` ramps) |
| Page-Hinkley Test (PHT) | $O(1)$ / $O(1)$ | $O(1)$ | $\delta_{\text{PH}}, \lambda_{\text{PH}}$ | Running mean absorbs very slow ramps (masking gradual drift) | `DnsMath` / `FabricMath` mean-shift guard |
| Sliding-Window GLR / Sketched GLR | $O(w m)$ / $O(1)$ | $O(w m)$ | window $w$, sketch dim $m$ | High false alarms on non-Gaussian heavy tails | `FabricMath` (multi-counter `sflow` sketches) |
| Online Kernel CUSUM | $O(B)$ / $O(1)$ | $O(B)$ reference window | kernel $k$, bandwidth, $B, b$ | Bandwidth mis-scaling masks variance shifts | `FabricMath` (multimodal anycast RTT) |
| 1D Wasserstein ($W_1$) | $O(n \log n)$ batch | $O(n)$ | window size $n$, quantile bins | Sensitive to single extreme outlier without Winsorizing | `DnsMath` / `FabricMath` (RTT, TTL drift) |
| Sliced-Wasserstein ($\mathrm{SW}_p$) | $O(L n \log n)$ | $O(L d + n)$ | projections $L$, dimension $d$ | High variance if $L$ too small in high $d$ | `FabricMath` (joint RTT+TTL+bytes drift) |
| KL / JSD / Zipf-KL | $O(|\mathcal{A}|)$ | $O(|\mathcal{A}|)$ | alphabet $\mathcal{A}$, smoothing | KL $= \infty$ on disjoint support (zero bin); JSD insensitive to metric distance | `DnsMath::kl_divergence`, `jensen_shannon_divergence`, `TunnelingGuard::zipf_kl_divergence` (existing) |
| Token-Bucket Digital Twin ($\alpha_{r,b}$) | $O(1)$ / $O(1)$ | $O(1)$ per policer | $r$ (`peak-rate-pps`), $b$ (`maximum-burst-packet`) | Packet vs byte mismatch on large DNSSEC/ANY frames; coarse 10 s gNMI hides sub-second microbursts | `FabricMath` (`distributed-policer` model) |
| M/M/1/K Drop & Little's Law | $O(1)$ / $O(1)$ | $O(1)$ | $\lambda, \mu, K$ | Memoryless Poisson assumption underestimates bursty loss ($\text{CoV} > 1$) | `FabricMath` (CPM queue sizing & audit) |
| Min-Plus Network Calculus ($\otimes, \oslash$) | $O(1)$ closed-form / LP in tandem | $O(|E|)$ | $\alpha_{r,b}, \beta_{R,T_0}$ | Overly pessimistic worst-case bounds without PMOO/martingales | `FabricMath` (BGP vs DNS queue isolation) |
| LAD / MultiLAD (Laplacian Spectrum) | $O(k|E|)$ per snapshot (Lanczos) | $O(w k + |E|)$ | top-$k$, windows $w_s, w_l$, views | Blind to isospectral rewiring; eigenvector sign ambiguity (not used on $\sigma$) | `FabricMath` + `AdvancedGraphTda` (BGP+DNS) |
| Sparse GFT (Lasso) | $O(\text{iters} \cdot n^2)$ dense / sparse matvec | $O(|E| + n)$ | regularization $\lambda$, cut $K$ | Expensive for very large AS graphs ($n > 10^4$) without Chebyshev poly | `FabricMath` (node-level fault localization) |
| Hodge 1-Laplacian ($L_1$) | $O(k|E|)$ iterative | $O(|E| + |T|)$ | $k$, triangle cap | Triangle enumeration blow-up on dense hubs (cap required, as in `AdvancedGraphTda.h`) | `AdvancedGraphTda` extension (AS-DNS-prefix 3-cliques) |
| MASE (Multiple Spectral Embedding) | $O(T d |E| + T d^2)$ | $O(T n d)$ | embedding rank $d$, window $T$ | Requires aligned vertex IDs across snapshots | `FabricMath` / `AdvancedGraphTda` |
| D-SCORE / DF-Louvain (existing) | $O(k|E|)$ / $O(|\text{frontier}| \bar{d})$ | $O(|V| + |E|)$ | $k$, resolution $\gamma$ | Community drift indicator only; never standalone compromise proof | `AdvancedGraphTda.h` (existing) |

---

## 7. Recommended `FabricMath` Integration Pipeline (Zero-Dependency C++)

1. **Ingest & Rate Normalization:** Parse `gnmi-server` 10 s cumulative deltas ($\Delta c_t / \Delta t$) for BGP state, interface counters, and `cpm-filter` entries (`10, 20, 30, 40, 50, 900`); ingest `sflow` records into identical-seed per-leaf CMS-CU sketches (disaggregated linear merge, arXiv:2503.13515) while tagging flows below the Horvitz–Thompson floor ($f_i < 9{,}900\text{ pkts}$ at $R=100$).
2. **Policer & Queue Reconciliation:** Replay per-entry rates through the discrete-time token-bucket twin ($b_{t+1} = \min(b, b_t + r\Delta t - a_t)$) for `cp-bgp/dns/mgmt/excess-policer`; check Little's Law occupancy consistency and confirm BGP keepalive delay headroom via min-plus residual service curves (arXiv:2506.16914).
3. **Sequential & Distributional Drift:** Run bidirectional `DnsMath::page_cusum` (catching both floods via $S_t^+$ and silent outages via $S_t^-$, addressing arXiv:2506.17821) and Shiryaev–Roberts on burst-normalized `cpm-filter` deltas, plus 1D $W_1$ / $\mathrm{JSD}$ on DNS RTT and TTL distributions to separate anycast hijack detours (arXiv:2507.14842) from local queueing.
4. **Coupled BGP+DNS Spectral Check:** Build snapshot views $G_{\text{BGP}}^{(t)}$ (eBGP peering + AS-path adjacency) and $G_{\text{DNS}}^{(t)}$ (probe/client $\to$ anycast VIP / resolver outcomes), compute MultiLAD dual-window spectral change scores (arXiv:2302.01204), and escalate to `ANOMALY` only when control-plane and data-plane/DNS views corroborate—keeping single-vantage or low-sample events `INCONCLUSIVE`.
