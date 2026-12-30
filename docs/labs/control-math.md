# Control Theory, Formal ACL Verification, Bandits, Security Games, and Dynamic TDA for WhiteDNS Closed-Loop Defense

**Scope:** Verified mathematical foundations and implementation specs upgrading WhiteDNS active probing, epistemic confirmation, drift/alert gating, SOAR enforcement, graph/TDA indicators, and Nokia SR Linux (`JSON-RPC` / `gNMI`) automation.  
**Verified corpus:** **35 unique arXiv preprints** verified directly against `https://arxiv.org/abs/<id>` across five domains (8 control/stability/MPC, 7 ACL/forwarding verification, 7 bandit/budgeted probing, 6 Bayesian/Stackelberg cost-sensitive defense, 7 dynamic/temporal TDA). Foundational non-arXiv venue papers are listed separately and never assigned synthetic arXiv IDs.

## Architectural Grounding in WhiteDNS

| Component | Repository Path | Current Mechanism | Mathematical Gap Addressed Here |
| --- | --- | --- | --- |
| SOAR Controller | [labs/soar/respond.py](file:///e:/WhiteDNS/labs/soar/respond.py) | 4-gate pipeline (`check_confirmation`, RFC syntax, `is_domain_allowlisted` / `is_ipv4_protected`, `check_suppression`), fixed `max_ttl_sec`, sequential `srl_sequence_start` ACL push to `/acl/acl-filter[name=whitedns-soar-block][type=ipv4]` and `/acl/cpm-filter/ipv4-filter` | Hysteresis & average dwell-time anti-flapping, ACL conflict/shadowing proof before push, cost-sensitive TTL/tier selection, rollback stability, Lyapunov queue/churn bound |
| Automation Engine | [include/whitedns/core/AutomationEngine.h](file:///e:/WhiteDNS/include/whitedns/core/AutomationEngine.h), [src/core/AutomationEngine.cpp](file:///e:/WhiteDNS/src/core/AutomationEngine.cpp) | `TokenBucketLimiter` (static per-scope QPS), `DriftDetector` (JS div + Iglewicz-Hoaglin MAD z-score + CUSUM, `confirm_windows = 3`), `AlertDeduplicator` (fixed `cooldown_sec = 3600`), `classify_probe_outcome` | Bandit/BwK arm allocation under token-bucket QPS budget, switched-system hysteresis & dwell time on `DriftDetector`/`AlertDeduplicator`, drift-plus-penalty queue control |
| Epistemic Gate | [include/whitedns/core/PoisonProof.h](file:///e:/WhiteDNS/include/whitedns/core/PoisonProof.h), [src/core/PoisonProof.cpp](file:///e:/WhiteDNS/src/core/PoisonProof.cpp) | `prove_poison(dnssec, resolver, aa, posterior)` enforces `confirmed <=> G_d ∧ G_r ∧ G_a`; Bayes posterior is explicitly not a gate | Separating epistemic confirmation (hard conjunction) from Bayesian/Stackelberg **post-confirmation** action selection, false-positive cost tradeoff, and active re-probing thresholds |
| Graph & TDA | [include/whitedns/core/AdvancedGraphTda.h](file:///e:/WhiteDNS/include/whitedns/core/AdvancedGraphTda.h) | Static snapshot `compute_persistence_0d` (Kruskal union-find H0, Betti-0 curve, Shannon entropy, triangle count, `euler_characteristic`), `DynamicLouvain`, `compute_dscore` | Spatiotemporal / zigzag persistence over time-varying BGP + DNS graphs, dynamic state detection from time series, hypergraph & log-filtration anomaly features |
| SR Linux Fabric | [labs/soar/configs/srlinux/srl-edge.cfg](file:///e:/WhiteDNS/labs/soar/configs/srlinux/srl-edge.cfg) | `whitedns-soar-block` IPv4 filter + `cpm-filter`, JSON-RPC 2.0 HTTPS (`172.31.254.0/24`), `gnmic set --dry-run` | Pre-commit atomic conflict/shadowing check, equivalence-class delta verification, dwell-time rate-limiting of gNMI/JSON-RPC `set`/delete commits |

> **Epistemic invariant preserved:** Per `PoisonProof.cpp`, no Bayes posterior, bandit score, game-theoretic payoff, or TDA feature may bypass `G_d ∧ G_r ∧ G_a` for poison confirmation or `require_3_gates` for automated enforcement in `labs/soar/respond.py`. Probabilistic and topological methods govern **probing priority, triage ordering, drift hysteresis, and post-confirmation mitigation sizing**.

---

## 1. Closed-Loop Defense, Control Stability, Hysteresis, Dwell Time, Lyapunov Drift-Plus-Penalty, and MPC

### 1.1 Universal Scheduling / Sample-Path Lyapunov Drift — `arXiv:1001.0960`
- **Paper:** Michael J. Neely (2010), *Universal Scheduling for Networks with Arbitrary Traffic, Channels, and Mobility*. [https://arxiv.org/abs/1001.0960](https://arxiv.org/abs/1001.0960)
- **Core finding:** Extends Lyapunov drift-plus-penalty (DPP) control from i.i.d./Markov stochastic arrivals to **arbitrary sample paths** with no distributional assumptions, proving deterministic backlog bounds and `O(1/V)` utility optimality with `O(V)` queue buildup.
- **Formulation:** For virtual/physical queues $Q_i(t) \ge 0$, quadratic Lyapunov function $L(\mathbf{Q}(t)) = \frac{1}{2}\sum_i Q_i(t)^2$, and single-slot drift $\Delta(t) = L(\mathbf{Q}(t+1)) - L(\mathbf{Q}(t))$:
  $$\Delta(t) + V p(t) \le B + \sum_i Q_i(t)\bigl[a_i(t) - b_i(t)\bigr] + V p(t)$$
  where $p(t)$ is the instantaneous penalty (e.g., false-positive disruption or rule-churn cost), $a_i(t)$ arrivals (unprocessed findings / pending ACL rules), $b_i(t)$ service (mitigations committed or probes executed), $B$ a bounded second-moment constant, and $V > 0$ the penalty-vs-backlog tradeoff parameter. Minimizing the RHS per slot yields:
  $$\alpha^*(t) = \arg\min_{\alpha \in \mathcal{A}(t)} \left[ V\,p(\alpha) - \sum_i Q_i(t)\,b_i(\alpha) \right]$$
- **WhiteDNS upgrade:** In `labs/soar/respond.py` (`evaluate_findings`), maintain two virtual queues per SR Linux node: (1) unresolved confirmed-threat queue $Q_{\text{threat}}(t)$ and (2) ACL rule-churn / TCAM-budget virtual queue $Q_{\text{churn}}(t)$ tracking excess commits above target rate $r_{\text{max}}$. Replace unconditional push with DPP admission control: push rule $\alpha$ only when its threat-reduction weight outweighs $V \cdot \text{cost}(\alpha) + Q_{\text{churn}}(t)\,\Delta\text{entries}(\alpha)$, handling adversarial traffic bursts without assuming stationary DNS arrivals.

### 1.2 DPP Convergence Time for Stochastic Optimization — `arXiv:1412.0791`
- **Paper:** Michael J. Neely (2014), *A Simple Convergence Time Analysis of Drift-Plus-Penalty for Stochastic Optimization and Convex Programs*. [https://arxiv.org/abs/1412.0791](https://arxiv.org/abs/1412.0791)
- **Core finding:** Provides tight `O(1/epsilon^2)` convergence-time bounds for DPP on stochastic convex programs with inequality constraints via virtual queue multipliers $Z_k(t)$, showing constraints are violated by at most `O(epsilon)` over finite windows $T$.
- **Formulation:** For time-average cost minimization $\min \bar{f}$ s.t. $\bar{g}_k \le 0$:
  $$Z_k(t+1) = \max\bigl[0,\; Z_k(t) + g_k(\alpha(t))\bigr]$$
  $$\alpha(t) = \arg\min_{\alpha \in \mathcal{A}} \left[ V f(\alpha) + \sum_{k} Z_k(t)\,g_k(\alpha) \right]$$
  Setting $V = 1/\epsilon$ and running for $T = \Theta(1/\epsilon^2)$ slots guarantees $\frac{1}{T}\sum_{t=0}^{T-1} f(\alpha(t)) \le f^* + O(\epsilon)$ and $\frac{1}{T}\sum_{t=0}^{T-1} g_k(\alpha(t)) \le O(\epsilon)$.
- **WhiteDNS upgrade:** In `AutomationEngine` (`TokenBucketLimiter`), add a dual virtual queue $Z_{\text{servfail}}(t)$ where $g_1(t) = \mathbb{I}[\text{SERVFAIL/Timeout}] - \rho_{\max}$ (e.g., $\rho_{\max} = 0.05$). As upstream resolver errors rise, $Z_{\text{servfail}}$ automatically inflates the effective penalty of probing that scope, converging to the maximum safe QPS without brittle hard-coded backoff constants.

### 1.3 Drift Plus Optimistic Penalty (Unknown Costs) — `arXiv:2509.03762`
- **Paper:** Sathwik Chadaga, Eytan Modiano (2025), *Drift Plus Optimistic Penalty: A Learning Framework for Stochastic Network Optimization with Improved Regret Bounds*. [https://arxiv.org/abs/2509.03762](https://arxiv.org/abs/2509.03762)
- **Core finding:** Couples Lyapunov DPP routing/scheduling with multi-armed bandit Lower Confidence Bounds (LCB) when edge/action costs are unknown, achieving sub-linear regret while preserving queueing stability.
- **Formulation:** Replace unknown penalty $c_e$ with its optimistic (LCB) estimate $\hat{c}_e^{\text{LCB}}(t) = \max\bigl(0,\, \hat{\mu}_e(t) - \sqrt{\frac{\beta \ln t}{N_e(t)}}\bigr)$ inside the DPP max-weight step:
  $$a^*(t) = \arg\max_{a \in \mathcal{A}} \left[ \sum_e w_e(t)\,a_e - V \sum_e \hat{c}_e^{\text{LCB}}(t)\,a_e \right]$$
  where $w_e(t)$ is the differential backlog weight on link/action $e$ and $N_e(t)$ is the sample count.
- **WhiteDNS upgrade:** For multi-vantage probing in `AutomationEngine` (choosing among resolvers/vantages with unknown latency or block-rate penalty) and multi-mechanism remediation in `respond.py` (RPZ vs Unbound `local-zone` vs SR Linux `acl-filter` vs `cpm-filter`), DPOP jointly balances backlog urgency $Q(t)$ against learned operational disruption cost.

### 1.4 Converse Lyapunov Results for Average Dwell-Time — `arXiv:2405.03560`
- **Paper:** Matteo Della Rossa, Aneel Tanwani (2024), *Converse Lyapunov Results for Stability of Switched Systems with Average Dwell-Time*. [https://arxiv.org/abs/2405.03560](https://arxiv.org/abs/2405.03560)
- **Core finding:** Establishes necessary and sufficient multiple-Lyapunov-function conditions for global asymptotic stability under **average dwell-time (ADT)** switching signals; crucially proves via counterexample that a minimum dwell time $\tau_d$ guaranteeing stability does **not** automatically imply stability under ADT with the same parameter $\tau_a = \tau_d$.
- **Formulation:** A piecewise-constant switching signal $\sigma : [0,\infty) \to \{1,\dots,M\}$ satisfies ADT $(\tau_a, N_0)$ if the number of switches $N_\sigma(s,t)$ in any interval $(s,t]$ satisfies:
  $$N_\sigma(s,t) \le N_0 + \frac{t - s}{\tau_a}, \qquad \tau_a > 0,\; N_0 \ge 1$$
  Multiple Lyapunov functions $\{V_p\}_{p=1}^M$ certify stability when $\dot{V}_p(x) \le -\lambda V_p(x)$ on mode $p$ and $V_q(x) \le \mu V_p(x)$ at switch $p \to q$, requiring:
  $$\tau_a > \frac{\ln \mu}{\lambda}$$
- **WhiteDNS upgrade:** Enforce **both** per-target minimum dwell time $\tau_d$ AND global ADT $(\tau_a, N_0)$ (a sliding-window switch counter) in `respond.py` before allowing an SR Linux `sequence-id` rule to toggle between `{enforced, rolled_back}` or a `DriftDetector` state to flip `{normal, shifted, drift_confirmed}`. Prevents controller oscillation ("policy flapping") when an adversary sends pulsed DNS anomalies near threshold.

### 1.5 Stabilization of Switched Affine Systems with Dwell-Time Constraint — `arXiv:2411.12939`
- **Paper:** Antonio Russo, Gian Paolo Incremona, Patrizio Colaneri (2024), *Stabilization of Switched Affine Systems With Dwell-Time Constraint*. [https://arxiv.org/abs/2411.12939](https://arxiv.org/abs/2411.12939)
- **Core finding:** Designs state-feedback switching laws with hard dwell-time constraint $\tau_d$ for switched affine systems $\dot{x} = A_{\sigma(t)}x + b_{\sigma(t)}$ using differential Lyapunov and Lyapunov-Metzler inequalities, providing guaranteed upper bounds on quadratic cost.
- **Formulation:** Using mode-dependent Lyapunov matrices $P_i \succ 0$ and Metzler matrix $\Pi = [\pi_{ij}]$ ($\pi_{ij} \ge 0$ for $i \ne j$, $\sum_j \pi_{ij} = 0$), a mode switch is permitted only after elapsed time $t - t_k \ge \tau_d$ and selects:
  $$\sigma(t_{k+1}) = \arg\min_{j \ne i} \left[ x(t)^\top P_j x(t) \right]$$
  subject to the differential Lyapunov inequality $\dot{P}_i(\tau) + A_i^\top P_i(\tau) + P_i(\tau) A_i + Q_i \preceq 0$ over $[0, \tau_d]$ and jump boundary $P_i(\tau_d) \preceq P_j(0)$ (practical stability to a bounded neighborhood of equilibrium for affine offsets $b_i \ne 0$).
- **WhiteDNS upgrade:** Model the defender's closed-loop mitigation modes (Mode 0: observe only, Mode 1: RPZ NXDOMAIN, Mode 2: SR Linux `acl-filter` drop, Mode 3: SR Linux `cpm-filter` + edge drop) as a discrete switched affine system where $b_i$ represents residual background attack/benign error. Only escalate or de-escalate after dwell timer $\tau_d$ expires and the candidate mode strictly reduces the quadratic state+control cost $x^\top P_j x$.

### 1.6 Hysteresis Switching Stabilization — `arXiv:2507.15191`
- **Paper:** Weichao Liang, Gaoyue Guo (2025), *Stabilization of jump-diffusion stochastic differential equations by hysteresis switching*. [https://arxiv.org/abs/2507.15191](https://arxiv.org/abs/2507.15191)
- **Core finding:** Establishes global asymptotic/exponential stabilization under random continuous noise plus discrete Poisson jumps using state-dependent **hysteresis switching** (dual thresholds / hysteresis band) with local Lyapunov conditions, preventing Zeno / infinitely fast chattering across switching boundaries.
- **Formulation:** Given hysteresis parameter $\varepsilon > 0$ and Lyapunov candidates $V_i(x)$, remain in active mode $i$ until:
  $$V_i(x(t)) > (1 + \varepsilon) \min_{j \ne i} V_j(x(t))$$
  upon which switch to $i' = \arg\min_j V_j(x(t))$.
  *Operational scalar adaptation (Schmitt-trigger hysteresis for `DriftDetector` & `respond.py`):*
  ```python
  # Replace single threshold T with (T_high, T_low) where T_low = T_high / (1 + eps)
  def hysteresis_step(state: bool, score: float, t_high: float, t_low: float,
                      now: float, last_switch: float, min_dwell: float) -> tuple[bool, float]:
      if now - last_switch < min_dwell:
          return state, last_switch
      if not state and score >= t_high:
          return True, now
      if state and score <= t_low:
          return False, now
      return state, last_switch
  ```
- **WhiteDNS upgrade:** Add dual-threshold hysteresis to `DriftDetector` in `AutomationEngine.cpp` (`js_threshold_high = 0.15`, `js_threshold_low = 0.10`; `z_threshold_high = 3.5`, `z_threshold_low = 2.5`) and TTL-renewal hysteresis in `respond.py`. Because DNS traffic exhibits Poisson-like bursts and sudden jumps (NXDOMAIN floods, anycast shifts), single-threshold switching chatters; hysteresis plus dwell time eliminates rapid ACL add/delete churn on Nokia SR Linux.

### 1.7 Adaptive Resilient MPC for DoS Mitigation — `arXiv:2402.18516`
- **Paper:** Raffaele Giuseppe Cestari, Stefano Longari, Stefano Zanero, Simone Formentin (2024), *Model Predictive Control with adaptive resilience for Denial-of-Service Attacks mitigation on a Regulated Dam*. [https://arxiv.org/abs/2402.18516](https://arxiv.org/abs/2402.18516)
- **Core finding:** Introduces an adaptive resilient MPC scheme for cyber-physical/SCADA control loops subjected to controller-to-actuator Denial-of-Service attacks, switching cleanly to buffered/safe fallback control trajectories during telemetry loss without unsafe overshoot.
- **Formulation:** Over receding horizon $N_p$, solve at each healthy step $k$:
  $$\min_{\mathbf{u}_{k:k+N_p-1}} \sum_{j=0}^{N_p-1} \Bigl(\|x_{k+j} - x_{\text{ref}}\|_Q^2 + \|u_{k+j}\|_R^2\Bigr) + \|x_{k+N_p} - x_{\text{ref}}\|_P^2$$
  $$\text{s.t. } x_{k+j+1} = f(x_{k+j}, u_{k+j}),\quad x_{k+j} \in \mathcal{X},\quad u_{k+j} \in \mathcal{U}$$
  When control-channel DoS blocks updates at $k+1$ (e.g., gNMI/JSON-RPC timeout to `srl-edge`), apply the cached predicted sequence $u_{k+j|k}$ while tightening constraints for the elapsed blackout duration, and trigger fail-safe terminal TTL expiry on the device itself.
- **WhiteDNS upgrade:** In `labs/soar/respond.py`, when `push_srlinux_jsonrpc` times out or returns HTTP 5xx during a management-plane DoS, do not silently discard state or endlessly retry. Store a horizon-bounded **rollback/enforcement plan** with hard `expires_utc` and exponential retry + backoff (`TokenBucketLimiter::exponential_backoff_sec`), preserving bounded enforcement even while the control channel (`172.31.254.10`) is degraded.

### 1.8 SDN-Assisted Network-Based Mitigation of Slow DDoS — `arXiv:1804.06750`
- **Paper:** Thomas Lukaseder, Lisa Maile, Benjamin Erb, Frank Kargl (2018), *SDN-Assisted Network-Based Mitigation of Slow DDoS Attacks*. [https://arxiv.org/abs/1804.06750](https://arxiv.org/abs/1804.06750)
- **Core finding:** Demonstrates closed-loop, server-agnostic mitigation of slow/low-rate attacks directly in the network plane via SDN switch statistics and dynamic rule installation, avoiding target-host instrumentation.
- **Formulation:** Monitor per-flow/per-prefix rate ratio $\rho_s(t) = B_s(t) / \max(1, C_s(t))$ (bytes per connection or DNS payload-to-query ratio) and connection duration $d_s(t)$ over rolling window $W$; trigger staged control action $u_s(t) \in \{\text{allow}, \text{rate\_limit}, \text{redirect/sinkhole}, \text{drop}\}$ when persistent exceedance holds for $K$ consecutive intervals (reducing transient false drops).
- **WhiteDNS upgrade:** Directly generalizes `labs/soar/respond.py` from binary `drop` (`action.drop.log = true` in `build_srlinux_jsonrpc_payload`) to **tiered mitigation** on SR Linux (policer / rate-limit entry for low-rate DNS tunneling/slow-drip anomalies before hard IPv4 drop, reserving hard drop for confirmed 3-gate poison/abuse findings).

*Additional verified control/MPC cross-reference:* `arXiv:2310.08680` (Milad Farsi, Shuhao Bian, Nasser L. Azad, Xiaobing Shi, Andrew Walenstein, 2023, *An Efficient Resilient MPC Scheme via Constraint Tightening against Cyberattacks: Application to Vehicle Cruise Control*) for constraint-tightening tubes under periodic DoS; `arXiv:0904.3795` (Longbo Huang, Michael J. Neely, 2009) for Lagrange-multiplier delay reduction in quadratic Lyapunov algorithms.

---

## 2. Formal Verification of ACLs, Firewalls, and Forwarding Plane

*Note on non-arXiv foundational venues:* Header Space Analysis (Kazemian, Varghese, McKeown, NSDI 2012), VeriFlow (Khurshid et al., NSDI 2013), NetPlumber (Kazemian et al., NSDI 2013), Atomic Predicates Verifier (Yang & Lam, ICNP 2013), and the firewall anomaly taxonomy (Al-Shaer & Hamed, INFOCOM 2004) are conference proceedings papers (not on arXiv). The seven papers below are all **verified arXiv preprints**.

### 2.1 BDD Encoding for Firewall & Router ACLs — `arXiv:cs/0008006`
- **Paper:** Scott Hazelhurst (2000), *Algorithms for Analysing Firewall and Router Access Lists*. [https://arxiv.org/abs/cs/0008006](https://arxiv.org/abs/cs/0008006)
- **Core finding:** Encodes ordered router/firewall ACL rule databases as Reduced Ordered Binary Decision Diagrams (ROBDDs) representing Boolean functions over packet header bit-vectors, enabling exact set queries (reachability, redundancy, equivalence, shadowed rules) without enumerating $2^{104}$ IPv4 5-tuple points.
- **Formulation:** Given ordered rules $r_1, r_2, \dots, r_n$ with match predicates $m_i : \{0,1\}^L \to \{0,1\}$ and binary actions $a_i \in \{\text{accept}, \text{deny}\}$, define cumulative first-match acceptance BDD $A_k$ and denied BDD $D_k$:
  $$A_0 = \bot,\quad D_0 = \bot$$
  $$A_i = A_{i-1} \lor \bigl(m_i \land \neg D_{i-1}\bigr) \text{ if } a_i = \text{accept},\quad D_i = D_{i-1} \lor \bigl(m_i \land \neg A_{i-1}\bigr) \text{ if } a_i = \text{deny}$$
  Rule $r_i$ is **completely shadowed / redundant** iff $m_i \land \neg (A_{i-1} \lor D_{i-1}) \equiv \bot$ (UNSAT).
- **WhiteDNS upgrade:** Add a pre-commit BDD/bit-interval pass to `build_srlinux_jsonrpc_payload()` in `labs/soar/respond.py` evaluating the **union** of static rules in `srl-edge.cfg` plus dynamic `whitedns-soar-block` entries and `protected_cidrs`. Block any `set` commit that leaves any protected asset header vector inside $D_n$ (e.g., an overlapping rule inadvertently dropping management `172.31.254.0/24` or resolver `198.51.100.2/32`).

### 2.2 Rectangle Geometry & $O(n^{3/2})$ Packet Filter Conflict Detection — `arXiv:cs/0010018`
- **Paper:** David Eppstein, S. Muthukrishnan (2000), *Internet Packet Filter Management and Rectangle Geometry*. [https://arxiv.org/abs/cs/0010018](https://arxiv.org/abs/cs/0010018)
- **Core finding:** Models each IPv4 rule `(src_range, dst_range, priority, action)` as a prioritized axis-aligned rectangle in 2D address space, giving near-linear-space packet classification and an $O(n^{3/2})$ exact **conflict detection** algorithm for intersecting rule rectangles with conflicting actions.
- **Formulation:** Represent rule $r_i$ as box $R_i = [s_i^-, s_i^+] \times [d_i^-, d_i^+] \subset [0, 2^{32}-1]^2$ with priority $p_i$ (lower `sequence-id` = higher priority in SR Linux) and action $a_i$. Two rules $(r_i, r_j)$ have an unresolved **overlap conflict** (not nested/subsumed) iff:
  $$\bigl(R_i \cap R_j \ne \emptyset\bigr) \;\land\; \bigl(R_i \not\subseteq R_j\bigr) \;\land\; \bigl(R_j \not\subseteq R_i\bigr) \;\land\; \bigl(a_i \ne a_j\bigr)$$
  More generally, for a 5-tuple box $B_i = \prod_{f \in \{\text{src}, \text{dst}, \text{sport}, \text{dport}, \text{proto}\}} [l_{i,f}, u_{i,f}]$, exact intersection is computed in $O(1)$ per pair:
  $$B_i \cap B_j \ne \emptyset \iff \forall f:\; \max(l_{i,f}, l_{j,f}) \le \min(u_{i,f}, u_{j,f})$$
- **WhiteDNS upgrade:** In `labs/soar/respond.py`, `is_ipv4_protected()` currently checks single-CIDR overlap only. Replace it with full 5-tuple box intersection (`src_ip`, `dst_ip`, `src_port`, `dst_port`, `proto`) against both `protected_cidrs` and existing ACL entries before generating `sequence-id` assignments, running in milliseconds with zero external dependencies (pure Python stdlib).

### 2.3 Static Code Analysis & Datalog for Firewall Policies — `arXiv:1102.1237`
- **Paper:** Vadim Zaliva (2011), *Applying static code analysis to firewall policies for the purpose of anomaly detection*. [https://arxiv.org/abs/1102.1237](https://arxiv.org/abs/1102.1237)
- **Core finding:** Compiles imperative firewall policy languages into a normalized intermediate representation (IR) and executes Datalog-style static analysis passes to detect dead/shadowed rules, redundant clauses, and policy anomalies across multi-chain rule sets.
- **Formulation:** Express rule precedence and reachability declaratively:
  ```prolog
  earlier(R1, R2) :- seq(R1, S1), seq(R2, S2), S1 < S2.
  shadowed(R2)    :- earlier(R1, R2), subsumes(R1, R2), action(R1, A1), action(R2, A2), A1 != A2.
  redundant(R2)   :- earlier(R1, R2), subsumes(R1, R2), action(R1, A),  action(R2, A).
  correlated(R1,R2) :- earlier(R1, R2), overlaps(R1, R2),
                       not subsumes(R1, R2), not subsumes(R2, R1),
                       action(R1, A1), action(R2, A2), A1 != A2.
  ```
- **WhiteDNS upgrade:** Compile SR Linux `acl-filter` (`whitedns-soar-block`), `cpm-filter`, BIND RPZ, and Unbound `local-zone` outputs into a **single shared policy IR** inside `respond.py`. Cross-layer anomalies (e.g., an RPZ `CNAME .` block contradicted by an Unbound forward/allow or an SR Linux `accept` rule at lower `sequence-id`) are detected before `--apply`.

### 2.4 SMT Model Checking of Stateful Middleboxes & Isolation — `arXiv:1409.7687`
- **Paper:** Aurojit Panda, Ori Lahav, Katerina J. Argyraki, Mooly Sagiv, Scott Shenker (2014), *Verifying Isolation Properties in the Presence of Middleboxes*. [https://arxiv.org/abs/1409.7687](https://arxiv.org/abs/1409.7687)
- **Core finding:** Formulates data-plane isolation verification in networks containing stateful middleboxes (stateful firewalls, NATs, caches) as SMT-decidable model checking, proving bounded-state isolation safety properties automatically.
- **Formulation:** Model packet forwarding as transition relation $(s', p') \in T_v(s, p)$ over middlebox state $s$ and packet header $p$. An isolation invariant $\text{Iso}(u, v)$ holds iff the SMT formula asserting reachability of $v$ from $u$ via a valid packet sequence $p_0, \dots, p_k$ is **UNSAT**:
  $$\neg \exists (p_0,\dots,p_k, s_0,\dots,s_k):\; \text{src}(p_0)=u \;\land\; \text{dst}(p_k)=v \;\land\; \bigwedge_{t=0}^{k-1} T(s_t, p_t, s_{t+1}, p_{t+1})$$
  (For stateless ACLs, $s_t$ vanishes and the SMT query reduces to QF_BV bit-vector satisfiability over `(src_ip, dst_ip, sport, dport, proto)`.)
- **WhiteDNS upgrade:** Export the compiled WhiteDNS policy IR as an optional Z3/SMT-LIB2 certificate file alongside `--srl-payload-out` to verify two invariants in CI (`labs/soar/tests/test_respond.py`): (1) management plane `172.31.254.0/24` stays isolated from untrusted subnets yet reachable from the controller; (2) no legitimate DNS port-53 reply path from `auth-lab` (`198.51.100.17/29`) to `rpz-unbound` (`198.51.100.9/29`) is broken by any dynamic block.

### 2.5 Representing Atoms in a Field of Sets (Fast Loop / Forwarding Verification) — `arXiv:1809.01896`
- **Paper:** Laurent Viennot, Yacine Boufkhad, Leonardo Linguaglossa, Fabien Mathieu, Diego Perino (2018), *Efficient Loop Detection in Forwarding Networks and Representing Atoms in a Field of Sets*. [https://arxiv.org/abs/1809.01896](https://arxiv.org/abs/1809.01896)
- **Core finding:** Studies minimal disjoint partitions (**atoms** / Packet Equivalence Classes) generated by forwarding/ACL predicates in a field of sets, accelerating loop detection and rule-change impact analysis compared to naive Header Space Analysis and VeriFlow/NetPlumber scans.
- **Formulation:** Given predicate family $\mathcal{P} = \{P_1, \dots, P_m\}$ over header universe $\mathcal{U}$, the atoms $\mathcal{A}(\mathcal{P})$ are the non-empty minimal intersections:
  $$a = \bigcap_{i=1}^m P_i^{b_i} \ne \emptyset, \qquad b_i \in \{0,1\},\; P_i^1 = P_i,\; P_i^0 = \mathcal{U}\setminus P_i$$
  Incrementally adding a new rule predicate $Q$ splits only atoms $a \in \mathcal{A}$ where $a \cap Q \ne \emptyset$ and $a \setminus Q \ne \emptyset$:
  $$\mathcal{A}' = \bigl(\mathcal{A} \setminus \{a\}\bigr) \cup \{a \cap Q,\; a \setminus Q\}$$
  Each atom obeys a single deterministic forwarding/drop path across the entire topology.
- **WhiteDNS upgrade:** Before pushing an incremental JSON-RPC `update` or `delete` on `srl-edge`, split only the impacted IPv4 prefix atoms (using sorted endpoint intervals in 1D IPv4 space for `O(|R| log |R|)`). Check reachability invariants exclusively on the newly split atoms — giving NetPlumber-like incremental verification in ~50 lines of stdlib Python or C++.

### 2.6 Pre-Deployment ACL Conflict Analysis for MUD Profiles — `arXiv:2107.06372`
- **Paper:** Vafa Andalibi, Eliot Lear, DongInn Kim, L. Jean Camp (2021), *On the Analysis of MUD-Files' Interactions, Conflicts, and Configuration Requirements Before Deployment*. [https://arxiv.org/abs/2107.06372](https://arxiv.org/abs/2107.06372)
- **Core finding:** Demonstrates automated pre-deployment conflict and interaction verification across declarative ACLs (RFC 8520 MUD files) sharing network infrastructure, catching cross-rule clashes and unmet configuration prerequisites before pushing rules to edge switches.
- **Formulation:** Compose device ACL policies $P_1, P_2, \dots, P_k$ into a multi-source set and compute pairwise overlap matrices over `(direction, proto, dst/src-prefix, port-range)` checking for incompatible actions and implicit deny-shadowing when merging independent controllers' rules.
- **WhiteDNS upgrade:** `labs/soar/respond.py` assigns `sequence_id` starting at `srl_sequence_start = 100` monotonically. When integrating WhiteDNS SOAR alongside static/operator ACL rules in `srl-edge.cfg` (or multiple WhiteDNS sensors), run pre-deployment interaction analysis separating WhiteDNS's reserved `sequence-id` band (`[1000, 9999]`) from operator rules (`[1, 999]`) and aborting `--apply` if any cross-band correlation conflict occurs.

### 2.7 VERCEL: Linear-Algebraic Verification & Rectification — `arXiv:2409.14341`
- **Paper:** Abhiram Singh, Sidharth Sharma, Ashwin Gumaste (2024), *VERCEL: Verification and Rectification of Configuration Errors with Least Squares*. [https://arxiv.org/abs/2409.14341](https://arxiv.org/abs/2409.14341)
- **Core finding:** Casts data-plane reachability verification and configuration-error rectification into linear algebra: packet headers become basis vectors, port forwarding tables form sparse matrices $\mathcal{A}$, and reachability reduces to checking if target header vector $b$ lies in $\operatorname{col}(\mathcal{A})$ via least squares — outperforming NetPlumber/VeriFlow/APV in speed and memory while synthesizing minimal repair edits.
- **Formulation:** Given forwarding matrix $\mathcal{A}$ (columns = forwarding/filter rules over atomic prefixes) and intended reachability/drop vector $b$:
  $$\hat{x} = \arg\min_x \|\mathcal{A} x - b\|_2^2 \implies r = \|\mathcal{A}\hat{x} - b\|_2$$
  $b \in \operatorname{col}(\mathcal{A})$ iff residual $r = 0$. When $r > 0$, the non-zero entries of residual vector $\mathcal{A}\hat{x} - b$ pinpoint the exact minimal prefix/rule edits needed to rectify blackholes or unauthorized leaks.
- **WhiteDNS upgrade:** For the Phase 2/3 Containerlab fabric (`leaf1`, `leaf2`, `spine1`, `srl-edge`), run a fast least-squares reachability matrix check post-`hijack.sh` or pre-SOAR-push to compute the **minimum-edit** ACL/route rectification vector instead of blind over-broad CIDR blocks.

---

## 3. ACL Conflict Taxonomy & Formal Proof Predicates (C++ / Python Ready)

Let each ordered ACL rule $r_i$ (lower `sequence-id` $s_i$ = higher priority, matching Nokia SR Linux `/acl/acl-filter` and `/acl/cpm-filter` semantics) be a tuple:
$$r_i = \langle s_i,\; \text{proto}_i,\; [l_{i,\text{src}}, u_{i,\text{src}}],\; [l_{i,\text{dst}}, u_{i,\text{dst}}],\; [l_{i,\text{sp}}, u_{i,\text{sp}}],\; [l_{i,\text{dp}}, u_{i,\text{dp}}],\; a_i \rangle$$
where every IPv4 CIDR `a.b.c.d/p` maps exactly to closed `uint32_t` interval $[l, u]$:
$$l = \text{ip} \mathbin{\&} \text{mask}(p), \qquad u = l \mathbin{|} \bigl(\neg\text{mask}(p)\bigr)$$
and port range (or `any` = `[0, 65535]`, protocol `any` = `[0, 255]`) is a closed `uint16_t`/`uint8_t` interval.

Define box predicates over the 5-dimensional header domain $H_i = \prod_{f=1}^5 [l_{i,f}, u_{i,f}]$:
- **Disjoint:** $\operatorname{Disj}(r_i, r_j) \iff \exists f:\; u_{i,f} < l_{j,f} \lor u_{j,f} < l_{i,f}$
- **Overlaps:** $\operatorname{Ovl}(r_i, r_j) \iff \forall f:\; \max(l_{i,f}, l_{j,f}) \le \min(u_{i,f}, u_{j,f})$
- **Subsumes ($H_i \supseteq H_j$):** $\operatorname{Sub}(r_i, r_j) \iff \forall f:\; l_{i,f} \le l_{j,f} \land u_{j,f} \le u_{i,f}$
- **Exact match ($H_i = H_j$):** $\operatorname{Eq}(r_i, r_j) \iff \operatorname{Sub}(r_i, r_j) \land \operatorname{Sub}(r_j, r_i)$
- **Strictly subsumes ($H_i \supsetneq H_j$):** $\operatorname{SSub}(r_i, r_j) \iff \operatorname{Sub}(r_i, r_j) \land \neg\operatorname{Eq}(r_i, r_j)$

| Anomaly / Relation ($s_i < s_j$) | Exact Formal Predicate | Security / Operational Effect | Required SOAR Action (`respond.py` / SR Linux) |
| --- | --- | --- | --- |
| **Shadowing** (hard conflict) | $\operatorname{Sub}(r_i, r_j) \land (a_i \ne a_j)$ | Rule $r_j$ is **dead/unreachable**; higher-priority $r_i$ intercepts every matching packet with opposite action. Example: `allow 198.51.100.0/24` at seq 50 shadows `drop 198.51.100.42/32` at seq 100. | **Fail closed / alert.** If $r_j$ is a newly confirmed block, do NOT claim enforcement succeeded; report `shadowed_by: seq_i` in audit log. |
| **Redundancy (exact)** | $\operatorname{Eq}(r_i, r_j) \land (a_i = a_j)$ | Duplicate rule; wastes TCAM / `cpm-filter` slots. | Deduplicate / coalesce; keep single entry with $\max(\text{expires\_utc})$ and merged provenance digests. |
| **Redundancy (subsumed)** | $\operatorname{SSub}(r_i, r_j) \land (a_i = a_j)$ | Broad rule $r_i$ already applies same action to all packets of $r_j$. | Skip inserting $r_j$ unless $r_i$ has shorter TTL than $r_j$ (in which case track lease dependency so expiry of $r_i$ re-instates $r_j$). |
| **Reverse Redundancy** (post-shadowed same-action) | $\operatorname{SSub}(r_j, r_i) \land (a_i = a_j)$ | Earlier narrow rule $r_i$ is redundant once broader same-action $r_j$ is present (provided no conflicting rule sits between $s_i$ and $s_j$). | Safe to compact $r_i$ during periodic ACL garbage collection **iff** $\forall k \in (s_i, s_j): \operatorname{Disj}(r_i, r_k) \lor a_k = a_i$. |
| **Generalization** | $\operatorname{SSub}(r_j, r_i) \land (a_i \ne a_j)$ | Intentional exception pattern: narrow rule $r_i$ carves out an exception from broader later rule $r_j$ (e.g., seq 10 `accept` DNS server `/32`, seq 100 `drop` subnet `/24`). | **Allow with audit flag** (`generalization_exception`) — never reorder $r_j$ above $r_i$. |
| **Correlation** (partial conflict) | $\operatorname{Ovl}(r_i, r_j) \land \neg\operatorname{Sub}(r_i, r_j) \land \neg\operatorname{Sub}(r_j, r_i) \land (a_i \ne a_j)$ | Neither rule contains the other; intersection box $H_i \cap H_j \ne \emptyset$ takes $a_i$ silently depending solely on sequence ordering (e.g., `src=10.0.0.0/24, dp=any, drop` vs `src=10.0.0.5/32, dp=53, accept` or cross-band rules). | **Quarantine & emit split witness** $H_{\text{wit}} = H_i \cap H_j$. Require explicit precedence policy or split into disjoint non-overlapping rules before pushing to SR Linux. |
| **Multi-rule Masking** (collective shadowing) | $\neg\exists i < j: \operatorname{Sub}(r_i, r_j)$, yet $H_j \subseteq \bigcup_{i < j} H_i$ | No single rule shadows $r_j$, but the union of earlier rules covers 100% of $H_j$ (e.g., `/25` + `/25` covering `/24`). | Detect via BDD / interval subtraction: $H_{\text{rem}} := H_j \setminus \bigcup_{i < j} H_i$; if $H_{\text{rem}} = \emptyset$, $r_j$ is collectively shadowed. |

### Reference Implementation Predicates (Python stdlib & C++20)

```python
from dataclasses import dataclass
import ipaddress

@dataclass(frozen=True)
class AclRule:
    seq: int
    proto: tuple[int, int]   # (0, 255) for any
    src: tuple[int, int]     # inclusive uint32 IPv4 range
    dst: tuple[int, int]
    sport: tuple[int, int]   # (0, 65535) for any
    dport: tuple[int, int]
    action: str              # "accept" | "drop" | "rate_limit"

def cidr_to_interval(cidr: str) -> tuple[int, int]:
    net = ipaddress.IPv4Network(cidr, strict=False)
    return int(net.network_address), int(net.broadcast_address)

def _boxes(r: AclRule) -> tuple[tuple[int, int], ...]:
    return (r.proto, r.src, r.dst, r.sport, r.dport)

def overlaps(a: AclRule, b: AclRule) -> bool:
    return all(max(lo1, lo2) <= min(hi1, hi2) for (lo1, hi1), (lo2, hi2) in zip(_boxes(a), _boxes(b)))

def subsumes(a: AclRule, b: AclRule) -> bool:
    return all(lo1 <= lo2 and hi2 <= hi1 for (lo1, hi1), (lo2, hi2) in zip(_boxes(a), _boxes(b)))

def classify_pair(earlier: AclRule, later: AclRule) -> str:
    """Requires earlier.seq < later.seq."""
    if not overlaps(earlier, later):
        return "disjoint"
    e_sub_l = subsumes(earlier, later)
    l_sub_e = subsumes(later, earlier)
    same = earlier.action == later.action
    if e_sub_l and l_sub_e:
        return "redundant_exact" if same else "shadowed_exact"
    if e_sub_l:
        return "redundant_subsumed" if same else "shadowed"
    if l_sub_e:
        return "reverse_redundant_candidate" if same else "generalization"
    return "partial_overlap_same_action" if same else "correlation"
```

```cpp
#include <algorithm>
#include <array>
#include <cstdint>

struct Interval { uint32_t lo, hi; };
struct AclRule5D {
    int seq;
    std::array<Interval, 5> box; // {proto, src, dst, sport, dport}
    uint8_t action;              // 0=accept, 1=drop, 2=rate_limit
};

inline bool overlaps(const AclRule5D& a, const AclRule5D& b) {
    for (int f = 0; f < 5; ++f) {
        if (std::max(a.box[f].lo, b.box[f].lo) > std::min(a.box[f].hi, b.box[f].hi))
            return false;
    }
    return true;
}

inline bool subsumes(const AclRule5D& a, const AclRule5D& b) {
    for (int f = 0; f < 5; ++f) {
        if (a.box[f].lo > b.box[f].lo || b.box[f].hi > a.box[f].hi)
            return false;
    }
    return true;
}
```

---

## 4. Multi-Armed Bandits (UCB1, Thompson Sampling) & Active Probing under Query Budgets (`TokenBucketLimiter`)

*Note on non-arXiv foundational paper:* UCB1 (`index_j = mu_hat_j + sqrt(2 ln t / n_j)`, regret `O(sum_{i: Delta_i > 0} (ln T) / Delta_i)`) was introduced by Auer, Cesa-Bianchi, and Fischer (2002), *Machine Learning* 47(2–3), 235–256 (journal, non-arXiv). All seven papers below are **verified arXiv preprints**.

### 4.1 Analysis of Thompson Sampling — `arXiv:1111.1797`
- **Paper:** Shipra Agrawal, Navin Goyal (2011), *Analysis of Thompson Sampling for the multi-armed bandit problem*. [https://arxiv.org/abs/1111.1797](https://arxiv.org/abs/1111.1797)
- **Core finding:** Provides the first finite-time logarithmic regret bound for Beta-Bernoulli Thompson Sampling, validating randomized posterior matching against deterministic UCB1.
- **Formulation:** For each arm (target domain/subnet or resolver vantage) $k \in \{1,\dots,K\}$ with Beta prior $\operatorname{Beta}(\alpha_k, \beta_k)$ initialized to $(1,1)$:
  1. Sample $\theta_k(t) \sim \operatorname{Beta}(\alpha_k, \beta_k)$ independently.
  2. Probe $k^*(t) = \arg\max_k \theta_k(t)$ (subject to `TokenBucketLimiter::try_acquire`).
  3. Observe binary reward $r_t \in \{0,1\}$ (e.g., `1` if probe yields actionable state change: gate flip, anomaly confirmation, or EDE contradiction; `0` if redundant clean result).
  4. Update: $\alpha_{k^*} \leftarrow \alpha_{k^*} + r_t$, $\beta_{k^*} \leftarrow \beta_{k^*} + (1 - r_t)$.
- **WhiteDNS upgrade:** In `AutomationEngine`, maintain a per-`(target, qtype, vantage)` Beta posterior for **scheduling active follow-up probes** whenever the `TokenBucketLimiter` QPS cap is saturated. High-yield suspicious targets receive immediate probing bandwidth while clean targets are still explored smoothly without starving zero-day shifts.

### 4.2 Optimal Regret Bounds for Thompson Sampling — `arXiv:1209.3353`
- **Paper:** Shipra Agrawal, Navin Goyal (2012), *Further Optimal Regret Bounds for Thompson Sampling*. [https://arxiv.org/abs/1209.3353](https://arxiv.org/abs/1209.3353)
- **Core finding:** Proves asymptotically optimal problem-dependent regret matching the Lai–Robbins lower bound and the first near-optimal problem-independent bound $O(\sqrt{KT\ln T})$ (and Gaussian-prior variant for bounded continuous rewards).
- **Formulation:** For continuous bounded reward $r_t \in [0,1]$ (e.g., normalized `js_divergence` or information gain per DNS probe), use Gaussian Thompson Sampling with empirical mean $\hat{\mu}_k(t)$ and sample count $n_k(t)$:
  $$\tilde{\mu}_k(t) \sim \mathcal{N}\!\left(\hat{\mu}_k(t),\; \frac{1}{n_k(t) + 1}\right), \qquad k^*(t) = \arg\max_k \tilde{\mu}_k(t)$$
- **WhiteDNS upgrade:** Replaces uniform round-robin probing across large DNS zone lists when continuous telemetry signals (JS divergence delta, RTT MAD shift, TTL entropy delta) drive anomaly triage in `DriftDetector`.

### 4.3 Bandits with Knapsacks (BwK) — `arXiv:1305.2545`
- **Paper:** Ashwinkumar Badanidiyuru, Robert Kleinberg, Aleksandrs Slivkins (2013), *Bandits with Knapsacks*. [https://arxiv.org/abs/1305.2545](https://arxiv.org/abs/1305.2545)
- **Core finding:** Generalizes multi-armed bandits to multi-resource hard budget constraints (query count, egress bytes, latency/RTT budget, resolver load), introducing PrimalDualBwK and balanced-UCB algorithms with optimal $O(\sqrt{KT})$-type regret relative to the LP optimum.
- **Formulation:** Maximize $\sum_{t=1}^T r_t(a_t)$ subject to $d$ resource constraints $\sum_{t=1}^T c_{t,j}(a_t) \le B_j$ for $j=1,\dots,d$. The offline LP relaxation is:
  $$\max_{\mathbf{x} \ge 0} \sum_k \mu_k x_k \quad \text{s.t.} \quad \sum_k c_{k,j} x_k \le \frac{B_j}{T}\;\forall j,\;\; \sum_k x_k \le 1$$
  Primal-dual online selection picks the arm maximizing optimistic reward-to-shadow-cost ratio using multiplicative-weights dual variables $\lambda_j(t)$:
  $$a_t = \arg\max_{k} \frac{\text{UCB}_k(t)}{\sum_{j=1}^d \lambda_j(t)\,\text{LCB}_{k,j}(t)}$$
- **WhiteDNS upgrade:** Directly maps `TokenBucketLimiter` (QPS burst/refill), authoritative server rate-limits, and `srl-edge` JSON-RPC commit budget onto the $d$-resource knapsack vector $\mathbf{B}$. Unlike flat per-scope token buckets, BwK dynamically shifts budget toward targets with the highest **detection gain per packet/query and per SERVFAIL risk**.

### 4.4 Thompson Sampling for Budgeted MAB — `arXiv:1505.00146`
- **Paper:** Yingce Xia, Haifang Li, Tao Qin, Nenghai Yu, Tie-Yan Liu (2015), *Thompson Sampling for Budgeted Multi-armed Bandits*. [https://arxiv.org/abs/1505.00146](https://arxiv.org/abs/1505.00146)
- **Core finding:** Extends Thompson Sampling to random-cost budgeted bandits where pulling arm $k$ consumes random cost $c_k \in [0,1]$ (e.g., retries, TCP fallback on TC=1 truncation, DNSSEC chain walks) from total budget $B$, proving $O(\ln B)$ regret via **reward-per-unit-cost sampling**.
- **Formulation:** Maintain independent posteriors for reward $\theta_k^{(r)} \sim \operatorname{Beta}(\alpha_k, \beta_k)$ and cost $\theta_k^{(c)} \sim \operatorname{Beta}(\gamma_k, \delta_k)$ (normalized by max probe cost $C_{\max}$, e.g., max DNSSEC chain queries):
  $$k^*(t) = \arg\max_{k:\; \text{remaining } B_t \ge c_{\text{est}}} \frac{\theta_k^{(r)}(t)}{\max\bigl(\theta_k^{(c)}(t),\; \varepsilon\bigr)}$$
- **WhiteDNS upgrade:** DNSSEC chain verification (`gate_dnssec`) costs more queries and timeouts than a single A-record probe, and truncated (`ProbeOutcome::Truncated`) answers force TCP retries. Sampling $\theta^{(r)}/\theta^{(c)}$ automatically accounts for variable query amplification cost inside `TokenBucketLimiter` so heavy targets cannot silently drain the probe budget.

### 4.5 Adversarial Bandits with Knapsacks — `arXiv:1811.11881`
- **Paper:** Nicole Immorlica, Karthik Abinav Sankararaman, Robert Schapire, Aleksandrs Slivkins (2018), *Adversarial Bandits with Knapsacks*. [https://arxiv.org/abs/1811.11881](https://arxiv.org/abs/1811.11881)
- **Core finding:** Removes stochastic assumptions on rewards and resource consumption so an adaptive adversary (e.g., attacker deliberately triggering `SERVFAIL`/timeouts to exhaust probing budget) cannot defeat the scheduler; guarantees bounded competitive ratio against the best fixed distribution.
- **Formulation:** Replace stochastic UCB/Beta updates with EXP3-style multiplicative weights over arms coupled with primal-dual resource penalty $\lambda_j(t)$:
  $$g_t(k) = r_t(k) - \sum_{j=1}^d \lambda_j(t)\,\frac{c_{t,j}(k)}{B_j/T}$$
  Include an explicit "no-probe / abstain" arm with $r = 0, \mathbf{c} = \mathbf{0}$ so the scheduler can conserve budget during intentional tarpit/storm windows.
- **WhiteDNS upgrade:** Protects `AutomationEngine` against **probe-exhaustion attacks** where malicious authoritative nameservers stall queries (`ProbeOutcome::Timeout` / `ServFail`) to blind active monitoring. Note: **never** drop an unresolved timeout as clean — `classify_probe_outcome` continues to mark throttled/timed-out scopes `inconclusive` (non-dismissal invariant).

### 4.6 Information-Relaxation Budgeted Thompson Sampling — `arXiv:2408.15535`
- **Paper:** Woojin Jeong, Seungki Min (2024), *Improving Thompson Sampling via Information Relaxation for Budgeted Multi-armed Bandits*. [https://arxiv.org/abs/2408.15535](https://arxiv.org/abs/2408.15535)
- **Core finding:** Fixes the myopia of standard Budgeted TS (which ignores remaining budget $B_t$ and horizon) using information-relaxation value adjustments, sharply cutting regret in small- and medium-budget regimes.
- **Formulation:** Draw posterior parameter sample $\tilde{\theta}_t$ and solve the hindsight shadow price $\tilde{\lambda}_t$ of the remaining budget $B_t$ under sampled parameters; select arm maximizing Lagrangian value:
  $$k^*(t) = \arg\max_k \Bigl[ \tilde{\mu}_k^{(r)}(t) - \tilde{\lambda}_t\,\tilde{\mu}_k^{(c)}(t) \Bigr]$$
- **WhiteDNS upgrade:** Ideal for **short incident-response windows** (e.g., 60-second probe burst after a `DriftDetector` trigger with hard cap $B = 200$ queries) where standard asymptotic bandits converge too slowly and waste early probes on low-value records.

### 4.7 Bandit-Guided Target Discovery (6Rover) — `arXiv:2401.07081`
- **Paper:** Zhichao Zhang, Zhaoxin Zhang, Yanan Cheng, Ning Li (2024), *6Rover: Leveraging Reinforcement Learning-based Address Pattern Mining Approach for Discovering Active Targets in IPv6 Unseeded Space*. [https://arxiv.org/abs/2401.07081](https://arxiv.org/abs/2401.07081)
- **Core finding:** Models active network probing resource allocation over sparse prefixes/patterns as a multi-armed bandit, concentrating probe budgets on high-yield address regions while preserving exploration under strict scan budgets.
- **Formulation:** Partition target space into structural prefix/pattern regions $S_1, \dots, S_M$ (e.g., DNS zones, NS glue ASNs, `/48` IPv6 or `/24` IPv4 blocks); allocate next probe batch to region maximizing bandit hit-rate index $\text{hits}(S_m) / \text{probes}(S_m) + c\sqrt{\ln T / \text{probes}(S_m)}$.
- **WhiteDNS upgrade:** When enumerating suspicious subdomains, anycast DNS peers, or IPv6 PTR/NS targets under strict `TokenBucketLimiter` caps, group arms by parent zone/ASN so budget concentrates automatically on active anomalous clusters rather than flat scanning.

---

## 5. Bayesian Decision Theory & Stackelberg / Cost-Sensitive Automated Blocking

### 5.1 Continuous Time Bayesian Networks for Intrusion Detection — `arXiv:1401.3851`
- **Paper:** Jing Xu, Christian R. Shelton (2014; orig. *JAIR* 2010), *Intrusion Detection using Continuous Time Bayesian Networks*. [https://arxiv.org/abs/1401.3851](https://arxiv.org/abs/1401.3851)
- **Core finding:** Models irregular, bursty network/host events without fixed discrete polling windows using Continuous Time Bayesian Networks (CTBNs), scoring anomalies via continuous-time log-likelihood ratio against normal transition-rate matrices.
- **Formulation:** For variable $X_i$ with parent state $u$, transitions follow conditional intensity matrix (CIM) $Q_{X_i|u}$ with off-diagonal rates $q_{x \to x'|u} \ge 0$ and diagonal $q_{x|u} = -\sum_{x' \ne x} q_{x \to x'|u}$. Log-likelihood of trajectory $\tau$ over $[0, T]$ is:
  $$\ell(\tau \mid \mathcal{M}) = \sum_i \sum_u \sum_x \left[ -q_{x|u}\,T[x|u] + \sum_{x' \ne x} M[x, x'|u]\,\ln q_{x \to x'|u} \right]$$
  where $T[x|u]$ is dwell time in state $x$ and $M[x,x'|u]$ is transition count.
- **WhiteDNS upgrade:** DNS poisoning and tunneling telemetry arrive at highly irregular intervals (sub-millisecond burst vs minutes of silence). Use $\ell(\tau \mid \mathcal{M}_{\text{attack}}) - \ell(\tau \mid \mathcal{M}_{\text{normal}})$ as a calibrated **evidence weight** feeding `AlertDeduplicator` / triage priority — never overriding `PoisonProof`'s `G_d ∧ G_r ∧ G_a` gate.

### 5.2 Optimal Anomaly-Detection Thresholds in Adversarial Environments — `arXiv:1606.06707`
- **Paper:** Amin Ghafouri, Waseem Abbas, Aron Laszka, Yevgeniy Vorobeychik, Xenofon Koutsoukos (2016), *Optimal Thresholds for Anomaly-Based Intrusion Detection in Dynamical Environments*. [https://arxiv.org/abs/1606.06707](https://arxiv.org/abs/1606.06707)
- **Core finding:** Formulates threshold selection for anomaly detectors as a Stackelberg game where the defender commits to detection thresholds balancing attack damage against false-alarm operational cost, and a strategic attacker picks the optimal evasion/attack intensity.
- **Formulation:** Defender commits to threshold $\tau$ (or dynamic schedule $\tau_t$) minimizing total expected loss against attacker best response $a^*(\tau)$:
  $$\min_{\tau} \Bigl[ C_{\text{FA}}\,\Pr(\text{alarm} \mid H_0, \tau) + C_{\text{MD}}\,\Pr(\text{miss} \mid a^*(\tau), \tau) + C_{\text{att}}\,L(a^*(\tau)) \Bigr]$$
  Classic Bayes-optimal decision rule (for fixed prior $\pi = P(H_1)$) triggers action `block` iff:
  $$\frac{P(\mathbf{x} \mid H_1)}{P(\mathbf{x} \mid H_0)} \ge \frac{1 - \pi}{\pi} \cdot \frac{C_{\text{FP}} - C_{\text{TN}}}{C_{\text{FN}} - C_{\text{TP}}} \iff p_{\text{post}}(\mathbf{x}) \ge \tau^* = \frac{C_{\text{FP}}}{C_{\text{FP}} + C_{\text{FN}}}$$
  (with zero cost for correct decisions $C_{\text{TN}} = C_{\text{TP}} = 0$).
- **WhiteDNS upgrade:** In `labs/soar/respond.py`, encode explicit asymmetric costs per asset class in `policy.example.json`:
  - `rpz_nxdomain` on arbitrary external leaf domain: low $C_{\text{FP}}$ (e.g., 1) vs $C_{\text{FN}} = 20$ $\implies \tau^* \approx 0.05$ post-confirmation for long TTL vs short TTL.
  - `srl_acl_filter` `/24`–`/16` prefix drop: high $C_{\text{FP}}$ (collateral benign hosts) $\implies$ require strict `/32` or 3-gate proof + higher $\tau^*$.
  - `srl_cpm_filter` entry: protects control plane itself, asymmetric outage cost if mis-scoped to `172.31.254.0/24` ($C_{\text{FP}} \to \infty$, enforced as hard block in `is_ipv4_protected`).
  *Again, this selects mitigation tier/TTL **after** epistemic gates pass; it never bypasses `G_d ∧ G_r ∧ G_a`.*

### 5.3 Bayesian Stackelberg Markov Games for Adaptive MTD — `arXiv:2007.10457`
- **Paper:** Sailik Sengupta, Subbarao Kambhampati (2020), *Multi-agent Reinforcement Learning in Bayesian Stackelberg Markov Games for Adaptive Moving Target Defense*. [https://arxiv.org/abs/2007.10457](https://arxiv.org/abs/2007.10457)
- **Core finding:** Models sequential defender-attacker interactions under incomplete knowledge of attacker type $\theta \in \Theta$ (prior $b(\theta)$) as a Bayesian Stackelberg Markov Game (BSMG) with switching cost for defender configuration moves, solved via Strong Stackelberg Q-learning.
- **Formulation:** At state $s$ with belief $b(\theta)$, defender chooses mixed strategy $\pi_d(s) \in \Delta(A_d)$ maximizing expected long-horizon return against each attacker type's best response $\text{BR}_\theta(\pi_d)$:
  $$\max_{\pi_d \in \Delta(A_d)} \sum_{\theta \in \Theta} b(\theta) \sum_{a_d \in A_d} \pi_d(a_d \mid s)\; Q_d^\theta\bigl(s, a_d, \text{BR}_\theta(\pi_d)\bigr)$$
  with Bayes update $b'(\theta) \propto b(\theta)\,\Pr(a_a \mid s, \theta)$ on observed adversary actions (e.g., domain rotation, IP hopping, retry storm).
- **WhiteDNS upgrade:** Accounts for **attacker adaptation** after an RPZ/ACL block (e.g., DGA domain churn vs fast-flux IP rotation vs BGP prefix hijacking). Tracks belief over attacker class to pick between domain-level RPZ, IP-level SR Linux ACL, or short-TTL rotating sinkhole with explicit switching-cost penalties.

### 5.4 Robust Stackelberg Game for Cyber-Security Investment — `arXiv:2103.16611`
- **Paper:** Pratishtha Shukla, Lu An, Aranya Chakrabortty, Alexandra Duel-Hallen (2021), *A Robust Stackelberg Game for Cyber-Security Investment in Networked Control Systems*. [https://arxiv.org/abs/2103.16611](https://arxiv.org/abs/2103.16611)
- **Core finding:** Solves a cost-based robust Stackelberg allocation game under bounded uncertainty about attacker capabilities/costs, guaranteeing worst-case resilience across networked control nodes.
- **Formulation:** Given defender budget $\sum_i x_i \le B_d$ and uncertain attacker type/cost lying in uncertainty set $\mathcal{U}$:
  $$\min_{\mathbf{x} \in \mathcal{X}} \max_{\mathbf{u} \in \mathcal{U}} \Bigl[ C_{\text{def}}(\mathbf{x}) + L\bigl(\mathbf{x}, \mathbf{a}^*(\mathbf{x}, \mathbf{u})\bigr) \Bigr]$$
- **WhiteDNS upgrade:** Allocates finite Nokia SR Linux TCAM/ACL entry budget (`max_srl_entries`) and `cpm-filter` slots across leaf interfaces (`ethernet-1/1..1/3`) under worst-case ambiguity over which prefix or ASN an attacker will target next.

### 5.5 Adaptive Honeypot Allocation via Bayesian Stackelberg Games — `arXiv:2505.16043`
- **Paper:** Dongyoung Park, Gaby G. Dagher (2025), *Adaptive Honeypot Allocation in Multi-Attacker Networks via Bayesian Stackelberg Games*. [https://arxiv.org/abs/2505.16043](https://arxiv.org/abs/2505.16043)
- **Core finding:** Models concurrent adversaries on directed network graphs via multi-follower Bayesian Stackelberg optimization with dynamic belief updates directly from IDS logs, outperforming static placement against multi-stage lateral attacks.
- **Formulation:** Maintain per-attacker belief distribution $\beta_m^{(t)}(\theta)$ updated via IDS/DNS likelihoods after each observation window $t$; compute mixed defensive commitment maximizing expected utility summed across concurrent attackers $m = 1, \dots, M$ subject to node budget.
- **WhiteDNS upgrade:** Supports redirecting **inconclusive** / single-gate suspicious DNS clients (those failing `require_3_gates` in `respond.py`) to an isolated **sinkhole/honeypot resolver** rather than hard-dropping them — gathering additional corroborating telemetry to resolve `G_r` / `G_a` without risking legitimate-traffic outage.

### 5.6 Decision-Aware Trust Signal Alignment for SOC Alert Triage — `arXiv:2601.04486`
- **Paper:** Israt Jahan Chowdhury, Md Abu Yousuf Tanvir (2026), *Decision-Aware Trust Signal Alignment for SOC Alert Triage*. [https://arxiv.org/abs/2601.04486](https://arxiv.org/abs/2601.04486)
- **Core finding:** Aligns calibrated confidence estimates, uncertainty cues, and cost-sensitive decision thresholds in SOC alert triage pipelines to reduce alert fatigue and asymmetric error losses (missed incidents vs wasted analyst investigations).
- **Formulation:** Expected decision loss of action $a \in \{\text{auto\_block}, \text{escalate\_human}, \text{defer\_probe}, \text{suppress}\}$ given calibrated probability $\hat{p}$ and epistemic uncertainty $u$:
  $$a^* = \arg\min_{a} \Bigl[ \hat{p}\,L(a, 1) + (1 - \hat{p})\,L(a, 0) + \gamma\,\mathbb{I}[a = \text{auto\_block}]\,u \Bigr]$$
  where $\gamma > 0$ penalizes autonomous blocking under high epistemic uncertainty (e.g., timeouts, truncated DNS answers, or missing gates).
- **WhiteDNS upgrade:** Directly formalizes the **4-action triage matrix** for `labs/soar/respond.py` and `AutomationEngine::AutomationEvent`:
  - `confirmed (3/3 gates) ∧ low u` → `auto_block` (subject to ACL conflict check & hysteresis)
  - `high p ∧ missing gate (high u)` → `defer_probe` (queued into BwK/TS active prober)
  - `ambiguous / protected asset overlap` → `escalate_human` (never silent drop)
  - `clean ∧ low u ∧ expect_records satisfied` → `suppress` (with TTL expiry).

---

## 6. Dynamic / Temporal TDA & Persistent Homology on Routing + DNS Attack Graphs

### 6.1 Spatio-Temporal Persistent Homology for Dynamic Metric Spaces — `arXiv:1812.00949`
- **Paper:** Woojin Kim, Facundo Mémoli (2018), *Spatio-temporal Persistent Homology for Dynamic Metric Spaces*. [https://arxiv.org/abs/1812.00949](https://arxiv.org/abs/1812.00949)
- **Core finding:** Extends standard static Vietoris–Rips filtration stability to **time-evolving metric spaces** (dynamic graphs/trajectories) using a three-parameter spatiotemporal filtration (spatial scale $\delta$, time window center $t$, window radius $\varepsilon$), establishing interleaving stability guarantees.
- **Formulation:** Given dynamic graph/metric space $\gamma(t) = (X, d_t)$, construct the temporal Rips complex at $(t, \varepsilon, \delta)$:
  $$\sigma \in \mathcal{R}_\delta^{t,\varepsilon}(\gamma) \iff \forall x, y \in \sigma:\; \sup_{s \in [t-\varepsilon,\, t+\varepsilon]} d_s(x, y) \le \delta$$
  (or the dual existence complex using $\inf_s d_s(x,y) \le \delta$). Resulting persistence invariants are Lipschitz-stable under perturbations in both topology weights and event timestamps.
- **WhiteDNS upgrade:** Upgrades `compute_persistence_0d()` in `AdvancedGraphTda.h` from isolated single-snapshot Kruskal filtrations to **sliding spatiotemporal windows** over DNS resolver–authoritative–client graphs and BGP AS-path distance graphs. Transient single-packet jitter disappears automatically while persistent attack structures (fast-flux loops, coordinated NXDOMAIN relays, route-hijack triangles) survive across $\varepsilon$.

### 6.2 Persistent Homology of Complex Networks for Dynamic State Detection — `arXiv:1904.07403`
- **Paper:** Audun Myers, Elizabeth Munch, Firas A. Khasawneh (2019), *Persistent Homology of Complex Networks for Dynamic State Detection*. [https://arxiv.org/abs/1904.07403](https://arxiv.org/abs/1904.07403)
- **Core finding:** Converts univariate/multivariate time series into weighted complex networks (ordinal partition networks, k-NN graphs), computes $H_0$/$H_1$ persistence diagrams, and extracts bottleneck distance / persistence entropy to distinguish normal periodic regimes from chaotic/anomalous transitions.
- **Formulation:** Given discrete time series $\{x_t\}$, embed delay vectors $\mathbf{v}_t = (x_t, x_{t+\tau}, \dots, x_{t+(m-1)\tau})$, build weighted transition/proximity graph $G$, compute persistence diagram $D(G) = \{(b_i, d_i)\}$, and track normalized **persistence entropy**:
  $$E_{\text{pers}}(D) = -\sum_{i} p_i \ln p_i, \qquad p_i = \frac{d_i - b_i}{\sum_j (d_j - b_j)}$$
  plus bottleneck distance $d_B(D_t, D_{\text{base}}) = \inf_\eta \sup_{x \in D_t} \|x - \eta(x)\|_\infty$ against baseline diagram $D_{\text{base}}$.
- **WhiteDNS upgrade:** `TdaReport` in `AdvancedGraphTda.h` already computes `persistence_entropy`! Feed DNS query RTT / NXDOMAIN-ratio / BGP-update-rate time series into an ordinal-partition graph and compare rolling $d_B(D_t, D_{\text{base}})$ and $|E_{\text{pers}}(D_t) - E_{\text{pers}}(D_{\text{base}})|$ inside `DriftDetector` as an auxiliary structural-drift feature (strictly flagged as an indicator, never standalone confirmation).

### 6.3 Computing Zigzag Persistence on Graphs in Near-Linear Time — `arXiv:2103.07353`
- **Paper:** Tamal K. Dey, Tao Hou (2021), *Computing Zigzag Persistence on Graphs in Near-Linear Time*. [https://arxiv.org/abs/2103.07353](https://arxiv.org/abs/2103.07353)
- **Core finding:** Proves that $H_0$ and $H_1$ **zigzag persistence** (where graph edges can be both **inserted and deleted** over time, unlike monotone Rips filtrations) can be computed in near-linear time $O(m \log^2 n)$ / $O(m \log^4 n)$ using dynamic tree data structures (link-cut / Euler-tour trees), making streaming temporal graph TDA practical.
- **Formulation:** Given a dynamic stream of edge additions ($\hookrightarrow$) and deletions ($\hookleftarrow$) forming a zigzag filtration:
  $$G_0 \hookrightarrow G_1 \hookleftarrow G_2 \hookrightarrow \cdots \hookleftarrow G_m$$
  compute the unique interval decomposition $\bigoplus_{[b, d]} \mathbb{I}[b, d]$ of $H_0$ (components splitting/merging) and $H_1$ (routing/CNAME/redirect cycles appearing and disappearing).
- **WhiteDNS upgrade:** Crucial for **BGP withdrawal + re-announcement** streams (`labs/fabric/scripts/hijack.sh`) and transient DNS CNAME/fast-flux graphs where edges constantly disappear as TTLs expire. Replaces batch re-running of `compute_persistence_0d()` with incremental add/delete tracking alongside `DynamicLouvain::update_edge()`.

### 6.4 Temporal Network Analysis Using Zigzag Persistence — `arXiv:2205.11338`
- **Paper:** Audun Myers, David Muñoz, Firas Khasawneh, Elizabeth Munch (2022), *Temporal Network Analysis Using Zigzag Persistence*. [https://arxiv.org/abs/2205.11338](https://arxiv.org/abs/2205.11338)
- **Core finding:** Formulates sliding-window union-graph zigzag filtrations directly for temporal networks, demonstrating that zigzag persistence barcodes expose transient structural changes (emerging hubs, disappearing bridges, periodic loops) missed by static aggregated snapshots.
- **Formulation:** Slice event stream into windows $G_i = G([t_i, t_i + w])$ with overlap stride $\Delta t < w$. Build the union-bridged zigzag sequence:
  $$G_0 \hookrightarrow G_0 \cup G_1 \hookleftarrow G_1 \hookrightarrow G_1 \cup G_2 \hookleftarrow G_2 \hookrightarrow \cdots$$
  Compute Betti-0/Betti-1 barcodes tracking exact birth timestamp $t_b$ and death timestamp $t_d$ of each connected component or cycle; anomalous bursts appear as short-lived high-multiplicity clusters or persistent anomalous $H_1$ loops.
- **WhiteDNS upgrade:** Add a `compute_windowed_zigzag()` driver in `AdvancedGraphTda` feeding Zeek DNS JSON logs (`labs/dns/fixtures/zeek-*.json`) and SR Linux gNMI/BGP table diffs: consecutive windows bridged by $G_i \cup G_{i+1}$ preserve identity of CNAME redirect loops and BGP AS-path detours across TTL expiry boundaries.

### 6.5 Topological Data Analysis for Anomaly Detection in Host-Based Logs — `arXiv:2204.12919`
- **Paper:** Thomas Davies (2022), *Topological Data Analysis for Anomaly Detection in Host-Based Logs*. [https://arxiv.org/abs/2204.12919](https://arxiv.org/abs/2204.12919)
- **Core finding:** Constructs simplicial-complex filtrations directly from categorical security event logs (avoiding fragile hand-engineered sequence features) and shows persistent homology summaries produce compact, interpretable anomaly vectors.
- **Formulation:** Treat each log window as a bipartite/co-occurrence complex where vertices are entity tokens (host, domain label, qtype, rcode/EDE) and a $k$-simplex is included at filtration threshold $\tau$ when normalized co-occurrence count exceeds $\tau$; summarize by persistence landscape / Betti curves $\beta_k(\tau)$ vectorized over fixed bins.
- **WhiteDNS upgrade:** Directly parallels `TdaReport::betti0_curve` and `filtration_thresholds` in `AdvancedGraphTda.h`. Apply the same fixed-bin Betti-0/1 vectorization to Suricata EVE (`labs/dns/fixtures/suricata-eve.json`) + Zeek DNS logs to detect multi-host coordinated anomalies before individual signatures match.

### 6.6 Hypergraph Topological Features for Autoencoder-Based IDS — `arXiv:2312.00023`
- **Paper:** Bill Kay et al. (2023), *Hypergraph Topological Features for Autoencoder-Based Intrusion Detection for Cybersecurity Data* (`PHANTOM`). [https://arxiv.org/abs/2312.00023](https://arxiv.org/abs/2312.00023)
- **Core finding:** Shows pairwise graphs lose multi-way relationships intrinsic to network flows/logs; building **hypergraphs** (multi-way edges linking src, dst, domain, port, protocol, ASN simultaneously) and extracting persistent-homology features yields noise-robust intrusion detection signals.
- **Formulation:** Represent each DNS/flow event window as hypergraph $\mathcal{H} = (V, \mathcal{E})$ where hyperedge $e \in \mathcal{E}$ connects all attributes of a transaction (or all domains sharing an IP + ASN + TTL bucket). Form the $s$-walk / Dowker dual simplicial complex $\mathcal{K}(\mathcal{H})$ where simplices capture $s$-overlapping hyperedges; compute $H_0, H_1$ persistence intervals and flag anomalies via reconstruction error of topological summary vector $\mathbf{z}_t$.
- **WhiteDNS upgrade:** Fast-flux and DNS-tunnel campaigns are inherently **multi-way** (`{client_ip, resolver, qname_sld, rdata_ip, asn, ede_code}`). Projecting into a bipartite/hypergraph complex before computing `compute_persistence_0d` and `beta1_flag_lower_bound` preserves multi-way co-membership lost when flattening to simple pairwise edges.

### 6.7 Hybrid TDA + Temporal Sequence Intrusion Detection — `arXiv:2606.31619`
- **Paper:** Amar Jeet, Bhaskar Ranjan Karn, Dinesh Kumar (2026), *Hybrid Topological Data Analysis and LSTM Networks for Enhanced Network Intrusion Detection Using CIC-IDS2017 Dataset*. [https://arxiv.org/abs/2606.31619](https://arxiv.org/abs/2606.31619)
- **Core finding:** Combines windowed persistent homology features (persistence diagrams, Betti curves, persistence entropy) with temporal sequence modeling (LSTM) on CIC-IDS2017 traffic, improving detection of DDoS, port scans, and botnet patterns over either TDA-only or sequence-only baselines.
- **Formulation:** Extract per-window topological feature vector:
  $$\mathbf{f}_t = \bigl[\beta_0(\tau_1),\dots,\beta_0(\tau_B),\; E_{\text{pers}}^{(0)}(t),\; \beta_1^{\text{lb}}(t),\; \chi(t),\; \max_i (d_i - b_i)\bigr]$$
  and track temporal evolution $\mathbf{h}_t = g(\mathbf{h}_{t-1}, \mathbf{f}_t)$ to detect multi-window attack ramp-ups (already cited directly inside [include/whitedns/core/AdvancedGraphTda.h](file:///e:/WhiteDNS/include/whitedns/core/AdvancedGraphTda.h)).
- **WhiteDNS upgrade:** Wire `TdaReport` fields directly into a fixed-length feature vector $\mathbf{f}_t$ exported via `AutomationEvent` (without violating zero-dependency C++ core — pure summary statistics + optional offline Python LSTM consumer) so `DriftDetector` sees temporal shape drift in addition to scalar JS divergence.

*Additional verified TDA cross-reference:* `arXiv:2401.10547` (Ziqi Yuan et al., 2024, *PhoGAD: Graph-based Anomaly Behavior Detection with Persistent Homology Optimization*) for persistent-homology boundary sharpening in heterophilic graphs.

---

## 7. Prioritized Implementation Roadmap for WhiteDNS

| Priority | Target File | Exact Change | Backing Verified arXiv IDs |
| --- | --- | --- | --- |
| **P0** | [labs/soar/respond.py](file:///e:/WhiteDNS/labs/soar/respond.py) | Add 5-tuple interval `classify_pair()` pre-commit check against `srl-edge.cfg` rules + `protected_cidrs`; reject/quarantine `shadowed` and `correlation` conflicts before emitting `JSON-RPC` / `gnmic` commands; reserve `sequence-id` band `[1000, 9999]`. | `cs/0008006`, `cs/0010018`, `1102.1237`, `2107.06372` |
| **P0** | [labs/soar/respond.py](file:///e:/WhiteDNS/labs/soar/respond.py) | Add per-target minimum dwell time $\tau_d$, global ADT sliding window $(\tau_a, N_0)$, and hysteresis band `(T_high, T_low)` + rollback fallback on JSON-RPC timeout (`--max-ttl-sec` terminal expiry). | `2405.03560`, `2411.12939`, `2507.15191`, `2402.18516` |
| **P1** | [include/whitedns/core/AutomationEngine.h](file:///e:/WhiteDNS/include/whitedns/core/AutomationEngine.h) / `.cpp` | Dual hysteresis thresholds in `DriftDetector`; virtual-queue $Z_{\text{servfail}}(t)$ in `TokenBucketLimiter`; Beta-Bernoulli / budgeted TS (`r/c`) probe selector for saturated QPS caps (keeping `classify_probe_outcome` non-dismissal intact). | `1001.0960`, `1412.0791`, `1111.1797`, `1505.00146`, `1305.2545`, `1811.11881` |
| **P1** | [labs/soar/respond.py](file:///e:/WhiteDNS/labs/soar/respond.py) & `policy.example.json` | Add cost-sensitive post-confirmation 4-action table (`auto_block`, `rate_limit`, `sinkhole_honeypot`, `escalate_human`) parameterized by `(C_FP, C_FN, u)` — strictly gated **after** `G_d ∧ G_r ∧ G_a` in `PoisonProof`. | `1606.06707`, `2007.10457`, `2505.16043`, `2601.04486`, `1804.06750` |
| **P2** | [include/whitedns/core/AdvancedGraphTda.h](file:///e:/WhiteDNS/include/whitedns/core/AdvancedGraphTda.h) | Add windowed zigzag filtration (`G_i -> G_i U G_{i+1} <- G_{i+1}`) and fixed-bin `TdaReport` feature vector $\mathbf{f}_t$ for Zeek/Suricata + BGP hijack/withdrawal streams. | `1812.00949`, `1904.07403`, `2103.07353`, `2205.11338`, `2204.12919`, `2312.00023`, `2606.31619` |
| **P2** | [labs/soar/tests/](file:///e:/WhiteDNS/labs/soar/tests/test_respond.py) | Add atomic-interval / SMT-LIB2 invariant check verifying mgmt isolation (`172.31.254.0/24`) and DNS reachability (`198.51.100.9/29 <-> 198.51.100.17/29`), plus VERCEL-style least-squares rectification prototype for Fabric labs. | `1409.7687`, `1809.01896`, `2409.14341` |

---

## 8. Verified arXiv Bibliography Index (35 Unique Primary IDs)

1. `1001.0960` — Neely (2010), *Universal Scheduling for Networks with Arbitrary Traffic, Channels, and Mobility*
2. `1412.0791` — Neely (2014), *A Simple Convergence Time Analysis of Drift-Plus-Penalty for Stochastic Optimization and Convex Programs*
3. `2509.03762` — Chadaga & Modiano (2025), *Drift Plus Optimistic Penalty: A Learning Framework for Stochastic Network Optimization with Improved Regret Bounds*
4. `2405.03560` — Della Rossa & Tanwani (2024), *Converse Lyapunov Results for Stability of Switched Systems with Average Dwell-Time*
5. `2411.12939` — Russo, Incremona & Colaneri (2024), *Stabilization of Switched Affine Systems With Dwell-Time Constraint*
6. `2507.15191` — Liang & Guo (2025), *Stabilization of jump-diffusion stochastic differential equations by hysteresis switching*
7. `2402.18516` — Cestari, Longari, Zanero & Formentin (2024), *Model Predictive Control with adaptive resilience for Denial-of-Service Attacks mitigation on a Regulated Dam*
8. `1804.06750` — Lukaseder, Maile, Erb & Kargl (2018), *SDN-Assisted Network-Based Mitigation of Slow DDoS Attacks*
9. `cs/0008006` — Hazelhurst (2000), *Algorithms for Analysing Firewall and Router Access Lists*
10. `cs/0010018` — Eppstein & Muthukrishnan (2000), *Internet Packet Filter Management and Rectangle Geometry*
11. `1102.1237` — Zaliva (2011), *Applying static code analysis to firewall policies for the purpose of anomaly detection*
12. `1409.7687` — Panda, Lahav, Argyraki, Sagiv & Shenker (2014), *Verifying Isolation Properties in the Presence of Middleboxes*
13. `1809.01896` — Viennot, Boufkhad, Linguaglossa, Mathieu & Perino (2018), *Efficient Loop Detection in Forwarding Networks and Representing Atoms in a Field of Sets*
14. `2107.06372` — Andalibi, Lear, Kim & Camp (2021), *On the Analysis of MUD-Files' Interactions, Conflicts, and Configuration Requirements Before Deployment*
15. `2409.14341` — Singh, Sharma & Gumaste (2024), *VERCEL: Verification and Rectification of Configuration Errors with Least Squares*
16. `1111.1797` — Agrawal & Goyal (2011), *Analysis of Thompson Sampling for the multi-armed bandit problem*
17. `1209.3353` — Agrawal & Goyal (2012), *Further Optimal Regret Bounds for Thompson Sampling*
18. `1305.2545` — Badanidiyuru, Kleinberg & Slivkins (2013), *Bandits with Knapsacks*
19. `1505.00146` — Xia, Li, Qin, Yu & Liu (2015), *Thompson Sampling for Budgeted Multi-armed Bandits*
20. `1811.11881` — Immorlica, Sankararaman, Schapire & Slivkins (2018), *Adversarial Bandits with Knapsacks*
21. `2408.15535` — Jeong & Min (2024), *Improving Thompson Sampling via Information Relaxation for Budgeted Multi-armed Bandits*
22. `2401.07081` — Zhang, Zhang, Cheng & Li (2024), *6Rover: Leveraging Reinforcement Learning-based Address Pattern Mining Approach for Discovering Active Targets in IPv6 Unseeded Space*
23. `1401.3851` — Xu & Shelton (2014; orig. *JAIR* 2010), *Intrusion Detection using Continuous Time Bayesian Networks*
24. `1606.06707` — Ghafouri, Abbas, Laszka, Vorobeychik & Koutsoukos (2016), *Optimal Thresholds for Anomaly-Based Intrusion Detection in Dynamical Environments*
25. `2007.10457` — Sengupta & Kambhampati (2020), *Multi-agent Reinforcement Learning in Bayesian Stackelberg Markov Games for Adaptive Moving Target Defense*
26. `2103.16611` — Shukla, An, Chakrabortty & Duel-Hallen (2021), *A Robust Stackelberg Game for Cyber-Security Investment in Networked Control Systems*
27. `2505.16043` — Park & Dagher (2025), *Adaptive Honeypot Allocation in Multi-Attacker Networks via Bayesian Stackelberg Games*
28. `2601.04486` — Chowdhury & Tanvir (2026), *Decision-Aware Trust Signal Alignment for SOC Alert Triage*
29. `1812.00949` — Kim & Mémoli (2018), *Spatio-temporal Persistent Homology for Dynamic Metric Spaces*
30. `1904.07403` — Myers, Munch & Khasawneh (2019), *Persistent Homology of Complex Networks for Dynamic State Detection*
31. `2103.07353` — Dey & Hou (2021), *Computing Zigzag Persistence on Graphs in Near-Linear Time*
32. `2205.11338` — Myers, Muñoz, Khasawneh & Munch (2022), *Temporal Network Analysis Using Zigzag Persistence*
33. `2204.12919` — Davies (2022), *Topological Data Analysis for Anomaly Detection in Host-Based Logs*
34. `2312.00023` — Kay et al. (2023), *Hypergraph Topological Features for Autoencoder-Based Intrusion Detection for Cybersecurity Data*
35. `2606.31619` — Jeet, Karn & Kumar (2026), *Hybrid Topological Data Analysis and LSTM Networks for Enhanced Network Intrusion Detection Using CIC-IDS2017 Dataset*

*(Additionally referenced inline as verified arXiv cross-references: `0904.3795`, `2310.08680`, and `2401.10547`.)*
