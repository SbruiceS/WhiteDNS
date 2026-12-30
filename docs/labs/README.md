# Containerlab & Nokia SR Linux — Research, Algorithms & Math Index

Deep arXiv literature review (**104 unique, directly verified arXiv papers**, zero overlap across the three pillars) mapping network emulation, streaming telemetry, queueing theory, formal verification, and closed-loop control directly onto **WhiteDNS** (`FabricMath`, `DnsMath`, `TunnelingGuard`, `PoisonProof`, `AutomationEngine`, `AdvancedGraphTda`, and `labs/`).

## Documents

| Doc | Scope | Verified arXiv Papers |
|---|---|---|
| [emulation.md](emulation.md) | Network digital twins, container/namespace emulation (`tc-netem`/eBPF), BGP anycast, hijacking, route leaks, MOAS, RPKI/ROV, differential DNS/DNSSEC testing, CI chaos & PCAP regression | **32** |
| [telemetry-math.md](telemetry-math.md) | Count-Min Sketch / CMS-CU, heavy hitters, sFlow error bounds, SPRT/CUSUM/GLR change-point detection, 1D Wasserstein & JSD, M/M/1/K + network calculus policing (`cpm-filter`), spectral GSP & Hodge Laplacians | **37** |
| [control-math.md](control-math.md) | Hysteresis / dwell-time / Lyapunov DPP / MPC stability, formal ACL shadowing/conflict predicates, UCB1/Thompson budgeted probing, Bayesian & Stackelberg blocking cost, dynamic/zigzag TDA | **35** |
| **Total** | | **104 unique** |

## Architecture: How Containerlab + SR Linux Power WhiteDNS

```mermaid
flowchart LR
  subgraph Twin["Containerlab + Nokia SR Linux Range (labs/)"]
    DNS["labs/dns: good / broken DNSSEC / oversized / rogue / Zeek"]
    FAB["labs/fabric: SR Linux leaf-spine + FRR BGP anycast + sFlow + netem"]
    SOAR["labs/soar: SR Linux edge + Unbound RPZ + JSON-RPC/gNMI"]
  end

  subgraph Core["WhiteDNS C++17 Core (FabricMath + Existing Modules)"]
    FM["FabricMath: CMS-CU, SPRT, Hysteresis, M/M/1/K, W1, Gao-Rexford, ACL, ECMP, UCB1, TwinFidelity"]
    PP["PoisonProof + FaultReport + ResolverEngine"]
    PI["PassiveIngest + TunnelingGuard + DnsKnowledgeGraph"]
  end

  DNS --> PI
  DNS --> PP
  FAB -->|"sFlow / gNMI / pcaps"| FM
  FM -->|"ACL check + policer sizing"| SOAR
  PP -->|"confirmed 3/3 only"| SOAR
  PI -->|"STIX / RPZ / JSON"| SOAR
```

## Implemented Code & Tests

| Component | Path | Algorithms / Purpose |
|---|---|---|
| C++17 library header | [FabricMath.h](../../include/whitedns/core/FabricMath.h) | `CountMinSketch` (CMS-CU + merge), `SprtDetector` (Bernoulli & Gaussian), `HysteresisController`, `analyze_policer` (M/M/1/K + Little's Law + token bucket), `wasserstein_1d`, `evaluate_bgp_path` (Gao-Rexford + MOAS + loop), `verify_acl_rules`, `analyze_ecmp_convergence`, `UcbProbeScheduler`, `digital_twin_fidelity` |
| C++17 implementation | [FabricMath.cpp](../../src/core/FabricMath.cpp) | Portable zero-dependency C++17 (no `__uint128_t`), integrated into `whitedns_core` and [whitedns.h](../../include/whitedns/whitedns.h) |
| C++17 unit tests | [test_fabric_math.cpp](../../tests/test_fabric_math.cpp) | Verified analytical bounds across all 10 primitives (**15/15** CTest suites passing) |
| Python ACL verifier | [acl_check.py](../../labs/soar/acl_check.py) | Exact CIDR/port-range shadowing, redundancy, and conflict checks before SR Linux JSON-RPC/gNMI push ([test_acl_check.py](../../labs/soar/tests/test_acl_check.py)) |
| Policer sizing tool | [policer-calc.py](../../labs/fabric/scripts/policer-calc.py) | Mirrors `analyze_policer()` for sizing SR Linux `cpm-filter` `distributed-policer` rates & burst limits |

### Full Research-to-Code Module Matrix (15 Parallel Agents)

| Source Doc | Module / Tool | Key Algorithms |
|---|---|---|
| [emulation.md](emulation.md) | [TwinChecks](../../include/whitedns/core/TwinChecks.h) | Two-sample KS ($D_{n,m}$ + p-value), UDP/TCP veth-offload RTT bias, TDF & `tc-netem` vs `ebpf-edt` advisor, twin gate |
| [emulation.md](emulation.md) | [RouteGuard](../../include/whitedns/core/RouteGuard.h) | RPKI/ROV VRP matcher (RFC 6811), anycast-aware MOAS, ASPA valley-free verifier, Peerlock, `NO_EXPORT` hidden hijack |
| [emulation.md](emulation.md) | [DnsOracle](../../include/whitedns/core/DnsOracle.h) | Differential ResolverFuzz oracle, correlated $k_{\mathrm{eff}}$, cross-zone `AD=1` bailiwick guard, KeyTrap cost, EDNS0 `>1232B` |
| [emulation.md](emulation.md) | [ChaosGate](../../include/whitedns/core/ChaosGate.h) | Bounded chaos blast-radius/TTL guard, relational pre/post config equivalence, temporal epoch F1 drift scorecard |
| [emulation.md](emulation.md) | Lab emulation tools | [check-twin.py](../../labs/fabric/scripts/check-twin.py), [check-oracle.py](../../labs/dns/scripts/check-oracle.py), [dnssec-paired.json](../../labs/dns/fixtures/dnssec-paired.json), [bfd-overlay.cfg](../../labs/fabric/configs/srlinux/bfd-overlay.cfg), [test_emul_tools.py](../../labs/fabric/tests/test_emul_tools.py) |
| [telemetry-math.md](telemetry-math.md) | [SketchPack](../../include/whitedns/core/SketchPack.h) | Count Sketch (turnstile), Misra-Gries, Space-Saving, HyperLogLog, sFlow unbiased variance/RSE & detection prob |
| [telemetry-math.md](telemetry-math.md) | [ChangeDetect](../../include/whitedns/core/ChangeDetect.h) | Page-Hinkley, log-space Shiryaev-Roberts, Windowed GLR, linear-time Kernel MMD-CUSUM, LOO-KDE CUSUM, Multi-Channel CUSUM |
| [telemetry-math.md](telemetry-math.md) | [TransportMetrics](../../include/whitedns/core/TransportMetrics.h) | 1D $W_2$, log-domain Sinkhorn-Knopp OT, Sliced-Wasserstein ($\mathrm{SW}_1$), AnoShift regime, Zipf-KL divergence |
| [telemetry-math.md](telemetry-math.md) | [NetCalculus](../../include/whitedns/core/NetCalculus.h) | Min-plus arrival/service curves, tandem delay/backlog, residual curves, RFC 2698 trTCM, log-space Erlang-C, effective bandwidth |
| [telemetry-math.md](telemetry-math.md) | [SpectralGraph](../../include/whitedns/core/SpectralGraph.h) | Combinatorial/normalized Laplacians, Jacobi eigen, GFT, Dirichlet energy, Hodge 1-Laplacian ($L_1$), LAD anomaly score |
| [control-math.md](control-math.md) | [StabilityCtrl](../../include/whitedns/core/StabilityCtrl.h) | Average Dwell-Time guard, Lyapunov Drift-Plus-Penalty, 1D Receding-Horizon MPC, Control Barrier Filter |
| [control-math.md](control-math.md) | [PolicyVerify](../../include/whitedns/core/PolicyVerify.h) | 5-tuple ACL taxonomy (Shadow/Exact/Subsumed/Generalization/Conflict), collective multi-rule masking, ternary matcher |
| [control-math.md](control-math.md) | [BanditProbe](../../include/whitedns/core/BanditProbe.h) | Beta Thompson Sampling, Bernoulli KL-UCB, Budgeted/Knapsack bandit, Sliding-Window UCB, disjoint LinUCB |
| [control-math.md](control-math.md) | [BayesDefense](../../include/whitedns/core/BayesDefense.h) | Log-odds Bayes fusion, 4-action cost minimizer (`Block` gated on 3/3), 2×2 Stackelberg SSE, Conformal Risk Control |
| [control-math.md](control-math.md) | [TemporalTda](../../include/whitedns/core/TemporalTda.h) | Kruskal $H_0$/$H_1$ barcode (`PersBar`), persistence landscapes, exact 1D/bipartite bottleneck distance, entropy, zigzag summary |

## Core Equations Quick Reference

- **Count-Min Sketch sizing:** $w = \lceil e/\varepsilon \rceil$, $d = \lceil \ln(1/\delta) \rceil$, $\hat{f}_i \le f_i + \varepsilon \|f\|_1$ w.p. $\ge 1 - \delta$.
- **Wald's SPRT bounds:** $A = \ln\frac{1-\beta}{\alpha}$, $B = \ln\frac{\beta}{1-\alpha}$, $\Lambda_n = \sum_{t=1}^n \ln\frac{p_1(x_t)}{p_0(x_t)}$.
- **M/M/1/K blocking & Little's Law:** $P_K = \frac{(1-\rho)\rho^K}{1-\rho^{K+1}}$ ($\rho \ne 1$), $P_K = \frac{1}{K+1}$ ($\rho = 1$), $L = \lambda_{\mathrm{eff}} W$, token-bucket envelope $\alpha(T) = b + rT$.
- **Exact 1D Wasserstein:** $W_1(P, Q) = \int_{-\infty}^{\infty} |F_P(x) - F_Q(x)|\,dx$.
- **ECMP balance & convergence:** $H_{\mathrm{norm}} = \frac{-\sum p_i \log_2 p_i}{\log_2 k}$, $t_{95} = -\ln(0.05)/\kappa$.
- **UCB1 probe scheduler:** $\mathrm{UCB}_i = \hat{\mu}_i + c\sqrt{\frac{\ln N}{n_i}}$.
- **Digital twin fidelity:** $F = 0.45\,R_{\mathrm{match}} + 0.30\,e^{-W_1/\sigma_t} + 0.25\,(1 - D_{\mathrm{JS}})$.
- **Hard epistemic invariant:** Probabilistic, spectral, TDA, and bandit scores remain *indicators* only; automated poison confirmation and active blocking still require all 3 gates ($G_d \land G_r \land G_a$).
