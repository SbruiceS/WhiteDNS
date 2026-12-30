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

## Core Equations Quick Reference

- **Count-Min Sketch sizing:** $w = \lceil e/\varepsilon \rceil$, $d = \lceil \ln(1/\delta) \rceil$, $\hat{f}_i \le f_i + \varepsilon \|f\|_1$ w.p. $\ge 1 - \delta$.
- **Wald's SPRT bounds:** $A = \ln\frac{1-\beta}{\alpha}$, $B = \ln\frac{\beta}{1-\alpha}$, $\Lambda_n = \sum_{t=1}^n \ln\frac{p_1(x_t)}{p_0(x_t)}$.
- **M/M/1/K blocking & Little's Law:** $P_K = \frac{(1-\rho)\rho^K}{1-\rho^{K+1}}$ ($\rho \ne 1$), $P_K = \frac{1}{K+1}$ ($\rho = 1$), $L = \lambda_{\mathrm{eff}} W$, token-bucket envelope $\alpha(T) = b + rT$.
- **Exact 1D Wasserstein:** $W_1(P, Q) = \int_{-\infty}^{\infty} |F_P(x) - F_Q(x)|\,dx$.
- **ECMP balance & convergence:** $H_{\mathrm{norm}} = \frac{-\sum p_i \log_2 p_i}{\log_2 k}$, $t_{95} = -\ln(0.05)/\kappa$.
- **UCB1 probe scheduler:** $\mathrm{UCB}_i = \hat{\mu}_i + c\sqrt{\frac{\ln N}{n_i}}$.
- **Digital twin fidelity:** $F = 0.45\,R_{\mathrm{match}} + 0.30\,e^{-W_1/\sigma_t} + 0.25\,(1 - D_{\mathrm{JS}})$.
- **Hard epistemic invariant:** Probabilistic, spectral, TDA, and bandit scores remain *indicators* only; automated poison confirmation and active blocking still require all 3 gates ($G_d \land G_r \land G_a$).
