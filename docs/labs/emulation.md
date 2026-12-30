# Network Emulation, BGP Anycast Security & Differential DNS Testing

Research synthesis for the **WhiteDNS** Containerlab and Nokia SR Linux (`25.3.3`) testbeds: [`labs/lab.clab.yml`](../../labs/lab.clab.yml), [`labs/dns`](../../labs/dns/README.md) (`whitedns-p1-dns`, `172.31.252.0/24`), [`labs/fabric`](../../labs/fabric/README.md) (`whitedns-p2-fabric`, `172.31.253.0/24`), and [`labs/soar`](../../labs/soar/README.md) (`whitedns-p3-soar`, `172.31.254.0/24`).

All **32 cited papers** below were retrieved and verified directly against `arxiv.org` records. Mathematical formulations marked *canonical* formalize the standard model referenced by the paper rather than quoting an unprinted display equation verbatim.

---

## 1. Summary Comparison Matrix

| Paper | Mechanism | WhiteDNS Module | SR Linux / Containerlab Feature | Priority |
| --- | --- | --- | --- | --- |
| [`2606.24853`](https://arxiv.org/abs/2606.24853) | Open-source NDT validation & virtualization-artifact triage | `ResolverEngine`, `labs/fabric` | Containerlab + Prometheus/Grafana telemetry parity | **P0** |
| [`2606.12963`](https://arxiv.org/abs/2606.12963) | Containerlab + FRR EVPN-VXLAN, ECMP, BFD | `labs/fabric` | `nokia_srlinux` ECMP + BFD fast failover for anycast | **P1** |
| [`2611.23826`](https://arxiv.org/abs/2611.23826) | MINLP topological data-plane isolation | `labs/fabric`, `labs/soar` | Isolated `wdlab*` mgmt networks, `cpm-filter`, `distributed-policer` | **P1** |
| [`2510.12458`](https://arxiv.org/abs/2510.12458) | Theory-to-practice NDT architecture (ComNetsEmu) | `labs/fabric`, `PassiveIngest` | Physical-to-virtual config & KPI sync loop | **P2** |
| [`1908.10980`](https://arxiv.org/abs/1908.10980) | Container-native SDN emulation vs Mininet contention | `labs/dns`, `labs/fabric` | Dedicated container namespaces per node (`wdlab*`) | **P2** |
| [`2208.05862`](https://arxiv.org/abs/2208.05862) | `tc-netem`/HTB scaling limits; eBPF EDT timing wheel | `labs/fabric`, `ResolverEngine` | Replace per-link `tc-netem` churn under >100 links | **P1** |
| [`2408.15581`](https://arxiv.org/abs/2408.15581) | eBPF `tc` egress EDT (`skb->tstamp`) + XDP ingress loss | `labs/fabric`, `ResolverEngine` | Trace-driven RTT/loss replay on `wd-probe` veths | **P1** |
| [`2512.16381`](https://arxiv.org/abs/2512.16381) | NIKA multi-vendor troubleshooting arena (incl. SR Linux) | `labs/fabric`, `labs/soar`, `FaultReport` | Automated fault-scenario grading on `ixrd2l`/`ixrd3` | **P1** |
| [`2606.04298`](https://arxiv.org/abs/2606.04298) | Root DNS vs CDN anycast latency & TTL amortization | `ResolverEngine`, `labs/fabric` | Separate resilience vs latency SLOs for `198.51.100.53/32` | **P1** |
| [`1905.04150`](https://arxiv.org/abs/1905.04150) | Policy-based BGP AS-level catchment inference | `DnsKnowledgeGraph`, `labs/fabric` | Predict `leaf1`/`leaf2` catchment before prefix inject | **P1** |
| [`2006.14058`](https://arxiv.org/abs/2006.14058) | BGP anycast DDoS playbooks (prepend, withdraw, poison) | `labs/fabric`, `labs/soar` | JSON-RPC BGP policy playbooks triggered via `respond.py` | **P1** |
| [`2510.20297`](https://arxiv.org/abs/2510.20297) | Fenrir recurring BGP routing-mode & catchment shifts | `DnsKnowledgeGraph`, `PassiveIngest` | Separate benign flap modes from hijack shifts | **P2** |
| [`2307.08490`](https://arxiv.org/abs/2307.08490) | Long-lived MOAS prefix taxonomy & RPKI validity | `DnsKnowledgeGraph`, `PoisonProof` | Suppress false-positive hijack alerts on valid MOAS | **P0** |
| [`2408.09622`](https://arxiv.org/abs/2408.09622) | Sub-prefix hijack + `NO_EXPORT` collector evasion | `labs/fabric`, `DnsKnowledgeGraph` | Add iBGP/gNMI/sFlow data-plane verification to `spine1` | **P0** |
| [`2402.16025`](https://arxiv.org/abs/2402.16025) | BEAM BGP semantics-aware AS role embeddings | `DnsKnowledgeGraph`, `FaultReport` | AS-role-weighted anomaly priors on `AutonomousSystem` nodes | **P1** |
| [`1706.04263`](https://arxiv.org/abs/1706.04263) | Controlled invalid-prefix RPKI/ROV adoption probe | `labs/fabric`, `ResolverEngine` | Test RPKI-valid vs RPKI-invalid announce on AS `65999` | **P0** |
| [`2006.06576`](https://arxiv.org/abs/2006.06576) | Peerlock active measurement & route-leak filtering | `labs/fabric`, `labs/soar` | AS-path ACL / Peerlock import policies on SR Linux | **P1** |
| [`2408.15970`](https://arxiv.org/abs/2408.15970) | Comparative ROV, ASPA, PeerROV deployment efficacy | `labs/fabric`, `DnsKnowledgeGraph` | Dual-mode policy matrix across `spine1`/`leaf1`/`leaf2` | **P1** |
| [`2312.03305`](https://arxiv.org/abs/2312.03305) | Zones of trust + ASPA against path hijacks | `labs/fabric`, `DnsKnowledgeGraph` | Core-fabric trust-zone edge marking on SR Linux | **P2** |
| [`2507.01465`](https://arxiv.org/abs/2507.01465) | `iRPKI` tree-pruning validation architecture | `labs/fabric` | Benchmark VRP sync / validator staleness recovery | **P2** |
| [`2310.03202`](https://arxiv.org/abs/2310.03202) | ResolverFuzz PCFG + differential oracle fuzzing | `ResolverEngine`, `PoisonProof`, `labs/dns` | Cross-resolver differential fuzzing (Unbound/BIND/CoreDNS) | **P0** |
| [`2512.11431`](https://arxiv.org/abs/2512.11431) | DNSSECVerif cross-RFC wildcard poisoning (`AD=1`) | `PoisonProof`, `FaultReport`, `labs/dns` | Test `AD=1` cross-zone wildcard + NSEC/NSEC3 fixtures | **P0** |
| [`2406.03133`](https://arxiv.org/abs/2406.03133) | KeyTrap (CVE-2023-50387) DNSSEC CPU exhaustion | `FaultReport`, `labs/dns` | Bounded signature-failure fixture + resolver latency cap | **P0** |
| [`1205.4011`](https://arxiv.org/abs/1205.4011) | Fragmentation-induced off-path DNS cache poisoning | `ResolverEngine`, `labs/dns` | Enforce `edns-buffer-size: 1232` + `TC=1` TCP retry | **P0** |
| [`2405.19851`](https://arxiv.org/abs/2405.19851) | Remote DNSSEC validator classification (valid/bogus) | `FaultReport`, `ResolverEngine`, `labs/dns` | Pair `good.whitedns.lab` + `broken.whitedns.lab` probes | **P0** |
| [`2201.07521`](https://arxiv.org/abs/2201.07521) | ThorFI non-intrusive virtual-network fault injection | `labs/fabric`, `labs/dns` | Automated CI fault-injection wrapper around `netem` | **P1** |
| [`2510.13248`](https://arxiv.org/abs/2510.13248) | NeTestLLM multi-agent spec-to-protocol testing | `labs/dns`, `labs/fabric` | Synthesize RFC edge-case configs for BIND/FRR/SR Linux | **P2** |
| [`2501.11107`](https://arxiv.org/abs/2501.11107) | ChaosEater automated chaos-experiment lifecycle | `labs/fabric`, `labs/soar` | Hypothesis → inject → steady-state → rollback loop | **P1** |
| [`2604.22513`](https://arxiv.org/abs/2604.22513) | Cornetto Batfish-verified config repair benchmark | `labs/soar`, `labs/fabric` | Mandatory dry-run/verify gate before `respond.py --apply` | **P0** |
| [`2604.18233`](https://arxiv.org/abs/2604.18233) | Aether NDT + temporal KG + GNN change validation | `DnsKnowledgeGraph`, `labs/soar`, `labs/fabric` | Pre/post-change impact diff on SR Linux candidate config | **P1** |
| [`2503.22663`](https://arxiv.org/abs/2503.22663) | NetSSM stateful multi-flow synthetic trace generation | `PassiveIngest`, `labs/dns` | Generate non-leaky regression PCAP/Zeek traces | **P2** |
| [`2506.17041`](https://arxiv.org/abs/2506.17041) | MAWIFlow PCAP-to-flow temporal-drift benchmark | `PassiveIngest`, `labs/dns` | Track `TunnelingGuard` / ingest F1 across trace epochs | **P1** |

Priority tiers: **P0** = directly closes a correctness, safety, or blind-spot gap in existing WhiteDNS code/labs; **P1** = high-value fidelity or policy expansion for Phase 2/3; **P2** = longer-horizon automation and scale research.

---

## 2. Network Digital Twins & Container/Namespace Emulation

### 2.1 `arXiv:2606.24853` — Building a Low-cost Network Digital Twin for the IoT-Edge-Cloud Continuum Using Open-Source Tooling
- **Authors / Year:** Josevany do Amaral, Rute C. Sofia (2026; v3 Nov 2026). Link: https://arxiv.org/abs/2606.24853
- **Note:** Also referenced under the subtitle *A Lightweight, Open-Source Network Digital Twin Blueprint for IoT-Edge Environments*.
- **Key Finding:** Implements a Containerlab + Open vSwitch + ONOS + Prometheus/Grafana NDT validated against a physical Raspberry Pi edge WLAN. Demonstrates strong distributional convergence on RTT median and UDP throughput, while isolating systematic divergences on TCP throughput and packet loss to identifiable virtualization artifacts (host scheduling, veth queueing, offloading).
- **Formulation (*canonical* convergence check):** Compare physical empirical CDF $F_P$ and emulated CDF $F_E$ via 1-Wasserstein distance and median bias:
  $$\Delta_{\mathrm{med}} = \left|\operatorname{median}(F_E) - \operatorname{median}(F_P)\right|, \qquad W_1(F_E, F_P) = \int_0^\infty \left|F_E(x) - F_P(x)\right|\,\mathrm{d}x.$$
- **WhiteDNS + Containerlab + SR Linux Upgrade:** Adopt this exact convergence gate for `ResolverEngine::baseline()` runs across `labs/fabric` (`spine1`, `leaf1`, `leaf2`). Separate UDP DNS (`udp/53`) convergence checks from TCP fallback (`tcp/53` after `TC=1`) so host veth offload artifacts (TSO/GSO) are explicitly disabled or documented before interpreting latency regressions. Export SR Linux gNMI/sFlow counters alongside `ResolverBaseline` (`min_ms`, `max_ms`, `avg_ms`) into Prometheus/Grafana ([`docs/grafana/whitedns-dashboard.json`](../grafana/whitedns-dashboard.json)).

### 2.2 `arXiv:2606.12963` — ScaleAcross: Designing Multi-Data-Center Infrastructure for Geo-Distributed AI Training
- **Authors / Year:** Naved Inam, Aryan Alpesh Bhavsar, Masabattula Teja Nikhil, Sidharth Sharma (2026). Link: https://arxiv.org/abs/2606.12963
- **Key Finding:** Uses Containerlab + FRRouting (FRR) to emulate multi-data-center EVPN-VXLAN overlays under WAN latency constraints, integrating Equal-Cost Multi-Path (ECMP), Bidirectional Forwarding Detection (BFD), and queue-pair-aware flow distribution for synchronization-intensive traffic.
- **Formulation (*canonical* ECMP path-selection hash):** Flow $f = (\text{srcIP}, \text{dstIP}, \text{proto}, \text{sport}, \text{dport})$ maps across $m$ equal-cost next hops via $h(f) \bmod m$; with BFD detection interval $T_{\mathrm{det}} = M \cdot T_{\mathrm{tx}}$ (multiplier $M$, transmit interval $T_{\mathrm{tx}}$), reconvergence downtime is bounded by $T_{\mathrm{conv}} \le T_{\mathrm{det}} + T_{\mathrm{FIB}}$.
- **WhiteDNS + Containerlab + SR Linux Upgrade:** Enable BFD on the `spine1`–`leaf1` (`10.52.1.0/30`) and `spine1`–`leaf2` (`10.52.2.0/30`) eBGP sessions in `labs/fabric` and configure SR Linux ECMP next-hop groups toward the shared `198.51.100.53/32` VIP. This lets `ResolverEngine::compare()` measure DNS query loss during simulated `anycast-dns1` failure at sub-second intervals instead of waiting for default BGP hold timers (`90–180 s`).

### 2.3 `arXiv:2611.23826` — Slice Isolation-as-a-Service: An Isolation Mechanism to Proactively Defend Cross-Slice Attacks in 5G-Advanced and Beyond
- **Authors / Year:** Abdulaziz Abdulghaffar, Ashraf Matrawy (2026). Link: https://arxiv.org/abs/2611.23826
- **Key Finding:** Validates multi-UPF topological isolation using Free5GC integrated with Nokia Containerlab under volumetric flooding and GTP-in-GTP reflection attacks. Shared and VNF-only isolation suffer up to 30% packet loss and bandwidth starvation, whereas MINLP-driven strict physical isolation neutralizes cross-slice injection and sustains 99.999% reliability.
- **Formulation (*canonical* isolation-constrained allocation):** Binary assignment $x_{s,u} \in \{0,1\}$ for slice $s$ on data-plane element $u$ minimizes provisioning cost and latency subject to exclusive isolation for high-tier set $\mathcal{S}_{\mathrm{crit}}$:
  $$\min_x \sum_{s,u} \bigl(c_u + \lambda \ell_{s,u}\bigr) x_{s,u} \quad \text{s.t.} \quad \sum_{u} x_{s,u} = 1\;\forall s, \qquad \sum_{s \in \mathcal{S}_{\mathrm{crit}}} x_{s,u} + \mathbb{I}\!\left[\sum_{s \notin \mathcal{S}_{\mathrm{crit}}} x_{s,u} > 0\right] \le 1\;\forall u.$$
- **WhiteDNS + Containerlab + SR Linux Upgrade:** Mirrors WhiteDNS's strict subnet isolation (`whitedns-p1-mgmt`, `whitedns-p2-mgmt`, `whitedns-p3-mgmt`, `external-access: false`). Extend `labs/fabric` with a SR Linux `network-instance` VRF separating `telemetry-sink` (`10.52.22.0/30`) from `rogue-bgp-dns` (`10.52.13.0/30`), and verify `cpm-filter` + `distributed-policer` prevent DNS amplification on `udp/53` from starving BGP `tcp/179` or gNMI `tcp/57400` control-plane sessions.

### 2.4 `arXiv:2510.12458` — A Network Digital Twin of a 5G Private Network: Designing a Proof-of-Concept from Theory to Practice
- **Authors / Year:** Cristina Emilia Costa, Tatenda Horiro Zhou, Fabrizio Granelli (2025). Link: https://arxiv.org/abs/2510.12458
- **Key Finding:** Bridges theoretical NDT reference models (IRTF DTN) and deployable emulation using ComNetsEmu (Mininet + Docker containers) to mirror a physical 5G private network testbed with closed-loop state ingestion and experiment replay.
- **Formulation (*canonical* NDT state-sync error):** Given physical state vector $\mathbf{s}(t)$ and twin state $\hat{\mathbf{s}}(t)$ synchronized every $\Delta t_{\mathrm{sync}}$, drift stays bounded if $\|\mathbf{s}(t) - \hat{\mathbf{s}}(t)\| \le L\,\Delta t_{\mathrm{sync}} + \epsilon_{\mathrm{model}}$ for system rate-of-change constant $L$.
- **WhiteDNS + Containerlab + SR Linux Upgrade:** Formalize the synchronization loop between `labs/fabric` telemetry (`sFlow` at `10.52.22.2:6343`, gNMI `:57400`) and `PassiveIngest` (`PassiveDnsEvent` stream). Timestamp-tag SR Linux RIB snapshots alongside Zeek `dns.log` epochs so twin-state drift ($\Delta t_{\mathrm{sync}}$) is logged before running `labs/soar/respond.py` replay checks.

### 2.5 `arXiv:1908.10980` — vSDNEmul: A Software-Defined Network Emulator Based on Container Virtualization
- **Authors / Year:** Fernando N. N. Farias, Antônio de O. Junior, Leonardo B. da Costa, Billy A. Pinheiro, Antônio J. G. Abelém (2019). Link: https://arxiv.org/abs/1908.10980
- **Key Finding:** Demonstrates that classic process-shared Mininet emulation suffers serialization delays, resource contention, and background-process interference that degrade fidelity. Container virtualization (Docker namespaces, cgroups, isolated network stacks) yields higher functional fidelity and closer parity to real devices.
- **Formulation (*canonical* contention overhead):** With $N$ emulated nodes sharing $C$ host cores and runnable-queue delay $q(N, C)$, effective packet service time inflates as $S_{\mathrm{eff}} = S_0 + q(N, C)$ whenever $\sum_{i=1}^N \lambda_i S_0 > C$.
- **WhiteDNS + Containerlab + SR Linux Upgrade:** Confirms WhiteDNS's architectural choice of Containerlab (`nokia_srlinux`, `bind9`, `unbound`, `coredns`, `frr`, `zeek`) over Mininet. Add CPU/memory cgroup limits in `labs/dns/dns.clab.yml` and `labs/fabric/fabric.clab.yml` so noisy packet captures (`zeek`) or resolver stress tests (`auth-oversized`) cannot steal scheduler time from `srl-*` routing daemons.

### 2.6 `arXiv:2208.05862` — Network Emulation in Large-Scale Virtual Edge Testbeds: A Note of Caution and the Way Forward
- **Authors / Year:** Soeren Becker, Tobias Pfandzelter, Nils Japke, David Bermbach, Odej Kao (2022). Link: https://arxiv.org/abs/2208.05862
- **Key Finding:** Shows that stacking per-link Linux `tc-netem` + `HTB` qdiscs and filters for large container topologies incurs severe configuration latency, CPU overhead, and memory bloat. Recommends replacing combinatorial `tc` qdisc trees with a single `tc` egress hook backed by eBPF maps and the Earliest Departure Time (EDT) timing-wheel model.
- **Formulation (*canonical* rule complexity):** Naive all-pairs link shaping between $N$ endpoints scales as $O(N^2)$ qdiscs/filters and $O(\log N)$ or $O(N)$ linear filter walks per packet; a single eBPF `clsact` hook + hash map lookup scales as $O(1)$ per packet with one qdisc (`fq`).
- **WhiteDNS + Containerlab + SR Linux Upgrade:** Keep `containerlab tools netem` for the current 8-node `labs/fabric` topology, but add an automated warning threshold in CI/chaos scripts: when expanding `labs/fabric` to multi-pop (>50 AS nodes) anycast emulation, migrate impairment injection from per-interface `tc-netem` to a single eBPF `clsact` + `fq` map program to preserve `ResolverEngine` RTT accuracy.

### 2.7 `arXiv:2408.15581` — An eBPF-Based Trace-Driven Emulation Method for Satellite Networks
- **Authors / Year:** Weibiao Tian, Ye Li, Jinwei Zhao, Sheng Wu, Jianping Pan (2024). Link: https://arxiv.org/abs/2408.15581
- **Key Finding:** Splits dynamic link impairment cleanly across two kernel hooks: an eBPF program on `tc` egress implements delay traces via EDT (`skb->tstamp` scheduling through a timing wheel), while an XDP program on ingress drops packets according to loss traces. Replays dynamic, time-varying LEO satellite traces (e.g., Starlink) with high packet-level fidelity.
- **Formulation:** For packet $p$ arriving at time $t_{\mathrm{arr}}$ with trace delay $\mathcal{T}_d(t_{\mathrm{arr}})$ and trace loss probability $\mathcal{T}_l(t_{\mathrm{arr}})$, egress stamps $\mathrm{EDT}(p) = \max\!\bigl(t_{\mathrm{arr}} + \mathcal{T}_d(t_{\mathrm{arr}}),\; t_{\mathrm{last}}\bigr)$ and ingress drops if $U_p < \mathcal{T}_l(t_{\mathrm{arr}})$, $U_p \sim \mathrm{Uniform}(0,1)$.
- **WhiteDNS + Containerlab + SR Linux Upgrade:** Apply EDT + XDP trace replay on `wd-probe:eth1` (`10.52.21.2`) and `resolver-unbound:eth1` to replay real-world DNS loss bursts and asymmetric WAN RTT traces (including EDNS0 `1232`-byte vs fragmented UDP drops). This tests `ResolverEngine`'s timeout (`2500 ms` default) and UDP→TCP fallback behavior under realistic non-stationary impairments rather than static `netem` averages.

### 2.8 `arXiv:2512.16381` — A Network Arena for Benchmarking AI Agents on Network Troubleshooting (NIKA)
- **Authors / Year:** Zhihao Wang, Alessandro Cornacchia, Mariano Scazzariello, Tommaso Caiazzi, Dario Rossi, Carlo Centofanti, Alessio Sacco, Franco Galante, Marco Canini, Dingde Jiang (2025). Link: https://arxiv.org/abs/2512.16381
- **Key Finding:** Introduces NIKA, a reproducible network-incident benchmark built on Containerlab and Kathará across multi-vendor network OSes explicitly including **Nokia SR Linux**, FRR, Cisco IOS XR, MikroTik RouterOS, and SONiC. Evaluates fault localization, diagnosis, and remediation across link failures, misconfigurations, resource contention, and node errors.
- **Formulation (*canonical* incident grading tuple):** Each benchmark task is a tuple $\tau = (\mathcal{T}_0, \mathcal{F}, \mathcal{O}, \mathcal{V})$ where $\mathcal{T}_0$ is the baseline Containerlab topology, $\mathcal{F}$ is the injected fault spec, $\mathcal{O}$ is observable telemetry, and $\mathcal{V}(\mathcal{T}_{\mathrm{final}}) \in \{0,1\}$ is a deterministic post-remediation verifier predicate.
- **WhiteDNS + Containerlab + SR Linux Upgrade:** Reuse NIKA's task-harness pattern to package WhiteDNS regression scenarios (`labs/dns` 3-gate poison, broken DNSSEC `CD=0`/`CD=1`, oversized TXT; `labs/fabric` AS `65999` hijack; `labs/soar` rollback) as deterministic $\tau = (\mathcal{T}_0, \mathcal{F}, \mathcal{O}, \mathcal{V})$ suites verifying `FaultReport::classify_cd_differential()` and `PoisonProof::prove_poison()`.

---

## 3. BGP Anycast DNS, Hijacking, Route Leaks, MOAS & RPKI/ROV

### 3.1 `arXiv:2606.04298` — Anycast Performance in Context
- **Authors / Year:** Eric Liang (2026). Link: https://arxiv.org/abs/2606.04298
- **Key Finding:** Synthesizes IP anycast latency trade-offs between root DNS and CDNs. Because recursive resolvers amortize root-server latency over long TTLs and many clients, root DNS anycast tolerates substantial BGP path inflation with minor user-visible impact; CDNs require active peering, route policy, and catchment engineering to bound extra RTTs.
- **Formulation (*canonical* cache-amortized delay):** Effective per-query latency for a cached delegation with hit ratio $h \in [0,1]$ and cache RTT $r_c$ vs anycast origin RTT $r_a$ (including path-inflation factor $\alpha \ge 1$ over unicast shortest path $r_0$) is:
  $$\mathbb{E}[\mathrm{RTT}] = h\, r_c + (1 - h)\, \alpha\, r_0, \qquad \alpha = \frac{r_a}{r_0}.$$
- **WhiteDNS + Containerlab + SR Linux Upgrade:** Extend `labs/fabric` benchmarks to log cache-cold (`h = 0`, `clear_cache()`) vs cache-warm (`h ≈ 1`, `cache_hit_second`) RTTs via `ResolverEngine::baseline()`, explicitly separating resilience-driven anycast objectives (`198.51.100.53/32` availability during `leaf1`/`leaf2` link loss) from latency-inflation SLOs.

### 3.2 `arXiv:1905.04150` — Inferring Catchment in Internet Routing
- **Authors / Year:** Pavlos Sermpezis, Vasileios Kotronis (2019). Link: https://arxiv.org/abs/1905.04150
- **Key Finding:** Formulates policy-based AS-level routing models and algorithms to predict which anycast site captures traffic from each AS without requiring exhaustive active probing from every source network.
- **Formulation (*canonical* catchment map):** Given AS graph $G = (V, E, \rho)$ with Gao-Rexford edge labels $\rho$ and anycast origin set $S \subseteq V$, the catchment of site $s \in S$ is:
  $$C(s) = \bigl\{\, v \in V \;\big|\; \operatorname{origin}(\operatorname{best\_path}_{G,\rho}(v, S)) = s \,\bigr\},$$
  where $\operatorname{best\_path}$ selects highest local preference (customer > peer > provider), shortest AS-path length, then deterministic tie-break.
- **WhiteDNS + Containerlab + SR Linux Upgrade:** Populate `KgNodeType::AutonomousSystem` nodes in `DnsKnowledgeGraph` with AS-relationship edge metadata (`c2p`, `p2p`, `p2c`) and implement a deterministic `predict_catchment(S)` check in `labs/fabric` tests. Flag any observed `198.51.100.53/32` resolution from `wd-probe` that lands outside predicted `{AS65101, AS65102}` (e.g., hijacked to `AS65999`).

### 3.3 `arXiv:2006.14058` — Anycast Agility: Network Playbooks to Fight DDoS
- **Authors / Year:** A. S. M. Rizvi et al. (2020; rev. 2022). Link: https://arxiv.org/abs/2006.14058
- **Key Finding:** Evaluates BGP traffic-engineering playbooks (AS-path prepending, BGP communities, selective withdrawal, negative prepending) enabling anycast operators to reshape catchments dynamically and absorb volumetric DDoS across distributed sites.
- **Formulation (*canonical* site-load balance under playbook $\pi$):** Let $d_v$ be query load from AS $v$ and $c_s$ capacity of site $s$. A playbook $\pi$ alters path announcements to modify $C_\pi(s)$, minimizing maximum utilization:
  $$\min_{\pi \in \Pi} \; \max_{s \in S} \frac{1}{c_s} \sum_{v \in C_\pi(s)} d_v.$$
- **WhiteDNS + Containerlab + SR Linux Upgrade:** Encode selectable BGP playbook payloads (`as-path-prepend`, `no-export`, `withdraw`) in `labs/fabric` and expose dry-run JSON-RPC 2.0 templates in `labs/soar/respond.py` (subject to the same 7 safety gates: confirmation, allowlist, validation, suppression, dry-run default, SHA-256 hash chain, TTL rollback cap).

### 3.4 `arXiv:2510.20297` — Rediscovering Recurring Routing Results (Fenrir)
- **Authors / Year:** Xiao Song, John Heidemann (2025). Link: https://arxiv.org/abs/2510.20297
- **Key Finding:** Presents Fenrir, a system that detects and quantifies recurring routing "modes" in BGP and validates on root DNS anycast catchments, distinguishing persistent new routing shifts (such as hijacks or permanent policy changes) from transient oscillations and returning third-party traffic engineering.
- **Formulation (*canonical* routing-mode clustering):** Represent each measurement snapshot $t$ as a catchment-assignment vector $\mathbf{m}_t \in S^{|V|}$. Two snapshots belong to the same recurring mode if normalized Hamming distance satisfies $d_H(\mathbf{m}_t, \mathbf{m}_{t'}) \le \theta$; an anomaly requires $\min_{k \in \mathcal{M}_{\mathrm{known}}} d_H(\mathbf{m}_t, \mathbf{m}_k) > \theta$ for duration $\ge \Delta_{\mathrm{persist}}$.
- **WhiteDNS + Containerlab + SR Linux Upgrade:** Store historical `ObservedBy` / AS-path observations as versioned mode vectors in `DnsKnowledgeGraph` so benign ECMP/flap transitions between `anycast-dns1` (`AS65101`) and `anycast-dns2` (`AS65102`) are absorbed into $\mathcal{M}_{\mathrm{known}}$, reducing alert fatigue when detecting novel `AS65999` diversions.

### 3.5 `arXiv:2307.08490` — Live Long and Prosper: Analyzing Long-Lived MOAS Prefixes in BGP
- **Authors / Year:** Khwaja Zubair Sediqi, Anja Feldmann, Oliver Gasser (2023). Link: https://arxiv.org/abs/2307.08490
- **Key Finding:** Six-year longitudinal study analyzing ~24,000 IPv4 and ~1,400 IPv6 long-lived Multiple Origin AS (MOAS) prefixes (as of Jan 2023). Over 40% carry valid RPKI registrations for all origins; many stem from corporate mergers/acquisitions or fine-grained traffic steering rather than malicious hijacks or traditional anycast.
- **Formulation (*canonical* MOAS risk classifier):** For prefix $p$ with observed origin set $\mathcal{O}(p, t)$ and persistence duration $L(p)$, classify as benign-candidate if $\forall a \in \mathcal{O}(p,t),\; \mathrm{ROV}(p,a) = \text{Valid}$ or $L(p) \ge L_{\mathrm{long}}$ with stable sibling/merger metadata; escalate only short-lived, RPKI-invalid or unapproved MOAS transitions:
  $$\mathrm{Alert}_{\mathrm{MOAS}}(p,t) = \mathbb{I}\!\bigl[|\mathcal{O}(p,t)| > 1\bigr] \wedge \Bigl(\exists a \in \mathcal{O}(p,t): \mathrm{ROV}(p,a) = \text{Invalid} \;\vee\; L_{\mathrm{new}}(a) < L_{\mathrm{long}}\Bigr).$$
- **WhiteDNS + Containerlab + SR Linux Upgrade:** Directly prevents false positives in `labs/fabric` where legitimate multi-origin anycast (`AS65101` + `AS65102` both announcing `198.51.100.53/32`) would trigger a naive MOAS detector. Require `PoisonProof`-style multi-gate corroboration (unregistered origin AS + DNS answer/AA/DNSSEC mismatch) before flagging hijacking.

### 3.6 `arXiv:2408.09622` — Global BGP Attacks that Evade Route Monitoring
- **Authors / Year:** Henry Birge-Lee, Maria Apostolaki, Jennifer Rexford (2024). Link: https://arxiv.org/abs/2408.09622
- **Key Finding:** Demonstrates global BGP sub-prefix hijacks tagged with the RFC `NO_EXPORT` community. Accepting routers install the hijacked route in the data plane but suppress external propagation to peers and public route collectors (Route Views / RIPE RIS), blinding control-plane-only monitoring. Practical evaluations showed multiple Tier-1 networks vulnerable.
- **Formulation (*canonical* observability blind spot):** Let $V_{\mathrm{mon}}$ be route collectors. An announcement $(p', \mathrm{AS\_PATH}, c)$ with $p' \subset p$ and $\mathtt{NO\_EXPORT} \in c$ achieves data-plane capture $D(p') > 0$ while satisfying control-plane visibility $V_{\mathrm{mon}}(p') = \emptyset$ whenever all accepting transit ASes honor `NO_EXPORT` on eBGP export.
- **WhiteDNS + Containerlab + SR Linux Upgrade:** Add a `NO_EXPORT` sub-prefix hijack test mode to `rogue-bgp-dns` (`AS65999`) in `labs/fabric` (advertising `198.51.100.53/32` with community `no-export` toward `leaf2`). This proves `spine1`/external BGP collectors can miss an active hijack unless WhiteDNS correlates **data-plane** DNS probes (`ResolverEngine::compare()`) and **sFlow** exports (`10.52.22.2:6343`) / iBGP BMP telemetry directly from `leaf2`.

### 3.7 `arXiv:2402.16025` — Learning with Semantics: Towards a Semantics-Aware Routing Anomaly Detection System (BEAM)
- **Authors / Year:** Yihao Chen, Qilei Yin, Qi Li, Zhuotao Liu, Ke Xu, Yi Xu, Mingwei Xu, Ziqian Liu, Jianping Wu (2024). Link: https://arxiv.org/abs/2402.16025
- **Key Finding:** Introduces BEAM, a BGP semantics-aware network representation learning model capturing AS routing roles (transit, stub, peer, customer relationships) to cut false alarms and manual triage overhead in routing anomaly detection.
- **Formulation (*canonical* role-embedding difference):** Map each AS $a$ to a role vector $\mathbf{z}_a \in \mathbb{R}^d$ preserving economic-relationship proximity; score an observed route change $(u, v)_{\mathrm{old}} \to (u, v')_{\mathrm{new}}$ by path-semantic divergence:
  $$s_{\mathrm{BEAM}} = \bigl\|\phi(\mathrm{AS\_PATH}_{\mathrm{new}}; \mathbf{Z}) - \phi(\mathrm{AS\_PATH}_{\mathrm{old}}; \mathbf{Z})\bigr\|_2.$$
- **WhiteDNS + Containerlab + SR Linux Upgrade:** In `DnsKnowledgeGraph`, annotate `KgNodeType::AutonomousSystem` nodes with structural priors (stub DNS origin vs spine transit vs rogue leaf) so unusual origin/transit substitutions (e.g., stub `AS65999` suddenly providing transit or originating `198.51.100.53/32`) raise a high `prior_risk` research indicator—explicitly respecting WhiteDNS's epistemic invariant that graph scores remain indicators until confirmed by 3-gate proof.

### 3.8 `arXiv:1706.04263` — Towards a Rigorous Methodology for Measuring Adoption of RPKI Route Validation and Filtering
- **Authors / Year:** Andreas Reuter, Randy Bush, Italo Cunha, Ethan Katz-Bassett, Thomas C. Schmidt, Matthias Wählisch (2017; rev. 2018). Link: https://arxiv.org/abs/1706.04263
- **Key Finding:** Establishes a rigorous controlled-experiment methodology using paired RPKI-valid (reference) and RPKI-invalid (test) BGP beacons to distinguish true ROV dropping/filtering from incidental routing changes or upstream-provider filtering.
- **Formulation (*canonical* ROV attribution):** Given reference beacon $b_{\mathrm{val}}$ and invalid beacon $b_{\mathrm{inv}}$ announced from identical origin/peer attachments, AS $a$ is classified as enforcing ROV only if reachability indicator satisfies $R(a, b_{\mathrm{val}}) = 1$ and $R(a, b_{\mathrm{inv}}) = 0$ (accounting for upstream transit filtering via graph cut-set checks).
- **WhiteDNS + Containerlab + SR Linux Upgrade:** Implement paired beacon checks in `labs/fabric/tests/`: announce a control prefix and an invalid-origin prefix from `rogue-bgp-dns` (`AS65999`) toward `leaf2`. Verify `leaf2`/`spine1` accept the control prefix while dropping the invalid one once `import-policy` swaps from `allow-anycast-only` to `block-rogue-as65999` (or RPKI-style VRPs via Routinator/StayRTR if added).

### 3.9 `arXiv:2006.06576` — Flexsealing BGP Against Route Leaks: Peerlock Active Measurement and Analysis
- **Authors / Year:** Tyler McDaniel, Jared M. Smith, Max Schuchard (2020). Link: https://arxiv.org/abs/2006.06576
- **Key Finding:** Conducts active control-plane measurements of Peerlock deployment across major transit providers (especially Tier-1 peers) and simulates how Peerlock's bilateral AS-path filtering blocks valley-free route leaks without requiring global cryptographic infrastructure.
- **Formulation (*canonical* Peerlock filter rule):** For protected AS $p$ with authorized Tier-1/provider set $U(p)$, an AS $x$ receiving an announcement from a customer or peer $y$ drops the route if $p$ appears anywhere in $\mathrm{AS\_PATH}$ while its immediate upstream neighbor (or adjacent hop toward the collector) is not in $U(p)$:
  $$\mathrm{drop}(\mathrm{AS\_PATH}) \iff \exists i < |\mathrm{AS\_PATH}|-1:\; a_i = p \;\wedge\; a_{i+1} \notin U(p).$$
- **WhiteDNS + Containerlab + SR Linux Upgrade:** Add a Peerlock-equivalent SR Linux `routing-policy` rule in `labs/fabric/configs/srlinux/` protecting `AS65101`/`AS65102` so `leaf2` rejects routes containing `65101` or `65102` learned from non-authorized neighbor `AS65999` (`rogue-bgp-dns`), complementing exact `.* 65999 .*` rejection.

### 3.10 `arXiv:2408.15970` — Ain't How You Deploy: An Analysis of BGP Security Policies Performance Against Various Attack Scenarios with Differing Deployment Strategies
- **Authors / Year:** Seth Barrett, Calvin Idom, German Zavala Villafuerte, Andrew Byers, Berk Gülmezoglu (2024). Link: https://arxiv.org/abs/2408.15970
- **Key Finding:** Simulates ROV, ASPA, and PeerROV across diverse AS deployment topologies (core Tier-1 vs stub vs random partial adoption) and attack classes (origin hijack, sub-prefix hijack, route leak, forged-origin hijack), showing that *who* deploys matters as much as total deployment fraction.
- **Formulation (*canonical* protection-ratio metric):** For attack scenario $A$, deployment set $D \subseteq V$, and victim set $T \subseteq V$, attack success rate is $\mathrm{ASR}(A, D) = |\{v \in V : \text{route}_D(v) \text{ hits attacker}\}| / |V|$; incremental policy gain is $\Delta(p, D) = \mathrm{ASR}(A, D) - \mathrm{ASR}(A, D \cup \{p\})$.
- **WhiteDNS + Containerlab + SR Linux Upgrade:** Add a parameterized policy test matrix to `labs/fabric`: evaluate attack success rate for `AS65999` across `{none, leaf2-only, spine1-only, full-fabric}` for (a) exact-prefix hijack, (b) route leak (`leaf2` re-advertising peer/provider path), and (c) forged-origin path hijack (`AS65999 AS65101`).

### 3.11 `arXiv:2312.03305` — A path forward: Improving Internet routing security by enabling zones of trust
- **Authors / Year:** David Clark, Cecilia Testart, Matthew J. Luckie, Kimberly C. Claffy (2023). Link: https://arxiv.org/abs/2312.03305
- **Key Finding:** Proposes incremental "zones of trust" among interconnected core ISPs that enforce consistent ingress/egress filtering and leverage ASPA to expand protection against BGP path hijacks while aligning operational and economic incentives.
- **Formulation (*canonical* trust-zone boundary predicate):** Let $Z \subseteq V$ be a trust zone with border set $\partial Z$. Any route entering $Z$ at $b \in \partial Z$ from $u \notin Z$ must satisfy $\mathrm{ROV}(r) \neq \text{Invalid}$ and (where ASPA records exist) $\mathrm{ASPA\_Verify}(r, \text{dir}) \neq \text{Invalid}$; routes originating inside $Z$ must not be accepted from $u \notin Z$ unless explicitly delegated.
- **WhiteDNS + Containerlab + SR Linux Upgrade:** Model `spine1` + `leaf1` + `leaf2` as a trust zone $Z$ with strict border policies on `e1-2`/`e1-3` external peers (`anycast-dns1`, `anycast-dns2`, `rogue-bgp-dns`). Internal iBGP/fabric links trust zone-tagged routes; external border interfaces enforce ROV + Peerlock + `NO_EXPORT` hygiene.

### 3.12 `arXiv:2507.01465` — Pruning the Tree: Rethinking RPKI Architecture From The Ground Up
- **Authors / Year:** Haya Schulmann, Niklas Vogel (2025). Link: https://arxiv.org/abs/2507.01465
- **Key Finding:** Analyzes RPKI repository/tree complexity and relying-party validation overhead, proposing `iRPKI`, a backwards-compatible design reducing complexity and improving efficiency and resilience as global RPKI adoption scales.
- **Formulation (*canonical* relying-party freshness window):** A router's VRP cache lags repository issuance by $\Delta_{\mathrm{VRP}} = T_{\mathrm{pub}} + T_{\mathrm{sync}} + T_{\mathrm{val}} + T_{\mathrm{RTR}}$; during $\Delta_{\mathrm{VRP}}$, newly authorized origins risk transient `Invalid` drops if ROAs tighten before cache propagation.
- **WhiteDNS + Containerlab + SR Linux Upgrade:** Document and test VRP-sync / policy-rollout staleness inside `labs/fabric`: inject a synthetic ROA transition window where `anycast-dns2` (`AS65102`) shifts prefixes before SR Linux policy updates, verifying `FaultReport` and `ResolverEngine` classify the outage as `upstream_or_network_outage` rather than falsely confirming DNS poisoning.

---

## 4. Differential DNS Resolver Testing & DNSSEC Failure Measurement

### 4.1 `arXiv:2310.03202` — ResolverFuzz: Automated Discovery of DNS Resolver Vulnerabilities with Query-Response Fuzzing
- **Authors / Year:** Qifan Zhang, Xuesong Bai, Xiang Li, Haixin Duan, Qi Li, Zhou Li (2023). Link: https://arxiv.org/abs/2310.03202
- **Key Finding:** Targets stateful recursive resolvers where non-crash logic bugs (e.g., cache poisoning, resource exhaustion) evade crash sanitizers. Uses constrained stateful fuzzing over short query-response sequences, probabilistic context-free grammars (PCFGs) with byte mutation, and **differential testing + clustering** across mainstream resolver implementations.
- **Formulation (*canonical* differential oracle):** Given mutated query-response sequence $\sigma$ fed identically to $k$ resolver implementations $\{R_1, \dots, R_k\}$ yielding normalized response tuples $y_i = (\mathrm{rcode}_i, \mathrm{AD}_i, \mathrm{AA}_i, \mathrm{ans}_i)$, flag a discrepancy when:
  $$\exists\, i \neq j:\; \mathrm{norm}(y_i(\sigma)) \neq \mathrm{norm}(y_j(\sigma)),$$
  then cluster discrepancies by `(response_class, cached_bailiwick_diff)` to deduplicate non-crash bugs.
- **WhiteDNS + Containerlab + SR Linux Upgrade:** Pair `ResolverEngine::compare()` with `labs/dns` (`resolver-unbound`, `auth-good`, `rogue-coredns`) plus an optional BIND 9 recursive node to run differential fuzzing regressions in CI. Feed normalized discrepancies directly into `PoisonProof::prove_poison()` and assert that benign implementation differences (e.g., TTL decrement or CNAME chain ordering) do **not** satisfy all 3 confirmation gates (`gate_dnssec && gate_resolver && gate_aa`).

### 4.2 `arXiv:2512.11431` — Mind the Gap: Cross-RFC Formal Analysis Exposes DNSSEC's Hidden Vulnerabilities (DNSSECVerif)
- **Authors / Year:** Qifan Zhang, Zilin Shen, Imtiaz Karim, Elisa Bertino, Daiping Liu, Zhou Li (2025). Link: https://arxiv.org/abs/2512.11431
- **Key Finding:** Presents DNSSECVerif using SAPIC+ symbolic verification across DNSSEC RFCs including cryptographic checks and stateful caching. Uncovers **Cross-Zone Wildcard Cache Poisoning**, where specification gaps between wildcard expansion and caching optimizations let a malicious zone inject forged positive answers carrying `AD=1` for domains outside its authority; also highlights NSEC/NSEC3 coexistence weaknesses.
- **Formulation (*canonical* bailiwick / `AD=1` safety invariant):** For any cached RRset $(owner, qtype, rdata)$ accepted with $\mathrm{AD}=1$ from authoritative referral chain ending at zone $Z$, the owner must lie strictly inside $Z$'s delegated bailiwick ($owner \succeq_{\mathrm{dns}} Z$) and be cryptographically covered by a valid `RRSIG` chain from a configured trust anchor without unauthenticated wildcard synthesis crossing zone cuts.
- **WhiteDNS + Containerlab + SR Linux Upgrade:** Critical upgrade to `PoisonProof`: today, `gate_dnssec` checks DNSSEC contradiction, which could be fooled if a vulnerable resolver sets `AD=1` on a cross-zone poisoned wildcard response. Add a cross-zone wildcard + mixed NSEC/NSEC3 zone fixture to `labs/dns/scripts/sign-zones.sh`, and assert `FaultReport::classify_cd_differential()` plus bailiwick-owner checks catch forged `AD=1` answers before trusting `AD=1` as negative evidence.

### 4.3 `arXiv:2406.03133` — The Harder You Try, The Harder You Fail: The KeyTrap Denial-of-Service Algorithmic Complexity Attacks on DNSSEC
- **Authors / Year:** Elias Heftrig, Haya Schulmann, Niklas Vogel, Michael Waidner (2024). Link: https://arxiv.org/abs/2406.03133
- **Key Finding:** Discloses KeyTrap (CVE-2023-50387): exploiting Postel-style permissive fallback validation in DNSSEC, a single crafted DNS response containing colliding keys and signatures triggers catastrophic quadratic/multiplicative signature verification work—reported at up to **2,000,000×** CPU instructions—stalling validating resolvers.
- **Formulation (*canonical* validation complexity bound):** With $K$ DNSKEY records sharing identical key tags, $S$ RRSIG records, and $R$ matching RRsets, naive exhaustive fallback validation checks $O(K \cdot S \cdot R)$ cryptographic verifications per single query rather than $O(1)$ per verified RRset.
- **WhiteDNS + Containerlab + SR Linux Upgrade:** Add a safe, *capped* colliding-key-tag synthetic fixture (small $K, S$, e.g., 4×4, never an exploit weapon) in `labs/dns` to verify `resolver-unbound` enforces CPU/validation-failure caps and returns timely `SERVFAIL` + RFC 8914 EDE instead of hitting `ResolverEngine`'s `2500 ms` timeout. Confirm `FaultReport::classify_cd_differential()` differentiates latency-driven `SERVFAIL` (`dnssec_validation_failure`) from network blackholes (`upstream_or_network_outage`).

### 4.4 `arXiv:1205.4011` — Fragmentation Considered Poisonous
- **Authors / Year:** Amir Herzberg, Haya Shulman (2012). Link: https://arxiv.org/abs/1205.4011
- **Key Finding:** Demonstrates that large DNS-over-UDP responses (amplified by DNSSEC `DNSKEY`, `DS`, and `RRSIG` records) triggering IP fragmentation lose UDP port and DNS transaction-ID entropy across non-initial fragments, enabling off-path cache poisoning and fragmentation DoS.
- **Formulation (*canonical* off-path poisoning entropy reduction):** Unfragmented UDP DNS provides $\approx 16 + \log_2(P)$ bits of guessing entropy (TXID + ephemeral source port space $P$); when the second IP fragment is spoofed using only the IP Identification field ($I$ bits, often predictable or 16-bit), attack complexity drops from $O(2^{16} P)$ to $O(2^I)$—or $O(1)$ with predictable IP-ID counters.
- **WhiteDNS + Containerlab + SR Linux Upgrade:** Directly justifies `labs/dns`'s `auth-oversized` (`>1232`-byte TXT record in `db.big.whitedns.lab`) and `resolver-unbound`'s `edns-buffer-size: 1232`. Add a packet-capture assertion in `labs/dns/tests/test_dns_lab.py` (using `containerlab capture` `.pcapng` output) proving zero IPv4/IPv6 fragmented UDP DNS frames appear on `wd-runner:eth0` and that `TC=1` triggers TCP retry (`TransportKind::Tcp`).

### 4.5 `arXiv:2405.19851` — Guardians of DNS Integrity: A Remote Method for Identifying DNSSEC Validators Across the Internet
- **Authors / Year:** Yevheniya Nosyk, Maciej Korczyński, Andrzej Duda (2024; IEEE TrustCom 2023). Link: https://arxiv.org/abs/2405.19851
- **Key Finding:** Presents a remote classification methodology distinguishing true DNSSEC-validating resolvers from DNSSEC-aware (DO-bit only) forwarders/non-validators using paired valid and bogus domain probes plus response-code/query-pattern features. Reported Internet-scale validation rates of **<18%** for IPv4 open resolvers and **~38%** for IPv6 open resolvers despite widespread DO-bit support.
- **Formulation (*canonical* validator decision rule):** A resolver $r$ is classified as strictly validating iff for paired valid zone $z_+$ and bogus zone $z_-$ (with `CD=0` vs `CD=1`):
  $$\mathrm{Validates}(r) \iff \bigl(\mathrm{rcode}(r, z_+, \mathrm{CD}{=}0) = \mathtt{NOERROR}\bigr) \wedge \bigl(\mathrm{AD}(r, z_+, \mathrm{CD}{=}0) = 1\bigr) \wedge \bigl(\mathrm{rcode}(r, z_-, \mathrm{CD}{=}0) = \mathtt{SERVFAIL}\bigr) \wedge \bigl(\mathrm{rcode}(r, z_-, \mathrm{CD}{=}1) = \mathtt{NOERROR}\bigr).$$
- **WhiteDNS + Containerlab + SR Linux Upgrade:** Formalize this exact 4-clause predicate inside `FaultReport::run_cd_differential()` using `labs/dns` zones (`good.whitedns.lab` as $z_+$ and `broken.whitedns.lab` with expired RRSIG / mismatched DS as $z_-$). Never treat `AD=1` alone or `DO=1` support as proof of strict validation without verifying the `SERVFAIL` on $z_-$ with `CD=0`.

---

## 5. Automated Network CI/CD, Chaos Engineering & Packet-Capture Regression

### 5.1 `arXiv:2201.07521` — ThorFI: A Novel Approach for Network Fault Injection as a Service
- **Authors / Year:** Domenico Cotroneo, Luigi De Simone, Roberto Natella (2022). Link: https://arxiv.org/abs/2201.07521
- **Key Finding:** Introduces ThorFI, a non-intrusive network fault-injection-as-a-service architecture injecting delay, packet drop, jitter, corruption, and partitioning directly at virtual-network boundaries without modifying application code, designed to extend functional/regression CI suites for NFV and distributed services.
- **Formulation (*canonical* fault schedule tuple):** Each fault campaign is defined as $\phi = (l, \kappa, \theta, t_0, \Delta t)$, targeting link $l$ with fault class $\kappa \in \{\text{delay}, \text{loss}, \text{jitter}, \text{partition}\}$, parameter vector $\theta$, start time $t_0$, and bounded duration $\Delta t$ with guaranteed teardown at $t_0 + \Delta t$.
- **WhiteDNS + Containerlab + SR Linux Upgrade:** Wrap `labs/fabric`'s `containerlab tools netem` chaos helper in a ThorFI-style bounded scheduler (`try/finally` teardown) executing inside CI so partial failures never leave stale `netem` qdiscs on `wdlab2` veths. Record every $\phi$ tuple into the same SHA-256 hash-chained audit format used by `labs/soar/respond.py`.

### 5.2 `arXiv:2510.13248` — Automated Network Protocol Testing with LLM Agents (NeTestLLM)
- **Authors / Year:** Yunze Wei et al. (2025). Link: https://arxiv.org/abs/2510.13248
- **Key Finding:** Multi-agent LLM framework reading routing-protocol specifications (OSPF, BGP, RIP), synthesizing executable test configurations, and iterating via runtime feedback loops to reproduce and uncover historical protocol implementation bugs.
- **Formulation (*canonical* closed-loop test synthesis):** Iterate $(c_{k+1}, p_{k+1}) = \mathcal{A}(\mathrm{spec}, o_k, c_k)$ where $c_k$ is generated node configuration, $p_k$ is the probe sequence, and $o_k = \mathrm{Run}(c_k, p_k)$ is container-lab runtime output, halting on invariant violation or budget exhaustion $K_{\max}$.
- **WhiteDNS + Containerlab + SR Linux Upgrade:** Offline CI helper only (never autonomous in live defense): synthesize adversarial BIND 9 zone edge cases (weird CNAME loops, oversized `TXT`, malformed `NSEC3` opt-out) and FRR BGP corner cases (duplicate AS-prepend, malformed communities) executed exclusively inside air-gapped `labs/dns` / `labs/fabric` (`external-access: false`).

### 5.3 `arXiv:2501.11107` — ChaosEater: Fully Automating Chaos Engineering with Large Language Models
- **Authors / Year:** Daisuke Kikuta, Hiroki Ikeuchi, Kengo Tajiri (2025). Link: https://arxiv.org/abs/2501.11107
- **Key Finding:** Automates the full chaos-engineering lifecycle—steady-state hypothesis formulation, fault-injection execution, telemetry observation, evaluation, and rollback—targeting lower operational cost for systematic resilience testing.
- **Formulation (*canonical* steady-state invariant):** A chaos experiment passes iff steady-state metric $H(t)$ remains within tolerance band $[H_{\min}, H_{\max}]$ before ($t < t_0$), recovers within bound $\tau_{\mathrm{rec}}$ after fault clearing ($t > t_0 + \Delta t$), and rollback returns config digest $h(\mathrm{cfg}_{\mathrm{post}}) = h(\mathrm{cfg}_{\mathrm{pre}})$.
- **WhiteDNS + Containerlab + SR Linux Upgrade:** Adopt the exact `hypothesis → inject → verify → rollback` contract in `labs/soar` tests: inject spoofed finding → confirm `respond.py` emits RPZ / Unbound / SR Linux JSON-RPC `set` only when all 7 safety gates pass → execute `delete` rollback payload → verify SR Linux candidate/running config digest matches baseline.

### 5.4 `arXiv:2604.22513` — Benchmarking LLM-Driven Network Configuration Repair (Cornetto)
- **Authors / Year:** Ioannis Protogeros, Rufat Asadli, Benjamin Hoffman, Laurent Vanbever (2026). Link: https://arxiv.org/abs/2604.22513
- **Key Finding:** Benchmarks automated configuration repair across topologies of 20 to 754 nodes using formal verification (customized Batfish) against ground-truth data-plane specs. Shows automated fixes frequently introduce downstream regressions and violate intent as scale and fault complexity grow unless wrapped in iterative formal-verification loops.
- **Formulation (*canonical* regression-free repair predicate):** Proposed patch $\delta$ transforming config $C$ to $C' = C \oplus \delta$ is accepted iff it satisfies target repair property $\psi_{\mathrm{fix}}$ AND preserves all baseline invariants $\Psi_{\mathrm{base}}$:
  $$\mathrm{Accept}(\delta) \iff \mathcal{M}(C') \models \psi_{\mathrm{fix}} \;\wedge\; \forall \psi \in \Psi_{\mathrm{base}},\; \mathcal{M}(C') \models \psi,$$
  where $\mathcal{M}(C')$ is the simulated/verified control- and data-plane model.
- **WhiteDNS + Containerlab + SR Linux Upgrade:** Reinforces WhiteDNS's **Gate 5 (Dry-Run Default)** in `labs/soar/respond.py`. Before `--push-srl --apply` modifies `srl-edge`, run relational snapshot verification (Batfish or SR Linux candidate-config commit-check via JSON-RPC) asserting that blocking a rogue indicator does **not** break reachability to `198.51.100.53/32`, `auth-lab`, or protected RFC 5737 allowlist CIDRs.

### 5.5 `arXiv:2604.18233` — Aether: Network Validation Using Agentic AI and Digital Twin
- **Authors / Year:** Jordan Augé, Sam Betts, Giovanna Carofiglio, Giulio Grassi, Martin Gysi, John Kenneth d'Souza (2026). Link: https://arxiv.org/abs/2604.18233
- **Key Finding:** Neuro-symbolic change-validation framework combining agentic orchestration with a unified Network Digital Twin backed by a temporal knowledge graph (Network Digital Map), Batfish configuration modeling, and RouteNet-Gauss GNN traffic performance modeling; evaluated on synthetic changes and historical ISP incidents.
- **Formulation (*canonical* pre/post impact diff):** Given temporal graph $\mathcal{G}(t)$ and planned change $\delta$ producing $\mathcal{G}'(t)$, change risk score aggregates reachability delta $\Delta R$, policy-violation count $V_{\mathrm{pol}}$, and predicted p99 latency shift $\Delta \ell_{99}$:
  $$\mathrm{Impact}(\delta) = \bigl(\,|\Delta R|,\; V_{\mathrm{pol}}(\mathcal{G}'),\; \hat{\ell}_{99}(\mathcal{G}') - \hat{\ell}_{99}(\mathcal{G})\,\bigr).$$
- **WhiteDNS + Containerlab + SR Linux Upgrade:** Direct architectural blueprint connecting `DnsKnowledgeGraph` (temporal node/edge timestamps `first_seen_sec`, `last_seen_sec`, `timestamp_sec`), `labs/fabric` (digital twin), and `labs/soar` (change validation). Before applying any SR Linux `cpm-filter` or BGP policy change, record the predicted `(ΔR, V_pol, Δl_99)` tuple in the SOAR audit log alongside `source_audit_digest`.

### 5.6 `arXiv:2503.22663` — NetSSM: Multi-Flow and State-Aware Network Trace Generation using State Space Models
- **Authors / Year:** Andrew Chu, Xi Jiang, Shinan Liu, Arjun Bhagoji, Francesco Bronzino, Paul Schmitt, Nick Feamster (2025). Link: https://arxiv.org/abs/2503.22663
- **Key Finding:** Generates high-fidelity, multi-flow, state-aware synthetic packet traces using state space models (SSMs) preserving cross-flow temporal dependencies while avoiding train-test leakage and privacy exposure from raw production PCAPs.
- **Formulation (*canonical* stateful sequence model):** Models joint packet token sequence $x_{1:T}$ across interleaved flows via linear-time recurrent state dynamics $\mathbf{h}_t = \bar{\mathbf{A}}\mathbf{h}_{t-1} + \bar{\mathbf{B}} x_t$, $y_t = \mathbf{C}\mathbf{h}_t$, preserving inter-arrival and protocol-state transitions without quadratic attention blowup.
- **WhiteDNS + Containerlab + SR Linux Upgrade:** Complements the hand-crafted static fixtures in `labs/dns/fixtures/` (`zeek-normal.json`, `zeek-tunnel.json`, `zeek-sparse.json`, `suricata-eve.json`, `zeek-dns.tsv`). Use synthetic multi-flow RFC 5737 traces to stress-test `PassiveIngest` streaming parsers (`parse_zeek_json_line`, `parse_zeek_tsv_line`) and `TunnelingGuard` false-positive rates under mixed benign + low-and-slow tunneling bursts.

### 5.7 `arXiv:2506.17041` — MAWIFlow Benchmark: Realistic Flow-Based Evaluation for Network Intrusion Detection
- **Authors / Year:** Joshua Schraven, Alexander Windmann, Oliver Niggemann (2025). Link: https://arxiv.org/abs/2506.17041
- **Key Finding:** Converts raw packet captures (PCAPs) into reproducible flow-based benchmarks specifically structured to measure temporal drift and performance regression of detection models over time—exposing inflation from purely synthetic, stationary datasets.
- **Formulation (*canonical* temporal-drift regression metric):** Evaluate detector trained on epoch $e_0$ over chronologically ordered future epochs $e_1 < e_2 < \dots < e_T$; report drift degradation $\Delta F_1(e_t) = F_1(e_0) - F_1(e_t)$ and false-positive rate delta $\Delta \mathrm{FPR}(e_t)$.
- **WhiteDNS + Containerlab + SR Linux Upgrade:** Establish a versioned CI benchmark manifest over `labs/dns/fixtures/` and captured `wd-runner` `.pcapng` traces: assert zero regression on `PassiveIngestSummary` metrics (`nxdomain_ratio`, `non_ip_rr_ratio`, `tunnel_report`) across commits, and verify `zeek-sparse.json` (`total_queries = 5 < 10`) always yields `INCONCLUSIVE`.

---

## 6. Fidelity Mathematics

### 6.1 RTT Distribution Distance (Twin vs. Physical / Baseline)
Given $n$ emulated RTT samples $x_{(1)} \le \dots \le x_{(n)}$ (empirical CDF $F_E$) and $m$ physical/reference RTT samples $y_{(1)} \le \dots \le y_{(m)}$ (empirical CDF $F_P$):

1. **1-Wasserstein (Earth Mover's) Distance** (sensitive to tail shifts and median bias, units = ms):
   $$W_1(F_E, F_P) = \int_0^\infty \bigl|F_E(t) - F_P(t)\bigr|\,\mathrm{d}t = \int_0^1 \bigl|F_E^{-1}(u) - F_P^{-1}(u)\bigr|\,\mathrm{d}u.$$
2. **Two-Sample Kolmogorov–Smirnov Statistic** (worst-case CDF gap, invariant to monotone transforms):
   $$D_{n,m} = \sup_{t \ge 0} \bigl|F_E(t) - F_P(t)\bigr|.$$
   Reject distributional equivalence at significance level $\alpha$ if:
   $$D_{n,m} > c(\alpha)\sqrt{\frac{n+m}{nm}}, \qquad c(0.05) \approx 1.358, \quad c(0.01) \approx 1.628.$$
3. **Jensen–Shannon Divergence** (symmetric, bounded $[0, 1]$ bits for histogram densities $p, q$ with $M = \tfrac{1}{2}(p+q)$):
   $$D_{\mathrm{JS}}(p \| q) = \frac{1}{2} D_{\mathrm{KL}}(p \| M) + \frac{1}{2} D_{\mathrm{KL}}(q \| M), \qquad D_{\mathrm{KL}}(p \| M) = \sum_i p_i \log_2 \frac{p_i}{M_i}.$$
4. **Recommended `labs/fabric` CI Pass Gate:** Require $n, m \ge 100$ UDP DNS probes (echoing `TunnelingGuard`'s sparse-sample guard principle), $\Delta_{\mathrm{med}} \le 2\text{ ms}$, and $W_1(F_E, F_P) \le \max(3\text{ ms},\; 0.10 \cdot \mathrm{median}(F_P))$. Evaluate TCP fallback separately with checksum/TSO offload normalized.

### 6.2 Emulation Scaling & Bottleneck Bounds
Let a single host execute $N$ containerized nodes (routing daemons + DNS servers + sensors) sharing $C$ physical CPU cores, aggregate packet arrival rate $\Lambda = \sum_{i=1}^N \lambda_i$ (pps), per-packet kernel traversal + shaping cost $1/\mu$ (seconds/pkt), and effective aggregate capacity $\mu_{\mathrm{eff}} = C\mu$.

1. **Utilization & Queueing Inflation (M/M/1/c-core approximation):** Define host utilization $\rho = \Lambda / (C\mu)$. For $\rho < 1$, mean kernel queueing delay added *purely by host contention* (not emulated link delay) is:
   $$\mathbb{E}[W_q] \approx \frac{\rho}{C\mu\,(1 - \rho)}.$$
   To bound host-induced timing distortion below $\epsilon_{\mathrm{rtt}}$ ms, enforce:
   $$\Lambda \le \frac{\epsilon_{\mathrm{rtt}}\,(C\mu)^2}{1 + \epsilon_{\mathrm{rtt}}\,C\mu}.$$
   As $\rho \to 1$, $\mathbb{E}[W_q] \to \infty$, invalidating both `ResolverEngine` RTT baselines and `KeyTrap`/timeout measurements.
2. **Little's Law Memory / Socket Buffer Bound:** With average emulated one-way delay $\bar{d}$ (seconds) and aggregate packet rate $\Lambda$, in-flight packets queued inside `tc-netem` or eBPF timing wheels scale as:
   $$L_{\mathrm{inflight}} = \Lambda \cdot \bar{d}.$$
   If a `tc-netem` queue's default `limit` (typically `1000` packets) is smaller than $\Lambda \bar{d}$, silent tail drops masquerade as network loss—set `limit >= ceil(2 * Lambda * d_max)` on every shaped `wdlab2` veth.
3. **Time-Dilation Factor (TDF) Bound:** Without virtual time, accurate real-time emulation requires TDF $= 1$, i.e., peak CPU demand $\sum_i u_i(t) < C$ at all 10 ms scheduling epochs. Under overload factor $\gamma = \sum_i u_i / C > 1$, temporal fidelity requires dilating virtual clocks by $\mathrm{TDF} \ge \gamma$ so packet timers, DNS TTLs, and BGP hold timers scale consistently: $t_{\mathrm{virt}} = t_{\mathrm{wall}} / \mathrm{TDF}$.
4. **`tc-netem` vs. eBPF EDT Rule Complexity:**

| Mechanism | Qdiscs / Node | Per-Packet Lookup | State for $E$ Impaired Links |
| --- | --- | --- | --- |
| Per-link `tc-netem` + `HTB` | $O(\deg(v))$ | $O(\text{filter depth})$ | $O(E)$ qdisc trees + timer wheels |
| Single `clsact` eBPF EDT + `fq` | $O(1)$ | $O(1)$ hash map | $O(E)$ map entries, 1 shared timing wheel |

### 6.3 Differential Disagreement Probability Across $k$ Vantages
Suppose WhiteDNS queries $k$ independent resolvers/vantages $\{R_1, \dots, R_k\}$ with ground-truth canonical answer $y^*$. Let resolver $i$ return a divergent answer ($y_i \neq y^*$) with probability $p_i$ (homogeneous case $p_i = p$), arising from benign causes (stale TTL, GeoDNS/CDN steering, anycast catchment) under $H_0$ ($p = p_0$) or poisoning/hijacking under $H_1$ ($p = p_1 \gg p_0$).

1. **At-Least-One Disagreement (Pairwise Divergence):**
   $$\Pr[\exists\, i \neq j : y_i \neq y_j] \ge 1 - \prod_{i=1}^k (1 - p_i) \xrightarrow{p_i = p} 1 - (1 - p)^k.$$
   Notice that even with low benign divergence $p_0 = 0.02$, querying $k = 10$ resolvers yields $1 - 0.98^{10} \approx 18.3\%$ chance of *at least one* disagreement—explaining why single-discrepancy alerting creates false positives.
2. **Threshold Consensus ($m$-of-$k$ Disagreement):** Let $X = \sum_{i=1}^k \mathbb{I}[y_i \neq y^*] \sim \mathrm{Binomial}(k, p)$:
   $$\Pr[X \ge m \mid p] = \sum_{j=m}^{k} \binom{k}{j} p^j (1 - p)^{k - j}.$$
   - For majority consensus ($m = \lceil k/2 \rceil$) with $k = 5, p_0 = 0.02$: false-positive probability drops to $\Pr[X \ge 3] \approx 7.8 \times 10^{-5}$.
   - **3-Gate `PoisonProof` Conjunction:** Requiring `gate_dnssec` ($e_1$), `gate_resolver` ($e_2$), and `gate_aa` ($e_3$) gives conditional false-positive bound:
     $$\Pr[\mathrm{confirmed} \mid H_0] = \Pr[e_1 \mid H_0] \cdot \Pr[e_2 \mid e_1, H_0] \cdot \Pr[e_3 \mid e_1, e_2, H_0].$$
     If a shared upstream forwarder or compromised SR Linux path correlates $e_2$ and $e_3$, independence fails; WhiteDNS must treat non-independent vantages sharing an AS/prefix as a single effective cluster $k_{\mathrm{eff}} \le k$.
3. **Correlated-Failure Bound (Variance Inflation):** With pairwise correlation $\rho_{ij} = \mathrm{Corr}(Z_i, Z_j)$ between vantage error indicators $Z_i \in \{0,1\}$ (same mean $p$), total variance inflates as:
   $$\mathrm{Var}\!\left(\sum_{i=1}^k Z_i\right) = k p(1 - p)\Bigl(1 + (k - 1)\bar{\rho}\Bigr), \qquad k_{\mathrm{eff}} = \frac{k}{1 + (k - 1)\bar{\rho}}.$$
   Example: 10 probes behind the same ISP/resolver with $\bar{\rho} = 0.5$ provide only $k_{\mathrm{eff}} = 10 / 5.5 \approx 1.82$ independent vantages—not 10.

### 6.4 Gao-Rexford Valley-Free Graph Predicate & ASPA Verification
Model the AS-level topology as a directed labeled multigraph $G = (V, E, \rho)$ where each directed edge $(u, v) \in E$ has economic label $\rho(u, v) \in \{\mathrm{c2p}, \mathrm{p2p}, \mathrm{p2c}\}$ (customer-to-provider, peer-to-peer, provider-to-customer), satisfying antisymmetry: $\rho(u, v) = \mathrm{c2p} \iff \rho(v, u) = \mathrm{p2c}$, and $\rho(u, v) = \mathrm{p2p} \iff \rho(v, u) = \mathrm{p2p}$.

1. **Valley-Free Path Language (Regular Grammar):** An advertised `AS_PATH` $P = (a_0, a_1, \dots, a_\ell)$ from origin $a_\ell$ to receiver $a_0$ (traversed origin→receiver as $(a_\ell \to a_{\ell-1} \to \dots \to a_0)$) is **valley-free** iff its edge-label sequence $w = \bigl(\rho(a_\ell, a_{\ell-1}), \dots, \rho(a_1, a_0)\bigr)$ matches the regular expression:
   $$\mathrm{VF}(P) \iff w \in \mathrm{c2p}^{*}\;\bigl(\mathrm{p2p} \mid \varepsilon\bigr)\;\mathrm{p2c}^{*}.$$
   Equivalently, once a path traverses a `p2p` or `p2c` step, no subsequent step may be `c2p` or `p2p`:
   $$\mathrm{Leak}(P) \iff \exists\, i < j :\; \rho(a_{i+1}, a_i) \in \{\mathrm{p2p}, \mathrm{p2c}\} \;\wedge\; \rho(a_{j+1}, a_j) \in \{\mathrm{c2p}, \mathrm{p2p}\}.$$
   *(RFC 7908 correspondence: `p2p`→`c2p` / `p2c`→`c2p` / `p2c`→`p2p` capture Type 1–4 hairpin/peer/lateral route leaks.)*
2. **ASPA Verification Predicate (`AS_PATH` Customer→Provider Sets):** For each AS $a$, let $\mathcal{P}(a)$ be its cryptographically authorized provider set (from RPKI ASPA objects, or $\bot$ if unpublished). Define relation predicate:
   $$\mathrm{is\_auth}(u, v) = \begin{cases} \text{True} & \text{if } \mathcal{P}(u) \neq \bot \wedge v \in \mathcal{P}(u), \\ \text{False} & \text{if } \mathcal{P}(u) \neq \bot \wedge v \notin \mathcal{P}(u), \\ \text{Unknown} & \text{if } \mathcal{P}(u) = \bot. \end{cases}$$
   - **Upstream path** (received from customer or lateral peer): valid iff $\forall i \in \{0, \dots, \ell-1\},\; \mathrm{is\_auth}(a_{i+1}, a_i) = \text{True}$; **invalid** if any hop is `False` (detects valley-free violation / leak immediately without global topology inference).
   - **Downstream path** (received from transit provider): find the maximal uphill prefix index $K$ (origin upward while `is_auth` = `True`) and maximal downhill suffix index $L$ (receiver upward while `is_auth` = `True`); valid iff $K + L \ge \ell$ (no gap/valley), **invalid** if $K + L \le \ell - 2$ (guaranteed valley between provider segments).
3. **WhiteDNS `labs/fabric` Application:** In the 3-node SR Linux fabric:
   - `anycast-dns1` (`65101`) → `leaf1` (`65001`) → `spine1` (`65000`) → `leaf2` (`65002`) → `anycast-dns2` (`65102`) encodes `c2p, c2p, p2c, p2c` ($\in \mathrm{c2p}^*\mathrm{p2c}^*$, valid).
   - If `rogue-bgp-dns` (`65999`) re-advertises a prefix learned from `leaf2` (`p2c`) back to another peer/provider (`c2p` or `p2p`), $\mathrm{Leak}(P) = \text{True}$ flags an RFC 7908 Type-1 leak immediately in `DnsKnowledgeGraph` and triggers SR Linux import-policy rejection.
