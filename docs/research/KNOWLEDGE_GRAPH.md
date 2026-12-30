# WhiteDNS Research & Architecture Knowledge Graph

Visual and structured knowledge graph connecting **111 verified arXiv papers**, **7 standards & blueprint documents**, **27 WhiteDNS C++17 modules**, and **85 concepts/RFCs/threats** via **182 typed edges**.

Machine-readable graph: [knowledge_graph.json](knowledge_graph.json) (`schema: whitedns.knowledge_graph.v1`).  
Deduplicated bibliography: [ARXIV_DEEP_REFERENCES.md](ARXIV_DEEP_REFERENCES.md).

---

## Graph Statistics

| Metric | Count |
|---|---|
| Unique verified arXiv papers | **111** |
| Total typed nodes | **230** (`111 arxiv_paper`, `27 module`, `85 target`, `7 research_doc`) |
| Total typed edges | **182** |
| Cross-cluster bridge papers | **9** |
| Errata transparently corrected | `1811.07985` → `1811.08705` (Koh & Rhodes DGA paper) |

---

## Top Connected WhiteDNS Module Hubs

| Module | Degree | Primary Research Drivers |
|---|---|---|
| `ThreatEngine` | 7 | OWASP/CSA/CIS rules, MITRE ATT&CK, tunneling/DGA/takeover arXiv clusters |
| `DnssecPath` | 6 | RFC 9905/9276/9824, PQC DNSSEC, rollover & KeyTrap/complexity DoS papers |
| `SiemExport` | 6 | Zeek/Sigma/STIX 2.1/RPZ, ThreatKG/AttacKG+/GraphRAG behavioral indicators |
| `StatDetect` | 5 | SANS playbooks, CUSUM, SPRT, beacon periodicity, concept-drift pipelines |
| `OdohLeakModels` | 5 | RFC 8467/9230, DoH/ODoH/DoQ fingerprinting & padding papers |
| `FilterEngine` | 4 | Heavy-hitter, n-gram, entropy, and bounded-memory streaming filters |
| `PoisonProof` | 4 | 3-gate poisoning theorem, off-path attacks, formal resolver testing |
| `FrameworkAudit` | 4 | NIST SP 800-81r3, SP 800-53r5, CSF 2.0, CIS v8.1, NIS2, GRC workpaper v2 |
| `Store` | 4 | Retention, baseline windows, historical audit diffs, suppression state |
| `QueryControl` | 4 | Safe authorized scopes, rate limiting, timeout/backoff automation |

---

## Overall Knowledge Graph Architecture

```mermaid
flowchart LR
  subgraph Clusters["Verified arXiv Research Clusters (111 unique papers)"]
    C0["Baseline Survey (23)"]
    C1["Tunneling, DGA & Fast-Flux (24)"]
    C2["Protocols, Encrypted DNS & PQC DNSSEC (22)"]
    C3["Graph Intel, GNN & Knowledge Graphs (29)"]
    C4["Automation, SOC, Formal Verify & Ops (22)"]
  end

  subgraph Standards["External Standards & Specs"]
    S1["SANS Institute Playbooks"]
    S2["NIST 800-81r3 / 53r5 / CSF 2.0"]
    S3["OWASP 2025 / WSTG / ASVS / CSA"]
    S4["IETF RFC Matrix (thru 2026)"]
    S5["MITRE ATT&CK / Sigma / STIX 2.1"]
  end

  subgraph Core["WhiteDNS C++17 Modules (27 mapped)"]
    M1["Wire & Transport"]
    M2["DnsMath & StatDetect"]
    M3["PoisonClassifier & PoisonProof"]
    M4["Dnssec & DnssecPath & FaultReport"]
    M5["Odoh & OdohLeakModels"]
    M6["GraphIntel & Topology & ScaleIntel"]
    M7["ThreatEngine & FilterEngine"]
    M8["FrameworkAudit & SiemExport"]
    M9["Monitor & QueryControl & Store & StateMachine"]
  end

  C0 --> M2 & M3 & M5
  C1 --> M2 & M7
  C2 --> M1 & M4 & M5 & M3
  C3 --> M6 & M8
  C4 --> M9 & M4 & M8

  S1 --> M2 & M4
  S2 --> M8
  S3 --> M7
  S4 --> M1 & M5
  S5 --> M8 & M7
```

---

## Cross-Cluster Bridge Papers (9 High-Leverage Papers)

These papers appear across multiple independent research clusters and tie WhiteDNS's core subsystems together:

```mermaid
flowchart TD
  B1["1410.8747 CONDENSER"] --> TD["Tunneling / DGA"] & GK["Graph / KG"]
  B2["1804.06316 Fast-Flux FFSN"] --> TD & GK
  B3["2003.06344 Graph DNS"] --> BS["Baseline Survey"] & GK
  B4["2212.10388 ThreatKG"] --> GK & AO["Automation / Ops"]
  B5["2310.03202 Differential DNS"] --> PD["Protocols / DNSSEC"] & AO
  B6["2502.09549 Phishing Lifecycle"] --> TD & GK
  B7["2512.11431 DNSSEC Formal/DoS"] --> PD & AO
  B8["2512.20423 DoH Exfiltration"] --> TD & AO
  B9["2603.11200 DNS-GT"] --> BS & GK
```

| arXiv ID | Role as a Bridge |
|---|---|
| `1410.8747` | *CONDENSER* — connects fast-flux/domain lifecycle clustering to passive DNS graph inference |
| `1804.06316` | Fast-flux service network (*Dark Cloud* / *SandiFlux*) detection across lexical & graph views |
| `2003.06344` | GNN-based malicious domain detection bridging baseline survey and heterogeneous graph intel |
| `2212.10388` | *ThreatKG* — connects cybersecurity knowledge graphs to automated CTI/SOC pipelines |
| `2310.03202` | Differential resolver testing bridging cache-poisoning/protocol fuzzing and automated verification |
| `2502.09549` | Large-scale phishing domain lifecycle (690,502 domains) across lifecycle & passive DNS graphs |
| `2512.11431` | DNSSEC formal/complexity analysis bridging DNSSEC hardening and continuous automated testing |
| `2512.20423` | DoH exfiltration detection bridging tunneling algorithms and automated drift-resilient pipelines |
| `2603.11200` | *DNS-GT* graph transformer bridging baseline survey and modern heterogeneous graph models |

---

## Epistemic & Safety Gate State Machine

WhiteDNS enforces strict evidence gating across every automated workflow and research module:

```mermaid
stateDiagram-v2
  [*] --> OBSERVATION: Raw DNS / wire / CT / pDNS record
  OBSERVATION --> ANOMALY: Baseline drift, lexical risk, or EDE/CD mismatch
  ANOMALY --> INCONCLUSIVE: Single vantage / missing passive telemetry
  ANOMALY --> FINDING: Multi-vantage or deterministic policy violation
  FINDING --> CONFIRMED: All required gates pass (Poison = 3/3 gates)
  INCONCLUSIVE --> OBSERVATION: New passive or multi-vantage evidence arrives
  FINDING --> SUPPRESSED: Active scoped allowlist or authorized sinkhole match
  CONFIRMED --> EXPORT: STIX 2.1 bundle / BIND RPZ / GRC workpaper v2
```

---

## Querying `knowledge_graph.json`

Use Python or `jq` to query the machine-readable graph programmatically:

```bash
# Count nodes by type
python3 -c 'import json; g=json.load(open("docs/research/knowledge_graph.json")); print(g["stats"])'

# Find all arXiv papers targeting DnssecPath
python3 -c 'import json; g=json.load(open("docs/research/knowledge_graph.json")); print([e for e in g["edges"] if "DnssecPath" in e["target"]])'

# List all cross-cluster bridge papers
python3 -c 'import json; g=json.load(open("docs/research/knowledge_graph.json")); print([n["id"] for n in g["nodes"] if n["type"]=="arxiv_paper" and len(n.get("clusters",[]))>=2])'
```
