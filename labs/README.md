# WhiteDNS Labs — Containerlab & Nokia SR Linux Range

Isolated, reproducible security testbeds for **WhiteDNS**, separated from **Nexyora** (`172.31.240–242.0/24`, `clab-nexyora-*`, ports `5432/6379/4222/8222/8080`) and from each other so you can run any phase safely alongside other local stacks.

> **Safety rules:** Every lab uses RFC 5737 documentation IPs (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), `.lab` test domains only, `external-access: false`, zero hardcoded credentials, and dry-run defaults on mutating scripts.

## Subnet & Isolation Matrix

| Stack | Path | Topology / Project | Prefix | Network | Subnet |
|---|---|---|---|---|---|
| **Base Compose** | [`../docker-compose.yml`](../docker-compose.yml) | `whitedns-lab` | `wd-*` | `whitedns-lab-net` | `172.31.251.0/24` |
| **Base Containerlab** | [`whitedns-srlinux.clab.yml`](whitedns-srlinux.clab.yml) | `whitedns-dns-range` | `wdlab` | `whitedns-clab-mgmt` | `172.31.250.0/24` |
| **Phase 1 — DNS Attack Lab** | [`phase1-dns/`](phase1-dns/README.md) | `whitedns-p1-dns` | `wdlab1` | `whitedns-p1-mgmt` | `172.31.252.0/24` |
| **Phase 2 — SR Linux Fabric** | [`phase2-srlinux-fabric/`](phase2-srlinux-fabric/README.md) | `whitedns-p2-fabric` | `wdlab2` | `whitedns-p2-mgmt` | `172.31.253.0/24` |
| **Phase 3 — SOAR Closed Loop** | [`phase3-soar/`](phase3-soar/README.md) | `whitedns-p3-soar` | `wdlab3` | `whitedns-p3-mgmt` | `172.31.254.0/24` |

## Quickstart

```bash
# Auto-pull Containerlab + Nokia SR Linux + base DNS containers (reuses cached images)
./labs/bootstrap.sh up           # Linux / WSL2
# .\labs\bootstrap.ps1 up        # Windows PowerShell

# Run all offline validation & unit tests across Phases 1, 2, and 3
python3 -m unittest discover -s labs/phase1-dns/tests -v
python3 -m unittest discover -s labs/phase2-srlinux-fabric/tests -v
python3 -m unittest discover -s labs/phase3-soar/tests -v
```

## Phases

1. **[Phase 1 — Pure DNS Attack Lab & CI Regression (`phase1-dns/`)](phase1-dns/README.md)**
   Good, broken-DNSSEC, and oversized (`>1232B` TXT) BIND 9 zones, Unbound (`edns-buffer-size: 1232`, `ede: yes`), rogue CoreDNS spoofing `203.0.113.66`, Zeek JSON `dns.log`, offline DNSSEC signing script, and passive DNS fixtures for `PassiveIngest` / `TunnelingGuard` (including sparse `<10` queries → `INCONCLUSIVE`).
2. **[Phase 2 — Nokia SR Linux Fabric, BGP Anycast & Telemetry (`phase2-srlinux-fabric/`)](phase2-srlinux-fabric/README.md)**
   3-node SR Linux leaf/spine fabric (`spine1`, `leaf1`, `leaf2`) with `cpm-filter` + `distributed-policer`, `json-rpc-server`, `gnmi-server`, `sflow`, FRR BGP anycast VIP `198.51.100.53/32`, toggleable AS `65999` hijack simulator, `containerlab tools netem` chaos wrapper, and telemetry-to-`gui-rs` pipeline.
3. **[Phase 3 — Closed-Loop Active Defense SOAR (`phase3-soar/`)](phase3-soar/README.md)**
   Pure stdlib Python controller (`controller.py`) consuming WhiteDNS JSON / STIX 2.1 bundles, enforcing 7 strict safety gates (3/3 confirmation, RFC 1035/IP validation, allowlist/CIDR guard, suppression expiry, dry-run default, SHA-256 hash-chained audit log, TTL cap), and emitting atomic BIND RPZ, Unbound `local-zone`, `gnmic set`, and Nokia SR Linux JSON-RPC 2.0 `set` / `delete` rollback payloads.
