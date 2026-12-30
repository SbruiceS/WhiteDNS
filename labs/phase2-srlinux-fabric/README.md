# WhiteDNS Phase 2: Nokia SR Linux Fabric, BGP Anycast, `netem`, `cpm-filter` & Telemetry Lab

Isolated Containerlab range for testing WhiteDNS resolver agreement, `DnsKnowledgeGraph` ingestion, BGP anycast resilience, control-plane rate limiting, and simulated prefix hijacking.

> **Strict Isolation Guarantee**
> - Topology name: `whitedns-p2-fabric`
> - Container prefix: `wdlab2` (`wdlab2-whitedns-p2-fabric-*`)
> - Management network: `whitedns-p2-mgmt` (`172.31.253.0/24`, `external-access: false`)
> - Uses RFC 5737 documentation IPs (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`), `10.52.x.y/30` transit subnets, and `.lab` test domains only.
> - Zero production credentials or external secrets; never overlaps with Nexyora or Phase 1 (`172.31.250.0/24`).

## Topology Diagram

```mermaid
flowchart TB
    spine1["spine1 (ixrd3)\nAS 65000 | 172.31.253.10\nlo 10.52.0.10/32"]

    leaf1["leaf1 (ixrd2l)\nAS 65001 | 172.31.253.11\nlo 10.52.0.11/32"]
    leaf2["leaf2 (ixrd2l)\nAS 65002 | 172.31.253.12\nlo 10.52.0.12/32"]

    dns1["anycast-dns1 (FRR)\nAS 65101 | 172.31.253.20\nVIP 198.51.100.53/32"]
    dns2["anycast-dns2 (FRR)\nAS 65102 | 172.31.253.21\nVIP 198.51.100.53/32"]
    rogue["rogue-bgp-dns (FRR)\nAS 65999 | 172.31.253.30\nhijack inactive by default"]

    probe["wd-probe (Debian)\n172.31.253.50\n10.52.21.2/30"]
    sink["telemetry-sink (Debian)\n172.31.253.40\n10.52.22.2/30 (sFlow :6343)"]

    spine1 ---|"e1-1 ↔ e1-1 (10.52.1.0/30)"| leaf1
    spine1 ---|"e1-2 ↔ e1-1 (10.52.2.0/30)"| leaf2
    leaf1 ---|"e1-2 ↔ eth1 (10.52.11.0/30)"| dns1
    leaf2 ---|"e1-2 ↔ eth1 (10.52.12.0/30)"| dns2
    leaf2 ---|"e1-3 ↔ eth1 (10.52.13.0/30)"| rogue
    leaf1 ---|"e1-3 ↔ eth1 (10.52.21.0/30)"| probe
    leaf1 ---|"e1-4 ↔ eth1 (10.52.22.0/30)"| sink
```

## AS Numbering Table

| Node | Role | Kind / Image | ASN | Router-ID | Advertised Prefix |
| --- | --- | --- | --- | --- | --- |
| `spine1` | Spine router | `nokia_srlinux` (`ixrd3`, `25.3.3`) | `65000` | `10.52.0.10` | Transit (`10.52.0.0/16`) + reflected anycast |
| `leaf1` | Leaf switch | `nokia_srlinux` (`ixrd2l`, `25.3.3`) | `65001` | `10.52.0.11` | Transit + ECMP `198.51.100.53/32` |
| `leaf2` | Leaf switch | `nokia_srlinux` (`ixrd2l`, `25.3.3`) | `65002` | `10.52.0.12` | Transit + ECMP `198.51.100.53/32` |
| `anycast-dns1` | Legitimate anycast DNS | `quay.io/frrouting/frr:10.7.1` | `65101` | `10.52.0.20` | `198.51.100.53/32` |
| `anycast-dns2` | Legitimate anycast DNS | `quay.io/frrouting/frr:10.7.1` | `65102` | `10.52.0.21` | `198.51.100.53/32` |
| `rogue-bgp-dns` | Simulated hijacker | `quay.io/frrouting/frr:10.7.1` | `65999` | `10.52.0.30` | None by default (`198.51.100.53/32` toggled) |

## IP Plan

### Management Plane (`whitedns-p2-mgmt`: `172.31.253.0/24`)

| Node | Mgmt IPv4 | Notes |
| --- | --- | --- |
| `spine1` | `172.31.253.10` | gNMI `:57400`, JSON-RPC `:80` (lab-only) |
| `leaf1` | `172.31.253.11` | gNMI `:57400`, JSON-RPC `:80` (lab-only) |
| `leaf2` | `172.31.253.12` | gNMI `:57400`, JSON-RPC `:80` (lab-only) |
| `anycast-dns1` | `172.31.253.20` | FRR (`zebra`, `bgpd`) |
| `anycast-dns2` | `172.31.253.21` | FRR (`zebra`, `bgpd`) |
| `rogue-bgp-dns` | `172.31.253.30` | FRR (`zebra`, `bgpd`) |
| `telemetry-sink` | `172.31.253.40` | Zeek-ready collector / sFlow target |
| `wd-probe` | `172.31.253.50` | WhiteDNS probe runner |

### Data-Plane Transit Subnets (`10.52.x.y/30`) & RFC 5737 VIP

| Link | Subnet | Side A | Side B |
| --- | --- | --- | --- |
| `spine1:e1-1 ↔ leaf1:e1-1` | `10.52.1.0/30` | `10.52.1.1` | `10.52.1.2` |
| `spine1:e1-2 ↔ leaf2:e1-1` | `10.52.2.0/30` | `10.52.2.1` | `10.52.2.2` |
| `leaf1:e1-2 ↔ anycast-dns1:eth1` | `10.52.11.0/30` | `10.52.11.1` | `10.52.11.2` |
| `leaf2:e1-2 ↔ anycast-dns2:eth1` | `10.52.12.0/30` | `10.52.12.1` | `10.52.12.2` |
| `leaf2:e1-3 ↔ rogue-bgp-dns:eth1` | `10.52.13.0/30` | `10.52.13.1` | `10.52.13.2` |
| `leaf1:e1-3 ↔ wd-probe:eth1` | `10.52.21.0/30` | `10.52.21.1` | `10.52.21.2` |
| `leaf1:e1-4 ↔ telemetry-sink:eth1` | `10.52.22.0/30` | `10.52.22.1` | `10.52.22.2` |
| Shared Anycast VIP | `198.51.100.53/32` | `anycast-dns1` (`lo`) | `anycast-dns2` (`lo`) |

## Control-Plane Protection & Routing Policy Highlights

All three SR Linux configs (`configs/srlinux/*.cfg`) include:
- **`cpm-filter` IPv4 ACL** with **`distributed-policer`** rate limiting for BGP (`tcp/179`), DNS (`udp/53`, `tcp/53`), gNMI (`tcp/57400` from `172.31.253.0/24`), JSON-RPC (`tcp/80` from `172.31.253.0/24`), and policed/logged excess traffic (entry `900`).
- **RPKI-style prefix filtering & AS-path guard**: `block-rogue-as65999` is pre-defined on all fabric nodes to reject `.* 65999 .*`. Swap `import-policy` from `allow-anycast-only` / `allow-fabric-and-anycast` to `block-rogue-as65999` to demonstrate mitigation after detecting a hijack.
- **Telemetry**: `json-rpc-server`, `gnmi-server` (port `57400`), and `sflow` (`sample-rate 100`, exporting to `10.52.22.2:6343`).

## Quickstart & Operations

### Deploy / Destroy

```bash
containerlab deploy -t labs/phase2-srlinux-fabric/whitedns-fabric.clab.yml
containerlab destroy -t labs/phase2-srlinux-fabric/whitedns-fabric.clab.yml --cleanup
```

### `netem` Chaos Tests (latency, jitter, loss)

```bash
# Safe preview (default)
./labs/phase2-srlinux-fabric/scripts/chaos_netem.sh --mode dry-run

# Apply 80ms delay, 20ms jitter, 15% loss to anycast-dns1:eth1
./labs/phase2-srlinux-fabric/scripts/chaos_netem.sh --mode apply --node anycast-dns1 --interface eth1 --delay 80ms --jitter 20ms --loss 15
./labs/phase2-srlinux-fabric/scripts/chaos_netem.sh --mode show --node anycast-dns1
./labs/phase2-srlinux-fabric/scripts/chaos_netem.sh --mode clear --node anycast-dns1 --interface eth1
```

### BGP Hijack Simulation (AS `65999`)

`rogue-bgp-dns` does **not** announce `198.51.100.53/32` at boot. Toggle it interactively:

```bash
./labs/phase2-srlinux-fabric/scripts/simulate_hijack.sh dry-run
./labs/phase2-srlinux-fabric/scripts/simulate_hijack.sh start
./labs/phase2-srlinux-fabric/scripts/simulate_hijack.sh status
./labs/phase2-srlinux-fabric/scripts/simulate_hijack.sh stop
```

### gNMI Streaming Telemetry (`gnmic`)

```bash
./labs/phase2-srlinux-fabric/scripts/gnmic_collect.sh --mode dry-run
SRL_USER=admin SRL_PASS="<lab-password>" ./labs/phase2-srlinux-fabric/scripts/gnmic_collect.sh --mode run
```

### WhiteDNS `DnsKnowledgeGraph` & `gui-rs` Workflow

```bash
# Preview commands
./labs/phase2-srlinux-fabric/scripts/ingest_to_kg.sh --mode dry-run

# Run against live lab (falls back to RFC 5737 fixture if binary/lab unavailable)
./labs/phase2-srlinux-fabric/scripts/ingest_to_kg.sh --mode live --domain www.whitedns.lab --resolver 198.51.100.53

# Or generate offline fixture artifacts directly
./labs/phase2-srlinux-fabric/scripts/ingest_to_kg.sh --mode fixture

# Open gui-rs workbench
cargo run --manifest-path gui-rs/Cargo.toml --bin whitedns-gui
```

Outputs are written under `labs/artifacts/`:
- `phase2_kg_live.json` (`whitedns kg-live --format full-json`)
- `phase2_kg_stix.json` (`--export-stix`)
- `phase2_tunnel_scan.txt` (`whitedns tunnel-scan`)

## Validation

Run the pure-stdlib validation suite and shell syntax checks in WSL Ubuntu:

```bash
python3 -m unittest discover -s labs/phase2-srlinux-fabric/tests -v
bash -n labs/phase2-srlinux-fabric/scripts/*.sh
```
