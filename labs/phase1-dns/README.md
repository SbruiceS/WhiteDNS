# WhiteDNS Phase 1: Pure DNS Attack Lab & CI Regression Suite

Isolated Containerlab DNS attack range and offline CI fixture suite for WhiteDNS.
All zones and passive DNS fixtures strictly use **RFC 5737** documentation IPs
(`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and synthetic `.lab`
domains — never third-party production domains.

## Isolation Invariants

| Property | Value |
| --- | --- |
| Topology file | `whitedns-dns.clab.yml` |
| Lab name | `whitedns-p1-dns` |
| Container prefix | `wdlab1` |
| Mgmt network | `whitedns-p1-mgmt` (`172.31.252.0/24`) |
| External access | `false` (air-gapped lab subnet) |

## Topology Nodes

| Node | Image | Mgmt IPv4 | Role |
| --- | --- | --- | --- |
| `auth-good` | `internetsystemsconsortium/bind9:9.20` | `172.31.252.10` | Clean authoritative server for `good.whitedns.lab` (`198.51.100.10`) |
| `auth-broken-dnssec` | `internetsystemsconsortium/bind9:9.20` | `172.31.252.11` | Authoritative fixture for `broken.whitedns.lab` (expired RRSIG / DS mismatch) |
| `auth-oversized` | `internetsystemsconsortium/bind9:9.20` | `172.31.252.12` | Authoritative server for `big.whitedns.lab` (>1232-byte TXT UDP payloads) |
| `resolver-unbound` | `mvance/unbound:1.22.0` | `172.31.252.20` | Validating recursive resolver forwarding `.lab` zones with RFC 8914 EDE enabled |
| `rogue-coredns` | `coredns/coredns:latest` | `172.31.252.30` | Conflicting responder returning spoofed `203.0.113.66` |
| `zeek` | `zeek/zeek:latest` | `172.31.252.40` | Passive DNS sensor emitting JSON `dns.log` (`JSON::TS_EPOCH`) |
| `wd-runner` | `debian:bookworm-slim` | `172.31.252.50` | Probe and packet-capture runner (`sleep infinity`) |

## Test Scenarios

### 1. 3-Gate Poison Confirmation
- Query `good.whitedns.lab` against `auth-good` (`172.31.252.10` → `198.51.100.10`, `AA=1`) and `rogue-coredns` (`172.31.252.30` → `203.0.113.66`, `AA=0`).
- Verifies WhiteDNS requires DNSSEC contradiction, disjoint resolver answers, and AA disagreement before confirming poisoning.

### 2. DNSSEC `CD=0` / `CD=1` + EDE Diagnostics
- Base zones boot cleanly without committed private keys.
- Run `./scripts/gen_dnssec_fixtures.sh` offline (requires `bind9utils`) to generate:
  - `./generated/good/db.good.whitedns.lab.signed` (valid 30-day RRSIG + `good.whitedns.lab.ta`)
  - `./generated/broken/db.broken.whitedns.lab.signed` (expired RRSIG window in 2020)
  - `./generated/broken-mismatch.ds` (mismatched DS record from a separate key)
- Load the generated trust anchors in `configs/unbound/unbound.conf` and remove `domain-insecure` for the target zone to test `SERVFAIL` + EDE (`CD=0`) vs bypassed resolution (`CD=1`).
- Never commit `./generated/` (already listed in `.gitignore`).

### 3. Oversized UDP Payload / EDNS0 / `TC=1` Fallback
- `auth-oversized` serves `big.whitedns.lab` and `payload.big.whitedns.lab` TXT records with 6 RFC 1035 chunks (each ≤255 bytes, total >1232 bytes) to exercise EDNS0 buffer sizing (`1232`), `TC=1` truncation, and TCP retry.

### 4. `DohClient` Negative-Cache Regression Test Plan
- WhiteDNS `DohClient` (`src/core/DohClient.cpp`) parses JSON DoH answers (`type`, `TTL`, `data`) without caching negative responses (`NXDOMAIN` / `SERVFAIL` / empty `Answer`) across retries.
- Planned CI checks against a local mock DoH server:
  1. First response returns `Status: 3` (`NXDOMAIN`) with `Authority` SOA TTL.
  2. Immediate retry returns `Status: 0` with `A 198.51.100.10` (`TTL: 300`).
  3. Confirm the second call surfaces the positive record rather than stale negative state, and that TTL extraction never underflows or crashes on missing `TTL`.

### 5. Passive Ingest & TunnelingGuard Fixtures
Deterministic fixtures under `fixtures/` match WhiteDNS `PassiveIngest` (`src/core/PassiveIngest.cpp`) field names directly:
- `zeek_dns_normal.json` — 16 Zeek JSON `dns.log` lines for `.lab` domains (mixed `A`, `CNAME`, `MX`, `NS`, `TXT`, `AA`, `TC`)
- `zeek_dns_tunnel.json` — 16 Zeek JSON lines with unique high-entropy base32-like labels under `exfil.whitedns.lab` (`TXT`, `rcode=3` NXDOMAIN)
- `zeek_dns_sparse.json` — 5 Zeek JSON lines verifying `total_queries < 10 → INCONCLUSIVE`
- `suricata_eve_dns.json` — 14 Suricata EVE DNS v2 lines (`event_type: "dns"`, ISO-8601 timestamps, `dns.answers[]`)
- `zeek_dns_sample.tsv` — Zeek TSV with `#separator`, `#set_separator`, `#empty_field`, `#unset_field`, `#path`, `#fields`, `#types`, and 6 data rows

## Commands

```bash
# Offline stdlib fixture & invariant test suite (no Docker/Containerlab needed)
cd labs/phase1-dns
python3 -m unittest discover -s tests -p "test_*.py" -v

# Optional: include WhiteDNS CLI regression subtests
WHITEDNS_BIN=/path/to/whitedns python3 -m unittest discover -s tests -p "test_*.py" -v

# Convenience runner (offline only)
./scripts/run_phase1.sh

# Full live Containerlab deploy + health checks + failure pcapng capture + cleanup
./scripts/run_phase1.sh --live

# Offline DNSSEC fixture generation (writes to ./generated/)
./scripts/gen_dnssec_fixtures.sh
```

> Note: On multi-interface setups, use `containerlab capture -t whitedns-dns.clab.yml --node wd-runner --interface eth0` to record `.pcapng` traces from `whitedns-p1-mgmt`.
