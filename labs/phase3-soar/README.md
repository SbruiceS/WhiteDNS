# WhiteDNS Phase 3: Closed-Loop Active Defense (SOAR Controller)

Pure Python 3 standard-library closed-loop SOAR controller connecting **WhiteDNS** detections (and STIX 2.1 indicator bundles) to:
- **BIND 9 RPZ** (`CNAME .` NXDOMAIN and `rpz-ip` triggers)
- **Unbound** `local-zone` (`always_nxdomain`)
- **Nokia SR Linux** (`JSON-RPC 2.0` `set` / `delete` rollback and `gnmic set --dry-run` scripts)

> All lab assets use RFC 5737 documentation IPv4 ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), `.lab` test domains, and strictly isolated Containerlab addressing (`wdlab3`, `172.31.254.0/24`, `external-access: false`).

## Closed-Loop Architecture

```mermaid
flowchart LR
    A["WhiteDNS Findings / STIX 2.1<br/>(poison, audit, grc_workpaper_v2, tunnel-scan)"] --> B["Gate 1: Confirmation<br/>(confirmed==true or 3/3 gates)"]
    B --> C["Gate 2: RFC / Syntax Validation<br/>(reject injection & invalid CIDRs)"]
    C --> D["Gate 3: Allowlist & Protected CIDR Guard<br/>(exact, *.internal.lab, RFC 5737 protected)"]
    D --> E["Gate 4: Suppression Expiry<br/>(fail-safe resume if expired)"]
    E --> F["Gate 5-7: Dry-Run / TTL Cap / SHA-256 Audit Log"]
    F --> G["BIND 9 RPZ Zone<br/>(atomic write + rename)"]
    F --> H["Unbound local-zone<br/>(always_nxdomain)"]
    F --> I["Nokia SR Linux JSON-RPC / gNMI<br/>(whitedns-soar-block + cpm-filter)"]
    I -.->|"rollback delete"| I
```

## Safety Invariants (All 7 Enforced)

1. **Confirmation Gate:** Only `confirmed == true` OR `gates_passed >= 3` OR STIX indicators with `x_whitedns_confirmed == true` (unless `--trust-stix-indicators` is explicitly set). Never auto-blocks `inconclusive`, `anomaly`, or single-gate observations.
2. **Allowlist & Protected Asset Guard:** Blocks are refused (`skipped_allowlisted`) for exact allowlisted domains, wildcard suffixes (e.g. `*.internal.lab`), and overlapping/protected IPv4 CIDRs.
3. **RFC / Input Validation:** Strict RFC 1035 domain label validation and strict IPv4/CIDR validation (`0.0.0.0/0`, overly broad prefixes, multicast, whitespace, semicolons, and shell metacharacters are rejected as `skipped_invalid`).
4. **Suppression Expiry (Fail-Safe):** Active suppressions (`expires_utc > now`) are skipped (`skipped_suppressed`). Expired or malformed suppressions fail safe and resume enforcement.
5. **Dry-Run by Default:** Without `--apply`, live RPZ/Unbound/`gnmic` files are **not** written and SR Linux JSON-RPC pushes are **not** sent. Only plan JSON and the audit log are emitted.
6. **Tamper-Evident Audit Trail:** Append-only JSONL log with SHA-256 hash chaining (`prev_digest` + `decision_digest`) and propagated `source_audit_digest` for every decision.
7. **TTL / Auto-Rollback Cap:** Clamps rule TTL metadata to `max_ttl_sec` (default `3600`s) and embeds `expires_utc` in every emitted artifact.

## Containerlab Isolation (`whitedns-soar.clab.yml`)

| Field | Value |
|---|---|
| `name` | `whitedns-p3-soar` |
| `prefix` | `wdlab3` |
| `mgmt.network` | `whitedns-p3-mgmt` |
| `mgmt.ipv4-subnet` | `172.31.254.0/24` |
| `mgmt.external-access` | `false` |

| Node | Image | Mgmt IPv4 |
|---|---|---|
| `srl-edge` | `ghcr.io/nokia/srlinux:25.3.3` | `172.31.254.10` |
| `rpz-unbound` | `mvance/unbound:1.22.0` | `172.31.254.20` |
| `auth-lab` | `internetsystemsconsortium/bind9:9.20` | `172.31.254.30` |
| `soar-controller` | `python:3.12-slim` | `172.31.254.40` |

## CLI Usage Examples

Dry-run evaluation (default — zero live changes):

```bash
python3 labs/phase3-soar/controller.py \
  --input labs/phase3-soar/fixtures/sample_findings.json \
  --config labs/phase3-soar/config.example.json \
  --audit-log /tmp/whitedns-soar-audit.jsonl
```

Apply RPZ, Unbound, and `gnmic` outputs with a 1800s TTL cap:

```bash
python3 labs/phase3-soar/controller.py \
  --input labs/phase3-soar/fixtures/sample_findings.json \
  --config labs/phase3-soar/config.example.json \
  --max-ttl-sec 1800 \
  --rpz-out /tmp/db.rpz.whitedns.lab \
  --unbound-out /tmp/whitedns-soar-local-zones.conf \
  --gnmic-out /tmp/apply-gnmic.sh \
  --srl-payload-out /tmp/srl-set.json \
  --audit-log /tmp/whitedns-soar-audit.jsonl \
  --apply
```

Push to Nokia SR Linux over JSON-RPC 2.0 (TLS verification ON by default; add `--insecure-lab-tls` only for self-signed offline lab certs):

```bash
export SRL_USERNAME="<username>"
export SRL_PASSWORD="<password>"

python3 labs/phase3-soar/controller.py \
  --input labs/phase3-soar/fixtures/sample_findings.json \
  --config labs/phase3-soar/config.example.json \
  --push-srl --apply
```

Evaluate a STIX 2.1 bundle (strict mode requires `x_whitedns_confirmed: true`):

```bash
python3 labs/phase3-soar/controller.py \
  --input labs/phase3-soar/fixtures/sample_stix_bundle.json \
  --config labs/phase3-soar/config.example.json
```

## Rollback Guide

Generate a targeted JSON-RPC `delete` payload removing only controller-managed sequence IDs:

```bash
python3 labs/phase3-soar/controller.py \
  --config labs/phase3-soar/config.example.json \
  --rollback-srl --rollback-seq 100 101 \
  --srl-payload-out /tmp/srl-rollback.json
```

To execute rollback live against `srl-edge` (with `SRL_USERNAME`/`SRL_PASSWORD` exported), append `--push-srl --apply`. Omitting `--rollback-seq` deletes only the `whitedns-soar-block` filter container without touching unrelated `cpm-filter` entries.

## Nokia SR Linux JSON-RPC & gNMI Notes

- **JSON-RPC 2.0:** Targets `POST https://172.31.254.10/jsonrpc` with `method: "set"`, updating `/acl/acl-filter[name=whitedns-soar-block][type=ipv4]/entry[sequence-id=N]` and `/acl/cpm-filter/ipv4-filter/entry[sequence-id=N]` with `drop` + `log: true`.
- **gNMI (`gnmic`):** `--gnmic-out` produces a `shlex.quote`-escaped bash script invoking `gnmic set --dry-run` referencing `$SRL_USERNAME` and `$SRL_PASSWORD` at runtime (zero secrets baked into the script).
- **Zero pip dependencies:** Both `controller.py` and `tests/test_controller.py` use Python 3 standard library modules only.

## Running Unit Tests

```bash
python3 -m unittest discover -s labs/phase3-soar/tests -v
```
