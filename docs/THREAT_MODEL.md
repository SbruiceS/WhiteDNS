# WhiteDNS Threat Model (STRIDE & DFD)

**Scope:** WhiteDNS C++17 CLI, wire/JSON/PCAP parsers, OpenSSL TLS clients, Rust Graph Intelligence GUI (`gui-rs/`), Containerlab / Nokia SR Linux labs (`labs/`), SOAR controller (`labs/soar/respond.py`), and GitHub Actions CI/CD pipeline.

**Owner:** Cosinfotech Solutions (`sbruicesingh@haclon.in`)  
**Reference:** Tracked against audit findings in [devsecops.md](devsecops.md).

---

## 1. Architecture & Data Flow Diagram

```mermaid
flowchart TD
    subgraph TB1["Trust Boundary 1: Developer / Analyst Workstation"]
        CLI["whitedns C++17 CLI"]
        GUI["whitedns-gui (Rust / egui)"]
        CFG["whitedns.yaml / Local JSON / CSV / SVG"]
    end

    subgraph TB2["Trust Boundary 2: Untrusted External Network"]
        AUTH["Authoritative DNS / Resolvers (UDP/TCP 53)"]
        ENC["DoH / DoT / ODoH Endpoints (HTTPS / TLS)"]
        HTTP["Target HTTP(S) / RDAP / Threat-Intel Feeds"]
    end

    subgraph TB3["Trust Boundary 3: Isolated Lab Fabric (172.31.250-254.0/24)"]
        CLAB["Containerlab / Docker Daemon"]
        SRL["Nokia SR Linux (JSON-RPC / gNMI)"]
        DNSLAB["BIND 9 / Unbound / CoreDNS / Zeek"]
        SOAR["SOAR Controller (respond.py)"]
        AUDIT["Hash-Chained Audit Log (JSONL)"]
    end

    subgraph TB4["Trust Boundary 4: CI/CD & Supply Chain"]
        GHA["GitHub Actions (CI / Release / CodeQL / Scan)"]
        REG["Container Registries / Crates.io / vcpkg"]
    end

    GUI -->|"Command::new (no shell, bounded)"| CLI
    GUI -->|"Validated atomic file I/O"| CFG
    GUI -->|"Validated DOCKER_HOST"| CLAB
    CLI -->|"DNS queries / untrusted wire bytes"| AUTH
    CLI -->|"TLS 1.2/1.3 (verify peer + host)"| ENC
    CLI -->|"HTTP(S) probes / redirects"| HTTP
    CLI -->|"Findings / v2 workpaper JSON"| SOAR
    SOAR -->|"Dry-run / 3-gate check / RPZ / Unbound"| DNSLAB
    SOAR -->|"JSON-RPC / gNMI ACL rules"| SRL
    SOAR -->|"Append-only SHA-256 chain"| AUDIT
    GHA -->|"Fetch pinned deps & images"| REG
    GHA -->|"Build, test, lint, attest, release"| CLI
    GHA -->|"Build, test, clippy, audit"| GUI
```

## 2. Assets to Protect

| Asset | Impact if Compromised |
| --- | --- |
| CI/CD secrets (SMTP credentials, release tokens) | Unauthorized emails, tampered releases, repository compromise |
| Audit log & `evidence_sha256` integrity | Forged compliance evidence or hidden DNS hijacking incidents |
| Analyst workstation & host Docker daemon | Local code execution via malicious binary, symlink, or container escape |
| Resolver / SR Linux ACL enforcement plane | Outage or unauthorized blocking of legitimate domains/prefixes |
| TLS session integrity (DoH/DoT/ODoH/HTTP probes) | Active MITM spoofing DNS answers and poisoning audit findings |

## 3. STRIDE Threat Analysis

### S — Spoofing
| Threat | Component | Mitigation Status / Control |
| --- | --- | --- |
| MITM spoofing of DoH/DoT/ODoH/HTTPS endpoints | `DohClient`, `Odoh`, `Enrich`, `HttpScanner` | Enforce `SSL_VERIFY_PEER`, system CA bundle, `SSL_set1_host`, and `SSL_get_verify_result == X509_V_OK` (RT-01 / CPP-01..04). |
| Forged UDP DNS replies (off-path cache poisoning) | `DnsClient`, `Transport` | Use CSPRNG TXIDs and verify `recvfrom()` peer IP/port (CPP-09). |
| Rogue binary placed in world-writable `/tmp/whitedns-build` | `gui-rs/src/runner.rs`, `run-wsl.sh` | **Mitigated:** `/tmp/whitedns-build` fallback removed; enforce UID/permission checks and non-symlink cache paths (RS-01). |
| Spoofed Git commits / tampered release binaries | Git / `release.yml` | SSH/GPG commit signing guide in `SECURITY.md`; planned Cosign/SLSA attestation + `SHA256SUMS` (RS-09, CI-04). |

### T — Tampering
| Threat | Component | Mitigation Status / Control |
| --- | --- | --- |
| BIND RPZ / Unbound directive injection via `finding_id` | `labs/soar/respond.py` | Strip `\r`/`\n` and strictly validate RFC 1035 / CIDR before emitting zone/config files (RT-03). |
| Weak / truncated `evidence_sha256` (FNV-1a 32-bit on Windows) | `FrameworkAudit.cpp` | Replace FNV-1a with canonical SHA-256 and validate 64-hex digests in `respond.py` (RT-02). |
| CSV formula injection when exporting graph tables | `gui-rs/src/export.rs` | **Mitigated:** Prefix leading `=`, `+`, `-`, `@`, `\t`, `\r` with `'` before RFC 4180 quoting (RS-06). |
| Partial / corrupted file saves or symlink overwrite | `gui-rs/src/app.rs` | **Mitigated:** Atomic temp-file write + rename (`0600` on Unix), parent check, and critical system path refusal (RS-03). |
| Mutable GitHub Actions tags / `:latest` container images | Workflows, Compose, `.clab.yml` | Pin Actions by 40-char SHA, pin images by digest/version, enforce via `policy/whitedns.rego` (CI-02, CNT-06, RS-10). |
| Line-ending corruption breaking Linux shell execution | `ci/scan.sh` | **Mitigated:** `.gitattributes` enforces LF for `*.sh`, `*.py`, `*.yml`, `*.toml`, `*.rego`, `*.rs` (RS-04). |

### R — Repudiation
| Threat | Component | Mitigation Status / Control |
| --- | --- | --- |
| Audit log truncation or silent genesis reset | `labs/soar/respond.py` | Use hash-chained JSONL with file locking (`flock`), alert on chain break (`WhiteDnsAuditChainBreak`), and plan Ed25519/DSSE signing (RT-08). |
| Untraced SOAR enforcement bypassing 3-gate rule | `labs/soar/respond.py` | Fail closed when `gates_passed` is missing or `< 3`; default to dry-run (`--apply` required) (RT-07). |
| Unattributed CI/CD or manual config changes | GitHub repo | Branch protection, `CODEOWNERS`, PR approvals, signed commits, OPA policy checks in CI. |

### I — Information Disclosure
| Threat | Component | Mitigation Status / Control |
| --- | --- | --- |
| Secret leaks via Docker build context (`COPY . /app`) | `Dockerfile*` | Add strict `.dockerignore` excluding `.git/`, `.env*`, keys, `build/`, and `labs/artifacts/` (CNT-03). |
| Credentials leaked via CLI argv (`-p "$SRL_PASS"`) | `gnmi.sh`, `respond.py` | Pass secrets via environment variables/stdin, never process command line (CNT-08). |
| Secrets accidentally committed to Git | Repo | **Mitigated:** Expanded `.gitignore`, added `.gitleaks.toml` and `.pre-commit-config.yaml` (RS-08). |
| Non-`https://` links or credentials leaked in logs/UI | `gui-rs/src/app.rs`, `AutomationEngine.cpp` | **Mitigated:** `https://`-only link validation in GUI; expand secret redaction in C++/Python telemetry (RS-06, RT-12). |
| World-readable temporary DNS query dumps (`/tmp/whitedns-doh.q`) | `DohClient.cpp` | Remove dead `/tmp` write; enforce `0700`/`0600` permissions on state directories (CPP-14, RT-09). |

### D — Denial of Service
| Threat | Component | Mitigation Status / Control |
| --- | --- | --- |
| Crafted PCAP `incl` field triggers 4 GiB allocation | `Enrich.cpp` | Cap `incl` to snaplen / 65535 bytes and verify `in.gcount()` (CPP-05). |
| DNS name compression loop / label overflow | `DnsClient.cpp` | Enforce pointer offset monotonicity, label `<= 63`, total name `<= 255` bytes (CPP-08). |
| Unbounded graph JSON / node / edge count in GUI | `gui-rs/src/model.rs`, `app.rs` | **Mitigated:** `32 MiB` byte cap, `100,000` node cap, `500,000` edge cap before parsing/loading (RS-03). |
| Hanging or flooding subprocess spawned by GUI | `gui-rs/src/runner.rs` | **Mitigated:** `run_command_bounded()` enforces `60s` timeout + `16 MiB` per-stream cap with pipe draining and kill-on-timeout (RS-05). |
| Unbounded HTTP reads or blocking sockets | C++ clients / `respond.py` | Add non-blocking timeouts, max body limits, and wire `TokenBucketLimiter` (RT-10, RT-11, RT-14). |
| Unconstrained container CPU/RAM/PID consumption | `docker-compose.yml`, `.clab.yml` | Set resource limits, `cap_drop: [ALL]`, and `no-new-privileges:true` (CNT-05). |

### E — Elevation of Privilege
| Threat | Component | Mitigation Status / Control |
| --- | --- | --- |
| GitHub Actions expression injection with SMTP secrets | `.github/workflows/domain-scan.yml` | Move all `${{ ... }}` into `env:` vars, validate FQDN regex, avoid live PR triggers (CI-01). |
| Privileged Containerlab container with host net/pid & `docker.sock` | `docker-compose.yml`, `labs/up.sh` | Document lab-only blast radius; enforce `no-new-privileges`, `cap_drop: [ALL]`, and non-root runtime on non-DinD services (CNT-01, CNT-02). |
| Remote `DOCKER_HOST` hijacking GUI container actions | `gui-rs/src/runner.rs` | **Mitigated:** Allow only `unix:///...` and loopback `tcp://` unless `WHITEDNS_ALLOW_REMOTE_DOCKER=1` (RS-05). |
| Unsafe memory operations in Rust GUI | `gui-rs/` | **Mitigated:** `[lints.rust] unsafe_code = "forbid"` in `gui-rs/Cargo.toml` (RS-07). |
| Unsafe C++ memory corruption | `src/` | Compile-time hardening flags, ASan/UBSan CI jobs, and `libFuzzer` harnesses (CPP-06, CPP-07). |

## 4. Residual Risks & Review Cadence

- **Containerlab Docker-outside-of-Docker (DoD):** Local Containerlab topologies require access to a Docker socket; keep this strictly inside isolated developer/lab hosts and never expose the daemon over untrusted TCP.
- **Active DNS scanning:** Live scans generate external UDP/TCP/TLS traffic; always validate domains strictly and rate-limit probes.
- **Review Cadence:** Re-evaluate this threat model on every major architectural change, new network transport, new SOAR actuator, or High/Critical security advisory.
