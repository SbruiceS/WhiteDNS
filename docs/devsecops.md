# WhiteDNS DevSecOps Gap Audit & arXiv Research Plan

Consolidated read-only audit conducted across 5 parallel focus areas on `e:\WhiteDNS` (CI/CD & supply chain, C++17 hardening & fuzzing, containers/IaC/labs, Rust GUI & governance, and runtime security/observability). Every gap cites verified `file:line` evidence, and every remediation maps to verified arXiv paper IDs (`35` new + `5` already referenced in `docs/labs/` or `docs/research/` = **`40` unique papers**).

---

## Executive Summary

| Domain | Critical | High | Medium | Low | Key P0 Theme |
| --- | :---: | :---: | :---: | :---: | --- |
| CI/CD & Supply Chain | 1 | 8 | 4 | 2 | `domain-scan.yml` expression injection with SMTP secrets; unpinned Actions; no SLSA/SBOM/SCA |
| C++17 Build, Memory Safety & Fuzzing | 5 | 6 | 9 | 2 | Missing TLS peer/hostname verify on 4 OpenSSL paths; unbounded PCAP `incl` alloc; zero hardening/fuzzing |
| Containers, IaC & Labs | 2 | 8 | 10 | 6 | `privileged + host net/pid + docker.sock`; missing `.dockerignore`; `:latest` tags; cleartext SR Linux API |
| Rust GUI, Secrets & Governance | 1* | 6* | 11 | 3 | `/tmp/whitedns-build` binary fallback; zero Rust CI/audit; unrestricted file I/O; `ci/scan.sh` CRLF |
| Runtime Security & Observability | 3* | 5 | 9 | 2 | FNV-1a stored as `evidence_sha256` (32-bit on Windows LLP64); RPZ/Unbound newline injection; `require_3_gates` bypass |

*\*Note: several findings converge across agents (e.g., OpenSSL TLS verification caught by both C++ and Runtime auditors; `domain-scan.yml` injection caught by both CI/CD and Rust/Governance auditors; mutable tags/Actions and missing `.dockerignore` caught across CI/CD and Container auditors).*

### Positive Controls Already Present
- Zero classic unsafe C sinks (`strcpy`, `strcat`, `sprintf`, `sscanf`, `gets`, `system()`, `popen()`, `exec*`, `ShellExecute`, `dlopen`, `LoadLibrary`) in `src/` or `include/`.
- Zero `unsafe` blocks and only 1 non-test `.unwrap()` (`gui-rs/src/export.rs:244`) in `gui-rs/src/*.rs`; `gui-rs/src/runner.rs` uses `Command::new(...).args(...)` with RFC 1035 validation and subcommand allowlist.
- `gui-rs/Cargo.lock` is tracked (`2,851` lines, `316` packages); no real leaked secrets found in tracked source files.
- `docker-compose.yml` binds published host ports to `127.0.0.1`; all four `.clab.yml` files set `mgmt.external-access: false` and isolated RFC 1918 subnets (`172.31.250-254.0/24`).
- `labs/soar/respond.py` uses atomic `mkstemp` writes, `shlex.quote`, stdlib-only code, and hash-chained audit logs; `labs/fabric/scripts/clab-graph.py` uses `yaml.safe_load` and list-form `subprocess.run`.
- `ThreatIntelSync.cpp` already caps JSON recursion depth (`kMaxJsonDepth = 64`) and file size (`kMaxFileBytes = 64 MiB`).

---

## Prioritized Remediation Roadmap

### P0 — Immediate (Blockers & Active Vulnerabilities)
1. **Fix OpenSSL TLS peer + hostname verification** in `src/core/DohClient.cpp:146-158`, `src/core/Odoh.cpp:278-290`, `src/core/Enrich.cpp:71-98`, and `src/HttpScanner.cpp:257-273` (`SSL_VERIFY_PEER`, `SSL_CTX_set_default_verify_paths`, `SSL_set1_host`, `SSL_get_verify_result == X509_V_OK`). Refs: [`2011.10121`](https://arxiv.org/abs/2011.10121), [`1906.09682`](https://arxiv.org/abs/1906.09682).
2. **Fix `domain-scan.yml` expression injection** (`.github/workflows/domain-scan.yml:27-29`): move all `${{ ... }}` into `env:` vars, validate FQDN regex, remove `pull_request` live scan trigger or restrict to offline fixtures. Refs: [`2208.03837`](https://arxiv.org/abs/2208.03837), [`2406.10109`](https://arxiv.org/abs/2406.10109).
3. **Replace FNV-1a `"evidence_sha256"`** (`src/FrameworkAudit.cpp:1637-1643`, where `unsigned long` is only 32-bit on Windows LLP64) with canonical SHA-256 over full findings/answers/resolvers/timestamp; enforce 64-hex validation in `labs/soar/respond.py`. Refs: [`2509.03821`](https://arxiv.org/abs/2509.03821), [`2605.00065`](https://arxiv.org/abs/2605.00065).
4. **Cap PCAP `incl` allocation & fix big-endian/gcount** in `src/core/Enrich.cpp:208-216` (`<= 65535` or `snaplen`). Refs: [`2503.21145`](https://arxiv.org/abs/2503.21145).
5. **Sanitize `finding_id` in BIND RPZ & Unbound rendering** (`labs/soar/respond.py:725-760`) to block CR/LF directive injection, and **fail closed on `require_3_gates`** when `gates_passed` is missing (`respond.py:384-388`). Refs: [`2604.05119`](https://arxiv.org/abs/2604.05119).
6. **Add repo-root `.dockerignore`** so `COPY . /app` stops leaking `.git/`, `build/`, `.env`, keys, and `labs/artifacts/` into Docker image layers (`Dockerfile:19`, `Dockerfile.linux:19`). Refs: [`2608.02669`](https://arxiv.org/abs/2608.02669).

### P1 — Short-Term (Hardening & CI Enforcement)
- Pin all 19 GitHub Actions `uses:` refs to full 40-char commit SHAs; enforce top-level `permissions: contents: read` + `persist-credentials: false` across workflows ([`2208.03837`](https://arxiv.org/abs/2208.03837), [`2208.03412`](https://arxiv.org/abs/2208.03412)).
- Execute all 29 CTest suites in `ci.yml`/`release.yml`, add Linux ASan+UBSan job, and add `gui-rs` CI (`cargo clippy -- -D warnings`, `cargo test --locked`, `cargo audit`, `cargo deny`). Refs: [`2308.15046`](https://arxiv.org/abs/2308.15046), [`2602.06466`](https://arxiv.org/abs/2602.06466).
- Add `WHITEDNS_HARDENING` (`-fstack-protector-strong`, `-D_FORTIFY_SOURCE=3`, `-fPIE/-pie`, `-Wl,-z,relro,-z,now`, `-fstack-clash-protection`, `-fcf-protection=full`, MSVC `/GS /guard:cf /DYNAMICBASE /NXCOMPAT /CETCOMPAT /sdl`). Refs: [`2503.21145`](https://arxiv.org/abs/2503.21145), [`2512.22701`](https://arxiv.org/abs/2512.22701).
- Fix `DnsClient.cpp` wire decoding (forward/self pointer, `len > 63`, 255B cap), use CSPRNG TXIDs, and validate `recvfrom()` peer IP/port. Refs: [`2310.03202`](https://arxiv.org/abs/2310.03202), [`2504.13515`](https://arxiv.org/abs/2504.13515).
- Resolve `include/json/json.h` shadowing system `jsoncpp`; remove `/tmp/whitedns-doh.q` dead write (`DohClient.cpp:330`) and `/tmp/whitedns-build/whitedns` binary fallback (`gui-rs/src/runner.rs:198-201`, `gui-rs/run-wsl.sh:26`).
- Fix `ci/scan.sh` CRLF line endings and add `.gitattributes` (`*.sh text eol=lf`).
- Unify `safe_filename()` path traversal checks across `Enrich`, `Monitor`, `StatDetect`, `Store`, and `main.cpp`; escape HTML/SARIF/Prometheus outputs; add SSRF IP blocking + redirect validation. Refs: [`2502.21026`](https://arxiv.org/abs/2502.21026).

### P2 — Medium-Term (Supply Chain, Fuzzing & Container/Lab Hardening)
- Add `publish` job in `release.yml` attaching macOS/Windows/Linux artifacts, `SHA256SUMS`, keyless Cosign/Sigstore signatures, SLSA provenance (`actions/attest-build-provenance`), and CycloneDX/SPDX SBOMs. Refs: [`2503.00271`](https://arxiv.org/abs/2503.00271), [`2510.05798`](https://arxiv.org/abs/2510.05798), [`2511.20313`](https://arxiv.org/abs/2511.20313), [`2104.06020`](https://arxiv.org/abs/2104.06020).
- Add `libFuzzer` targets for `Wire`, `DnsClient`, `DohClient`, `Odoh`, `PassiveIngest`, `ThreatIntelSync`, and `Enrich` PCAP. Refs: [`2310.03202`](https://arxiv.org/abs/2310.03202), [`2509.20308`](https://arxiv.org/abs/2509.20308), [`2510.02185`](https://arxiv.org/abs/2510.02185).
- Switch CodeQL `c-cpp` to `build-mode: manual`, enable `security-extended,security-and-quality`, add `python` and `rust` matrix entries, plus `gitleaks`, `actionlint`, `zizmor`, `hadolint`, `shellcheck`, `trivy`, `ruff`, `bandit`, and `ossf/scorecard-action`. Refs: [`2608.20637`](https://arxiv.org/abs/2608.20637), [`2604.06506`](https://arxiv.org/abs/2604.06506), [`2208.09097`](https://arxiv.org/abs/2208.09097), [`2302.01707`](https://arxiv.org/abs/2302.01707), [`2608.25793`](https://arxiv.org/abs/2608.25793), [`2107.12699`](https://arxiv.org/abs/2107.12699), [`2606.27733`](https://arxiv.org/abs/2606.27733), [`2307.00714`](https://arxiv.org/abs/2307.00714).
- Refactor `Dockerfile*` to multi-stage non-root builds with `@sha256:` pinned base images and runtime-only libs; drop unnecessary privileges in `docker-compose.yml` (`cap_drop: [ALL]`, `no-new-privileges`, `read_only: true`, resource limits) and pin lab images by digest; remove `-p "$SRL_PASS"` CLI secret passing and unconditional `--insecure` in `labs/fabric/scripts/gnmi.sh`. Refs: [`2302.10366`](https://arxiv.org/abs/2302.10366), [`2606.24853`](https://arxiv.org/abs/2606.24853).
- Wire `TokenBucketLimiter`, secret redaction across all outputs/webhooks, non-blocking `poll()` socket timeouts, HTTP framing/size caps, `0700`/`0600` atomic writes, `flock` + Ed25519/DSSE signing in `respond.py` audit log, and OTel/Prometheus `/metrics` + alert rules. Refs: [`2601.00848`](https://arxiv.org/abs/2601.00848), [`2310.11325`](https://arxiv.org/abs/2310.11325).

### P3 — Governance & Policy-as-Code
- Expand `.github/dependabot.yml` to `cargo` (`/gui-rs`), `docker`, and `docker-compose`, add `cooldown:`, and remove unused `gitsubmodule`. Ref: [`2206.07230`](https://arxiv.org/abs/2206.07230).
- Add `.pre-commit-config.yaml`, `.gitleaks.toml`, OPA/Rego Conftest checks for `whitedns.yaml`, `docker-compose.yml`, and `.clab.yml`, plus JSON Schema CI checks against `docs/schema/whitedns.observation.v3.json`. Ref: [`2507.10584`](https://arxiv.org/abs/2507.10584).
- Add `THREAT_MODEL.md` (STRIDE/DFD), `CONTRIBUTING.md`, `CHANGELOG.md`, `CODE_OF_CONDUCT.md`, granular `CODEOWNERS`, signed commit guidance, and expanded `SECURITY.md` (PGP/GHSA/SLA/supported versions). Ref: [`2506.06478`](https://arxiv.org/abs/2506.06478).
- Add `gui-rs` hardening: file-IO canonicalization/size caps (`app.rs:428-464`), URL scheme check (`app.rs:1019`), CSV formula-injection neutralization (`export.rs:70-83`), subprocess timeouts (`runner.rs`), and `[lints]` + `deny.toml` (`Cargo.toml`). Refs: [`2003.03296`](https://arxiv.org/abs/2003.03296), [`2504.21312`](https://arxiv.org/abs/2504.21312).

---

## Detailed Gap Tables by Domain

### 1. CI/CD, Supply Chain, SBOM & Signing
| ID | Severity | File:Line | Gap & Evidence | arXiv IDs |
| --- | --- | --- | --- | --- |
| CI-01 | **Critical** | `.github/workflows/domain-scan.yml:27-29` | `${{ github.event.inputs.domain }}` / `fail_on` / `event_name` interpolated directly into Bash `run:` in a job exposing 6 `MAIL_*` SMTP secrets (L42–48). | `2208.03837`, `2406.10109` |
| CI-02 | High | All 5 files in `.github/workflows/` | All 19 `uses:` refs use mutable major tags (`@v7`, `@v6`, `@v4`, `@v2`, `dawidd6/action-send-mail@v24`) instead of full 40-char commit SHAs. | `2208.03837`, `2208.03412` |
| CI-03 | High | `release.yml:6-7`, `codeql.yml:31-40`, all `checkout` | Workflow-level `contents: write` in `release.yml`; broad `packages`/`actions` read in `codeql.yml`; zero `persist-credentials: false` on 9 checkouts. | `2208.03837`, `2406.10109` |
| CI-04 | High | `.github/workflows/release.yml:1-92` | Bare binaries with no `SHA256SUMS`, Cosign/Sigstore signatures, SLSA provenance, or `attest-build-provenance`; macOS/Windows never attached to release. | `2503.00271`, `2406.10109` |
| CI-05 | High | `release.yml`, `ci.yml` | Zero CycloneDX/SPDX SBOM generation for C++ binary, `gui-rs/Cargo.lock`, or Docker images. | `2510.05798`, `2511.20313` |
| CI-06 | High | `ci.yml`, `release.yml`, `lab-ci.yml` | Zero SCA (`osv-scanner`/`trivy`/`cargo-audit`/`cargo-deny`), license checks, or `hadolint`. | `2511.20313`, `2510.05798` |
| CI-07 | High | `ci.yml`, `release.yml`, `Dockerfile*`, `docker-compose.yml` | No `SOURCE_DATE_EPOCH`, `-ffile-prefix-map`, `vcpkg.json` baseline, apt pinning, or image `@sha256:` digests. | `2104.06020`, `2406.10109` |
| CI-08 | High | `.github/workflows/` | No `gitleaks`/`trufflehog`, `actionlint`, `zizmor`, `poutine`, or `ossf/scorecard-action`. | `2208.03837`, `2208.03412` |
| CI-09 | High | `domain-scan.yml:15`, `ci/scan.sh:18,20` | Live external scan runs on `pull_request`; no `--` before `"$DOMAIN"` (flag injection); `|| true` hides Prometheus export errors. | `2208.03837`, `2406.10109` |
| CI-10 | Medium | `.github/dependabot.yml:1-71` | Missing `cargo`, `docker`, `docker-compose`, and `cooldown:`; unused `gitsubmodule` block (L48–69). | `2206.07230`, `2208.03412` |
| CI-11 | Medium | `ci.yml:51-56`, `release.yml:62-67` | Windows vcpkg cache key hashes only `CMakeLists.txt` (no triplet/vcpkg commit). | `2406.10109`, `2104.06020` |
| CI-12 | Medium | `codeql.yml:47-50,77` | Only `actions` and `c-cpp` (`build-mode: none`); missing `python`/`rust`; extended queries commented out. | `2208.03837`, `2208.03412` |
| CI-13 | Medium | `ci.yml:1-76`, `CMakeLists.txt:315-344` | 29 CTest entries never executed in CI/release; `gui-rs` never built/linted/tested in CI. | `2206.07230`, `2208.03412` |
| CI-14 | Low | All 5 workflows | Missing `timeout-minutes:`, `concurrency:`, and `retention-days:` on artifact uploads. | `2208.03837` |
| CI-15 | Low | `.github/CODEOWNERS:1`, `SECURITY.md:1-17` | Single-maintainer `CODEOWNERS`; no branch/tag ruleset/release environment enforcement; `SECURITY.md` lacks SLA/supported versions/GHSA link. | `2208.03412`, `2406.10109` |

### 2. C++17 Build Hardening, Memory Safety, Static Analysis & Fuzzing
| ID | Severity | File:Line | Gap & Evidence | arXiv IDs |
| --- | --- | --- | --- | --- |
| CPP-01 | **Critical** | `src/core/DohClient.cpp:146-154` | OpenSSL `https_get()` omits `SSL_CTX_set_default_verify_paths`, `SSL_VERIFY_PEER`, `SSL_set1_host`, `SSL_get_verify_result`, and `SSL_new` null-check. | `2011.10121` |
| CPP-02 | **Critical** | `src/core/Odoh.cpp:278-286` | Claims `"Cert check stays on."` but defaults to `SSL_VERIFY_NONE`; no `SSL_set1_host`; silently drops `hide_sni` on any error. | `2011.10121`, `1906.09682` |
| CPP-03 | **Critical** | `src/core/Enrich.cpp:71-97` | DoT client omits default verify paths, `SSL_VERIFY_PEER`, hostname check, and `SSL_get_verify_result`. | `1906.09682` |
| CPP-04 | **Critical** | `src/HttpScanner.cpp:257-268` | `probe_https_url()` omits `SSL_VERIFY_PEER`, `SSL_set1_host`, and `SSL_get_verify_result`. | `2502.21026` |
| CPP-05 | **Critical** | `src/core/Enrich.cpp:208-216` | `print_pcap()` allocates `std::string pkt(incl, '\0')` from untrusted 32-bit `incl` (up to 4 GiB OOM); big-endian branch reads 2B instead of 4B; `in.gcount()` unchecked. | `2503.21145` |
| CPP-06 | High | `CMakeLists.txt:1-360` | Zero compiler/linker hardening flags (`-fstack-protector-strong`, `_FORTIFY_SOURCE`, `PIE`, `RELRO`, `CET`, MSVC `/GS /guard:cf /CETCOMPAT /sdl`). | `2503.21145`, `2512.22701` |
| CPP-07 | High | `CMakeLists.txt:1-360` | Zero sanitizer options (`ASan`/`UBSan`/`TSan`/`MSan`) and zero `libFuzzer`/AFL++/OSS-Fuzz targets for wire/JSON/PCAP/passive parsers. | `2310.03202`, `2509.20308`, `2510.02185` |
| CPP-08 | High | `src/DnsClient.cpp:150-179,526` | `decode_name()` lacks forward/self pointer, `len > 63`, and 255B total name checks (compression bomb); TCP framing truncates `query.size()` to `uint16_t`. | `2310.03202`, `2504.13515` |
| CPP-09 | High | `src/DnsClient.cpp:462,587-591`, `src/core/Transport.cpp:122,186` | Sequential DNS TXIDs (`seed + counter`); `recvfrom(..., nullptr, nullptr)` skips responder IP/port check; `select()` hits `FD_SETSIZE`. | `2310.03202` |
| CPP-10 | High | `.github/workflows/codeql.yml:47-48,75` | CodeQL `c-cpp` uses `build-mode: none` with extended queries disabled. | `2608.20637`, `2604.06506` |
| CPP-11 | High | `ci.yml`, `release.yml` | 28 C++ test suites built but never executed via `ctest`. | `2503.21145` |
| CPP-12 | Medium | `CMakeLists.txt`, `scripts/build-msvc.ps1:22` | No `-Wall -Wextra -Wconversion -Wshadow -Werror` or MSVC `/W4 /permissive- /WX`. | `2503.21145` |
| CPP-13 | Medium | `include/json/json.h:1-268` | Local stub shadows system `jsoncpp` on `PRIVATE include` path; unbounded `operator[]` resize and recursive `write()`. | `2504.13515` |
| CPP-14 | Medium | `src/core/DohClient.cpp:326-355` | Writes DNS wire bytes to world-accessible `/tmp/whitedns-doh.q` followed by dead code after `if (true) return`. | `2503.21145` |
| CPP-15 | Medium | `DohClient.cpp`, `Enrich.cpp`, `Odoh.cpp`, `main.cpp` | Uses `std::atoi` (UB on overflow) and uncaught `std::stoi` (crashes on bad CLI/YAML). | `2503.21145` |
| CPP-16 | Medium | `DohClient.cpp:191-270`, `LabBridge.cpp:58-169` | Hand-rolled substring JSON parsing; `LabBridge` lacks recursion/file-size caps and ignores escaped quotes. | `2504.13515` |
| CPP-17 | Medium | Repo-wide | No `.clang-tidy`, `cppcheck`, `valgrind`, `iwyu`, or `gcov`/`llvm-cov` coverage jobs. | `2608.20637`, `2604.06506` |
| CPP-18 | Medium | `CMakeLists.txt:90-106`, `Odoh.cpp:114` | `find_package(OpenSSL)` has no minimum version (yet `Odoh.cpp` needs 3.0+); broken `third_party/FTXUI` reference. | `2503.21145` |
| CPP-19 | Medium | `Wire.cpp:24-31`, `Odoh.cpp:68`, `Enrich.cpp:114` | Integer overflow-prone `offset + rdlen > size`, missing `qd > 1` bounds, `hkdf_expand` missing `l <= 255*32` check, label truncation. | `2310.03202`, `2509.20308` |
| CPP-20 | Medium | `Dockerfile:1-29`, `Dockerfile.linux:1-29` | Single-stage root images keeping build toolchain and source in runtime image. | `2208.09097`, `2302.01707` |
| CPP-21 | Low | `src/main.cpp:633,675,831,846` | `-r` flag collision; implicit CWD `whitedns.yaml` autoload; `substr(1, size-2)` edge bug on `"`. | `2503.21145` |
| CPP-22 | Low | `PassiveIngest.cpp:1419`, `Store.cpp:19-28`, `scripts/*.ps1` | No file/line caps in `ingest_passive_file`; `Store::safe_key` allows `.`/`..`; MSVC scripts hardcode VS 18 paths. | `2503.21145` |

### 3. Containers, Docker, IaC, Containerlab/SR Linux & Shell/Python Tooling
| ID | Severity | File:Line | Gap & Evidence | arXiv IDs |
| --- | --- | --- | --- | --- |
| CNT-01 | **Critical** | `docker-compose.yml:26-35` | `wd-containerlab`: `privileged: true`, `network_mode: host`, `pid: host`, writable `docker.sock`, `netns`, `/etc/hosts`, containers dir, and `./:/workspace`. | `2302.10366`, `2608.02669` |
| CNT-02 | **Critical** | `labs/up.sh:95-105` | Fallback runs `docker run --privileged --network host --pid host` with writable `docker.sock` and mutable `:latest` `$CLAB_IMAGE`. | `2302.10366`, `2608.02669` |
| CNT-03 | High | Repo root (no `.dockerignore`), `Dockerfile*:19` | `COPY . /app` pulls `.git/`, `build/`, `labs/artifacts/`, `.env`, keys, pcaps into Docker layers. | `2608.02669`, `2608.25793` |
| CNT-04 | High | `Dockerfile:1-29`, `Dockerfile.linux:1-29` | Runs as `root` with no `USER` directive. | `2608.02669`, `2208.09097` |
| CNT-05 | High | `Dockerfile*`, `docker-compose.yml:20-134` | Single-stage images keep compilers/source; compose omits `cap_drop: [ALL]`, `no-new-privileges`, `read_only`, `seccomp`, and CPU/RAM/PID limits. | `2302.01707`, `2302.10366` |
| CNT-06 | High | `docker-compose.yml`, `.env.example`, `labs/**/*.clab.yml`, `labs/up.*` | Zero `@sha256:` digest pins; mutable `:latest` tags on `clab`, `coredns`, and `zeek`. | `2608.02669`, `2606.24853` |
| CNT-07 | High | `labs/fabric/configs/srlinux/*.cfg`, `labs/fabric/scripts/gnmi.sh:53` | Plaintext HTTP JSON-RPC enabled on mgmt; `gnmi.sh` hardcodes `--insecure` TLS bypass. | `2606.24853` |
| CNT-08 | High | `labs/fabric/scripts/gnmi.sh:51`, `labs/soar/respond.py:899-901` | Passes SR Linux password via `-p "$SRL_PASS"` (visible in `/proc/<pid>/cmdline` and `ps`). | `2107.12699`, `2606.27733` |
| CNT-09 | Medium | `Dockerfile*`, `docker-compose.yml` | No `--no-install-recommends`, apt pinning, or `HEALTHCHECK` readiness policies; `pull_policy: missing` reuses stale `:latest` images. | `2208.09097`, `2302.01707` |
| CNT-10 | Medium | `labs/fabric/scripts/kg-sync.sh:81-101`, `netem.sh`, `run-production-smoke.*`, `ci/scan.sh` | Unescaped JSON heredoc; unvalidated `netem` args; domain path traversal in smoke output; missing `--` before `$DOMAIN`. | `2606.27733` |
| CNT-11 | Medium | `labs/dns/scripts/sign-zones.sh:37-80` | `dnssec-keygen` without `umask 077` and unguarded `rm -rf "${OUT_DIR}"`. | `2606.27733` |
| CNT-12 | Medium | Repo-wide, `lab-ci.yml`, `codeql.yml` | No `pyproject.toml`/`requirements.lock`, `hadolint`, `shellcheck`, `trivy`/`checkov`, `ruff`, `bandit`, `mypy`, or `pip-audit`. | `2608.25793`, `2107.12699` |
| CNT-13 | Medium | `gui-rs/run-wsl.sh:26`, `lab-ci.yml:105-107`, `run-all.sh:80`, `dns/scripts/run.sh:40,74` | Executes binary from `/tmp/whitedns-build`; predictable `/tmp/clab_*.json`; swallowed errors and `sleep 5`. | `2606.27733` |
| CNT-14 | Medium | `labs/soar/respond.py:939-944`, `labs/configs/{bind9,unbound}/*` | `--insecure-lab-tls` not bounded to RFC 1918 lab subnet; base/Phase 1 DNS allows `any` / `0.0.0.0/0`. | `2606.24853` |
| CNT-15 | Low | `labs/**/*.clab.yml`, `labs/up.sh:93`, `clab-graph.py:447`, `zeek` cmd | No per-node RAM/CPU/log rotation caps; hardcoded `sudo`; bare `except Exception`; `zeek -C` in `/tmp`. | `2606.24853`, `2107.12699` |

### 4. Rust GUI, Secrets Hygiene, Policy-as-Code & Governance
| ID | Severity | File:Line | Gap & Evidence | arXiv IDs |
| --- | --- | --- | --- | --- |
| RS-01 | High | `gui-rs/src/runner.rs:198-201`, `gui-rs/run-wsl.sh:26` | World-writable `/tmp/whitedns-build/whitedns` and relative CWD binary fallback without ownership/hash checks. | `2308.15046` |
| RS-02 | High | `ci.yml`, `codeql.yml`, `release.yml`, `dependabot.yml` | Zero CI build/test/clippy/fmt/audit/deny/vet/CodeQL/Dependabot coverage for `gui-rs/`. | `2308.15046`, `2602.06466` |
| RS-03 | High | `gui-rs/src/app.rs:428-464`, `gui-rs/src/model.rs:189-203` | Raw user path passed to `fs::read_to_string`/`fs::write` (no canonicalization/atomic write/size or JSON depth cap). | `2003.03296`, `2504.21312` |
| RS-04 | High | `ci/scan.sh:1-32`, missing `.gitattributes` | `ci/scan.sh` has CRLF line endings (`CRLF=31, LF=0`), risking `/bin/sh\r: bad interpreter` on Linux. | `2606.27733` |
| RS-05 | Medium | `gui-rs/src/runner.rs:47-78,311,414,544,695` | Unvalidated env overrides (`WHITEDNS_BIN`, `DOCKER_HOST`); `Command::output()` has no timeout or output cap. | `2003.03296` |
| RS-06 | Medium | `gui-rs/src/app.rs:1019`, `gui-rs/src/export.rs:70-83` | `hyperlink_to()` allows non-`https://` schemes; `csv_escape()` omits formula-injection neutralization (CWE-1236). | `2308.15046` |
| RS-07 | Medium | `gui-rs/Cargo.toml:14-16` | Missing `[lints]` (`unsafe_code = "forbid"`), `deny.toml`, `.cargo/config.toml`, `cargo-vet`; duplicate `glow` in `Cargo.lock`. | `2602.06466`, `2504.21312` |
| RS-08 | Medium | Missing `.pre-commit-config.yaml`, `.gitleaks.toml`, `.gitignore:1-11` | No automated secret scanner/pre-commit hooks; `.gitignore` misses `.env.*`, `*.pem`, `*.key`, `*.pfx`, `*.db`, `*.log`, IDE dirs. | `2307.00714`, `2504.18784` |
| RS-09 | Medium | Git history (`%G? = N`), `SECURITY.md` | Last 15 commits unsigned; no GPG/SSH commit-signing guide. | `2506.06478` |
| RS-10 | Medium | `whitedns.yaml`, `rules/catalog.json`, `docs/schema/*.json`, `lab-ci.yml` | Zero OPA/Rego/Conftest policies or JSON Schema validation in CI; `bash -n` skips `run-wsl.sh`, `ci/scan.sh`, `run-production-smoke.sh`. | `2507.10584` |
| RS-11 | Medium | Root / `docs/` | Missing `THREAT_MODEL.md` (STRIDE/DFD), `CHANGELOG.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `docs/adr/`, and full `SECURITY.md` (PGP/GHSA/SLA/safe harbor). | `2506.06478` |
| RS-12 | Low | `gui-rs/assets/*.json`, `workpapers/*.json`, `export.rs:244`, `runner.rs:40,61` | Live third-party public DNS snapshots compiled into binary; duplicate `research_kg.json`; single `.unwrap()`; `"doctor"` missing from `ALLOWED_SUBCOMMANDS`; hardcoded dev paths. | `2308.15046` |

### 5. Runtime Security, Transport/TLS/SSRF, Audit Integrity & Observability/SOAR
| ID | Severity | File:Line | Gap & Evidence | arXiv IDs |
| --- | --- | --- | --- | --- |
| RT-01 | **Critical** | `DohClient.cpp:146`, `Enrich.cpp:71`, `Odoh.cpp:278`, `HttpScanner.cpp:257` | All 4 OpenSSL client paths lack `SSL_VERIFY_PEER`, `SSL_set1_host`, and `SSL_get_verify_result` (active MITM). | `2011.10121`, `1906.09682` |
| RT-02 | **Critical** | `src/FrameworkAudit.cpp:1637-1643` | `"evidence_sha256"` actually computes FNV-1a (`unsigned long`, **32-bit** on Windows LLP64) over undelimited `domain + finding_id + status` only. | `2509.03821`, `2605.00065` |
| RT-03 | **Critical** | `labs/soar/respond.py:725-760` | Raw `d.finding_id` interpolated into BIND RPZ / Unbound comments without stripping `\r`/`\n` (record/directive injection). | `2604.05119` |
| RT-04 | High | `Enrich.cpp:245-278`, `Monitor.cpp:56,108`, `StatDetect.cpp:47,56`, `Store.cpp:19-28`, `main.cpp:1778` | Raw domain/key concatenated into `~/.whitedns/...` paths; `Store::safe_key` allows `..`. | `2502.21026` |
| RT-05 | High | `src/main.cpp:893-926,2155-2164` | Unescaped JSON (`write_sarif`), HTML (`write_html` — XSS), and Prometheus labels (`domain="..."`). | `2502.21026` |
| RT-06 | High | `HttpScanner.cpp:136-209,599-612`, `Odoh.cpp:477`, `DohClient.cpp:312`, `respond.py:904-936` | No SSRF blocking (loopback/IMDS `169.254.169.254`/RFC1918) or redirect re-validation; `respond.py` allows `http://` Basic Auth + default redirects. | `2502.21026`, `2011.10121` |
| RT-07 | High | `labs/soar/respond.py:384-388` | `require_3_gates` bypassed when `gates_passed` is omitted/`None`. | `2604.05119` |
| RT-08 | High | `labs/soar/respond.py:620-660`, `FrameworkAudit.cpp:303`, `ThreatEngine.cpp:560,948` | Audit log resets to `GENESIS_DIGEST` on corrupt tail, lacks `flock` & Ed25519/DSSE signing/Merkle anchor; `ThreatEngine` omits findings/returns `"no-openssl"`. | `2509.03821`, `2605.00065` |
| RT-09 | Medium | `DohClient.cpp:330`, `Store.cpp:62`, `LiveRuntime.cpp:784`, `respond.py:600` | Predictable `/tmp/whitedns-doh.q`; zero `chmod`/`umask` (`0700`/`0600`) enforcement; non-atomic C++ file writes. | `2509.03821` |
| RT-10 | Medium | `DohClient`, `Odoh`, `Enrich`, `HttpScanner`, `Transport.cpp` | Blocking TLS/HTTP with no timeouts, missing `WinHttpSetTimeouts`, no HTTP status/chunked decoding or header size cap, unbounded threads, `select()` `FD_SETSIZE`. | `1906.09682` |
| RT-11 | Medium | `respond.py:144,933,1003`, `LiveRuntime.cpp:180,620` | Unbounded `resp.read()`, policy/input JSON reads, and `getline` line/nesting lengths. | `2509.03821` |
| RT-12 | Medium | `AutomationEngine.cpp:467-567`, `main.cpp:1416`, `respond.py:645,938` | `redact_secrets()` is demo-only (`auto-check`); misses JWTs, AWS keys, URL userinfo, `Authorization` headers, JSON KV, PEM blocks. | `2307.00714`, `2504.18784` |
| RT-13 | Medium | `docs/MONITORING.md`, `docs/grafana/whitedns-dashboard.json`, `SiemExport.cpp:323` | 7-line doc stub; no OTel/Prometheus HTTP endpoint, RTT histograms, alert rules, `schema_version`, `event_id`, or `trace_id`. | `2601.00848`, `2604.05119`, `2310.11325` |
| RT-14 | Medium | `DohClient`, `Odoh`, `Transport`, `HttpScanner`, `respond.py` | `TokenBucketLimiter` not wired into network clients; no circuit breaker or retry/backoff. | `2310.11325` |
| RT-15 | Medium | `main.cpp:693-864`, signal handling | No RFC 1035 domain validation at CLI entry; uncaught `std::stoi`; implicit CWD `whitedns.yaml`; zero `sigaction`/top-level exception boundary. | `2604.05119` |
| RT-16 | Low | `main.cpp:631,676,1472,2145`, `SiemExport.cpp:160`, `Enrich.cpp:152` | `-r` collision; colliding exit codes; `--workpaper` emits v1 (no SHA-256) instead of v2; FNV-1a stamped as UUIDv4; unencoded RDAP URL. | `2509.03821` |

---

## Verified arXiv Reference Index (40 Unique Papers)

Every ID, title, author list, year, and URL below was verified against `arxiv.org`. Five papers already appear elsewhere in the repo (marked `*`), and **35 are newly added**.

### CI/CD, Supply Chain, SBOM & Reproducible Builds
| arXiv ID | Title | Authors (Year) | URL |
| --- | --- | --- | --- |
| `2208.03837` | Automatic Security Assessment of GitHub Actions Workflows | G. Benedetti, L. Verderame, A. Merlo (2022) | https://arxiv.org/abs/2208.03837 |
| `2208.03412` | OpenSSF Scorecard: On the Path Toward Ecosystem-wide Automated Security Metrics | N. Zahan, P. Kanakiya, B. Hambleton, S. Shohan, L. Williams (2022) | https://arxiv.org/abs/2208.03412 |
| `2503.00271` | Why Johnny Adopts Identity-Based Software Signing: A Usability Case Study of Sigstore | K. G. Kalu, S. Okorafor, T. Singla, S. Chen, S. Torres-Arias, J. C. Davis (2025) | https://arxiv.org/abs/2503.00271 |
| `2104.06020` | Reproducible Builds: Increasing the Integrity of Software Supply Chains | C. Lamb, S. Zacchiroli (2021) | https://arxiv.org/abs/2104.06020 |
| `2406.10109` | SoK: Analysis of Software Supply Chain Security by Establishing Secure Design Properties | C. Okafor, T. R. Schorlemmer, S. Torres-Arias, J. C. Davis (2024) | https://arxiv.org/abs/2406.10109 |
| `2510.05798` | SBOMproof: Beyond Alleged SBOM Compliance for Supply Chain Security of Container Images | J. Bufalino, M. Di Francesco, A. Blaise, S. Secci (2025) | https://arxiv.org/abs/2510.05798 |
| `2511.20313` | A Reality Check on SBOM-based Vulnerability Management: An Empirical Study and A Path Forward | L. Zhou, M. Dacier, C. Konstantinou (2025) | https://arxiv.org/abs/2511.20313 |
| `2206.07230` | Automating Dependency Updates in Practice: An Exploratory Study on GitHub Dependabot | R. He, H. He, Y. Zhang, M. Zhou (2022) | https://arxiv.org/abs/2206.07230 |

### C++ Hardening, Fuzzing & Static Analysis
| arXiv ID | Title | Authors (Year) | URL |
| --- | --- | --- | --- |
| `2503.21145` | How to Secure Existing C and C++ Software without Memory Safety | Ú. Erlingsson (2025) | https://arxiv.org/abs/2503.21145 |
| `2512.22701` | CFIghter: Automated Control-Flow Integrity Enablement and Evaluation for Legacy C/C++ Systems | S. Houy, B. Kreyssig, A. Bartel (2025) | https://arxiv.org/abs/2512.22701 |
| `2310.03202`* | ResolverFuzz: Automated Discovery of DNS Resolver Vulnerabilities with Query-Response Fuzzing | Q. Zhang, X. Bai, X. Li, H. Duan, Q. Li, Z. Li (2023) | https://arxiv.org/abs/2310.03202 |
| `2509.20308` | Language-Based Protocol Testing | J. A. Zamudio Amaya, L. Krodinger, G. Fraser, A. Zeller (2025) | https://arxiv.org/abs/2509.20308 |
| `2504.13515` | Large Language Models for Validating Network Protocol Parsers | M. Zheng, D. Xie, X. Zhang (2025) | https://arxiv.org/abs/2504.13515 |
| `2510.02185` | FalseCrashReducer: Mitigating False Positive Crashes in OSS-Fuzz-Gen Using Agentic AI | P. C. Amusuo, D. Liu, R. A. Calvo Mendez, J. Metzman, O. Chang, J. C. Davis (2025) | https://arxiv.org/abs/2510.02185 |
| `2608.20637` | ARQ: Agentic CodeQL Query Refinement for C/C++ Vulnerability Detection | C. Wang, Y. Ke, J. Yang, Y.-Y. Tsai, P. Li (2026) | https://arxiv.org/abs/2608.20637 |
| `2604.06506` | Guiding Symbolic Execution with Static Analysis and LLMs for Vulnerability Discovery | M. Shafiuzzaman, A. Desai, W. Guo, T. Bultan (2026) | https://arxiv.org/abs/2604.06506 |

### Containers, IaC, Shell/Python & Network Digital Twins
| arXiv ID | Title | Authors (Year) | URL |
| --- | --- | --- | --- |
| `2608.02669` | Vulnerabilities, Secrets and Misconfiguration in the Highest-Exposure Docker Hub Images | C. Kapelinski, B. Machado, D. Kreutz (2026) | https://arxiv.org/abs/2608.02669 |
| `2208.09097` | Fixing Dockerfile Smells: An Empirical Study | G. Rosa, S. Scalabrino, R. Oliveto (2022) | https://arxiv.org/abs/2208.09097 |
| `2302.01707` | Parfum: Detection and Automatic Repair of Dockerfile Smells | T. Durieux (2023) | https://arxiv.org/abs/2302.01707 |
| `2608.25793` | Closing the Gap: Automated Discovery of Secure Dockerfile Reference Standards via Semantic Clustering in Enterprise Inner Source | J. Hösl, B. Hofmann, P. Stöckle (2026) | https://arxiv.org/abs/2608.25793 |
| `2302.10366` | Programmable System Call Security with eBPF | J. Jia, Y. Zhu, D. Williams, A. Arcangeli, C. Canella, H. Franke, T. Feldman-Fitzthum, D. Skarlatos, D. Gruss, T. Xu (2023) | https://arxiv.org/abs/2302.10366 |
| `2107.12699` | A Large-Scale Security-Oriented Static Analysis of Python Packages in PyPI | J. Ruohonen, K. Hjerppe, K. Rindell (2021) | https://arxiv.org/abs/2107.12699 |
| `2606.27733` | BashCoder-R1: Towards Robust and Explainable Bash Code Generation with Robustness-Aware Group Relative Policy Optimization | L. Yu, P. Wang, J. Xu, J. Zhang, X. Wang, J. Ma, L. Yang, C. Deng, Z. Wang, F. Zhang (2026) | https://arxiv.org/abs/2606.27733 |
| `2606.24853`* | A Lightweight, Open-Source Network Digital Twin Blueprint for IoT-Edge Environments | J. do Amaral, R. C. Sofia (2026) | https://arxiv.org/abs/2606.24853 |

### Rust Ecosystem, Secrets Hygiene, Policy-as-Code & Threat Modeling
| arXiv ID | Title | Authors (Year) | URL |
| --- | --- | --- | --- |
| `2308.15046` | A Closer Look at the Security Risks in the Rust Ecosystem | X. Zheng, Z. Wan, Y. Zhang, R. Chang, D. Lo (2023) | https://arxiv.org/abs/2308.15046 |
| `2003.03296` | Memory-Safety Challenge Considered Solved? An In-Depth Study with All Rust CVEs | H. Xu, Z. Chen, M. Sun, Y. Zhou, M. R. Lyu (2020) | https://arxiv.org/abs/2003.03296 |
| `2504.21312` | Annotating and Auditing the Safety Properties of Unsafe Rust | Z. Rao, J. Zhou, H. Tian, X. Wang, H. Xu (2025) | https://arxiv.org/abs/2504.21312 |
| `2602.06466` | Auditing Rust Crates Effectively | L. Zoghbi, D. Thien, R. Jhala, D. Stefan, C. Stanford (2026) | https://arxiv.org/abs/2602.06466 |
| `2307.00714` | A Comparative Study of Software Secrets Reporting by Secret Detection Tools | S. K. Basak, J. Cox, B. Reaves, L. Williams (2023) | https://arxiv.org/abs/2307.00714 |
| `2504.18784` | Secret Breach Detection in Source Code with Large Language Models | M. N. Rahman, S. Ahmed, Z. Wahab, S. M. Sohan, R. Shahriyar (2025) | https://arxiv.org/abs/2504.18784 |
| `2507.10584` | ARPaCCino: An Agentic-RAG for Policy as Code Compliance | F. Romeo, L. Arena, F. Blefari, F. A. Pironti, M. Lupinacci, A. Furfaro (2025) | https://arxiv.org/abs/2507.10584 |
| `2506.06478` | Enhancing Software Supply Chain Security Through STRIDE-Based Threat Modelling of CI/CD Pipelines | S. Dhandapani (2025) | https://arxiv.org/abs/2506.06478 |

### Runtime Security, Tamper-Evident Logs, SSRF & Encrypted DNS Telemetry
| arXiv ID | Title | Authors (Year) | URL |
| --- | --- | --- | --- |
| `2601.00848` | Temporal Attack Pattern Detection in Multi-Agent AI Workflows: An Open Framework for Training Trace-Based Security Models | R. F. Del Rosario (2026) | https://arxiv.org/abs/2601.00848 |
| `2604.05119` | Governance-Aware Agent Telemetry for Closed-Loop Enforcement in Multi-Agent AI Systems | A. Pathak, N. Jain (2026) | https://arxiv.org/abs/2604.05119 |
| `2509.03821` | Rethinking Tamper-Evident Logging: A High-Performance, Co-Designed Auditing System | R. Zhao, M. Shoaib, V. T. Hoang, W. U. Hassan (2025) | https://arxiv.org/abs/2509.03821 |
| `2605.00065` | Lightweight Tamper-Evident Log Integrity Verification for IoT Edge Environments: A Merkle Tree Pipeline with Adaptive Chunking | M. A. Yağız, F. Horasan, A. H. Yurttakal (2026) | https://arxiv.org/abs/2605.00065 |
| `2502.21026` | Artemis: Toward Accurate Detection of Server-Side Request Forgeries through LLM-Assisted Inter-Procedural Path-Sensitive Taint Analysis | Y. Ji, T. Dai, Z. Zhou, Y. Tang, J. He (2025) | https://arxiv.org/abs/2502.21026 |
| `1906.09682`* | Encrypted DNS → Privacy? A Traffic Analysis Perspective | S. Siby, M. Juárez, C. Díaz, N. Vallina-Rodriguez, C. Troncoso (2019) | https://arxiv.org/abs/1906.09682 |
| `2011.10121`* | Oblivious DNS over HTTPS (ODoH): A Practical Privacy Enhancement to DNS | S. Singanamalla, S. Chunhapanya, J. Hoyland, M. Vavruša, T. Verma, P. Wu, M. Fayed, K. Heimerl, N. Sullivan, C. Wood (2020) | https://arxiv.org/abs/2011.10121 |
| `2310.11325`* | Detection of Malicious DNS-over-HTTPS Traffic: An Anomaly Detection Approach using Autoencoders | S. Salinas Monroy, A. K. Gupta, G. Wahlstedt (2023) | https://arxiv.org/abs/2310.11325 |

*\*Already referenced in `docs/labs/emulation.md` or `docs/research/ARXIV_*.md`; the remaining 35 papers are new additions.*
