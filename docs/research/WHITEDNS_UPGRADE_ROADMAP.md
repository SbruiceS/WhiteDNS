# WhiteDNS Prioritized Upgrade Roadmap

This roadmap synthesizes the 6 research reports in [docs/research/](README.md) together with the local/GitHub project health audit (`SbruiceS/WhiteDNS`) into concrete, testable engineering phases (**P0 → P3**).

> **Important Repository Note:** Local `HEAD` (`1c845b4`) is behind `origin/main` (`0f6f21e`, which already fixed `system`/`popen` injection in `eb56908`). Reconcile with `origin/main` before implementing code changes below.

---

## P0 — Build, CI & Protocol Correctness (Immediate)

| # | Item | Target File(s) | Source / Rationale | Acceptance Criteria |
|---|---|---|---|---|
| P0.1 | Fix Linux/GCC 15 compile error (`missing <cstdint>`) | `include/whitedns/core/FilterEngine.h` | Local WSL GCC 15.2.0 build audit | `cmake --build` succeeds cleanly on Linux/GCC 15 |
| P0.2 | Fix Windows MSVC CI failure (`min`/`max` macro + `invalid_socket_value`) | `src/core/AxfrStream.cpp` | GitHub CI runs `49330666198` & `52196477990` | `windows` job passes on `main` and PR #12 |
| P0.3 | Add `.gitignore` & remove unused `gitsubmodule` Dependabot block | `.gitignore`, `.github/dependabot.yml` | Local `build/` untracked; weekly failing `submodules` Dependabot runs | `git status` clean; Dependabot stops failing weekly |
| P0.4 | Align branch protection required checks | GitHub `main` branch protection settings | Current protection requires `["build"]`, jobs are `linux`/`macos`/`windows` | Required checks match actual `ci.yml` job names |
| P0.5 | Fix `EDNS0` `OPT` parsing bugs (`CLASS` payload size, `ext-rcode`, `DO` bit) | `src/core/Wire.cpp` | [IETF_RFC_MATRIX.md](IETF_RFC_MATRIX.md) (RFC 6891) | `edns_udp_payload` read from `CLASS`, `DO` parsed from `TTL` flags, OPT options retained |
| P0.6 | Harden `decode_qname()` and `TXT` RDATA bounds | `src/core/Wire.cpp`, `tests/test_wire.cpp` | [IETF_RFC_MATRIX.md](IETF_RFC_MATRIX.md) (RFC 1035) | Backward-only compression pointers, 255B max decompressed name, strict TXT overrun error |
| P0.7 | Unshadow system `libjsoncpp` header | `CMakeLists.txt`, `include/json/json.h` | Local audit: `include/` precedes `${JSONCPP_INCLUDE_DIRS}` | System `jsoncpp` header used consistently when linked |

---

## P1 — Core Detection, Telemetry & Compliance Upgrades (High Impact)

| # | Item | Target File(s) | Source / Rationale | Acceptance Criteria |
|---|---|---|---|---|
| P1.1 | Decode **Extended DNS Errors (EDE, Option 15)** + paired `CD=0`/`CD=1` diagnostics | `src/core/Wire.cpp`, `src/core/FaultReport.cpp`, `src/core/DnssecPath.cpp` | [IETF_RFC_MATRIX.md](IETF_RFC_MATRIX.md) (RFC 8914), [SANS_DNS_DEFENSE.md](SANS_DNS_DEFENSE.md) | `whitedns faults` prints `ede_code` + `ede_text` and distinguishes DNSSEC failure from outage |
| P1.2 | Add **KL-divergence, Jaccard, `/24` Jaccard, and bigram perplexity** (zero deps) | `include/whitedns/core/DnsMath.h`, `src/core/DnsMath.cpp` | [ARXIV_RESEARCH.md](ARXIV_RESEARCH.md), [SANS_DNS_DEFENSE.md](SANS_DNS_DEFENSE.md) (`freq.py`) | Unit tests validate entropy, KL, Jaccard, and Laplace-smoothed bigram scoring |
| P1.3 | Use **`/24`-bucket Jaccard** to reduce CDN geo-steering false positives | `src/core/PoisonClassifier.cpp`, `src/core/PoisonProof.cpp` | [ARXIV_RESEARCH.md](ARXIV_RESEARCH.md) | Keeps 3-gate confirmation theorem intact; distinguishes geo-steering from disjoint poison |
| P1.4 | Unify `FrameworkAudit` posture bands (`ok`/`warning`/`degraded`/`exposed`) with exit codes | `src/FrameworkAudit.cpp`, `src/main.cpp` | [NIST_AND_GOV_STANDARDS.md](NIST_AND_GOV_STANDARDS.md) | Exit codes `0`/`4`/`2`/`3` match emitted `posture` field |
| P1.5 | Upgrade workpaper JSON to **`whitedns.grc.workpaper.v2`** | `src/FrameworkAudit.cpp` | [NIST_AND_GOV_STANDARDS.md](NIST_AND_GOV_STANDARDS.md) (SP 800-81r3, 800-53r5, CSF 2.0, CIS v8.1, NIS2) | Includes UTC timestamp, SHA-256 `source_audit_digest`, `evidence_mode`, crosswalk, `manual_attestations_required[]` |
| P1.6 | Add additive telemetry columns + `baselines` table | `schema/observations.sql` | [SANS_DNS_DEFENSE.md](SANS_DNS_DEFENSE.md) | Tracks `vantage_point`, `apex_domain`, `fqdn_len`, `shannon_entropy`, `ede_code`, `tier`, `gates_passed`, `single_vantage` |
| P1.7 | Add `telemetry_mode` & `stage` fields to rule output | `src/core/ThreatEngine.cpp`, `rules/catalog.json` | [MITRE_ATTACK_AND_DETECTION_BLUEPRINT.md](MITRE_ATTACK_AND_DETECTION_BLUEPRINT.md) | Every rule output emits `OBSERVATION`/`ANOMALY`/`FINDING`/`CONFIRMED` and `active_single`/`active_multi`/`passive` |

---

## P2 — Modern Protocol, Cloud & Privacy Security (Medium Term)

| # | Item | Target File(s) | Source / Rationale | Acceptance Criteria |
|---|---|---|---|---|
| P2.1 | Add **DNS Cookies (RFC 7873)** Option 10 & strict response echo checks (RFC 5452) | `src/core/Wire.cpp`, `src/core/Transport.cpp` | [IETF_RFC_MATRIX.md](IETF_RFC_MATRIX.md) | Sends/validates client+server cookies; validates TXID, QNAME, QTYPE, QCLASS, and `TC=1` → TCP retry |
| P2.2 | Structured **`SVCB`/`HTTPS` (RFC 9460)** & **`CAA` (RFC 8659/8657)** parsing | `src/core/Wire.cpp`, `src/core/ProtocolEngine.cpp` | [IETF_RFC_MATRIX.md](IETF_RFC_MATRIX.md), [OWASP_OWSC_SECURITY.md](OWASP_OWSC_SECURITY.md) | Enforces strictly increasing `SvcParams` keys; extracts `alpn`, `ech`, `dohpath` |
| P2.3 | Implement **16 OWASP/CSA/CIS `WDNS-*` rules** (dangling CNAME/NS/MX, rebinding/metadata IP, split-horizon leak, DMARCbis/MTA-STS/TLS-RPT/BIMI, wildcard, IDN) | `rules/catalog.json`, `src/core/ThreatEngine.cpp`, `src/core/ChainTools.cpp` | [OWASP_OWSC_SECURITY.md](OWASP_OWSC_SECURITY.md), [IETF_RFC_MATRIX.md](IETF_RFC_MATRIX.md) (RFC 9989–9991) | Safe, non-destructive checks with explicit FP notes and remediation |
| P2.4 | Upgrade `DnssecPath` for **key-rollover diagnostics, NSEC3 `iterations > 0`, SHA-1 deprecation (RFC 9905), and >1232B PQC/fragmentation warnings** | `src/core/DnssecPath.cpp`, `src/Dnssec.cpp` | [ARXIV_RESEARCH.md](ARXIV_RESEARCH.md), [IETF_RFC_MATRIX.md](IETF_RFC_MATRIX.md) (RFC 9276, 9824, 9904, 9905) | Flags SHA-1, high NSEC3 iterations, compact denial (`NXNAME`), and oversized UDP responses; migrate deprecated OpenSSL 3.0 `RSA_new`/`RSA_set0_key` |
| P2.5 | Model **RFC 8467 padding & timing residuals** + deterministic RFC 9230 test vectors | `src/core/OdohLeakModels.cpp`, `tests/test_odoh.cpp` | [ARXIV_RESEARCH.md](ARXIV_RESEARCH.md), [IETF_RFC_MATRIX.md](IETF_RFC_MATRIX.md) | Roundtrip query+response encryption/decryption test vectors pass in `ctest` |
| P2.6 | Add **QNAME minimization probe (RFC 9156)** and encrypted DNS (DoT/DoH) validation checks | `src/core/ResolverIntel.cpp`, `src/FrameworkAudit.cpp` | [IETF_RFC_MATRIX.md](IETF_RFC_MATRIX.md), [NIST_AND_GOV_STANDARDS.md](NIST_AND_GOV_STANDARDS.md) | Detects minimization support and `SC-8`/`SC-21` encrypted transport posture |

---

## P3 — SIEM Interoperability, Intelligence & Automation (Long Term)

| # | Item | Target File(s) | Source / Rationale | Acceptance Criteria |
|---|---|---|---|---|
| P3.1 | Zeek (`dns.log`) / Suricata / Sigma JSON serializer | `src/main.cpp` / new `src/core/Export.cpp` | [MITRE_ATTACK_AND_DETECTION_BLUEPRINT.md](MITRE_ATTACK_AND_DETECTION_BLUEPRINT.md), [SANS_DNS_DEFENSE.md](SANS_DNS_DEFENSE.md) | `--format zeek-json` or `--format ecs` output correlates directly with SIEM rules |
| P3.2 | Scoped allowlists/suppressions & authorized `--sinkhole-ips` policy file | `whitedns.yaml`, `src/core/PoisonClassifier.cpp` | [SANS_DNS_DEFENSE.md](SANS_DNS_DEFENSE.md), [MITRE_ATTACK_AND_DETECTION_BLUEPRINT.md](MITRE_ATTACK_AND_DETECTION_BLUEPRINT.md) | RPZ sinkholes and split-horizon policies do not trigger false poisoning alerts |
| P3.3 | STIX 2.1 indicator & BIND RPZ export hooks for confirmed findings | `src/core/ThreatFeeds.cpp` | [MITRE_ATTACK_AND_DETECTION_BLUEPRINT.md](MITRE_ATTACK_AND_DETECTION_BLUEPRINT.md) | Exports only `CONFIRMED` / operator-approved indicators |
| P3.4 | Baseline-relative drift detection (entropy/length percentiles, `nxdomain_ratio`, low-TTL churn) | `src/core/StatDetect.cpp`, `src/core/ResolverEngine.cpp` | [SANS_DNS_DEFENSE.md](SANS_DNS_DEFENSE.md), [ARXIV_RESEARCH.md](ARXIV_RESEARCH.md) | Persistent baselines per `(target, vantage_point)` with explainable z-scores & SPRT |
| P3.5 | DoQ (RFC 9250), XFR-over-TLS (RFC 9103), DDR/DNR (RFC 9462/9463) roadmap evaluation | `src/core/Transport.cpp`, `src/core/DohClient.cpp` | [IETF_RFC_MATRIX.md](IETF_RFC_MATRIX.md) | Optional build-gated support for next-gen encrypted discovery/transport |

---

## Verification Discipline

Every upgrade implemented from this roadmap should verify:
1. Clean Release builds on Linux (`g++`), macOS (`clang++`), and Windows (`MSVC` via vcpkg) in CI.
2. `ctest --output-on-failure` passing (`whitedns_wire`, `whitedns_odoh`, `whitedns_help`, plus new `DnsMath`/EDE/cookie tests).
3. `whitedns audit --format json --color never <authorized-domain>` emitting valid JSON matching `whitedns.grc.workpaper.v2`.
4. Zero regressions in safety discipline (no unauthorized AXFR/UPDATE, no false poisoning confirmations without all 3 gates).
