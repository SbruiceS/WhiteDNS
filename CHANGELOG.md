# Changelog

All notable changes to WhiteDNS are documented in this file. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Security
- **Rust GUI (`gui-rs`):**
  - Removed world-writable `/tmp/whitedns-build/whitedns` binary fallback from `gui-rs/src/runner.rs` and `gui-rs/run-wsl.sh`; restricted auto-discovery to validated `$WHITEDNS_BIN`, user-owned non-writable `$HOME/.cache/whitedns-build/whitedns`, anchored repo/exe sibling paths, and safe `PATH` entries.
  - Added `run_command_bounded()` with wall-clock timeouts (`60s`) and per-stream output caps (`16 MiB`) across all subprocess invocations in `runner.rs`.
  - Validated `DOCKER_HOST` to allow `unix:///...` and loopback `tcp://` unless explicitly opted into remote Docker.
  - Enforced `https://`-only scheme validation on inspector hyperlinks (`app.rs`), bounded file reads (`32 MiB`), path validation, and atomic temp-file writes with `0600` permissions on Unix.
  - Enforced JSON payload (`32 MiB`), node (`100,000`), and edge (`500,000`) bounds in `GraphDocument::parse_auto()` (`model.rs`).
  - Neutralized CSV formula injection (CWE-1236) in `export.rs::csv_escape()` and removed the last non-test `.unwrap()`.
  - Enabled `[lints.rust] unsafe_code = "forbid"` and Clippy safety lints in `gui-rs/Cargo.toml`, added `gui-rs/deny.toml` and `gui-rs/.cargo/config.toml`.
  - Passed `--locked` to `cargo build --release` in `gui-rs/run-wsl.sh`.
- **Policy-as-Code & Secrets Hygiene:**
  - Added `.gitattributes` enforcing LF for shell/Python/Rust/YAML/TOML/Rego and CRLF for PowerShell.
  - Expanded `.gitignore` to exclude `.env.*`, private keys, databases, logs, temp files, and IDE folders.
  - Added `.gitleaks.toml` and `.pre-commit-config.yaml`.
  - Added OPA/Rego policies and unit tests under `policy/` for `docker-compose.yml`, `.clab.yml`, and `whitedns.yaml`.
- **Governance & Observability:**
  - Expanded `SECURITY.md` with supported versions, private reporting, SLAs, severity rubric, safe harbor, and commit-signing guide.
  - Added `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `docs/THREAT_MODEL.md`, and `docs/grafana/prometheus-alerts.yml`.
  - Expanded `docs/MONITORING.md` into a full Prometheus, Grafana, OpenTelemetry, SIEM, and SOAR observability guide.

### Added
- Added `"doctor"` to `ALLOWED_SUBCOMMANDS` in `gui-rs/src/runner.rs`.
- Removed developer-specific hardcoded repository paths from `detect_repo_root()`.
- Added Rust unit tests covering URL scheme validation, I/O path checks, CSV formula neutralization, `parse_auto()` bounds, `/tmp` fallback rejection, `DOCKER_HOST` validation, `"doctor"` allowlist, and bounded command execution.

## [0.1.0] - Initial Baseline
- C++17 `whitedns` CLI with multi-resolver DNS, DNSSEC, DoH/DoT/ODoH, PCAP/passive ingestion, audit/GRC workpapers, and Containerlab/SR Linux integration.
- Native Rust `eframe`/`egui` Graph Intelligence workbench (`gui-rs/`).
- Isolated Containerlab labs (DNS attack range, SR Linux fabric, and Python stdlib SOAR responder).
