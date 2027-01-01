# Contributing to WhiteDNS

Thank you for your interest in improving WhiteDNS. Please review the license terms and [SECURITY.md](SECURITY.md) before submitting changes.

> **Note:** WhiteDNS is owned by Cosinfotech Solutions. The repository license governs authorized use and distribution; forks are not authorized releases.

## Development Workflow

1. Create a feature branch from `main` (direct pushes and force-pushes to `main` are blocked).
2. Keep pull requests focused and small. All changes require review by the maintainers listed in `.github/CODEOWNERS`.
3. Sign your commits with SSH or GPG (`git config commit.gpgsign true`); see [SECURITY.md](SECURITY.md#commit-signing-gpg--ssh).
4. Never commit secrets, `.env` files, private keys, or live capture artifacts (`labs/artifacts/`).

## Local Checks

Install pre-commit hooks to run hygiene, secret scanning, and static checks automatically:

```bash
pip install pre-commit
pre-commit install
pre-commit run --all-files
```

### C++17 CLI
```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build --output-on-failure
```

### Rust Graph Workbench (`gui-rs`)
```bash
cargo test --manifest-path gui-rs/Cargo.toml --locked
cargo clippy --manifest-path gui-rs/Cargo.toml --locked --all-targets -- -D warnings
cargo build --release --manifest-path gui-rs/Cargo.toml --locked
```

### Python SOAR & Lab Tooling
```bash
python3 -m unittest discover -s labs/soar/tests -v
```

### Policy-as-Code (OPA / Conftest)
```bash
opa test policy/
conftest test -p policy docker-compose.yml labs/*.clab.yml whitedns.yaml
```

## Line Endings

Repository line endings are enforced by `.gitattributes`:
- Shell, Python, Rust, C/C++, YAML, TOML, Rego, and Dockerfiles use **LF**.
- PowerShell scripts (`*.ps1`) use **CRLF**.

## Reporting Security Issues

Do **not** report security vulnerabilities through public issues or pull requests. Follow [SECURITY.md](SECURITY.md).
