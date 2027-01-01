# Security Policy

WhiteDNS is owned by Cosinfotech Solutions.

## Reporting a Vulnerability

Please report security defects privately using **one** of these channels:

1. **GitHub Private Vulnerability Reporting (preferred):** open a draft advisory via the repository's **Security -> Advisories -> Report a vulnerability** page.
2. **Email:** `sbruicesingh@haclon.in` (include `[WhiteDNS Security]` in the subject line, affected version/commit SHA, reproduction steps, and impact assessment).

Do **not** open public GitHub issues for unpatched vulnerabilities, and do **not** send live attack traffic against third-party resolvers or domains to prove a report.

## Supported Versions

| Version | Supported | Notes |
| --- | --- | --- |
| `main` (current development) | Yes | Active security fixes and hardening |
| Latest tagged release | Yes | Critical and High severity backports |
| Older releases / forks | No | Upgrade to latest release |

## Response SLAs

| Severity | Initial Acknowledgment | Triage & Plan | Target Fix / Advisory |
| --- | --- | --- | --- |
| **Critical** | <= 24 hours | <= 48 hours | <= 7 days |
| **High** | <= 2 business days | <= 5 business days | <= 14 days |
| **Medium** | <= 5 business days | <= 10 business days | <= 30 days |
| **Low** | <= 10 business days | Best effort | Next scheduled release |

## Severity Rubric

- **Critical:** Remote code execution, TLS verification bypass enabling active MITM on DNS/DoH/DoT/ODoH, CI/CD secret exfiltration, or command/zone injection in SOAR enforcement.
- **High:** Denial-of-service via crafted wire/PCAP/JSON inputs, arbitrary file overwrite/traversal, weak integrity verification of audit evidence, or privilege escalation in local runners/labs.
- **Medium:** Information disclosure, SSRF/redirect bypass, missing security headers/sandbox hardening, CSV/HTML escaping defects, or lack of timeouts/rate limits.
- **Low:** Hardening gaps without direct exploitability, documentation drift, or non-sensitive local config issues.

## Safe Harbor

Cosinfotech Solutions supports good-faith security research conducted in compliance with this policy. If you report a vulnerability responsibly against your own infrastructure or the isolated WhiteDNS local labs (`172.31.250-254.0/24` / RFC 5737 test zones) without accessing third-party data or degrading external services, we will not pursue legal action for that research.

## Commit Signing (GPG / SSH)

Signed commits are requested and will be enforced via branch rulesets. To configure signing locally:

### Option A: SSH Signing (Git 2.34+)
```bash
git config --global gpg.format ssh
git config --global user.signingkey ~/.ssh/id_ed25519.pub
git config --global commit.gpgsign true
git config --global tag.gpgsign true
```
Upload the public key to GitHub under **Settings -> SSH and GPG keys** as a **Signing Key**.

### Option B: GPG Signing
```bash
gpg --full-generate-key
git config --global user.signingkey <YOUR_KEY_ID>
git config --global commit.gpgsign true
git config --global tag.gpgsign true
```
Verify recent commits with `git log --show-signature -n 5`.

## Repository Rules

- `main` accepts changes only through a pull request.
- Review requests are assigned to `SbruiceS` through `.github/CODEOWNERS`.
- GitHub will not request a review from the person who opened the pull request. Your own pull request is not a missing assignment.
- Another person's pull request must be approved by `SbruiceS` before it merges.
- Force-push and deletion of `main` are rejected.
- Required status checks must pass before merge when a workflow is present.
- Signed commits are requested. Unsigned commits can still be blocked by the branch rule once signing is required in the GitHub setting.
- Secrets do not belong in the tree. A token pasted into a chat or a commit must be revoked immediately.
- The license grants use, not the right to change the source. A fork is not an authorized release.

These files do not replace GitHub branch protection. Protection is set on the repository settings for `main`.
