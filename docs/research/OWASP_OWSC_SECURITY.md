# OWASP, OWSC & Application/Cloud DNS Security Research

**Product:** WhiteDNS  
**Developer:** Cosinfotech Solutions  
**Document Purpose:** Defensive research mapping OWASP guidance, open cloud/network security benchmarks (CSA, CIS, NIST SP 800-81 Rev. 3, OpenSSF), and factual clarification of "OWSC" to safe, non-destructive `WDNS-*` detection rules.  
**Taxonomy Alignment:** Follows `whitedns.rules.v1` ([catalog.json](file:///e:/WhiteDNS/rules/catalog.json)) and [THREAT_TAXONOMY.md](file:///e:/WhiteDNS/docs/THREAT_TAXONOMY.md).

> **Evidence Discipline:** `Observation ≠ Anomaly ≠ Security finding ≠ Confirmed attack.`  
> Under WhiteDNS's **Safe profile**, checks never send AXFR or RFC 2136 `UPDATE` to third-party nameservers, never attempt to claim dangling cloud resources, and never bypass domain-ownership controls. Rules requiring live packet/flow telemetry, registrar RDAP, or active HTTP/SMTP probing are explicitly scoped to non-destructive indicators or marked as requiring additional telemetry.

---

## 1. Factual Clarification: What Is "OWSC"?

Web research confirms that **OWSC is not a mainstream cybersecurity standard or global web/cloud security organization**. In application and DNS security discussions, "OWSC" is most frequently a conflation or typo for **OWASP** (*Open Worldwide Application Security Project*, formerly *Open Web Application Security Project*).

Other verified, unrelated uses of the acronym `OWSC` include:
- **One-Way Secure Computation (OWSC)** — theoretical cryptography protocols using strictly one-way communication channels.
- **Optical Wireless Scattering / Satellite Communication (OWSC)** — physical-layer networking research for free-space optical and satellite links.
- **Oilfield Water Stewardship Council (OWSC)** — an energy-sector sustainability and water-governance body.

Because there is no canonical "OWSC DNS Security Standard," WhiteDNS aligns its open web, application, and cloud DNS posture against **OWASP**, complemented by:
- **Cloud Security Alliance (CSA)** — cloud attack surface, dangling DNS hygiene, and Zero Trust / protective DNS guidance.
- **Center for Internet Security (CIS)** — ISC BIND Benchmark hardening controls.
- **NIST SP 800-81 Rev. 3** — *Secure Domain Name System (DNS) Deployment Guide*, which **superseded and withdrew NIST SP 800-81-2 (2013)**, shifting DNS from passive infrastructure to an active defense layer covering DoH/DoT/DoQ, dangling CNAMEs, subdomain takeovers, email auth (SPF/DKIM/DMARC), and Zero Trust alignment.
- **OpenSSF (Open Source Security Foundation)** — software supply chain security (Scorecard / Best Practices) relevant to DNS infrastructure components (e.g., CoreDNS, resolvers) and preventing supply-chain/domain-lookup abuse.

---

## 2. OWASP Guidance Touching DNS

### 2.1 OWASP Web Security Testing Guide (WSTG)
- **Information Gathering (`WSTG-INFO`)**: Passive and active reconnaissance mapping an organization's external DNS footprint before application testing.
  - *Passive sources*: Certificate Transparency (CT) logs, search engines/aggregators, web archives.
  - *Active checks (authorized scope only)*: Wordlist subdomain enumeration, authoritative DNS record inspection. *(Note: AXFR attempts are excluded from WhiteDNS's third-party safe profile.)*
- **Configuration and Deployment Management — Test for Subdomain Takeover (`WSTG-CONF-10` in v4.2 / `WSTG-CONF-08` in newer editions)**:
  - Identifies dangling `CNAME`, `A`, `MX`, or `NS` records referencing deprovisioned cloud/SaaS resources or expired external domains.
  - Documented impacts: phishing under a trusted domain, cookie/session theft via parent-scoped cookies (`.example.com`), CORS/CSP bypasses trusting `*.example.com`, OAuth/SSO redirect-URI abuse, and unauthorized TLS certificate issuance via automated CAs.

### 2.2 OWASP ASVS (Application Security Verification Standard)
- Historically centered in **Chapter 9 (Communications Security)** in v4 (and equivalent sections in newer editions).
- Mandates strong TLS across the entire application, deprecation of obsolete protocols (SSLv3, TLS 1.0, TLS 1.1), and strict certificate validation.
- Intersects with DNS via:
  - **Domain Validation (DV)** for TLS certificate issuance (DNS-01 TXT challenges alongside HTTP-01).
  - **CAA records (RFC 8659)** restricting which Certificate Authorities may issue certificates for a domain, mitigating misissuance by rogue or compromised CAs.
  - **Domain identity & email authentication** (DMARC/SPF/DKIM) reducing phishing and password-reset spoofing vectors.

### 2.3 OWASP Top 10 (2021 & 2025) & API Security Top 10 (2023)

| Standard | Category | DNS / Cloud Relevance |
| :--- | :--- | :--- |
| **OWASP Top 10 (2021)** | `A05:2021` Security Misconfiguration | Dangling DNS records, overly broad wildcards, missing CAA/DMARC, exposed internal records via split-horizon leaks. |
| **OWASP Top 10 (2021)** | `A10:2021` Server-Side Request Forgery (SSRF) | DNS rebinding (low TTL flipping public IP → `127.0.0.1` / `169.254.169.254`) bypassing URL validation. |
| **OWASP Top 10 (2025)** | `#2` Security Misconfiguration | Elevated priority covering cloud-native DNS, IAM-misconfigured hosted zones, and insecure defaults. |
| **OWASP Top 10 (2025)** | `#3` Software Supply Chain Failures | New/promoted focus; relates to dependency confusion, compromised external DNS/SaaS dependencies, and OpenSSF hardening of DNS components. |
| **OWASP Top 10 (2025)** | `#10` Mishandling Exceptional Conditions | New focus; DNS resolution failures, `SERVFAIL`/timeout fallbacks, and fail-open security validation paths. |
| **API Security Top 10 (2023)** | `API7:2023` Server Side Request Forgery | APIs fetching remote user-supplied URIs without pinning the validated resolved IP. |
| **API Security Top 10 (2023)** | `API8:2023` Security Misconfiguration | Misconfigured cloud DNS, missing transport hardening, exposed staging/internal endpoints. |
| **API Security Top 10 (2023)** | `API9:2023` Improper Inventory Management | Undocumented/forgotten API subdomains, legacy versions (`v1`), and orphaned CNAMEs expanding attack surface. |
| **API Security Top 10 (2023)** | `API10:2023` Unsafe Consumption of APIs | Blindly trusting third-party service endpoints and external DNS-routed integrations. |

### 2.4 OWASP Cheat Sheets
- **Server-Side Request Forgery Prevention Cheat Sheet** (`Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html`):
  - Explicitly warns that *"checking DNS answers separately does not prevent DNS rebinding"* (TOCTOU race condition between validator lookup and HTTP client lookup).
  - Recommended mitigation: resolve once → validate IP against deny/allow lists (blocking RFC 1918, loopback, link-local/`169.254.169.254`) → pin the HTTP client socket directly to the validated IP while preserving the original hostname in the `Host` header, **TLS SNI**, and certificate hostname verification.
  - Defense-in-depth: strict VPC/firewall egress rules blocking access to internal services and cloud metadata endpoints.
- **Transport Layer Security Cheat Sheet** (`Transport_Layer_Security_Cheat_Sheet.html`): Replaces the deprecated *Transport Layer Protection* cheat sheet; covers strong TLS configuration and certificate trust preservation.
- **Email Validation and Verification in Identity Systems Cheat Sheet** (`Email_Validation_and_Verification_in_Identity_Systems_Cheat_Sheet.html`): Covers domain/email trust hygiene in identity flows.

---

## 3. Related Open, Cloud & Enterprise DNS Standards

| Framework | Scope | Key DNS Security Controls |
| :--- | :--- | :--- |
| **CSA (Cloud Security Alliance)** | Cloud-native & Zero Trust | Dangling DNS remediation (`CNAME`, `TXT`, `MX`), IAM least-privilege separation on Route 53 / Cloud DNS / Azure DNS, cloud-delivered protective DNS (DoH/DoT) to block C2/phishing pre-resolution. |
| **CIS Benchmark for ISC BIND** | Authoritative/recursive server hardening | Restrict `allow-recursion` and `allow-transfer`, hide version (`version none;`), run non-privileged / chroot, enable DNSSEC validation, enable detailed query & security logging. |
| **NIST SP 800-81 Rev. 3** *(supersedes SP 800-81-2)* | Enterprise & Zero Trust DNS | DNS as an active defense layer (Protective DNS), encrypted DNS (DoH/DoT/DoQ), dangling CNAME & subdomain takeover risk, email auth (SPF/DKIM/DMARC), NIS2/Zero Trust alignment. |
| **OpenSSF** | Supply chain & OSS infrastructure | Scorecard & Best Practices evaluations for open-source DNS components (e.g., CoreDNS) and supply-chain lookup hardening. |

---

## 4. Practical Web & Cloud DNS Attack Surfaces

### 4.1 Subdomain Takeover & Dangling Records
- **`CNAME` (most common):** Points to deprovisioned SaaS/cloud endpoints (e.g., AWS S3 website endpoints, Azure App Service `*.azurewebsites.net`, Azure Traffic Manager `*.trafficmanager.net`, GitHub Pages, Heroku).
- **`A` / `AAAA`:** Points to released static/Elastic IPs returned to a cloud provider's public pool.
- **`NS`:** Parent delegation points to a deleted hosted zone (e.g., deleted Route 53 zone) or expired external DNS provider, enabling full branch hijacking.
- **`MX`:** Points to a canceled third-party email/ticketing tenant, enabling interception of inbound mail and password-reset flows.
- **Cloud-native mitigations:**
  - *AWS Route 53*: Prefer **Alias records** linked to account-scoped resource IDs over raw `CNAME` strings.
  - *Microsoft Azure*: Enforce custom domain verification TXT records (`asuid.<subdomain>`).
  - *Process*: Delete DNS records **before** decommissioning cloud resources.

### 4.2 DNS Rebinding
- Exploits very short TTLs (e.g., `0`–`5` s) to return a public IP during validation and switch to a private/loopback/link-local IP (`127.0.0.1`, RFC 1918, `169.254.169.254`) on the subsequent connection.
- Note: A single-vantage DNS lookup can flag **anomalous public-name → internal/metadata IP responses** or **ultra-low TTL patterns**, but confirming an active rebinding attack requires multi-query temporal correlation or HTTP/application-layer telemetry.

### 4.3 Email & Brand Protection via DNS
- **Outbound authentication:** `SPF` (RFC 7208), `DKIM`, `DMARC` (RFC 7489; progressing from `p=none` to `p=quarantine`/`p=reject` with `rua`/`ruf` reporting).
- **Brand trust:** `BIMI` (requires `p=quarantine` or `p=reject` DMARC and typically a Verified Mark Certificate).
- **Inbound SMTP transport encryption:**
  - **`MTA-STS` (RFC 8461):** `_mta-sts.<domain>` TXT record + HTTPS policy file enforcing TLS ≥ 1.2 with valid certificates (`testing` or `enforce` mode) to defeat STARTTLS downgrade/MitM attacks.
  - **`TLS-RPT` (RFC 8460):** `_smtp._tls.<domain>` TXT record requesting daily JSON reports of SMTP TLS successes and failures.
- **PKI / TLS issuance governance:** `CAA` (RFC 8659) restricting authorized CAs.

### 4.4 Wildcard DNS Abuse, Typosquatting & IDN Homographs
- **Wildcard DNS (`*`):** Catch-all `*.example.com` records complicate subdomain takeover detection, mask NXDOMAIN signals, and can be abused for dynamic phishing/SEO spam or broaden cookie/CSP/CORS blast radius.
- **IDN Homographs & Punycode (`xn--`):** Unicode scripts (e.g., Cyrillic `а` U+0430 vs Latin `a` U+0061) encoded as `xn--` ASCII labels. Even with valid Let's Encrypt TLS certificates, homographs deceive users and evade naive ASCII filters.

### 4.5 Cloud Split-Horizon DNS Leaks & Internal Domain Exposure
- **Misconfigured view/ACL filters:** Public authoritative servers answering external queries with RFC 1918 addresses, SRV records for domain controllers, or internal hostnames.
- **Forwarding & hybrid leaks:** Conditional forwarders leaking internal namespaces (`.internal`, `.corp`, private TLDs) toward public resolvers (`8.8.8.8`, `1.1.1.1`).
- **DDNS / SOA / Telemetry exposure:** Dynamic DNS/SOA metadata leaking Active Directory naming schemes, or overly broad IAM permissions exposing centralized Route 53 Resolver / Cloud DNS query logs containing internal topology.

---

## 5. Proposed Safe `WDNS-*` Rule Catalog (OWASP & Cloud Extensions)

All rules below are **safe, authorized, and non-destructive** (no AXFR to third-party NS, no RFC 2136 `UPDATE`, no resource claiming). Rule IDs extend the existing `WDNS-<CATEGORY>-NNN` convention in [catalog.json](file:///e:/WhiteDNS/rules/catalog.json) without colliding with `WDNS-DNSSEC-001`, `WDNS-DELEG-001`, or `WDNS-CNAME-001`.

| Rule ID | Severity | Confidence | Class | Detection Condition (Safe Single/Multi-Query) | False-Positive Notes | Remediation | References |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `WDNS-TAKEOVER-001` | `high` | `medium` | `SUSPICIOUS` | `CNAME` points to known third-party cloud/SaaS suffix (e.g., S3, `azurewebsites.net`, `trafficmanager.net`, `github.io`) and resolves to `NXDOMAIN` or unallocated target. | Private/staging endpoints temporarily suspended or requiring auth/origin checks; confirm ownership before action. | Remove dangling `CNAME` before decommissioning resources; prefer Route 53 Alias records or `asuid` TXT verification. | `WSTG-CONF-10`, `NIST-SP-800-81r3`, `CSA-DNS` |
| `WDNS-TAKEOVER-002` | `high` | `high` | `FINDING` | Delegated subdomain `NS` record resolves to `NXDOMAIN`, `REFUSED`, or `SERVFAIL` across authoritative parent delegation chain. | Temporary provider maintenance or firewall blocking ICMP/UDP probes; verify via redundant resolvers. | Remove stale `NS` delegation at the parent zone or restore the authoritative hosted zone. | `WSTG-CONF-10`, `RFC1034`, `RFC2182` |
| `WDNS-TAKEOVER-003` | `high` | `medium` | `SUSPICIOUS` | `MX` target hostname resolves to `NXDOMAIN` or points to a deprovisioned SaaS mail/ticketing domain. | Null-MX (`0 .`, RFC 7505) is valid and must **not** trigger this rule. | Remove unused `MX` records or publish a Null-MX (`0 .`) for non-sending domains. | `WSTG-CONF-10`, `RFC7505`, `CSA-DNS` |
| `WDNS-TAKEOVER-004` | `medium` | `low` | `ANOMALY` | `A`/`AAAA` record for a public subdomain points to a cloud-provider IP range that fails ownership correlation or is marked stale in asset inventory. | Multi-tenant CDNs, NAT gateways, and load balancers legitimately reuse shared IP space; needs asset inventory (`API9:2023`) to avoid FPs. | Maintain cloud IP/DNS inventory; release DNS records prior to freeing Elastic/static IPs. | `WSTG-CONF-10`, `OWASP-API9-2023`, `CSA-DNS` |
| `WDNS-REBIND-001` | `high` | `high` | `FINDING` | Publicly queried domain resolves `A`/`AAAA` to loopback (`127.0.0.0/8`, `::1`), link-local/cloud metadata (`169.254.0.0/16`, `169.254.169.254`, `fe80::/10`), or unspecified (`0.0.0.0`, `::`). | Intentional internal/split-horizon dev aliases (`localhost.example.com`) or sinkhole responses. | Remove public records pointing to private/metadata space; enforce SSRF IP pinning (preserve Host/SNI/cert checks). | `OWASP-SSRF-CS`, `OWASP-API7-2023`, `RFC1918` |
| `WDNS-REBIND-002` | `medium` | `medium` | `SUSPICIOUS` | Authoritative/recursive responses show RFC 1918 IP (`10/8`, `172.16/12`, `192.168/16`) combined with ultra-low TTL (`≤ 30 s`) on a public hostname. | Internal corporate services intentionally exposed in split-horizon DNS or fast-failover GSLB. | Verify whether split-horizon leakage is unintended; increase TTL where appropriate and enforce client-side IP pinning. | `OWASP-SSRF-CS`, `OWASP-A10-2021` |
| `WDNS-REBIND-003` | `medium` | `low` | `ANOMALY` | Repeated queries across TTL boundary return inconsistent public-to-private IP flips on the same FQDN. | Round-robin/GSLB returning different *public* IPs is normal; only public↔private flips should trigger. Requires multi-query telemetry (`INCONCLUSIVE` on single shot). | Pin resolved IP at HTTP client layer; block egress to RFC 1918 and `169.254.169.254` at VPC/firewall. | `OWASP-SSRF-CS`, `OWASP-A10-2021` |
| `WDNS-EMAIL-001` | `medium` | `high` | `ANOMALY` | Domain with active `MX` lacks a `_dmarc.<domain>` TXT record or publishes `p=none` without enforcement roadmap. | Parked/non-sending domains with Null-MX may use `v=DMARC1; p=reject;`. | Publish `_dmarc` TXT record; transition from `p=none` → `p=quarantine` → `p=reject` after verifying `rua` reports. | `RFC7489`, `NIST-SP-800-81r3`, `OWASP-ASVS` |
| `WDNS-EMAIL-002` | `medium` | `high` | `ANOMALY` | `SPF` TXT record missing, duplicated, uses `+all`, or exceeds 10 DNS lookup limit (RFC 7208 permerror). | Multiple unrelated TXT records are valid; only count strings beginning with `v=spf1`. | Consolidate to one `v=spf1` record ending in `-all` or `~all` and keep lookups ≤ 10. | `RFC7208`, `NIST-SP-800-81r3` |
| `WDNS-EMAIL-003` | `low` | `high` | `ANOMALY` | Active `MX` domain lacks `_mta-sts.<domain>` TXT record (`RFC 8461`) or `_smtp._tls.<domain>` TXT record (`RFC 8460`). | Domains using DANE-only inbound TLS or transitioning slowly with third-party mail relays. | Publish `_mta-sts` (`mode: testing` then `enforce`) with HTTPS policy file, plus `_smtp._tls` for daily TLS reports. | `RFC8461`, `RFC8460`, `OWASP-TLS-CS` |
| `WDNS-EMAIL-004` | `low` | `medium` | `ANOMALY` | `default._bimi.<domain>` exists while `_dmarc.<domain>` is missing or set to `p=none`. | BIMI requires enforced DMARC (`p=quarantine`/`p=reject`) to be honored by mailbox providers. | Enforce DMARC policy (`p=quarantine`/`p=reject`) before relying on BIMI brand indicators. | `BIMI`, `RFC7489` |
| `WDNS-CAA-001` | `medium` | `high` | `ANOMALY` | Apex domain lacks any `CAA` record (`RFC 8659`) or allows unconstrained issuance without `issue` / `issuewild` restrictions. | Subdomains inheriting parent `CAA` do not need duplicates; check up the zone tree to apex. | Publish `CAA` records specifying authorized CAs (`issue` / `issuewild`) and optional `iodef` reporting address. | `RFC8659`, `OWASP-ASVS` |
| `WDNS-WILDCARD-001` | `medium` | `medium` | `ANOMALY` | Randomized non-existent labels (`<random>.<domain>`) resolve to an `A`/`AAAA`/`CNAME` instead of `NXDOMAIN`, indicating a wildcard record (`*`). | Intentional SaaS multi-tenant wildcard hosting or catch-all web routing. | Replace broad wildcards with explicit host records where feasible; restrict cookie scope, CSP, and CORS policies. | `WSTG-CONF-10`, `OWASP-A05-2021`, `OWASP-API8-2023` |
| `WDNS-IDN-001` | `medium` | `medium` | `SUSPICIOUS` | Zone/query contains Punycode label (`xn--`) mixing scripts or visually confusable with protected brand domain (homograph candidate). | Legitimate internationalized domains (e.g., `münchen.de`) use `xn--`; compare against brand allowlist and script consistency. | Monitor newly registered `xn--` lookalikes; flag mixed-script Punycode labels in resolver telemetry and email gateways. | `RFC5891`, `OWASP-A05-2021` |
| `WDNS-SPLIT-001` | `high` | `high` | `FINDING` | Public authoritative nameserver exposes internal-only RFC 1918 addresses, private TLDs (`.internal`, `.corp`, `.local`), or internal AD `SRV` records. | Lab/VPN-accessible resolvers misclassified as public; verify query vantage is external internet. | Segregate public and private zones/views; bind Private Hosted Zones strictly to authorized VPCs; restrict external view ACLs. | `CIS-BIND`, `OWASP-A05-2021`, `OWASP-API9-2023` |
| `WDNS-CLOUD-001` | `medium` | `medium` | `ANOMALY` | External `CNAME`/`TXT` record exposes internal cloud topology strings, staging/dev labels, or stale verification tokens (e.g., orphaned `asuid` / domain-validation TXT records). | Intentional public dev/beta subdomains or active multi-CA rotation tokens. | Prune stale verification TXT records after migrations; avoid leaking internal naming conventions in public zones. | `OWASP-API9-2023`, `OWASP-A05-2025`, `CSA-DNS` |

---

## 6. Verified Sources

- OWASP Web Security Testing Guide (WSTG) — Information Gathering & Subdomain Takeover (`WSTG-CONF-10` / `WSTG-CONF-08`): https://owasp.org/www-project-web-security-testing-guide/
- OWASP Top 10 Project Landing Page: https://owasp.org/www-project-top-ten/
- OWASP Top 10:2025 Official Documentation: https://top10.owasp.org/2025/
- OWASP API Security Top 10 (2023 Edition): https://owasp.org/API-Security/editions/2023/en/0x11-t10/
- OWASP Server Side Request Forgery Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html
- OWASP Transport Layer Security Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html
- OWASP Email Validation and Verification in Identity Systems Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Email_Validation_and_Verification_in_Identity_Systems_Cheat_Sheet.html
- OWASP ASVS (Application Security Verification Standard): https://owasp.org/www-project-application-security-verification-standard/
- Cloud Security Alliance (CSA) Research & Security Guidance: https://cloudsecurityalliance.org/
- Center for Internet Security (CIS) Benchmarks (ISC BIND): https://www.cisecurity.org/
- OpenSSF (Open Source Security Foundation) & Scorecard: https://openssf.org/ · https://scorecard.dev/
- IETF RFC 8461 (MTA-STS): https://www.rfc-editor.org/rfc/rfc8461
- IETF RFC 8460 (SMTP TLS Reporting / TLS-RPT): https://www.rfc-editor.org/rfc/rfc8460
- IETF RFC 8659 (CAA), RFC 7489 (DMARC), RFC 7208 (SPF) — already cited in [THREAT_TAXONOMY.md](file:///e:/WhiteDNS/docs/THREAT_TAXONOMY.md).
- NIST SP 800-81 Rev. 3 (supersedes SP 800-81-2) — verified via search results as the active federal/enterprise Secure DNS Deployment Guide covering Protective DNS, DoH/DoT/DoQ, dangling CNAMEs, subdomain takeovers, SPF/DKIM/DMARC, and Zero Trust alignment.
