# WhiteDNS — IETF RFC & DNS Protocol Compliance Matrix

> **Purpose:** Authoritative engineering reference mapping IETF DNS, DNSSEC, encrypted DNS, privacy, operations, and email/certificate authentication standards (including 2020–2026 RFCs and key active DNSOP/DELEG drafts) against WhiteDNS's current C++17 wire parser and encrypted DNS client implementation.
>
> **Verification note:** Every RFC number, title, IETF status, and publication year in this matrix was verified directly against RFC Editor / IETF Datatracker records.

---

## 1. Current WhiteDNS Baseline (Code-Grounded Audit)

Files audited:
- [PROTOCOL.md](file:///e:/WhiteDNS/docs/PROTOCOL.md) & [ODOH.md](file:///e:/WhiteDNS/docs/ODOH.md)
- [Wire.h](file:///e:/WhiteDNS/include/whitedns/core/Wire.h) & [Wire.cpp](file:///e:/WhiteDNS/src/core/Wire.cpp)
- [Odoh.h](file:///e:/WhiteDNS/include/whitedns/core/Odoh.h) & [Odoh.cpp](file:///e:/WhiteDNS/src/core/Odoh.cpp)
- [test_wire.cpp](file:///e:/WhiteDNS/tests/test_wire.cpp) & [test_odoh.cpp](file:///e:/WhiteDNS/tests/test_odoh.cpp)

### Key Concrete Bugs / Divergences Found in `Wire.cpp`
1. **OPT (EDNS0) field bug (`Wire.cpp:171-175`):** `parse_message()` skips the `CLASS` field (which carries the RFC 6891 §6.1.2 UDP payload size), populates `msg.edns_udp_payload` from `rec.ttl` instead, hardcodes `msg.dnssec_ok = false` (ignoring the DO bit, extended RCODE, and EDNS version in `TTL`), and skips all OPT RDATA options (no EDE, Cookie, or Padding parsing).
2. **Extended RCODE missing (`Wire.cpp:136`):** `msg.flags.rcode` reads only the lower 4 bits (`flags & 0x000f`), ignoring the upper 8 bits stored in the OPT record `TTL` MSB (RFC 6891 §6.1.3).
3. **Compression pointer direction not restricted (`Wire.cpp:69-72`):** `decode_qname()` bounds recursion (`jumps > 20`) and checks `pointer >= packet.size()`, which prevents loops and OOB reads, but does not enforce backward-only pointers (`pointer >= cursor`) or enforce the 255-byte total decompressed wire-length cap.
4. **TXT overrun silently truncated (`Wire.cpp:216`):** `Wire.cpp` calls `break;` on a truncated character-string instead of raising `InvalidRData` / `parse_error`, contradicting the strict behavior stated in `docs/PROTOCOL.md`.
5. **Typed-record parsing gap:** `Wire.cpp` parses `A`, `AAAA`, `NS`, `CNAME`, `PTR`, `MX`, `SOA`, and `TXT`. Higher-level typed notes described in `docs/PROTOCOL.md` (`CAA`, `SRV`, `SVCB`, `HTTPS`, `DS`, `DNSKEY`, `RRSIG`, `NSEC`, `NSEC3`, `OPT`) are not yet decoded in `src/core/Wire.cpp`.
6. **EDNS0 omitted on non-DNSSEC queries (`Wire.cpp:104,109`):** `build_query_message()` only attaches OPT (with UDP payload 1232 — matching DNS Flag Day 2020) when `edns_dnssec_ok == true`.

### Status Legend
| Status | Meaning |
| :--- | :--- |
| **Implemented** | Wire format / behavior conforms to core requirements in audited code. |
| **Partial** | Present in part (e.g., struct/parser exists but omits fields, options, or validation). |
| **Missing** | Not implemented in WhiteDNS yet; relevant to CLI forensics/security goals. |
| **Out of Scope / Safe Profile** | Authoritative/recursive server behavior, DHCP/RA host plumbing, or intentionally excluded for a passive/CLI security tool. |

---

## 2. Master IETF RFC Compliance Matrix

### 2.1 Core Protocol, Robustness & Operations

| RFC | Title | Status | Year | WhiteDNS | Implementation Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **RFC 1034** | Domain Names — Concepts and Facilities (STD 13) | Internet Standard | 1987 | **Partial** | Core query/response model implemented; full tree/referral state machine is client-only. |
| **RFC 1035** | Domain Names — Implementation and Specification (STD 13) | Internet Standard | 1987 | **Partial** | Header, QNAME encode/decode, `A`/`NS`/`CNAME`/`PTR`/`MX`/`SOA`/`TXT`. Needs backward-only pointer check, 255B decompressed limit, strict TXT length check. |
| **RFC 2181** | Clarifications to the DNS Specification | Proposed Standard | 1997 | **Partial** | Basic label limits (1–63 octets, name ≤253 text). Does not yet enforce RRset deduplication, TTL clamping/consistency, or TC-bit edge rules. |
| **RFC 2308** | Negative Caching of DNS Queries (DNS NCACHE) | Proposed Standard | 1998 | **Partial** | `docs/PROTOCOL.md` distinguishes NXDOMAIN vs. NODATA; SOA negative-TTL extraction (`min(SOA.TTL, SOA.MINIMUM)`) not in `Wire.cpp`. |
| **RFC 5452** | Measures for Making DNS More Resilient against Forged Answers | Proposed Standard | 2009 | **Missing** | Must verify TXID, source IP/port, case-insensitive QNAME match, QTYPE/QCLASS echo, and bailiwick checks on responses. |
| **RFC 6891** | Extension Mechanisms for DNS (EDNS(0)) (STD 75) | Internet Standard | 2013 | **Partial** | Sends OPT with 1232B payload when `DO=1`. Parser bug in `Wire.cpp:171-175` discards `CLASS` (payload size), `TTL` flags (`ext-rcode`, `version`, `DO`), and OPT RDATA options. |
| **RFC 7766** | DNS Transport over TCP — Implementation Requirements | Proposed Standard | 2016 | **Missing** | No 2-octet length-prefixed TCP fallback on `TC=1`, pipelining, or connection reuse audit helper in `Wire.cpp`. |
| **RFC 7873** | Domain Name System (DNS) Cookies | Proposed Standard | 2016 | **Missing** | OPT option code `10` (8B client cookie + 8–32B server cookie) not generated or parsed. |
| **RFC 8020** | NXDOMAIN: There Really Is Nothing Underneath | Proposed Standard | 2016 | **Out of Scope / Safe Profile** | Recursive cache cut semantics; WhiteDNS can add an authoritative-server probe for ENT vs. NXDOMAIN anomalies. |
| **RFC 8198** | Aggressive Use of DNSSEC-Validated Cache | Proposed Standard | 2017 | **Missing** | No NSEC/NSEC3 negative-cache synthesis or forensic check for aggressive-cache compatibility. |
| **RFC 8482** | Providing Minimal-Sized Responses to DNS Queries That Have QTYPE=ANY | Proposed Standard | 2019 | **Missing** | No detection/labeling of synthesized `HINFO` (`RFC8482`) minimal `ANY` responses in CLI output. |
| **RFC 8767** | Serving Stale Data to Improve DNS Resiliency | Proposed Standard | 2020 | **Out of Scope / Safe Profile** | Resolver cache policy; forensic relevance is detecting stale-TTL / EDE 3 (`Stale Answer`) responses. |
| **RFC 8914** | Extended DNS Errors | Proposed Standard | 2020 | **Missing** | OPT option code `15` (`INFO-CODE` u16 + optional UTF-8 `EXTRA-TEXT`) completely unparsed because OPT RDATA is skipped. |
| **RFC 9156** | DNS Query Name Minimisation to Improve Privacy | Proposed Standard | 2021 | **Missing** | No QNAME-minimized iterative probe mode or resolver behavior test (`qname-minimization` detection). |
| **RFC 9499** | DNS Terminology (BCP 219) | BCP | 2024 | **Reference** | Align CLI/docs terminology (e.g., *stub/recursive/authoritative*, *NODATA* vs. *NXDOMAIN*, *bailiwick*). |
| **RFC 9520** | Negative Caching of DNS Resolution Failures | Proposed Standard | 2023 | **Out of Scope / Safe Profile** | Resolver failure-caching policy (5s–30s default retry caps for SERVFAIL/timeout/delegation failures); useful reference for retry/backoff behavior. |

### 2.2 DNSSEC (Core, Operational & 2024–2026 Updates)

| RFC / Draft | Title | Status | Year | WhiteDNS | Implementation Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **RFC 4033** | DNS Security Introduction and Requirements | Proposed Standard | 2005 | **Partial** | `AD`/`CD` header flags parsed; `DO` bit sent on request, dropped on parse (`Wire.cpp:174`). |
| **RFC 4034** | Resource Records for the DNS Security Extensions | Proposed Standard | 2005 | **Partial** | `docs/PROTOCOL.md` notes typed summaries for `DS`, `DNSKEY`, `RRSIG`, `NSEC`; `src/core/Wire.cpp` keeps them opaque. No signature verification. |
| **RFC 4035** | Protocol Modifications for the DNS Security Extensions | Proposed Standard | 2005 | **Missing** | No chain-of-trust validation, canonical RR ordering, or authenticated denial verification. |
| **RFC 5155** | DNS Security (DNSSEC) Hashed Authenticated Denial of Existence | Proposed Standard | 2008 | **Partial** | `NSEC3` noted as opaque in `Wire.cpp`; no SHA-1 hash matching or iteration-count security warning. |
| **RFC 6781** | DNSSEC Operational Practices, Version 2 | Informational | 2012 | **Out of Scope / Safe Profile** | Key rollover operations guide; relevant for audit warnings (TTL vs. signature validity). |
| **RFC 8145** | Signaling Trust Anchor Knowledge in DNSSEC | Proposed Standard | 2017 | **Out of Scope / Safe Profile** | `_ta-xxxx` resolver trust-anchor signaling; useful for recon/telemetry detection only. |
| **RFC 8624** | Algorithm Implementation Requirements and Usage Guidance for DNSSEC | Proposed Standard *(Obsoleted by RFC 9904)* | 2019 | **Superseded** | Superseded by RFC 9904 (IANA registry-driven model). Do not hardcode legacy RFC 8624 tables without RFC 9904/9905 updates. |
| **RFC 9276** | Guidance for NSEC3 Parameter Settings (BCP 236) | BCP | 2022 | **Missing** | Should flag NSEC3 `iterations > 0` or unnecessary salt as misconfiguration / CPU-DoS risk (recommends `iterations = 0`, empty salt). |
| **RFC 9364** | DNS Security Extensions (DNSSEC) (BCP 237) | BCP | 2023 | **Reference** | Current high-level DNSSEC roadmap (being updated by `draft-ietf-dnsop-rfc9364bis`). |
| **RFC 9615** | Automatic DNSSEC Bootstrapping Using Authenticated Signals from the Zone's Operator | Proposed Standard | 2024 | **Out of Scope / Safe Profile** | Parent/operator CDS/CDNSKEY bootstrapping via `_signal` names. |
| **RFC 9824** | Compact Denial of Existence in DNSSEC | Proposed Standard | 2025 | **Missing** | On-demand "Compact Answers / Black Lies" (`NXNAME` pseudo-type in NSEC bitmap). Forensic parser should recognize `NXNAME` to avoid false NXDOMAIN/NODATA bugs. |
| **RFC 9904** | DNSSEC Cryptographic Algorithm Recommendation Update Process | Proposed Standard | 2025 | **Missing** | Obsoletes RFC 8624; moves algorithm recommendations to IANA DNSSEC Algorithm Registries. |
| **RFC 9905** | Deprecating the Use of SHA-1 in DNSSEC Signature Algorithms | Proposed Standard | 2025 | **Missing** | Formally deprecates `RSASHA1` (5) and `RSASHA1-NSEC3-SHA1` (7). Flag these as weak/deprecated in WhiteDNS audits. |
| **RFC 10026** | Operational Recommendations for DNSSEC Delegation Signer (DS) Automation (BCP 246) | BCP | 2026 | **Out of Scope / Safe Profile** | Registry/registrar operational BCP for CDS/CDNSKEY automation (builds on RFCs 7344, 8078, 9615). |
| *Active Draft* | `draft-ietf-dnsop-delext` / `draft-ietf-deleg-base` (`DELEG` record) | Internet-Draft | 2025–2026 | **Watchlist** | Extensible delegation records at parent cuts (updates RFC 1034, 4035, 6672, 6840, 6895, 9824). Track assigned RRTYPE for parser readiness. |
| *Active Draft* | `draft-westerbaan-dnssec-mldsa` / `draft-kaizer-dnsop-ml-dsa-mtl-dnssec` | Internet-Draft | 2025–2026 | **Watchlist** | Post-quantum DNSSEC signatures (FIPS 204 ML-DSA & Merkle Tree Ladders). |
| *Active Draft* | `draft-ietf-dnsop-ns-revalidation` | Internet-Draft | 2025–2026 | **Watchlist** | Resolver parent/child NS revalidation to mitigate ghost delegations. |

### 2.3 Encrypted DNS, Privacy & Discovery

| RFC | Title | Status | Year | WhiteDNS | Implementation Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **RFC 7858** | Specification for DNS over Transport Layer Security (TLS) | Proposed Standard | 2016 | **Missing** | Port 853 TLS + 2-byte length framing + strict/opportunistic cert validation. |
| **RFC 8484** | DNS Queries over HTTPS (DoH) | Proposed Standard | 2018 | **Partial** | HTTPS transport used in `Odoh.cpp`; standalone DoH GET/POST (`application/dns-message`) client profile not unified in `core/`. |
| **RFC 8932** | Recommendations for DNS Privacy Service Operators (BCP 232) | BCP | 2020 | **Reference** | Checklist baseline for privacy/leak auditing (`odoh-policy`, `odoh-leak`). |
| **RFC 9103** | DNS Zone Transfer over TLS (XoT) | Proposed Standard | 2021 | **Missing** | No AXFR/IXFR-over-TLS probe or zone-transfer exposure check. |
| **RFC 9180** | Hybrid Public Key Encryption (HPKE) | Informational (IRTF) | 2022 | **Partial** | Custom OpenSSL X25519 + HKDF-SHA256 + AES-128-GCM (`0x0020`/`0x0001`/`0x0001`) in `Odoh.cpp`. Missing KAT test vectors and response-decryption unit tests. |
| **RFC 9230** | Oblivious DNS over HTTPS (ODoH) | Experimental | 2022 | **Partial** | `Odoh.cpp` implements config parsing, HPKE query encryption (`info="odoh query"`, `aad=0x01\|\|len\|\|key_id`), relay/target split, and `odoh-leak`. Needs deterministic RFC 9230 response decryption tests & multi-suite negotiation check. |
| **RFC 9250** | DNS over Dedicated QUIC Connections (DoQ) | Proposed Standard | 2022 | **Missing** | No QUIC transport (ALPN `doq`, UDP/853, 2-byte message framing per stream, TXID must be `0`). |
| **RFC 9460** | Service Binding and Parameter Specification via the DNS (SVCB and HTTPS Resource Records) | Proposed Standard | 2023 | **Partial** | Listed in `docs/PROTOCOL.md` typed notes, but opaque in `src/core/Wire.cpp`. Needs `SvcPriority`, `TargetName`, and `SvcParams` (`mandatory`, `alpn`, `no-default-alpn`, `port`, `ipv4hint`, `ech`, `ipv6hint`, `dohpath`). |
| **RFC 9462** | Discovery of Designated Resolvers (DDR) | Proposed Standard | 2023 | **Missing** | No `_dns.resolver.arpa` `SVCB` query + TLS IP-SAN verification to upgrade unencrypted resolvers. |
| **RFC 9463** | DHCP and Router Advertisement Options for the Discovery of Network-designated Resolvers (DNR) | Proposed Standard | 2023 | **Out of Scope / Safe Profile** | Host OS DHCPv4/v6/RA plumbing; WhiteDNS can parse/display DNR option hex dumps for forensics if needed. |

### 2.4 Authentication, Policy & Zone Integrity Records

| RFC | Title | Status | Year | WhiteDNS | Implementation Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **RFC 6698** | The DANE TLS Protocol: TLSA | Proposed Standard | 2012 | **Missing** | No `TLSA` (type 52) RDATA decoder (`usage`, `selector`, `matching_type`, `cert_assoc_data`). |
| **RFC 7671** | DANE Protocol: Updates and Operational Guidance | Internet Standard | 2015 | **Missing** | Updated TLSA semantics (e.g., DANE-TA / DANE-EE operational rules). |
| **RFC 7208** | Sender Policy Framework (SPF) v1 | Proposed Standard | 2014 | **Missing** | No TXT `v=spf1` parser / DNS-lookup-limit (10-lookup) audit. |
| **RFC 6376** | DomainKeys Identified Mail (DKIM) Signatures (STD 76) | Internet Standard | 2011 | **Missing** | No `<selector>._domainkey.<domain>` TXT tag parser (`v=`, `k=`, `p=`, `t=`, key-size audit). |
| **RFC 7489** | DMARC | Informational *(Obsoleted by RFCs 9989–9991)* | 2015 | **Superseded** | Obsoleted in May 2026 by DMARCbis (RFCs 9989, 9990, 9991). |
| **RFC 9989** | DMARC Core Protocol Specification *(DMARCbis)* | Proposed Standard | 2026 | **Missing** | Replaces RFC 7489; moves DMARC to Standards Track (adds `np=` / `psd=` policy discovery changes, removes `pct=` ambiguity, updates tree-walk alignment). |
| **RFC 9990** | DMARC Aggregate Reporting *(DMARCbis)* | Proposed Standard | 2026 | **Out of Scope / Safe Profile** | Aggregate XML report format; relevant if WhiteDNS adds report ingestion. |
| **RFC 9991** | DMARC Failure Reporting *(DMARCbis)* | Proposed Standard | 2026 | **Out of Scope / Safe Profile** | Forensic/failure report format. |
| **RFC 8460** | SMTP TLS Reporting (TLS-RPT) | Proposed Standard | 2018 | **Missing** | No `_smtp._tls.<domain>` TXT `v=TLSRPTv1` parser. |
| **RFC 8461** | SMTP MTA Strict Transport Security (MTA-STS) | Proposed Standard | 2018 | **Missing** | No `_mta-sts.<domain>` TXT `v=STSv1; id=...` parser or policy fetcher check. |
| **RFC 8659** | DNS Certification Authority Authorization (CAA) | Proposed Standard | 2019 | **Partial** | Listed in `docs/PROTOCOL.md`; opaque in `src/core/Wire.cpp`. Needs `flags` (critical bit), `tag`, `value`. |
| **RFC 8657** | CAA Record Extensions for Account URI and ACME Method Binding | Proposed Standard | 2019 | **Missing** | Should parse/validate `accounturi` and `validationmethods` parameters in `issue`/`issuewild` CAA values. |
| **RFC 8976** | Message Digest for DNS Zones (ZONEMD) | Proposed Standard | 2021 | **Missing** | No `ZONEMD` (type 63) parser (`serial`, `scheme`, `hash_alg`, `digest`). |
| **RFC 9432** | DNS Catalog Zones | Proposed Standard | 2023 | **Out of Scope / Safe Profile** | Secondary provisioning format (`catz`); useful only for zone-transfer forensics. |

---

## 3. High-Value Protocol Gaps — Recommended Implementation Order

1. **Fix OPT / EDNS0 Parsing + Add Extended DNS Errors (RFC 6891 & RFC 8914)**
   - Read `CLASS` as `edns_udp_payload` instead of `TTL`.
   - Decode `TTL` into `extended_rcode` (top 8 bits of 12-bit RCODE), `edns_version`, and `dnssec_ok` (`DO` bit `0x8000`).
   - Parse OPT RDATA TLVs `(option-code u16, option-length u16, data)`. Immediately decode **code 15 (EDE)** to surface human-readable DNSSEC/blocking/staleness failure codes (`EDE 6` DNSSEC Bogus, `EDE 9` Missing DNSKEY, `EDE 15` Blocked, `EDE 16` Censored, `EDE 17` Filtered, `EDE 18` Prohibited, `EDE 3` Stale Answer).
2. **DNS Cookies (RFC 7873)**
   - Add OPT option **code 10** generation (8-byte random/derived client cookie) and parsing of server cookies (8–32 bytes) to detect amplification/spoofing hardening and support cookie-protected resolvers.
3. **Structured `SVCB` / `HTTPS` & `CAA` Wire Parsing (RFC 9460, RFC 8659, RFC 8657)**
   - Move decoding into `src/core/Wire.cpp` so CLI, JSON, and security checks share one strict parser. Support `SvcParams` key-ordering validation (RFC 9460 §2.2 requires strictly increasing keys) and `ech` / `alpn` / `dohpath` extraction.
4. **Hardened Response Validation & Strict Compression (RFC 1035, RFC 5452, RFC 7766)**
   - Enforce backward-only compression pointers (`pointer < current_offset`) and max decompressed length (255 octets).
   - Change TXT overrun from silent `break` to explicit `parse_error = "parse/invalid-rdata"`.
   - Add response-match helper verifying TXID, QNAME (case-insensitive), QTYPE, QCLASS, and `TC=1` → TCP retry guidance.
5. **QNAME Minimization & Aggressive NSEC Detection (RFC 9156, RFC 8198, RFC 9824)**
   - Add a `qname-min` probe mode that queries parent cuts with single-label prefixes and flags resolvers/servers leaking full QNAMEs or returning `BADCOOKIE`/non-minimal anomalies.
   - Recognize RFC 9824 Compact Denial of Existence (`NXNAME` pseudo-type) and RFC 9276 NSEC3 `iterations > 0` risk warnings.
6. **Modern Encrypted Transports & Discovery (RFC 9250 DoQ, RFC 9103 XoT, RFC 9462 DDR)**
   - Add **DDR** (`_dns.resolver.arpa` `SVCB` + cert IP-SAN validation) to discover encrypted upgrades for plaintext resolvers.
   - Plan **DoQ** (RFC 9250, TXID=0, ALPN `doq`) and **XoT** (RFC 9103, AXFR/IXFR over TLS) after DoT (RFC 7858) TLS transport is refactored into a shared module.
7. **Deterministic RFC 9230 ODoH Test Vectors & Response Decryption**
   - Verify HPKE `info = "odoh query"`, query AAD `0x01 || u16(len(key_id)) || key_id`, response AAD `0x02 || u16(len(response_nonce)) || response_nonce`, and add RFC 9230 roundtrip encrypt/decrypt tests.

---

## 4. Wire-Format & Security Test Vectors to Add

### 4.1 Additions for [tests/test_wire.cpp](file:///e:/WhiteDNS/tests/test_wire.cpp)

1. **EDNS0 OPT Record Parsing (RFC 6891)**
   - Packet with 1 OPT record in Additional section: `NAME=0x00`, `TYPE=41 (0x0029)`, `CLASS=1232 (0x04d0)`, `TTL=0x01008000` (`ext-rcode=1`, `version=0`, `DO=1`), `RDLEN=0`.
   - Assert: `msg.has_edns == true`, `msg.edns_udp_payload == 1232`, `msg.dnssec_ok == true`, combined `msg.flags.rcode == 16` (BADVERS when header rcode=0).
2. **Extended DNS Error (RFC 8914, OPT code 15)**
   - OPT RDATA: `0x00 0x0f` (code 15), `0x00 0x07` (len 7), `0x00 0x0f` (INFO-CODE 15 = Blocked), `"block"` (5 bytes UTF-8 extra text).
   - Assert: parsed EDE code `15`, text `"block"`.
   - Negative vector: `option-length = 1` (< 2 bytes required for INFO-CODE) → must return `parse_error`.
3. **DNS Cookie (RFC 7873, OPT code 10)**
   - Valid client-only cookie: `option-length = 8`.
   - Valid client + server cookie: `option-length = 16` (8B client + 8B server).
   - Malformed cookie: `option-length = 4` or `12` (invalid per RFC 7873 §4) → must reject or flag error.
4. **Compression Pointer Hardening (RFC 1035)**
   - **Forward pointer:** Pointer at offset 12 targeting offset 16 (forward jump) → reject under strict mode.
   - **2-node mutual loop:** Pointer at offset 12 → 14, pointer at offset 14 → 12 → must throw `parse/pointer-loop`.
   - **Decompressed length bomb:** Chained backward pointers expanding past 255 octets → must throw `parse/name-too-long`.
   - **Truncated pointer byte:** Packet ends immediately after `0xc0` → must throw `parse/bad-pointer`.
5. **Truncated / Overrun TXT Character-String**
   - `TXT` RDATA `{0x05, 'h', 'i'}` (declares 5 bytes, only 2 present) → must set `parse_error` / `InvalidRData` instead of silently truncating to `"hi"`.
6. **SVCB / HTTPS Parameter Ordering & Bounds (RFC 9460)**
   - Valid `HTTPS` RDATA: `SvcPriority=1`, `TargetName=.`, `SvcParams`: key `1` (`alpn`: `"\x02h2"`), key `4` (`ipv4hint`: 4 bytes).
   - Unordered `SvcParams`: key `4` followed by key `1` → must reject per RFC 9460 §2.2.
   - Duplicate `SvcParams` key: key `1` twice → must reject.
   - Truncated `ipv4hint`: `value_len = 3` (not multiple of 4) → must reject.
7. **DNSSEC Deprecated Algorithm & NSEC3 Audit Vectors (RFC 9905, RFC 9276)**
   - `DNSKEY` with algorithm `5` (RSASHA1) or `7` (RSASHA1-NSEC3-SHA1) → flagged deprecated per RFC 9905.
   - `NSEC3` with `iterations = 150` → flagged excessive per RFC 9276 (recommend `0`).
   - `RDATA` length mismatch: `A` record with `RDLEN = 3` or `5`, `AAAA` with `RDLEN = 15` → must flag invalid/opaque error.

### 4.2 Additions for [tests/test_odoh.cpp](file:///e:/WhiteDNS/tests/test_odoh.cpp)

1. **Deterministic RFC 9230 Query & Response Roundtrip**
   - Generate a test X25519 keypair `(skR, pkR)`, build an `OdohConfig` (`version=0x0001`, `kem=0x0020`, `kdf=0x0001`, `aead=0x0001`), compute `key_id = HKDF-Expand(HKDF-Extract("", contents_wire), "odoh key id", Nh)`.
   - Encrypt a DNS query via `odoh_encrypt_query()`, assert `message[0] == 0x01`, `key_id` matches, and simulate the target (`SetupBaseR(enc, skR, "odoh query")`, `Open(aad, ct)`) to confirm exact plaintext recovery.
   - Simulate target response encryption using `response_nonce` (length `max(Nn, Nk) = 16`), `aad = 0x02 || u16(len(response_nonce)) || response_nonce`, and verify client decryption recovers the exact DNS response and padding.
2. **ODoH Config Parser Boundary & Rejection Vectors**
   - Truncated outer length prefix (fewer bytes than declared `u16`).
   - Unsupported version (`0x0002` instead of `0x0001`) → skipped or rejected cleanly.
   - Multiple configs in one `ObliviousDoHConfigs` vector → verify all valid configs parsed and unsupported ones skipped without out-of-bounds read.
   - Trailing garbage bytes / `contents_len` exceeding remaining buffer → must return empty / error without crash.
3. **Padding & Query Format Checks (RFC 9230 §4.1)**
   - Non-zero padding bytes in decrypted `ObliviousDoHMessagePlaintext` → target/parser must reject per RFC 9230 §4.1.
   - `padding_length` exceeding remaining plaintext buffer → must reject.
   - Query AAD tampering (flip 1 byte in `key_id`) → AEAD `Open` must fail.
