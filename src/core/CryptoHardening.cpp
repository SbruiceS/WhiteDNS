#include "whitedns/core/CryptoHardening.h"

#include <algorithm>
#include <cctype>
#include <climits>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <set>
#include <sstream>
#include <string>
#include <vector>

namespace whitedns {
namespace core {

namespace {

struct AlgSpec {
    const char* name;
    int pubkey_bytes;
    int signature_bytes;
    bool is_post_quantum;
};

AlgSpec lookup_alg_spec(DnssecAlgProfile alg) {
    switch (alg) {
        case DnssecAlgProfile::Rsa2048:
            return {"RSA-2048 (RSASHA256, alg 8)", 256, 256, false};
        case DnssecAlgProfile::EcdsaP256:
            return {"ECDSA-P256-SHA256 (alg 13)", 64, 64, false};
        case DnssecAlgProfile::Ed25519:
            return {"Ed25519 (alg 15)", 32, 64, false};
        case DnssecAlgProfile::MlDsa44:
            return {"ML-DSA-44 (FIPS 204)", 1312, 2420, true};
        case DnssecAlgProfile::MlDsa65:
            return {"ML-DSA-65 (FIPS 204)", 1952, 3309, true};
        case DnssecAlgProfile::MlDsa87:
            return {"ML-DSA-87 (FIPS 204)", 2592, 4627, true};
        case DnssecAlgProfile::Falcon512:
            return {"Falcon-512", 897, 666, true};
        case DnssecAlgProfile::Falcon1024:
            return {"Falcon-1024", 1793, 1280, true};
        case DnssecAlgProfile::SlhDsa128s:
            return {"SLH-DSA-SHA2-128s (FIPS 205)", 32, 7856, true};
        case DnssecAlgProfile::SlhDsa128f:
            return {"SLH-DSA-SHA2-128f (FIPS 205)", 32, 17088, true};
    }
    return {"Unknown", 0, 0, false};
}

std::string ascii_lower_trim(const std::string& s) {
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) {
        ++start;
    }
    size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) {
        --end;
    }
    std::string out;
    out.reserve(end - start);
    for (size_t i = start; i < end; ++i) {
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(s[i]))));
    }
    return out;
}

std::string strip_single_trailing_dot(const std::string& s) {
    if (!s.empty() && s.back() == '.') {
        return s.substr(0, s.size() - 1);
    }
    return s;
}

std::set<std::string> normalize_answer_set(const std::vector<std::string>& answers) {
    std::set<std::string> result;
    for (const auto& a : answers) {
        std::string norm = ascii_lower_trim(a);
        if (!norm.empty()) {
            result.insert(norm);
        }
    }
    return result;
}

bool is_ldh_alnum(unsigned char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
}

} // namespace

PqcDnssecEstimate assess_pqc_dnssec(DnssecAlgProfile alg,
                                    int query_bytes,
                                    int rrset_bytes,
                                    int dnskey_count,
                                    int rrsig_count) {
    const AlgSpec spec = lookup_alg_spec(alg);
    PqcDnssecEstimate out;
    out.algorithm = spec.name;
    out.pubkey_bytes = spec.pubkey_bytes;
    out.signature_bytes = spec.signature_bytes;
    out.is_post_quantum = spec.is_post_quantum;

    const int q_bytes = (std::max)(12, query_bytes);
    const int rr_bytes = (std::max)(0, rrset_bytes);
    const int dk_count = (std::max)(0, dnskey_count);
    const int sig_count = (std::max)(0, rrsig_count);

    // Wire estimate (RFC 1035 / 4034 / 6891):
    //   12B DNS header + echoed query section + 11B OPT pseudo-RR
    //   + answer RRset bytes
    //   + per DNSKEY: ~2B compressed owner + 10B RR header + 4B fixed fields + pubkey
    //   + per RRSIG:  ~2B compressed owner + 10B RR header + 18B fixed fields + ~2B signer + sig
    const int64_t dnskey_wire = static_cast<int64_t>(dk_count) *
                                (16LL + static_cast<int64_t>(spec.pubkey_bytes));
    const int64_t rrsig_wire = static_cast<int64_t>(sig_count) *
                               (32LL + static_cast<int64_t>(spec.signature_bytes));
    const int64_t total = 12LL + static_cast<int64_t>(q_bytes) + 11LL +
                          static_cast<int64_t>(rr_bytes) + dnskey_wire + rrsig_wire;

    const int64_t clamped_total = (std::min)(total, static_cast<int64_t>(INT_MAX));
    out.est_udp_response_bytes = static_cast<int>(clamped_total);
    out.amplification_factor = static_cast<double>(clamped_total) / static_cast<double>(q_bytes);

    // DNS Flag Day 2020 / RFC 6891 / IPv4 MTU (1500 - 20 IP - 8 UDP = 1472) / EDNS 4096.
    out.exceeds_1232_ipv6 = (clamped_total > 1232LL);
    out.exceeds_1472_ipv4 = (clamped_total > 1472LL);
    out.exceeds_4096_edns = (clamped_total > 4096LL);
    out.requires_tcp_fallback = out.exceeds_1232_ipv6;

    if (!out.is_post_quantum) {
        if (!out.exceeds_1232_ipv6) {
            out.recommendation =
                "Classical profile fits within 1232 B IPv6-safe UDP limit; plan PQC transition "
                "testing (e.g., Falcon-512 or ML-DSA-44 with TCP/7766 fallback per arXiv:2506.19943).";
        } else {
            out.recommendation =
                "Classical profile exceeds 1232 B UDP safe limit; reduce DNSKEY/RRSIG count or "
                "prefer ECDSA-P256 / Ed25519 while preparing TCP fallback (RFC 7766).";
        }
    } else if (out.exceeds_4096_edns) {
        out.recommendation =
            "High PQC payload exceeds 4096 B EDNS buffer: mandates TCP fallback (RFC 7766) or "
            "application-layer RR fragmentation (arXiv:2411.07535) and creates severe UDP "
            "amplification risk (arXiv:2506.19943). Prefer lattice primitives (Falcon/ML-DSA) "
            "over large hash-based signatures for latency-sensitive zones.";
    } else if (out.exceeds_1472_ipv4) {
        out.recommendation =
            "Exceeds 1472 B IPv4 unfragmented UDP limit: enable TC=1 truncation to TCP (RFC 7766, "
            "arXiv:2501.13540) to avoid IP fragmentation attacks (arXiv:2411.09895) and evaluate "
            "dual-signed application fragmentation (arXiv:2411.07535).";
    } else if (out.exceeds_1232_ipv6) {
        out.recommendation =
            "Exceeds 1232 B IPv6-safe UDP limit (DNS Flag Day 2020): verify reliable TCP fallback "
            "(RFC 7766) and monitor amplification factor.";
    } else {
        out.recommendation =
            "Post-quantum profile fits within 1232 B safe UDP payload for this record count; "
            "monitor zone growth during key rollovers and dual-signing.";
    }

    return out;
}

DnssecComplexityReport estimate_dnssec_complexity(int dnskey_count,
                                                  int rrsig_count,
                                                  int nsec3_iterations,
                                                  const std::vector<int>& algorithms,
                                                  int cname_chain_depth) {
    DnssecComplexityReport report;

    const uint64_t dk = dnskey_count > 0 ? static_cast<uint64_t>(dnskey_count) : 0ULL;
    const uint64_t rs = rrsig_count > 0 ? static_cast<uint64_t>(rrsig_count) : 0ULL;
    if (dk > 0ULL && rs > (std::numeric_limits<uint64_t>::max)() / dk) {
        report.hash_or_verify_pairs = (std::numeric_limits<uint64_t>::max)();
    } else {
        report.hash_or_verify_pairs = dk * rs;
    }

    // KeyTrap (CVE-2023-50387, arXiv:2406.03133): multi-key * multi-sig retry explosion.
    if (report.hash_or_verify_pairs > 64ULL) {
        report.keytrap_risk = true;
        std::ostringstream oss;
        oss << "KeyTrap complexity risk (CVE-2023-50387, arXiv:2406.03133): "
            << dk << " DNSKEY x " << rs << " RRSIG = " << report.hash_or_verify_pairs
            << " verification pairs (threshold > 64).";
        report.warnings.push_back(oss.str());
    }

    // NSEC3 iterations > 0 (RFC 9276 BCP 236; CVE-2023-50868, arXiv:2403.15233).
    if (nsec3_iterations > 0) {
        report.nsec3_iter_risk = true;
        std::ostringstream oss;
        oss << "NSEC3 iterations=" << nsec3_iterations
            << " exceeds RFC 9276 recommendation of 0 (CVE-2023-50868 CPU-exhaustion risk, "
            << "arXiv:2403.15233).";
        report.warnings.push_back(oss.str());
    }

    // SHA-1 DNSSEC algorithm deprecation (RFC 9905): alg 5 (RSASHA1) & alg 7 (RSASHA1-NSEC3-SHA1).
    for (int alg : algorithms) {
        if (alg == 5 || alg == 7) {
            report.sha1_deprecated = true;
            std::ostringstream oss;
            oss << "Deprecated SHA-1 DNSSEC algorithm " << alg
                << " detected (RSASHA1/RSASHA1-NSEC3-SHA1, deprecated by RFC 9905).";
            report.warnings.push_back(oss.str());
            break;
        }
    }

    // Excessive CNAME chasing depth.
    if (cname_chain_depth > 8) {
        report.cname_chain_risk = true;
        std::ostringstream oss;
        oss << "CNAME chain depth " << cname_chain_depth
            << " exceeds safe cap (8), raising latency and amplification risk.";
        report.warnings.push_back(oss.str());
    }

    if (report.keytrap_risk) {
        report.verdict = "high_risk";
    } else if (report.nsec3_iter_risk || report.sha1_deprecated || report.cname_chain_risk) {
        report.verdict = "elevated_risk";
    } else {
        report.verdict = "acceptable";
    }

    return report;
}

ResolverSecurityScore score_resolver_security(const ResolverSecurityInput& in) {
    ResolverSecurityScore out;
    out.resolver = in.resolver;
    int score = 0;

    // 1. EDNS0 DO bit (18 pts). Note arXiv:2405.19851: DO=1 alone does not prove validation.
    if (in.edns0_do) {
        score += 18;
        out.strengths.push_back(
            "EDNS0 DO=1 advertised (RFC 4033/6891); verify actual validation with bogus-zone probe (arXiv:2405.19851)");
    } else {
        out.gaps.push_back("EDNS0 DO bit not set; DNSSEC records not requested (RFC 4033/6891)");
    }

    // 2. DNS Cookies (12 pts).
    if (in.dns_cookies_rfc7873) {
        score += 12;
        out.strengths.push_back("DNS Cookies enabled (RFC 7873 off-path/amplification hardening)");
    } else {
        out.gaps.push_back("DNS Cookies missing (RFC 7873)");
    }

    // 3. Extended DNS Errors (8 pts).
    if (in.ede_rfc8914) {
        score += 8;
        out.strengths.push_back("Extended DNS Errors supported (RFC 8914)");
    } else {
        out.gaps.push_back("Extended DNS Errors (RFC 8914) not supported");
    }

    // 4. QNAME Minimisation (10 pts).
    if (in.qname_min_rfc9156) {
        score += 10;
        out.strengths.push_back("QNAME minimisation enabled (RFC 9156)");
    } else {
        out.gaps.push_back("QNAME minimisation not observed (RFC 9156)");
    }

    // 5. 0x20 case preservation (7 pts).
    if (in.case_0x20_preserved) {
        score += 7;
        out.strengths.push_back("0x20 query case encoding preserved");
    } else {
        out.gaps.push_back("0x20 query case encoding not preserved");
    }

    // 6. Encrypted transport (up to 25 pts).
    const bool any_encrypted =
        in.encrypted_dot || in.encrypted_doh || in.encrypted_odoh || in.encrypted_doq;
    if (any_encrypted) {
        int enc_pts = 18;
        if (in.encrypted_dot) {
            out.strengths.push_back("DoT encrypted transport available (RFC 7858)");
        }
        if (in.encrypted_doh) {
            out.strengths.push_back("DoH encrypted transport available (RFC 8484)");
        }
        if (in.encrypted_doq) {
            out.strengths.push_back("DoQ encrypted transport available (RFC 9250, arXiv:2305.00790)");
        }
        if (in.encrypted_odoh) {
            out.strengths.push_back("ODoH oblivious split transport available (RFC 9230)");
            enc_pts += 7;
        } else if (in.encrypted_doq) {
            enc_pts += 5;
        } else if (in.encrypted_dot && in.encrypted_doh) {
            enc_pts += 3;
        }
        score += (std::min)(enc_pts, 25);
    } else {
        out.gaps.push_back(
            "Plaintext transport only; vulnerable to eavesdropping/off-path spoofing "
            "(arXiv:1305.0854, 2411.09895); consider DoT/DoH/DoQ/ODoH");
    }

    // 7. UDP source-port entropy (up to 12 pts, RFC 5452 / arXiv:2609.09345).
    const int port_bits = (std::max)(0, (std::min)(16, in.source_port_bits));
    if (port_bits >= 14) {
        score += 12;
        out.strengths.push_back("Strong UDP source-port randomization entropy (RFC 5452)");
    } else if (port_bits >= 10) {
        score += 8;
        out.gaps.push_back(
            "Moderate UDP source-port entropy (10-13 bits); local side-channels may reduce it (arXiv:2609.09345)");
    } else if (port_bits >= 6) {
        score += 4;
        out.gaps.push_back("Low UDP source-port entropy (6-9 bits); elevated spoofing risk (RFC 5452)");
    } else {
        out.gaps.push_back(
            "Critical: minimal UDP source-port entropy (<6 bits); off-path cache poisoning risk (arXiv:1305.0854)");
    }

    // 8. TXID randomization (8 pts, RFC 5452).
    if (in.txid_randomized) {
        score += 8;
        out.strengths.push_back("DNS TXID randomization enabled (RFC 5452)");
    } else {
        out.gaps.push_back("DNS TXID not randomized (RFC 5452)");
    }

    out.score_0_to_100 = (std::max)(0, (std::min)(100, score));
    if (out.score_0_to_100 >= 90) {
        out.grade = "A";
    } else if (out.score_0_to_100 >= 80) {
        out.grade = "B";
    } else if (out.score_0_to_100 >= 65) {
        out.grade = "C";
    } else if (out.score_0_to_100 >= 50) {
        out.grade = "D";
    } else {
        out.grade = "F";
    }

    return out;
}

DifferentialConsistency compare_resolver_differential(const ResolverSnapshot& a,
                                                      const ResolverSnapshot& b,
                                                      bool dnssec_contradiction,
                                                      bool aa_disagrees) {
    DifferentialConsistency out;

    // RCODE comparison.
    out.rcode_mismatch = (a.rcode != b.rcode);
    if (out.rcode_mismatch) {
        std::ostringstream oss;
        oss << "RCODE mismatch: " << a.resolver << "=" << a.rcode
            << " vs " << b.resolver << "=" << b.rcode << ".";
        out.notes.push_back(oss.str());
    }

    // AD bit comparison (remember arXiv:2512.11431: AD=1 alone is not infallible).
    out.ad_mismatch = (a.ad != b.ad);
    if (out.ad_mismatch) {
        out.notes.push_back(
            "AD-bit mismatch between resolvers; upstream AD=1 alone cannot prove authenticity "
            "(arXiv:2512.11431, arXiv:2405.19851).");
    }

    // EDE comparison (RFC 8914).
    out.ede_mismatch = (a.has_ede != b.has_ede) ||
                       (a.has_ede && b.has_ede && a.ede_code != b.ede_code);
    if (out.ede_mismatch) {
        std::ostringstream oss;
        oss << "RFC 8914 EDE mismatch: "
            << (a.has_ede ? std::to_string(a.ede_code) : "none") << " vs "
            << (b.has_ede ? std::to_string(b.ede_code) : "none") << ".";
        out.notes.push_back(oss.str());
    }

    // Answer set disjointness check (case-insensitive normalized).
    const std::set<std::string> set_a = normalize_answer_set(a.answers);
    const std::set<std::string> set_b = normalize_answer_set(b.answers);
    if (!set_a.empty() && !set_b.empty()) {
        bool found_common = false;
        for (const auto& item : set_a) {
            if (set_b.find(item) != set_b.end()) {
                found_common = true;
                break;
            }
        }
        out.answer_disjoint = !found_common;
    } else if (set_a.empty() != set_b.empty()) {
        out.answer_disjoint = true;
    } else {
        out.answer_disjoint = false;
    }
    if (out.answer_disjoint) {
        out.notes.push_back("Normalized answer sets are completely disjoint.");
    }

    // TTL skew check (avoids flagging normal CDN jitter while catching stale/injected divergence).
    const uint32_t hi_ttl = (std::max)(a.min_ttl, b.min_ttl);
    const uint32_t lo_ttl = (std::min)(a.min_ttl, b.min_ttl);
    if ((hi_ttl - lo_ttl) >= 300U &&
        (lo_ttl == 0U || static_cast<double>(hi_ttl) / static_cast<double>(lo_ttl) >= 4.0)) {
        out.ttl_skew_high = true;
        std::ostringstream oss;
        oss << "High TTL skew observed: min_ttl " << a.min_ttl << "s vs " << b.min_ttl << "s.";
        out.notes.push_back(oss.str());
    }

    // Informational transport/truncation notes.
    if (a.tc != b.tc) {
        out.notes.push_back(
            "Truncation (TC) flag differs between snapshots; verify TCP fallback (RFC 7766, arXiv:2501.13540).");
    }
    if (a.edns_udp_payload != b.edns_udp_payload) {
        std::ostringstream oss;
        oss << "EDNS0 UDP payload mismatch: " << a.edns_udp_payload
            << " vs " << b.edns_udp_payload << " bytes.";
        out.notes.push_back(oss.str());
    }

    out.consistent = !(out.rcode_mismatch || out.ad_mismatch || out.answer_disjoint ||
                       out.ttl_skew_high || out.ede_mismatch);

    // STRICT 3-Gate Theorem enforcement (matches WhiteDNS PoisonProof invariant):
    // Observation != Anomaly != Security Finding != Confirmed Attack.
    out.poison_confirmed = dnssec_contradiction && out.answer_disjoint && aa_disagrees;

    if (out.poison_confirmed) {
        out.verdict = "confirmed_poison";
        out.notes.push_back(
            "All 3 WhiteDNS gates satisfied (dnssec_contradiction && answer_disjoint && aa_disagrees).");
    } else if (out.answer_disjoint || out.rcode_mismatch) {
        out.verdict = "divergent_needs_verification";
        if (dnssec_contradiction || aa_disagrees) {
            out.notes.push_back(
                "3-gate theorem NOT satisfied; do not classify as confirmed poisoning without all three gates.");
        }
    } else if (out.ad_mismatch || out.ede_mismatch) {
        out.verdict = "metadata_mismatch";
    } else if (out.ttl_skew_high) {
        out.verdict = "ttl_skew_observation";
    } else {
        out.verdict = "consistent";
    }

    return out;
}

bool constant_time_eq(const std::string& a, const std::string& b) {
    const size_t max_len = (std::max)(a.size(), b.size());
    volatile unsigned char diff = static_cast<unsigned char>((a.size() ^ b.size()) != 0 ? 1u : 0u);
    for (size_t i = 0; i < max_len; ++i) {
        const unsigned char ca =
            (i < a.size()) ? static_cast<unsigned char>(a[i]) : static_cast<unsigned char>(0u);
        const unsigned char cb =
            (i < b.size()) ? static_cast<unsigned char>(b[i]) : static_cast<unsigned char>(0u);
        diff = static_cast<unsigned char>(diff | static_cast<unsigned char>(ca ^ cb));
    }
    return diff == 0u;
}

bool is_valid_rfc1035_hostname(const std::string& name) {
    if (name.empty() || name.size() > 255) {
        return false;
    }

    // Reject a lone root dot as a hostname.
    if (name == ".") {
        return false;
    }

    // Allow a single optional trailing dot; wire length is len(stripped) + 2 <= 255.
    const std::string stripped = strip_single_trailing_dot(name);
    if (stripped.empty() || stripped.size() > 253) {
        return false;
    }

    // Split labels on '.' and validate RFC 1035 LDH rules (rejects control chars,
    // whitespace, underscores, shell metachars, empty labels, leading/trailing '-').
    size_t label_start = 0;
    while (label_start <= stripped.size()) {
        size_t dot = stripped.find('.', label_start);
        const size_t label_end = (dot == std::string::npos) ? stripped.size() : dot;
        const size_t label_len = label_end - label_start;

        if (label_len == 0 || label_len > 63) {
            return false;
        }

        const unsigned char first = static_cast<unsigned char>(stripped[label_start]);
        const unsigned char last = static_cast<unsigned char>(stripped[label_end - 1]);
        if (!is_ldh_alnum(first) || !is_ldh_alnum(last)) {
            return false;
        }

        for (size_t i = label_start; i < label_end; ++i) {
            const unsigned char c = static_cast<unsigned char>(stripped[i]);
            if (!is_ldh_alnum(c) && c != '-') {
                return false;
            }
        }

        if (dot == std::string::npos) {
            break;
        }
        label_start = dot + 1;
    }

    return true;
}

bool is_safe_authorized_target(const std::string& target,
                               const std::vector<std::string>& allowed_suffixes) {
    if (!is_valid_rfc1035_hostname(target)) {
        return false;
    }
    const std::string norm_target = ascii_lower_trim(strip_single_trailing_dot(target));

    for (const auto& raw_suffix : allowed_suffixes) {
        std::string suffix = ascii_lower_trim(raw_suffix);
        if (!suffix.empty() && suffix.front() == '.') {
            suffix.erase(suffix.begin());
        }
        suffix = strip_single_trailing_dot(suffix);

        if (!is_valid_rfc1035_hostname(suffix)) {
            continue;
        }

        if (norm_target == suffix) {
            return true;
        }

        if (norm_target.size() > suffix.size()) {
            const size_t boundary = norm_target.size() - suffix.size() - 1;
            if (norm_target[boundary] == '.' &&
                norm_target.compare(boundary + 1, suffix.size(), suffix) == 0) {
                return true;
            }
        }
    }

    return false;
}

} // namespace core
} // namespace whitedns
