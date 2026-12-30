#ifndef WHITEDNS_CORE_CRYPTO_HARDENING_H
#define WHITEDNS_CORE_CRYPTO_HARDENING_H

#include <cstdint>
#include <string>
#include <vector>

namespace whitedns {
namespace core {

// Post-quantum and classical DNSSEC algorithm profiles used for transition sizing.
// Parameter sizes follow NIST FIPS 204 (ML-DSA), NIST FIPS 205 (SLH-DSA),
// Falcon specification, and RFC 4034/6605/8080 classical profiles.
// Research references:
//   - arXiv:2411.07535 (Double-Signed Fragmented DNSSEC)
//   - arXiv:2506.19943 (PQC-DNS System-Level Study)
enum class DnssecAlgProfile {
    Rsa2048,
    EcdsaP256,
    Ed25519,
    MlDsa44,
    MlDsa65,
    MlDsa87,
    Falcon512,
    Falcon1024,
    SlhDsa128s,
    SlhDsa128f
};

struct PqcDnssecEstimate {
    std::string algorithm;
    int pubkey_bytes = 0;
    int signature_bytes = 0;
    int est_udp_response_bytes = 0;
    double amplification_factor = 0.0;
    bool exceeds_1232_ipv6 = false;
    bool exceeds_1472_ipv4 = false;
    bool exceeds_4096_edns = false;
    bool requires_tcp_fallback = false;
    bool is_post_quantum = false;
    std::string recommendation;
};

PqcDnssecEstimate assess_pqc_dnssec(DnssecAlgProfile alg,
                                    int query_bytes = 48,
                                    int rrset_bytes = 120,
                                    int dnskey_count = 2,
                                    int rrsig_count = 1);

// KeyTrap (CVE-2023-50387, arXiv:2406.03133), NSEC3-encloser (CVE-2023-50868,
// arXiv:2403.15233, RFC 9276), SHA-1 deprecation (RFC 9905), and CNAME chain
// complexity guard.
struct DnssecComplexityReport {
    uint64_t hash_or_verify_pairs = 0;
    bool keytrap_risk = false;
    bool nsec3_iter_risk = false;
    bool sha1_deprecated = false;
    bool cname_chain_risk = false;
    std::string verdict;
    std::vector<std::string> warnings;
};

DnssecComplexityReport estimate_dnssec_complexity(int dnskey_count,
                                                  int rrsig_count,
                                                  int nsec3_iterations,
                                                  const std::vector<int>& algorithms,
                                                  int cname_chain_depth);

// Resolver security posture scorecard grounded in RFC 5452, 7858, 7873, 8484,
// 8914, 9156, 9230, 9250 and arXiv:1305.0854, 2405.19851, 2501.13540, 2609.09345.
struct ResolverSecurityInput {
    std::string resolver;
    bool edns0_do = false;
    bool dns_cookies_rfc7873 = false;
    bool ede_rfc8914 = false;
    bool qname_min_rfc9156 = false;
    bool case_0x20_preserved = false;
    bool encrypted_dot = false;
    bool encrypted_doh = false;
    bool encrypted_odoh = false;
    bool encrypted_doq = false;
    int source_port_bits = 16;
    bool txid_randomized = true;
};

struct ResolverSecurityScore {
    std::string resolver;
    int score_0_to_100 = 0;
    std::string grade;
    std::vector<std::string> strengths;
    std::vector<std::string> gaps;
};

ResolverSecurityScore score_resolver_security(const ResolverSecurityInput& in);

// Differential resolver consistency checker enforcing WhiteDNS's 3-gate theorem.
// Per arXiv:2512.11431 (Cross-Zone Wildcard Cache Poisoning), upstream AD=1
// alone is not infallible; poison_confirmed requires:
//   dnssec_contradiction && answer_disjoint && aa_disagrees
struct ResolverSnapshot {
    std::string resolver;
    uint16_t rcode = 0;
    bool ad = false;
    bool aa = false;
    bool tc = false;
    bool has_ede = false;
    uint16_t ede_code = 0;
    uint16_t edns_udp_payload = 0;
    uint32_t min_ttl = 0;
    std::vector<std::string> answers;
};

struct DifferentialConsistency {
    bool consistent = true;
    bool rcode_mismatch = false;
    bool ad_mismatch = false;
    bool answer_disjoint = false;
    bool ttl_skew_high = false;
    bool ede_mismatch = false;
    std::string verdict;
    bool poison_confirmed = false;
    std::vector<std::string> notes;
};

DifferentialConsistency compare_resolver_differential(const ResolverSnapshot& a,
                                                      const ResolverSnapshot& b,
                                                      bool dnssec_contradiction = false,
                                                      bool aa_disagrees = false);

// Core security utilities.
bool constant_time_eq(const std::string& a, const std::string& b);
bool is_valid_rfc1035_hostname(const std::string& name);
bool is_safe_authorized_target(const std::string& target,
                               const std::vector<std::string>& allowed_suffixes);

} // namespace core
} // namespace whitedns

#endif // WHITEDNS_CORE_CRYPTO_HARDENING_H
