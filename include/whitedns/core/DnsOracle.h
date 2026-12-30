#ifndef WHITEDNS_CORE_DNS_ORACLE_H
#define WHITEDNS_CORE_DNS_ORACLE_H

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace whitedns {
namespace core {

// Portable, zero-dependency C++17 primitives implementing differential DNS
// testing, effective vantage correlation accounting, cross-zone bailiwick /
// AD=1 wildcard safety checks, KeyTrap DNSSEC verification cost estimation,
// and EDNS0 UDP fragmentation grading (docs/labs/emulation.md).

// Standard DNS RCODE constants used by DnsOracle.
constexpr uint16_t kRcodeNoError = 0;
constexpr uint16_t kRcodeFormErr = 1;
constexpr uint16_t kRcodeServFail = 2;
constexpr uint16_t kRcodeNxDomain = 3;
constexpr uint16_t kRcodeNotImp = 4;
constexpr uint16_t kRcodeRefused = 5;

// EDNS0 / UDP fragmentation MTU thresholds (arXiv:1205.4011, DNS Flag Day 2020).
constexpr uint32_t kClassicDnsUdpPayloadBytes = 512;
constexpr uint32_t kSafeEdnsUdpPayloadBytes = 1232; // 1280 IPv6 min MTU - 40 IPv6 - 8 UDP
constexpr uint32_t kIpv4FragmentDangerBytes = 1472; // 1500 Ethernet MTU - 20 IPv4 - 8 UDP

// ---------------------------------------------------------------------------
// 1. Differential Resolver Oracle (ResolverFuzz, arXiv:2310.03202)
// ---------------------------------------------------------------------------
struct ResolverResponse {
    std::string resolver;
    uint16_t rcode = kRcodeNoError;
    bool ad = false;
    bool aa = false;
    bool tc = false;
    std::vector<std::string> answers;
    std::vector<std::string> authority_soas;
};

struct DifferentialCluster {
    std::string signature;
    uint16_t rcode = kRcodeNoError;
    bool ad = false;
    bool aa = false;
    bool tc = false;
    std::vector<std::string> normalized_answers;
    std::vector<std::string> normalized_authority_soas;
    std::vector<std::string> resolvers;
};

struct DifferentialOracleReport {
    size_t total_resolvers = 0;
    size_t total_pairs = 0;
    size_t disagreeing_pairs = 0;
    double pairwise_disagreement_rate = 0.0; // [0, 1]
    size_t distinct_classes = 0;
    size_t majority_count = 0;
    bool all_agree = false;
    bool has_majority = false;
    bool has_single_vs_majority_divergence = false;
    bool has_ad_vs_servfail = false;
    bool has_nodata_vs_nxdomain = false;
    bool has_empty_answer_unexpected_ad = false;
    std::vector<std::string> divergent_resolvers;
    std::vector<std::string> flags;
    std::vector<DifferentialCluster> clusters;
};

DifferentialOracleReport evaluate_differential(
    const std::vector<ResolverResponse>& responses);

// ---------------------------------------------------------------------------
// 2. Effective Independent Vantage Count (Section 6.3)
// ---------------------------------------------------------------------------
// Computes k_eff = k^2 / sum_{i,j} rho_{ij} (which equals
// k / (1 + (k - 1) * rho_bar) when rho_{ii} == 1).
struct EffectiveVantageReport {
    size_t raw_vantages = 0;
    double corr_sum = 0.0;
    double mean_off_diag_corr = 0.0;
    double variance_inflation_factor = 1.0;
    double k_eff = 0.0;
    bool matrix_valid = true;
    std::string error;
};

EffectiveVantageReport effective_vantages(
    const std::vector<std::vector<double>>& correlation_matrix);

// At-least-one disagreement probability across independent vantages:
// 1 - prod_i (1 - p_i).
double multi_vantage_disagreement_prob(const std::vector<double>& divergence_probs);

// Homogeneous at-least-one disagreement probability: 1 - (1 - p)^k.
double multi_vantage_disagreement_prob(size_t k, double p);

// Binomial consensus tail probability P[X >= m | k, p] for m-of-k voting.
double binomial_tail_prob(size_t k, size_t m, double p);

// ---------------------------------------------------------------------------
// 3. Cross-Zone Bailiwick & AD=1 Wildcard Guard (DNSSECVerif, arXiv:2512.11431)
// ---------------------------------------------------------------------------
struct BailiwickSafetyReport {
    std::string normalized_qname;
    std::string normalized_owner;
    std::string normalized_zone_apex;
    bool ad_flag = false;
    bool qname_in_bailiwick = false;
    bool owner_in_bailiwick = false;
    bool owner_is_wildcard = false;
    bool wildcard_matches_qname = false;
    bool out_of_bailiwick = false;
    bool suspicious_ad_wildcard = false;
    bool safe = false;
    std::vector<std::string> findings;
};

BailiwickSafetyReport check_bailiwick_safety(const std::string& qname,
                                             const std::string& owner_name,
                                             bool ad_flag,
                                             const std::string& zone_apex);

// ---------------------------------------------------------------------------
// 4. KeyTrap-Style DNSSEC Verification Cost Estimator (arXiv:2406.03133)
// ---------------------------------------------------------------------------
// Worst-case verification ops = (num_dnskeys * num_rrsigs) + num_nsec_hashes,
// computed with overflow-safe portable 64-bit arithmetic (no __uint128_t).
struct DnssecVerifyCostReport {
    uint64_t num_dnskeys = 0;
    uint64_t num_rrsigs = 0;
    uint64_t num_nsec_hashes = 0;
    uint64_t max_budget = 0;
    uint64_t sig_verify_ops = 0;
    uint64_t worst_case_ops = 0;
    double budget_ratio = 0.0;
    bool overflow = false;
    bool exceeds_budget = false;
    bool cpu_exhaustion_risk = false;
    std::string severity; // "low", "moderate", "high", "critical"
    std::string detail;
};

DnssecVerifyCostReport estimate_dnssec_verify_cost(uint64_t num_dnskeys,
                                                   uint64_t num_rrsigs,
                                                   uint64_t num_nsec_hashes = 0,
                                                   uint64_t max_budget = 64);

// ---------------------------------------------------------------------------
// 5. EDNS0 Fragmentation Grader (arXiv:1205.4011)
// ---------------------------------------------------------------------------
struct EdnsFragmentationReport {
    uint32_t udp_payload_bytes = 0;
    uint32_t edns_buf_size = 0;
    bool tc_flag = false;
    bool fragmentation_risk = false;
    bool ipv6_fragment_risk = false;
    bool ipv4_fragment_risk = false;
    bool edns_advertised_oversized = false;
    bool payload_exceeds_edns_buf = false;
    bool requires_tcp_retry = false;
    bool truncated_safe_fallback = false;
    std::string grade; // "safe", "elevated", "fragmentation_risk", "severe_fragmentation"
    std::string detail;
};

EdnsFragmentationReport grade_edns_udp_size(
    uint32_t udp_payload_bytes,
    bool tc_flag = false,
    uint32_t edns_buf_size = kSafeEdnsUdpPayloadBytes);

} // namespace core
} // namespace whitedns

#endif // WHITEDNS_CORE_DNS_ORACLE_H
