#include "whitedns/core/DnsOracle.h"

#include <cassert>
#include <cmath>
#include <cstdint>
#include <iostream>
#include <limits>
#include <vector>

using namespace whitedns::core;

namespace {

bool approx(double a, double b, double tol = 1e-6) {
    return std::abs(a - b) <= tol;
}

void test_differential_consensus_and_normalization() {
    std::vector<ResolverResponse> empty;
    auto r0 = evaluate_differential(empty);
    assert(r0.total_resolvers == 0 && !r0.all_agree && r0.pairwise_disagreement_rate == 0.0);

    // Same semantic answer with different case, trailing dot, and RR ordering
    std::vector<ResolverResponse> agree = {
        {"unbound", kRcodeNoError, true, false, false, {"198.51.100.20", "198.51.100.10"}, {"NS1.WhiteDNS.Lab."}},
        {"bind9",   kRcodeNoError, true, false, false, {"198.51.100.10", "198.51.100.20"}, {"ns1.whitedns.lab"}},
        {"coredns", kRcodeNoError, true, false, false, {"198.51.100.20", "198.51.100.10"}, {"ns1.whitedns.lab."}},
    };
    auto r_ok = evaluate_differential(agree);
    assert(r_ok.total_resolvers == 3);
    assert(r_ok.total_pairs == 3);
    assert(r_ok.disagreeing_pairs == 0);
    assert(approx(r_ok.pairwise_disagreement_rate, 0.0));
    assert(r_ok.all_agree);
    assert(r_ok.distinct_classes == 1);
    assert(r_ok.majority_count == 3);
    assert(!r_ok.has_single_vs_majority_divergence);
    assert(!r_ok.has_ad_vs_servfail);
    assert(!r_ok.has_nodata_vs_nxdomain);
    assert(!r_ok.has_empty_answer_unexpected_ad);
    assert(r_ok.divergent_resolvers.empty());
    assert(r_ok.flags.empty());

    // Identical signed NODATA across all resolvers should NOT flag unexpected AD.
    std::vector<ResolverResponse> valid_nodata = {
        {"unbound", kRcodeNoError, true, false, false, {}, {"whitedns.lab. hostmaster.whitedns.lab. 1"}},
        {"bind9",   kRcodeNoError, true, false, false, {}, {"whitedns.lab. hostmaster.whitedns.lab. 1"}},
    };
    auto r_nodata = evaluate_differential(valid_nodata);
    assert(r_nodata.all_agree && !r_nodata.has_empty_answer_unexpected_ad);

    std::cout << "[PASS] differential consensus & normalization\n";
}

void test_differential_bugs_and_majority() {
    // 1. Single-vs-majority divergence with AD=1 vs SERVFAIL (ResolverFuzz bug)
    std::vector<ResolverResponse> ad_vs_sf = {
        {"unbound", kRcodeServFail, false, false, false, {}, {}},
        {"bind9",   kRcodeServFail, false, false, false, {}, {}},
        {"kresd",   kRcodeServFail, false, false, false, {}, {}},
        {"rogue",   kRcodeNoError,  true,  false, false, {"203.0.113.99"}, {}},
    };
    auto r1 = evaluate_differential(ad_vs_sf);
    assert(r1.total_pairs == 6);
    assert(r1.disagreeing_pairs == 3);
    assert(approx(r1.pairwise_disagreement_rate, 0.5));
    assert(!r1.all_agree);
    assert(r1.has_majority && r1.majority_count == 3);
    assert(r1.has_single_vs_majority_divergence);
    assert(r1.divergent_resolvers.size() == 1 && r1.divergent_resolvers[0] == "rogue");
    assert(r1.has_ad_vs_servfail);

    // 2. NODATA vs NXDOMAIN + empty answer with unexpected AD=1
    std::vector<ResolverResponse> nodata_vs_nx = {
        {"r1", kRcodeNoError,  true,  false, false, {}, {}}, // empty answers, no SOA, AD=1
        {"r2", kRcodeNxDomain, false, false, false, {}, {"soa.whitedns.lab."}},
        {"r3", kRcodeNxDomain, false, false, false, {}, {"soa.whitedns.lab."}},
    };
    auto r2 = evaluate_differential(nodata_vs_nx);
    assert(r2.has_nodata_vs_nxdomain);
    assert(r2.has_empty_answer_unexpected_ad);
    assert(r2.has_single_vs_majority_divergence);
    assert(r2.divergent_resolvers.size() == 1 && r2.divergent_resolvers[0] == "r1");

    // 3. Single resolver returning SERVFAIL with AD=1 is internally contradictory
    std::vector<ResolverResponse> contradictory = {
        {"broken", kRcodeServFail, true, false, false, {}, {}},
    };
    auto r3 = evaluate_differential(contradictory);
    assert(r3.has_ad_vs_servfail);
    assert(r3.has_empty_answer_unexpected_ad);
    assert(!r3.has_single_vs_majority_divergence);

    // 4. 2-vs-2 tie has no strict majority
    std::vector<ResolverResponse> tie = {
        {"a", kRcodeNoError, false, false, false, {"198.51.100.1"}, {}},
        {"b", kRcodeNoError, false, false, false, {"198.51.100.1"}, {}},
        {"c", kRcodeNoError, false, false, false, {"198.51.100.2"}, {}},
        {"d", kRcodeNoError, false, false, false, {"198.51.100.2"}, {}},
    };
    auto r4 = evaluate_differential(tie);
    assert(!r4.has_majority && !r4.has_single_vs_majority_divergence);
    assert(r4.disagreeing_pairs == 4 && r4.total_pairs == 6);

    // 5. 3-vs-2 strict majority is NOT a single-vs-majority divergence
    std::vector<ResolverResponse> three_vs_two = {
        {"a", kRcodeNoError, false, true, false, {"198.51.100.1"}, {}},
        {"b", kRcodeNoError, false, true, false, {"198.51.100.1"}, {}},
        {"c", kRcodeNoError, false, true, false, {"198.51.100.1"}, {}},
        {"d", kRcodeNoError, false, false, false, {"198.51.100.2"}, {}},
        {"e", kRcodeNoError, false, false, false, {"198.51.100.2"}, {}},
    };
    auto r5 = evaluate_differential(three_vs_two);
    assert(r5.has_majority && !r5.has_single_vs_majority_divergence);
    assert(r5.divergent_resolvers.size() == 2);

    std::cout << "[PASS] differential bugs & majority\n";
}

void test_effective_vantages() {
    // Empty & singleton edge cases
    auto e0 = effective_vantages({});
    assert(e0.matrix_valid && e0.raw_vantages == 0 && approx(e0.k_eff, 0.0));
    auto e1 = effective_vantages({{1.0}});
    assert(e1.matrix_valid && e1.raw_vantages == 1 && approx(e1.k_eff, 1.0));

    // Identity matrix (independent vantages): k_eff == k
    std::vector<std::vector<double>> eye4(4, std::vector<double>(4, 0.0));
    for (size_t i = 0; i < 4; ++i) eye4[i][i] = 1.0;
    auto e_ind = effective_vantages(eye4);
    assert(e_ind.matrix_valid && approx(e_ind.k_eff, 4.0) && approx(e_ind.mean_off_diag_corr, 0.0));

    // Paper Section 6.3 example: k = 10, rho_bar = 0.5 -> k_eff = 10 / 5.5 ~= 1.81818
    std::vector<std::vector<double>> corr10(10, std::vector<double>(10, 0.5));
    for (size_t i = 0; i < 10; ++i) corr10[i][i] = 1.0;
    auto e_corr = effective_vantages(corr10);
    assert(e_corr.matrix_valid);
    assert(approx(e_corr.mean_off_diag_corr, 0.5));
    assert(approx(e_corr.variance_inflation_factor, 5.5));
    assert(approx(e_corr.k_eff, 10.0 / 5.5, 1e-6));

    // Fully correlated vantages -> k_eff == 1.0
    std::vector<std::vector<double>> all1(5, std::vector<double>(5, 1.0));
    auto e_one = effective_vantages(all1);
    assert(e_one.matrix_valid && approx(e_one.k_eff, 1.0));

    // Invalid matrices (asymmetric, non-unit diagonal, non-square)
    assert(!effective_vantages({{1.0, 0.8}, {0.2, 1.0}}).matrix_valid);
    assert(!effective_vantages({{0.9, 0.0}, {0.0, 1.0}}).matrix_valid);
    assert(!effective_vantages({{1.0, 0.0}, {0.0}}).matrix_valid);
    assert(!effective_vantages({{1.0, 1.5}, {1.5, 1.0}}).matrix_valid);
    assert(!effective_vantages({{1.0, -1.0}, {-1.0, 1.0}}).matrix_valid); // sum == 0

    // Paper Section 6.3 multi-vantage disagreement probabilities
    // Homogeneous: k = 10, p = 0.02 -> 1 - 0.98^10 ~= 0.182927
    assert(approx(multi_vantage_disagreement_prob(10, 0.02), 1.0 - std::pow(0.98, 10.0)));
    // Heterogeneous: {0.1, 0.2, 0.5} -> 1 - 0.9 * 0.8 * 0.5 = 0.64
    assert(approx(multi_vantage_disagreement_prob({0.1, 0.2, 0.5}), 0.64));
    assert(approx(multi_vantage_disagreement_prob({}), 0.0));

    // Binomial consensus tail: k = 5, m = 3, p = 0.02 -> ~7.76e-5
    double tail = binomial_tail_prob(5, 3, 0.02);
    assert(approx(tail, 7.76192e-5, 1e-7));
    assert(approx(binomial_tail_prob(5, 0, 0.02), 1.0));
    assert(approx(binomial_tail_prob(5, 6, 0.02), 0.0));

    std::cout << "[PASS] effective_vantages & disagreement prob\n";
}

void test_bailiwick_safety() {
    // Valid in-bailiwick record
    auto ok = check_bailiwick_safety("www.whitedns.lab.", "www.whitedns.lab", true, "whitedns.lab.");
    assert(ok.safe && ok.owner_in_bailiwick && ok.qname_in_bailiwick && !ok.out_of_bailiwick);
    assert(!ok.suspicious_ad_wildcard);

    // Subdomain prefix trick must NOT pass bailiwick check ("evilwhitedns.lab" vs "whitedns.lab")
    auto trick = check_bailiwick_safety("a.evilwhitedns.lab", "a.evilwhitedns.lab", true, "whitedns.lab");
    assert(!trick.safe && trick.out_of_bailiwick && !trick.owner_in_bailiwick && trick.suspicious_ad_wildcard);

    // Cross-zone AD=1 wildcard pollution (arXiv:2512.11431)
    auto xzone = check_bailiwick_safety("www.victim.test", "*.evil.example", true, "evil.example");
    assert(!xzone.safe && xzone.owner_in_bailiwick && !xzone.qname_in_bailiwick);
    assert(xzone.owner_is_wildcard && !xzone.wildcard_matches_qname);
    assert(xzone.out_of_bailiwick && xzone.suspicious_ad_wildcard);

    // Valid in-bailiwick wildcard matching qname
    auto wc_ok = check_bailiwick_safety("foo.bar.whitedns.lab", "*.whitedns.lab", true, "whitedns.lab");
    assert(wc_ok.safe && wc_ok.owner_is_wildcard && wc_ok.wildcard_matches_qname && !wc_ok.suspicious_ad_wildcard);

    // Out-of-bailiwick owner with AD=0 is unsafe/out_of_bailiwick but not AD pollution
    auto oob_no_ad = check_bailiwick_safety("www.example.com", "ns1.other.net", false, "example.com");
    assert(!oob_no_ad.safe && oob_no_ad.out_of_bailiwick && !oob_no_ad.suspicious_ad_wildcard);

    // Root zone apex "." accepts valid owners in bailiwick
    auto root_ok = check_bailiwick_safety("example.com.", "example.com.", true, ".");
    assert(root_ok.safe && root_ok.owner_in_bailiwick && root_ok.qname_in_bailiwick);

    // Malformed double-dot name
    auto bad = check_bailiwick_safety("a..whitedns.lab", "a.whitedns.lab", true, "whitedns.lab");
    assert(!bad.safe && bad.out_of_bailiwick && bad.suspicious_ad_wildcard);

    std::cout << "[PASS] check_bailiwick_safety\n";
}

void test_dnssec_cost_estimator() {
    // Low/safe cost: (2 * 2) + 4 = 8 <= 64
    auto low = estimate_dnssec_verify_cost(2, 2, 4, 64);
    assert(!low.overflow && low.sig_verify_ops == 4 && low.worst_case_ops == 8);
    assert(!low.exceeds_budget && !low.cpu_exhaustion_risk && low.severity == "low");

    // Moderate cost: (4 * 8) + 8 = 40 (62.5% of 64)
    auto mod = estimate_dnssec_verify_cost(4, 8, 8, 64);
    assert(!mod.exceeds_budget && mod.severity == "moderate");
    assert(approx(mod.budget_ratio, 40.0 / 64.0));

    // High cost: (16 * 16) + 10 = 266 > 64 (~4.16x)
    auto high = estimate_dnssec_verify_cost(16, 16, 10, 64);
    assert(high.worst_case_ops == 266 && high.exceeds_budget && high.cpu_exhaustion_risk);
    assert(high.severity == "high");

    // Critical KeyTrap-style burst: (64 * 64) + 100 = 4196 (> 65x of 64)
    auto crit = estimate_dnssec_verify_cost(64, 64, 100, 64);
    assert(crit.worst_case_ops == 4196 && crit.cpu_exhaustion_risk && crit.severity == "critical");

    // Overflow safety (no __uint128_t, no UB wraparound)
    constexpr uint64_t kBig = uint64_t{1} << 40;
    auto ovf = estimate_dnssec_verify_cost(kBig, kBig, 5, 1000);
    assert(ovf.overflow && ovf.worst_case_ops == std::numeric_limits<uint64_t>::max());
    assert(ovf.exceeds_budget && ovf.cpu_exhaustion_risk && ovf.severity == "critical");

    // Addition overflow
    auto ovf_add = estimate_dnssec_verify_cost(1, std::numeric_limits<uint64_t>::max(), 1, 1000);
    assert(ovf_add.overflow && ovf_add.cpu_exhaustion_risk);

    // Zero budget with non-zero work -> critical/risk
    auto zb = estimate_dnssec_verify_cost(1, 1, 0, 0);
    assert(zb.exceeds_budget && std::isinf(zb.budget_ratio));

    std::cout << "[PASS] estimate_dnssec_verify_cost\n";
}

void test_edns_fragmentation_grader() {
    // Safe within 1232B
    auto s1 = grade_edns_udp_size(1232, false, 1232);
    assert(!s1.fragmentation_risk && !s1.ipv6_fragment_risk && !s1.ipv4_fragment_risk);
    assert(!s1.requires_tcp_retry && s1.grade == "safe");

    // Safe truncation triggering TCP retry
    auto s2 = grade_edns_udp_size(1200, true, 1232);
    assert(!s2.fragmentation_risk && s2.requires_tcp_retry && s2.truncated_safe_fallback);
    assert(s2.grade == "safe");

    // Elevated: current packet safe, advertised EDNS buffer oversized
    auto elev = grade_edns_udp_size(800, false, 4096);
    assert(elev.fragmentation_risk && elev.edns_advertised_oversized && !elev.ipv6_fragment_risk);
    assert(elev.grade == "elevated");

    // IPv6 fragmentation zone: (1232, 1472]
    auto ipv6 = grade_edns_udp_size(1350, false, 1232);
    assert(ipv6.fragmentation_risk && ipv6.ipv6_fragment_risk && !ipv6.ipv4_fragment_risk);
    assert(ipv6.payload_exceeds_edns_buf && ipv6.requires_tcp_retry);
    assert(ipv6.grade == "fragmentation_risk");

    // Severe IPv4+IPv6 fragmentation: > 1472B
    auto sev = grade_edns_udp_size(2048, false, 4096);
    assert(sev.fragmentation_risk && sev.ipv6_fragment_risk && sev.ipv4_fragment_risk);
    assert(sev.grade == "severe_fragmentation");

    // No EDNS (edns_buf_size == 0) defaults to classic 512B threshold for TCP retry
    auto classic = grade_edns_udp_size(600, false, 0);
    assert(!classic.fragmentation_risk && classic.payload_exceeds_edns_buf && classic.requires_tcp_retry);

    std::cout << "[PASS] grade_edns_udp_size\n";
}

} // namespace

int main() {
    test_differential_consensus_and_normalization();
    test_differential_bugs_and_majority();
    test_effective_vantages();
    test_bailiwick_safety();
    test_dnssec_cost_estimator();
    test_edns_fragmentation_grader();
    std::cout << "All DnsOracle tests passed.\n";
    return 0;
}
