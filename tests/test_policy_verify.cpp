#include "whitedns/core/PolicyVerify.h"

#include <cassert>
#include <iostream>
#include <vector>

using namespace whitedns::core;

namespace {

uint32_t ip4(const char* s) {
    uint32_t out = 0;
    bool ok = parse_ipv4_address(s, out);
    assert(ok);
    return out;
}

bool has_issue(const std::vector<PolicyIssue>& issues,
               uint32_t earlier_id,
               uint32_t later_id,
               PolicyConflictKind kind,
               bool collective = false) {
    for (const auto& iss : issues) {
        if (iss.earlier_id == earlier_id &&
            iss.later_id == later_id &&
            iss.kind == kind &&
            iss.collective == collective) {
            return true;
        }
    }
    return false;
}

void test_parsing_and_invalid_rules() {
    HeaderInterval iv;
    assert(parse_ipv4_cidr_interval("0.0.0.0/0", iv) && iv.lo == 0U && iv.hi == 0xFFFFFFFFU);
    assert(parse_ipv4_cidr_interval("198.51.100.42", iv) && iv.lo == iv.hi);
    assert(parse_ipv4_cidr_interval("198.51.100.42/24", iv));
    assert(iv.lo == ip4("198.51.100.0") && iv.hi == ip4("198.51.100.255"));

    assert(!parse_ipv4_cidr_interval("", iv));
    assert(!parse_ipv4_cidr_interval("256.0.0.1/32", iv));
    assert(!parse_ipv4_cidr_interval("10.0.0.0/33", iv));
    assert(!parse_ipv4_cidr_interval("10.0.0/24", iv));
    assert(!parse_ipv4_cidr_interval("10.0.0.1/", iv));

    assert(parse_protocol_interval("any", iv) && iv.lo == 0U && iv.hi == 255U);
    assert(parse_protocol_interval("UDP", iv) && iv.lo == 17U && iv.hi == 17U);
    assert(parse_protocol_interval("tcp", iv) && iv.lo == 6U && iv.hi == 6U);
    assert(parse_protocol_interval("6-17", iv) && iv.lo == 6U && iv.hi == 17U);
    assert(!parse_protocol_interval("17-6", iv));
    assert(!parse_protocol_interval("not_a_proto", iv));
    assert(!parse_protocol_interval("300", iv));

    std::vector<FiveTupleRule> bad_rules = {
        {1, "999.0.0.1/32", "0.0.0.0/0", "udp", 0, 65535, 53, 53, PolicyAction::Drop},
        {2, "10.0.0.0/24", "10.0.1.0/24", "tcp", 5000, 1000, 53, 53, PolicyAction::Accept},
        {3, "10.0.0.0/24", "10.0.1.0/24", "tcp", 0, 65535, 443, 80, PolicyAction::Accept},
        {4, "10.0.0.0/24", "10.0.1.0/24", "bogus", 0, 65535, 53, 53, PolicyAction::Drop},
    };
    auto issues = verify_five_tuple_policy(bad_rules);
    assert(issues.size() == 4);
    assert(has_issue(issues, 1, 1, PolicyConflictKind::InvalidRule));
    assert(has_issue(issues, 2, 2, PolicyConflictKind::InvalidRule));
    assert(has_issue(issues, 3, 3, PolicyConflictKind::InvalidRule));
    assert(has_issue(issues, 4, 4, PolicyConflictKind::InvalidRule));
    std::cout << "[PASS] parsing and InvalidRule\n";
}

void test_exact_vs_subsumed_redundancy() {
    std::vector<FiveTupleRule> rules = {
        {10, "198.51.100.0/24", "203.0.113.0/24", "udp", 1024, 65535, 53, 53, PolicyAction::Accept},
        {20, "198.51.100.0/24", "203.0.113.0/24", "17", 1024, 65535, 53, 53, PolicyAction::Accept}, // exact duplicate
        {30, "198.51.100.42/32", "203.0.113.5/32", "udp", 5000, 5000, 53, 53, PolicyAction::Accept}, // subsumed redundant
    };
    auto issues = verify_five_tuple_policy(rules);
    assert(has_issue(issues, 10, 20, PolicyConflictKind::ExactRedundant));
    assert(has_issue(issues, 10, 30, PolicyConflictKind::SubsumedRedundant));
    assert(has_issue(issues, 20, 30, PolicyConflictKind::SubsumedRedundant));
    assert(!has_issue(issues, 10, 20, PolicyConflictKind::SubsumedRedundant));
    assert(!has_issue(issues, 10, 30, PolicyConflictKind::ExactRedundant));
    std::cout << "[PASS] exact vs subsumed redundancy\n";
}

void test_generalization_vs_shadowing_and_5tuple_distinction() {
    std::vector<FiveTupleRule> rules = {
        // Intentional exception: narrow accept before broad drop -> Generalization
        {10, "10.0.0.5/32", "198.51.100.2/32", "udp", 1024, 65535, 53, 53, PolicyAction::Accept},
        {20, "10.0.0.0/24", "198.51.100.0/24", "udp", 0, 65535, 53, 53, PolicyAction::Drop},
        // Shadowed: broad rule 20 already covers rule 30 with opposite action
        {30, "10.0.0.9/32", "198.51.100.2/32", "udp", 2000, 3000, 53, 53, PolicyAction::Accept},
        // Disjoint strictly via src_port (same src/dst/proto/dport as rule 10, different sport range!)
        {40, "10.0.0.5/32", "198.51.100.2/32", "udp", 100, 200, 53, 53, PolicyAction::RateLimit},
        // Exact shadow (opposite action, identical 5-tuple)
        {50, "10.0.0.5/32", "198.51.100.2/32", "udp", 100, 200, 53, 53, PolicyAction::Drop},
    };
    auto issues = verify_five_tuple_policy(rules);
    assert(has_issue(issues, 10, 20, PolicyConflictKind::Generalization));
    assert(!has_issue(issues, 10, 20, PolicyConflictKind::Shadowed));
    assert(has_issue(issues, 20, 30, PolicyConflictKind::Shadowed));
    assert(has_issue(issues, 20, 40, PolicyConflictKind::Shadowed));
    // Rule 40 does NOT overlap rule 10 because src_port [100,200] is disjoint from [1024,65535]
    assert(!has_issue(issues, 10, 40, PolicyConflictKind::Shadowed));
    assert(!has_issue(issues, 10, 40, PolicyConflictKind::CorrelatedConflict));
    assert(has_issue(issues, 40, 50, PolicyConflictKind::Shadowed));
    std::cout << "[PASS] generalization vs shadowing and 5-tuple src_port\n";
}

void test_correlated_conflict_and_witness() {
    std::vector<FiveTupleRule> rules = {
        {10, "192.0.2.0/24", "198.51.100.0/24", "tcp", 0, 65535, 179, 179, PolicyAction::Accept},
        {20, "192.0.2.128/25", "198.51.100.0/23", "tcp", 1024, 65535, 179, 179, PolicyAction::Drop},
    };
    auto issues = verify_five_tuple_policy(rules);
    assert(issues.size() == 1);
    const auto& iss = issues[0];
    assert(iss.earlier_id == 10 && iss.later_id == 20);
    assert(iss.kind == PolicyConflictKind::CorrelatedConflict);
    assert(iss.has_witness && !iss.witness.empty());
    assert(iss.witness.dims[HeaderBox::kDimProto].lo == 6U);
    assert(iss.witness.dims[HeaderBox::kDimSrcIp].lo == ip4("192.0.2.128"));
    assert(iss.witness.dims[HeaderBox::kDimSrcIp].hi == ip4("192.0.2.255"));
    assert(iss.witness.dims[HeaderBox::kDimDstIp].lo == ip4("198.51.100.0"));
    assert(iss.witness.dims[HeaderBox::kDimDstIp].hi == ip4("198.51.100.255"));
    assert(iss.witness.dims[HeaderBox::kDimSrcPort].lo == 1024U);
    assert(iss.witness.dims[HeaderBox::kDimSrcPort].hi == 65535U);
    assert(iss.witness.dims[HeaderBox::kDimDstPort].lo == 179U);
    std::cout << "[PASS] CorrelatedConflict and witness box\n";
}

void test_collective_multi_rule_masking() {
    // 2-rule union (/25 + /25) collectively masks /24 rule 30 even though neither covers it alone.
    std::vector<FiveTupleRule> two_rule_union = {
        {10, "10.0.0.0/25", "198.51.100.0/24", "udp", 0, 65535, 53, 53, PolicyAction::Drop},
        {20, "10.0.0.128/25", "198.51.100.0/24", "udp", 0, 65535, 53, 53, PolicyAction::Drop},
        {30, "10.0.0.0/24", "198.51.100.0/24", "udp", 0, 65535, 53, 53, PolicyAction::Accept},
    };
    assert(!is_collectively_masked(0, two_rule_union));
    assert(!is_collectively_masked(1, two_rule_union));
    assert(is_collectively_masked(2, two_rule_union));

    auto issues = verify_five_tuple_policy(two_rule_union);
    assert(has_issue(issues, 0, 30, PolicyConflictKind::Shadowed, true));

    // Gap of a single IP (10.0.0.255) -> NOT collectively masked!
    std::vector<FiveTupleRule> with_gap = {
        {10, "10.0.0.0/25", "198.51.100.0/24", "udp", 0, 65535, 53, 53, PolicyAction::Drop},
        {20, "10.0.0.128/26", "198.51.100.0/24", "udp", 0, 65535, 53, 53, PolicyAction::Drop},
        {21, "10.0.0.192/27", "198.51.100.0/24", "udp", 0, 65535, 53, 53, PolicyAction::Drop},
        {22, "10.0.0.224/28", "198.51.100.0/24", "udp", 0, 65535, 53, 53, PolicyAction::Drop},
        {23, "10.0.0.240/29", "198.51.100.0/24", "udp", 0, 65535, 53, 53, PolicyAction::Drop},
        {24, "10.0.0.248/30", "198.51.100.0/24", "udp", 0, 65535, 53, 53, PolicyAction::Drop},
        {25, "10.0.0.252/31", "198.51.100.0/24", "udp", 0, 65535, 53, 53, PolicyAction::Drop},
        {26, "10.0.0.254/32", "198.51.100.0/24", "udp", 0, 65535, 53, 53, PolicyAction::Drop},
        {30, "10.0.0.0/24", "198.51.100.0/24", "udp", 0, 65535, 53, 53, PolicyAction::Accept},
    };
    assert(!is_collectively_masked(with_gap.size() - 1, with_gap));

    // Close the final 1-IP gap -> collectively masked again.
    with_gap.insert(with_gap.end() - 1,
                    {27, "10.0.0.255/32", "198.51.100.0/24", "udp", 0, 65535, 53, 53, PolicyAction::Accept});
    assert(is_collectively_masked(with_gap.size() - 1, with_gap));

    // 4-rule 2D quadrant cover in (src_ip, dst_ip) space + src_port split.
    std::vector<FiveTupleRule> quad_cover = {
        {1, "10.0.0.0/25", "198.51.100.0/25", "udp", 0, 32767, 53, 53, PolicyAction::Drop},
        {2, "10.0.0.128/25", "198.51.100.0/25", "udp", 0, 32767, 53, 53, PolicyAction::Drop},
        {3, "10.0.0.0/25", "198.51.100.128/25", "udp", 0, 32767, 53, 53, PolicyAction::Drop},
        {4, "10.0.0.128/25", "198.51.100.128/25", "udp", 0, 32767, 53, 53, PolicyAction::Drop},
        {5, "10.0.0.0/24", "198.51.100.0/24", "udp", 32768, 65535, 53, 53, PolicyAction::RateLimit},
        {6, "10.0.0.0/24", "198.51.100.0/24", "udp", 0, 65535, 53, 53, PolicyAction::Accept},
    };
    assert(is_collectively_masked(5, quad_cover));

    // Out-of-range and boundary checks (including 0.0.0.0 and 255.255.255.255 for overflow safety).
    assert(!is_collectively_masked(99, quad_cover));
    std::vector<FiveTupleRule> full_ipv4_union = {
        {1, "0.0.0.0/1", "0.0.0.0/0", "any", 0, 65535, 0, 65535, PolicyAction::Drop},
        {2, "128.0.0.0/1", "0.0.0.0/0", "any", 0, 65535, 0, 65535, PolicyAction::Drop},
        {3, "0.0.0.0/0", "0.0.0.0/0", "any", 0, 65535, 0, 65535, PolicyAction::Accept},
    };
    assert(is_collectively_masked(2, full_ipv4_union));
    std::cout << "[PASS] multi-rule collective masking\n";
}

void test_first_match_evaluator() {
    std::vector<FiveTupleRule> rules = {
        {1, "bad/cidr", "0.0.0.0/0", "any", 0, 65535, 0, 65535, PolicyAction::Drop}, // skipped
        {10, "10.0.0.5/32", "198.51.100.2/32", "udp", 1024, 65535, 53, 53, PolicyAction::Accept},
        {20, "10.0.0.0/24", "198.51.100.0/24", "udp", 0, 65535, 53, 53, PolicyAction::Drop},
        {30, "10.0.0.0/24", "0.0.0.0/0", "tcp", 0, 65535, 443, 443, PolicyAction::RateLimit},
    };

    auto r1 = evaluate_packet(rules, {17, ip4("10.0.0.5"), ip4("198.51.100.2"), 53000, 53});
    assert(r1.matched && r1.rule_id == 10 && r1.action == PolicyAction::Accept);

    // Same IP, low src_port misses rule 10 and hits rule 20.
    auto r2 = evaluate_packet(rules, {17, ip4("10.0.0.5"), ip4("198.51.100.2"), 500, 53});
    assert(r2.matched && r2.rule_id == 20 && r2.action == PolicyAction::Drop);

    auto r3 = evaluate_packet(rules, {6, ip4("10.0.0.99"), ip4("203.0.113.10"), 41234, 443});
    assert(r3.matched && r3.rule_id == 30 && r3.action == PolicyAction::RateLimit);

    auto r4 = evaluate_packet(rules, {1, ip4("192.0.2.1"), ip4("198.51.100.2"), 0, 0});
    assert(!r4.matched && r4.rule_id == 0);
    std::cout << "[PASS] first-match packet evaluator\n";
}

void test_ternary_match() {
    // Pattern has don't-care bits set to 1; mask ignores them properly.
    assert(ternary_match(0xABCD0000ULL, 0xFFFF0000ULL, 0xABCD1234ULL));
    assert(ternary_match(0xABCDFFFFULL, 0xFFFF0000ULL, 0xABCD0000ULL));
    assert(!ternary_match(0xABCD0000ULL, 0xFFFF0000ULL, 0xABCE1234ULL));
    assert(ternary_match(0xFFFFFFFFFFFFFFFFULL, 0x0ULL, 0x0ULL)); // full wildcard
    assert(ternary_match(0x0123456789ABCDEFULL, 0xFFFFFFFFFFFFFFFFULL, 0x0123456789ABCDEFULL));
    assert(!ternary_match(0x0123456789ABCDEFULL, 0xFFFFFFFFFFFFFFFFULL, 0x0123456789ABCDEEULL));
    std::cout << "[PASS] ternary_match\n";
}

} // namespace

int main() {
    test_parsing_and_invalid_rules();
    test_exact_vs_subsumed_redundancy();
    test_generalization_vs_shadowing_and_5tuple_distinction();
    test_correlated_conflict_and_witness();
    test_collective_multi_rule_masking();
    test_first_match_evaluator();
    test_ternary_match();
    std::cout << "All PolicyVerify tests passed.\n";
    return 0;
}
