#include "whitedns/core/RouteGuard.h"

#include <cassert>
#include <iostream>
#include <vector>

using namespace whitedns::core;

namespace {

void test_validate_rov() {
    const std::vector<VrpRecord> vrps = {
        {"198.51.100.0/24", 24, 65101},
        {"198.51.100.0/24", 32, 65102},
        {"203.0.113.0/24",  24, 0},     // AS0 disallow ROA
        {"192.0.2.0/24",    25, 65200},
        {"10.0.0.0/8",      7,  65300}, // Malformed VRP (max_length < prefix_len) -> ignored
        {"999.0.0.0/24",    24, 65400}  // Malformed CIDR -> ignored
    };

    // Exact match valid
    assert(validate_rov("198.51.100.0/24", 65101, vrps) == RovStatus::Valid);
    // Anycast /32 covered by second VRP with max_length=32
    assert(validate_rov("198.51.100.53/32", 65102, vrps) == RovStatus::Valid);
    // Same origin 65101 announcing /32 violates first VRP's max_length=24 -> Invalid
    assert(validate_rov("198.51.100.53/32", 65101, vrps) == RovStatus::Invalid);
    // Rogue origin AS65999 covered by VRPs -> Invalid
    assert(validate_rov("198.51.100.0/24", 65999, vrps) == RovStatus::Invalid);
    // Bare IPv4 treated as /32
    assert(validate_rov("198.51.100.53", 65102, vrps) == RovStatus::Valid);
    assert(validate_rov("198.51.100.53", 65999, vrps) == RovStatus::Invalid);

    // Sub-prefix length checks
    assert(validate_rov("192.0.2.128/25", 65200, vrps) == RovStatus::Valid);
    assert(validate_rov("192.0.2.128/26", 65200, vrps) == RovStatus::Invalid);
    // Less-specific route is NOT covered by a more-specific VRP -> NotFound
    assert(validate_rov("192.0.2.0/23", 65200, vrps) == RovStatus::NotFound);

    // AS0 ROA always rejects even origin 0
    assert(validate_rov("203.0.113.0/24", 65999, vrps) == RovStatus::Invalid);
    assert(validate_rov("203.0.113.0/24", 0, vrps) == RovStatus::Invalid);

    // Uncovered / malformed inputs -> NotFound
    assert(validate_rov("198.18.0.0/16", 65500, vrps) == RovStatus::NotFound);
    assert(validate_rov("10.1.0.0/16", 65300, vrps) == RovStatus::NotFound);
    assert(validate_rov("198.51.100.0/33", 65101, vrps) == RovStatus::NotFound);
    assert(validate_rov("", 65101, vrps) == RovStatus::NotFound);

    // 0.0.0.0/0 default VRP covers any valid IPv4 prefix
    const std::vector<VrpRecord> default_vrp = {{"0.0.0.0/0", 32, 64512}};
    assert(validate_rov("198.18.1.0/24", 64512, default_vrp) == RovStatus::Valid);
    assert(validate_rov("198.18.1.0/24", 64513, default_vrp) == RovStatus::Invalid);

    std::cout << "[PASS] validate_rov\n";
}

void test_classify_moas() {
    const std::vector<AnycastSet> allowed = {
        {"198.51.100.0/24", {65101, 65102}},
        {"203.0.113.53/32", {65201, 65202, 65203}}
    };

    // Single origin (including duplicates) never alerts
    auto r1 = classify_moas("198.51.100.53/32", {65101, 65101}, allowed);
    assert(r1.kind == MoasKind::SingleOrigin && !r1.alert);
    assert(r1.unique_origins.size() == 1 && r1.unique_origins[0] == 65101);

    // Empty origins
    auto r_empty = classify_moas("198.51.100.53/32", {}, allowed);
    assert(r_empty.kind == MoasKind::SingleOrigin && !r_empty.alert);

    // Authorized multi-origin anycast suppresses false-positive alert
    auto r2 = classify_moas("198.51.100.53/32", {65102, 65101, 65102}, allowed);
    assert(r2.kind == MoasKind::AuthorizedAnycast);
    assert(!r2.alert);
    assert(r2.unauthorized_origins.empty());
    assert(r2.unique_origins == (std::vector<uint32_t>{65101, 65102}));

    // Subset of an authorized anycast set is also allowed
    auto r3 = classify_moas("203.0.113.53/32", {65201, 65203}, allowed);
    assert(r3.kind == MoasKind::AuthorizedAnycast && !r3.alert);

    // Rogue AS joining anycast set triggers alert listing only the unauthorized AS
    auto r4 = classify_moas("198.51.100.53/32", {65101, 65102, 65999}, allowed);
    assert(r4.kind == MoasKind::SuspiciousMoas);
    assert(r4.alert);
    assert(r4.unauthorized_origins == (std::vector<uint32_t>{65999}));

    // Exact-scoped allowed set does not suppress MOAS on a less-specific or different prefix
    auto r5 = classify_moas("203.0.113.0/24", {65201, 65202}, allowed);
    assert(r5.kind == MoasKind::SuspiciousMoas && r5.alert);
    assert(r5.unauthorized_origins == (std::vector<uint32_t>{65201, 65202}));

    // Global (empty prefix_cidr) anycast set matches any prefix
    const std::vector<AnycastSet> global_allowed = {{"", {65101, 65102}}};
    auto r6 = classify_moas("192.0.2.0/24", {65101, 65102}, global_allowed);
    assert(r6.kind == MoasKind::AuthorizedAnycast && !r6.alert);

    std::cout << "[PASS] classify_moas\n";
}

void test_verify_aspa_path() {
    // Fabric topology from docs/labs/emulation.md Section 6.4:
    // 65101 -> 65001 -> 65000 <- 65002 <- 65102
    AspaProviderMap aspa = {
        {65101, {65001}},
        {65001, {65000}},
        {65000, {}},             // Tier-1 / apex (no providers)
        {65002, {65000}},
        {65102, {65002}},
        {65004, {}},             // Another apex
        {65003, {65001, 65004}}, // Dual-homed customer (for Type-1 leak test)
        {65999, {}}              // Rogue AS asserting no providers
    };

    // Valid full valley-free path: c2p, c2p, p2c, p2c (wire order: receiver->origin)
    auto ok1 = verify_aspa_path({65102, 65002, 65000, 65001, 65101}, aspa);
    assert(ok1.status == AspaStatus::Valid);
    assert(!ok1.violation_index.has_value());
    assert(ok1.min_up_hops == 2 && ok1.min_down_hops == 2);

    // Valid path with AS prepending (consecutive duplicates collapsed)
    auto ok_prepend = verify_aspa_path({65102, 65002, 65000, 65000, 65001, 65101, 65101}, aspa);
    assert(ok_prepend.status == AspaStatus::Valid);
    assert(!ok_prepend.violation_index.has_value());

    // Valid pure up-ramp and pure down-ramp and single-AS paths
    assert(verify_aspa_path({65000, 65001, 65101}, aspa).status == AspaStatus::Valid);
    assert(verify_aspa_path({65102, 65002, 65000}, aspa).status == AspaStatus::Valid);
    assert(verify_aspa_path({65101}, aspa).status == AspaStatus::Valid);
    assert(verify_aspa_path({65001, 65101}, aspa).status == AspaStatus::Valid);

    // RFC 7908 Type-1 valley leak: customer 65003 leaks route from 65001 to 65004
    // Path [65004, 65003, 65001, 65101] -> valley at index 1 (AS65003)
    auto leak1 = verify_aspa_path({65004, 65003, 65001, 65101}, aspa);
    assert(leak1.status == AspaStatus::Invalid);
    assert(leak1.violation_index.has_value() && *leak1.violation_index == 1);

    // Valley leak with prepending: violation_index must map back to original as_path index
    // Collapsed: [65004, 65003, 65001, 65101] -> AS65003 starts at original index 2
    auto leak_prep = verify_aspa_path({65004, 65004, 65003, 65001, 65101}, aspa);
    assert(leak_prep.status == AspaStatus::Invalid);
    assert(leak_prep.violation_index.has_value() && *leak_prep.violation_index == 2);

    // Forged-origin / rogue transit AS65999 between 65002 and 65101
    auto forged = verify_aspa_path({65002, 65999, 65101}, aspa);
    assert(forged.status == AspaStatus::Invalid);
    assert(forged.violation_index.has_value() && *forged.violation_index == 1);

    // Missing ASPA record on intermediate hop yields Unknown (not Invalid)
    AspaProviderMap partial = aspa;
    partial.erase(65001);
    auto unk = verify_aspa_path({65102, 65002, 65000, 65001, 65101}, partial);
    assert(unk.status == AspaStatus::Unknown);
    assert(!unk.violation_index.has_value());

    // Empty path yields Unknown
    assert(verify_aspa_path({}, aspa).status == AspaStatus::Unknown);

    std::cout << "[PASS] verify_aspa_path\n";
}

void test_check_peerlock() {
    const std::vector<uint32_t> protected_origins = {65101, 65102};
    const std::vector<uint32_t> allowed_tier1 = {65001, 65002};

    // Valid transit via authorized Tier-1/upstream 65001
    auto ok1 = check_peerlock({65000, 65001, 65101}, protected_origins, allowed_tier1);
    assert(!ok1.leaked && !ok1.violation_index.has_value());

    // Valid with prepending on protected origin
    auto ok2 = check_peerlock({65000, 65001, 65101, 65101}, protected_origins, allowed_tier1);
    assert(!ok2.leaked);

    // Direct announcement from protected origin itself (no transit hop in front)
    auto ok3 = check_peerlock({65101}, protected_origins, allowed_tier1);
    assert(!ok3.leaked);

    // Unauthorized upstream transit 65999 directly before protected AS65101
    auto bad1 = check_peerlock({65000, 65999, 65101}, protected_origins, allowed_tier1);
    assert(bad1.leaked);
    assert(bad1.protected_asn == 65101);
    assert(bad1.unauthorized_upstream_asn == 65999);
    assert(bad1.violation_index.has_value() && *bad1.violation_index == 1);

    // Leak with prepended unauthorized upstream preserves original index
    auto bad2 = check_peerlock({65999, 65999, 65102}, protected_origins, allowed_tier1);
    assert(bad2.leaked);
    assert(bad2.protected_asn == 65102);
    assert(bad2.unauthorized_upstream_asn == 65999);
    assert(bad2.violation_index.has_value() && *bad2.violation_index == 0);

    // Unprotected origin is ignored
    auto ok4 = check_peerlock({65999, 65500}, protected_origins, allowed_tier1);
    assert(!ok4.leaked);

    // Empty allowed list fails closed when a protected AS is transited
    auto bad3 = check_peerlock({65001, 65101}, protected_origins, {});
    assert(bad3.leaked && bad3.protected_asn == 65101 && bad3.unauthorized_upstream_asn == 65001);

    std::cout << "[PASS] check_peerlock\n";
}

void test_detect_hidden_hijack() {
    // Classic NO_EXPORT sub-prefix hijack (arXiv:2408.09622):
    // Global collector sees 198.51.100.0/24 from {65101, 65102};
    // Data plane (sFlow / DNS probe) sees 198.51.100.53/32 captured by {65999}.
    auto h1 = detect_hidden_hijack(
        {65101, 65102}, {65999}, "198.51.100.0/24", "198.51.100.53/32");
    assert(h1.detected);
    assert(h1.prefix_covered && h1.is_sub_prefix && !h1.invalid_prefix);
    assert(h1.unseen_origins == (std::vector<uint32_t>{65999}));
    assert(h1.reason == "hidden_sub_prefix_hijack_no_export");

    // Mixed data-plane origins (one legitimate, one rogue)
    auto h2 = detect_hidden_hijack(
        {65101, 65102}, {65101, 65999, 65999, 65888}, "198.51.100.0/24", "198.51.100.128/25");
    assert(h2.detected && h2.is_sub_prefix);
    assert(h2.unseen_origins == (std::vector<uint32_t>{65888, 65999}));

    // Exact-prefix hidden hijack
    auto h3 = detect_hidden_hijack(
        {65101}, {65999}, "198.51.100.0/24", "198.51.100.0/24");
    assert(h3.detected && h3.prefix_covered && !h3.is_sub_prefix);
    assert(h3.reason == "hidden_exact_prefix_hijack_no_export");

    // Same-origin sub-prefix (benign TE with NO_EXPORT) is NOT a hijack
    auto ok1 = detect_hidden_hijack(
        {65101, 65102}, {65101}, "198.51.100.0/24", "198.51.100.53/32");
    assert(!ok1.detected && ok1.is_sub_prefix && ok1.unseen_origins.empty());

    // Disjoint prefix is not covered -> no alert
    auto ok2 = detect_hidden_hijack(
        {65101}, {65999}, "198.51.100.0/24", "203.0.113.53/32");
    assert(!ok2.detected && !ok2.prefix_covered && !ok2.is_sub_prefix);

    // Invalid prefix is flagged cleanly
    auto inv = detect_hidden_hijack(
        {65101}, {65999}, "bad-cidr", "198.51.100.53/32");
    assert(!inv.detected && inv.invalid_prefix);

    std::cout << "[PASS] detect_hidden_hijack\n";
}

} // namespace

int main() {
    test_validate_rov();
    test_classify_moas();
    test_verify_aspa_path();
    test_check_peerlock();
    test_detect_hidden_hijack();
    std::cout << "All RouteGuard tests passed.\n";
    return 0;
}
