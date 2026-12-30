#ifndef WHITEDNS_CORE_POLICY_VERIFY_H
#define WHITEDNS_CORE_POLICY_VERIFY_H

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace whitedns::core {

// Exact 5-tuple formal ACL / firewall verification primitives based on
// docs/labs/control-math.md (Section 2 & 3):
//   - BDD / header-space subsumption and redundancy (arXiv:cs/0008006)
//   - Multi-dimensional box overlap & conflict geometry (arXiv:cs/0010018)
//   - Declarative policy anomaly taxonomy (arXiv:1102.1237)
//   - QF_BV / stateless isolation checking (arXiv:1409.7687)
//   - Atomic / disjoint interval splitting (arXiv:1809.01896)
//   - Pre-deployment cross-rule conflict analysis (arXiv:2107.06372)
//   - Minimal-edit / witness reporting foundations (arXiv:2409.14341)
//
// Strictly richer than the basic 4-tuple check in FabricMath.h: adds full
// src_port range, exact multi-rule collective masking via coordinate-split
// interval subtraction, deterministic first-match packet evaluation, and
// 64-bit ternary wildcard matching. Portable zero-dependency C++17 (no
// __uint128_t, MSVC/GCC/Clang clean).

enum class PolicyAction : uint8_t {
    Accept = 0,
    Drop = 1,
    RateLimit = 2
};

enum class PolicyConflictKind : uint8_t {
    Shadowed,
    ExactRedundant,
    SubsumedRedundant,
    Generalization,
    CorrelatedConflict,
    InvalidRule
};

const char* to_string(PolicyAction action) noexcept;
const char* to_string(PolicyConflictKind kind) noexcept;

struct HeaderInterval {
    uint32_t lo = 0;
    uint32_t hi = 0;

    bool empty() const noexcept { return lo > hi; }
    bool contains(uint32_t value) const noexcept { return value >= lo && value <= hi; }
    bool overlaps(const HeaderInterval& other) const noexcept {
        return lo <= other.hi && other.lo <= hi;
    }
    bool subsumes(const HeaderInterval& other) const noexcept {
        return lo <= other.lo && other.hi <= hi;
    }
    bool equals(const HeaderInterval& other) const noexcept {
        return lo == other.lo && hi == other.hi;
    }
};

// 5-tuple axis-aligned header box.
// Dimension ordering matches control-math.md:
//   0: protocol [0, 255]
//   1: src_ip   [0, 0xFFFFFFFF]
//   2: dst_ip   [0, 0xFFFFFFFF]
//   3: src_port [0, 65535]
//   4: dst_port [0, 65535]
struct HeaderBox {
    static constexpr size_t kDimProto = 0;
    static constexpr size_t kDimSrcIp = 1;
    static constexpr size_t kDimDstIp = 2;
    static constexpr size_t kDimSrcPort = 3;
    static constexpr size_t kDimDstPort = 4;
    static constexpr size_t kNumDims = 5;

    std::array<HeaderInterval, kNumDims> dims{};

    bool empty() const noexcept;
    bool overlaps(const HeaderBox& other) const noexcept;
    bool subsumes(const HeaderBox& other) const noexcept;
    bool equals(const HeaderBox& other) const noexcept;
    HeaderBox intersect(const HeaderBox& other) const noexcept;
    bool contains_point(uint8_t proto,
                        uint32_t src_ip,
                        uint32_t dst_ip,
                        uint16_t src_port,
                        uint16_t dst_port) const noexcept;
};

struct FiveTupleRule {
    uint32_t id = 0;                 // Rule / sequence identifier
    std::string src_cidr;            // IPv4 CIDR or single address (e.g. "10.0.0.0/24")
    std::string dst_cidr;            // IPv4 CIDR or single address (e.g. "198.51.100.2/32")
    std::string proto = "any";       // "any", "*", name ("tcp","udp","icmp",...), "N", or "lo-hi"
    uint16_t src_port_lo = 0;
    uint16_t src_port_hi = 65535;
    uint16_t dst_port_lo = 0;
    uint16_t dst_port_hi = 65535;
    PolicyAction action = PolicyAction::Drop;
};

struct PolicyIssue {
    uint32_t earlier_id = 0;
    uint32_t later_id = 0;
    size_t earlier_index = 0;
    size_t later_index = 0;
    PolicyConflictKind kind = PolicyConflictKind::InvalidRule;
    bool collective = false;         // true when masked by union of multiple earlier rules
    bool has_witness = false;
    HeaderBox witness{};             // Intersection / masked witness box when applicable
    std::string detail;
};

struct PacketHeader {
    uint8_t proto = 0;
    uint32_t src_ip = 0;
    uint32_t dst_ip = 0;
    uint16_t src_port = 0;
    uint16_t dst_port = 0;
};

struct EvalResult {
    bool matched = false;
    uint32_t rule_id = 0;
    PolicyAction action = PolicyAction::Drop;
};

// Parsing helpers (zero-exception, strict ASCII validation).
bool parse_ipv4_address(const std::string& ip, uint32_t& out);
bool parse_ipv4_cidr_interval(const std::string& cidr, HeaderInterval& out);
bool parse_protocol_interval(const std::string& proto, HeaderInterval& out);
bool parse_five_tuple_rule(const FiveTupleRule& rule, HeaderBox& out, std::string* error_out = nullptr);

// Exact 5-tuple policy verification in list order (index 0 = highest priority).
// Detects: Shadowed (individual and collective multi-rule masking), ExactRedundant,
// SubsumedRedundant, Generalization, CorrelatedConflict, and InvalidRule.
std::vector<PolicyIssue> verify_five_tuple_policy(const std::vector<FiveTupleRule>& rules);

// Exact recursive coordinate-split interval subtraction proving whether the union
// of valid earlier rules (indices [0, target_index)) covers 100% of rules[target_index]'s
// 5-tuple header space, even when no single earlier rule covers it alone.
// Returns false if target_index is out of range or rules[target_index] is invalid.
bool is_collectively_masked(size_t target_index, const std::vector<FiveTupleRule>& rules);

// Deterministic first-match packet evaluator over rules in vector order.
// Invalid rules are skipped; unmatched packets return {false, 0, PolicyAction::Drop}.
EvalResult evaluate_packet(const std::vector<FiveTupleRule>& rules, const PacketHeader& packet);

// Fast 64-bit ternary header-space wildcard matcher.
// Returns true iff every bit position where bits_mask == 1 agrees between bits_pattern and value.
inline bool ternary_match(uint64_t bits_pattern, uint64_t bits_mask, uint64_t value) noexcept {
    return (value & bits_mask) == (bits_pattern & bits_mask);
}

} // namespace whitedns::core

#endif // WHITEDNS_CORE_POLICY_VERIFY_H
