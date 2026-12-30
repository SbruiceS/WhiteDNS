#include "whitedns/core/PolicyVerify.h"

#include <algorithm>
#include <limits>

namespace whitedns::core {

namespace {

std::string to_lower_ascii(std::string s) {
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') {
            c = static_cast<char>(c - 'A' + 'a');
        }
    }
    return s;
}

bool parse_uint_bounded(const std::string& s, size_t max_digits, uint32_t max_val, uint32_t& out) {
    if (s.empty() || s.size() > max_digits) {
        return false;
    }
    uint32_t val = 0;
    for (char c : s) {
        if (c < '0' || c > '9') {
            return false;
        }
        val = val * 10U + static_cast<uint32_t>(c - '0');
        if (val > max_val) {
            return false;
        }
    }
    out = val;
    return true;
}

// Computes exact disjoint decomposition of (a \ b) into residual boxes.
// Guaranteed free of integer overflow/underflow because il > rem.lo and ih < rem.hi
// are strictly checked before decrementing / incrementing.
void subtract_box(const HeaderBox& a, const HeaderBox& b, std::vector<HeaderBox>& out) {
    if (!a.overlaps(b)) {
        out.push_back(a);
        return;
    }

    HeaderBox rem = a;
    for (size_t f = 0; f < HeaderBox::kNumDims; ++f) {
        const uint32_t il = std::max(rem.dims[f].lo, b.dims[f].lo);
        const uint32_t ih = std::min(rem.dims[f].hi, b.dims[f].hi);

        if (rem.dims[f].lo < il) {
            HeaderBox slice = rem;
            slice.dims[f].hi = il - 1U;
            out.push_back(slice);
        }
        if (ih < rem.dims[f].hi) {
            HeaderBox slice = rem;
            slice.dims[f].lo = ih + 1U;
            out.push_back(slice);
        }

        rem.dims[f].lo = il;
        rem.dims[f].hi = ih;
    }
}

// Counts how many disjoint residual boxes (a \ b) would produce without allocating.
// Used to pick the tightest splitting rule first (minimizes recursion branching).
size_t count_split_pieces(const HeaderBox& a, const HeaderBox& b) noexcept {
    size_t pieces = 0;
    for (size_t f = 0; f < HeaderBox::kNumDims; ++f) {
        const uint32_t il = std::max(a.dims[f].lo, b.dims[f].lo);
        const uint32_t ih = std::min(a.dims[f].hi, b.dims[f].hi);
        if (a.dims[f].lo < il) ++pieces;
        if (ih < a.dims[f].hi) ++pieces;
    }
    return pieces;
}

// Exact recursive DFS coverage check: returns true iff
//   box ⊆ union_{k >= start_idx} coverers[k].
bool is_box_covered_recursive(const HeaderBox& box,
                              const std::vector<HeaderBox>& coverers,
                              size_t start_idx) {
    size_t best_idx = coverers.size();
    size_t best_pieces = std::numeric_limits<size_t>::max();

    for (size_t i = start_idx; i < coverers.size(); ++i) {
        const HeaderBox& cov = coverers[i];
        if (!cov.overlaps(box)) {
            continue;
        }
        if (cov.subsumes(box)) {
            return true;
        }
        const size_t pieces = count_split_pieces(box, cov);
        if (pieces < best_pieces) {
            best_pieces = pieces;
            best_idx = i;
            if (best_pieces == 1) {
                break; // Optimal split (e.g., exact /25 carved out of /24).
            }
        }
    }

    if (best_idx == coverers.size()) {
        return false; // No remaining rule overlaps this non-empty residual box.
    }

    std::vector<HeaderBox> residuals;
    residuals.reserve(best_pieces);
    subtract_box(box, coverers[best_idx], residuals);

    // Keep all other candidate coverers that overlap each residual piece so
    // rules skipped earlier during best_idx selection remain available to cover
    // newly exposed sub-boxes.
    std::vector<HeaderBox> next_coverers;
    for (const HeaderBox& piece : residuals) {
        next_coverers.clear();
        for (size_t i = start_idx; i < coverers.size(); ++i) {
            if (i == best_idx) continue;
            if (coverers[i].overlaps(piece)) {
                next_coverers.push_back(coverers[i]);
            }
        }
        if (!is_box_covered_recursive(piece, next_coverers, 0)) {
            return false;
        }
    }
    return true;
}

} // namespace

// ---------------------------------------------------------------------------
// Enum string helpers
// ---------------------------------------------------------------------------
const char* to_string(PolicyAction action) noexcept {
    switch (action) {
        case PolicyAction::Accept: return "accept";
        case PolicyAction::Drop: return "drop";
        case PolicyAction::RateLimit: return "rate_limit";
    }
    return "unknown";
}

const char* to_string(PolicyConflictKind kind) noexcept {
    switch (kind) {
        case PolicyConflictKind::Shadowed: return "shadowed";
        case PolicyConflictKind::ExactRedundant: return "exact_redundant";
        case PolicyConflictKind::SubsumedRedundant: return "subsumed_redundant";
        case PolicyConflictKind::Generalization: return "generalization";
        case PolicyConflictKind::CorrelatedConflict: return "correlated_conflict";
        case PolicyConflictKind::InvalidRule: return "invalid_rule";
    }
    return "unknown";
}

// ---------------------------------------------------------------------------
// HeaderBox predicates
// ---------------------------------------------------------------------------
bool HeaderBox::empty() const noexcept {
    for (size_t f = 0; f < kNumDims; ++f) {
        if (dims[f].empty()) return true;
    }
    return false;
}

bool HeaderBox::overlaps(const HeaderBox& other) const noexcept {
    for (size_t f = 0; f < kNumDims; ++f) {
        if (!dims[f].overlaps(other.dims[f])) return false;
    }
    return true;
}

bool HeaderBox::subsumes(const HeaderBox& other) const noexcept {
    for (size_t f = 0; f < kNumDims; ++f) {
        if (!dims[f].subsumes(other.dims[f])) return false;
    }
    return true;
}

bool HeaderBox::equals(const HeaderBox& other) const noexcept {
    for (size_t f = 0; f < kNumDims; ++f) {
        if (!dims[f].equals(other.dims[f])) return false;
    }
    return true;
}

HeaderBox HeaderBox::intersect(const HeaderBox& other) const noexcept {
    HeaderBox res;
    for (size_t f = 0; f < kNumDims; ++f) {
        res.dims[f].lo = std::max(dims[f].lo, other.dims[f].lo);
        res.dims[f].hi = std::min(dims[f].hi, other.dims[f].hi);
    }
    return res;
}

bool HeaderBox::contains_point(uint8_t proto,
                               uint32_t src_ip,
                               uint32_t dst_ip,
                               uint16_t src_port,
                               uint16_t dst_port) const noexcept {
    return dims[kDimProto].contains(static_cast<uint32_t>(proto)) &&
           dims[kDimSrcIp].contains(src_ip) &&
           dims[kDimDstIp].contains(dst_ip) &&
           dims[kDimSrcPort].contains(static_cast<uint32_t>(src_port)) &&
           dims[kDimDstPort].contains(static_cast<uint32_t>(dst_port));
}

// ---------------------------------------------------------------------------
// Parsing helpers
// ---------------------------------------------------------------------------
bool parse_ipv4_address(const std::string& ip, uint32_t& out) {
    if (ip.empty()) return false;

    uint32_t addr = 0;
    size_t pos = 0;
    for (int octet = 0; octet < 4; ++octet) {
        if (pos >= ip.size()) return false;
        const size_t dot = ip.find('.', pos);
        if (octet < 3 && dot == std::string::npos) return false;
        if (octet == 3 && dot != std::string::npos) return false;
        const std::string part = (dot == std::string::npos) ? ip.substr(pos) : ip.substr(pos, dot - pos);
        uint32_t val = 0;
        if (!parse_uint_bounded(part, 3, 255U, val)) return false;
        addr = (addr << 8) | val;
        if (dot != std::string::npos) pos = dot + 1;
    }

    out = addr;
    return true;
}

bool parse_ipv4_cidr_interval(const std::string& cidr, HeaderInterval& out) {
    if (cidr.empty()) return false;

    std::string ip_part = cidr;
    uint32_t prefix = 32U;
    const size_t slash = cidr.find('/');
    if (slash != std::string::npos) {
        ip_part = cidr.substr(0, slash);
        const std::string pref_str = cidr.substr(slash + 1);
        if (!parse_uint_bounded(pref_str, 2, 32U, prefix)) return false;
    }

    uint32_t addr = 0;
    if (!parse_ipv4_address(ip_part, addr)) return false;

    const uint32_t mask = (prefix == 0U) ? 0U : (0xFFFFFFFFU << (32U - prefix));
    out.lo = addr & mask;
    out.hi = out.lo | (~mask);
    return true;
}

bool parse_protocol_interval(const std::string& proto, HeaderInterval& out) {
    const std::string p = to_lower_ascii(proto);
    if (p.empty() || p == "any" || p == "*") {
        out = {0U, 255U};
        return true;
    }
    if (p == "icmp") { out = {1U, 1U}; return true; }
    if (p == "igmp") { out = {2U, 2U}; return true; }
    if (p == "tcp") { out = {6U, 6U}; return true; }
    if (p == "udp") { out = {17U, 17U}; return true; }
    if (p == "gre") { out = {47U, 47U}; return true; }
    if (p == "esp") { out = {50U, 50U}; return true; }
    if (p == "ah") { out = {51U, 51U}; return true; }
    if (p == "icmpv6") { out = {58U, 58U}; return true; }
    if (p == "sctp") { out = {132U, 132U}; return true; }

    const size_t dash = p.find('-');
    if (dash != std::string::npos) {
        uint32_t lo = 0;
        uint32_t hi = 0;
        if (!parse_uint_bounded(p.substr(0, dash), 3, 255U, lo) ||
            !parse_uint_bounded(p.substr(dash + 1), 3, 255U, hi) ||
            lo > hi) {
            return false;
        }
        out = {lo, hi};
        return true;
    }

    uint32_t num = 0;
    if (!parse_uint_bounded(p, 3, 255U, num)) {
        return false;
    }
    out = {num, num};
    return true;
}

bool parse_five_tuple_rule(const FiveTupleRule& rule, HeaderBox& out, std::string* error_out) {
    HeaderInterval proto_iv;
    if (!parse_protocol_interval(rule.proto, proto_iv)) {
        if (error_out) *error_out = "invalid protocol specification: '" + rule.proto + "'";
        return false;
    }

    HeaderInterval src_iv;
    if (!parse_ipv4_cidr_interval(rule.src_cidr, src_iv)) {
        if (error_out) *error_out = "invalid src_cidr: '" + rule.src_cidr + "'";
        return false;
    }

    HeaderInterval dst_iv;
    if (!parse_ipv4_cidr_interval(rule.dst_cidr, dst_iv)) {
        if (error_out) *error_out = "invalid dst_cidr: '" + rule.dst_cidr + "'";
        return false;
    }

    if (rule.src_port_lo > rule.src_port_hi) {
        if (error_out) *error_out = "invalid src_port range (lo > hi)";
        return false;
    }

    if (rule.dst_port_lo > rule.dst_port_hi) {
        if (error_out) *error_out = "invalid dst_port range (lo > hi)";
        return false;
    }

    out.dims[HeaderBox::kDimProto] = proto_iv;
    out.dims[HeaderBox::kDimSrcIp] = src_iv;
    out.dims[HeaderBox::kDimDstIp] = dst_iv;
    out.dims[HeaderBox::kDimSrcPort] = {static_cast<uint32_t>(rule.src_port_lo),
                                        static_cast<uint32_t>(rule.src_port_hi)};
    out.dims[HeaderBox::kDimDstPort] = {static_cast<uint32_t>(rule.dst_port_lo),
                                        static_cast<uint32_t>(rule.dst_port_hi)};
    return true;
}

// ---------------------------------------------------------------------------
// Multi-rule collective masking
// ---------------------------------------------------------------------------
bool is_collectively_masked(size_t target_index, const std::vector<FiveTupleRule>& rules) {
    if (target_index >= rules.size() || target_index == 0) {
        return false;
    }

    HeaderBox target_box;
    if (!parse_five_tuple_rule(rules[target_index], target_box)) {
        return false;
    }

    std::vector<HeaderBox> coverers;
    coverers.reserve(target_index);

    for (size_t i = 0; i < target_index; ++i) {
        HeaderBox box;
        if (!parse_five_tuple_rule(rules[i], box)) {
            continue;
        }
        if (!box.overlaps(target_box)) {
            continue;
        }
        if (box.subsumes(target_box)) {
            return true;
        }
        coverers.push_back(box);
    }

    if (coverers.empty()) {
        return false;
    }
    return is_box_covered_recursive(target_box, coverers, 0);
}

// ---------------------------------------------------------------------------
// Exact 5-tuple formal ACL verifier
// ---------------------------------------------------------------------------
std::vector<PolicyIssue> verify_five_tuple_policy(const std::vector<FiveTupleRule>& rules) {
    struct ParsedEntry {
        FiveTupleRule raw;
        HeaderBox box;
        bool valid = false;
    };

    std::vector<ParsedEntry> parsed;
    parsed.reserve(rules.size());
    std::vector<PolicyIssue> issues;

    for (size_t i = 0; i < rules.size(); ++i) {
        ParsedEntry entry;
        entry.raw = rules[i];
        std::string err;
        entry.valid = parse_five_tuple_rule(rules[i], entry.box, &err);
        if (!entry.valid) {
            PolicyIssue issue;
            issue.earlier_id = rules[i].id;
            issue.later_id = rules[i].id;
            issue.earlier_index = i;
            issue.later_index = i;
            issue.kind = PolicyConflictKind::InvalidRule;
            issue.detail = err;
            issues.push_back(issue);
        }
        parsed.push_back(entry);
    }

    for (size_t i = 0; i < parsed.size(); ++i) {
        if (!parsed[i].valid) continue;
        const ParsedEntry& later = parsed[i];
        bool single_rule_subsumed = false;
        std::vector<HeaderBox> overlapping_earlier;

        for (size_t j = 0; j < i; ++j) {
            if (!parsed[j].valid) continue;
            const ParsedEntry& earlier = parsed[j];

            if (!earlier.box.overlaps(later.box)) {
                continue;
            }

            overlapping_earlier.push_back(earlier.box);

            const bool e_sub_l = earlier.box.subsumes(later.box);
            const bool l_sub_e = later.box.subsumes(earlier.box);
            const bool same_action = (earlier.raw.action == later.raw.action);

            if (e_sub_l && l_sub_e) {
                single_rule_subsumed = true;
                PolicyIssue issue;
                issue.earlier_id = earlier.raw.id;
                issue.later_id = later.raw.id;
                issue.earlier_index = j;
                issue.later_index = i;
                issue.has_witness = true;
                issue.witness = later.box;
                if (same_action) {
                    issue.kind = PolicyConflictKind::ExactRedundant;
                    issue.detail = "rule " + std::to_string(later.raw.id) +
                                   " is an exact duplicate of rule " + std::to_string(earlier.raw.id);
                } else {
                    issue.kind = PolicyConflictKind::Shadowed;
                    issue.detail = "rule " + std::to_string(later.raw.id) +
                                   " is exactly shadowed by opposite-action rule " +
                                   std::to_string(earlier.raw.id);
                }
                issues.push_back(issue);
            } else if (e_sub_l) {
                single_rule_subsumed = true;
                PolicyIssue issue;
                issue.earlier_id = earlier.raw.id;
                issue.later_id = later.raw.id;
                issue.earlier_index = j;
                issue.later_index = i;
                issue.has_witness = true;
                issue.witness = later.box;
                if (same_action) {
                    issue.kind = PolicyConflictKind::SubsumedRedundant;
                    issue.detail = "rule " + std::to_string(later.raw.id) +
                                   " is subsumed by same-action rule " +
                                   std::to_string(earlier.raw.id);
                } else {
                    issue.kind = PolicyConflictKind::Shadowed;
                    issue.detail = "rule " + std::to_string(later.raw.id) +
                                   " is shadowed by broader opposite-action rule " +
                                   std::to_string(earlier.raw.id);
                }
                issues.push_back(issue);
            } else if (l_sub_e) {
                if (!same_action) {
                    PolicyIssue issue;
                    issue.earlier_id = earlier.raw.id;
                    issue.later_id = later.raw.id;
                    issue.earlier_index = j;
                    issue.later_index = i;
                    issue.kind = PolicyConflictKind::Generalization;
                    issue.has_witness = true;
                    issue.witness = earlier.box;
                    issue.detail = "rule " + std::to_string(later.raw.id) +
                                   " generalizes narrower opposite-action exception rule " +
                                   std::to_string(earlier.raw.id);
                    issues.push_back(issue);
                }
            } else if (!same_action) {
                PolicyIssue issue;
                issue.earlier_id = earlier.raw.id;
                issue.later_id = later.raw.id;
                issue.earlier_index = j;
                issue.later_index = i;
                issue.kind = PolicyConflictKind::CorrelatedConflict;
                issue.has_witness = true;
                issue.witness = earlier.box.intersect(later.box);
                issue.detail = "rules " + std::to_string(earlier.raw.id) + " and " +
                               std::to_string(later.raw.id) +
                               " partially overlap with conflicting actions";
                issues.push_back(issue);
            }
        }

        // Collective multi-rule masking check: fires only when no single earlier
        // rule subsumes `later`, yet the union of earlier rules covers 100% of it.
        if (!single_rule_subsumed && overlapping_earlier.size() >= 2 &&
            is_box_covered_recursive(later.box, overlapping_earlier, 0)) {
            PolicyIssue issue;
            issue.earlier_id = 0;
            issue.later_id = later.raw.id;
            issue.earlier_index = 0;
            issue.later_index = i;
            issue.kind = PolicyConflictKind::Shadowed;
            issue.collective = true;
            issue.has_witness = true;
            issue.witness = later.box;
            issue.detail = "rule " + std::to_string(later.raw.id) +
                           " is collectively masked by the union of earlier rules";
            issues.push_back(issue);
        }
    }

    return issues;
}

// ---------------------------------------------------------------------------
// Deterministic first-match packet evaluator
// ---------------------------------------------------------------------------
EvalResult evaluate_packet(const std::vector<FiveTupleRule>& rules, const PacketHeader& packet) {
    HeaderBox box;
    for (const FiveTupleRule& rule : rules) {
        if (!parse_five_tuple_rule(rule, box)) {
            continue;
        }
        if (box.contains_point(packet.proto,
                               packet.src_ip,
                               packet.dst_ip,
                               packet.src_port,
                               packet.dst_port)) {
            return {true, rule.id, rule.action};
        }
    }
    return {false, 0U, PolicyAction::Drop};
}

} // namespace whitedns::core
