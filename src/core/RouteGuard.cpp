#include "whitedns/core/RouteGuard.h"

#include <algorithm>
#include <unordered_set>

namespace whitedns::core {

namespace {

struct Ipv4Prefix {
    uint32_t network = 0;
    uint8_t len = 0;

    static uint32_t mask_for_len(uint8_t prefix_len) {
        if (prefix_len == 0) return 0U;
        if (prefix_len >= 32) return 0xFFFFFFFFU;
        return 0xFFFFFFFFU << static_cast<unsigned>(32U - prefix_len);
    }

    // Returns true iff this prefix covers (is equal to or less specific than) other.
    bool covers(const Ipv4Prefix& other) const {
        if (len > other.len) return false;
        const uint32_t mask = mask_for_len(len);
        return (other.network & mask) == network;
    }
};

bool parse_decimal_u32(const std::string& s, size_t max_digits, uint32_t max_val, uint32_t& out) {
    if (s.empty() || s.size() > max_digits) return false;
    uint32_t val = 0;
    for (char c : s) {
        if (c < '0' || c > '9') return false;
        val = val * 10U + static_cast<uint32_t>(c - '0');
        if (val > max_val) return false;
    }
    out = val;
    return true;
}

bool parse_ipv4_prefix(const std::string& cidr, Ipv4Prefix& out) {
    if (cidr.empty()) return false;

    std::string ip_part = cidr;
    uint32_t prefix_len = 32;
    const size_t slash = cidr.find('/');
    if (slash != std::string::npos) {
        ip_part = cidr.substr(0, slash);
        const std::string len_part = cidr.substr(slash + 1);
        if (!parse_decimal_u32(len_part, 2, 32, prefix_len)) return false;
    }

    uint32_t addr = 0;
    size_t pos = 0;
    for (int octet = 0; octet < 4; ++octet) {
        if (pos >= ip_part.size()) return false;
        const size_t dot = ip_part.find('.', pos);
        if (octet < 3 && dot == std::string::npos) return false;
        if (octet == 3 && dot != std::string::npos) return false;

        const std::string part = (dot == std::string::npos)
            ? ip_part.substr(pos)
            : ip_part.substr(pos, dot - pos);
        uint32_t val = 0;
        if (!parse_decimal_u32(part, 3, 255, val)) return false;

        addr = (addr << 8U) | val;
        if (dot != std::string::npos) pos = dot + 1;
    }

    out.len = static_cast<uint8_t>(prefix_len);
    out.network = addr & Ipv4Prefix::mask_for_len(out.len);
    return true;
}

std::vector<uint32_t> sorted_unique(const std::vector<uint32_t>& values) {
    std::vector<uint32_t> out = values;
    std::sort(out.begin(), out.end());
    out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}

struct CollapsedPath {
    std::vector<uint32_t> asns;
    std::vector<size_t> orig_indices;
};

CollapsedPath collapse_prepends(const std::vector<uint32_t>& as_path) {
    CollapsedPath cp;
    cp.asns.reserve(as_path.size());
    cp.orig_indices.reserve(as_path.size());
    for (size_t i = 0; i < as_path.size(); ++i) {
        if (cp.asns.empty() || cp.asns.back() != as_path[i]) {
            cp.asns.push_back(as_path[i]);
            cp.orig_indices.push_back(i);
        }
    }
    return cp;
}

enum class HopAuth {
    Provider,      // Attested: provider is in customer's ASPA provider list
    NotProvider,   // Attested: customer published ASPA, provider is NOT listed
    NoAttestation  // Customer has no ASPA record
};

HopAuth check_provider_auth(uint32_t customer,
                            uint32_t provider,
                            const AspaProviderMap& aspa_providers) {
    const auto it = aspa_providers.find(customer);
    if (it == aspa_providers.end()) {
        return HopAuth::NoAttestation;
    }
    const auto& providers = it->second;
    if (std::find(providers.begin(), providers.end(), provider) != providers.end()) {
        return HopAuth::Provider;
    }
    return HopAuth::NotProvider;
}

} // namespace

// ---------------------------------------------------------------------------
// 1. RPKI / ROV VRP Matcher (RFC 6811)
// ---------------------------------------------------------------------------
RovStatus validate_rov(const std::string& prefix_cidr,
                       uint32_t origin_asn,
                       const std::vector<VrpRecord>& vrps) {
    Ipv4Prefix route_prefix;
    if (!parse_ipv4_prefix(prefix_cidr, route_prefix)) {
        return RovStatus::NotFound;
    }

    bool any_covering = false;
    for (const auto& vrp : vrps) {
        Ipv4Prefix vrp_prefix;
        if (!parse_ipv4_prefix(vrp.prefix_cidr, vrp_prefix)) {
            continue;
        }
        if (vrp.max_length < vrp_prefix.len || vrp.max_length > 32) {
            continue;
        }
        if (!vrp_prefix.covers(route_prefix)) {
            continue;
        }

        any_covering = true;
        // RFC 6811: AS0 ROAs never authorize a route origin.
        if (vrp.origin_asn != 0 &&
            vrp.origin_asn == origin_asn &&
            route_prefix.len <= vrp.max_length) {
            return RovStatus::Valid;
        }
    }

    return any_covering ? RovStatus::Invalid : RovStatus::NotFound;
}

// ---------------------------------------------------------------------------
// 2. Anycast-Aware MOAS Classifier
// ---------------------------------------------------------------------------
MoasReport classify_moas(const std::string& prefix,
                         const std::vector<uint32_t>& origins,
                         const std::vector<AnycastSet>& allowed_anycast_sets) {
    MoasReport report;
    report.prefix_cidr = prefix;
    report.unique_origins = sorted_unique(origins);

    if (report.unique_origins.size() <= 1) {
        report.kind = MoasKind::SingleOrigin;
        report.alert = false;
        report.reason = report.unique_origins.empty() ? "no_origins" : "single_origin";
        return report;
    }

    Ipv4Prefix target_prefix;
    const bool has_valid_target = parse_ipv4_prefix(prefix, target_prefix);

    bool matched_any_set = false;
    std::vector<uint32_t> best_unauthorized;

    for (const auto& set : allowed_anycast_sets) {
        bool prefix_matches = false;
        if (set.prefix_cidr.empty()) {
            prefix_matches = true;
        } else if (has_valid_target) {
            Ipv4Prefix set_prefix;
            if (parse_ipv4_prefix(set.prefix_cidr, set_prefix) && set_prefix.covers(target_prefix)) {
                prefix_matches = true;
            }
        } else if (set.prefix_cidr == prefix) {
            prefix_matches = true;
        }

        if (!prefix_matches) {
            continue;
        }

        matched_any_set = true;
        std::unordered_set<uint32_t> allowed(set.origins.begin(), set.origins.end());
        std::vector<uint32_t> missing;
        for (uint32_t asn : report.unique_origins) {
            if (allowed.count(asn) == 0) {
                missing.push_back(asn);
            }
        }

        if (missing.empty()) {
            report.kind = MoasKind::AuthorizedAnycast;
            report.alert = false;
            report.unauthorized_origins.clear();
            report.reason = "authorized_anycast_set";
            return report;
        }

        if (best_unauthorized.empty() || missing.size() < best_unauthorized.size()) {
            best_unauthorized = std::move(missing);
        }
    }

    report.kind = MoasKind::SuspiciousMoas;
    report.alert = true;
    report.unauthorized_origins = matched_any_set ? std::move(best_unauthorized) : report.unique_origins;
    report.reason = matched_any_set ? "unauthorized_moas_origin" : "unregistered_moas_conflict";
    return report;
}

// ---------------------------------------------------------------------------
// 3. ASPA Valley-Free Verifier (Section 6.4)
// ---------------------------------------------------------------------------
AspaResult verify_aspa_path(const std::vector<uint32_t>& as_path,
                            const AspaProviderMap& aspa_providers) {
    AspaResult res;
    if (as_path.empty()) {
        res.status = AspaStatus::Unknown;
        res.reason = "empty_as_path";
        return res;
    }

    const CollapsedPath cp = collapse_prepends(as_path);
    const size_t n = cp.asns.size();
    if (n == 1) {
        res.status = AspaStatus::Valid;
        res.reason = "single_as_path";
        return res;
    }

    const size_t num_hops = n - 1;

    // Up-ramp: walk from origin (n - 1) toward receiver (0), checking c2p hops.
    bool min_up_open = true;
    for (size_t i = n - 1; i > 0; --i) {
        const HopAuth auth = check_provider_auth(cp.asns[i], cp.asns[i - 1], aspa_providers);
        if (auth == HopAuth::NotProvider) {
            break;
        }
        ++res.max_up_hops;
        if (min_up_open && auth == HopAuth::Provider) {
            ++res.min_up_hops;
        } else {
            min_up_open = false;
        }
    }

    // Down-ramp: walk from receiver neighbor (0) toward origin (n - 1), checking p2c hops.
    bool min_down_open = true;
    for (size_t i = 0; i < num_hops; ++i) {
        const HopAuth auth = check_provider_auth(cp.asns[i], cp.asns[i + 1], aspa_providers);
        if (auth == HopAuth::NotProvider) {
            break;
        }
        ++res.max_down_hops;
        if (min_down_open && auth == HopAuth::Provider) {
            ++res.min_down_hops;
        } else {
            min_down_open = false;
        }
    }

    // Section 6.4 predicate (in hop counts, where l = num_hops):
    // - Guaranteed valley if max_up_hops + max_down_hops <= l - 2 (Invalid).
    // - Proven valley-free if min_up_hops + min_down_hops >= l (Valid).
    // - Otherwise unverifiable (Unknown).
    if (num_hops >= 2 && res.max_up_hops + res.max_down_hops <= num_hops - 2) {
        res.status = AspaStatus::Invalid;
        const size_t valley_pos = std::min(res.max_down_hops + 1, n - 1);
        res.violation_index = cp.orig_indices[valley_pos];
        res.reason = "valley_free_violation";
        return res;
    }

    if (res.min_up_hops + res.min_down_hops >= num_hops) {
        res.status = AspaStatus::Valid;
        res.reason = "valley_free_attested";
        return res;
    }

    res.status = AspaStatus::Unknown;
    res.reason = "unattested_or_ambiguous_apex";
    return res;
}

// ---------------------------------------------------------------------------
// 4. Peerlock AS-Path Filter
// ---------------------------------------------------------------------------
PeerlockResult check_peerlock(const std::vector<uint32_t>& as_path,
                              const std::vector<uint32_t>& protected_origin_asns,
                              const std::vector<uint32_t>& allowed_tier1_upstreams) {
    PeerlockResult res;
    if (as_path.size() <= 1 || protected_origin_asns.empty()) {
        res.reason = "ok";
        return res;
    }

    const CollapsedPath cp = collapse_prepends(as_path);
    if (cp.asns.size() <= 1) {
        res.reason = "ok";
        return res;
    }

    const std::unordered_set<uint32_t> protected_set(
        protected_origin_asns.begin(), protected_origin_asns.end());
    const std::unordered_set<uint32_t> allowed_set(
        allowed_tier1_upstreams.begin(), allowed_tier1_upstreams.end());

    // In standard BGP AS_PATH order [receiver_neighbor, ..., origin], the
    // immediate upstream toward the receiver for cp.asns[i] is cp.asns[i - 1].
    for (size_t i = 1; i < cp.asns.size(); ++i) {
        const uint32_t asn = cp.asns[i];
        if (protected_set.count(asn) == 0) {
            continue;
        }
        const uint32_t upstream = cp.asns[i - 1];
        if (allowed_set.count(upstream) == 0) {
            res.leaked = true;
            res.violation_index = cp.orig_indices[i - 1];
            res.protected_asn = asn;
            res.unauthorized_upstream_asn = upstream;
            res.reason = "unauthorized_upstream_for_protected_as";
            return res;
        }
    }

    res.reason = "ok";
    return res;
}

// ---------------------------------------------------------------------------
// 5. NO_EXPORT Sub-Prefix Hijack Detector
// ---------------------------------------------------------------------------
HiddenHijackReport detect_hidden_hijack(const std::vector<uint32_t>& control_plane_origins,
                                        const std::vector<uint32_t>& dataplane_seen_origins,
                                        const std::string& control_prefix,
                                        const std::string& dataplane_prefix) {
    HiddenHijackReport report;

    Ipv4Prefix ctrl;
    Ipv4Prefix dp;
    if (!parse_ipv4_prefix(control_prefix, ctrl) || !parse_ipv4_prefix(dataplane_prefix, dp)) {
        report.invalid_prefix = true;
        report.reason = "invalid_prefix";
        return report;
    }

    report.prefix_covered = ctrl.covers(dp);
    report.is_sub_prefix = report.prefix_covered && (dp.len > ctrl.len);

    if (!report.prefix_covered) {
        report.reason = "prefix_not_covered";
        return report;
    }

    const std::unordered_set<uint32_t> cp_set(
        control_plane_origins.begin(), control_plane_origins.end());
    for (uint32_t asn : sorted_unique(dataplane_seen_origins)) {
        if (cp_set.count(asn) == 0) {
            report.unseen_origins.push_back(asn);
        }
    }

    if (report.unseen_origins.empty()) {
        report.reason = report.is_sub_prefix ? "authorized_sub_prefix_origin" : "no_unseen_origins";
        return report;
    }

    report.detected = true;
    report.reason = report.is_sub_prefix
        ? "hidden_sub_prefix_hijack_no_export"
        : "hidden_exact_prefix_hijack_no_export";
    return report;
}

} // namespace whitedns::core
