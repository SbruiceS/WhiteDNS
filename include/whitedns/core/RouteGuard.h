#ifndef WHITEDNS_CORE_ROUTE_GUARD_H
#define WHITEDNS_CORE_ROUTE_GUARD_H

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

namespace whitedns::core {

// BGP anycast, RPKI/ROV, MOAS, ASPA, Peerlock, and NO_EXPORT sub-prefix hijack
// verification primitives aligned with docs/labs/emulation.md.
//
// Conventions:
// - All AS_PATH vectors use standard BGP wire order: index 0 is the neighbor
//   closest to the receiver; index (size - 1) is the originating AS.
// - All IPv4 prefixes are expressed in CIDR notation (e.g. "198.51.100.0/24"
//   or "198.51.100.53/32"). Bare IPv4 addresses are treated as /32.
// - Zero external dependencies, portable C++17 (MSVC/GCC/Clang clean).

// ---------------------------------------------------------------------------
// 1. RPKI / ROV VRP Matcher (RFC 6811; arXiv:1706.04263, 2507.01465)
// ---------------------------------------------------------------------------
enum class RovStatus {
    Valid,
    Invalid,
    NotFound
};

struct VrpRecord {
    std::string prefix_cidr; // e.g. "198.51.100.0/24"
    uint8_t max_length = 24; // Must satisfy prefix_len <= max_length <= 32
    uint32_t origin_asn = 0; // AS0 ROA disallows all origins
};

// Evaluates exact IPv4 CIDR prefix coverage and maxLength against a VRP list.
// Returns:
// - Valid    if at least one covering VRP matches origin_asn != 0 and prefix_len <= max_length.
// - Invalid  if at least one valid VRP covers prefix_cidr, but none match.
// - NotFound if no valid VRP covers prefix_cidr (or prefix_cidr is invalid).
RovStatus validate_rov(const std::string& prefix_cidr,
                       uint32_t origin_asn,
                       const std::vector<VrpRecord>& vrps);

// ---------------------------------------------------------------------------
// 2. Anycast-Aware MOAS Classifier (arXiv:2307.08490)
// ---------------------------------------------------------------------------
struct AnycastSet {
    std::string prefix_cidr;        // Empty matches any valid prefix; otherwise exact or covering CIDR
    std::vector<uint32_t> origins;  // Authorized origin ASNs for this anycast pool
};

enum class MoasKind {
    SingleOrigin,      // 0 or 1 unique observed origins
    AuthorizedAnycast, // Multiple origins, all contained in a matching AnycastSet
    SuspiciousMoas     // Multiple origins not explained by any matching AnycastSet
};

struct MoasReport {
    std::string prefix_cidr;
    MoasKind kind = MoasKind::SingleOrigin;
    bool alert = false;
    std::vector<uint32_t> unique_origins;
    std::vector<uint32_t> unauthorized_origins;
    std::string reason;
};

// Suppresses false-positive hijack alerts for legitimate multi-origin anycast
// prefix sets while escalating unapproved MOAS transitions.
MoasReport classify_moas(const std::string& prefix,
                         const std::vector<uint32_t>& origins,
                         const std::vector<AnycastSet>& allowed_anycast_sets);

// ---------------------------------------------------------------------------
// 3. ASPA Valley-Free Verifier (Section 6.4; arXiv:2408.15970, 2312.03305)
// ---------------------------------------------------------------------------
enum class AspaStatus {
    Valid,
    Invalid,
    Unknown
};

// Maps customer ASN -> authorized provider ASNs.
// Presence with an empty vector attests a provider-free (Tier-1/apex) AS.
// Absence from the map means no ASPA attestation exists (Unknown).
using AspaProviderMap = std::unordered_map<uint32_t, std::vector<uint32_t>>;

struct AspaResult {
    AspaStatus status = AspaStatus::Unknown;
    std::optional<size_t> violation_index; // Index in original as_path when Invalid
    size_t min_up_hops = 0;                // Proven c2p hops from origin toward receiver
    size_t max_up_hops = 0;                // Non-refuted c2p hops from origin toward receiver
    size_t min_down_hops = 0;              // Proven p2c hops from receiver toward origin
    size_t max_down_hops = 0;              // Non-refuted p2c hops from receiver toward origin
    std::string reason;
};

// Verifies valley-free AS_PATH structure (up-ramp + apex + down-ramp) using
// customer->provider ASPA sets after collapsing consecutive AS prepends.
AspaResult verify_aspa_path(const std::vector<uint32_t>& as_path,
                            const AspaProviderMap& aspa_providers);

// ---------------------------------------------------------------------------
// 4. Peerlock AS-Path Filter (arXiv:2006.06576, 1706.04263)
// ---------------------------------------------------------------------------
struct PeerlockResult {
    bool leaked = false;
    std::optional<size_t> violation_index; // Index in original as_path of unauthorized neighbor
    uint32_t protected_asn = 0;
    uint32_t unauthorized_upstream_asn = 0;
    std::string reason;
};

// Flags routes containing any protected origin AS whose immediate upstream
// neighbor (toward receiver, index i - 1 after prepend collapse) is not in
// allowed_tier1_upstreams.
PeerlockResult check_peerlock(const std::vector<uint32_t>& as_path,
                              const std::vector<uint32_t>& protected_origin_asns,
                              const std::vector<uint32_t>& allowed_tier1_upstreams);

// ---------------------------------------------------------------------------
// 5. NO_EXPORT Sub-Prefix Hijack Detector (arXiv:2408.09622)
// ---------------------------------------------------------------------------
struct HiddenHijackReport {
    bool detected = false;
    bool is_sub_prefix = false;   // dataplane_prefix strictly more specific than control_prefix
    bool prefix_covered = false;  // control_prefix covers dataplane_prefix (equal or sub-prefix)
    bool invalid_prefix = false;
    std::vector<uint32_t> unseen_origins; // Sorted unique data-plane ASNs absent in control plane
    std::string reason;
};

// Compares globally visible control-plane origins for control_prefix against
// data-plane observed origins for dataplane_prefix to catch NO_EXPORT
// collector-evading sub-prefix (and exact-prefix) hijacks.
HiddenHijackReport detect_hidden_hijack(const std::vector<uint32_t>& control_plane_origins,
                                        const std::vector<uint32_t>& dataplane_seen_origins,
                                        const std::string& control_prefix,
                                        const std::string& dataplane_prefix);

} // namespace whitedns::core

#endif // WHITEDNS_CORE_ROUTE_GUARD_H
