#ifndef WHITEDNS_CORE_LAB_BRIDGE_H
#define WHITEDNS_CORE_LAB_BRIDGE_H

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace whitedns::core {

// Unified CLI/GUI bridge connecting all 15 Containerlab & Nokia SR Linux
// research modules (FabricMath, TwinChecks, RouteGuard, DnsOracle, ChaosGate,
// SketchPack, ChangeDetect, TransportMetrics, NetCalculus, SpectralGraph,
// StabilityCtrl, PolicyVerify, BanditProbe, BayesDefense, TemporalTda).

// 1. Runs integrated fabric telemetry, queueing, sketching, spectral, control,
//    bandit, Bayes/Stackelberg/CRC, and temporal TDA diagnostics modeled on
//    Nokia SR Linux leaf1.cfg (cp-bgp 500/100, cp-dns 2000/400, sFlow R=100).
std::string run_fabric_check(bool as_json);

// 2. Runs RouteGuard checks (RFC 6811 ROV, anycast-aware MOAS, ASPA
//    valley-free, Peerlock, NO_EXPORT hidden hijack) across the lab fabric
//    AS plan (65000/65001/65002/65101/65102/65999).
std::string run_route_check(const std::string& prefix_cidr,
                            uint32_t origin_asn,
                            bool as_json);

// 3. Runs live multi-resolver differential DNS oracle (DnsOracle) against
//    actual DNS responses for `domain` from `resolvers`.
std::string run_oracle_check(const std::string& domain,
                             const std::vector<std::string>& resolvers,
                             bool as_json);

// 4. Loads an IPv4 5-tuple ACL JSON file (SR Linux cpm-filter rules) and runs
//    PolicyVerify exact shadowing/redundancy/conflict/collective-masking check.
std::string run_policy_check(const std::string& rules_json_path,
                             bool as_json,
                             bool* file_ok = nullptr,
                             size_t* issue_count = nullptr);

// 5. Loads live and lab RTT/qtype JSON files and evaluates digital-twin
//    fidelity using TwinChecks (KS, W1, median bias, backend advisor) +
//    FabricMath::digital_twin_fidelity.
std::string run_twin_check(const std::string& live_json_path,
                           const std::string& lab_json_path,
                           bool as_json,
                           bool* file_ok = nullptr);

} // namespace whitedns::core

#endif // WHITEDNS_CORE_LAB_BRIDGE_H
