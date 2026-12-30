#ifndef WHITEDNS_CORE_TWIN_CHECKS_H
#define WHITEDNS_CORE_TWIN_CHECKS_H

#include <cstddef>
#include <string>
#include <vector>

namespace whitedns::core {

// Digital-twin validation, RTT artifact triage, emulation backend scaling
// advisor, and CI fidelity gating for Containerlab + Nokia SR Linux testbeds.
// Grounded in docs/labs/emulation.md (arXiv:2606.24853, 2611.23826, 2510.12458,
// 2208.05862, 2408.15581, 2512.16381, and Section 6 fidelity mathematics).
//
// Portable zero-dependency C++17 (MSVC/GCC/Clang clean, no __uint128_t).

// ---------------------------------------------------------------------------
// 1. Exact Two-Sample Kolmogorov-Smirnov Test
// ---------------------------------------------------------------------------
struct KsResult {
    double statistic = 0.0;   // D_{n,m} = sup_x |F_a(x) - F_b(x)| in [0, 1]
    double p_value = 1.0;     // Asymptotic two-sided p-value in [0, 1]
    double lambda = 0.0;      // (sqrt(n_eff) + 0.12 + 0.11 / sqrt(n_eff)) * D
    double n_eff = 0.0;       // (n * m) / (n + m)
    double critical_05 = 0.0; // 1.358 / sqrt(n_eff) (alpha = 0.05)
    double critical_01 = 0.0; // 1.628 / sqrt(n_eff) (alpha = 0.01)
    size_t n = 0;             // Count of finite samples from a
    size_t m = 0;             // Count of finite samples from b
    bool valid = false;       // True iff n > 0 && m > 0
};

// Computes exact two-sample KS statistic D_{n,m} (with full tie handling) and
// Stephens-adjusted asymptotic Kolmogorov p-value:
//   p ≈ 2 * sum_{k=1}^{100} (-1)^{k-1} * exp(-2 * k^2 * lambda^2)
// For very small lambda where the alternating series converges slowly, the
// equivalent dual series is used so p -> 1 cleanly as lambda -> 0.
KsResult ks_two_sample(const std::vector<double>& a,
                       const std::vector<double>& b);

// ---------------------------------------------------------------------------
// 2. UDP vs. TCP RTT Bias & Virtual-NIC Offload Artifact Report
// ---------------------------------------------------------------------------
struct TransportRttStats {
    double live_median_ms = 0.0;
    double twin_median_ms = 0.0;
    double median_bias_ms = 0.0;     // twin_median_ms - live_median_ms
    double abs_median_bias_ms = 0.0; // |median_bias_ms|
    double live_iqr_ms = 0.0;        // Q3 - Q1 of live samples
    double twin_iqr_ms = 0.0;        // Q3 - Q1 of twin samples
    double iqr_ratio = 1.0;          // twin_iqr_ms / live_iqr_ms
    KsResult ks;
    bool valid = false;
};

struct RttBiasReport {
    TransportRttStats udp;
    TransportRttStats tcp;
    double udp_tcp_bias_gap_ms = 0.0;  // tcp.abs_median_bias - udp.abs_median_bias
    bool veth_offload_artifact = false; // True when TCP diverges while UDP holds
    std::string diagnosis;              // "clean_parity", "suspected_veth_offload_artifact", etc.
};

// Separates UDP (udp/53) and TCP (tcp/53 fallback) RTT distortion to isolate
// host veth offloading (TSO/GSO) and queueing artifacts (arXiv:2606.24853).
RttBiasReport rtt_bias_report(const std::vector<double>& live_udp_ms,
                              const std::vector<double>& twin_udp_ms,
                              const std::vector<double>& live_tcp_ms,
                              const std::vector<double>& twin_tcp_ms);

// ---------------------------------------------------------------------------
// 3. Emulation Backend Scaling & Time-Dilation Advisor
// ---------------------------------------------------------------------------
struct EmulationBackendAdvice {
    std::string recommended_backend;       // "tc-netem" or "ebpf-edt"
    size_t node_count = 0;
    double target_link_mbps = 0.0;
    size_t host_vcpus = 0;
    double estimated_pps = 0.0;            // Aggregate modeled packet rate
    double per_node_overhead_vcpu = 0.0;   // Estimated vCPU cost per emulated node
    double total_vcpu_demand = 0.0;        // Aggregate vCPU demand under chosen backend
    double host_utilization = 0.0;         // total_vcpu_demand / host_vcpus
    double time_dilation_factor = 1.0;     // TDF = max(1.0, host_utilization)
    size_t estimated_links = 0;            // Approximate topology edge count
    bool requires_time_dilation = false;   // True iff TDF > 1.0
    std::string rationale;
};

// Calculates estimated PPS, per-node CPU overhead, and Time Dilation Factor
// (TDF) under shared host vCPUs, recommending "tc-netem" vs "ebpf-edt" when
// node_count >= 50 or aggregate PPS is high (arXiv:2208.05862, 2408.15581).
EmulationBackendAdvice advise_emulation_backend(size_t node_count,
                                                double target_link_mbps,
                                                size_t host_vcpus);

// ---------------------------------------------------------------------------
// 4. Deterministic Digital-Twin CI Fidelity Gate
// ---------------------------------------------------------------------------
struct TwinGateResult {
    KsResult ks;
    double live_median_ms = 0.0;
    double twin_median_ms = 0.0;
    double median_bias_ms = 0.0;     // twin_median_ms - live_median_ms
    double abs_median_bias_ms = 0.0; // |median_bias_ms|
    double wasserstein_ms = 0.0;     // Exact 1D Wasserstein distance W_1
    double max_ks = 0.0;
    double max_median_bias_ms = 0.0;
    bool ks_ok = false;
    bool bias_ok = false;
    bool sparse_sample_warning = false; // True iff n < 100 || m < 100
    bool passed = false;
    std::string verdict;                // "pass", "fail", or "insufficient_samples"
    std::vector<std::string> reasons;
};

// Pass/fail digital-twin fidelity gate requiring both KS statistic D_{n,m}
// and absolute median RTT bias to remain within caller-specified bounds.
TwinGateResult evaluate_twin_gate(const std::vector<double>& live_samples,
                                  const std::vector<double>& twin_samples,
                                  double max_ks,
                                  double max_median_bias_ms);

} // namespace whitedns::core

#endif // WHITEDNS_CORE_TWIN_CHECKS_H
