#include "whitedns/core/TwinChecks.h"

#include <algorithm>
#include <cmath>
#include <limits>
#include <sstream>

namespace whitedns::core {

namespace {

constexpr double kPi = 3.14159265358979323846;
constexpr double kKsCrit05 = 1.358;
constexpr double kKsCrit01 = 1.628;

// Emulation scaling constants (Section 6.2 & arXiv:2208.05862 / 2408.15581).
constexpr size_t kEbpfNodeThreshold = 50;
constexpr double kEbpfPpsThreshold = 500000.0;
constexpr double kAvgPacketBytes = 512.0;          // Blend of DNS UDP + TCP/EDNS
constexpr double kKernelPpsPerCore = 250000.0;     // Container veth forwarding cap
constexpr double kTcBaseVcpuPerNode = 0.15;
constexpr double kTcRuleScalePerNode = 0.002;      // Combinatorial tc/HTB walk overhead
constexpr double kEbpfBaseVcpuPerNode = 0.10;      // Single clsact + fq O(1) lookup
constexpr double kDefaultFanoutFactor = 0.5;       // Approx. avg active links per node pair

// Artifact triage thresholds (arXiv:2606.24853).
constexpr double kUdpCleanBiasMs = 2.5;
constexpr double kUdpCleanIqrFactor = 1.5;
constexpr double kTcpArtifactBiasMs = 2.0;
constexpr double kTcpArtifactBiasGapMs = 5.0;
constexpr double kTcpArtifactIqrFactor = 1.75;

std::vector<double> sorted_finite(const std::vector<double>& samples) {
    std::vector<double> out;
    out.reserve(samples.size());
    for (double v : samples) {
        if (std::isfinite(v)) out.push_back(v);
    }
    std::sort(out.begin(), out.end());
    return out;
}

// Linear-interpolated quantile (matches NumPy/R type-7) on a non-empty sorted vector.
double sorted_quantile(const std::vector<double>& sorted, double q) {
    if (sorted.empty()) return 0.0;
    if (sorted.size() == 1) return sorted.front();
    double clamped = std::clamp(q, 0.0, 1.0);
    double pos = clamped * static_cast<double>(sorted.size() - 1);
    size_t lo = static_cast<size_t>(std::floor(pos));
    size_t hi = std::min(lo + 1, sorted.size() - 1);
    double frac = pos - static_cast<double>(lo);
    return sorted[lo] * (1.0 - frac) + sorted[hi] * frac;
}

double sorted_iqr(const std::vector<double>& sorted) {
    if (sorted.size() < 2) return 0.0;
    return sorted_quantile(sorted, 0.75) - sorted_quantile(sorted, 0.25);
}

// Exact 1D Wasserstein distance W_1(P, Q) = integral |F_P(x) - F_Q(x)| dx
// on two pre-sorted finite sample vectors without binning.
double sorted_wasserstein_1d(const std::vector<double>& sa,
                             const std::vector<double>& sb) {
    if (sa.empty() || sb.empty()) return 0.0;
    double inv_n = 1.0 / static_cast<double>(sa.size());
    double inv_m = 1.0 / static_cast<double>(sb.size());

    size_t i = 0;
    size_t j = 0;
    double cdf_a = 0.0;
    double cdf_b = 0.0;
    double prev_x = std::min(sa[0], sb[0]);
    double area = 0.0;

    while (i < sa.size() || j < sb.size()) {
        double next_x = 0.0;
        if (j >= sb.size() || (i < sa.size() && sa[i] <= sb[j])) {
            next_x = sa[i];
        } else {
            next_x = sb[j];
        }
        area += (next_x - prev_x) * std::abs(cdf_a - cdf_b);
        while (i < sa.size() && sa[i] == next_x) {
            ++i;
            cdf_a = static_cast<double>(i) * inv_n;
        }
        while (j < sb.size() && sb[j] == next_x) {
            ++j;
            cdf_b = static_cast<double>(j) * inv_m;
        }
        prev_x = next_x;
    }
    return area;
}

// Asymptotic Kolmogorov survival function Q_KS(lambda) = Pr(K >= lambda).
double kolmogorov_p_value(double lambda) {
    if (lambda <= 0.0) return 1.0;

    // For very small lambda, the standard alternating series truncates slowly;
    // the exact Jacobi theta dual converges in a handful of terms.
    if (lambda < 0.25) {
        double c = (kPi * kPi) / (8.0 * lambda * lambda);
        double sum = 0.0;
        for (int k = 1; k <= 100; ++k) {
            double odd = static_cast<double>(2 * k - 1);
            double term = std::exp(-odd * odd * c);
            sum += term;
            if (term < 1e-16 * sum) break;
        }
        double cdf = (std::sqrt(2.0 * kPi) / lambda) * sum;
        return std::clamp(1.0 - cdf, 0.0, 1.0);
    }

    double sum = 0.0;
    double lam2 = -2.0 * lambda * lambda;
    for (int k = 1; k <= 100; ++k) {
        double sign = ((k - 1) % 2 == 0) ? 1.0 : -1.0;
        double kd = static_cast<double>(k);
        double term = sign * std::exp(lam2 * kd * kd);
        sum += term;
        if (std::abs(term) < 1e-15 * std::abs(sum) && k >= 2) break;
    }
    return std::clamp(2.0 * sum, 0.0, 1.0);
}

KsResult ks_two_sample_sorted(const std::vector<double>& sa,
                              const std::vector<double>& sb) {
    KsResult res;
    res.n = sa.size();
    res.m = sb.size();
    if (sa.empty() || sb.empty()) {
        res.valid = false;
        res.p_value = 1.0;
        return res;
    }

    res.valid = true;
    double nd = static_cast<double>(sa.size());
    double md = static_cast<double>(sb.size());

    size_t i = 0;
    size_t j = 0;
    double d_max = 0.0;

    // Advance both indices past all ties at x so right-continuous CDFs agree
    // with the exact supremum definition of D_{n,m}.
    while (i < sa.size() || j < sb.size()) {
        double x = 0.0;
        if (j >= sb.size()) {
            x = sa[i];
        } else if (i >= sa.size()) {
            x = sb[j];
        } else {
            x = std::min(sa[i], sb[j]);
        }

        while (i < sa.size() && sa[i] == x) ++i;
        while (j < sb.size() && sb[j] == x) ++j;

        double diff = std::abs(static_cast<double>(i) / nd -
                               static_cast<double>(j) / md);
        if (diff > d_max) d_max = diff;
    }

    res.statistic = std::clamp(d_max, 0.0, 1.0);
    res.n_eff = (nd * md) / (nd + md);
    double sqrt_n = std::sqrt(res.n_eff);
    res.lambda = (sqrt_n + 0.12 + 0.11 / sqrt_n) * res.statistic;
    res.p_value = kolmogorov_p_value(res.lambda);
    res.critical_05 = kKsCrit05 / sqrt_n;
    res.critical_01 = kKsCrit01 / sqrt_n;
    return res;
}

TransportRttStats compute_transport_stats(const std::vector<double>& live_ms,
                                          const std::vector<double>& twin_ms) {
    TransportRttStats st;
    auto sl = sorted_finite(live_ms);
    auto stw = sorted_finite(twin_ms);
    st.ks = ks_two_sample_sorted(sl, stw);
    if (!st.ks.valid) {
        st.valid = false;
        return st;
    }

    st.valid = true;
    st.live_median_ms = sorted_quantile(sl, 0.5);
    st.twin_median_ms = sorted_quantile(stw, 0.5);
    st.median_bias_ms = st.twin_median_ms - st.live_median_ms;
    st.abs_median_bias_ms = std::abs(st.median_bias_ms);
    st.live_iqr_ms = sorted_iqr(sl);
    st.twin_iqr_ms = sorted_iqr(stw);

    if (st.live_iqr_ms > 1e-9) {
        st.iqr_ratio = st.twin_iqr_ms / st.live_iqr_ms;
    } else if (st.twin_iqr_ms <= 1e-9) {
        st.iqr_ratio = 1.0;
    } else {
        st.iqr_ratio = std::numeric_limits<double>::infinity();
    }
    return st;
}

} // namespace

// ---------------------------------------------------------------------------
// 1. Exact Two-Sample Kolmogorov-Smirnov Test
// ---------------------------------------------------------------------------
KsResult ks_two_sample(const std::vector<double>& a,
                       const std::vector<double>& b) {
    return ks_two_sample_sorted(sorted_finite(a), sorted_finite(b));
}

// ---------------------------------------------------------------------------
// 2. UDP vs. TCP RTT Bias & veth-Offload Artifact Report
// ---------------------------------------------------------------------------
RttBiasReport rtt_bias_report(const std::vector<double>& live_udp_ms,
                              const std::vector<double>& twin_udp_ms,
                              const std::vector<double>& live_tcp_ms,
                              const std::vector<double>& twin_tcp_ms) {
    RttBiasReport rep;
    rep.udp = compute_transport_stats(live_udp_ms, twin_udp_ms);
    rep.tcp = compute_transport_stats(live_tcp_ms, twin_tcp_ms);

    if (!rep.udp.valid || !rep.tcp.valid) {
        rep.diagnosis = "insufficient_samples";
        return rep;
    }

    rep.udp_tcp_bias_gap_ms = rep.tcp.abs_median_bias_ms - rep.udp.abs_median_bias_ms;

    bool udp_iqr_clean = rep.udp.iqr_ratio <= kUdpCleanIqrFactor &&
                         rep.udp.iqr_ratio >= (1.0 / kUdpCleanIqrFactor);
    bool udp_clean = rep.udp.abs_median_bias_ms <= kUdpCleanBiasMs && udp_iqr_clean;

    bool tcp_iqr_distorted = rep.tcp.iqr_ratio >= kTcpArtifactIqrFactor ||
                             rep.tcp.iqr_ratio <= (1.0 / kTcpArtifactIqrFactor);
    bool tcp_bias_distorted =
        (rep.tcp.abs_median_bias_ms >= kTcpArtifactBiasMs &&
         rep.tcp.abs_median_bias_ms >= 2.0 * std::max(rep.udp.abs_median_bias_ms, 0.5)) ||
        (rep.udp_tcp_bias_gap_ms >= kTcpArtifactBiasGapMs);

    bool tcp_much_worse_than_udp =
        rep.tcp.abs_median_bias_ms >= kTcpArtifactBiasGapMs &&
        rep.tcp.abs_median_bias_ms >= 3.0 * std::max(rep.udp.abs_median_bias_ms, 0.5);

    rep.veth_offload_artifact = (udp_clean && (tcp_bias_distorted || tcp_iqr_distorted)) ||
                                tcp_much_worse_than_udp;

    if (rep.veth_offload_artifact) {
        rep.diagnosis = "suspected_veth_offload_artifact";
    } else if (!udp_clean && rep.tcp.abs_median_bias_ms > kUdpCleanBiasMs) {
        rep.diagnosis = "shared_host_delay_bias";
    } else if (!udp_clean) {
        rep.diagnosis = "udp_divergence_detected";
    } else if (tcp_bias_distorted || tcp_iqr_distorted) {
        rep.diagnosis = "tcp_divergence_detected";
    } else {
        rep.diagnosis = "clean_parity";
    }
    return rep;
}

// ---------------------------------------------------------------------------
// 3. Emulation Backend Scaling & Time-Dilation Advisor
// ---------------------------------------------------------------------------
EmulationBackendAdvice advise_emulation_backend(size_t node_count,
                                                double target_link_mbps,
                                                size_t host_vcpus) {
    EmulationBackendAdvice advice;
    advice.node_count = node_count;
    advice.target_link_mbps = std::max(0.0, target_link_mbps);
    advice.host_vcpus = host_vcpus;

    if (node_count == 0) {
        advice.recommended_backend = "tc-netem";
        advice.time_dilation_factor = 1.0;
        advice.rationale = "Zero emulated nodes; default tc-netem backend requires no scaling.";
        return advice;
    }

    size_t effective_vcpus = std::max<size_t>(1, host_vcpus);
    double link_pps = (advice.target_link_mbps * 1e6) / (8.0 * kAvgPacketBytes);
    double nd = static_cast<double>(node_count);

    advice.estimated_links = static_cast<size_t>(
        std::ceil(nd * kDefaultFanoutFactor));
    if (node_count > 1 && advice.estimated_links == 0) {
        advice.estimated_links = 1;
    }
    advice.estimated_pps = nd * kDefaultFanoutFactor * link_pps;

    bool high_nodes = node_count >= kEbpfNodeThreshold;
    bool high_pps = advice.estimated_pps >= kEbpfPpsThreshold;
    bool use_ebpf = high_nodes || high_pps;

    double pps_per_node = advice.estimated_pps / nd;
    double pps_vcpu_per_node = pps_per_node / kKernelPpsPerCore;

    if (use_ebpf) {
        advice.recommended_backend = "ebpf-edt";
        advice.per_node_overhead_vcpu = kEbpfBaseVcpuPerNode + pps_vcpu_per_node;
    } else {
        advice.recommended_backend = "tc-netem";
        advice.per_node_overhead_vcpu =
            kTcBaseVcpuPerNode + (kTcRuleScalePerNode * nd) + pps_vcpu_per_node;
    }

    advice.total_vcpu_demand = advice.per_node_overhead_vcpu * nd;
    advice.host_utilization = advice.total_vcpu_demand / static_cast<double>(effective_vcpus);
    advice.time_dilation_factor = std::max(1.0, advice.host_utilization);
    advice.requires_time_dilation = advice.time_dilation_factor > 1.0;

    std::ostringstream os;
    if (use_ebpf) {
        os << "Recommend ebpf-edt (single clsact+fq O(1) timing wheel)";
        if (high_nodes && high_pps) {
            os << " due to node count (" << node_count << " >= " << kEbpfNodeThreshold
               << ") and high aggregate PPS.";
        } else if (high_nodes) {
            os << " due to node count (" << node_count << " >= " << kEbpfNodeThreshold << ").";
        } else {
            os << " due to high aggregate PPS (>= " << static_cast<long long>(kEbpfPpsThreshold) << ").";
        }
    } else {
        os << "Recommend tc-netem for small/moderate topology (" << node_count
           << " nodes < " << kEbpfNodeThreshold << " and moderate PPS).";
    }
    if (advice.requires_time_dilation) {
        os << " Host vCPUs oversubscribed; scale virtual clocks by TDF >= "
           << advice.time_dilation_factor << ".";
    } else {
        os << " Real-time fidelity sustainable (TDF = 1.0).";
    }
    advice.rationale = os.str();
    return advice;
}

// ---------------------------------------------------------------------------
// 4. Deterministic Digital-Twin CI Fidelity Gate
// ---------------------------------------------------------------------------
TwinGateResult evaluate_twin_gate(const std::vector<double>& live_samples,
                                  const std::vector<double>& twin_samples,
                                  double max_ks,
                                  double max_median_bias_ms) {
    TwinGateResult res;
    res.max_ks = std::max(0.0, max_ks);
    res.max_median_bias_ms = std::max(0.0, max_median_bias_ms);

    auto sl = sorted_finite(live_samples);
    auto st = sorted_finite(twin_samples);
    res.ks = ks_two_sample_sorted(sl, st);

    if (!res.ks.valid) {
        res.passed = false;
        res.verdict = "insufficient_samples";
        res.sparse_sample_warning = true;
        res.reasons.push_back("both live and twin sample vectors must contain finite values");
        return res;
    }

    res.sparse_sample_warning = (res.ks.n < 100 || res.ks.m < 100);
    res.live_median_ms = sorted_quantile(sl, 0.5);
    res.twin_median_ms = sorted_quantile(st, 0.5);
    res.median_bias_ms = res.twin_median_ms - res.live_median_ms;
    res.abs_median_bias_ms = std::abs(res.median_bias_ms);
    res.wasserstein_ms = sorted_wasserstein_1d(sl, st);

    res.ks_ok = res.ks.statistic <= res.max_ks;
    res.bias_ok = res.abs_median_bias_ms <= res.max_median_bias_ms;
    res.passed = res.ks_ok && res.bias_ok;
    res.verdict = res.passed ? "pass" : "fail";

    if (!res.ks_ok) {
        std::ostringstream os;
        os << "ks_statistic " << res.ks.statistic << " exceeds max_ks " << res.max_ks;
        res.reasons.push_back(os.str());
    }
    if (!res.bias_ok) {
        std::ostringstream os;
        os << "abs_median_bias_ms " << res.abs_median_bias_ms
           << " exceeds max_median_bias_ms " << res.max_median_bias_ms;
        res.reasons.push_back(os.str());
    }
    return res;
}

} // namespace whitedns::core
