#ifndef WHITEDNS_CORE_NET_CALCULUS_H
#define WHITEDNS_CORE_NET_CALCULUS_H

#include <cstddef>
#include <cstdint>
#include <vector>

namespace whitedns::core {

// Deterministic and stochastic network calculus, RFC 2698 two-rate three-color
// policing, stabilized Erlang-C multi-server queueing, and Gaussian/Chernoff
// effective bandwidth primitives grounded in docs/labs/telemetry-math.md Sec. 4
// (arXiv:2009.11085, 1911.12079, 2506.16914, 2211.05657, 1603.02094,
//  2508.18855, 1901.05748).
//
// Zero external dependencies, portable C++17 (MSVC/GCC/Clang clean).
// Complements (does not duplicate) FabricMath::analyze_policer (M/M/1/K).

// ---------------------------------------------------------------------------
// 1. Min-Plus Arrival / Service Curves & Tandem Concatenation
// ---------------------------------------------------------------------------
// Affine token-bucket arrival curve:
//   alpha_{r,b}(0) = 0,  alpha_{r,b}(T) = b + r * T  for T > 0.
struct ArrivalCurve {
    double rate_r = 0.0;   // Sustained rate r (units/s, e.g., pps or B/s)
    double burst_b = 0.0;  // Burst tolerance b (units, e.g., pkts or B)

    double eval(double t) const;
};

// Rate-latency service curve:
//   beta_{R,T0}(T) = R * max(0, T - T0).
struct ServiceCurve {
    double rate_R = 0.0;      // Service rate R (units/s)
    double latency_T0 = 0.0;  // Service latency T_0 (s)

    double eval(double t) const;
};

struct NetworkCalculusBounds {
    bool stable = false;          // true iff valid and r <= R (and b == 0 if R == 0)
    double delay_bound_sec = 0.0; // Horizontal deviation D_max = T_0 + b / R
    double backlog_bound = 0.0;   // Vertical deviation B_max = b + r * T_0
};

// Exact tandem min-plus convolution of rate-latency service curves:
//   beta_total = beta_1 (x) ... (x) beta_H = (min_i R_i, sum_i T_{0,i}).
// For an empty hop list, returns the min-plus identity {+inf, 0.0}.
ServiceCurve concat_service_curves(const std::vector<ServiceCurve>& hops);

// Exact worst-case delay and backlog bounds for affine arrival alpha_{r,b}
// traversing rate-latency server beta_{R,T0}.
NetworkCalculusBounds compute_nc_bounds(const ArrivalCurve& arrival,
                                        const ServiceCurve& service);

// Exact output arrival curve bound alpha* = alpha (/) beta = (r, b + r * T_0)
// via min-plus deconvolution (arXiv:1603.02094). Returns {+inf, +inf} if unstable.
ArrivalCurve output_arrival_curve(const ArrivalCurve& arrival,
                                  const ServiceCurve& service);

// Residual service curves for a flow of interest sharing aggregate server beta_{R,T0}
// with token-bucket cross-traffic alpha_{r2,b2} (arXiv:2506.16914):
//
// FIFO multiplexing at optimal shift theta* = T_0 + b2 / R:
//   beta_1 = (R - r2, T_0 + b2 / R).
ServiceCurve fifo_residual_service_curve(const ServiceCurve& aggregate,
                                         const ArrivalCurve& cross_traffic);

// Arbitrary (blind) multiplexing lower bound:
//   beta_1 = (R - r2, (R * T_0 + b2) / (R - r2)).
ServiceCurve blind_residual_service_curve(const ServiceCurve& aggregate,
                                          const ArrivalCurve& cross_traffic);

// ---------------------------------------------------------------------------
// 2. RFC 2698 Two-Rate Three-Color Marker (trTCM) Policer
// ---------------------------------------------------------------------------
// Discrete-time committed (cir, cbs) + peak (pir, pbs) token buckets matching
// SR Linux distributed-policer semantics (arXiv:1911.12079, 2009.11085).
// Setting pir == cir and pbs == cbs yields a single-rate Green/Red policer.
enum class TrtcmColor {
    Green,
    Yellow,
    Red
};

struct TrtcmStats {
    uint64_t green_packets = 0;
    uint64_t yellow_packets = 0;
    uint64_t red_packets = 0;
    double green_volume = 0.0;
    double yellow_volume = 0.0;
    double red_volume = 0.0;
    double tc_tokens = 0.0;
    double tp_tokens = 0.0;

    uint64_t total_packets() const {
        return green_packets + yellow_packets + red_packets;
    }
    double total_volume() const {
        return green_volume + yellow_volume + red_volume;
    }
    double drop_ratio() const {
        uint64_t total = total_packets();
        return total == 0 ? 0.0 : static_cast<double>(red_packets) / static_cast<double>(total);
    }
};

class TrTcmPolicer {
public:
    TrTcmPolicer(double cir,
                 double cbs,
                 double pir,
                 double pbs,
                 bool color_aware = false);

    // Advance bucket clocks by dt_sec (>= 0) without arriving a packet.
    void replenish(double dt_sec);

    // Advance bucket clocks by dt_sec, then classify a packet/burst of packet_size
    // (units matching cbs/pbs, e.g., 1.0 for packet-mode or byte length for byte-mode).
    TrtcmColor mark(double packet_size,
                    double dt_sec,
                    TrtcmColor pre_color = TrtcmColor::Green);

    // Reset buckets to full (tc = cbs, tp = pbs) and zero all counters.
    void reset();

    double cir() const { return cir_; }
    double cbs() const { return cbs_; }
    double pir() const { return pir_; }
    double pbs() const { return pbs_; }
    bool color_aware() const { return color_aware_; }
    double tc() const { return tc_; }
    double tp() const { return tp_; }
    TrtcmStats stats() const;

private:
    double cir_ = 0.0;
    double cbs_ = 0.0;
    double pir_ = 0.0;
    double pbs_ = 0.0;
    bool color_aware_ = false;
    double tc_ = 0.0;
    double tp_ = 0.0;
    uint64_t green_packets_ = 0;
    uint64_t yellow_packets_ = 0;
    uint64_t red_packets_ = 0;
    double green_volume_ = 0.0;
    double yellow_volume_ = 0.0;
    double red_volume_ = 0.0;
};

// ---------------------------------------------------------------------------
// 3. Log-Space Stabilized Erlang-C (M/M/c Multi-Worker Resolver Pools)
// ---------------------------------------------------------------------------
struct ErlangCResult {
    double offered_load = 0.0;         // a = lambda / mu (Erlangs)
    double utilization = 0.0;          // rho = lambda / (c * mu)
    double wait_prob = 0.0;            // C(c, a) = P(wait > 0) in [0, 1]
    double expected_wait_sec = 0.0;    // W_q = C(c, a) / (c * mu - lambda)
    double expected_sojourn_sec = 0.0; // W = W_q + 1 / mu
    double expected_queue_len = 0.0;   // L_q = lambda * W_q (Little's Law)
    bool stable = false;               // true iff c > 0, mu > 0, rho < 1
};

// Computes exact Erlang-C delay probability and queueing metrics using online
// log-sum-exp stabilization in O(c) time and O(1) memory (no factorial overflow).
ErlangCResult erlang_c_wait_prob(double lambda_pps,
                                 double mu_pps,
                                 size_t servers_c);

// ---------------------------------------------------------------------------
// 4. Gaussian / Chernoff Effective Bandwidth (Bursty DNS Traffic)
// ---------------------------------------------------------------------------
struct EffectiveBandwidthResult {
    double effective_rate = 0.0;    // Required service capacity C (units/s)
    double burst_margin = 0.0;      // C - mean_rate (headroom for burstiness)
    double theta = 0.0;             // Exponential tilting parameter theta > 0
    double implied_loss_prob = 0.0; // Target loss probability eps used
    bool bufferless = false;        // true when buffer_b == 0 (Chernoff rate margin)
};

// Buffered regime (buffer_b > 0, Brownian/Kelly effective bandwidth, arXiv:2211.05657):
//   theta = ln(1 / eps) / B,  C = m + (v * ln(1 / eps)) / (2 * B).
// Bufferless regime (buffer_b == 0, Chernoff Gaussian tail bound):
//   C = m + sqrt(2 * v * ln(1 / eps)),  theta = (C - m) / v.
EffectiveBandwidthResult effective_bandwidth(double mean_rate,
                                             double variance_rate,
                                             double buffer_b,
                                             double target_loss_prob);

// Inverse Chernoff/Gaussian tail bound P(Q > B) corresponding to effective_bandwidth().
double chernoff_loss_prob(double capacity,
                          double mean_rate,
                          double variance_rate,
                          double buffer_b);

} // namespace whitedns::core

#endif // WHITEDNS_CORE_NET_CALCULUS_H
