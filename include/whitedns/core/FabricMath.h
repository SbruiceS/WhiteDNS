#ifndef WHITEDNS_CORE_FABRIC_MATH_H
#define WHITEDNS_CORE_FABRIC_MATH_H

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace whitedns::core {

// Mathematical and algorithmic primitives for Containerlab + Nokia SR Linux
// telemetry, BGP/anycast anomaly detection, policing, ACL verification, and
// closed-loop active defense. Zero external dependencies, portable C++17.

// ---------------------------------------------------------------------------
// 1. Count-Min Sketch (with optional conservative update)
// ---------------------------------------------------------------------------
// Sizing: width = ceil(e / eps), depth = ceil(ln(1 / delta)).
// Guarantee: estimate(x) >= true_count(x), and with probability >= 1 - delta,
//            estimate(x) <= true_count(x) + eps * total_count.
class CountMinSketch {
public:
    CountMinSketch(double eps, double delta);
    CountMinSketch(size_t width, size_t depth);

    void update(const std::string& key, uint64_t delta = 1, bool conservative = true);
    uint64_t estimate(const std::string& key) const;
    bool merge(const CountMinSketch& other);

    uint64_t total_count() const { return total_; }
    size_t width() const { return width_; }
    size_t depth() const { return depth_; }
    double theoretical_eps() const;
    double error_bound() const;

private:
    size_t width_ = 0;
    size_t depth_ = 0;
    uint64_t total_ = 0;
    std::vector<uint64_t> table_;

    size_t hash_index(const std::string& key, size_t row) const;
};

// ---------------------------------------------------------------------------
// 2. Wald's Sequential Probability Ratio Test (SPRT)
// ---------------------------------------------------------------------------
enum class SprtState {
    Continue,
    AcceptH1, // Attack / drift hypothesis confirmed within (alpha, beta)
    AcceptH0  // Benign baseline accepted
};

class SprtDetector {
public:
    // alpha = target false-positive rate (Type I), beta = false-negative rate (Type II)
    SprtDetector(double alpha = 0.01, double beta = 0.05);

    // Bernoulli observation x in {0, 1} under H0: p=p0 vs H1: p=p1.
    SprtState update_bernoulli(bool event, double p0, double p1);

    // Gaussian observation under H0: N(mu0, sigma^2) vs H1: N(mu1, sigma^2).
    SprtState update_gaussian(double x, double mu0, double mu1, double sigma);

    void reset();
    double llr() const { return llr_; }
    double upper_bound() const { return upper_; }
    double lower_bound() const { return lower_; }
    size_t samples() const { return samples_; }
    SprtState state() const { return state_; }

private:
    double upper_ = 0.0;
    double lower_ = 0.0;
    double llr_ = 0.0;
    size_t samples_ = 0;
    SprtState state_ = SprtState::Continue;

    SprtState evaluate_bounds();
};

// ---------------------------------------------------------------------------
// 3. Hysteresis / Dwell-Time Anti-Flapping Controller
// ---------------------------------------------------------------------------
struct ControlDecision {
    bool active = false;
    bool changed = false;
    bool cooled_down = true;
    size_t transitions = 0;
    std::string reason;
};

class HysteresisController {
public:
    HysteresisController(double trip_high,
                         double clear_low,
                         double min_dwell_sec = 30.0,
                         double cooldown_sec = 60.0);

    ControlDecision step(double score, double now_sec);
    bool is_active() const { return active_; }
    size_t transitions() const { return transitions_; }

private:
    double trip_high_ = 0.8;
    double clear_low_ = 0.3;
    double min_dwell_sec_ = 30.0;
    double cooldown_sec_ = 60.0;
    bool active_ = false;
    bool has_cleared_ = false;
    double last_change_sec_ = 0.0;
    double last_clear_sec_ = 0.0;
    size_t transitions_ = 0;
};

// ---------------------------------------------------------------------------
// 4. Queueing & SR Linux cpm-filter Policer Math (M/M/1/K + Token Bucket)
// ---------------------------------------------------------------------------
struct PolicerMetrics {
    double rho = 0.0;                // Offered utilization lambda / mu
    double p0 = 0.0;                 // Empty-system probability
    double drop_prob = 0.0;          // M/M/1/K blocking probability P_K
    double effective_pps = 0.0;      // lambda * (1 - P_K)
    double mean_queue_len = 0.0;     // Expected packets L (Little's Law)
    double mean_sojourn_sec = 0.0;   // Expected time in system W = L / lambda_eff
    double mm1_wait_sec = 0.0;       // Infinite-queue W (only if rho < 1, else -1)
    double bucket_envelope = 0.0;    // b + r * T worst-case token-bucket burst bound
    double recommended_pps = 0.0;    // Safe distributed-policer rate with headroom
    bool overloaded = false;
};

PolicerMetrics analyze_policer(double lambda_pps,
                               double mu_pps,
                               size_t queue_k,
                               double burst_pkts = 100.0,
                               double window_sec = 1.0);

// ---------------------------------------------------------------------------
// 5. Exact 1D Wasserstein (Earth Mover's) Distance on Empirical Samples
// ---------------------------------------------------------------------------
// Computes W_1(P, Q) = integral |F_P(x) - F_Q(x)| dx exactly without binning.
double wasserstein_1d(std::vector<double> a, std::vector<double> b);

// ---------------------------------------------------------------------------
// 6. Gao-Rexford Valley-Free BGP Path & MOAS Anomaly Evaluator
// ---------------------------------------------------------------------------
enum class BgpRel {
    Unknown,
    C2P, // Customer -> Provider
    P2P, // Peer <-> Peer
    P2C  // Provider -> Customer
};

struct BgpPathReport {
    bool has_loop = false;
    bool valley_free = true;
    bool origin_authorized = true;
    bool moas_conflict = false;
    double prepend_ratio = 1.0;
    double risk_score = 0.0; // [0, 1]
    std::vector<std::string> findings;
};

BgpPathReport evaluate_bgp_path(const std::vector<uint32_t>& as_path,
                                const std::vector<BgpRel>& relationships,
                                const std::vector<uint32_t>& authorized_origins);

// ---------------------------------------------------------------------------
// 7. Formal IPv4 ACL / cpm-filter Shadowing & Conflict Verifier
// ---------------------------------------------------------------------------
struct AclRule {
    uint32_t id = 0;
    std::string src_cidr;   // e.g. "0.0.0.0/0" or "203.0.113.0/24"
    std::string dst_cidr;
    std::string proto;      // "any", "tcp", "udp", "icmp"
    uint16_t dst_port_lo = 0;
    uint16_t dst_port_hi = 65535;
    std::string action;     // "accept" or "drop"
};

struct AclIssue {
    uint32_t earlier_id = 0;
    uint32_t later_id = 0;
    std::string kind; // "shadowed", "redundant", "correlated_conflict", "invalid_cidr"
    std::string detail;
};

std::vector<AclIssue> verify_acl_rules(const std::vector<AclRule>& rules);

// ---------------------------------------------------------------------------
// 8. Anycast ECMP Balance & Convergence Metrics
// ---------------------------------------------------------------------------
struct EcmpReport {
    double normalized_entropy = 0.0; // [0, 1], 1.0 = even ECMP spread
    double t95_sec = 0.0;            // -ln(0.05) / kappa settling time
    double rtt_ratio = 1.0;          // post / pre
    bool balanced = false;
    bool converged_in_slo = false;
};

EcmpReport analyze_ecmp_convergence(const std::vector<double>& node_hits,
                                    double pre_rtt_ms,
                                    double post_rtt_ms,
                                    double elapsed_sec,
                                    double decay_kappa = 0.5,
                                    double slo_sec = 10.0);

// ---------------------------------------------------------------------------
// 9. UCB1 Multi-Vantage Adaptive Probe Scheduler
// ---------------------------------------------------------------------------
class UcbProbeScheduler {
public:
    explicit UcbProbeScheduler(size_t arms, double explore_c = 1.4142135623730951);

    size_t select_arm() const;
    void record_reward(size_t arm, double reward);
    double ucb_score(size_t arm) const;
    size_t total_pulls() const { return total_pulls_; }
    size_t pulls(size_t arm) const;
    double mean_reward(size_t arm) const;

private:
    double c_ = 1.4142135623730951;
    size_t total_pulls_ = 0;
    std::vector<size_t> counts_;
    std::vector<double> sums_;
};

// ---------------------------------------------------------------------------
// 10. Network Digital Twin Fidelity Score (Containerlab/SR Linux vs Live)
// ---------------------------------------------------------------------------
struct TwinFidelityReport {
    double rtt_wasserstein_ms = 0.0;
    double qtype_jsd = 0.0;          // [0, 1] via DnsMath::jensen_shannon_divergence
    double response_match_ratio = 0.0;
    double fidelity_score = 0.0;     // [0, 1]
    std::string verdict;             // "high", "moderate", "low"
};

TwinFidelityReport digital_twin_fidelity(const std::vector<double>& live_rtts_ms,
                                         const std::vector<double>& twin_rtts_ms,
                                         const std::vector<double>& live_qtype_dist,
                                         const std::vector<double>& twin_qtype_dist,
                                         double response_match_ratio,
                                         double rtt_scale_ms = 100.0);

} // namespace whitedns::core

#endif // WHITEDNS_CORE_FABRIC_MATH_H
