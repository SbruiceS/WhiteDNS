#ifndef WHITEDNS_CORE_TRANSPORT_METRICS_H
#define WHITEDNS_CORE_TRANSPORT_METRICS_H

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace whitedns::core {

// Zero-dependency optimal transport, temporal drift regime, and character
// frequency divergence metrics grounding docs/labs/telemetry-math.md Section 3.
//
// Research grounding:
// - arXiv:1803.00567 (Peyre & Cuturi 2018): 1D closed-form W_2, log-domain
//   stabilized Sinkhorn-Knopp entropic OT, and Sliced-Wasserstein distances.
// - arXiv:2206.15476 (Dragoi et al. 2022, AnoShift): Temporal drift regime
//   classification (IID / NEAR / FAR) and baseline-age staleness gating.
// - arXiv:2410.21712 (Pallage et al. 2024): Sliced-Wasserstein anomaly drift
//   over multivariate telemetry tuples (e.g., RTT, TTL, payload bytes).
// - arXiv:1004.4358 (Born & Gustafson 2010): Zipf rank-frequency KL divergence
//   for encoded / tunneling DNS label signatures.
//
// Note: Scoped as static methods on TransportMetrics to avoid duplicate-symbol
// collisions with FabricMath::wasserstein_1d, DnsMath::{kl,jensen_shannon}_divergence,
// and TunnelingGuard::zipf_kl_divergence when linked into the same binary.

struct SinkhornResult {
    double cost = 0.0;                     // Primal transport cost <plan, cost_matrix>
    bool converged = false;                // True when L1 marginal error <= tol
    size_t iterations = 0;                 // Sinkhorn iterations executed
    std::vector<std::vector<double>> plan; // Coupling gamma of shape (|p| x |q|)
};

enum class AnoShiftRegime {
    IID,
    NEAR,
    FAR
};

struct AnoShiftReport {
    AnoShiftRegime regime = AnoShiftRegime::IID;
    double distance_score = 0.0;
    double baseline_age_sec = 0.0;
    double max_baseline_age_sec = 0.0;
    bool stale = false;
    std::string label;  // "IID", "NEAR", or "FAR"
    std::string stage;  // "OBSERVATION", "ANOMALY", or "INCONCLUSIVE"
    std::string reason;
};

class TransportMetrics {
public:
    // Exact 1D 2-Wasserstein distance on arbitrary empirical sample sizes:
    //   W_2(mu, nu) = (integral_0^1 (F^{-1}(u) - G^{-1}(u))^2 du)^{1/2}
    // Returns 0.0 if either sample vector is empty.
    static double wasserstein_2_1d(const std::vector<double>& a,
                                   const std::vector<double>& b);

    // Log-domain stabilized Sinkhorn-Knopp entropic Optimal Transport
    // (arXiv:1803.00567). Normalizes non-negative weights p and q internally.
    // Zero-mass entries in p or q are preserved with zero coupling mass.
    // Returns {cost, converged, iterations, plan}; on invalid input returns
    // {0.0, false, 0, {}}.
    static SinkhornResult sinkhorn_ot(const std::vector<double>& p,
                                      const std::vector<double>& q,
                                      const std::vector<std::vector<double>>& cost_matrix,
                                      double reg_eps = 0.1,
                                      size_t max_iters = 500,
                                      double tol = 1e-6);

    // Deterministic seeded Sliced-Wasserstein-1 distance (arXiv:2410.21712):
    //   SW_1(mu, nu) ~= (1 / L) * sum_{l=1}^L W_1(theta_l# mu, theta_l# nu)
    // Uses portable splitmix64 + Box-Muller sampling onto S^{d-1} so results
    // match across MSVC, GCC, and Clang. For d == 1, computes exact 1D W_1.
    // Returns 0.0 on empty inputs, zero projections, or dimension mismatches.
    static double sliced_wasserstein_1d(const std::vector<std::vector<double>>& points_a,
                                        const std::vector<std::vector<double>>& points_b,
                                        size_t num_projections = 64,
                                        uint64_t seed = 42);

    // Temporal drift regime classifier following AnoShift (arXiv:2206.15476):
    //   score < near_thresh                  -> IID
    //   near_thresh <= score < far_thresh    -> NEAR
    //   score >= far_thresh (or non-finite)  -> FAR
    // If near_thresh > far_thresh, far_thresh is clamped up to near_thresh.
    static AnoShiftRegime anoshift_regime(double distance_score,
                                          double near_thresh,
                                          double far_thresh);

    // Canonical string name for AnoShiftRegime ("IID", "NEAR", or "FAR").
    static const char* anoshift_regime_name(AnoShiftRegime regime);

    // Checks whether a baseline model should be considered stale due to either
    // elapsed age exceeding max_baseline_age_sec or reaching the FAR regime.
    static bool is_baseline_stale(double baseline_age_sec,
                                  double max_baseline_age_sec,
                                  AnoShiftRegime regime = AnoShiftRegime::IID);

    // Combines regime classification and baseline-age staleness checking.
    // Epistemic discipline: emits "OBSERVATION" (IID, fresh), "ANOMALY"
    // (NEAR, fresh), or "INCONCLUSIVE" (FAR or age-stale -> re-baseline).
    static AnoShiftReport evaluate_anoshift(double distance_score,
                                            double near_thresh,
                                            double far_thresh,
                                            double baseline_age_sec,
                                            double max_baseline_age_sec);

    // KL divergence D_KL(P || Q_Zipf) (in bits, log2) over ASCII alphanumeric
    // characters [a-z0-9] (case-insensitive) against an English/DNS Zipf
    // rank-frequency prior w_r = 1 / r (arXiv:1004.4358).
    // Returns 0.0 if text contains no ASCII alphanumeric characters.
    static double zipf_kl_divergence(const std::string& text);
};

} // namespace whitedns::core

#endif // WHITEDNS_CORE_TRANSPORT_METRICS_H
