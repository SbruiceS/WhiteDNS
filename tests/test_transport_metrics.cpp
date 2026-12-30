#include "whitedns/core/TransportMetrics.h"

#include <cassert>
#include <cmath>
#include <iostream>
#include <limits>
#include <string>
#include <vector>

using whitedns::core::AnoShiftRegime;
using whitedns::core::TransportMetrics;

namespace {

bool approx(double a, double b, double tol = 1e-6) {
    return std::abs(a - b) <= tol;
}

void test_wasserstein_2_1d() {
    // Empty edge cases
    assert(TransportMetrics::wasserstein_2_1d({}, {1.0, 2.0}) == 0.0);
    assert(TransportMetrics::wasserstein_2_1d({1.0, 2.0}, {}) == 0.0);
    assert(TransportMetrics::wasserstein_2_1d({}, {}) == 0.0);

    // Identity and symmetry
    const std::vector<double> a = {10.0, 2.0, 6.0, 4.0};
    const std::vector<double> b = {13.0, 5.0, 9.0, 7.0}; // shifted by +3
    assert(approx(TransportMetrics::wasserstein_2_1d(a, a), 0.0));
    assert(approx(TransportMetrics::wasserstein_2_1d(a, b), 3.0));
    assert(approx(TransportMetrics::wasserstein_2_1d(b, a), 3.0));

    // Translation invariance (even with large offset)
    std::vector<double> a_shift;
    std::vector<double> b_shift;
    for (double x : a) a_shift.push_back(x + 1e6);
    for (double x : b) b_shift.push_back(x + 1e6);
    assert(approx(TransportMetrics::wasserstein_2_1d(a_shift, b_shift),
                  TransportMetrics::wasserstein_2_1d(a, b), 1e-5));

    // Unequal sample sizes: a = {0}, b = {0, 2}
    // F^{-1}(u) = 0 on [0, 1]; G^{-1}(u) = 0 on [0, 0.5], 2 on [0.5, 1]
    // W_2^2 = 0.5 * 0^2 + 0.5 * 2^2 = 2 -> W_2 = sqrt(2)
    const double w2_unequal = TransportMetrics::wasserstein_2_1d({0.0}, {0.0, 2.0});
    assert(approx(w2_unequal, std::sqrt(2.0), 1e-12));
    assert(approx(TransportMetrics::wasserstein_2_1d({0.0, 2.0}, {0.0}), w2_unequal, 1e-12));

    // Unequal coprime sizes: n = 2 ({0, 10}), m = 3 ({0, 3, 6})
    // Intervals: [0,1/3]: (0-0)^2=0; [1/3,1/2]: (0-3)^2=9;
    //            [1/2,2/3]: (10-3)^2=49; [2/3,1]: (10-6)^2=16
    const double expected_sq = (1.0 / 6.0) * 9.0 + (1.0 / 6.0) * 49.0 + (1.0 / 3.0) * 16.0;
    const double w2_23 = TransportMetrics::wasserstein_2_1d({10.0, 0.0}, {6.0, 0.0, 3.0});
    assert(approx(w2_23, std::sqrt(expected_sq), 1e-12));

    // Triangle inequality
    const std::vector<double> c = {1.0, 2.0, 20.0};
    const double wab = TransportMetrics::wasserstein_2_1d(a, b);
    const double wbc = TransportMetrics::wasserstein_2_1d(b, c);
    const double wac = TransportMetrics::wasserstein_2_1d(a, c);
    assert(wac <= wab + wbc + 1e-9);

    // W_2 >= W_1 by Jensen / Cauchy-Schwarz
    const double w1_unequal = TransportMetrics::sliced_wasserstein_1d({{0.0}}, {{0.0}, {2.0}});
    assert(approx(w1_unequal, 1.0, 1e-12));
    assert(w2_unequal >= w1_unequal - 1e-12);

    std::cout << "[PASS] wasserstein_2_1d\n";
}

void test_sinkhorn_ot() {
    // Invalid input guards
    assert(!TransportMetrics::sinkhorn_ot({}, {1.0}, {}, 0.1).converged);
    assert(!TransportMetrics::sinkhorn_ot({1.0}, {1.0}, {{0.0}}, 0.0).converged);
    assert(!TransportMetrics::sinkhorn_ot({-1.0, 2.0}, {1.0, 1.0}, {{0.0, 1.0}, {1.0, 0.0}}, 0.1).converged);
    assert(!TransportMetrics::sinkhorn_ot({0.0, 0.0}, {1.0, 1.0}, {{0.0, 1.0}, {1.0, 0.0}}, 0.1).converged);
    assert(!TransportMetrics::sinkhorn_ot({1.0, 1.0}, {1.0, 1.0}, {{0.0}}, 0.1).converged);

    // 3x3 transport problem with exact marginal verification
    const std::vector<double> p = {0.2, 0.5, 0.3};
    const std::vector<double> q = {0.4, 0.1, 0.5};
    const std::vector<std::vector<double>> C = {
        {0.0, 1.0, 2.0},
        {1.0, 0.0, 1.0},
        {2.0, 1.0, 0.0}
    };

    const auto r1 = TransportMetrics::sinkhorn_ot(p, q, C, 0.1, 500, 1e-9);
    assert(r1.converged);
    assert(r1.iterations > 0 && r1.iterations <= 500);
    assert(r1.plan.size() == 3 && r1.plan[0].size() == 3);
    assert(std::isfinite(r1.cost) && r1.cost > 0.0);

    // Check non-negativity and exact row/col marginals
    double total_mass = 0.0;
    for (size_t i = 0; i < 3; ++i) {
        double rsum = 0.0;
        for (size_t j = 0; j < 3; ++j) {
            assert(r1.plan[i][j] >= 0.0);
            rsum += r1.plan[i][j];
            total_mass += r1.plan[i][j];
        }
        assert(approx(rsum, p[i], 1e-8));
    }
    for (size_t j = 0; j < 3; ++j) {
        double csum = 0.0;
        for (size_t i = 0; i < 3; ++i) {
            csum += r1.plan[i][j];
        }
        assert(approx(csum, q[j], 1e-8));
    }
    assert(approx(total_mass, 1.0, 1e-8));

    // Symmetry: swapping (p, q) and transposing C preserves OT cost
    const auto r2 = TransportMetrics::sinkhorn_ot(q, p, C, 0.1, 500, 1e-9);
    assert(r2.converged);
    assert(approx(r1.cost, r2.cost, 1e-7));

    // Identical distributions with small eps concentrate on diagonal -> cost ~ 0
    // (Note: with C_offdiag=1 and eps=0.05, Birkhoff contraction slows below exp(-20) ~ 2.06e-9,
    //  so tol=1e-8 verifies ultra-tight convergence without stalling on the decoupled regime.)
    const auto r_id = TransportMetrics::sinkhorn_ot(p, p, C, 0.05, 500, 1e-8);
    assert(r_id.converged);
    assert(r_id.cost < 1e-4);

    // Unnormalized weights are normalized cleanly
    const auto r_unnorm = TransportMetrics::sinkhorn_ot({2.0, 5.0, 3.0}, {4.0, 1.0, 5.0}, C, 0.1, 500, 1e-9);
    assert(r_unnorm.converged);
    assert(approx(r_unnorm.cost, r1.cost, 1e-8));

    // Zero-mass entry handling (row 0 and col 1 must remain strictly 0.0)
    const std::vector<double> pz = {0.0, 0.5, 0.5};
    const std::vector<double> qz = {0.5, 0.0, 0.5};
    const auto r_zero = TransportMetrics::sinkhorn_ot(pz, qz, C, 0.5, 500, 1e-9);
    assert(r_zero.converged);
    for (size_t j = 0; j < 3; ++j) assert(r_zero.plan[0][j] == 0.0);
    for (size_t i = 0; i < 3; ++i) assert(r_zero.plan[i][1] == 0.0);
    for (size_t i = 0; i < 3; ++i) {
        double rsum = 0.0;
        for (size_t j = 0; j < 3; ++j) rsum += r_zero.plan[i][j];
        assert(approx(rsum, pz[i], 1e-8));
    }
    for (size_t j = 0; j < 3; ++j) {
        double csum = 0.0;
        for (size_t i = 0; i < 3; ++i) csum += r_zero.plan[i][j];
        assert(approx(csum, qz[j], 1e-8));
    }
    assert(r_zero.cost > 0.5 && r_zero.cost < 0.7);

    // Log-domain stability under large constant cost offset (naive exp(-C/eps) -> 0/0 NaN)
    const std::vector<std::vector<double>> C_offset = {
        {1000.0, 1001.0},
        {1001.0, 1000.0}
    };
    const auto r_offset = TransportMetrics::sinkhorn_ot({0.3, 0.7}, {0.8, 0.2}, C_offset, 0.2, 500, 1e-9);
    assert(std::isfinite(r_offset.cost));
    assert(r_offset.converged);
    assert(approx(r_offset.cost, 1000.5, 1e-3));

    // Exact 2x2 transport cost on large scale (moving 0.5 mass across distance 100 = 50.0)
    const std::vector<std::vector<double>> C_large = {
        {0.0, 100.0},
        {100.0, 0.0}
    };
    const auto r_stab = TransportMetrics::sinkhorn_ot({0.3, 0.7}, {0.8, 0.2}, C_large, 5.0, 500, 1e-9);
    assert(std::isfinite(r_stab.cost));
    assert(r_stab.converged);
    assert(approx(r_stab.cost, 50.0, 1e-5));

    // Extreme under-regularized scale stays finite (no NaN/Inf) and honestly reports non-convergence
    const auto r_extreme = TransportMetrics::sinkhorn_ot({0.3, 0.7}, {0.8, 0.2}, C_large, 0.01, 50, 1e-9);
    assert(std::isfinite(r_extreme.cost));
    assert(!r_extreme.converged);

    std::cout << "[PASS] sinkhorn_ot\n";
}

void test_sliced_wasserstein_1d() {
    // Edge guards
    assert(TransportMetrics::sliced_wasserstein_1d({}, {{1.0, 2.0}}) == 0.0);
    assert(TransportMetrics::sliced_wasserstein_1d({{1.0, 2.0}}, {{1.0}}) == 0.0);
    assert(TransportMetrics::sliced_wasserstein_1d({{1.0, 2.0}}, {{1.0, 2.0}}, 0) == 0.0);

    // Multivariate DNS telemetry tuples: (RTT_ms, TTL, payload_bytes)
    const std::vector<std::vector<double>> base = {
        {2.0, 64.0, 72.0},
        {2.5, 64.0, 80.0},
        {3.0, 64.0, 76.0},
        {2.2, 64.0, 84.0}
    };
    const std::vector<std::vector<double>> near_drift = {
        {5.0, 64.0, 88.0},
        {5.5, 64.0, 96.0},
        {6.0, 64.0, 92.0},
        {5.2, 64.0, 100.0}
    };
    const std::vector<std::vector<double>> far_drift = {
        {45.0, 255.0, 512.0},
        {48.0, 255.0, 480.0},
        {42.0, 255.0, 500.0},
        {47.0, 255.0, 520.0}
    };

    // Identity = 0
    assert(approx(TransportMetrics::sliced_wasserstein_1d(base, base, 64, 123), 0.0));

    // Exact symmetry and determinism
    const double sw_ab = TransportMetrics::sliced_wasserstein_1d(base, near_drift, 128, 777);
    const double sw_ba = TransportMetrics::sliced_wasserstein_1d(near_drift, base, 128, 777);
    const double sw_ab2 = TransportMetrics::sliced_wasserstein_1d(base, near_drift, 128, 777);
    assert(sw_ab > 0.0);
    assert(approx(sw_ab, sw_ba, 1e-12));
    assert(approx(sw_ab, sw_ab2, 1e-12));

    // Monotonic drift separation: near < far
    const double sw_far = TransportMetrics::sliced_wasserstein_1d(base, far_drift, 128, 777);
    assert(sw_far > sw_ab * 5.0);

    // Translation invariance
    const std::vector<double> shift = {100.0, -50.0, 250.0};
    auto shift_pts = [&](const std::vector<std::vector<double>>& pts) {
        auto out = pts;
        for (auto& pt : out) {
            for (size_t d = 0; d < pt.size(); ++d) pt[d] += shift[d];
        }
        return out;
    };
    assert(approx(TransportMetrics::sliced_wasserstein_1d(shift_pts(base), shift_pts(near_drift), 128, 777),
                  sw_ab, 1e-9));

    // Analytical 3D expectation for pure translation t: E[|<theta, t>|] = ||t||_2 / 2
    const std::vector<std::vector<double>> shifted_10 = shift_pts(base);
    const double t_norm = std::sqrt(100.0 * 100.0 + 50.0 * 50.0 + 250.0 * 250.0);
    const double sw_shift = TransportMetrics::sliced_wasserstein_1d(base, shifted_10, 2000, 99);
    assert(std::abs(sw_shift - 0.5 * t_norm) / (0.5 * t_norm) < 0.05);

    std::cout << "[PASS] sliced_wasserstein_1d\n";
}

void test_anoshift_regime() {
    assert(TransportMetrics::anoshift_regime(0.05, 0.2, 0.6) == AnoShiftRegime::IID);
    assert(TransportMetrics::anoshift_regime(0.20, 0.2, 0.6) == AnoShiftRegime::NEAR);
    assert(TransportMetrics::anoshift_regime(0.59, 0.2, 0.6) == AnoShiftRegime::NEAR);
    assert(TransportMetrics::anoshift_regime(0.60, 0.2, 0.6) == AnoShiftRegime::FAR);
    assert(TransportMetrics::anoshift_regime(1.50, 0.2, 0.6) == AnoShiftRegime::FAR);
    assert(TransportMetrics::anoshift_regime(std::numeric_limits<double>::quiet_NaN(), 0.2, 0.6) ==
           AnoShiftRegime::FAR);

    // Reversed thresholds clamp safely
    assert(TransportMetrics::anoshift_regime(0.5, 0.8, 0.2) == AnoShiftRegime::IID);
    assert(TransportMetrics::anoshift_regime(0.8, 0.8, 0.2) == AnoShiftRegime::FAR);

    assert(std::string(TransportMetrics::anoshift_regime_name(AnoShiftRegime::IID)) == "IID");
    assert(std::string(TransportMetrics::anoshift_regime_name(AnoShiftRegime::NEAR)) == "NEAR");
    assert(std::string(TransportMetrics::anoshift_regime_name(AnoShiftRegime::FAR)) == "FAR");

    // Baseline-age staleness checker
    assert(!TransportMetrics::is_baseline_stale(100.0, 3600.0, AnoShiftRegime::IID));
    assert(!TransportMetrics::is_baseline_stale(3600.0, 3600.0, AnoShiftRegime::NEAR));
    assert(TransportMetrics::is_baseline_stale(3601.0, 3600.0, AnoShiftRegime::IID));
    assert(TransportMetrics::is_baseline_stale(10.0, 3600.0, AnoShiftRegime::FAR));

    // Full report epistemic staging
    const auto rep_iid = TransportMetrics::evaluate_anoshift(0.05, 0.2, 0.6, 120.0, 3600.0);
    assert(rep_iid.regime == AnoShiftRegime::IID && !rep_iid.stale && rep_iid.stage == "OBSERVATION");

    const auto rep_near = TransportMetrics::evaluate_anoshift(0.35, 0.2, 0.6, 120.0, 3600.0);
    assert(rep_near.regime == AnoShiftRegime::NEAR && !rep_near.stale && rep_near.stage == "ANOMALY");

    const auto rep_aged = TransportMetrics::evaluate_anoshift(0.05, 0.2, 0.6, 7200.0, 3600.0);
    assert(rep_aged.regime == AnoShiftRegime::IID && rep_aged.stale && rep_aged.stage == "INCONCLUSIVE");

    const auto rep_far = TransportMetrics::evaluate_anoshift(0.85, 0.2, 0.6, 120.0, 3600.0);
    assert(rep_far.regime == AnoShiftRegime::FAR && rep_far.stale && rep_far.stage == "INCONCLUSIVE");

    std::cout << "[PASS] anoshift_regime\n";
}

void test_zipf_kl_divergence() {
    assert(TransportMetrics::zipf_kl_divergence("") == 0.0);
    assert(TransportMetrics::zipf_kl_divergence("---...___!!!") == 0.0);

    const std::string english =
        "the quick brown fox jumps over the lazy dog and returns normal domain "
        "names for the internal enterprise network service";
    const std::string english_upper =
        "THE QUICK BROWN FOX JUMPS OVER THE LAZY DOG AND RETURNS NORMAL DOMAIN "
        "NAMES FOR THE INTERNAL ENTERPRISE NETWORK SERVICE";
    const std::string flat_alnum =
        "abcdefghijklmnopqrstuvwxyz0123456789"
        "abcdefghijklmnopqrstuvwxyz0123456789"
        "abcdefghijklmnopqrstuvwxyz0123456789"
        "abcdefghijklmnopqrstuvwxyz0123456789";
    const std::string base32_tunnel =
        "jbswy3dpehpk3pxpnb2hi4dthixs653foj2g4ylcmrsx2";
    const std::string hex_tunnel =
        "a9f03c8e7b1d4a2f6e0c5b8d9a3e7f1c2b4d6e8a0f9c3b7e5d1a2c4f6b8e0d9a";

    const double kl_eng = TransportMetrics::zipf_kl_divergence(english);
    const double kl_eng_up = TransportMetrics::zipf_kl_divergence(english_upper);
    const double kl_flat = TransportMetrics::zipf_kl_divergence(flat_alnum);
    const double kl_b32 = TransportMetrics::zipf_kl_divergence(base32_tunnel);
    const double kl_hex = TransportMetrics::zipf_kl_divergence(hex_tunnel);

    assert(approx(kl_eng, kl_eng_up, 1e-12)); // Case-insensitive
    assert(kl_eng >= 0.0);
    assert(kl_eng < kl_flat);                 // Natural text closer to Zipf than flat uniform
    assert(kl_flat < kl_b32);                 // Base32 encoded label diverges further
    assert(kl_b32 < kl_hex);                  // Hex encoded label diverges even further

    // Single repeated rare digit should have very high KL divergence
    const double kl_rare = TransportMetrics::zipf_kl_divergence("99999999999999999999");
    assert(kl_rare > 5.0);

    std::cout << "[PASS] zipf_kl_divergence\n";
}

} // namespace

int main() {
    test_wasserstein_2_1d();
    test_sinkhorn_ot();
    test_sliced_wasserstein_1d();
    test_anoshift_regime();
    test_zipf_kl_divergence();
    std::cout << "ALL TransportMetrics TESTS PASSED\n";
    return 0;
}
