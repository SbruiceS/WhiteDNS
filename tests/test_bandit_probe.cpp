#include "whitedns/core/BanditProbe.h"

#include <cassert>
#include <cmath>
#include <iostream>
#include <random>
#include <vector>

using namespace whitedns::core;

namespace {

bool approx(double a, double b, double tol = 1e-6) {
    return std::abs(a - b) <= tol;
}

void test_thompson_bernoulli_exactness_and_determinism() {
    // 1. Exact Beta moments and sample distribution check
    ThompsonBernoulli ts(3, 42ULL, 1.0, 1.0);
    assert(ts.arms() == 3);
    assert(approx(ts.posterior_mean(0), 0.5));
    assert(approx(ts.posterior_variance(0), 1.0 / 12.0));

    // Update arm 1 with 9 successes and 1 failure -> Beta(10, 2)
    for (int i = 0; i < 9; ++i) ts.update(1, true);
    ts.update(1, false);
    assert(approx(ts.alpha(1), 10.0));
    assert(approx(ts.beta(1), 2.0));
    assert(approx(ts.posterior_mean(1), 10.0 / 12.0));
    assert(approx(ts.posterior_variance(1), (10.0 * 2.0) / (12.0 * 12.0 * 13.0)));

    // Empirical mean & variance of G1/(G1+G2) draws must match Beta(10, 2)
    constexpr int kSamples = 20000;
    double sum = 0.0;
    double sum_sq = 0.0;
    for (int i = 0; i < kSamples; ++i) {
        const double s = ts.sample_arm(1);
        assert(s >= 0.0 && s <= 1.0);
        sum += s;
        sum_sq += s * s;
    }
    const double emp_mean = sum / kSamples;
    const double emp_var = (sum_sq / kSamples) - emp_mean * emp_mean;
    assert(std::abs(emp_mean - ts.posterior_mean(1)) < 0.01);
    assert(std::abs(emp_var - ts.posterior_variance(1)) < 0.005);

    // 2. Determinism under identical seed
    ThompsonBernoulli a(4, 12345ULL);
    ThompsonBernoulli b(4, 12345ULL);
    for (int t = 0; t < 200; ++t) {
        const size_t arm_a = a.select_arm();
        const size_t arm_b = b.select_arm();
        assert(arm_a == arm_b);
        const bool r = (arm_a == 2) ? (t % 3 != 0) : (t % 10 == 0);
        a.update(arm_a, r);
        b.update(arm_b, r);
    }

    // 3. Convergence to best arm
    ThompsonBernoulli sim(3, 999ULL);
    std::mt19937_64 env(2026ULL);
    const std::vector<double> probs = {0.10, 0.25, 0.80};
    for (int t = 0; t < 1000; ++t) {
        const size_t arm = sim.select_arm();
        std::bernoulli_distribution d(probs[arm]);
        sim.update(arm, d(env));
    }
    assert(sim.pulls(2) > 750);
    assert(sim.posterior_mean(2) > 0.72 && sim.posterior_mean(2) < 0.88);
    assert(sim.total_pulls() == 1000);

    // 4. Reset restores prior & fractional update clamps to [0, 1]
    sim.reset(1ULL);
    assert(sim.total_pulls() == 0);
    assert(approx(sim.alpha(2), 1.0));
    assert(approx(sim.beta(2), 1.0));
    sim.update_fractional(0, 1.5);
    assert(approx(sim.alpha(0), 2.0) && approx(sim.beta(0), 1.0));
    sim.update_fractional(0, -0.5);
    assert(approx(sim.alpha(0), 2.0) && approx(sim.beta(0), 2.0));

    std::cout << "[PASS] ThompsonBernoulli\n";
}

void test_kl_ucb_exactness_and_regret() {
    // 1. Direct Bernoulli KL divergence checks
    assert(approx(KlUcbScheduler::bernoulli_kl(0.0, 0.0), 0.0));
    assert(approx(KlUcbScheduler::bernoulli_kl(1.0, 1.0), 0.0));
    assert(approx(KlUcbScheduler::bernoulli_kl(0.4, 0.4), 0.0));
    assert(approx(KlUcbScheduler::bernoulli_kl(0.0, 0.5), std::log(2.0), 1e-12));
    assert(approx(KlUcbScheduler::bernoulli_kl(1.0, 0.5), std::log(2.0), 1e-12));
    assert(std::isinf(KlUcbScheduler::bernoulli_kl(0.3, 0.0)));
    assert(std::isinf(KlUcbScheduler::bernoulli_kl(0.3, 1.0)));

    // 2. Exact bisection optimality: n_i * d_KL(mu_i, q*) == ln(t) + c * ln(ln(t))
    KlUcbScheduler kl(3, 3.0, 80);
    // Pull each arm once first
    assert(kl.select_arm() == 0);
    kl.update(0, 0.0);
    assert(kl.select_arm() == 1);
    kl.update(1, 1.0);
    assert(kl.select_arm() == 2);
    kl.update(2, 0.0);

    // Add more pulls so t >= 20 and ln(ln(t)) > 0
    for (int i = 0; i < 10; ++i) kl.update(0, 0.0);
    for (int i = 0; i < 9; ++i) kl.update(2, (i % 2 == 0) ? 1.0 : 0.0); // total: 5 ones, 5 zeros -> mu = 0.5
    assert(kl.total_pulls() == 22);
    assert(approx(kl.mean_reward(2), 0.5, 1e-12));

    const double expected_rhs =
        std::log(static_cast<double>(kl.total_pulls())) +
        3.0 * std::log(std::log(static_cast<double>(kl.total_pulls())));

    // Arm 2 has mu = 0.5, n = 10 -> interior supremum q* in (0.5, 1)
    const double q2 = kl.ucb_index(2);
    assert(q2 > 0.5 && q2 < 1.0);
    const double lhs2 = static_cast<double>(kl.pulls(2)) * KlUcbScheduler::bernoulli_kl(0.5, q2);
    assert(lhs2 <= expected_rhs + 1e-12);
    assert(std::abs(lhs2 - expected_rhs) < 1e-10);

    // Arm 0 has mu = 0.0, n = 11 -> closed-form q* = 1 - exp(-rhs / n)
    const double q0 = kl.ucb_index(0);
    const double q0_exact = 1.0 - std::exp(-expected_rhs / static_cast<double>(kl.pulls(0)));
    assert(approx(q0, q0_exact, 1e-10));

    // Arm 1 has mu = 1.0 -> q* = 1.0
    assert(approx(kl.ucb_index(1), 1.0, 1e-12));

    // 3. Bandit convergence over 1500 rounds (best arm = 2 with p = 0.85)
    KlUcbScheduler sim(4, 0.0);
    std::mt19937_64 env(777ULL);
    const std::vector<double> probs = {0.10, 0.30, 0.85, 0.45};
    for (int t = 0; t < 1500; ++t) {
        const size_t arm = sim.select_arm();
        std::bernoulli_distribution d(probs[arm]);
        sim.update(arm, d(env));
    }
    assert(sim.pulls(2) > 1200);
    assert(sim.mean_reward(2) > 0.80 && sim.mean_reward(2) < 0.90);

    std::cout << "[PASS] KlUcbScheduler\n";
}

void test_budgeted_bandit_knapsack() {
    // Arm 0: modest reward 0.70, low cost 1.0   -> ratio 0.70 (best!)
    // Arm 1: high reward   0.95, high cost 5.0  -> ratio 0.19
    // Arm 2: low reward    0.20, low cost 1.0   -> ratio 0.20
    const std::vector<double> rewards = {0.70, 0.95, 0.20};
    const std::vector<double> costs = {1.0, 5.0, 1.0};

    BudgetedBandit bb(3, 200.0, 0.5);
    assert(bb.has_budget());

    // First 3 pulls explore each arm once
    for (size_t expected = 0; expected < 3; ++expected) {
        const size_t arm = bb.select_arm();
        assert(arm == expected);
        bb.update(arm, rewards[arm], costs[arm]);
    }

    // Run until budget exhausted
    int guard = 0;
    while (guard < 1000) {
        const size_t arm = bb.select_arm();
        if (arm == BudgetedBandit::kNoArm) break;
        assert(arm < 3);
        bb.update(arm, rewards[arm], costs[arm]);
        ++guard;
    }

    assert(!bb.has_budget() || bb.select_arm() == BudgetedBandit::kNoArm);
    assert(bb.total_cost() <= 200.0 + 1e-9);
    // Must heavily favor arm 0 (ratio 0.70) over arm 1 (ratio 0.19) despite lower raw reward
    assert(bb.pulls(0) > 130);
    assert(bb.pulls(1) < 10);
    // Cost-aware total reward should crush naive highest-reward arm 1 (200/5 * 0.95 = 38)
    assert(bb.total_reward() > 105.0);

    // Feasibility check when remaining budget < cheapest arm cost
    bb.reset(2.0);
    bb.update(0, 1.0, 1.5);
    bb.update(1, 1.0, 1.5);
    // Remaining budget is 0.0 -> kNoArm
    assert(bb.select_arm() == BudgetedBandit::kNoArm);

    // Test partial-budget feasibility (remaining 1.5, arm 0 costs 1.0, arm 1 costs 3.0)
    BudgetedBandit bb2(2, 5.5, 0.2);
    bb2.update(0, 0.5, 1.0); // rem 4.5
    bb2.update(1, 2.0, 3.0); // rem 1.5
    assert(bb2.can_afford(0));
    assert(!bb2.can_afford(1));
    assert(bb2.select_arm() == 0);

    std::cout << "[PASS] BudgetedBandit\n";
}

void test_sliding_window_ucb_adaptation() {
    SlidingWindowUcb sw(3, 60, 0.5);
    assert(sw.window_size() == 60);

    // Phase 1: attack is on vantage 0 (reward 0.95 vs 0.05)
    for (int t = 0; t < 200; ++t) {
        const size_t arm = sw.select_arm();
        const double r = (arm == 0) ? 0.95 : 0.05;
        sw.update(arm, r);
    }
    assert(sw.window_pulls(0) > 35);
    assert(sw.current_window_len() == 60);
    assert(approx(sw.mean_reward(0), 0.95, 1e-6));

    // Phase 2: attack abruptly shifts to vantage 2 (reward 0.95 vs 0.05)
    int phase2_arm2 = 0;
    for (int t = 0; t < 200; ++t) {
        const size_t arm = sw.select_arm();
        const double r = (arm == 2) ? 0.95 : 0.05;
        sw.update(arm, r);
        if (t >= 80 && arm == 2) ++phase2_arm2;
    }
    // After the window rolls over, SW-UCB must have adapted almost entirely to vantage 2
    assert(phase2_arm2 > 95);
    assert(sw.window_pulls(2) > 40);
    assert(sw.mean_reward(2) > 0.90);
    assert(sw.total_pulls() == 400);

    // Aged-out arm has window_pulls == 0 and infinite UCB score so it gets re-probed
    SlidingWindowUcb age_test(2, 10, 1.0);
    age_test.update(0, 0.9);
    for (int t = 0; t < 10; ++t) age_test.update(1, 0.9);
    assert(age_test.window_pulls(0) == 0);
    assert(std::isinf(age_test.ucb_score(0)));
    assert(age_test.select_arm() == 0);

    std::cout << "[PASS] SlidingWindowUcb\n";
}

void test_lin_ucb_gauss_jordan_and_contexts() {
    // 1. Direct Gauss-Jordan inversion accuracy: A * A^{-1} = I_3
    const std::vector<double> mat = {
        4.0, 1.0, 2.0,
        1.0, 5.0, 0.5,
        2.0, 0.5, 6.0
    };
    std::vector<double> inv;
    const bool inv_ok = LinUcb::invert_matrix(mat, 3, inv);
    (void)inv_ok;
    assert(inv_ok);
    for (size_t r = 0; r < 3; ++r) {
        for (size_t c = 0; c < 3; ++c) {
            double dot = 0.0;
            for (size_t k = 0; k < 3; ++k) {
                dot += mat[r * 3 + k] * inv[k * 3 + c];
            }
            assert(approx(dot, (r == c) ? 1.0 : 0.0, 1e-12));
        }
    }

    // Singular matrix must fail gracefully
    const std::vector<double> singular = {
        1.0, 2.0,
        2.0, 4.0
    };
    const bool sing_ok = LinUcb::invert_matrix(singular, 2, inv);
    (void)sing_ok;
    assert(!sing_ok);

    // Non-square mismatch must fail gracefully
    const bool ns_ok = LinUcb::invert_matrix({1.0, 2.0, 3.0}, 2, inv);
    (void)ns_ok;
    assert(!ns_ok);

    // 2. Contextual linear bandit learning disjoint arm weights in R^3
    // True weights:
    //   arm 0: [1.0, 0.0, 0.2]
    //   arm 1: [0.0, 1.0, 0.2]
    //   arm 2: [0.2, 0.2, 1.0]
    const std::vector<std::vector<double>> true_theta = {
        {1.0, 0.0, 0.2},
        {0.0, 1.0, 0.2},
        {0.2, 0.2, 1.0}
    };

    LinUcb bandit(3, 3, 0.5, 1.0);
    std::mt19937_64 rng(314159ULL);
    std::uniform_real_distribution<double> u(0.0, 1.0);
    std::normal_distribution<double> noise(0.0, 0.05);

    auto dot3 = [](const std::vector<double>& a, const std::vector<double>& b) {
        return a[0] * b[0] + a[1] * b[1] + a[2] * b[2];
    };

    int eval_correct = 0;
    constexpr int kRounds = 600;
    for (int t = 0; t < kRounds; ++t) {
        // Sample strongly peaked context vectors across all 3 regimes
        const size_t regime = static_cast<size_t>(t % 3);
        std::vector<double> x = {0.1 * u(rng), 0.1 * u(rng), 0.1 * u(rng)};
        x[regime] = 1.0;

        const size_t chosen = bandit.select_arm(x);
        const double reward = dot3(true_theta[chosen], x) + noise(rng);
        bandit.update(chosen, x, reward);

        if (t >= 300 && chosen == regime) {
            ++eval_correct;
        }
    }

    assert(eval_correct >= 290); // >= 96.7% accuracy in second half

    // Verify diagonal component (strongly observed in each arm's winning regime)
    // and verify stored A_i * A_i^{-1} == I_3
    for (size_t i = 0; i < 3; ++i) {
        const auto th = bandit.theta(i);
        assert(th.size() == 3);
        assert(std::abs(th[i] - true_theta[i][i]) < 0.05);
        const auto A = bandit.a_matrix(i);
        const auto Ainv = bandit.a_inverse(i);
        for (size_t r = 0; r < 3; ++r) {
            for (size_t c = 0; c < 3; ++c) {
                double prod = 0.0;
                for (size_t k = 0; k < 3; ++k) {
                    prod += A[r * 3 + k] * Ainv[k * 3 + c];
                }
                assert(approx(prod, (r == c) ? 1.0 : 0.0, 1e-10));
            }
        }
    }

    // 3. Isotropic context ridge recovery check: all coordinates converge tightly
    LinUcb reg(1, 3, 0.0, 0.1);
    std::uniform_real_distribution<double> iso(-1.0, 1.0);
    const std::vector<double> w_true = {1.5, -0.8, 0.6};
    for (int t = 0; t < 400; ++t) {
        const std::vector<double> x = {iso(rng), iso(rng), iso(rng)};
        reg.update(0, x, dot3(w_true, x) + 0.2 * noise(rng));
    }
    const auto w_hat = reg.theta(0);
    for (size_t d = 0; d < 3; ++d) {
        assert(std::abs(w_hat[d] - w_true[d]) < 0.03);
    }

    // Out-of-range / wrong-dim calls are safely ignored
    const size_t pulls_before = bandit.total_pulls();
    bandit.update(99, {1.0, 0.0, 0.0}, 1.0);
    bandit.update(0, {1.0, 0.0}, 1.0);
    assert(bandit.total_pulls() == pulls_before);

    std::cout << "[PASS] LinUcb\n";
}

} // namespace

int main() {
    test_thompson_bernoulli_exactness_and_determinism();
    test_kl_ucb_exactness_and_regret();
    test_budgeted_bandit_knapsack();
    test_sliding_window_ucb_adaptation();
    test_lin_ucb_gauss_jordan_and_contexts();
    std::cout << "ALL BANDIT PROBE TESTS PASSED\n";
    return 0;
}
