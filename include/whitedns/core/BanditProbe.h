#ifndef WHITEDNS_CORE_BANDIT_PROBE_H
#define WHITEDNS_CORE_BANDIT_PROBE_H

#include <cstddef>
#include <cstdint>
#include <deque>
#include <limits>
#include <random>
#include <utility>
#include <vector>

namespace whitedns::core {

// Exact multi-armed bandit algorithms for WhiteDNS active probe scheduling
// under query budgets, non-stationary attack shifts, and contextual features.
// Zero external dependencies, portable C++17 (MSVC / GCC / Clang clean).
//
// Grounded in docs/labs/control-math.md (arXiv:1111.1797, 1209.3353,
// 1305.2545, 1505.00146, 1811.11881, 2408.15535, 2401.07081).
// Does not duplicate UcbProbeScheduler in FabricMath.h.

// ---------------------------------------------------------------------------
// 1. Beta-Bernoulli Thompson Sampling (Agrawal & Goyal, arXiv:1111.1797)
// ---------------------------------------------------------------------------
// Maintains conjugate Beta(alpha_i, beta_i) posteriors and draws exact Beta
// samples via independent Gamma(alpha_i, 1) / (Gamma(alpha_i, 1) + Gamma(beta_i, 1))
// using a deterministic seeded std::mt19937_64 generator.
class ThompsonBernoulli {
public:
    explicit ThompsonBernoulli(size_t arms,
                               uint64_t seed = 0x5EED1234ULL,
                               double prior_alpha = 1.0,
                               double prior_beta = 1.0);

    size_t select_arm();
    double sample_arm(size_t arm);

    void update(size_t arm, bool reward);
    void update_fractional(size_t arm, double reward); // clamps reward to [0, 1]

    void reset(uint64_t seed);
    void reseed(uint64_t seed);

    size_t arms() const { return alpha_.size(); }
    size_t total_pulls() const { return total_pulls_; }
    size_t pulls(size_t arm) const;
    double alpha(size_t arm) const;
    double beta(size_t arm) const;
    double posterior_mean(size_t arm) const;
    double posterior_variance(size_t arm) const;

private:
    double prior_alpha_ = 1.0;
    double prior_beta_ = 1.0;
    size_t total_pulls_ = 0;
    std::vector<double> alpha_;
    std::vector<double> beta_;
    std::vector<size_t> counts_;
    std::mt19937_64 rng_;

    double draw_beta(double a, double b);
};

// ---------------------------------------------------------------------------
// 2. Exact Bernoulli KL-UCB Scheduler
// ---------------------------------------------------------------------------
// Selects argmax_i sup { q in [mu_hat_i, 1] : n_i * d_KL(mu_hat_i, q) <= ln(t) + c * ln(ln(t)) }
// solved via bisection over [mu_hat_i, 1].
class KlUcbScheduler {
public:
    explicit KlUcbScheduler(size_t arms, double c = 0.0, size_t bisection_iters = 64);

    size_t select_arm() const;
    void update(size_t arm, double reward); // clamps reward to [0, 1]
    double ucb_index(size_t arm) const;

    void reset();

    size_t arms() const { return counts_.size(); }
    size_t total_pulls() const { return total_pulls_; }
    size_t pulls(size_t arm) const;
    double mean_reward(size_t arm) const;

    // Exact Bernoulli KL divergence d_KL(p || q) for p, q in [0, 1].
    static double bernoulli_kl(double p, double q);

private:
    double c_ = 0.0;
    size_t bisection_iters_ = 64;
    size_t total_pulls_ = 0;
    std::vector<size_t> counts_;
    std::vector<double> sums_;

    double rhs_threshold() const;
};

// ---------------------------------------------------------------------------
// 3. Budgeted Reward-per-Cost Bandit (BwK, arXiv:1305.2545 / 1505.00146)
// ---------------------------------------------------------------------------
// Knapsack-aware scheduler maximizing reward per unit query cost under a hard
// remaining budget B. Uses an optimistic ratio score:
//   UCB_r(i) / LCB_c(i)
// where
//   UCB_r(i) = mean_r(i) + c * sqrt(ln(t) / n_i)
//   LCB_c(i) = max(min_cost_eps, mean_c(i) / (1 + c * sqrt(ln(t) / n_i)))
// The scale-invariant LCB_c preserves cost ordering across arbitrary units
// (queries, RTT ms, DNSSEC chain length) while converging to mean_c(i).
class BudgetedBandit {
public:
    static constexpr size_t kNoArm = std::numeric_limits<size_t>::max();

    BudgetedBandit(size_t arms,
                   double total_budget,
                   double explore_c = 1.0,
                   double min_cost_eps = 1e-6);

    // Returns kNoArm if budget is exhausted or no feasible arm fits remaining budget.
    size_t select_arm() const;
    void update(size_t arm, double reward, double cost);

    void reset(double new_budget);

    bool has_budget() const { return budget_remaining_ > 0.0; }
    bool can_afford(size_t arm) const;

    size_t arms() const { return counts_.size(); }
    size_t total_pulls() const { return total_pulls_; }
    size_t pulls(size_t arm) const;
    double total_budget() const { return budget_total_; }
    double remaining_budget() const { return budget_remaining_; }
    double total_reward() const { return total_reward_; }
    double total_cost() const { return total_cost_; }
    double mean_reward(size_t arm) const;
    double mean_cost(size_t arm) const;
    double reward_ucb(size_t arm) const;
    double cost_lcb(size_t arm) const;
    double ratio_score(size_t arm) const;

private:
    double budget_total_ = 0.0;
    double budget_remaining_ = 0.0;
    double explore_c_ = 1.0;
    double min_cost_eps_ = 1e-6;
    double total_reward_ = 0.0;
    double total_cost_ = 0.0;
    size_t total_pulls_ = 0;
    std::vector<size_t> counts_;
    std::vector<double> reward_sums_;
    std::vector<double> cost_sums_;
};

// ---------------------------------------------------------------------------
// 4. Non-Stationary Sliding-Window UCB (SW-UCB)
// ---------------------------------------------------------------------------
// Computes UCB indices strictly over the most recent W observations so the
// scheduler rapidly adapts when an attack shifts across resolver vantages.
class SlidingWindowUcb {
public:
    SlidingWindowUcb(size_t arms,
                     size_t window_size,
                     double explore_c = 1.4142135623730951);

    size_t select_arm() const;
    void update(size_t arm, double reward);
    double ucb_score(size_t arm) const;

    void reset();

    size_t arms() const { return counts_.size(); }
    size_t window_size() const { return window_size_; }
    size_t current_window_len() const { return history_.size(); }
    size_t total_pulls() const { return total_pulls_; }
    size_t window_pulls(size_t arm) const;
    double mean_reward(size_t arm) const;

private:
    size_t window_size_ = 1;
    double explore_c_ = 1.4142135623730951;
    size_t total_pulls_ = 0;
    size_t updates_since_recompute_ = 0;
    std::deque<std::pair<size_t, double>> history_;
    std::vector<size_t> counts_;
    std::vector<double> sums_;

    void recompute_aggregates();
};

// ---------------------------------------------------------------------------
// 5. Disjoint Contextual LinUCB with Gauss-Jordan Ridge Inversion
// ---------------------------------------------------------------------------
// Models per-arm expected reward linearly in context x in R^d:
//   A_i = lambda * I_d + sum(x x^T),   b_i = sum(r x)
//   theta_i = A_i^{-1} b_i
//   score_i(x) = theta_i^T x + alpha * sqrt(x^T A_i^{-1} x)
// Matrix inversion uses exact Gauss-Jordan elimination with partial pivoting.
class LinUcb {
public:
    LinUcb(size_t arms, size_t dim, double alpha = 1.0, double ridge_lambda = 1.0);

    size_t select_arm(const std::vector<double>& context) const;
    double ucb_score(size_t arm, const std::vector<double>& context) const;
    void update(size_t arm, const std::vector<double>& context, double reward);

    void reset();

    size_t arms() const { return a_.size(); }
    size_t dim() const { return dim_; }
    size_t total_pulls() const { return total_pulls_; }
    size_t pulls(size_t arm) const;
    std::vector<double> theta(size_t arm) const;
    std::vector<double> a_matrix(size_t arm) const;
    std::vector<double> a_inverse(size_t arm) const;

    // Exact Gauss-Jordan inversion with partial pivoting for row-major d x d matrix.
    // Returns false if matrix is singular or dimensions mismatch.
    static bool invert_matrix(const std::vector<double>& mat,
                              size_t d,
                              std::vector<double>& inv_out);

private:
    size_t dim_ = 0;
    double alpha_ = 1.0;
    double ridge_lambda_ = 1.0;
    size_t total_pulls_ = 0;
    std::vector<size_t> counts_;
    std::vector<std::vector<double>> a_;
    std::vector<std::vector<double>> a_inv_;
    std::vector<std::vector<double>> b_;
    std::vector<std::vector<double>> theta_;

    void refresh_arm_solution(size_t arm);
};

} // namespace whitedns::core

#endif // WHITEDNS_CORE_BANDIT_PROBE_H
