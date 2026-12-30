#include "whitedns/core/BanditProbe.h"

#include <algorithm>
#include <cmath>
#include <limits>

namespace whitedns::core {

namespace {

constexpr double kMinShape = 1e-9;
constexpr double kPivotEps = 1e-15;

} // namespace

// ---------------------------------------------------------------------------
// 1. Beta-Bernoulli Thompson Sampling
// ---------------------------------------------------------------------------
ThompsonBernoulli::ThompsonBernoulli(size_t arms,
                                     uint64_t seed,
                                     double prior_alpha,
                                     double prior_beta)
    : prior_alpha_(std::max(kMinShape, prior_alpha)),
      prior_beta_(std::max(kMinShape, prior_beta)),
      alpha_(arms, std::max(kMinShape, prior_alpha)),
      beta_(arms, std::max(kMinShape, prior_beta)),
      counts_(arms, 0),
      rng_(seed) {}

double ThompsonBernoulli::draw_beta(double a, double b) {
    const double safe_a = std::max(kMinShape, a);
    const double safe_b = std::max(kMinShape, b);
    std::gamma_distribution<double> g1_dist(safe_a, 1.0);
    std::gamma_distribution<double> g2_dist(safe_b, 1.0);
    const double g1 = g1_dist(rng_);
    const double g2 = g2_dist(rng_);
    const double total = g1 + g2;
    if (!(total > 0.0) || !std::isfinite(total)) {
        return safe_a / (safe_a + safe_b);
    }
    return std::clamp(g1 / total, 0.0, 1.0);
}

double ThompsonBernoulli::sample_arm(size_t arm) {
    if (arm >= alpha_.size()) return 0.0;
    return draw_beta(alpha_[arm], beta_[arm]);
}

size_t ThompsonBernoulli::select_arm() {
    if (alpha_.empty()) return 0;
    size_t best = 0;
    double best_sample = -1.0;
    for (size_t i = 0; i < alpha_.size(); ++i) {
        const double s = draw_beta(alpha_[i], beta_[i]);
        if (s > best_sample) {
            best_sample = s;
            best = i;
        }
    }
    return best;
}

void ThompsonBernoulli::update(size_t arm, bool reward) {
    if (arm >= alpha_.size()) return;
    if (reward) {
        alpha_[arm] += 1.0;
    } else {
        beta_[arm] += 1.0;
    }
    ++counts_[arm];
    ++total_pulls_;
}

void ThompsonBernoulli::update_fractional(size_t arm, double reward) {
    if (arm >= alpha_.size()) return;
    const double r = std::clamp(reward, 0.0, 1.0);
    alpha_[arm] += r;
    beta_[arm] += (1.0 - r);
    ++counts_[arm];
    ++total_pulls_;
}

void ThompsonBernoulli::reset(uint64_t seed) {
    std::fill(alpha_.begin(), alpha_.end(), prior_alpha_);
    std::fill(beta_.begin(), beta_.end(), prior_beta_);
    std::fill(counts_.begin(), counts_.end(), size_t{0});
    total_pulls_ = 0;
    rng_.seed(seed);
}

void ThompsonBernoulli::reseed(uint64_t seed) {
    rng_.seed(seed);
}

size_t ThompsonBernoulli::pulls(size_t arm) const {
    return (arm < counts_.size()) ? counts_[arm] : 0;
}

double ThompsonBernoulli::alpha(size_t arm) const {
    return (arm < alpha_.size()) ? alpha_[arm] : 0.0;
}

double ThompsonBernoulli::beta(size_t arm) const {
    return (arm < beta_.size()) ? beta_[arm] : 0.0;
}

double ThompsonBernoulli::posterior_mean(size_t arm) const {
    if (arm >= alpha_.size()) return 0.0;
    return alpha_[arm] / (alpha_[arm] + beta_[arm]);
}

double ThompsonBernoulli::posterior_variance(size_t arm) const {
    if (arm >= alpha_.size()) return 0.0;
    const double a = alpha_[arm];
    const double b = beta_[arm];
    const double s = a + b;
    return (a * b) / (s * s * (s + 1.0));
}

// ---------------------------------------------------------------------------
// 2. Exact Bernoulli KL-UCB Scheduler
// ---------------------------------------------------------------------------
KlUcbScheduler::KlUcbScheduler(size_t arms, double c, size_t bisection_iters)
    : c_(std::max(0.0, c)),
      bisection_iters_(std::max<size_t>(1, bisection_iters)),
      counts_(arms, 0),
      sums_(arms, 0.0) {}

double KlUcbScheduler::bernoulli_kl(double p, double q) {
    const double cp = std::clamp(p, 0.0, 1.0);
    const double cq = std::clamp(q, 0.0, 1.0);
    if (cp == cq) return 0.0;

    double kl = 0.0;
    if (cp > 0.0) {
        if (cq <= 0.0) return std::numeric_limits<double>::infinity();
        kl += cp * std::log(cp / cq);
    }
    if (cp < 1.0) {
        if (cq >= 1.0) return std::numeric_limits<double>::infinity();
        kl += (1.0 - cp) * std::log((1.0 - cp) / (1.0 - cq));
    }
    return std::max(0.0, kl);
}

double KlUcbScheduler::rhs_threshold() const {
    if (total_pulls_ <= 1) return 0.0;
    const double ln_t = std::log(static_cast<double>(total_pulls_));
    if (ln_t <= 0.0) return 0.0;
    const double ln_ln_t = (ln_t > 1.0) ? std::log(ln_t) : 0.0;
    return std::max(0.0, ln_t + c_ * ln_ln_t);
}

void KlUcbScheduler::update(size_t arm, double reward) {
    if (arm >= counts_.size()) return;
    const double r = std::clamp(reward, 0.0, 1.0);
    ++counts_[arm];
    sums_[arm] += r;
    ++total_pulls_;
}

double KlUcbScheduler::mean_reward(size_t arm) const {
    if (arm >= counts_.size() || counts_[arm] == 0) return 0.0;
    return sums_[arm] / static_cast<double>(counts_[arm]);
}

size_t KlUcbScheduler::pulls(size_t arm) const {
    return (arm < counts_.size()) ? counts_[arm] : 0;
}

double KlUcbScheduler::ucb_index(size_t arm) const {
    if (arm >= counts_.size()) return -std::numeric_limits<double>::infinity();
    if (counts_[arm] == 0) return std::numeric_limits<double>::infinity();

    const double mu = std::clamp(sums_[arm] / static_cast<double>(counts_[arm]), 0.0, 1.0);
    if (mu >= 1.0) return 1.0;

    const double rhs = rhs_threshold();
    if (rhs <= 0.0) return mu;

    const double n = static_cast<double>(counts_[arm]);
    double lo = mu;
    double hi = 1.0;
    for (size_t iter = 0; iter < bisection_iters_; ++iter) {
        const double mid = lo + 0.5 * (hi - lo);
        if (mid == lo || mid == hi) break;
        const double lhs = n * bernoulli_kl(mu, mid);
        if (lhs <= rhs) {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    return lo;
}

size_t KlUcbScheduler::select_arm() const {
    if (counts_.empty()) return 0;
    size_t best = 0;
    double best_score = -std::numeric_limits<double>::infinity();
    for (size_t i = 0; i < counts_.size(); ++i) {
        const double s = ucb_index(i);
        if (s > best_score) {
            best_score = s;
            best = i;
        }
    }
    return best;
}

void KlUcbScheduler::reset() {
    std::fill(counts_.begin(), counts_.end(), size_t{0});
    std::fill(sums_.begin(), sums_.end(), 0.0);
    total_pulls_ = 0;
}

// ---------------------------------------------------------------------------
// 3. Budgeted Reward-per-Cost Bandit
// ---------------------------------------------------------------------------
BudgetedBandit::BudgetedBandit(size_t arms,
                               double total_budget,
                               double explore_c,
                               double min_cost_eps)
    : budget_total_(std::max(0.0, total_budget)),
      budget_remaining_(std::max(0.0, total_budget)),
      explore_c_(std::max(0.0, explore_c)),
      min_cost_eps_(std::max(1e-12, min_cost_eps)),
      counts_(arms, 0),
      reward_sums_(arms, 0.0),
      cost_sums_(arms, 0.0) {}

void BudgetedBandit::update(size_t arm, double reward, double cost) {
    if (arm >= counts_.size()) return;
    const double safe_cost = std::max(0.0, cost);
    ++counts_[arm];
    reward_sums_[arm] += reward;
    cost_sums_[arm] += safe_cost;
    total_reward_ += reward;
    total_cost_ += safe_cost;
    budget_remaining_ = std::max(0.0, budget_remaining_ - safe_cost);
    ++total_pulls_;
}

void BudgetedBandit::reset(double new_budget) {
    budget_total_ = std::max(0.0, new_budget);
    budget_remaining_ = budget_total_;
    total_reward_ = 0.0;
    total_cost_ = 0.0;
    total_pulls_ = 0;
    std::fill(counts_.begin(), counts_.end(), size_t{0});
    std::fill(reward_sums_.begin(), reward_sums_.end(), 0.0);
    std::fill(cost_sums_.begin(), cost_sums_.end(), 0.0);
}

bool BudgetedBandit::can_afford(size_t arm) const {
    if (arm >= counts_.size() || budget_remaining_ <= 0.0) return false;
    if (counts_[arm] == 0) return true;
    return mean_cost(arm) <= budget_remaining_ + 1e-12;
}

size_t BudgetedBandit::pulls(size_t arm) const {
    return (arm < counts_.size()) ? counts_[arm] : 0;
}

double BudgetedBandit::mean_reward(size_t arm) const {
    if (arm >= counts_.size() || counts_[arm] == 0) return 0.0;
    return reward_sums_[arm] / static_cast<double>(counts_[arm]);
}

double BudgetedBandit::mean_cost(size_t arm) const {
    if (arm >= counts_.size() || counts_[arm] == 0) return 0.0;
    return cost_sums_[arm] / static_cast<double>(counts_[arm]);
}

double BudgetedBandit::reward_ucb(size_t arm) const {
    if (arm >= counts_.size()) return -std::numeric_limits<double>::infinity();
    if (counts_[arm] == 0) return std::numeric_limits<double>::infinity();
    const double mean = mean_reward(arm);
    const double ln_t = std::log(static_cast<double>(std::max<size_t>(1, total_pulls_)));
    const double bonus = explore_c_ * std::sqrt(ln_t / static_cast<double>(counts_[arm]));
    return mean + bonus;
}

double BudgetedBandit::cost_lcb(size_t arm) const {
    if (arm >= counts_.size()) return std::numeric_limits<double>::infinity();
    if (counts_[arm] == 0) return min_cost_eps_;
    const double mean = std::max(0.0, mean_cost(arm));
    const double ln_t = std::log(static_cast<double>(std::max<size_t>(1, total_pulls_)));
    const double bonus = explore_c_ * std::sqrt(ln_t / static_cast<double>(counts_[arm]));
    return std::max(min_cost_eps_, mean / (1.0 + bonus));
}

double BudgetedBandit::ratio_score(size_t arm) const {
    if (arm >= counts_.size()) return -std::numeric_limits<double>::infinity();
    if (counts_[arm] == 0) return std::numeric_limits<double>::infinity();
    const double r_ucb = reward_ucb(arm);
    const double c_lcb = cost_lcb(arm);
    return r_ucb / c_lcb;
}

size_t BudgetedBandit::select_arm() const {
    if (counts_.empty() || budget_remaining_ <= 0.0) return kNoArm;

    size_t best = kNoArm;
    double best_score = -std::numeric_limits<double>::infinity();
    for (size_t i = 0; i < counts_.size(); ++i) {
        if (!can_afford(i)) continue;
        const double s = ratio_score(i);
        if (best == kNoArm || s > best_score) {
            best_score = s;
            best = i;
        }
    }
    return best;
}

// ---------------------------------------------------------------------------
// 4. Non-Stationary Sliding-Window UCB (SW-UCB)
// ---------------------------------------------------------------------------
SlidingWindowUcb::SlidingWindowUcb(size_t arms, size_t window_size, double explore_c)
    : window_size_(std::max<size_t>(1, window_size)),
      explore_c_(std::max(0.0, explore_c)),
      counts_(arms, 0),
      sums_(arms, 0.0) {}

void SlidingWindowUcb::recompute_aggregates() {
    std::fill(counts_.begin(), counts_.end(), size_t{0});
    std::fill(sums_.begin(), sums_.end(), 0.0);
    for (const auto& entry : history_) {
        ++counts_[entry.first];
        sums_[entry.first] += entry.second;
    }
    updates_since_recompute_ = 0;
}

void SlidingWindowUcb::update(size_t arm, double reward) {
    if (arm >= counts_.size()) return;

    if (history_.size() >= window_size_) {
        const auto& oldest = history_.front();
        if (counts_[oldest.first] > 0) {
            --counts_[oldest.first];
            if (counts_[oldest.first] == 0) {
                sums_[oldest.first] = 0.0;
            } else {
                sums_[oldest.first] -= oldest.second;
            }
        }
        history_.pop_front();
    }

    history_.emplace_back(arm, reward);
    ++counts_[arm];
    sums_[arm] += reward;
    ++total_pulls_;
    ++updates_since_recompute_;

    if (updates_since_recompute_ >= std::max<size_t>(window_size_, 10000)) {
        recompute_aggregates();
    }
}

size_t SlidingWindowUcb::window_pulls(size_t arm) const {
    return (arm < counts_.size()) ? counts_[arm] : 0;
}

double SlidingWindowUcb::mean_reward(size_t arm) const {
    if (arm >= counts_.size() || counts_[arm] == 0) return 0.0;
    return sums_[arm] / static_cast<double>(counts_[arm]);
}

double SlidingWindowUcb::ucb_score(size_t arm) const {
    if (arm >= counts_.size()) return -std::numeric_limits<double>::infinity();
    if (counts_[arm] == 0) return std::numeric_limits<double>::infinity();
    const double mean = sums_[arm] / static_cast<double>(counts_[arm]);
    const double n_win = static_cast<double>(std::max<size_t>(1, history_.size()));
    const double bonus = explore_c_ * std::sqrt(std::log(n_win) / static_cast<double>(counts_[arm]));
    return mean + bonus;
}

size_t SlidingWindowUcb::select_arm() const {
    if (counts_.empty()) return 0;
    size_t best = 0;
    double best_score = -std::numeric_limits<double>::infinity();
    for (size_t i = 0; i < counts_.size(); ++i) {
        const double s = ucb_score(i);
        if (s > best_score) {
            best_score = s;
            best = i;
        }
    }
    return best;
}

void SlidingWindowUcb::reset() {
    history_.clear();
    std::fill(counts_.begin(), counts_.end(), size_t{0});
    std::fill(sums_.begin(), sums_.end(), 0.0);
    total_pulls_ = 0;
    updates_since_recompute_ = 0;
}

// ---------------------------------------------------------------------------
// 5. Disjoint Contextual LinUCB with Gauss-Jordan Ridge Inversion
// ---------------------------------------------------------------------------
LinUcb::LinUcb(size_t arms, size_t dim, double alpha, double ridge_lambda)
    : dim_(dim),
      alpha_(std::max(0.0, alpha)),
      ridge_lambda_(std::max(1e-9, ridge_lambda)),
      counts_(arms, 0),
      a_(arms),
      a_inv_(arms),
      b_(arms),
      theta_(arms) {
    reset();
}

void LinUcb::reset() {
    const size_t dd = dim_ * dim_;
    const double inv_lambda = 1.0 / ridge_lambda_;
    for (size_t i = 0; i < a_.size(); ++i) {
        counts_[i] = 0;
        a_[i].assign(dd, 0.0);
        a_inv_[i].assign(dd, 0.0);
        b_[i].assign(dim_, 0.0);
        theta_[i].assign(dim_, 0.0);
        for (size_t r = 0; r < dim_; ++r) {
            a_[i][r * dim_ + r] = ridge_lambda_;
            a_inv_[i][r * dim_ + r] = inv_lambda;
        }
    }
    total_pulls_ = 0;
}

bool LinUcb::invert_matrix(const std::vector<double>& mat,
                           size_t d,
                           std::vector<double>& inv_out) {
    if (d == 0 || mat.size() != d * d) return false;

    const size_t w = 2 * d;
    std::vector<double> aug(d * w, 0.0);
    for (size_t r = 0; r < d; ++r) {
        for (size_t c = 0; c < d; ++c) {
            aug[r * w + c] = mat[r * d + c];
        }
        aug[r * w + d + r] = 1.0;
    }

    for (size_t col = 0; col < d; ++col) {
        // Partial pivoting for numerical stability
        size_t pivot_row = col;
        double pivot_abs = std::abs(aug[col * w + col]);
        for (size_t r = col + 1; r < d; ++r) {
            const double cand = std::abs(aug[r * w + col]);
            if (cand > pivot_abs) {
                pivot_abs = cand;
                pivot_row = r;
            }
        }
        if (!(pivot_abs > kPivotEps) || !std::isfinite(pivot_abs)) {
            return false;
        }
        if (pivot_row != col) {
            for (size_t c = 0; c < w; ++c) {
                std::swap(aug[col * w + c], aug[pivot_row * w + c]);
            }
        }

        const double pivot = aug[col * w + col];
        for (size_t c = 0; c < w; ++c) {
            aug[col * w + c] /= pivot;
        }

        for (size_t r = 0; r < d; ++r) {
            if (r == col) continue;
            const double factor = aug[r * w + col];
            if (factor == 0.0) continue;
            for (size_t c = 0; c < w; ++c) {
                aug[r * w + c] -= factor * aug[col * w + c];
            }
        }
    }

    inv_out.assign(d * d, 0.0);
    for (size_t r = 0; r < d; ++r) {
        for (size_t c = 0; c < d; ++c) {
            const double v = aug[r * w + d + c];
            if (!std::isfinite(v)) return false;
            inv_out[r * d + c] = v;
        }
    }
    return true;
}

void LinUcb::refresh_arm_solution(size_t arm) {
    if (dim_ == 0) return;
    std::vector<double> inv;
    if (!invert_matrix(a_[arm], dim_, inv)) return;

    a_inv_[arm] = std::move(inv);
    for (size_t r = 0; r < dim_; ++r) {
        double acc = 0.0;
        for (size_t c = 0; c < dim_; ++c) {
            acc += a_inv_[arm][r * dim_ + c] * b_[arm][c];
        }
        theta_[arm][r] = acc;
    }
}

void LinUcb::update(size_t arm, const std::vector<double>& context, double reward) {
    if (arm >= a_.size() || dim_ == 0 || context.size() != dim_) return;

    for (size_t r = 0; r < dim_; ++r) {
        b_[arm][r] += reward * context[r];
        for (size_t c = 0; c < dim_; ++c) {
            a_[arm][r * dim_ + c] += context[r] * context[c];
        }
    }
    ++counts_[arm];
    ++total_pulls_;
    refresh_arm_solution(arm);
}

double LinUcb::ucb_score(size_t arm, const std::vector<double>& context) const {
    if (arm >= a_.size() || dim_ == 0 || context.size() != dim_) {
        return -std::numeric_limits<double>::infinity();
    }

    double exploit = 0.0;
    for (size_t r = 0; r < dim_; ++r) {
        exploit += theta_[arm][r] * context[r];
    }

    double quad = 0.0;
    for (size_t r = 0; r < dim_; ++r) {
        double row_dot = 0.0;
        for (size_t c = 0; c < dim_; ++c) {
            row_dot += a_inv_[arm][r * dim_ + c] * context[c];
        }
        quad += context[r] * row_dot;
    }
    const double explore = alpha_ * std::sqrt(std::max(0.0, quad));
    return exploit + explore;
}

size_t LinUcb::select_arm(const std::vector<double>& context) const {
    if (a_.empty() || dim_ == 0 || context.size() != dim_) return 0;

    size_t best = 0;
    double best_score = -std::numeric_limits<double>::infinity();
    for (size_t i = 0; i < a_.size(); ++i) {
        const double s = ucb_score(i, context);
        if (s > best_score) {
            best_score = s;
            best = i;
        }
    }
    return best;
}

size_t LinUcb::pulls(size_t arm) const {
    return (arm < counts_.size()) ? counts_[arm] : 0;
}

std::vector<double> LinUcb::theta(size_t arm) const {
    return (arm < theta_.size()) ? theta_[arm] : std::vector<double>{};
}

std::vector<double> LinUcb::a_matrix(size_t arm) const {
    return (arm < a_.size()) ? a_[arm] : std::vector<double>{};
}

std::vector<double> LinUcb::a_inverse(size_t arm) const {
    return (arm < a_inv_.size()) ? a_inv_[arm] : std::vector<double>{};
}

} // namespace whitedns::core
