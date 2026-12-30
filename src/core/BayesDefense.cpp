#include "whitedns/core/BayesDefense.h"

#include <algorithm>
#include <cmath>
#include <limits>
#include <utility>

namespace whitedns::core {

namespace {

constexpr double kProbMin = 1e-12;
constexpr double kProbMax = 1.0 - 1e-12;
constexpr double kLogOddsMin = -27.631021115928547; // ln(1e-12 / (1 - 1e-12))
constexpr double kLogOddsMax = 27.631021115928547;
constexpr double kMaxLossB = 1.0;

double clamp_prob(double p) {
    if (!std::isfinite(p)) {
        if (std::isnan(p)) {
            return 0.5;
        }
        return (p > 0.0) ? kProbMax : kProbMin;
    }
    if (p <= kProbMin) return kProbMin;
    if (p >= kProbMax) return kProbMax;
    return p;
}

double logit(double p) {
    const double pc = clamp_prob(p);
    return std::log(pc / (1.0 - pc));
}

double sigmoid(double x) {
    if (!std::isfinite(x)) {
        return (x > 0.0) ? kProbMax : kProbMin;
    }
    double p = 0.0;
    if (x >= 0.0) {
        p = 1.0 / (1.0 + std::exp(-x));
    } else {
        const double ex = std::exp(x);
        p = ex / (1.0 + ex);
    }
    return clamp_prob(p);
}

double expected_cost_for(double p, const DefenseCostRow& row) {
    return p * row.cost_when_attack + (1.0 - p) * row.cost_when_benign;
}

double defender_expected_util(const std::array<std::array<double, 2>, 2>& d_util,
                              double p,
                              int attacker_action) {
    return p * d_util[0][attacker_action] + (1.0 - p) * d_util[1][attacker_action];
}

double attacker_expected_util(const std::array<std::array<double, 2>, 2>& a_util,
                              double p,
                              int attacker_action) {
    return p * a_util[0][attacker_action] + (1.0 - p) * a_util[1][attacker_action];
}

} // namespace

// ---------------------------------------------------------------------------
// 1. Exact Sequential Log-Odds Bayesian Update
// ---------------------------------------------------------------------------
double bayes_log_odds_update(double prior_prob,
                             const std::vector<double>& likelihood_ratios) {
    double log_odds = logit(prior_prob);

    for (double lr : likelihood_ratios) {
        if (std::isnan(lr) || lr < 0.0) {
            continue;
        }
        if (lr == 0.0) {
            log_odds = kLogOddsMin;
        } else if (std::isinf(lr)) {
            log_odds = kLogOddsMax;
        } else {
            log_odds += std::log(lr);
            if (log_odds < kLogOddsMin) {
                log_odds = kLogOddsMin;
            } else if (log_odds > kLogOddsMax) {
                log_odds = kLogOddsMax;
            }
        }
    }

    return sigmoid(log_odds);
}

// ---------------------------------------------------------------------------
// 2. Asymmetric Cost-Sensitive 4-Action Defense Minimizer
// ---------------------------------------------------------------------------
const char* defense_action_name(DefenseAction action) {
    switch (action) {
        case DefenseAction::Allow:     return "Allow";
        case DefenseAction::LogOnly:   return "LogOnly";
        case DefenseAction::RateLimit: return "RateLimit";
        case DefenseAction::Block:     return "Block";
    }
    return "Unknown";
}

DefenseDecision choose_defense_action(double posterior_attack,
                                      const DefenseCostMatrix& costs,
                                      bool gates_confirmed_3of3) {
    DefenseDecision out;
    out.gates_confirmed_3of3 = gates_confirmed_3of3;

    double p = 0.0;
    if (std::isnan(posterior_attack)) {
        p = 0.0;
    } else {
        p = std::clamp(posterior_attack, 0.0, 1.0);
    }
    out.posterior_attack = p;

    out.action_costs[0] = expected_cost_for(p, costs.allow);
    out.action_costs[1] = expected_cost_for(p, costs.log_only);
    out.action_costs[2] = expected_cost_for(p, costs.rate_limit);
    out.action_costs[3] = expected_cost_for(p, costs.block);

    // Compute unconstrained argmin solely to record whether the 3/3 gate
    // prevented Block from being selected.
    size_t unconstrained_best = 0;
    for (size_t i = 1; i < 4; ++i) {
        if (out.action_costs[i] < out.action_costs[unconstrained_best]) {
            unconstrained_best = i;
        }
    }

    // HARD EPISTEMIC GUARD: forbid Block (index 3) unless all 3 gates confirm.
    const size_t admissible_count = gates_confirmed_3of3 ? 4 : 3;
    size_t chosen = 0;
    for (size_t i = 1; i < admissible_count; ++i) {
        if (out.action_costs[i] < out.action_costs[chosen]) {
            chosen = i;
        }
    }

    out.action = static_cast<DefenseAction>(chosen);
    out.expected_cost = out.action_costs[chosen];
    out.block_guard_triggered =
        (!gates_confirmed_3of3 &&
         static_cast<DefenseAction>(unconstrained_best) == DefenseAction::Block);
    return out;
}

// ---------------------------------------------------------------------------
// 3. Exact 2x2 Strong Stackelberg Equilibrium (SSE) Solver
// ---------------------------------------------------------------------------
StackelbergResult solve_stackelberg_2x2(
    const std::array<std::array<double, 2>, 2>& defender_util,
    const std::array<std::array<double, 2>, 2>& attacker_util) {
    // Attacker utility advantage for action 0 over action 1:
    //   delta(p) = U_A(p, 0) - U_A(p, 1) = c0 + c1 * p
    const double d_at_0 = attacker_util[1][0] - attacker_util[1][1];
    const double d_at_1 = attacker_util[0][0] - attacker_util[0][1];
    const double c0 = d_at_0;
    const double c1 = d_at_1 - d_at_0;

    // Best-response region for attacker action a in {0, 1} is a closed
    // sub-interval [lo, hi] of [0, 1]. Because U_D(p, a) is affine in p, its
    // maximum over [lo, hi] is attained at lo or hi.
    struct Region {
        bool valid = false;
        double lo = 0.0;
        double hi = 1.0;
        int attacker_action = 0;
    };

    Region r0;
    r0.attacker_action = 0;
    Region r1;
    r1.attacker_action = 1;

    constexpr double kEps = 1e-12;
    const double scale = std::max({1.0, std::abs(d_at_0), std::abs(d_at_1)});
    const double tol = kEps * scale;

    if (std::abs(c1) <= tol) {
        // Constant utility difference delta(p) == c0 across all p in [0, 1].
        if (c0 > tol) {
            r0.valid = true;
            r0.lo = 0.0;
            r0.hi = 1.0;
        } else if (c0 < -tol) {
            r1.valid = true;
            r1.lo = 0.0;
            r1.hi = 1.0;
        } else {
            // Indifferent everywhere: SSE tie-breaking allows both actions.
            r0.valid = true;
            r0.lo = 0.0;
            r0.hi = 1.0;
            r1.valid = true;
            r1.lo = 0.0;
            r1.hi = 1.0;
        }
    } else {
        // Exact unique root of c0 + c1 * p = 0.
        const double p_root = -c0 / c1;
        if (c1 > 0.0) {
            // delta(p) >= 0 on [p_root, inf); delta(p) <= 0 on (-inf, p_root].
            if (p_root <= 1.0) {
                r0.valid = true;
                r0.lo = std::clamp(p_root, 0.0, 1.0);
                r0.hi = 1.0;
            }
            if (p_root >= 0.0) {
                r1.valid = true;
                r1.lo = 0.0;
                r1.hi = std::clamp(p_root, 0.0, 1.0);
            }
        } else {
            // c1 < 0: delta(p) >= 0 on (-inf, p_root]; delta(p) <= 0 on [p_root, inf).
            if (p_root >= 0.0) {
                r0.valid = true;
                r0.lo = 0.0;
                r0.hi = std::clamp(p_root, 0.0, 1.0);
            }
            if (p_root <= 1.0) {
                r1.valid = true;
                r1.lo = std::clamp(p_root, 0.0, 1.0);
                r1.hi = 1.0;
            }
        }
    }

    StackelbergResult best;
    bool have_best = false;

    auto consider = [&](double p, int a_action) {
        const double du = defender_expected_util(defender_util, p, a_action);
        const double au = attacker_expected_util(attacker_util, p, a_action);
        if (!have_best || du > best.defender_utility) {
            have_best = true;
            best.p_defender_action0 = p;
            best.attacker_best_response = a_action;
            best.defender_utility = du;
            best.attacker_utility = au;
        }
    };

    for (const Region* reg : {&r0, &r1}) {
        if (!reg->valid) continue;
        consider(reg->lo, reg->attacker_action);
        if (reg->hi > reg->lo) {
            consider(reg->hi, reg->attacker_action);
        }
    }

    best.is_mixed = (best.p_defender_action0 > kEps &&
                     best.p_defender_action0 < 1.0 - kEps);
    return best;
}

// ---------------------------------------------------------------------------
// 4. Finite-Sample Conformal Risk Control (CRC)
// ---------------------------------------------------------------------------
ConformalRiskResult conformal_risk_threshold(
    const std::vector<double>& cal_scores,
    const std::vector<double>& cal_losses,
    double target_alpha) {
    ConformalRiskResult res;
    const double pos_inf = std::numeric_limits<double>::infinity();
    const double neg_inf = -std::numeric_limits<double>::infinity();

    if (cal_scores.size() != cal_losses.size() || std::isnan(target_alpha)) {
        res.lambda_hat = pos_inf;
        res.guaranteed_risk = kMaxLossB;
        res.feasible = false;
        return res;
    }

    std::vector<std::pair<double, double>> pairs;
    pairs.reserve(cal_scores.size());
    for (size_t i = 0; i < cal_scores.size(); ++i) {
        if (!std::isfinite(cal_scores[i]) || std::isnan(cal_losses[i])) {
            continue;
        }
        const double clamped_loss = std::clamp(cal_losses[i], 0.0, kMaxLossB);
        pairs.emplace_back(cal_scores[i], clamped_loss);
    }

    const size_t n = pairs.size();
    res.n_cal = n;
    const double denom = static_cast<double>(n) + 1.0;

    if (n == 0) {
        res.empirical_risk = 0.0;
        res.guaranteed_risk = kMaxLossB;
        res.feasible = (kMaxLossB <= target_alpha);
        res.lambda_hat = res.feasible ? neg_inf : pos_inf;
        res.n_exceeding = 0;
        return res;
    }

    // Check feasibility floor at R_hat_n = 0: B / (n + 1) <= target_alpha.
    if (kMaxLossB / denom > target_alpha) {
        res.lambda_hat = pos_inf;
        res.empirical_risk = 0.0;
        res.guaranteed_risk = kMaxLossB / denom;
        res.feasible = false;
        res.n_exceeding = 0;
        return res;
    }

    // Sort by ascending score so sweeping left-to-right maintains the exact
    // tail sum over calibration points strictly exceeding lambda.
    std::sort(pairs.begin(), pairs.end(),
              [](const std::pair<double, double>& a,
                 const std::pair<double, double>& b) {
                  return a.first < b.first;
              });

    double total_loss = 0.0;
    for (const auto& pr : pairs) {
        total_loss += pr.second;
    }

    // If including ALL calibration points already satisfies the CRC bound,
    // any lambda < min_score is valid; the infimum over R is -infinity.
    const double all_bound = (total_loss + kMaxLossB) / denom;
    if (all_bound <= target_alpha) {
        res.lambda_hat = neg_inf;
        res.empirical_risk = total_loss / static_cast<double>(n);
        res.guaranteed_risk = all_bound;
        res.feasible = true;
        res.n_exceeding = n;
        return res;
    }

    // Sweep over each distinct calibration score value (grouping ties so that
    // points with score == lambda are excluded together).
    double tail_loss = total_loss;
    size_t idx = 0;
    while (idx < n) {
        const double current_score = pairs[idx].first;
        while (idx < n && pairs[idx].first == current_score) {
            tail_loss -= pairs[idx].second;
            ++idx;
        }
        if (tail_loss < 0.0) {
            tail_loss = 0.0;
        }
        const double bound = (tail_loss + kMaxLossB) / denom;
        if (bound <= target_alpha) {
            res.lambda_hat = current_score;
            res.empirical_risk = tail_loss / static_cast<double>(n);
            res.guaranteed_risk = bound;
            res.feasible = true;
            res.n_exceeding = n - idx;
            return res;
        }
    }

    // Unreachable given kMaxLossB / denom <= target_alpha, kept for safety.
    res.lambda_hat = pos_inf;
    res.empirical_risk = 0.0;
    res.guaranteed_risk = kMaxLossB / denom;
    res.feasible = false;
    res.n_exceeding = 0;
    return res;
}

} // namespace whitedns::core
