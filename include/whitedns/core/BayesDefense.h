#ifndef WHITEDNS_CORE_BAYES_DEFENSE_H
#define WHITEDNS_CORE_BAYES_DEFENSE_H

#include <array>
#include <cstddef>
#include <vector>

namespace whitedns::core {

// Portable zero-dependency C++17 Bayesian decision theory, Strong Stackelberg
// Equilibrium (SSE), and finite-sample Conformal Risk Control (CRC) primitives
// for WhiteDNS post-confirmation mitigation sizing and SOC alert triage.
//
// References (docs/labs/control-math.md):
//   - arXiv:1401.3851  (Xu & Shelton: CTBN log-likelihood evidence weights)
//   - arXiv:1606.06707 (Ghafouri et al.: optimal asymmetric detection thresholds)
//   - arXiv:2007.10457 (Sengupta & Kambhampati: Bayesian Stackelberg games)
//   - arXiv:2103.16611 (Shukla et al.: robust Stackelberg security games)
//   - arXiv:2505.16043 (Park & Dagher: adaptive honeypot/sinkhole Stackelberg)
//   - arXiv:2601.04486 (Chowdhury & Tanvir: decision-aware SOC triage matrix)
//   - Angelopoulos et al. (2022/2024): Conformal Risk Control (CRC)
//
// Epistemic invariant (PoisonProof.h):
//   No posterior probability, game payoff, or conformal score may bypass the
//   3-of-3 hard gate conjunction (G_d && G_r && G_a). DefenseAction::Block is
//   strictly forbidden unless gates_confirmed_3of3 == true.

// ---------------------------------------------------------------------------
// 1. Exact Sequential Log-Odds Bayesian Update
// ---------------------------------------------------------------------------
// Fuses independent likelihood ratios L_k = P(e_k | H1) / P(e_k | H0) into a
// prior probability P(H1) in log-odds space:
//   logit(p_post) = logit(p_prior) + sum_k ln(L_k)
// Inputs are clamped safely and invalid (negative/NaN) likelihood ratios are
// ignored. Always returns a strictly interior posterior p in (0, 1).
double bayes_log_odds_update(double prior_prob,
                             const std::vector<double>& likelihood_ratios);

// ---------------------------------------------------------------------------
// 2. Asymmetric Cost-Sensitive 4-Action Defense Minimizer
// ---------------------------------------------------------------------------
enum class DefenseAction : size_t {
    Allow = 0,
    LogOnly = 1,
    RateLimit = 2,
    Block = 3
};

const char* defense_action_name(DefenseAction action);

struct DefenseCostRow {
    double cost_when_benign = 0.0; // False-positive / collateral disruption cost (H0)
    double cost_when_attack = 0.0; // False-negative / residual attack damage (H1)
};

// Default costs give clean, strictly ordered Pareto-optimal breakpoints:
//   Allow:     p in [0, 1/41]
//   LogOnly:   p in (1/41, 1/11]
//   RateLimit: p in (1/11, 1/2]
//   Block:     p in (1/2, 1]      (only when gates_confirmed_3of3 == true)
struct DefenseCostMatrix {
    DefenseCostRow allow{0.0, 100.0};
    DefenseCostRow log_only{1.0, 60.0};
    DefenseCostRow rate_limit{5.0, 20.0};
    DefenseCostRow block{25.0, 0.0};
};

struct DefenseDecision {
    DefenseAction action = DefenseAction::Allow;
    double expected_cost = 0.0;
    std::array<double, 4> action_costs{}; // E[L(a)] indexed by DefenseAction
    bool block_guard_triggered = false;   // Block was optimal but barred by 3/3 gate
    bool gates_confirmed_3of3 = false;
    double posterior_attack = 0.0;
};

// Selects the admissible action minimizing expected cost:
//   E[L(a)] = p * cost_when_attack(a) + (1 - p) * cost_when_benign(a)
// HARD EPISTEMIC GUARD: Block is NEVER selected when gates_confirmed_3of3 is
// false; falls back to the optimal action among {Allow, LogOnly, RateLimit}.
// Exact ties break toward the less disruptive action (Allow < LogOnly <
// RateLimit < Block).
DefenseDecision choose_defense_action(double posterior_attack,
                                      const DefenseCostMatrix& costs,
                                      bool gates_confirmed_3of3);

// ---------------------------------------------------------------------------
// 3. Exact 2x2 Strong Stackelberg Equilibrium (SSE) Solver
// ---------------------------------------------------------------------------
// Payoff matrices use util[defender_action][attacker_action] with indices in
// {0, 1}. The defender commits to mixed strategy (p, 1 - p) where p in [0, 1]
// is the probability of defender action 0. The attacker best-responds against
// p, breaking exact indifference ties in favor of the defender (SSE).
struct StackelbergResult {
    double p_defender_action0 = 0.0; // Optimal commitment probability in [0, 1]
    int attacker_best_response = 0;  // 0 or 1 under SSE tie-breaking
    double defender_utility = 0.0;
    double attacker_utility = 0.0;
    bool is_mixed = false;           // True iff 0 < p < 1 strictly
};

StackelbergResult solve_stackelberg_2x2(
    const std::array<std::array<double, 2>, 2>& defender_util,
    const std::array<std::array<double, 2>, 2>& attacker_util);

// ---------------------------------------------------------------------------
// 4. Finite-Sample Conformal Risk Control (CRC)
// ---------------------------------------------------------------------------
// Given calibration pairs (cal_scores[i], cal_losses[i]) with losses bounded
// in [0, B] (B = 1.0), defines the monotone non-increasing risk of thresholding
// alerts/actions at (score > lambda):
//   R_hat_n(lambda) = (1 / n) * sum_{i: cal_scores[i] > lambda} cal_losses[i]
// Returns the smallest lambda_hat such that:
//   (n / (n + 1)) * R_hat_n(lambda_hat) + B / (n + 1) <= target_alpha
// If even R_hat_n = 0 cannot meet target_alpha (i.e. B / (n + 1) > target_alpha),
// feasible is false and lambda_hat is +infinity. If all calibration points
// together already meet target_alpha, lambda_hat is -infinity.
struct ConformalRiskResult {
    double lambda_hat = 0.0;
    double empirical_risk = 0.0;
    double guaranteed_risk = 0.0;
    bool feasible = false;
    size_t n_cal = 0;
    size_t n_exceeding = 0;
};

ConformalRiskResult conformal_risk_threshold(
    const std::vector<double>& cal_scores,
    const std::vector<double>& cal_losses,
    double target_alpha);

} // namespace whitedns::core

#endif // WHITEDNS_CORE_BAYES_DEFENSE_H
