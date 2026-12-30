#include "whitedns/core/BayesDefense.h"

#include <array>
#include <cassert>
#include <cmath>
#include <iostream>
#include <limits>
#include <string>
#include <vector>

using namespace whitedns::core;

namespace {

bool approx(double a, double b, double tol = 1e-9) {
    return std::abs(a - b) <= tol;
}

void test_bayes_log_odds_update() {
    // Identity: LR = 1 leaves prior unchanged.
    assert(approx(bayes_log_odds_update(0.3, {1.0}), 0.3));
    assert(approx(bayes_log_odds_update(0.5, {}), 0.5));

    // Exact analytic odds: prior 0.1 -> odds 1/9; LR=9 -> odds 1 -> posterior 0.5.
    assert(approx(bayes_log_odds_update(0.1, {9.0}), 0.5));

    // Sequential fusion equivalence (commutativity & associativity).
    const double p_fused = bayes_log_odds_update(0.2, {4.0, 2.0, 0.5});
    const double p_rev = bayes_log_odds_update(0.2, {0.5, 4.0, 2.0});
    const double p_step1 = bayes_log_odds_update(0.2, {4.0});
    const double p_step2 = bayes_log_odds_update(p_step1, {2.0});
    const double p_step3 = bayes_log_odds_update(p_step2, {0.5});
    // odds = (0.2/0.8) * (4 * 2 * 0.5) = 0.25 * 4 = 1.0 -> posterior 0.5.
    assert(approx(p_fused, 0.5));
    assert(approx(p_rev, 0.5));
    assert(approx(p_step3, 0.5));

    // Evidence strongly favoring H0 reduces posterior.
    const double p_low = bayes_log_odds_update(0.5, {0.1, 0.1});
    assert(approx(p_low, 1.0 / 101.0));

    // Extreme priors and likelihood ratios must clamp strictly inside (0, 1).
    const double p_hi_ext = bayes_log_odds_update(1.0, {1e100, 1e100});
    assert(p_hi_ext > 0.0 && p_hi_ext < 1.0 && p_hi_ext > 0.999999);

    const double p_lo_ext = bayes_log_odds_update(0.0, {0.0});
    assert(p_lo_ext > 0.0 && p_lo_ext < 1.0 && p_lo_ext < 1e-6);

    const double p_inf = bayes_log_odds_update(
        0.5, {std::numeric_limits<double>::infinity()});
    assert(p_inf > 0.0 && p_inf < 1.0 && std::isfinite(p_inf));

    // Invalid negative / NaN likelihood ratios are safely ignored.
    const double p_clean = bayes_log_odds_update(
        0.25, {-5.0, std::numeric_limits<double>::quiet_NaN(), 3.0});
    // odds = (0.25/0.75) * 3 = 1.0 -> 0.5.
    assert(approx(p_clean, 0.5));

    std::cout << "[PASS] bayes_log_odds_update\n";
}

void test_choose_defense_action_and_epistemic_guard() {
    const DefenseCostMatrix m; // default: Allow(0,100), LogOnly(1,60), RateLimit(5,20), Block(25,0)

    // Exact action regions when gates_confirmed_3of3 == true:
    auto d_allow = choose_defense_action(0.01, m, true);
    assert(d_allow.action == DefenseAction::Allow);
    assert(!d_allow.block_guard_triggered);
    assert(approx(d_allow.expected_cost, 1.0));

    auto d_log = choose_defense_action(0.05, m, true);
    assert(d_log.action == DefenseAction::LogOnly);
    assert(!d_log.block_guard_triggered);
    assert(approx(d_log.expected_cost, 1.0 + 59.0 * 0.05));

    auto d_rl = choose_defense_action(0.30, m, true);
    assert(d_rl.action == DefenseAction::RateLimit);
    assert(!d_rl.block_guard_triggered);
    assert(approx(d_rl.expected_cost, 5.0 + 15.0 * 0.30));

    auto d_block = choose_defense_action(0.80, m, true);
    assert(d_block.action == DefenseAction::Block);
    assert(!d_block.block_guard_triggered);
    assert(approx(d_block.expected_cost, 25.0 * 0.20));

    // Exact tie at p = 0.50: RateLimit (12.5) == Block (12.5) -> prefer less disruptive RateLimit.
    auto d_tie = choose_defense_action(0.50, m, true);
    assert(d_tie.action == DefenseAction::RateLimit);
    assert(approx(d_tie.expected_cost, 12.5));

    // HARD EPISTEMIC GUARD: even at posterior = 0.9999 (and 1.0), Block is
    // FORBIDDEN whenever gates_confirmed_3of3 == false!
    auto g_hi = choose_defense_action(0.9999, m, false);
    assert(g_hi.action != DefenseAction::Block);
    assert(g_hi.action == DefenseAction::RateLimit);
    assert(g_hi.block_guard_triggered);
    assert(approx(g_hi.expected_cost, 5.0 + 15.0 * 0.9999));

    auto g_one = choose_defense_action(1.0, m, false);
    assert(g_one.action != DefenseAction::Block);
    assert(g_one.action == DefenseAction::RateLimit);
    assert(g_one.block_guard_triggered);

    // Extreme cost matrix trying to force Block (benign cost 0, attack cost 0 vs 1e9):
    DefenseCostMatrix force_block;
    force_block.allow = {1e9, 1e9};
    force_block.log_only = {1e8, 1e8};
    force_block.rate_limit = {1e7, 1e7};
    force_block.block = {0.0, 0.0};
    auto g_forced = choose_defense_action(0.9999, force_block, false);
    assert(g_forced.action != DefenseAction::Block);
    assert(g_forced.action == DefenseAction::RateLimit);
    assert(g_forced.block_guard_triggered);

    // NaN posterior must fail safe (never Block).
    auto g_nan = choose_defense_action(std::numeric_limits<double>::quiet_NaN(), m, true);
    assert(g_nan.action == DefenseAction::Allow);
    assert(g_nan.action != DefenseAction::Block);

    // Action name helper sanity.
    assert(std::string(defense_action_name(DefenseAction::Allow)) == "Allow");
    assert(std::string(defense_action_name(DefenseAction::LogOnly)) == "LogOnly");
    assert(std::string(defense_action_name(DefenseAction::RateLimit)) == "RateLimit");
    assert(std::string(defense_action_name(DefenseAction::Block)) == "Block");

    std::cout << "[PASS] choose_defense_action (including 3/3 epistemic guard)\n";
}

void test_solve_stackelberg_2x2() {
    // 1. Zero-sum security game where optimal commitment is strictly mixed:
    //    D = [[1, -4], [-2, 1]], A = [[-1, 4], [2, -1]]
    //    Indifference: 2 - 3p = 5p - 1 => p* = 3/8 = 0.375, U_D = -7/8 = -0.875.
    const std::array<std::array<double, 2>, 2> d1 = {{{1.0, -4.0}, {-2.0, 1.0}}};
    const std::array<std::array<double, 2>, 2> a1 = {{{-1.0, 4.0}, {2.0, -1.0}}};
    auto s1 = solve_stackelberg_2x2(d1, a1);
    assert(s1.is_mixed);
    assert(approx(s1.p_defender_action0, 0.375));
    assert(approx(s1.defender_utility, -0.875));
    assert(approx(s1.attacker_utility, 0.875));

    // 2. Non-zero-sum SSE with favorable tie-breaking at indifference point:
    //    D = [[5, -10], [-2, 3]], A = [[-2, 5], [3, -1]]
    //    U_A(p, 0) = 3 - 5p, U_A(p, 1) = 6p - 1 => p* = 4/11.
    //    At p* = 4/11: U_D(p*, 0) = 6/11 > U_D(p*, 1) = -19/11.
    //    Attacker breaks tie in favor of Defender -> action 0.
    const std::array<std::array<double, 2>, 2> d2 = {{{5.0, -10.0}, {-2.0, 3.0}}};
    const std::array<std::array<double, 2>, 2> a2 = {{{-2.0, 5.0}, {3.0, -1.0}}};
    auto s2 = solve_stackelberg_2x2(d2, a2);
    assert(s2.is_mixed);
    assert(approx(s2.p_defender_action0, 4.0 / 11.0));
    assert(s2.attacker_best_response == 0);
    assert(approx(s2.defender_utility, 6.0 / 11.0));
    assert(approx(s2.attacker_utility, 13.0 / 11.0));
    // Verify strictly beats both pure strategies (p=0 -> -2, p=1 -> -10).
    assert(s2.defender_utility > -2.0 && s2.defender_utility > -10.0);

    // 3. Strictly dominant attacker strategy (always plays action 0):
    //    D = [[10, 0], [3, 100]], A = [[5, 0], [4, 1]]
    //    Defender plays p = 1.0 -> gets 10 (ignores unreachable 100 cell).
    const std::array<std::array<double, 2>, 2> d3 = {{{10.0, 0.0}, {3.0, 100.0}}};
    const std::array<std::array<double, 2>, 2> a3 = {{{5.0, 0.0}, {4.0, 1.0}}};
    auto s3 = solve_stackelberg_2x2(d3, a3);
    assert(!s3.is_mixed);
    assert(approx(s3.p_defender_action0, 1.0));
    assert(s3.attacker_best_response == 0);
    assert(approx(s3.defender_utility, 10.0));

    // 4. Completely indifferent attacker: SSE picks global max Defender cell.
    const std::array<std::array<double, 2>, 2> d4 = {{{1.0, 2.0}, {9.0, 4.0}}};
    const std::array<std::array<double, 2>, 2> a4 = {{{1.0, 1.0}, {1.0, 1.0}}};
    auto s4 = solve_stackelberg_2x2(d4, a4);
    assert(!s4.is_mixed);
    assert(approx(s4.p_defender_action0, 0.0));
    assert(s4.attacker_best_response == 0);
    assert(approx(s4.defender_utility, 9.0));

    // 5. Pure best strategy when slope favors boundary instead of interior root.
    //    D = [[10, 10], [0, 0]], A = [[0, 1], [1, 0]]
    //    Defender always gets 10 at p = 1 regardless of attacker choice.
    const std::array<std::array<double, 2>, 2> d5 = {{{10.0, 10.0}, {0.0, 0.0}}};
    const std::array<std::array<double, 2>, 2> a5 = {{{0.0, 1.0}, {1.0, 0.0}}};
    auto s5 = solve_stackelberg_2x2(d5, a5);
    assert(approx(s5.defender_utility, 10.0));

    std::cout << "[PASS] solve_stackelberg_2x2\n";
}

void test_conformal_risk_threshold() {
    // 1. Exact threshold verification (n = 9, B = 1.0, alpha = 0.30):
    //    Need (sum_{s > lambda} loss + 1.0) / 10 <= 0.30 => tail_loss <= 2.0.
    std::vector<double> scores = {0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9};
    std::vector<double> losses = {0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0, 1.0, 0.0};
    auto r1 = conformal_risk_threshold(scores, losses, 0.30);
    assert(r1.feasible);
    assert(r1.n_cal == 9);
    assert(approx(r1.lambda_hat, 0.6));
    assert(r1.n_exceeding == 3); // {0.7, 0.8, 0.9}
    assert(approx(r1.empirical_risk, 2.0 / 9.0));
    assert(approx(r1.guaranteed_risk, 0.30));
    assert(r1.guaranteed_risk <= 0.30 + 1e-12);

    // 2. Unsorted inputs produce identical result.
    std::vector<double> u_scores = {0.7, 0.1, 0.9, 0.6, 0.3, 0.8, 0.2, 0.5, 0.4};
    std::vector<double> u_losses = {1.0, 0.0, 0.0, 1.0, 0.0, 1.0, 0.0, 0.0, 0.0};
    auto r1b = conformal_risk_threshold(u_scores, u_losses, 0.30);
    assert(r1b.feasible && approx(r1b.lambda_hat, 0.6) && r1b.n_exceeding == 3);

    // 3. Tied scores are excluded atomically.
    std::vector<double> t_scores = {0.5, 0.5, 0.5, 0.9};
    std::vector<double> t_losses = {1.0, 1.0, 1.0, 0.0};
    // n = 4, alpha = 0.25 => need (tail + 1) / 5 <= 0.25 => tail <= 0.25.
    // Dropping all three 0.5s yields tail = 0.0, bound = 0.20 <= 0.25.
    auto r_tie = conformal_risk_threshold(t_scores, t_losses, 0.25);
    assert(r_tie.feasible);
    assert(approx(r_tie.lambda_hat, 0.5));
    assert(r_tie.n_exceeding == 1);
    assert(approx(r_tie.guaranteed_risk, 0.20));

    // 4. Infeasible alpha < B / (n + 1): for n = 9, min bound is 0.10.
    auto r_inf = conformal_risk_threshold(scores, losses, 0.05);
    assert(!r_inf.feasible);
    assert(std::isinf(r_inf.lambda_hat) && r_inf.lambda_hat > 0.0);
    assert(approx(r_inf.guaranteed_risk, 0.10));

    // 5. Trivially feasible alpha where even all calibration points satisfy bound.
    auto r_all = conformal_risk_threshold(scores, losses, 0.50);
    // (3.0 + 1.0) / 10 = 0.40 <= 0.50 -> lambda_hat = -inf.
    assert(r_all.feasible);
    assert(std::isinf(r_all.lambda_hat) && r_all.lambda_hat < 0.0);
    assert(r_all.n_exceeding == 9);
    assert(approx(r_all.guaranteed_risk, 0.40));

    // 6. Mismatched sizes fail safely as infeasible.
    auto r_bad = conformal_risk_threshold({0.1, 0.2}, {0.5}, 0.50);
    assert(!r_bad.feasible);
    assert(std::isinf(r_bad.lambda_hat) && r_bad.lambda_hat > 0.0);

    // 7. Empty calibration set.
    auto r_empty = conformal_risk_threshold({}, {}, 0.50);
    assert(!r_empty.feasible && r_empty.n_cal == 0);
    auto r_empty_ok = conformal_risk_threshold({}, {}, 1.0);
    assert(r_empty_ok.feasible && r_empty_ok.n_cal == 0);

    std::cout << "[PASS] conformal_risk_threshold\n";
}

} // namespace

int main() {
    test_bayes_log_odds_update();
    test_choose_defense_action_and_epistemic_guard();
    test_solve_stackelberg_2x2();
    test_conformal_risk_threshold();
    std::cout << "All BayesDefense tests passed.\n";
    return 0;
}
