#include "whitedns/core/StabilityCtrl.h"

#include <cassert>
#include <cmath>
#include <iostream>
#include <limits>
#include <vector>

using namespace whitedns::core;

namespace {

bool approx(double a, double b, double tol = 1e-6) {
    return std::abs(a - b) <= tol;
}

void test_average_dwell_time_guard() {
    // ADT(tau_a = 10s, N0 = 2): at most 2 + (t - t0) / 10 switches in any [t0, t].
    AverageDwellTimeGuard guard(10.0, 2.0);
    assert(guard.remaining_switches() == 2);
    assert(guard.can_switch(0.0));
    assert(guard.record_switch(0.0));
    assert(guard.remaining_switches() == 1);
    assert(guard.can_switch(0.0));
    assert(guard.record_switch(0.0));
    assert(guard.remaining_switches() == 0);
    assert(!guard.can_switch(0.0));
    assert(!guard.record_switch(0.0));
    assert(guard.total_switches() == 2);
    assert(guard.rejected_switches() == 1);

    // At t = 5s: budget is 2 + 0.5 = 2.5 => floor(2.5) - 2 = 0 remaining.
    assert(guard.remaining_switches(5.0) == 0);
    assert(!guard.can_switch(5.0));

    // At t = 10s: budget is 2 + 1.0 = 3 => 1 remaining switch allowed.
    assert(guard.remaining_switches(10.0) == 1);
    assert(guard.can_switch(10.0));
    assert(guard.record_switch(10.0));
    assert(guard.remaining_switches(10.0) == 0);
    assert(!guard.can_switch(10.0));

    // Earliest next allowed switch is t = 20s.
    assert(approx(guard.next_allowed_time(), 20.0));
    assert(!guard.can_switch(19.9));
    assert(guard.can_switch(20.0));
    assert(guard.record_switch(20.0));
    assert(guard.total_switches() == 4);

    // After long quiet period, remaining switches caps at floor(N0) = 2.
    assert(guard.remaining_switches(1000.0) == 2);
    assert(guard.record_switch(1000.0));
    // Pruning should keep history tiny after long idle.
    assert(guard.history_size() == 1);
    assert(guard.switches_in_window(1000.0, 5.0) == 1);

    // Stability bound helper from arXiv:2405.03560: tau_a > ln(mu) / lambda.
    assert(approx(AverageDwellTimeGuard::min_stable_tau_a(std::exp(2.0), 0.5), 4.0));
    assert(std::isinf(AverageDwellTimeGuard::min_stable_tau_a(0.5, 1.0)));

    // Minimum dwell time enforcement alongside ADT.
    AverageDwellTimeGuard min_dwell_guard(2.0, 3.0, 5.0);
    assert(min_dwell_guard.record_switch(0.0));
    assert(!min_dwell_guard.can_switch(4.9));
    assert(min_dwell_guard.remaining_switches(4.9) == 0);
    assert(min_dwell_guard.can_switch(5.0));
    assert(min_dwell_guard.record_switch(5.0));
    assert(min_dwell_guard.total_switches() == 2);

    // Finite rolling window guard.
    AverageDwellTimeGuard win_guard(10.0, 2.0, 0.0, 15.0);
    assert(win_guard.record_switch(0.0));
    assert(win_guard.record_switch(0.0));
    assert(!win_guard.can_switch(5.0));
    // Once t > 15s, old switches at t = 0 expire from rolling window.
    assert(win_guard.remaining_switches(16.0) == 2);
    assert(win_guard.record_switch(16.0));
    assert(win_guard.history_size() == 1);

    win_guard.reset();
    assert(win_guard.total_switches() == 0);
    assert(win_guard.history_size() == 0);
    assert(win_guard.remaining_switches() == 2);

    std::cout << "[PASS] AverageDwellTimeGuard\n";
}

void test_lyapunov_dpp_scheduler() {
    // Two virtual queues: Q0 = pending threat backlog, Q1 = drop-rate / query-budget excess.
    LyapunovDppScheduler dpp(2, 1.0);
    assert(dpp.num_queues() == 2);
    assert(approx(dpp.lyapunov(), 0.0));

    // Action 0: abstain (cost=0, arrival=[1, 0], service=[0, 1]) -> keeps Q0 growing, clears Q1.
    // Action 1: mitigate (cost=2, arrival=[1, 0.8], service=[2, 0.5]) -> drains Q0, adds Q1 drift.
    DppAction abstain{0.0, {1.0, 0.0}, {0.0, 1.0}};
    DppAction mitigate{2.0, {1.0, 0.8}, {2.0, 0.5}};
    const std::vector<DppAction> actions = {abstain, mitigate};

    // Initially Q = [0, 0]: abstain has lower penalty (0 vs 2).
    auto d0 = dpp.step(actions);
    assert(d0.valid && d0.action_index == 0);
    assert(approx(dpp.queue(0), 1.0));
    assert(approx(dpp.queue(1), 0.0));
    assert(approx(d0.lyapunov_before, 0.0));
    assert(approx(d0.lyapunov_after, 0.5));
    assert(approx(d0.drift, 0.5));

    // Q = [1, 0]: obj(abstain)=0 + 1*1=1; obj(mitigate)=2 + 1*(-1)=1. Tie keeps first (abstain).
    auto d1 = dpp.step(actions);
    assert(d1.action_index == 0);
    assert(approx(dpp.queue(0), 2.0));

    // Q = [2, 0]: obj(abstain)=2; obj(mitigate)=2 + 2*(-1)=0 => MUST choose mitigate!
    auto d2 = dpp.step(actions);
    assert(d2.action_index == 1);
    assert(approx(d2.objective, 0.0));
    assert(approx(dpp.queue(0), 1.0));
    assert(approx(dpp.queue(1), 0.3));

    // Verify empty actions handled safely.
    auto empty_dec = dpp.step({});
    assert(!empty_dec.valid);

    // Verify V tradeoff (arXiv:1001.0960 / 1412.0791): larger V lowers mean cost,
    // raises mean queue backlog while staying bounded.
    auto run_sim = [](double v) {
        LyapunovDppScheduler s(1, v);
        // Queue tracks excess drop/budget rate; low-cost action increases queue,
        // high-cost action drains queue.
        DppAction cheap{0.2, {0.9}, {0.5}};
        DppAction safe{2.0, {0.2}, {0.8}};
        std::vector<DppAction> opts = {cheap, safe};
        for (int t = 0; t < 400; ++t) {
            s.step(opts);
        }
        return std::pair<double, double>{s.mean_cost(), s.mean_queue(0)};
    };
    auto small_v = run_sim(1.0);
    auto large_v = run_sim(50.0);
    assert(large_v.first <= small_v.first + 0.05);
    assert(large_v.second > small_v.second);
    assert(std::isfinite(large_v.second));

    // Verify optimistic LCB cost helper (arXiv:2509.03762).
    double lcb_few = LyapunovDppScheduler::optimistic_cost_lcb(1.0, 2, 100, 2.0);
    double lcb_many = LyapunovDppScheduler::optimistic_cost_lcb(1.0, 200, 100, 2.0);
    assert(lcb_few >= 0.0 && lcb_few < lcb_many && lcb_many <= 1.0);

    std::cout << "[PASS] LyapunovDppScheduler\n";
}

void test_receding_horizon_mpc_1d() {
    // 1. Exact closed-form H=1 check (unconstrained interior optimum).
    {
        MpcConfig cfg;
        cfg.horizon = 1;
        cfg.dt_sec = 1.0;
        cfg.w_q = 2.0;
        cfg.w_u = 1.0;
        cfg.delta_max = 50.0;
        cfg.u_min = 0.0;
        cfg.u_max = 200.0;
        cfg.q_ref = 10.0;
        RecedingHorizonMpc1D mpc(cfg);

        // q0=20, u0=10, lam=15 => e0 = 20 + (15-10)*1 - 10 = 15
        // exact du* = (w_q * dt * e0) / (w_q * dt^2 + w_u) = 30 / 3 = 10.0
        auto sol = mpc.solve(20.0, 10.0, 15.0);
        assert(approx(sol.delta_u, 10.0, 1e-6));
        assert(approx(sol.next_u, 20.0, 1e-6));
        assert(approx(sol.q_plan[0], 15.0, 1e-6));
        assert(!sol.constrained);
    }

    // 2. H=1 constrained delta_max saturation.
    {
        MpcConfig cfg;
        cfg.horizon = 1;
        cfg.w_q = 2.0;
        cfg.w_u = 1.0;
        cfg.delta_max = 4.0;
        cfg.u_min = 0.0;
        cfg.u_max = 200.0;
        cfg.q_ref = 0.0;
        RecedingHorizonMpc1D mpc(cfg);

        auto sol = mpc.solve(50.0, 10.0, 20.0);
        assert(approx(sol.delta_u, 4.0, 1e-6));
        assert(approx(sol.next_u, 14.0, 1e-6));
        assert(sol.constrained);
    }

    // 3. H=1 queue-empty kink exactness (clamp_queue_nonneg).
    {
        MpcConfig cfg;
        cfg.horizon = 1;
        cfg.dt_sec = 1.0;
        cfg.w_q = 10.0;
        cfg.w_u = 1.0;
        cfg.delta_max = 50.0;
        cfg.u_min = 0.0;
        cfg.u_max = 100.0;
        cfg.q_ref = 0.0;
        cfg.clamp_queue_nonneg = true;
        RecedingHorizonMpc1D mpc(cfg);

        // q0=5, u0=0, lam=0 => q1 hits 0 at du = 5. Any du > 5 wastes control effort!
        auto sol = mpc.solve(5.0, 0.0, 0.0);
        assert(sol.delta_u <= 5.0 + 1e-6);
        assert(approx(sol.q_plan[0], 0.0, 0.5));
        assert(sol.objective <= mpc.evaluate_cost(5.0, 0.0, {0.0}, {10.0}));
    }

    // 4. Multi-step H=6 closed-loop stabilization + beats zero/naive baseline.
    {
        MpcConfig cfg;
        cfg.horizon = 6;
        cfg.dt_sec = 1.0;
        cfg.w_q = 1.0;
        cfg.w_u = 0.5;
        cfg.delta_max = 8.0;
        cfg.u_min = 0.0;
        cfg.u_max = 100.0;
        cfg.q_ref = 5.0;
        cfg.clamp_queue_nonneg = true;
        RecedingHorizonMpc1D mpc(cfg);

        auto sol = mpc.solve(40.0, 5.0, 15.0);
        assert(sol.delta_u_plan.size() == 6);
        assert(sol.u_plan.size() == 6);
        assert(sol.q_plan.size() == 6);

        // Verify all actuator and rate-change constraints strictly satisfied.
        double u_prev = 5.0;
        for (size_t h = 0; h < 6; ++h) {
            assert(std::abs(sol.delta_u_plan[h]) <= cfg.delta_max + 1e-9);
            assert(sol.u_plan[h] >= cfg.u_min - 1e-9 && sol.u_plan[h] <= cfg.u_max + 1e-9);
            assert(sol.q_plan[h] >= -1e-9);
            assert(approx(sol.u_plan[h] - u_prev, sol.delta_u_plan[h], 1e-6));
            u_prev = sol.u_plan[h];
        }

        // Must strictly beat doing nothing (delta_u = 0).
        double zero_cost = mpc.evaluate_cost(40.0, 5.0, std::vector<double>(6, 15.0), std::vector<double>(6, 0.0));
        assert(sol.objective < zero_cost);

        // Simulate closed-loop receding horizon: queue must converge near q_ref = 5.0.
        double q = 40.0;
        double u = 5.0;
        for (int t = 0; t < 25; ++t) {
            auto step_sol = mpc.solve(q, u, 15.0);
            u = step_sol.next_u;
            q = std::max(0.0, q + (15.0 - u) * cfg.dt_sec);
        }
        assert(std::abs(q - cfg.q_ref) < 1.0);
        assert(std::abs(u - 15.0) < 1.0);
    }

    // 5. Unconstrained multi-step matches exact optimality (no perturbation improves cost).
    {
        MpcConfig cfg;
        cfg.horizon = 4;
        cfg.dt_sec = 0.5;
        cfg.w_q = 2.0;
        cfg.w_u = 0.3;
        cfg.delta_max = 100.0;
        cfg.u_min = 0.0;
        cfg.u_max = 500.0;
        cfg.q_ref = 10.0;
        cfg.clamp_queue_nonneg = false;
        RecedingHorizonMpc1D mpc(cfg);

        const std::vector<double> lam = {20.0, 22.0, 18.0, 15.0};
        auto sol = mpc.solve(18.0, 12.0, lam);
        assert(!sol.constrained);
        for (size_t h = 0; h < 4; ++h) {
            for (double eps : {-0.05, 0.05}) {
                auto pert = sol.delta_u_plan;
                pert[h] += eps;
                double pc = mpc.evaluate_cost(18.0, 12.0, lam, pert);
                assert(sol.objective <= pc + 1e-6);
            }
        }
    }

    std::cout << "[PASS] RecedingHorizonMpc1D\n";
}

void test_control_barrier_filter() {
    // Safe set h(x) = 100 - x >= 0, gamma = 0.5.
    // Default single integrator x_dot = u => u <= 0.5 * (100 - x).
    ControlBarrierFilter cbf(100.0, 0.5);
    assert(approx(cbf.barrier(80.0), 20.0));
    assert(cbf.is_safe(100.0));
    assert(!cbf.is_safe(101.0));

    // Safe nominal action passes through unmodified.
    auto r1 = cbf.filter(80.0, 5.0);
    assert(!r1.intervened);
    assert(r1.feasible && r1.safe_set_member);
    assert(approx(r1.u_safe, 5.0));
    assert(approx(r1.u_bound, 10.0));
    assert(r1.cbf_lhs >= -1e-9);

    // Unsafe nominal action is projected exactly onto boundary u = gamma * h(x).
    auto r2 = cbf.filter(80.0, 50.0);
    assert(r2.intervened);
    assert(r2.feasible && r2.safe_set_member);
    assert(approx(r2.u_safe, 10.0));
    assert(approx(r2.cbf_lhs, 0.0));

    // At boundary x = 100, h = 0 => any positive u is clamped to 0.
    auto r3 = cbf.filter(100.0, 12.0);
    assert(r3.intervened && r3.feasible);
    assert(approx(r3.u_safe, 0.0));

    // Outside safe set x = 110, h = -10 => u <= -5 actively pulls x back toward safe set.
    auto r4 = cbf.filter(110.0, 3.0);
    assert(r4.intervened && r4.feasible && !r4.safe_set_member);
    assert(approx(r4.u_safe, -5.0));
    assert(approx(r4.cbf_lhs, 0.0));

    // Forward-invariance Euler rollout stays <= x_max forever under aggressive u_nom.
    double x = 20.0;
    const double dt = 0.1;
    for (int k = 0; k < 200; ++k) {
        auto rf = cbf.filter(x, 1000.0);
        assert(rf.feasible);
        x += rf.u_safe * dt;
        assert(x <= 100.0 + 1e-6);
    }

    // Actuator bounds conflict makes CBF infeasible and reports feasible = false.
    ControlBarrierFilter bounded(100.0, 0.5, 0.0, 50.0);
    auto r5 = bounded.filter(110.0, 10.0); // requires u <= -5, actuator floor is 0
    assert(!r5.feasible);
    assert(approx(r5.u_safe, 0.0));

    // General control-affine dynamics with drift f(x) = 4, g(x) = 2:
    // need 4 + 2*u <= 0.5*(100 - 80) = 10 => u <= 3.
    auto r6 = cbf.filter(80.0, 10.0, 4.0, 2.0);
    assert(r6.intervened && r6.feasible);
    assert(approx(r6.u_safe, 3.0));
    assert(approx(r6.cbf_lhs, 0.0));

    // Negative control gain g(x) = -2: need 0 + (-2)*u <= 10 => u >= -5.
    auto r7 = cbf.filter(80.0, -20.0, 0.0, -2.0);
    assert(r7.intervened && r7.feasible);
    assert(approx(r7.u_safe, -5.0));
    assert(approx(r7.cbf_lhs, 0.0));

    std::cout << "[PASS] ControlBarrierFilter\n";
}

} // namespace

int main() {
    test_average_dwell_time_guard();
    test_lyapunov_dpp_scheduler();
    test_receding_horizon_mpc_1d();
    test_control_barrier_filter();
    std::cout << "[PASS] All StabilityCtrl tests passed.\n";
    return 0;
}
