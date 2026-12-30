#ifndef WHITEDNS_CORE_STABILITY_CTRL_H
#define WHITEDNS_CORE_STABILITY_CTRL_H

#include <cstddef>
#include <deque>
#include <limits>
#include <vector>

namespace whitedns::core {

// Closed-loop control & stability primitives for WhiteDNS (docs/labs/control-math.md Section 1).
// Portable zero-dependency C++17 (no __uint128_t, MSVC/GCC/Clang clean).
// Complements (does not duplicate) HysteresisController in FabricMath.h.

// ---------------------------------------------------------------------------
// 1. Average Dwell-Time (ADT) Guard (arXiv:2405.03560, arXiv:2411.12939)
// ---------------------------------------------------------------------------
// Enforces N_sigma(t0, t) <= N0 + (t - t0) / tau_a for every interval [t0, t]
// over the rolling switch history, plus optional per-switch minimum dwell time.
class AverageDwellTimeGuard {
public:
    // tau_a_sec: average dwell time (> 0).
    // n0: chatter bound (>= 1.0).
    // min_dwell_sec: optional hard minimum spacing between consecutive switches (>= 0).
    // window_sec: if > 0, prune switch history older than window_sec;
    //             if <= 0, retain exact non-redundant global ADT history.
    AverageDwellTimeGuard(double tau_a_sec,
                          double n0 = 1.0,
                          double min_dwell_sec = 0.0,
                          double window_sec = 0.0);

    // Returns true iff recording a switch at now_sec satisfies ADT (and min_dwell_sec).
    bool can_switch(double now_sec) const;

    // Attempts to record a switch at now_sec. Returns true if accepted and recorded,
    // false if rejected by ADT or minimum dwell-time constraint.
    bool record_switch(double now_sec);

    // Number of immediate switches currently allowed at the last observed timestamp.
    size_t remaining_switches() const;

    // Number of immediate switches currently allowed at now_sec.
    size_t remaining_switches(double now_sec) const;

    // Number of recorded switches within [now_sec - window_sec, now_sec].
    size_t switches_in_window(double now_sec, double window_sec) const;

    // Earliest timestamp >= last observed time at which can_switch() becomes true.
    double next_allowed_time() const;

    // Stability threshold from multiple Lyapunov functions (arXiv:2405.03560):
    // requires tau_a > ln(mu) / lambda for mu >= 1, lambda > 0.
    static double min_stable_tau_a(double mu, double lambda);

    void reset();

    double tau_a() const { return tau_a_sec_; }
    double n0() const { return n0_; }
    double min_dwell_sec() const { return min_dwell_sec_; }
    double window_sec() const { return window_sec_; }
    size_t history_size() const { return switch_times_.size(); }
    size_t total_switches() const { return total_switches_; }
    size_t rejected_switches() const { return rejected_switches_; }

private:
    double tau_a_sec_ = 1.0;
    double n0_ = 1.0;
    double min_dwell_sec_ = 0.0;
    double window_sec_ = 0.0;
    bool has_clock_ = false;
    double last_now_sec_ = 0.0;
    size_t total_switches_ = 0;
    size_t rejected_switches_ = 0;
    std::deque<double> switch_times_;

    void prune_for_time(double now_sec);
    size_t effective_start_index(double now_sec) const;
};

// ---------------------------------------------------------------------------
// 2. Lyapunov Drift-Plus-Penalty (DPP) Virtual-Queue Scheduler
//    (arXiv:1001.0960, arXiv:1412.0791, arXiv:2509.03762)
// ---------------------------------------------------------------------------
// Selects action minimizing:
//     V * cost(a) + sum_k Q_k(t) * (a_k - b_k)
// and updates virtual queues:
//     Q_k(t+1) = max(0, Q_k(t) + a_k - b_k).
struct DppAction {
    double cost = 0.0;
    std::vector<double> arrivals; // a_k: demand/backlog added to queue k
    std::vector<double> service;  // b_k: capacity/budget subtracted from queue k
};

struct DppDecision {
    size_t action_index = 0;
    double objective = 0.0;       // V * cost(a) + sum_k Q_k(t) * (a_k - b_k)
    double lyapunov_before = 0.0; // 0.5 * sum_k Q_k(t)^2
    double lyapunov_after = 0.0;  // 0.5 * sum_k Q_k(t+1)^2
    double drift = 0.0;           // lyapunov_after - lyapunov_before
    double cost = 0.0;
    bool valid = false;
};

class LyapunovDppScheduler {
public:
    LyapunovDppScheduler(size_t num_queues, double v_param = 1.0);

    // Evaluates the DPP objective for a single action without mutating queues.
    double objective(const DppAction& action) const;

    // Returns the index of the action minimizing V * cost(a) + sum_k Q_k * (a_k - b_k).
    // Returns actions.size() if actions is empty or all actions are non-finite.
    size_t select_action(const std::vector<DppAction>& actions) const;

    // Applies queue update Q_k(t+1) = max(0, Q_k(t) + a_k - b_k) and advances slot counter.
    void update(const DppAction& chosen);

    // Convenience: select optimal action from candidates and apply its queue update.
    DppDecision step(const std::vector<DppAction>& actions);

    // Optimistic lower-confidence-bound cost estimate (arXiv:2509.03762):
    // max(0, mean_cost - sqrt(beta * ln(max(2, t)) / max(1, pulls))).
    static double optimistic_cost_lcb(double mean_cost,
                                      size_t pulls,
                                      size_t slot,
                                      double beta = 2.0);

    // Quadratic Lyapunov energy L(Q) = 0.5 * sum_k Q_k^2.
    double lyapunov() const;

    double queue(size_t k) const;
    const std::vector<double>& queues() const { return queues_; }
    void set_queue(size_t k, double value);

    double mean_queue(size_t k) const;
    double mean_cost() const;
    double total_cost() const { return total_cost_; }
    size_t num_queues() const { return queues_.size(); }
    size_t slots() const { return slots_; }
    double v_param() const { return v_param_; }
    void set_v_param(double v_param);

    void reset();

private:
    double v_param_ = 1.0;
    size_t slots_ = 0;
    double total_cost_ = 0.0;
    std::vector<double> queues_;
    std::vector<double> sum_queues_;
};

// ---------------------------------------------------------------------------
// 3. Receding-Horizon 1D Constrained MPC (arXiv:2402.18516, arXiv:1804.06750)
// ---------------------------------------------------------------------------
// Optimizes rate-limit adjustments delta_u_h in [-delta_max, delta_max] over
// horizon H minimizing:
//     sum_{h=1}^{H} [ w_q * (q_h - q_ref)^2 + w_u * (delta_u_h)^2 ]
// subject to:
//     u_h = clamp(u_{h-1} + delta_u_h, u_min, u_max)
//     q_h = max(0, q_{h-1} + (lambda_h - u_h) * dt)  (or linear when clamp_queue_nonneg == false).
struct MpcConfig {
    size_t horizon = 5;
    double dt_sec = 1.0;
    double w_q = 1.0;
    double w_u = 0.25;
    double delta_max = 10.0;
    double u_min = 0.0;
    double u_max = 1000.0;
    double q_ref = 0.0;
    bool clamp_queue_nonneg = true;
    size_t grid_points = 41;
};

struct MpcSolution {
    double delta_u = 0.0;             // Optimal first move delta_u_1
    double next_u = 0.0;              // u_1 after applying delta_u_1 and box clamp
    double objective = 0.0;           // Total horizon cost
    std::vector<double> delta_u_plan; // Length H
    std::vector<double> u_plan;       // Length H (u_1 .. u_H)
    std::vector<double> q_plan;       // Length H (q_1 .. q_H)
    bool constrained = false;         // True if delta_max or u_min/u_max bound is active
};

class RecedingHorizonMpc1D {
public:
    explicit RecedingHorizonMpc1D(const MpcConfig& config = MpcConfig{});

    // Solve with constant predicted arrival rate over the entire horizon.
    MpcSolution solve(double q0, double u0, double predicted_arrival) const;

    // Solve with per-step predicted arrival rates (padded with last value or 0 if shorter).
    MpcSolution solve(double q0, double u0, const std::vector<double>& predicted_arrivals) const;

    // Roll out dynamics and compute the exact horizon cost for a candidate delta_u sequence.
    double evaluate_cost(double q0,
                         double u0,
                         const std::vector<double>& predicted_arrivals,
                         const std::vector<double>& delta_u_plan,
                         std::vector<double>* u_out = nullptr,
                         std::vector<double>* q_out = nullptr) const;

    const MpcConfig& config() const { return cfg_; }

private:
    MpcConfig cfg_;
};

// ---------------------------------------------------------------------------
// 4. Scalar Control Barrier Function (CBF) Safety Filter
// ---------------------------------------------------------------------------
// Safe set: h(x) = x_max - x >= 0.
// Control-affine dynamics: x_dot = f(x) + g(x) * u  (default f=0, g=1).
// Projects u_nom onto the closest u in [u_min, u_max] satisfying:
//     h_dot(x, u) + gamma * h(x) >= 0
// <=> -(f(x) + g(x) * u) + gamma * (x_max - x) >= 0.
struct CbfResult {
    double u_safe = 0.0;          // Filtered control output
    double h = 0.0;               // h(x) = x_max - x
    double h_dot = 0.0;           // -(f(x) + g(x) * u_safe)
    double cbf_lhs = 0.0;         // h_dot + gamma * h (>= 0 when feasible)
    double u_bound = 0.0;         // Upper bound on u if g > 0, lower bound if g < 0, NaN if g == 0
    bool intervened = false;      // True if u_safe differs from u_nom
    bool safe_set_member = true;  // True if h(x) >= 0
    bool feasible = true;         // True if cbf_lhs >= 0 holds after actuator bounds
};

class ControlBarrierFilter {
public:
    ControlBarrierFilter(double x_max,
                         double gamma,
                         double u_min = -std::numeric_limits<double>::infinity(),
                         double u_max = std::numeric_limits<double>::infinity());

    // Barrier value h(x) = x_max - x.
    double barrier(double x) const { return x_max_ - x; }

    // True iff x lies in the safe set h(x) >= 0.
    bool is_safe(double x) const { return barrier(x) >= 0.0; }

    // Project proposed control u_nom onto the CBF-invariant safe control set.
    CbfResult filter(double x, double u_nom, double f_x = 0.0, double g_x = 1.0) const;

    double x_max() const { return x_max_; }
    double gamma() const { return gamma_; }
    double u_min() const { return u_min_; }
    double u_max() const { return u_max_; }

private:
    double x_max_ = 0.0;
    double gamma_ = 1.0;
    double u_min_ = -std::numeric_limits<double>::infinity();
    double u_max_ = std::numeric_limits<double>::infinity();
};

} // namespace whitedns::core

#endif // WHITEDNS_CORE_STABILITY_CTRL_H
