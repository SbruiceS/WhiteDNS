#include "whitedns/core/StabilityCtrl.h"

#include <algorithm>
#include <cmath>
#include <limits>

namespace whitedns::core {

namespace {

constexpr double kEps = 1e-9;

double clamp_val(double v, double lo, double hi) {
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

// Solves SPD linear system A * x = b in-place using Cholesky factorization (n x n row-major).
// Returns false if A is not numerically positive definite.
bool solve_cholesky(std::vector<double> a, std::vector<double> b, size_t n, std::vector<double>& x) {
    if (n == 0 || a.size() != n * n || b.size() != n) return false;
    std::vector<double> l(n * n, 0.0);
    for (size_t i = 0; i < n; ++i) {
        for (size_t j = 0; j <= i; ++j) {
            double sum = a[i * n + j];
            for (size_t k = 0; k < j; ++k) {
                sum -= l[i * n + k] * l[j * n + k];
            }
            if (i == j) {
                if (!std::isfinite(sum) || sum <= 1e-12) return false;
                l[i * n + j] = std::sqrt(sum);
            } else {
                l[i * n + j] = sum / l[j * n + j];
            }
        }
    }
    // Forward substitution: L * y = b
    std::vector<double> y(n, 0.0);
    for (size_t i = 0; i < n; ++i) {
        double sum = b[i];
        for (size_t k = 0; k < i; ++k) sum -= l[i * n + k] * y[k];
        y[i] = sum / l[i * n + i];
    }
    // Back substitution: L^T * x = y
    x.assign(n, 0.0);
    for (size_t ii = n; ii > 0; --ii) {
        size_t i = ii - 1;
        double sum = y[i];
        for (size_t k = i + 1; k < n; ++k) sum -= l[k * n + i] * x[k];
        x[i] = sum / l[i * n + i];
    }
    return true;
}

} // namespace

// ===========================================================================
// 1. AverageDwellTimeGuard
// ===========================================================================

AverageDwellTimeGuard::AverageDwellTimeGuard(double tau_a_sec,
                                             double n0,
                                             double min_dwell_sec,
                                             double window_sec)
    : tau_a_sec_((std::isfinite(tau_a_sec) && tau_a_sec > 0.0) ? tau_a_sec : 1.0),
      n0_((std::isfinite(n0) && n0 >= 1.0) ? n0 : 1.0),
      min_dwell_sec_((std::isfinite(min_dwell_sec) && min_dwell_sec > 0.0) ? min_dwell_sec : 0.0),
      window_sec_((std::isfinite(window_sec) && window_sec > 0.0) ? window_sec : 0.0) {}

void AverageDwellTimeGuard::prune_for_time(double now_sec) {
    if (!std::isfinite(now_sec)) return;
    if (window_sec_ > 0.0) {
        while (!switch_times_.empty() && (now_sec - switch_times_.front()) > window_sec_ + kEps) {
            switch_times_.pop_front();
        }
    }
    // Exact dominance pruning for global ADT: if (now - s_0) / tau_a >= k,
    // then for every future t >= now, the constraint at s_0 is strictly implied
    // by the constraint on newly added switches starting at >= now.
    while (!switch_times_.empty()) {
        const double elapsed = now_sec - switch_times_.front();
        const double count = static_cast<double>(switch_times_.size());
        if (elapsed >= count * tau_a_sec_ + kEps) {
            switch_times_.pop_front();
        } else {
            break;
        }
    }
}

size_t AverageDwellTimeGuard::effective_start_index(double now_sec) const {
    if (window_sec_ <= 0.0) return 0;
    size_t idx = 0;
    while (idx < switch_times_.size() && (now_sec - switch_times_[idx]) > window_sec_ + kEps) {
        ++idx;
    }
    return idx;
}

size_t AverageDwellTimeGuard::remaining_switches() const {
    if (!has_clock_) {
        return static_cast<size_t>(std::floor(n0_ + kEps));
    }
    return remaining_switches(last_now_sec_);
}

size_t AverageDwellTimeGuard::remaining_switches(double now_sec) const {
    if (!std::isfinite(now_sec)) return 0;

    double best = std::floor(n0_ + kEps);
    if (best <= 0.0) return 0;

    const size_t n = switch_times_.size();
    const size_t start = effective_start_index(now_sec);

    if (min_dwell_sec_ > 0.0 && start < n) {
        if ((now_sec - switch_times_.back()) + kEps < min_dwell_sec_) {
            return 0;
        }
    }

    for (size_t i = start; i < n; ++i) {
        // Count switches in [switch_times_[i], now_sec] if m switches are added at now_sec.
        const double elapsed = std::max(0.0, now_sec - switch_times_[i]);
        const double existing = static_cast<double>(n - i);
        const double allowed_total = std::floor(n0_ + (elapsed / tau_a_sec_) + kEps);
        const double room = allowed_total - existing;
        if (room < best) best = room;
        if (best <= 0.0) return 0;
    }

    // With non-zero min_dwell_sec, at most 1 immediate switch can occur at now_sec.
    if (min_dwell_sec_ > 0.0 && best > 1.0) {
        return 1;
    }
    return static_cast<size_t>(best);
}

bool AverageDwellTimeGuard::can_switch(double now_sec) const {
    return remaining_switches(now_sec) >= 1;
}

bool AverageDwellTimeGuard::record_switch(double now_sec) {
    if (!std::isfinite(now_sec)) {
        ++rejected_switches_;
        return false;
    }
    if (!has_clock_ || now_sec > last_now_sec_) {
        has_clock_ = true;
        last_now_sec_ = now_sec;
        prune_for_time(now_sec);
    }

    if (!can_switch(now_sec)) {
        ++rejected_switches_;
        return false;
    }

    // Maintain non-decreasing timestamp order even if a caller passes a slightly earlier time.
    if (switch_times_.empty() || now_sec >= switch_times_.back()) {
        switch_times_.push_back(now_sec);
    } else {
        auto it = std::upper_bound(switch_times_.begin(), switch_times_.end(), now_sec);
        switch_times_.insert(it, now_sec);
    }
    ++total_switches_;
    return true;
}

size_t AverageDwellTimeGuard::switches_in_window(double now_sec, double window_sec) const {
    if (!std::isfinite(now_sec) || !std::isfinite(window_sec) || window_sec < 0.0) {
        return 0;
    }
    const double lo = now_sec - window_sec;
    size_t count = 0;
    for (double ts : switch_times_) {
        if (ts >= lo - kEps && ts <= now_sec + kEps) {
            ++count;
        }
    }
    return count;
}

double AverageDwellTimeGuard::next_allowed_time() const {
    if (!has_clock_) return 0.0;
    double t_min = last_now_sec_;
    if (can_switch(t_min)) return t_min;

    const size_t n = switch_times_.size();
    const size_t start = effective_start_index(last_now_sec_);

    if (min_dwell_sec_ > 0.0 && start < n) {
        t_min = std::max(t_min, switch_times_.back() + min_dwell_sec_);
    }

    for (size_t i = start; i < n; ++i) {
        const double needed = static_cast<double>(n - i + 1) - n0_;
        if (needed > 0.0) {
            double req_t = switch_times_[i] + needed * tau_a_sec_;
            if (window_sec_ > 0.0) {
                req_t = std::min(req_t, switch_times_[i] + window_sec_);
            }
            if (req_t > t_min) t_min = req_t;
        }
    }
    return t_min;
}

double AverageDwellTimeGuard::min_stable_tau_a(double mu, double lambda) {
    if (!std::isfinite(mu) || !std::isfinite(lambda) || mu < 1.0 || lambda <= 0.0) {
        return std::numeric_limits<double>::infinity();
    }
    return std::log(mu) / lambda;
}

void AverageDwellTimeGuard::reset() {
    has_clock_ = false;
    last_now_sec_ = 0.0;
    total_switches_ = 0;
    rejected_switches_ = 0;
    switch_times_.clear();
}

// ===========================================================================
// 2. LyapunovDppScheduler
// ===========================================================================

LyapunovDppScheduler::LyapunovDppScheduler(size_t num_queues, double v_param)
    : v_param_((std::isfinite(v_param) && v_param >= 0.0) ? v_param : 1.0),
      queues_(num_queues, 0.0),
      sum_queues_(num_queues, 0.0) {}

double LyapunovDppScheduler::objective(const DppAction& action) const {
    if (!std::isfinite(action.cost)) {
        return std::numeric_limits<double>::infinity();
    }
    double score = v_param_ * action.cost;
    for (size_t k = 0; k < queues_.size(); ++k) {
        const double a_k = (k < action.arrivals.size()) ? action.arrivals[k] : 0.0;
        const double b_k = (k < action.service.size()) ? action.service[k] : 0.0;
        if (!std::isfinite(a_k) || !std::isfinite(b_k)) {
            return std::numeric_limits<double>::infinity();
        }
        score += queues_[k] * (a_k - b_k);
    }
    return score;
}

size_t LyapunovDppScheduler::select_action(const std::vector<DppAction>& actions) const {
    if (actions.empty()) return 0;
    size_t best_idx = actions.size();
    double best_obj = std::numeric_limits<double>::infinity();
    for (size_t i = 0; i < actions.size(); ++i) {
        const double val = objective(actions[i]);
        if (std::isfinite(val) && val < best_obj) {
            best_obj = val;
            best_idx = i;
        }
    }
    return best_idx;
}

void LyapunovDppScheduler::update(const DppAction& chosen) {
    for (size_t k = 0; k < queues_.size(); ++k) {
        const double a_k = (k < chosen.arrivals.size() && std::isfinite(chosen.arrivals[k]))
                               ? chosen.arrivals[k]
                               : 0.0;
        const double b_k = (k < chosen.service.size() && std::isfinite(chosen.service[k]))
                               ? chosen.service[k]
                               : 0.0;
        queues_[k] = std::max(0.0, queues_[k] + a_k - b_k);
        sum_queues_[k] += queues_[k];
    }
    if (std::isfinite(chosen.cost)) {
        total_cost_ += chosen.cost;
    }
    ++slots_;
}

DppDecision LyapunovDppScheduler::step(const std::vector<DppAction>& actions) {
    DppDecision dec;
    const size_t idx = select_action(actions);
    if (idx >= actions.size()) {
        return dec;
    }
    const DppAction& chosen = actions[idx];
    dec.action_index = idx;
    dec.objective = objective(chosen);
    dec.lyapunov_before = lyapunov();
    dec.cost = chosen.cost;
    update(chosen);
    dec.lyapunov_after = lyapunov();
    dec.drift = dec.lyapunov_after - dec.lyapunov_before;
    dec.valid = true;
    return dec;
}

double LyapunovDppScheduler::optimistic_cost_lcb(double mean_cost,
                                                 size_t pulls,
                                                 size_t slot,
                                                 double beta) {
    if (!std::isfinite(mean_cost)) return 0.0;
    const double safe_beta = (std::isfinite(beta) && beta > 0.0) ? beta : 0.0;
    const double n = static_cast<double>(std::max<size_t>(1, pulls));
    const double t = static_cast<double>(std::max<size_t>(2, slot));
    const double radius = std::sqrt((safe_beta * std::log(t)) / n);
    return std::max(0.0, mean_cost - radius);
}

double LyapunovDppScheduler::lyapunov() const {
    double sum_sq = 0.0;
    for (double q : queues_) sum_sq += q * q;
    return 0.5 * sum_sq;
}

double LyapunovDppScheduler::queue(size_t k) const {
    return (k < queues_.size()) ? queues_[k] : 0.0;
}

void LyapunovDppScheduler::set_queue(size_t k, double value) {
    if (k < queues_.size() && std::isfinite(value)) {
        queues_[k] = std::max(0.0, value);
    }
}

double LyapunovDppScheduler::mean_queue(size_t k) const {
    if (k >= sum_queues_.size() || slots_ == 0) return 0.0;
    return sum_queues_[k] / static_cast<double>(slots_);
}

double LyapunovDppScheduler::mean_cost() const {
    if (slots_ == 0) return 0.0;
    return total_cost_ / static_cast<double>(slots_);
}

void LyapunovDppScheduler::set_v_param(double v_param) {
    if (std::isfinite(v_param) && v_param >= 0.0) {
        v_param_ = v_param;
    }
}

void LyapunovDppScheduler::reset() {
    slots_ = 0;
    total_cost_ = 0.0;
    std::fill(queues_.begin(), queues_.end(), 0.0);
    std::fill(sum_queues_.begin(), sum_queues_.end(), 0.0);
}

// ===========================================================================
// 3. RecedingHorizonMpc1D
// ===========================================================================

RecedingHorizonMpc1D::RecedingHorizonMpc1D(const MpcConfig& config)
    : cfg_(config) {
    if (cfg_.horizon == 0) cfg_.horizon = 1;
    if (!std::isfinite(cfg_.dt_sec) || cfg_.dt_sec <= 0.0) cfg_.dt_sec = 1.0;
    if (!std::isfinite(cfg_.w_q) || cfg_.w_q < 0.0) cfg_.w_q = 0.0;
    if (!std::isfinite(cfg_.w_u) || cfg_.w_u < 0.0) cfg_.w_u = 0.0;
    if (!std::isfinite(cfg_.delta_max) || cfg_.delta_max < 0.0) cfg_.delta_max = 0.0;
    if (!std::isfinite(cfg_.u_min)) cfg_.u_min = 0.0;
    if (!std::isfinite(cfg_.u_max) || cfg_.u_max < cfg_.u_min) cfg_.u_max = cfg_.u_min;
    if (!std::isfinite(cfg_.q_ref)) cfg_.q_ref = 0.0;
    if (cfg_.grid_points < 3) cfg_.grid_points = 3;
}

double RecedingHorizonMpc1D::evaluate_cost(double q0,
                                           double u0,
                                           const std::vector<double>& predicted_arrivals,
                                           const std::vector<double>& delta_u_plan,
                                           std::vector<double>* u_out,
                                           std::vector<double>* q_out) const {
    const size_t h_len = cfg_.horizon;
    if (u_out) u_out->assign(h_len, 0.0);
    if (q_out) q_out->assign(h_len, 0.0);

    double q = cfg_.clamp_queue_nonneg ? std::max(0.0, q0) : q0;
    double u = clamp_val(u0, cfg_.u_min, cfg_.u_max);
    double cost = 0.0;

    for (size_t h = 0; h < h_len; ++h) {
        const double lam = !predicted_arrivals.empty()
                               ? predicted_arrivals[std::min(h, predicted_arrivals.size() - 1)]
                               : 0.0;
        const double du_raw = (h < delta_u_plan.size()) ? delta_u_plan[h] : 0.0;
        const double du = clamp_val(du_raw, -cfg_.delta_max, cfg_.delta_max);
        const double u_next = clamp_val(u + du, cfg_.u_min, cfg_.u_max);
        const double eff_du = u_next - u;
        u = u_next;
        q = q + (lam - u) * cfg_.dt_sec;
        if (cfg_.clamp_queue_nonneg && q < 0.0) q = 0.0;

        const double q_err = q - cfg_.q_ref;
        cost += cfg_.w_q * q_err * q_err + cfg_.w_u * eff_du * eff_du;

        if (u_out) (*u_out)[h] = u;
        if (q_out) (*q_out)[h] = q;
    }
    return cost;
}

MpcSolution RecedingHorizonMpc1D::solve(double q0, double u0, double predicted_arrival) const {
    std::vector<double> arrivals(cfg_.horizon, predicted_arrival);
    return solve(q0, u0, arrivals);
}

MpcSolution RecedingHorizonMpc1D::solve(double q0,
                                        double u0,
                                        const std::vector<double>& predicted_arrivals) const {
    const size_t H = cfg_.horizon;
    const double q_init = cfg_.clamp_queue_nonneg ? std::max(0.0, q0) : q0;
    const double u_init = clamp_val(u0, cfg_.u_min, cfg_.u_max);

    std::vector<double> lam(H, 0.0);
    for (size_t h = 0; h < H; ++h) {
        lam[h] = !predicted_arrivals.empty()
                     ? predicted_arrivals[std::min(h, predicted_arrivals.size() - 1)]
                     : 0.0;
    }

    auto sanitize_plan = [&](std::vector<double> du_vec) {
        du_vec.resize(H, 0.0);
        double u = u_init;
        for (size_t h = 0; h < H; ++h) {
            const double lo = std::max(-cfg_.delta_max, cfg_.u_min - u);
            const double hi = std::min(cfg_.delta_max, cfg_.u_max - u);
            du_vec[h] = clamp_val(du_vec[h], lo, hi);
            u = clamp_val(u + du_vec[h], cfg_.u_min, cfg_.u_max);
        }
        return du_vec;
    };

    // Fast exact closed-form for H == 1 (including queue-empty kink when clamp_queue_nonneg).
    if (H == 1) {
        const double lo = std::max(-cfg_.delta_max, cfg_.u_min - u_init);
        const double hi = std::min(cfg_.delta_max, cfg_.u_max - u_init);
        const double e0 = q_init + (lam[0] - u_init) * cfg_.dt_sec - cfg_.q_ref;
        const double denom = cfg_.w_q * cfg_.dt_sec * cfg_.dt_sec + cfg_.w_u;
        double best_du = 0.0;
        if (denom > 0.0) {
            best_du = clamp_val((cfg_.w_q * cfg_.dt_sec * e0) / denom, lo, hi);
        }
        double best_cost = evaluate_cost(q_init, u_init, lam, {best_du});

        auto try_du = [&](double du) {
            const double c = clamp_val(du, lo, hi);
            const double cost = evaluate_cost(q_init, u_init, lam, {c});
            if (cost < best_cost) {
                best_cost = cost;
                best_du = c;
            }
        };

        try_du(0.0);
        try_du(lo);
        try_du(hi);
        if (cfg_.clamp_queue_nonneg) {
            // Kink where q_1 hits exactly 0: q_init + (lam[0] - (u_init + du)) * dt = 0
            const double du_kink = (q_init / cfg_.dt_sec + lam[0]) - u_init;
            try_du(du_kink);
        }

        MpcSolution sol;
        sol.delta_u_plan = {best_du};
        sol.objective = evaluate_cost(q_init, u_init, lam, sol.delta_u_plan, &sol.u_plan, &sol.q_plan);
        sol.delta_u = sol.delta_u_plan[0];
        sol.next_u = sol.u_plan[0];
        sol.constrained = (std::abs(best_du - lo) <= kEps && denom > 0.0 &&
                           (cfg_.w_q * cfg_.dt_sec * e0) / denom < lo - kEps) ||
                          (std::abs(best_du - hi) <= kEps && denom > 0.0 &&
                           (cfg_.w_q * cfg_.dt_sec * e0) / denom > hi + kEps);
        return sol;
    }

    // Build exact unconstrained linear-quadratic system:
    //   q_h = q_init + dt * sum_{i<=h} lam[i] - (h+1)*dt*u_init + sum_{j<=h} S_{h,j} * du_j
    //   S_{h,j} = -(h - j + 1) * dt for j <= h
    //   min_{du} w_q ||S du + f||^2 + w_u ||du||^2
    std::vector<double> f(H, 0.0);
    double cum_lam = 0.0;
    for (size_t h = 0; h < H; ++h) {
        cum_lam += lam[h];
        f[h] = q_init + cfg_.dt_sec * cum_lam - static_cast<double>(h + 1) * cfg_.dt_sec * u_init - cfg_.q_ref;
    }

    auto s_elem = [&](size_t h, size_t j) -> double {
        return (j <= h) ? -static_cast<double>(h - j + 1) * cfg_.dt_sec : 0.0;
    };

    std::vector<double> hess(H * H, 0.0);
    std::vector<double> rhs(H, 0.0);
    for (size_t i = 0; i < H; ++i) {
        double g = 0.0;
        for (size_t h = i; h < H; ++h) {
            g += s_elem(h, i) * f[h];
        }
        rhs[i] = -cfg_.w_q * g;
        for (size_t j = 0; j < H; ++j) {
            double s = 0.0;
            for (size_t h = std::max(i, j); h < H; ++h) {
                s += s_elem(h, i) * s_elem(h, j);
            }
            hess[i * H + j] = cfg_.w_q * s + ((i == j) ? cfg_.w_u : 0.0);
        }
    }

    std::vector<double> best_plan(H, 0.0);
    double best_cost = evaluate_cost(q_init, u_init, lam, best_plan);
    bool qp_hit_constraint = false;

    auto consider = [&](const std::vector<double>& cand_raw) {
        std::vector<double> cand = sanitize_plan(cand_raw);
        const double c = evaluate_cost(q_init, u_init, lam, cand);
        if (c < best_cost) {
            best_cost = c;
            best_plan = std::move(cand);
        }
    };

    // Candidate 1: exact unconstrained closed-form QP solution (projected onto constraints).
    std::vector<double> du_qp;
    if (solve_cholesky(hess, rhs, H, du_qp)) {
        std::vector<double> sanitized = sanitize_plan(du_qp);
        for (size_t h = 0; h < H; ++h) {
            if (std::abs(sanitized[h] - du_qp[h]) > kEps) {
                qp_hit_constraint = true;
                break;
            }
        }
        consider(sanitized);
    }

    // Candidate 2: uniform step-change grid across [-delta_max, delta_max].
    const size_t gp = cfg_.grid_points;
    for (size_t g = 0; g < gp; ++g) {
        const double frac = -1.0 + 2.0 * static_cast<double>(g) / static_cast<double>(gp - 1);
        const double val = frac * cfg_.delta_max;
        std::vector<double> cand(H, val);
        consider(cand);
    }

    // Candidate 3: greedy myopic ramp toward steady rate eliminating backlog.
    {
        std::vector<double> cand(H, 0.0);
        double q = q_init;
        double u = u_init;
        for (size_t h = 0; h < H; ++h) {
            const double target_u = lam[h] + (q - cfg_.q_ref) / cfg_.dt_sec;
            const double lo = std::max(-cfg_.delta_max, cfg_.u_min - u);
            const double hi = std::min(cfg_.delta_max, cfg_.u_max - u);
            cand[h] = clamp_val(target_u - u, lo, hi);
            u = clamp_val(u + cand[h], cfg_.u_min, cfg_.u_max);
            q = q + (lam[h] - u) * cfg_.dt_sec;
            if (cfg_.clamp_queue_nonneg && q < 0.0) q = 0.0;
        }
        consider(cand);
    }

    // Candidate 4: refine best plan via cyclic coordinate search with shrinking step
    // (exact feasibility enforced via sanitize_plan on each update).
    if (cfg_.delta_max > 0.0) {
        double step_frac = 0.5;
        for (int round = 0; round < 10; ++round) {
            bool improved = false;
            const double step = cfg_.delta_max * step_frac;
            for (size_t h = 0; h < H; ++h) {
                const double base_val = best_plan[h];
                const double tries[2] = {base_val - step, base_val + step};
                for (double tv : tries) {
                    if (std::abs(tv) > cfg_.delta_max + kEps) continue;
                    std::vector<double> trial = best_plan;
                    trial[h] = clamp_val(tv, -cfg_.delta_max, cfg_.delta_max);
                    // Re-sanitize downstream u bounds if needed
                    trial = sanitize_plan(trial);
                    const double c = evaluate_cost(q_init, u_init, lam, trial);
                    if (c + 1e-12 < best_cost) {
                        best_cost = c;
                        best_plan = std::move(trial);
                        improved = true;
                        break;
                    }
                }
            }
            if (!improved) {
                step_frac *= 0.5;
                if (step_frac < 1e-4) break;
            }
        }
    }

    MpcSolution sol;
    sol.delta_u_plan = std::move(best_plan);
    sol.objective = evaluate_cost(q_init, u_init, lam, sol.delta_u_plan, &sol.u_plan, &sol.q_plan);
    sol.delta_u = sol.delta_u_plan[0];
    sol.next_u = sol.u_plan[0];
    sol.constrained = qp_hit_constraint;
    if (!sol.constrained) {
        double u_check = u_init;
        for (size_t h = 0; h < H; ++h) {
            if (std::abs(std::abs(sol.delta_u_plan[h]) - cfg_.delta_max) <= kEps ||
                std::abs(sol.u_plan[h] - cfg_.u_min) <= kEps ||
                std::abs(sol.u_plan[h] - cfg_.u_max) <= kEps) {
                sol.constrained = true;
                break;
            }
            u_check = sol.u_plan[h];
            (void)u_check;
        }
    }
    return sol;
}

// ===========================================================================
// 4. ControlBarrierFilter
// ===========================================================================

ControlBarrierFilter::ControlBarrierFilter(double x_max,
                                           double gamma,
                                           double u_min,
                                           double u_max)
    : x_max_(std::isfinite(x_max) ? x_max : 0.0),
      gamma_((std::isfinite(gamma) && gamma >= 0.0) ? gamma : 0.0),
      u_min_(u_min),
      u_max_(u_max >= u_min ? u_max : u_min) {}

CbfResult ControlBarrierFilter::filter(double x, double u_nom, double f_x, double g_x) const {
    CbfResult res;
    res.h = barrier(x);
    res.safe_set_member = (res.h >= 0.0);

    double u = clamp_val(u_nom, u_min_, u_max_);
    const double rhs = gamma_ * res.h - f_x;

    if (g_x > kEps) {
        // Need g_x * u <= rhs  <=>  u <= rhs / g_x
        res.u_bound = rhs / g_x;
        if (u > res.u_bound) {
            u = res.u_bound;
        }
    } else if (g_x < -kEps) {
        // Need g_x * u <= rhs  <=>  u >= rhs / g_x
        res.u_bound = rhs / g_x;
        if (u < res.u_bound) {
            u = res.u_bound;
        }
    } else {
        res.u_bound = std::numeric_limits<double>::quiet_NaN();
    }

    u = clamp_val(u, u_min_, u_max_);
    res.u_safe = u;
    res.h_dot = -(f_x + g_x * u);
    res.cbf_lhs = res.h_dot + gamma_ * res.h;
    res.feasible = (res.cbf_lhs + kEps >= 0.0);
    res.intervened = (std::abs(u - u_nom) > kEps);
    return res;
}

} // namespace whitedns::core
