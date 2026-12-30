#include "whitedns/core/NetCalculus.h"

#include <algorithm>
#include <cmath>
#include <limits>

namespace whitedns::core {

namespace {

constexpr double kMinLossProb = 1e-300;

double non_neg(double x) {
    if (std::isnan(x) || x <= 0.0) return 0.0;
    return x;
}

double inf_val() {
    return std::numeric_limits<double>::infinity();
}

} // namespace

// ---------------------------------------------------------------------------
// 1. Min-Plus Arrival / Service Curves & Tandem Concatenation
// ---------------------------------------------------------------------------
double ArrivalCurve::eval(double t) const {
    if (std::isnan(t) || std::isnan(rate_r) || std::isnan(burst_b)) {
        return std::numeric_limits<double>::quiet_NaN();
    }
    if (t <= 0.0) return 0.0;
    return non_neg(burst_b) + non_neg(rate_r) * t;
}

double ServiceCurve::eval(double t) const {
    if (std::isnan(t) || std::isnan(rate_R) || std::isnan(latency_T0)) {
        return std::numeric_limits<double>::quiet_NaN();
    }
    const double R = non_neg(rate_R);
    const double T0 = non_neg(latency_T0);
    if (t <= T0) return 0.0;
    if (std::isinf(R)) return inf_val();
    return R * (t - T0);
}

ServiceCurve concat_service_curves(const std::vector<ServiceCurve>& hops) {
    if (hops.empty()) {
        return ServiceCurve{inf_val(), 0.0};
    }
    double min_R = inf_val();
    double sum_T0 = 0.0;
    for (const auto& hop : hops) {
        if (std::isnan(hop.rate_R) || std::isnan(hop.latency_T0)) {
            return ServiceCurve{0.0, inf_val()};
        }
        min_R = std::min(min_R, non_neg(hop.rate_R));
        sum_T0 += non_neg(hop.latency_T0);
    }
    return ServiceCurve{min_R, sum_T0};
}

NetworkCalculusBounds compute_nc_bounds(const ArrivalCurve& arrival,
                                        const ServiceCurve& service) {
    NetworkCalculusBounds out;
    if (std::isnan(arrival.rate_r) || std::isnan(arrival.burst_b) ||
        std::isnan(service.rate_R) || std::isnan(service.latency_T0)) {
        out.stable = false;
        out.delay_bound_sec = inf_val();
        out.backlog_bound = inf_val();
        return out;
    }

    const double r = non_neg(arrival.rate_r);
    const double b = non_neg(arrival.burst_b);
    const double R = non_neg(service.rate_R);
    const double T0 = non_neg(service.latency_T0);

    if (r > R || (R == 0.0 && b > 0.0)) {
        out.stable = false;
        out.delay_bound_sec = inf_val();
        out.backlog_bound = inf_val();
        return out;
    }

    out.stable = true;
    out.backlog_bound = b + r * T0;
    if (R == 0.0 || std::isinf(R)) {
        out.delay_bound_sec = T0;
    } else {
        out.delay_bound_sec = T0 + b / R;
    }
    return out;
}

ArrivalCurve output_arrival_curve(const ArrivalCurve& arrival,
                                  const ServiceCurve& service) {
    NetworkCalculusBounds bounds = compute_nc_bounds(arrival, service);
    if (!bounds.stable) {
        return ArrivalCurve{inf_val(), inf_val()};
    }
    return ArrivalCurve{non_neg(arrival.rate_r), bounds.backlog_bound};
}

ServiceCurve fifo_residual_service_curve(const ServiceCurve& aggregate,
                                         const ArrivalCurve& cross_traffic) {
    if (std::isnan(aggregate.rate_R) || std::isnan(aggregate.latency_T0) ||
        std::isnan(cross_traffic.rate_r) || std::isnan(cross_traffic.burst_b)) {
        return ServiceCurve{0.0, inf_val()};
    }
    const double R = non_neg(aggregate.rate_R);
    const double T0 = non_neg(aggregate.latency_T0);
    const double r2 = non_neg(cross_traffic.rate_r);
    const double b2 = non_neg(cross_traffic.burst_b);

    if (R <= 0.0 || r2 >= R) {
        return ServiceCurve{0.0, inf_val()};
    }
    if (std::isinf(R)) {
        return ServiceCurve{inf_val(), T0};
    }
    return ServiceCurve{R - r2, T0 + b2 / R};
}

ServiceCurve blind_residual_service_curve(const ServiceCurve& aggregate,
                                          const ArrivalCurve& cross_traffic) {
    if (std::isnan(aggregate.rate_R) || std::isnan(aggregate.latency_T0) ||
        std::isnan(cross_traffic.rate_r) || std::isnan(cross_traffic.burst_b)) {
        return ServiceCurve{0.0, inf_val()};
    }
    const double R = non_neg(aggregate.rate_R);
    const double T0 = non_neg(aggregate.latency_T0);
    const double r2 = non_neg(cross_traffic.rate_r);
    const double b2 = non_neg(cross_traffic.burst_b);

    if (R <= 0.0 || r2 >= R) {
        return ServiceCurve{0.0, inf_val()};
    }
    if (std::isinf(R)) {
        return ServiceCurve{inf_val(), T0};
    }
    const double rem_rate = R - r2;
    return ServiceCurve{rem_rate, (R * T0 + b2) / rem_rate};
}

// ---------------------------------------------------------------------------
// 2. RFC 2698 Two-Rate Three-Color Marker (trTCM) Policer
// ---------------------------------------------------------------------------
TrTcmPolicer::TrTcmPolicer(double cir,
                           double cbs,
                           double pir,
                           double pbs,
                           bool color_aware)
    : cir_(non_neg(cir)),
      cbs_(non_neg(cbs)),
      pir_(std::max(non_neg(pir), non_neg(cir))),
      pbs_(std::max(non_neg(pbs), non_neg(cbs))),
      color_aware_(color_aware),
      tc_(cbs_),
      tp_(pbs_) {}

void TrTcmPolicer::replenish(double dt_sec) {
    if (!std::isfinite(dt_sec) || dt_sec <= 0.0) return;
    tp_ = std::min(pbs_, tp_ + pir_ * dt_sec);
    tc_ = std::min(cbs_, tc_ + cir_ * dt_sec);
}

TrtcmColor TrTcmPolicer::mark(double packet_size,
                              double dt_sec,
                              TrtcmColor pre_color) {
    replenish(dt_sec);

    if (std::isnan(packet_size) || packet_size < 0.0 || std::isinf(packet_size)) {
        ++red_packets_;
        return TrtcmColor::Red;
    }

    TrtcmColor out = TrtcmColor::Green;
    if (color_aware_) {
        if (pre_color == TrtcmColor::Red || tp_ < packet_size) {
            out = TrtcmColor::Red;
        } else if (pre_color == TrtcmColor::Yellow || tc_ < packet_size) {
            tp_ -= packet_size;
            out = TrtcmColor::Yellow;
        } else {
            tp_ -= packet_size;
            tc_ -= packet_size;
            out = TrtcmColor::Green;
        }
    } else {
        if (tp_ < packet_size) {
            out = TrtcmColor::Red;
        } else if (tc_ < packet_size) {
            tp_ -= packet_size;
            out = TrtcmColor::Yellow;
        } else {
            tp_ -= packet_size;
            tc_ -= packet_size;
            out = TrtcmColor::Green;
        }
    }

    switch (out) {
        case TrtcmColor::Green:
            ++green_packets_;
            green_volume_ += packet_size;
            break;
        case TrtcmColor::Yellow:
            ++yellow_packets_;
            yellow_volume_ += packet_size;
            break;
        case TrtcmColor::Red:
            ++red_packets_;
            red_volume_ += packet_size;
            break;
    }
    return out;
}

void TrTcmPolicer::reset() {
    tc_ = cbs_;
    tp_ = pbs_;
    green_packets_ = 0;
    yellow_packets_ = 0;
    red_packets_ = 0;
    green_volume_ = 0.0;
    yellow_volume_ = 0.0;
    red_volume_ = 0.0;
}

TrtcmStats TrTcmPolicer::stats() const {
    TrtcmStats s;
    s.green_packets = green_packets_;
    s.yellow_packets = yellow_packets_;
    s.red_packets = red_packets_;
    s.green_volume = green_volume_;
    s.yellow_volume = yellow_volume_;
    s.red_volume = red_volume_;
    s.tc_tokens = tc_;
    s.tp_tokens = tp_;
    return s;
}

// ---------------------------------------------------------------------------
// 3. Log-Space Stabilized Erlang-C (M/M/c)
// ---------------------------------------------------------------------------
ErlangCResult erlang_c_wait_prob(double lambda_pps,
                                 double mu_pps,
                                 size_t servers_c) {
    ErlangCResult res;
    if (servers_c == 0 || !std::isfinite(lambda_pps) || !std::isfinite(mu_pps) ||
        mu_pps <= 0.0 || lambda_pps < 0.0) {
        res.wait_prob = 1.0;
        res.expected_wait_sec = inf_val();
        res.expected_sojourn_sec = inf_val();
        res.expected_queue_len = inf_val();
        res.stable = false;
        return res;
    }

    const double c = static_cast<double>(servers_c);
    const double a = lambda_pps / mu_pps;
    const double rho = a / c;
    res.offered_load = a;
    res.utilization = rho;

    if (lambda_pps == 0.0) {
        res.wait_prob = 0.0;
        res.expected_wait_sec = 0.0;
        res.expected_sojourn_sec = 1.0 / mu_pps;
        res.expected_queue_len = 0.0;
        res.stable = true;
        return res;
    }

    if (rho >= 1.0) {
        res.wait_prob = 1.0;
        res.expected_wait_sec = inf_val();
        res.expected_sojourn_sec = inf_val();
        res.expected_queue_len = inf_val();
        res.stable = false;
        return res;
    }

    // Online log-sum-exp over t_k = ln(a^k / k!) for k = 0 .. c-1.
    const double log_a = std::log(a);
    double log_term = 0.0;
    double max_log = 0.0;
    double sum_exp = 1.0; // k = 0 term: exp(0 - 0)

    for (size_t k = 1; k < servers_c; ++k) {
        log_term += log_a - std::log(static_cast<double>(k));
        if (log_term > max_log) {
            sum_exp = sum_exp * std::exp(max_log - log_term) + 1.0;
            max_log = log_term;
        } else {
            sum_exp += std::exp(log_term - max_log);
        }
    }

    const double log_tc = log_term + log_a - std::log(c);
    const double log_wait = log_tc - std::log1p(-rho);

    const double m = std::max(max_log, log_wait);
    const double s_other = sum_exp * std::exp(max_log - m);
    const double s_wait = std::exp(log_wait - m);
    const double denom = s_other + s_wait;

    res.wait_prob = denom > 0.0 ? std::clamp(s_wait / denom, 0.0, 1.0) : 0.0;
    res.expected_wait_sec = res.wait_prob / (c * mu_pps - lambda_pps);
    res.expected_sojourn_sec = res.expected_wait_sec + 1.0 / mu_pps;
    res.expected_queue_len = lambda_pps * res.expected_wait_sec;
    res.stable = true;
    return res;
}

// ---------------------------------------------------------------------------
// 4. Gaussian / Chernoff Effective Bandwidth
// ---------------------------------------------------------------------------
EffectiveBandwidthResult effective_bandwidth(double mean_rate,
                                             double variance_rate,
                                             double buffer_b,
                                             double target_loss_prob) {
    EffectiveBandwidthResult res;
    if (std::isnan(mean_rate) || std::isnan(variance_rate) ||
        std::isnan(buffer_b) || std::isnan(target_loss_prob)) {
        res.effective_rate = inf_val();
        res.burst_margin = inf_val();
        res.theta = 0.0;
        res.implied_loss_prob = 1.0;
        res.bufferless = false;
        return res;
    }

    const double m = non_neg(mean_rate);
    const double v = non_neg(variance_rate);
    const double B = non_neg(buffer_b);
    const double eps = std::clamp(target_loss_prob, kMinLossProb, 1.0);
    const double log_inv_eps = std::log(1.0 / eps);

    res.implied_loss_prob = eps;
    res.bufferless = (B == 0.0);

    if (B > 0.0) {
        res.theta = log_inv_eps / B;
        res.burst_margin = 0.5 * res.theta * v;
        res.effective_rate = m + res.burst_margin;
    } else {
        res.burst_margin = std::sqrt(2.0 * v * log_inv_eps);
        res.theta = (v > 0.0 && res.burst_margin > 0.0) ? (res.burst_margin / v) : 0.0;
        res.effective_rate = m + res.burst_margin;
    }
    return res;
}

double chernoff_loss_prob(double capacity,
                          double mean_rate,
                          double variance_rate,
                          double buffer_b) {
    if (std::isnan(capacity) || std::isnan(mean_rate) ||
        std::isnan(variance_rate) || std::isnan(buffer_b)) {
        return 1.0;
    }
    const double m = non_neg(mean_rate);
    const double v = non_neg(variance_rate);
    const double B = non_neg(buffer_b);
    const double slack = capacity - m;

    if (slack <= 0.0) return 1.0;
    if (v == 0.0) return 0.0;

    if (B > 0.0) {
        return std::clamp(std::exp(-2.0 * slack * B / v), 0.0, 1.0);
    }
    return std::clamp(std::exp(-(slack * slack) / (2.0 * v)), 0.0, 1.0);
}

} // namespace whitedns::core
