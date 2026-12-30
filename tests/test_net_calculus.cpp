#include "whitedns/core/NetCalculus.h"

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

void test_curves_and_tandem() {
    ArrivalCurve a{500.0, 100.0}; // cp-bgp-policer: r=500 pps, b=100 pkts
    assert(approx(a.eval(-1.0), 0.0));
    assert(approx(a.eval(0.0), 0.0));
    assert(approx(a.eval(0.5), 350.0));

    ServiceCurve s{2000.0, 0.005}; // 2000 pps, 5 ms latency
    assert(approx(s.eval(0.002), 0.0));
    assert(approx(s.eval(0.005), 0.0));
    assert(approx(s.eval(0.015), 20.0));

    // Empty tandem returns min-plus identity {+inf, 0.0}
    auto empty_sc = concat_service_curves({});
    assert(std::isinf(empty_sc.rate_R) && approx(empty_sc.latency_T0, 0.0));

    // Tandem: leaf1 -> spine1 -> leaf2
    std::vector<ServiceCurve> hops = {
        {2000.0, 0.002},
        {1000.0, 0.004},
        {1500.0, 0.003}
    };
    auto e2e = concat_service_curves(hops);
    assert(approx(e2e.rate_R, 1000.0));
    assert(approx(e2e.latency_T0, 0.009));

    // Exact bounds: D_max = T0 + b/R, B_max = b + r*T0
    auto b_e2e = compute_nc_bounds(a, e2e);
    assert(b_e2e.stable);
    assert(approx(b_e2e.delay_bound_sec, 0.009 + 100.0 / 1000.0)); // 0.109 s
    assert(approx(b_e2e.backlog_bound, 100.0 + 500.0 * 0.009));     // 104.5 pkts

    // Verify all 4 SR Linux distributed-policer entries at R = r, T0 = 0
    assert(approx(compute_nc_bounds({500.0, 100.0}, {500.0, 0.0}).delay_bound_sec, 0.20));
    assert(approx(compute_nc_bounds({2000.0, 400.0}, {2000.0, 0.0}).delay_bound_sec, 0.20));
    assert(approx(compute_nc_bounds({300.0, 60.0}, {300.0, 0.0}).delay_bound_sec, 0.20));
    assert(approx(compute_nc_bounds({50.0, 20.0}, {50.0, 0.0}).delay_bound_sec, 0.40));

    // Boundary r == R is stable
    auto b_eq = compute_nc_bounds({1000.0, 50.0}, {1000.0, 0.01});
    assert(b_eq.stable);
    assert(approx(b_eq.delay_bound_sec, 0.06));
    assert(approx(b_eq.backlog_bound, 60.0));

    // Unstable r > R
    auto b_bad = compute_nc_bounds({1200.0, 50.0}, {1000.0, 0.01});
    assert(!b_bad.stable);
    assert(std::isinf(b_bad.delay_bound_sec));
    assert(std::isinf(b_bad.backlog_bound));

    // Output arrival curve burst inflation (arXiv:1603.02094)
    auto a_out = output_arrival_curve({500.0, 100.0}, {1000.0, 0.01});
    assert(approx(a_out.rate_r, 500.0));
    assert(approx(a_out.burst_b, 105.0)); // 100 + 500 * 0.01

    // Zero-arrival edge case and zero-rate service with positive burst
    auto b_zero = compute_nc_bounds({0.0, 0.0}, {0.0, 0.02});
    assert(b_zero.stable && approx(b_zero.delay_bound_sec, 0.02) && approx(b_zero.backlog_bound, 0.0));
    auto b_stuck = compute_nc_bounds({0.0, 10.0}, {0.0, 0.02});
    assert(!b_stuck.stable && std::isinf(b_stuck.delay_bound_sec));

    // Residual service curves: FIFO strictly tighter latency than blind (arXiv:2506.16914)
    ServiceCurve agg{2500.0, 0.005};
    ArrivalCurve dns_cross{2000.0, 400.0};
    auto fifo_r = fifo_residual_service_curve(agg, dns_cross);
    auto blind_r = blind_residual_service_curve(agg, dns_cross);
    assert(approx(fifo_r.rate_R, 500.0));
    assert(approx(blind_r.rate_R, 500.0));
    assert(approx(fifo_r.latency_T0, 0.005 + 400.0 / 2500.0)); // 0.165 s
    assert(approx(blind_r.latency_T0, (2500.0 * 0.005 + 400.0) / 500.0)); // 0.825 s
    assert(fifo_r.latency_T0 < blind_r.latency_T0);

    // Saturated cross-traffic leaves zero residual rate
    auto sat_r = fifo_residual_service_curve({1000.0, 0.01}, {1000.0, 50.0});
    assert(approx(sat_r.rate_R, 0.0) && std::isinf(sat_r.latency_T0));

    // Verify NaN safety
    double nan = std::numeric_limits<double>::quiet_NaN();
    assert(!compute_nc_bounds({nan, 10.0}, {100.0, 0.0}).stable);
    assert(std::isnan(a.eval(nan)));
    assert(std::isnan(s.eval(nan)));

    std::cout << "[PASS] ArrivalCurve/ServiceCurve/Tandem/Residual\n";
}

void test_trtcm_policer() {
    // Two-rate three-color marker (RFC 2698): color-blind mode
    // cir=100, cbs=10, pir=200, pbs=20
    TrTcmPolicer pol(100.0, 10.0, 200.0, 20.0, false);

    // Burst of 10 -> Green (tc: 10->0, tp: 20->10)
    for (int i = 0; i < 10; ++i) {
        assert(pol.mark(1.0, 0.0) == TrtcmColor::Green);
    }
    assert(approx(pol.tc(), 0.0) && approx(pol.tp(), 10.0));

    // Next 10 -> Yellow (tp: 10->0, tc stays 0)
    for (int i = 0; i < 10; ++i) {
        assert(pol.mark(1.0, 0.0) == TrtcmColor::Yellow);
    }
    assert(approx(pol.tc(), 0.0) && approx(pol.tp(), 0.0));

    // Next 5 -> Red (both buckets exhausted)
    for (int i = 0; i < 5; ++i) {
        assert(pol.mark(1.0, 0.0) == TrtcmColor::Red);
    }

    auto st = pol.stats();
    assert(st.green_packets == 10 && st.yellow_packets == 10 && st.red_packets == 5);
    assert(st.total_packets() == 25);
    assert(approx(st.drop_ratio(), 5.0 / 25.0));

    // After 0.02s: tc refills +2, tp refills +4
    pol.replenish(0.02);
    assert(approx(pol.tc(), 2.0) && approx(pol.tp(), 4.0));
    assert(pol.mark(2.0, 0.0) == TrtcmColor::Green);  // tc: 0, tp: 2
    assert(pol.mark(2.0, 0.0) == TrtcmColor::Yellow); // tc: 0, tp: 0
    assert(pol.mark(1.0, 0.0) == TrtcmColor::Red);

    // Color-aware RFC 2698: pre-colored Yellow cannot become Green even when full
    TrTcmPolicer ca(100.0, 10.0, 200.0, 20.0, true);
    assert(ca.mark(3.0, 0.0, TrtcmColor::Yellow) == TrtcmColor::Yellow);
    assert(approx(ca.tc(), 10.0) && approx(ca.tp(), 17.0));
    assert(ca.mark(2.0, 0.0, TrtcmColor::Red) == TrtcmColor::Red);
    assert(approx(ca.tc(), 10.0) && approx(ca.tp(), 17.0)); // Red consumes no tokens

    // Single-rate SR Linux distributed-policer equivalence (cp-bgp: 500 pps, 100 burst)
    TrTcmPolicer bgp(500.0, 100.0, 500.0, 100.0, false);
    for (int i = 0; i < 100; ++i) {
        assert(bgp.mark(1.0, 0.0) == TrtcmColor::Green);
    }
    assert(bgp.mark(1.0, 0.0) == TrtcmColor::Red);
    assert(bgp.stats().yellow_packets == 0);
    // Sustained 1000 pps (2x rate) over 100 ticks of 1ms: refills 50 tokens -> 50 Green, 50 Red
    for (int i = 0; i < 100; ++i) {
        bgp.mark(1.0, 0.001);
    }
    assert(bgp.stats().green_packets == 150);
    assert(bgp.stats().yellow_packets == 0);
    assert(bgp.stats().red_packets == 51);

    // Reset clears counters and refills buckets
    bgp.reset();
    assert(bgp.stats().total_packets() == 0);
    assert(approx(bgp.tc(), 100.0) && approx(bgp.tp(), 100.0));

    std::cout << "[PASS] TrTcmPolicer (RFC 2698 + SR Linux)\n";
}

void test_erlang_c() {
    // M/M/1 special case: c = 1 => C(1, rho) = rho, W_q = rho / (mu - lambda)
    auto m1 = erlang_c_wait_prob(60.0, 100.0, 1);
    assert(m1.stable);
    assert(approx(m1.offered_load, 0.6));
    assert(approx(m1.utilization, 0.6));
    assert(approx(m1.wait_prob, 0.6, 1e-12));
    assert(approx(m1.expected_wait_sec, 0.6 / 40.0, 1e-12));
    assert(approx(m1.expected_queue_len, 60.0 * m1.expected_wait_sec, 1e-12)); // Little's Law

    // M/M/2 closed form: a = 1.0, rho = 0.5 => C(2, 1) = 1/3
    auto m2 = erlang_c_wait_prob(100.0, 100.0, 2);
    assert(m2.stable);
    assert(approx(m2.wait_prob, 1.0 / 3.0, 1e-12));
    assert(approx(m2.expected_wait_sec, (1.0 / 3.0) / 100.0, 1e-12));
    assert(approx(m2.expected_sojourn_sec, m2.expected_wait_sec + 0.01, 1e-12));

    // M/M/3 closed form: a = 2.0, rho = 2/3
    // sum_{k=0}^2 a^k/k! = 1 + 2 + 2 = 5; a^3/3! * 1/(1-rho) = (8/6) * 3 = 4 => C = 4/9
    auto m3 = erlang_c_wait_prob(200.0, 100.0, 3);
    assert(m3.stable);
    assert(approx(m3.wait_prob, 4.0 / 9.0, 1e-12));

    // Large server pool (500 workers, rho = 0.95) — direct factorials would overflow IEEE-754!
    auto big = erlang_c_wait_prob(47500.0, 100.0, 500);
    assert(big.stable);
    assert(std::isfinite(big.wait_prob) && big.wait_prob > 0.1 && big.wait_prob < 1.0);
    assert(std::isfinite(big.expected_wait_sec) && big.expected_wait_sec > 0.0);
    assert(approx(big.expected_queue_len, 47500.0 * big.expected_wait_sec, 1e-9));

    // Idle pool: lambda = 0 => zero wait prob, zero wait time
    auto idle = erlang_c_wait_prob(0.0, 100.0, 8);
    assert(idle.stable && approx(idle.wait_prob, 0.0) && approx(idle.expected_wait_sec, 0.0));

    // Overloaded and critical rho >= 1.0
    auto crit = erlang_c_wait_prob(400.0, 100.0, 4);
    assert(!crit.stable && approx(crit.wait_prob, 1.0) && std::isinf(crit.expected_wait_sec));

    auto over = erlang_c_wait_prob(500.0, 100.0, 4);
    assert(!over.stable && approx(over.wait_prob, 1.0) && std::isinf(over.expected_wait_sec));

    // Invalid parameters
    auto bad_c = erlang_c_wait_prob(10.0, 100.0, 0);
    assert(!bad_c.stable);
    auto bad_mu = erlang_c_wait_prob(10.0, 0.0, 4);
    assert(!bad_mu.stable);

    std::cout << "[PASS] erlang_c_wait_prob (log-space stabilized)\n";
}

void test_effective_bandwidth() {
    // Buffered Gaussian/Kelly effective bandwidth: C = m + v * ln(1/eps) / (2 * B)
    double m = 1000.0;
    double v = 4000.0;
    double B = 400.0;
    double eps = 1e-6;
    auto eb = effective_bandwidth(m, v, B, eps);
    double expected_theta = std::log(1.0 / eps) / B;
    double expected_c = m + 0.5 * expected_theta * v;

    assert(!eb.bufferless);
    assert(approx(eb.theta, expected_theta, 1e-12));
    assert(approx(eb.effective_rate, expected_c, 1e-9));
    assert(approx(eb.burst_margin, expected_c - m, 1e-9));

    // Exact round-trip with Chernoff loss probability
    double p_loss = chernoff_loss_prob(eb.effective_rate, m, v, B);
    assert(approx(p_loss, eps, 1e-12));

    // Larger buffer lowers required effective bandwidth toward mean rate
    auto eb_big_buf = effective_bandwidth(m, v, 4000.0, eps);
    assert(eb_big_buf.effective_rate < eb.effective_rate);
    assert(eb_big_buf.effective_rate > m);

    // Stricter loss target raises effective bandwidth
    auto eb_strict = effective_bandwidth(m, v, B, 1e-9);
    assert(eb_strict.effective_rate > eb.effective_rate);

    // Deterministic CBR traffic (variance = 0) => effective_rate == mean_rate
    auto eb_cbr = effective_bandwidth(m, 0.0, B, eps);
    assert(approx(eb_cbr.effective_rate, m) && approx(eb_cbr.burst_margin, 0.0));
    assert(approx(chernoff_loss_prob(m + 1.0, m, 0.0, B), 0.0));

    // Bufferless Chernoff regime (B = 0): C = m + sqrt(2 * v * ln(1/eps))
    auto eb_0 = effective_bandwidth(m, v, 0.0, eps);
    assert(eb_0.bufferless);
    assert(approx(eb_0.effective_rate, m + std::sqrt(2.0 * v * std::log(1.0 / eps)), 1e-9));
    assert(approx(chernoff_loss_prob(eb_0.effective_rate, m, v, 0.0), eps, 1e-12));

    std::cout << "[PASS] effective_bandwidth + chernoff_loss_prob\n";
}

} // namespace

int main() {
    test_curves_and_tandem();
    test_trtcm_policer();
    test_erlang_c();
    test_effective_bandwidth();
    std::cout << "All NetCalculus tests passed.\n";
    return 0;
}
