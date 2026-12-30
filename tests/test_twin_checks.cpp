#include "whitedns/core/TwinChecks.h"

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

void test_ks_identical_and_empty() {
    std::vector<double> a = {1.0, 2.0, 2.0, 3.5, 5.0, 8.0, 10.0};
    auto same = ks_two_sample(a, a);
    assert(same.valid);
    assert(same.n == a.size() && same.m == a.size());
    assert(approx(same.statistic, 0.0));
    assert(approx(same.p_value, 1.0));
    assert(approx(same.lambda, 0.0));
    assert(approx(same.n_eff, 3.5));
    assert(approx(same.critical_05, 1.358 / std::sqrt(3.5)));
    assert(approx(same.critical_01, 1.628 / std::sqrt(3.5)));

    auto empty_res = ks_two_sample({}, a);
    assert(!empty_res.valid);
    assert(approx(empty_res.statistic, 0.0));
    assert(approx(empty_res.p_value, 1.0));

    // Non-finite values are filtered safely.
    std::vector<double> with_nan = {1.0, std::numeric_limits<double>::quiet_NaN(), 2.0,
                                    std::numeric_limits<double>::infinity()};
    std::vector<double> clean = {1.0, 2.0};
    auto filt = ks_two_sample(with_nan, clean);
    assert(filt.valid && filt.n == 2 && filt.m == 2);
    assert(approx(filt.statistic, 0.0) && approx(filt.p_value, 1.0));
    std::cout << "[PASS] ks_two_sample identical/empty/NaN\n";
}

void test_ks_shifted_and_symmetry() {
    // Disjoint completely shifted samples -> D = 1.0, p ~ 0.
    std::vector<double> low, high;
    for (int i = 0; i < 40; ++i) {
        low.push_back(10.0 + 0.1 * static_cast<double>(i));
        high.push_back(50.0 + 0.1 * static_cast<double>(i));
    }
    auto shift_ab = ks_two_sample(low, high);
    auto shift_ba = ks_two_sample(high, low);
    assert(shift_ab.valid && shift_ba.valid);
    assert(approx(shift_ab.statistic, 1.0));
    assert(approx(shift_ba.statistic, 1.0));
    assert(shift_ab.p_value < 1e-10);
    assert(approx(shift_ab.p_value, shift_ba.p_value, 1e-12));
    assert(shift_ab.statistic > shift_ab.critical_01);

    // Known analytic case: {1, 2, 3, 4} vs {2, 3, 4, 5}
    // At x=1: F_a=0.25, F_b=0.00 -> |diff|=0.25 (max)
    std::vector<double> x = {1.0, 2.0, 3.0, 4.0};
    std::vector<double> y = {2.0, 3.0, 4.0, 5.0};
    auto partial = ks_two_sample(x, y);
    auto partial_rev = ks_two_sample(y, x);
    assert(approx(partial.statistic, 0.25));
    assert(approx(partial_rev.statistic, 0.25));
    assert(approx(partial.p_value, partial_rev.p_value, 1e-12));

    // Verify exact tie handling: identical constant arrays must give D = 0.
    std::vector<double> c1(25, 7.5);
    std::vector<double> c2(50, 7.5);
    auto ties = ks_two_sample(c1, c2);
    assert(approx(ties.statistic, 0.0));
    assert(approx(ties.p_value, 1.0));
    std::cout << "[PASS] ks_two_sample shifted/symmetry/ties\n";
}

void test_ks_p_value_continuity() {
    // Check that p-value decreases monotonically with D for fixed n, m.
    std::vector<double> base;
    for (int i = 0; i < 100; ++i) base.push_back(static_cast<double>(i));

    double prev_p = 1.01;
    for (double shift : {0.0, 5.0, 15.0, 30.0, 60.0}) {
        std::vector<double> s;
        s.reserve(base.size());
        for (double v : base) s.push_back(v + shift);
        auto r = ks_two_sample(base, s);
        assert(r.p_value >= 0.0 && r.p_value <= 1.0);
        assert(r.p_value <= prev_p + 1e-12);
        prev_p = r.p_value;
    }
    // Check Stephens formula matches direct 100-term sum for moderate lambda.
    std::vector<double> a = {1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0};
    std::vector<double> b = {5.0, 6.0, 7.0, 8.0, 9.0, 10.0, 11.0, 12.0, 13.0, 14.0};
    auto r = ks_two_sample(a, b);
    assert(approx(r.statistic, 0.4));
    double expected_sum = 0.0;
    for (int k = 1; k <= 100; ++k) {
        double sgn = ((k - 1) % 2 == 0) ? 1.0 : -1.0;
        expected_sum += sgn * std::exp(-2.0 * static_cast<double>(k * k) * r.lambda * r.lambda);
    }
    assert(approx(r.p_value, 2.0 * expected_sum, 1e-12));
    std::cout << "[PASS] ks_two_sample p-value formula\n";
}

void test_rtt_bias_and_offload_flag() {
    std::vector<double> live_udp = {9.0, 9.5, 10.0, 10.5, 11.0};
    std::vector<double> twin_udp = {9.2, 9.7, 10.1, 10.6, 11.2};
    std::vector<double> live_tcp = {11.0, 11.5, 12.0, 12.5, 13.0};
    std::vector<double> twin_tcp_clean = {11.1, 11.6, 12.2, 12.6, 13.1};

    auto clean = rtt_bias_report(live_udp, twin_udp, live_tcp, twin_tcp_clean);
    assert(clean.udp.valid && clean.tcp.valid);
    assert(!clean.veth_offload_artifact);
    assert(clean.diagnosis == "clean_parity");
    assert(approx(clean.udp.median_bias_ms, 0.1));
    assert(approx(clean.tcp.median_bias_ms, 0.2));
    assert(approx(clean.udp.iqr_ratio, 0.9 / 1.0, 1e-5));

    // TCP shifted by +12 ms while UDP stays clean -> veth offload artifact!
    std::vector<double> twin_tcp_biased = {23.0, 23.5, 24.0, 24.5, 25.0};
    auto bias_art = rtt_bias_report(live_udp, twin_udp, live_tcp, twin_tcp_biased);
    assert(bias_art.veth_offload_artifact);
    assert(bias_art.diagnosis == "suspected_veth_offload_artifact");
    assert(approx(bias_art.tcp.median_bias_ms, 12.0));
    assert(bias_art.udp_tcp_bias_gap_ms > 11.0);

    // TCP IQR inflated 3x while medians match and UDP stays clean -> offload artifact!
    std::vector<double> twin_tcp_jitter = {9.0, 10.5, 12.0, 13.5, 15.0};
    auto iqr_art = rtt_bias_report(live_udp, twin_udp, live_tcp, twin_tcp_jitter);
    assert(iqr_art.veth_offload_artifact);
    assert(approx(iqr_art.tcp.median_bias_ms, 0.0));
    assert(approx(iqr_art.tcp.iqr_ratio, 3.0));

    // Both UDP and TCP shifted equally by +15 ms -> shared host delay, NOT offload artifact.
    std::vector<double> twin_udp_shared = {24.0, 24.5, 25.0, 25.5, 26.0};
    std::vector<double> twin_tcp_shared = {26.0, 26.5, 27.0, 27.5, 28.0};
    auto shared = rtt_bias_report(live_udp, twin_udp_shared, live_tcp, twin_tcp_shared);
    assert(!shared.veth_offload_artifact);
    assert(shared.diagnosis == "shared_host_delay_bias");

    // Empty input -> insufficient_samples.
    auto insuff = rtt_bias_report({}, twin_udp, live_tcp, twin_tcp_clean);
    assert(!insuff.veth_offload_artifact && insuff.diagnosis == "insufficient_samples");
    std::cout << "[PASS] rtt_bias_report\n";
}

void test_backend_advisor() {
    // Small WhiteDNS labs/fabric topology (8 nodes, 100 Mbps, 4 vCPUs) -> tc-netem, TDF = 1.0
    auto small = advise_emulation_backend(8, 100.0, 4);
    assert(small.recommended_backend == "tc-netem");
    assert(approx(small.time_dilation_factor, 1.0));
    assert(!small.requires_time_dilation);
    assert(small.per_node_overhead_vcpu > 0.0);
    assert(!small.rationale.empty());

    // Boundary check: 49 nodes moderate PPS -> tc-netem, 50 nodes -> ebpf-edt.
    auto below = advise_emulation_backend(49, 10.0, 16);
    assert(below.recommended_backend == "tc-netem");
    auto at_thresh = advise_emulation_backend(50, 10.0, 16);
    assert(at_thresh.recommended_backend == "ebpf-edt");

    // High-node oversubscribed host -> ebpf-edt with TDF > 1.0.
    auto overloaded = advise_emulation_backend(100, 100.0, 4);
    assert(overloaded.recommended_backend == "ebpf-edt");
    assert(overloaded.requires_time_dilation);
    assert(overloaded.time_dilation_factor > 1.0);
    assert(approx(overloaded.time_dilation_factor, overloaded.host_utilization));

    // Small node count but very high link rate (high PPS) -> ebpf-edt.
    auto high_pps = advise_emulation_backend(10, 2000.0, 8);
    assert(high_pps.recommended_backend == "ebpf-edt");
    assert(high_pps.estimated_pps >= 500000.0);

    // Zero nodes edge case -> no divide-by-zero, tc-netem, TDF = 1.0.
    auto zero = advise_emulation_backend(0, 100.0, 0);
    assert(zero.recommended_backend == "tc-netem");
    assert(approx(zero.time_dilation_factor, 1.0));
    std::cout << "[PASS] advise_emulation_backend\n";
}

void test_twin_gate() {
    std::vector<double> live, twin_pass, twin_fail_ks, twin_fail_bias;
    for (int i = 0; i < 120; ++i) {
        double base = 10.0 + 0.05 * static_cast<double>(i);
        live.push_back(base);
        twin_pass.push_back(base + 0.2);
        twin_fail_bias.push_back(base + 5.0);
        // Same median as live, but bimodal extremes to fail KS while passing median bias.
        if (i < 55) twin_fail_ks.push_back(base - 3.0);
        else if (i < 65) twin_fail_ks.push_back(base);
        else twin_fail_ks.push_back(base + 3.0);
    }

    auto pass = evaluate_twin_gate(live, twin_pass, 0.15, 2.0);
    assert(pass.passed && pass.ks_ok && pass.bias_ok);
    assert(!pass.sparse_sample_warning);
    assert(pass.verdict == "pass");
    assert(pass.reasons.empty());
    assert(approx(pass.median_bias_ms, 0.2));
    assert(approx(pass.wasserstein_ms, 0.2, 1e-5));

    auto fail_bias = evaluate_twin_gate(live, twin_fail_bias, 1.0, 2.0);
    assert(!fail_bias.passed && fail_bias.ks_ok && !fail_bias.bias_ok);
    assert(fail_bias.verdict == "fail");
    assert(fail_bias.reasons.size() == 1);

    auto fail_ks = evaluate_twin_gate(live, twin_fail_ks, 0.15, 2.0);
    assert(!fail_ks.passed && !fail_ks.ks_ok && fail_ks.bias_ok);
    assert(fail_ks.verdict == "fail");
    assert(fail_ks.reasons.size() == 1);

    // Sparse warning triggered below 100 samples, still evaluates gate cleanly.
    std::vector<double> small_a = {1.0, 2.0, 3.0};
    std::vector<double> small_b = {1.1, 2.1, 3.1};
    auto sparse = evaluate_twin_gate(small_a, small_b, 0.5, 1.0);
    assert(sparse.passed && sparse.sparse_sample_warning);

    // Empty input -> insufficient_samples.
    auto empty_gate = evaluate_twin_gate({}, small_b, 0.2, 2.0);
    assert(!empty_gate.passed && empty_gate.verdict == "insufficient_samples");
    std::cout << "[PASS] evaluate_twin_gate\n";
}

} // namespace

int main() {
    test_ks_identical_and_empty();
    test_ks_shifted_and_symmetry();
    test_ks_p_value_continuity();
    test_rtt_bias_and_offload_flag();
    test_backend_advisor();
    test_twin_gate();
    std::cout << "All TwinChecks tests passed.\n";
    return 0;
}
