#include "whitedns/core/FabricMath.h"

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

void test_count_min_sketch() {
    CountMinSketch cms(0.05, 0.01);
    assert(cms.width() == 55); // ceil(e / 0.05) = 55
    assert(cms.depth() == 5);  // ceil(ln(100)) = 5

    for (int i = 0; i < 500; ++i) cms.update("evil.whitedns.lab", 1, true);
    for (int i = 0; i < 50; ++i) cms.update("a.whitedns.lab", 1, true);
    for (int i = 0; i < 200; ++i) cms.update("host-" + std::to_string(i) + ".lab", 1, true);

    assert(cms.total_count() == 750);
    uint64_t est_evil = cms.estimate("evil.whitedns.lab");
    assert(est_evil >= 500);
    assert(static_cast<double>(est_evil - 500) <= cms.error_bound() + 1e-9);

    CountMinSketch cms2(cms.width(), cms.depth());
    cms2.update("evil.whitedns.lab", 100, true);
    assert(cms.merge(cms2));
    assert(cms.estimate("evil.whitedns.lab") >= 600);

    CountMinSketch bad(size_t{10}, size_t{2});
    assert(!cms.merge(bad));
    std::cout << "[PASS] CountMinSketch\n";
}

void test_sprt() {
    SprtDetector det(0.01, 0.05);
    assert(approx(det.upper_bound(), std::log(0.95 / 0.01)));
    assert(approx(det.lower_bound(), std::log(0.05 / 0.99)));

    // Consistent attack observations should trigger AcceptH1 quickly
    SprtState st = SprtState::Continue;
    for (int i = 0; i < 20 && st == SprtState::Continue; ++i) {
        st = det.update_bernoulli(true, 0.05, 0.60);
    }
    assert(st == SprtState::AcceptH1);
    assert(det.samples() <= 4);

    // Gaussian clean stream should accept H0
    det.reset();
    st = SprtState::Continue;
    for (int i = 0; i < 30 && st == SprtState::Continue; ++i) {
        st = det.update_gaussian(10.0, 10.0, 25.0, 4.0);
    }
    assert(st == SprtState::AcceptH0);
    std::cout << "[PASS] SprtDetector\n";
}

void test_hysteresis() {
    HysteresisController hc(0.80, 0.30, 20.0, 40.0);
    assert(!hc.step(0.50, 0.0).active);
    auto d1 = hc.step(0.85, 5.0);
    assert(d1.active && d1.changed && d1.reason == "tripped_high");

    // In hysteresis band -> hold
    auto d2 = hc.step(0.45, 10.0);
    assert(d2.active && !d2.changed && d2.reason == "hysteresis_hold");

    // Below clear_low but dwell not elapsed -> hold
    auto d3 = hc.step(0.10, 15.0);
    assert(d3.active && !d3.changed && d3.reason == "dwell_hold");

    // After min_dwell_sec -> clear
    auto d4 = hc.step(0.10, 30.0);
    assert(!d4.active && d4.changed && d4.reason == "cleared_low");

    // Cooldown prevents instant re-trip flapping
    auto d5 = hc.step(0.95, 50.0);
    assert(!d5.active && !d5.cooled_down && d5.reason == "cooldown_active");

    // After cooldown expires -> trips cleanly
    auto d6 = hc.step(0.95, 75.0);
    assert(d6.active && d6.changed && d6.transitions == 3);
    std::cout << "[PASS] HysteresisController\n";
}

void test_policer_math() {
    // Underloaded M/M/1/K: rho = 0.5, K = 4
    auto m1 = analyze_policer(50.0, 100.0, 4, 200.0, 2.0);
    assert(approx(m1.rho, 0.5));
    assert(!m1.overloaded);
    assert(m1.drop_prob > 0.0 && m1.drop_prob < 0.05);
    assert(approx(m1.mm1_wait_sec, 1.0 / 50.0));
    assert(approx(m1.bucket_envelope, 300.0));
    assert(approx(m1.effective_pps, 50.0 * (1.0 - m1.drop_prob)));
    assert(approx(m1.mean_queue_len, m1.effective_pps * m1.mean_sojourn_sec)); // Little's Law

    // Critical rho = 1.0 limit: P_K = 1 / (K + 1)
    auto m2 = analyze_policer(100.0, 100.0, 4);
    assert(m2.overloaded);
    assert(approx(m2.drop_prob, 0.2));
    assert(approx(m2.mean_queue_len, 2.0));
    assert(m2.mm1_wait_sec < 0.0);

    // Overloaded rho = 2.0, K = 10: must remain finite, no NaN/Inf
    auto m3 = analyze_policer(200.0, 100.0, 10);
    assert(std::isfinite(m3.drop_prob) && m3.drop_prob > 0.49 && m3.drop_prob < 0.51);
    assert(std::isfinite(m3.mean_queue_len) && m3.mean_queue_len > 8.0);
    std::cout << "[PASS] analyze_policer\n";
}

void test_wasserstein_1d() {
    std::vector<double> p = {10.0, 12.0, 14.0, 16.0};
    std::vector<double> q = {15.0, 17.0, 19.0, 21.0}; // shifted by +5
    std::vector<double> r = {22.0, 24.0, 26.0, 28.0}; // shifted by +12

    assert(approx(wasserstein_1d(p, p), 0.0));
    assert(approx(wasserstein_1d(p, q), 5.0)); // translation invariance
    assert(approx(wasserstein_1d(q, p), 5.0)); // symmetry
    assert(wasserstein_1d(p, r) <= wasserstein_1d(p, q) + wasserstein_1d(q, r) + 1e-9); // triangle inequality
    std::cout << "[PASS] wasserstein_1d\n";
}

void test_bgp_path() {
    auto ok = evaluate_bgp_path({65001, 65000, 65101}, {BgpRel::C2P, BgpRel::P2C}, {65101});
    assert(ok.valley_free && ok.origin_authorized && !ok.has_loop && approx(ok.risk_score, 0.0));

    auto valley = evaluate_bgp_path({65001, 65002, 65003}, {BgpRel::P2P, BgpRel::C2P}, {65003});
    assert(!valley.valley_free && valley.risk_score >= 0.35);

    auto hijack = evaluate_bgp_path({65001, 65999}, {BgpRel::C2P}, {65101});
    assert(!hijack.origin_authorized && hijack.moas_conflict && hijack.risk_score >= 0.55);

    auto loop = evaluate_bgp_path({65001, 65002, 65001}, {BgpRel::C2P, BgpRel::P2C}, {65001});
    assert(loop.has_loop);

    auto prepend = evaluate_bgp_path({65001, 65002, 65002, 65002}, {BgpRel::C2P}, {65002});
    assert(!prepend.has_loop && approx(prepend.prepend_ratio, 2.0));
    std::cout << "[PASS] evaluate_bgp_path\n";
}

void test_acl_verifier() {
    std::vector<AclRule> rules = {
        {10, "0.0.0.0/0", "198.51.100.0/24", "udp", 53, 53, "accept"},
        {20, "203.0.113.0/24", "198.51.100.10/32", "udp", 53, 53, "drop"},   // shadowed by 10
        {30, "203.0.113.5/32", "198.51.100.10/32", "udp", 53, 53, "accept"}, // redundant w/10, shadowed by 20
        {40, "192.0.2.0/24", "198.51.100.0/24", "tcp", 179, 179, "accept"},
        {50, "192.0.2.128/25", "198.51.100.0/23", "tcp", 179, 179, "drop"},  // correlated conflict w/40
    };
    auto issues = verify_acl_rules(rules);
    bool found_shadow = false, found_redundant = false, found_conflict = false;
    for (const auto& iss : issues) {
        if (iss.earlier_id == 10 && iss.later_id == 20 && iss.kind == "shadowed") found_shadow = true;
        if (iss.earlier_id == 10 && iss.later_id == 30 && iss.kind == "redundant") found_redundant = true;
        if (iss.earlier_id == 40 && iss.later_id == 50 && iss.kind == "correlated_conflict") found_conflict = true;
    }
    assert(found_shadow && found_redundant && found_conflict);
    std::cout << "[PASS] verify_acl_rules\n";
}

void test_ecmp_and_ucb_and_twin() {
    auto bal = analyze_ecmp_convergence({500, 500, 500, 500}, 10.0, 11.0, 4.0, 0.5, 10.0);
    assert(approx(bal.normalized_entropy, 1.0) && bal.balanced && bal.converged_in_slo);
    assert(approx(bal.t95_sec, -std::log(0.05) / 0.5, 1e-5));

    auto skew = analyze_ecmp_convergence({1000, 0, 0, 0}, 10.0, 25.0, 12.0, 0.5, 10.0);
    assert(approx(skew.normalized_entropy, 0.0) && !skew.balanced && !skew.converged_in_slo);

    UcbProbeScheduler sched(3);
    assert(std::isinf(sched.ucb_score(0)));
    sched.record_reward(0, 0.1);
    sched.record_reward(1, 0.9);
    assert(sched.select_arm() == 2); // unprobed arm explored first
    sched.record_reward(2, 0.2);
    for (int i = 0; i < 20; ++i) sched.record_reward(1, 0.95);
    // UCB1 explores under-sampled arm 2 (1 pull, mean 0.2 > arm 0 mean 0.1) over arm 1 (21 pulls).
    assert(sched.select_arm() == 2);
    // Once all arms are sampled equally, UCB1 exploits highest-reward arm 1.
    for (int i = 0; i < 20; ++i) {
        sched.record_reward(0, 0.1);
        sched.record_reward(2, 0.2);
    }
    assert(sched.select_arm() == 1);

    auto hi = digital_twin_fidelity({10, 11, 12}, {10, 11, 12}, {0.7, 0.2, 0.1}, {0.7, 0.2, 0.1}, 1.0);
    assert(approx(hi.fidelity_score, 1.0) && hi.verdict == "high");
    auto lo = digital_twin_fidelity({5, 6, 7}, {250, 260, 270}, {1.0, 0.0}, {0.0, 1.0}, 0.1);
    assert(lo.fidelity_score < 0.35 && lo.verdict == "low");
    std::cout << "[PASS] ECMP, UCB1, DigitalTwin\n";
}

} // namespace

int main() {
    test_count_min_sketch();
    test_sprt();
    test_hysteresis();
    test_policer_math();
    test_wasserstein_1d();
    test_bgp_path();
    test_acl_verifier();
    test_ecmp_and_ucb_and_twin();
    std::cout << "All FabricMath tests passed.\n";
    return 0;
}
