#include "whitedns/core/SketchPack.h"

#include <cassert>
#include <cmath>
#include <iostream>
#include <limits>
#include <string>
#include <unordered_map>
#include <vector>

using namespace whitedns::core;

namespace {

bool approx(double a, double b, double tol = 1e-6) {
    return std::abs(a - b) <= tol;
}

void test_count_sketch_accuracy_and_deletions() {
    // Check sizing formula: width = ceil(4 / eps^2), odd depth >= ceil(ln(1/delta) / (0.5*ln(4/3)))
    CountSketch cs(0.05, 0.01);
    assert(cs.width() == 1600);
    assert(cs.depth() >= 33 && (cs.depth() & 1ULL) == 1ULL);

    std::unordered_map<std::string, int64_t> exact;
    auto push = [&](const std::string& k, int64_t d) {
        cs.update(k, d);
        exact[k] += d;
    };

    push("heavy.whitedns.lab", 1000);
    push("churn.whitedns.lab", 500);
    push("churn.whitedns.lab", -350); // net +150
    push("gone.whitedns.lab", 400);
    push("gone.whitedns.lab", -400); // fully deleted -> 0
    push("negative.whitedns.lab", -250);

    for (int i = 0; i < 400; ++i) {
        push("noise-" + std::to_string(i) + ".lab", (i % 2 == 0) ? 3 : -2);
    }

    // Compute L2 norm of noise tail for Chebyshev error checking.
    double l2_sq = 0.0;
    for (const auto& kv : exact) {
        l2_sq += static_cast<double>(kv.second) * static_cast<double>(kv.second);
    }
    const double bound = 0.05 * std::sqrt(l2_sq);

    assert(cs.net_delta() == 1000 + 150 + 0 - 250 + 200);
    assert(std::abs(static_cast<double>(cs.estimate("heavy.whitedns.lab") - 1000)) <= bound + 1.0);
    assert(std::abs(static_cast<double>(cs.estimate("churn.whitedns.lab") - 150)) <= bound + 1.0);
    assert(std::abs(static_cast<double>(cs.estimate("gone.whitedns.lab") - 0)) <= bound + 1.0);
    assert(std::abs(static_cast<double>(cs.estimate("negative.whitedns.lab") - (-250))) <= bound + 1.0);

    // Exact cancellation with zero background traffic.
    CountSketch clean(size_t{64}, size_t{5});
    clean.update("alpha", 123);
    clean.update("beta", -77);
    clean.update("alpha", -123);
    clean.update("beta", 77);
    assert(clean.estimate("alpha") == 0);
    assert(clean.estimate("beta") == 0);
    assert(clean.net_delta() == 0);
    assert(clean.abs_update_sum() == 400);

    // Even-depth median path (no overflow / exact midpoint).
    CountSketch even_cs(size_t{32}, size_t{4});
    even_cs.update("k", 42);
    assert(even_cs.estimate("k") == 42);
    assert(even_cs.row_variance_bound(320.0) == 10.0);

    std::cout << "[PASS] CountSketch accuracy & deletions\n";
}

void test_count_sketch_merge_and_unbiasedness() {
    CountSketch leaf1(size_t{512}, size_t{7}, 0xabc123ULL);
    CountSketch leaf2(size_t{512}, size_t{7}, 0xabc123ULL);
    CountSketch mismatch_dims(size_t{256}, size_t{7}, 0xabc123ULL);
    CountSketch mismatch_seed(size_t{512}, size_t{7}, 0xdef456ULL);

    leaf1.update("dns1.lab", 300);
    leaf2.update("dns1.lab", 200);
    leaf1.update("dns2.lab", 100);
    leaf2.update("dns2.lab", -40);
    for (int i = 0; i < 100; ++i) {
        leaf1.update("src-" + std::to_string(i), 5);
        leaf2.update("src-" + std::to_string(i + 50), -3);
    }

    assert(!leaf1.merge(mismatch_dims));
    assert(!leaf1.merge(mismatch_seed));
    assert(leaf1.merge(leaf2));
    assert(std::abs(leaf1.estimate("dns1.lab") - 500) <= 5);
    assert(std::abs(leaf1.estimate("dns2.lab") - 60) <= 5);

    // Verify linearity: merged sketch matches single combined sketch identically.
    CountSketch combined(size_t{512}, size_t{7}, 0xabc123ULL);
    combined.update("dns1.lab", 500);
    combined.update("dns2.lab", 60);
    for (int i = 0; i < 100; ++i) {
        combined.update("src-" + std::to_string(i), 5);
        combined.update("src-" + std::to_string(i + 50), -3);
    }
    assert(leaf1.estimate("dns1.lab") == combined.estimate("dns1.lab"));
    assert(leaf1.estimate("dns2.lab") == combined.estimate("dns2.lab"));
    assert(leaf1.estimate("src-75") == combined.estimate("src-75"));

    // Empirical unbiasedness across independent seeds on a skewed stream.
    double sum_est = 0.0;
    const int trials = 60;
    for (int t = 0; t < trials; ++t) {
        CountSketch s(size_t{16}, size_t{3}, static_cast<uint64_t>(t + 1) * 0x9e37ULL);
        s.update("target", 50);
        for (int i = 0; i < 200; ++i) {
            s.update("bg-" + std::to_string(i), 2);
        }
        sum_est += static_cast<double>(s.estimate("target"));
    }
    const double mean_est = sum_est / static_cast<double>(trials);
    assert(std::abs(mean_est - 50.0) < 10.0);

    std::cout << "[PASS] CountSketch merge & unbiasedness\n";
}

void test_misra_gries() {
    MisraGries mg(4); // detects all items with f > N / 5
    std::unordered_map<std::string, uint64_t> exact;
    auto push = [&](const std::string& k, uint64_t d) {
        mg.update(k, d);
        exact[k] += d;
    };

    push("alpha", 120);
    push("beta", 80);
    push("gamma", 15);
    for (int i = 0; i < 60; ++i) {
        push("tail-" + std::to_string(i), 1);
    }
    // Total N = 275, threshold N / (k + 1) = 55.
    assert(mg.total_count() == 275);
    assert(mg.size() <= 4);
    assert(mg.error_bound() == 55);

    // Every item with true count > N / (k + 1) must be tracked with exact two-sided bound.
    for (const auto& kv : exact) {
        const uint64_t est = mg.estimate(kv.first);
        assert(est <= kv.second);
        assert(kv.second <= est + mg.error_bound());
        if (kv.second > mg.error_bound()) {
            assert(est > 0);
        }
    }

    auto top2 = mg.top(2);
    assert(top2.size() == 2);
    assert(top2[0].key == "alpha");
    assert(top2[1].key == "beta");

    // Batch update > min counter triggers multi-step decrement while preserving invariant.
    MisraGries batch(3);
    batch.update("a", 5);
    batch.update("b", 5);
    batch.update("c", 5);
    batch.update("d", 12); // N = 27, N / 4 = 6
    assert(batch.size() <= 3);
    assert(batch.estimate("d") <= 12 && 12 <= batch.upper_bound("d"));
    assert(batch.estimate("d") > 0);

    // Mergeability preserves exact Misra-Gries error guarantee.
    MisraGries mg2(4);
    mg2.update("alpha", 90);
    mg2.update("delta", 70);
    for (int i = 0; i < 40; ++i) mg2.update("other-" + std::to_string(i), 1);
    assert(!mg.merge(batch)); // k mismatch
    assert(mg.merge(mg2));
    assert(mg.size() <= 4);
    assert(mg.total_count() == 275 + 200);
    assert(mg.estimate("alpha") <= 210 && 210 <= mg.upper_bound("alpha"));
    assert(mg.estimate("alpha") > 0);
    assert(mg.estimate("beta") <= 80 && 80 <= mg.upper_bound("beta"));
    assert(mg.estimate("delta") <= 70 && 70 <= mg.upper_bound("delta"));

    std::cout << "[PASS] MisraGries\n";
}

void test_space_saving() {
    SpaceSaving ss(5); // error <= N / 5
    std::unordered_map<std::string, uint64_t> exact;
    auto push = [&](const std::string& k, uint64_t d) {
        ss.update(k, d);
        exact[k] += d;
    };

    push("exfil.bad.lab", 150);
    push("dns.core.lab", 100);
    for (int i = 0; i < 80; ++i) {
        push("ephemeral-" + std::to_string(i), 1);
    }

    assert(ss.total_count() == 330);
    assert(ss.size() == 5);
    assert(ss.error_bound() == 66);

    // Sum of tracked counts equals total stream count N.
    auto all = ss.top();
    uint64_t sum = 0;
    for (const auto& e : all) {
        sum += e.count;
        const uint64_t f = exact[e.key];
        assert(e.count >= f);
        assert(e.count - f <= e.error);
        assert(e.error <= ss.error_bound());
    }
    assert(sum == ss.total_count());

    // All heavy hitters with f > N / m must be present.
    assert(ss.contains("exfil.bad.lab"));
    assert(ss.contains("dns.core.lab"));
    assert(ss.top(2)[0].key == "exfil.bad.lab");
    assert(ss.top(2)[1].key == "dns.core.lab");

    // Untracked key reports count=0 and error=min_count() when table is full.
    auto miss = ss.estimate("ephemeral-0");
    if (!ss.contains("ephemeral-0")) {
        assert(miss.count == 0);
        assert(miss.error == ss.min_count());
        assert(exact["ephemeral-0"] <= miss.error);
    }

    // Batch update while full preserves sum == N and error bound.
    ss.update("burst.lab", 80);
    exact["burst.lab"] += 80;
    assert(ss.contains("burst.lab"));
    assert(ss.estimate("burst.lab").count >= 80);
    assert(ss.estimate("burst.lab").error <= ss.error_bound());

    std::cout << "[PASS] SpaceSaving\n";
}

void test_hyperloglog() {
    // Check alpha_m constants and precision clamping.
    assert(approx(HyperLogLog(4).alpha_m(), 0.673));
    assert(approx(HyperLogLog(5).alpha_m(), 0.697));
    assert(approx(HyperLogLog(6).alpha_m(), 0.709));
    assert(HyperLogLog(2).precision() == HyperLogLog::kMinPrecision);
    assert(HyperLogLog(24).precision() == HyperLogLog::kMaxPrecision);

    // Empty sketch estimates 0 via Linear Counting.
    HyperLogLog empty(12);
    assert(empty.zero_registers() == 4096);
    assert(approx(empty.estimate(), 0.0, 1e-9));

    // Small range (Linear Counting regime) with duplicates.
    HyperLogLog small_hll(12);
    for (int i = 0; i < 200; ++i) {
        small_hll.add("client-" + std::to_string(i));
        small_hll.add("client-" + std::to_string(i)); // duplicate
    }
    const double small_est = small_hll.estimate();
    assert(std::abs(small_est - 200.0) / 200.0 < 0.10);

    // Medium/large range (harmonic mean regime), p=12 -> RSE ~ 1.625%, allow generous 6% tolerance.
    HyperLogLog hll(12);
    const int n_unique = 50000;
    for (int i = 0; i < n_unique; ++i) {
        hll.add("qname-" + std::to_string(i) + ".whitedns.lab");
    }
    // Re-adding duplicates must not change the estimate.
    const double before_dup = hll.estimate();
    for (int i = 0; i < 5000; ++i) {
        hll.add("qname-" + std::to_string(i) + ".whitedns.lab");
    }
    assert(approx(hll.estimate(), before_dup, 1e-12));
    assert(std::abs(before_dup - n_unique) / n_unique < 0.06);

    // Merge disjoint + overlapping sets across two leaf collectors.
    HyperLogLog a(12, 0x7777ULL);
    HyperLogLog b(12, 0x7777ULL);
    HyperLogLog wrong_p(10, 0x7777ULL);
    HyperLogLog wrong_seed(12, 0x8888ULL);

    for (int i = 0; i < 15000; ++i) a.add("ip-" + std::to_string(i));
    for (int i = 10000; i < 25000; ++i) b.add("ip-" + std::to_string(i)); // 5000 overlap, 25000 unique total

    assert(!a.merge(wrong_p));
    assert(!a.merge(wrong_seed));
    assert(a.merge(b));
    assert(std::abs(a.estimate() - 25000.0) / 25000.0 < 0.06);

    // Clear resets back to zero.
    a.clear();
    assert(a.zero_registers() == a.register_count());
    assert(approx(a.estimate(), 0.0, 1e-9));

    std::cout << "[PASS] HyperLogLog\n";
}

void test_sflow_stats() {
    // Matches docs/labs/telemetry-math.md Section 1 reference values for R = 100.
    auto s9900 = sflow_stats(99, 100.0, 9900);
    assert(approx(s9900.estimated_packets, 9900.0));
    assert(approx(s9900.variance, 9900.0 * 99.0));
    assert(approx(s9900.rse, 0.10, 1e-9));
    assert(approx(s9900.detection_prob, 1.0 - std::pow(0.99, 9900.0), 1e-12));

    auto s10 = sflow_stats(0, 100.0, 10);
    assert(approx(s10.estimated_packets, 0.0));
    assert(approx(s10.detection_prob, 1.0 - std::pow(0.99, 10.0), 1e-12)); // ~9.56%
    assert(approx(s10.variance, 10.0 * 99.0));
    assert(approx(s10.rse, std::sqrt(99.0 / 10.0)));

    auto s100 = sflow_stats(1, 100.0, 100);
    assert(approx(s100.estimated_packets, 100.0));
    assert(approx(s100.detection_prob, 1.0 - std::pow(0.99, 100.0), 1e-12)); // ~63.4%

    // Plug-in mode when flow_len_l == 0 uses F_hat = R * S_i.
    auto plug = sflow_stats(16, 100.0);
    assert(approx(plug.estimated_packets, 1600.0));
    assert(approx(plug.variance, 1600.0 * 99.0));
    assert(approx(plug.rse, std::sqrt(99.0 / 1600.0)));
    assert(approx(plug.detection_prob, 0.0));

    // Edge cases: R == 1 (unsampled), S_i == 0 & L == 0.
    auto unsampled = sflow_stats(42, 1.0, 42);
    assert(approx(unsampled.estimated_packets, 42.0));
    assert(approx(unsampled.variance, 0.0));
    assert(approx(unsampled.rse, 0.0));
    assert(approx(unsampled.detection_prob, 1.0));

    auto zero = sflow_stats(0, 100.0, 0);
    assert(approx(zero.estimated_packets, 0.0));
    assert(approx(zero.variance, 0.0));
    assert(std::isinf(zero.rse));
    assert(approx(zero.detection_prob, 0.0));

    std::cout << "[PASS] sflow_stats\n";
}

} // namespace

int main() {
    test_count_sketch_accuracy_and_deletions();
    test_count_sketch_merge_and_unbiasedness();
    test_misra_gries();
    test_space_saving();
    test_hyperloglog();
    test_sflow_stats();
    std::cout << "ALL SketchPack tests PASSED\n";
    return 0;
}
