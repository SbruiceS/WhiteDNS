#include "whitedns/core/ChangeDetect.h"

#include <cassert>
#include <cmath>
#include <cstdint>
#include <iostream>
#include <limits>
#include <random>
#include <vector>

using namespace whitedns::core;

namespace {

constexpr double kSqrtTwoPi = 2.50662827463100050242;

bool approx(double a, double b, double tol = 1e-6) {
    return std::abs(a - b) <= tol;
}

std::vector<double> sample_normal(std::mt19937_64& rng, size_t n, double mean, double stddev) {
    std::normal_distribution<double> dist(mean, stddev);
    std::vector<double> out;
    out.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        out.push_back(dist(rng));
    }
    return out;
}

std::vector<double> sample_bimodal(std::mt19937_64& rng,
                                   size_t n,
                                   double sep,
                                   double stddev) {
    std::normal_distribution<double> dist(0.0, stddev);
    std::bernoulli_distribution coin(0.5);
    std::vector<double> out;
    out.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        out.push_back((coin(rng) ? sep : -sep) + dist(rng));
    }
    return out;
}

void test_page_hinkley() {
    // Upward shift detection
    PageHinkley ph(0.1, 15.0);
    std::mt19937_64 rng(42);
    for (int i = 0; i < 80; ++i) {
        auto r = ph.update(std::normal_distribution<double>(10.0, 0.5)(rng));
        assert(!r.alarm);
    }
    assert(approx(ph.mean(), 10.0, 0.3));

    bool tripped_up = false;
    bool tripped_down = false;
    for (int i = 0; i < 30; ++i) {
        auto r = ph.update(std::normal_distribution<double>(16.0, 0.5)(rng));
        if (r.alarm_up) tripped_up = true;
        if (r.alarm_down) tripped_down = true;
    }
    assert(tripped_up && !tripped_down);

    // Downward shift detection
    ph.reset();
    assert(ph.samples() == 0 && !ph.alarm() && approx(ph.up_stat(), 0.0));
    for (int i = 0; i < 80; ++i) {
        auto r = ph.update(std::normal_distribution<double>(20.0, 0.5)(rng));
        assert(!r.alarm);
    }
    tripped_up = false;
    tripped_down = false;
    for (int i = 0; i < 30; ++i) {
        auto r = ph.update(std::normal_distribution<double>(14.0, 0.5)(rng));
        if (r.alarm_up) tripped_up = true;
        if (r.alarm_down) tripped_down = true;
    }
    assert(!tripped_up && tripped_down);

    // Exact arithmetic check on simple deterministic stream:
    // t=1: x=5 -> mean=5, dev=0 -> up=0, down=0
    // t=2: x=11 -> mean=8, dev=3 -> up=max(0, 3-0.5)=2.5, down=0
    PageHinkley exact(0.5, 2.0);
    auto e1 = exact.update(5.0);
    assert(approx(e1.up_stat, 0.0) && approx(e1.down_stat, 0.0) && !e1.alarm);
    auto e2 = exact.update(11.0);
    assert(approx(e2.mean, 8.0) && approx(e2.up_stat, 2.5) && e2.alarm_up && !e2.alarm_down);

    // Non-finite inputs must be ignored safely
    auto e3 = exact.update(std::numeric_limits<double>::quiet_NaN());
    assert(e3.samples == 2 && approx(e3.up_stat, 2.5));
    std::cout << "[PASS] PageHinkley\n";
}

void test_shiryaev_roberts() {
    // Exact recursion verification: R_0=0, R_1=LR_1, R_2=(1+R_1)*LR_2
    ShiryaevRoberts sr(50.0);
    assert(approx(sr.stat_r(), 0.0) && approx(sr.arl0_lower_bound(), 50.0));

    auto r1 = sr.update_llr(std::log(3.0));
    assert(approx(r1.stat_r, 3.0) && !r1.alarm);

    auto r2 = sr.update_llr(std::log(4.0));
    assert(approx(r2.stat_r, (1.0 + 3.0) * 4.0) && !r2.alarm); // 16.0

    auto r3 = sr.update_llr(std::log(5.0));
    assert(approx(r3.stat_r, (1.0 + 16.0) * 5.0) && r3.alarm); // 85.0 >= 50.0

    // Log-space stability under very large accumulated log_R (no NaN/overflow crash)
    for (int i = 0; i < 1000; ++i) {
        auto r = sr.update_llr(2.0);
        assert(std::isfinite(r.log_r) && r.alarm);
    }
    assert(sr.log_r() > 1900.0);
    assert(std::isinf(sr.stat_r()));

    // Bernoulli stream: H0 p=0.05 vs H1 p=0.50
    sr.reset();
    assert(sr.samples() == 0 && !sr.alarm());
    for (int i = 0; i < 20; ++i) {
        auto r = sr.update_bernoulli(false, 0.05, 0.50);
        assert(!r.alarm);
    }
    bool bern_alarm = false;
    for (int i = 0; i < 10; ++i) {
        if (sr.update_bernoulli(true, 0.05, 0.50).alarm) {
            bern_alarm = true;
            break;
        }
    }
    assert(bern_alarm);

    // Gaussian stream: H0 N(10, 2^2) vs H1 N(15, 2^2)
    sr.reset();
    std::mt19937_64 rng(7);
    for (int i = 0; i < 40; ++i) {
        auto r = sr.update_gaussian(std::normal_distribution<double>(10.0, 2.0)(rng),
                                    10.0, 15.0, 2.0);
        assert(!r.alarm);
    }
    bool gauss_alarm = false;
    for (int i = 0; i < 15; ++i) {
        if (sr.update_gaussian(std::normal_distribution<double>(15.0, 2.0)(rng),
                               10.0, 15.0, 2.0).alarm) {
            gauss_alarm = true;
            break;
        }
    }
    assert(gauss_alarm);

    // Variance-change Gaussian stream (overdispersed traffic, arXiv:1202.2849)
    sr.reset();
    for (int i = 0; i < 30; ++i) {
        sr.update_gaussian_var(std::normal_distribution<double>(0.0, 1.0)(rng),
                               0.0, 1.0, 0.0, 3.0);
    }
    assert(!sr.alarm());
    bool var_alarm = false;
    for (int i = 0; i < 20; ++i) {
        if (sr.update_gaussian_var(std::normal_distribution<double>(0.0, 3.0)(rng),
                                   0.0, 1.0, 0.0, 3.0).alarm) {
            var_alarm = true;
            break;
        }
    }
    assert(var_alarm);
    std::cout << "[PASS] ShiryaevRoberts\n";
}

void test_windowed_glr() {
    WindowedGlr glr(0.0, 1.0, 32, 12.0);
    for (int i = 0; i < 40; ++i) {
        auto r = glr.update(0.0);
        assert(approx(r.stat, 0.0) && !r.alarm);
    }

    // Exact GLR formula check: 8 samples of +2.0 -> sum=16, G = 256 / (2*1*8) = 16.0
    GlrResult last;
    for (int i = 0; i < 8; ++i) {
        last = glr.update(2.0);
    }
    assert(approx(last.stat, 16.0));
    assert(last.alarm);
    assert(last.change_offset == 8);
    assert(approx(last.estimated_mean, 2.0));

    // Negative unknown post-change mean (-2.5 for 6 samples): G = (6*2.5)^2 / 12 = 18.75
    glr.reset();
    for (int i = 0; i < 30; ++i) glr.update(0.0);
    for (int i = 0; i < 6; ++i) last = glr.update(-2.5);
    assert(approx(last.stat, 18.75));
    assert(last.alarm);
    assert(last.change_offset == 6);
    assert(approx(last.estimated_mean, -2.5));

    // Noisy shift localization
    std::mt19937_64 rng(99);
    WindowedGlr glr_rtt(10.0, 1.0, 32, 10.0);
    for (int i = 0; i < 40; ++i) {
        auto r = glr_rtt.update(std::normal_distribution<double>(10.0, 1.0)(rng));
        assert(!r.alarm);
    }
    const size_t post_len = 10;
    for (size_t i = 0; i < post_len; ++i) {
        last = glr_rtt.update(std::normal_distribution<double>(14.0, 1.0)(rng));
    }
    assert(last.alarm);
    assert(last.change_offset >= 7 && last.change_offset <= 13);
    assert(last.estimated_mean > 12.5 && last.estimated_mean < 15.5);
    std::cout << "[PASS] WindowedGlr\n";
}

void test_kernel_mmd_cusum() {
    std::mt19937_64 rng(12345);
    auto baseline = sample_normal(rng, 200, 0.0, 1.0);

    // 1. Null stream: should stay well below threshold
    {
        KernelMmdCusum det(baseline, 20, 0.0, 0.05, 2.5);
        assert(det.bandwidth() > 0.3 && det.bandwidth() < 3.0);
        auto null_stream = sample_normal(rng, 120, 0.0, 1.0);
        for (double x : null_stream) {
            auto r = det.update(x);
            assert(std::isfinite(r.stat) && std::isfinite(r.block_mmd));
            assert(!r.alarm);
        }
    }

    // 2. Mean shift: N(0, 1) -> N(2.5, 1)
    {
        KernelMmdCusum det(baseline, 20, 0.0, 0.05, 2.0);
        auto shifted = sample_normal(rng, 80, 2.5, 1.0);
        bool alarmed = false;
        for (double x : shifted) {
            if (det.update(x).alarm) alarmed = true;
        }
        assert(alarmed);
    }

    // 3. Variance shift with IDENTICAL mean (0): N(0, 1) -> N(0, 4^2)
    {
        KernelMmdCusum det(baseline, 20, 0.0, 0.05, 2.0);
        auto var_shift = sample_normal(rng, 120, 0.0, 4.0);
        bool alarmed = false;
        for (double x : var_shift) {
            if (det.update(x).alarm) alarmed = true;
        }
        assert(alarmed);
    }

    // 4. Multimodal RTT shift (same mean = 0): unimodal N(0, 1) -> bimodal 0.5*N(-2.2, 0.25^2) + 0.5*N(+2.2, 0.25^2)
    {
        KernelMmdCusum det(baseline, 20, 0.0, 0.05, 2.0);
        auto bimodal = sample_bimodal(rng, 120, 2.2, 0.25);
        bool alarmed = false;
        for (double x : bimodal) {
            if (det.update(x).alarm) alarmed = true;
        }
        assert(alarmed);
    }

    // 5. Empty baseline safe no-op
    {
        KernelMmdCusum empty_det({}, 10);
        auto r = empty_det.update(1.0);
        assert(!r.alarm && approx(r.stat, 0.0));
    }
    std::cout << "[PASS] KernelMmdCusum\n";
}

void test_loo_kde_cusum() {
    std::mt19937_64 rng(2026);

    // Gaussian f0 = N(0, 1)
    LooKdeCusum det(0.0, 1.0, 40, 12.0);
    auto clean = sample_normal(rng, 100, 0.0, 1.0);
    for (double x : clean) {
        auto r = det.update(x);
        assert(std::isfinite(r.stat) && std::isfinite(r.last_llr));
        assert(!r.alarm);
    }

    // Unknown post-change distribution: shifted Gaussian N(4.0, 0.7^2)
    bool alarmed_shift = false;
    auto post = sample_normal(rng, 40, 4.0, 0.7);
    for (double x : post) {
        if (det.update(x).alarm) alarmed_shift = true;
    }
    assert(alarmed_shift);

    // Unknown post-change bimodal distribution (without specifying f1)
    det.reset();
    for (double x : sample_normal(rng, 50, 0.0, 1.0)) {
        det.update(x);
    }
    bool alarmed_bimodal = false;
    for (double x : sample_bimodal(rng, 60, 3.5, 0.35)) {
        if (det.update(x).alarm) alarmed_bimodal = true;
    }
    assert(alarmed_bimodal);

    // Custom f0 callback constructor
    auto gauss_f0 = [](double x) {
        return std::exp(-0.5 * x * x) / kSqrtTwoPi;
    };
    LooKdeCusum custom_det(gauss_f0, 30, 12.0);
    for (double x : sample_normal(rng, 40, 0.0, 1.0)) {
        custom_det.update(x);
    }
    bool custom_alarm = false;
    for (double x : sample_normal(rng, 40, -4.5, 0.5)) {
        if (custom_det.update(x).alarm) custom_alarm = true;
    }
    assert(custom_alarm);
    std::cout << "[PASS] LooKdeCusum\n";
}

void test_multi_channel_cusum() {
    auto mc = MultiChannelCusum::srlinux_default();
    assert(mc.channel_count() == 5);
    assert(mc.configs()[0].name == "eBGP");
    assert(mc.configs()[1].name == "DNS/UDP");
    assert(mc.configs()[2].name == "DNS/TCP");
    assert(mc.configs()[3].name == "gNMI");
    assert(mc.configs()[4].name == "excess");

    // Nominal baseline traffic across all 5 cpm-filter channels
    for (int i = 0; i < 30; ++i) {
        auto r = mc.update({10.0, 50.0, 5.0, 10.0, 1.0});
        assert(!r.alarm && r.alarm_count == 0 && approx(r.max_score, 0.0));
    }

    // Wrong-sized input is safely ignored
    auto ignored = mc.update({1.0, 2.0});
    assert(ignored.samples == 30 && !ignored.alarm);

    // DNS/UDP amplification flood on entry 20 only
    MultiChannelResult res;
    for (int i = 0; i < 10; ++i) {
        res = mc.update({10.0, 110.0, 5.0, 10.0, 1.0}); // z = (110-50)/15 = 4.0, step=+3.5
    }
    assert(res.alarm);
    assert(res.alarm_count == 1);
    assert(res.max_channel_index == 1);
    assert(res.max_channel_name == "DNS/UDP");
    assert(approx(res.channels[1].score, 35.0));
    assert(res.channels[1].alarm);
    assert(!res.channels[0].alarm && !res.channels[2].alarm &&
           !res.channels[3].alarm && !res.channels[4].alarm);

    // Single-channel update by name on excess (entry 900)
    auto ex = mc.update_channel("excess", 6.0); // z = 5.0, score = 4.5 > 4.0
    assert(ex.alarm_count == 2);
    assert(ex.channels[4].alarm);
    assert(approx(ex.channels[4].score, 4.5));

    mc.reset_channel(4);
    assert(!mc.status().channels[4].alarm);
    assert(mc.status().alarm_count == 1);

    mc.reset();
    assert(mc.samples() == 0 && !mc.status().alarm);
    std::cout << "[PASS] MultiChannelCusum\n";
}

} // namespace

int main() {
    test_page_hinkley();
    test_shiryaev_roberts();
    test_windowed_glr();
    test_kernel_mmd_cusum();
    test_loo_kde_cusum();
    test_multi_channel_cusum();
    std::cout << "All ChangeDetect tests passed.\n";
    return 0;
}
