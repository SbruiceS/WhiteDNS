#include "whitedns/core/AutomationEngine.h"

#include <cassert>
#include <cmath>
#include <iostream>
#include <limits>
#include <map>
#include <string>
#include <vector>

namespace {

bool approx(double a, double b, double eps = 1e-9) {
    return std::fabs(a - b) <= eps;
}

} // namespace

int main() {
    using namespace whitedns::core;

    // 1. TokenBucketLimiter: burst, refill, retry delay, clock rollback, per-scope isolation
    {
        TokenBucketLimiter limiter(2.0, 3.0); // 2 QPS, burst 3
        assert(limiter.try_acquire("example.com|1.1.1.1", 10.0));
        assert(limiter.try_acquire("example.com|1.1.1.1", 10.0));
        assert(limiter.try_acquire("example.com|1.1.1.1", 10.0));
        assert(!limiter.try_acquire("example.com|1.1.1.1", 10.0));

        // Separate scope is unaffected
        assert(limiter.try_acquire("other.com|1.1.1.1", 10.0));
        assert(approx(limiter.next_retry_delay_sec("unseen.com|8.8.8.8", 10.0), 0.0));

        // Retry delay is exactly 0.5s for 1 token at 2 QPS
        assert(approx(limiter.next_retry_delay_sec("example.com|1.1.1.1", 10.0), 0.5));
        assert(approx(limiter.next_retry_delay_sec("example.com|1.1.1.1", 10.25), 0.25));
        assert(approx(limiter.next_retry_delay_sec("example.com|1.1.1.1", 10.5), 0.0));

        // Clock rollback does not panic or grant free tokens
        assert(!limiter.try_acquire("example.com|1.1.1.1", 9.0));

        // After 0.5s, 1 token refilled
        assert(limiter.try_acquire("example.com|1.1.1.1", 10.5));
        assert(!limiter.try_acquire("example.com|1.1.1.1", 10.5));

        // Request exceeding burst returns +inf delay and false
        assert(std::isinf(limiter.next_retry_delay_sec("example.com|1.1.1.1", 10.5, 4.0)));
        assert(!limiter.try_acquire("example.com|1.1.1.1", 10.5, 4.0));

        // Zero-rate limiter cannot refill past initial burst
        TokenBucketLimiter zero_rate(0.0, 1.0);
        assert(zero_rate.try_acquire("a", 0.0));
        assert(!zero_rate.try_acquire("a", 100.0));
        assert(std::isinf(zero_rate.next_retry_delay_sec("a", 100.0)));

        // Invalid token inputs fail closed
        assert(!limiter.try_acquire("example.com|1.1.1.1", 20.0, -1.0));
        assert(!limiter.try_acquire("example.com|1.1.1.1", 20.0, std::numeric_limits<double>::quiet_NaN()));
        assert(limiter.try_acquire("example.com|1.1.1.1", 20.0, 0.0));
    }

    // 2. Exponential backoff with deterministic caller-supplied jitter
    {
        assert(approx(TokenBucketLimiter::exponential_backoff_sec(0, 0.25, 30.0, 0.0), 0.25));
        assert(approx(TokenBucketLimiter::exponential_backoff_sec(1, 0.25, 30.0, 0.0), 0.50));
        assert(approx(TokenBucketLimiter::exponential_backoff_sec(2, 0.25, 30.0, 0.0), 1.00));
        assert(approx(TokenBucketLimiter::exponential_backoff_sec(-3, 0.25, 30.0, 0.0), 0.25));
        assert(approx(TokenBucketLimiter::exponential_backoff_sec(2, 0.25, 30.0, 1.0), 1.25));
        assert(approx(TokenBucketLimiter::exponential_backoff_sec(2, 0.25, 30.0, 0.5), 1.125));
        assert(approx(TokenBucketLimiter::exponential_backoff_sec(100, 0.25, 30.0, 1.0), 30.0));
        // Jitter clamped to [0, 1]
        assert(approx(TokenBucketLimiter::exponential_backoff_sec(2, 0.25, 30.0, -5.0), 1.00));
        assert(approx(TokenBucketLimiter::exponential_backoff_sec(2, 0.25, 30.0, 99.0), 1.25));
        assert(approx(TokenBucketLimiter::exponential_backoff_sec(2, 0.0, 30.0, 1.0), 0.0));
    }

    // 3. Non-dismissal guard (arXiv:2511.02559 / AIDA 2610.10608)
    {
        auto ok = classify_probe_outcome(ProbeOutcome::Ok, true);
        assert(ok.dismissable_as_clean && ok.stage == "CHECKED_CLEAN");

        auto empty_expected = classify_probe_outcome(ProbeOutcome::EmptyAnswer, true);
        assert(!empty_expected.dismissable_as_clean && empty_expected.stage == "INCONCLUSIVE");

        auto empty_ok = classify_probe_outcome(ProbeOutcome::EmptyAnswer, false);
        assert(empty_ok.dismissable_as_clean && empty_ok.stage == "CHECKED_CLEAN");

        for (ProbeOutcome bad : {ProbeOutcome::Timeout, ProbeOutcome::Truncated,
                                 ProbeOutcome::ServFail, ProbeOutcome::Refused,
                                 ProbeOutcome::ParseError}) {
            auto v1 = classify_probe_outcome(bad, true);
            auto v2 = classify_probe_outcome(bad, false);
            assert(!v1.dismissable_as_clean && v1.stage == "INCONCLUSIVE" && !v1.reason.empty());
            assert(!v2.dismissable_as_clean && v2.stage == "INCONCLUSIVE" && !v2.reason.empty());
        }
    }

    // 4. DriftDetector: baseline confirmation hysteresis, zero alert storms, reset
    {
        DriftDetector detector(0.15, 3, 3.5);
        BaselineSnapshot base;
        base.target = "example.com";
        base.vantage = "eu-central";
        base.nxdomain_ratio = 0.02;
        base.median_rtt_ms = 20.0;
        base.mad_rtt_ms = 2.0;
        base.entropy_p95 = 3.1;
        base.median_ttl = 300.0;
        base.qtype_dist = {0.70, 0.20, 0.10};

        // Without baseline
        auto no_base = detector.evaluate(base);
        assert(!no_base.shifted && !no_base.drift_confirmed && no_base.action == "no_baseline");

        detector.set_baseline(base);
        auto stable = detector.evaluate(base);
        assert(!stable.shifted && !stable.drift_confirmed && stable.consecutive_shifts == 0);
        assert(approx(stable.js_divergence, 0.0));
        assert(approx(stable.rtt_robust_z, 0.0));
        assert(approx(stable.cusum_pos, 0.0));
        assert(stable.action == "stable");

        // Distribution shift across 2 windows -> NOT yet confirmed
        BaselineSnapshot shifted = base;
        shifted.qtype_dist = {0.05, 0.05, 0.90};
        auto s1 = detector.evaluate(shifted);
        assert(s1.shifted && !s1.drift_confirmed && s1.consecutive_shifts == 1 && s1.js_divergence > 0.15);
        assert(s1.cusum_pos > 0.0);
        assert(s1.action == "monitor_pending_confirmation");

        auto s2 = detector.evaluate(shifted);
        assert(s2.shifted && !s2.drift_confirmed && s2.consecutive_shifts == 2);

        // Intervening stable window resets consecutive counter (prevents transient storms)
        auto calm = detector.evaluate(base);
        assert(!calm.shifted && !calm.drift_confirmed && calm.consecutive_shifts == 0);

        // 3 consecutive shifts confirm drift
        assert(!detector.evaluate(shifted).drift_confirmed);
        assert(!detector.evaluate(shifted).drift_confirmed);
        auto s3 = detector.evaluate(shifted);
        assert(s3.shifted && s3.drift_confirmed && s3.consecutive_shifts == 3);
        assert(s3.action == "schedule_baseline_rotation");

        // RTT robust z-score trigger with MAD=2.0: delta=20ms => z = 0.6745 * 10 = 6.745 > 3.5
        detector.reset_counters();
        BaselineSnapshot rtt_spike = base;
        rtt_spike.median_rtt_ms = 40.0;
        auto rz = detector.evaluate(rtt_spike);
        assert(rz.shifted && approx(rz.rtt_robust_z, 0.6745 * 10.0));

        // MAD = 0 stays finite and safe
        BaselineSnapshot zero_mad = base;
        zero_mad.mad_rtt_ms = 0.0;
        detector.set_baseline(zero_mad);
        auto zm = detector.evaluate(rtt_spike);
        assert(std::isfinite(zm.rtt_robust_z) && approx(zm.rtt_robust_z, 0.0));
        assert(!zm.shifted);
    }

    // 5. AlertDeduplicator & collision-free keys + pruning
    {
        AlertDeduplicator dedup;
        assert(dedup.should_dispatch("example.com", "R1", "SUSPECTED", 1000.0, 3600.0));
        assert(!dedup.should_dispatch("example.com", "R1", "SUSPECTED", 1500.0, 3600.0));
        assert(!dedup.should_dispatch("example.com", "R1", "SUSPECTED", 4599.0, 3600.0));
        // Different stage dispatches independently
        assert(dedup.should_dispatch("example.com", "R1", "CONFIRMED", 1500.0, 3600.0));
        // Delimiter-collision test: ("a|b", "c", "d") vs ("a", "b|c", "d")
        assert(dedup.should_dispatch("a|b", "c", "d", 1000.0, 3600.0));
        assert(dedup.should_dispatch("a", "b|c", "d", 1000.0, 3600.0));
        assert(dedup.tracked_keys() == 4);

        // Cooldown elapsed -> allowed again
        assert(dedup.should_dispatch("example.com", "R1", "SUSPECTED", 4600.0, 3600.0));
        assert(dedup.tracked_keys() == 4);

        // Prune removes the 3 expired entries from 1000/1500, keeps 4600
        dedup.prune_expired(5200.0, 3600.0);
        assert(dedup.tracked_keys() == 1);
    }

    // 6. diff_audit_findings ranking & regression detection
    {
        std::map<std::string, std::string> prev = {
            {"dnssec", "pass"},
            {"caa", "warning"},
            {"dmarc", "inconclusive"},
            {"open_xfr", "fail"},
            {"tlsa", "ok"},
            {"legacy", "info"}
        };
        std::map<std::string, std::string> curr = {
            {"dnssec", "fail"},          // 0 -> 3 regression
            {"caa", "inconclusive"},     // 1 -> 2 regression
            {"dmarc", "warning"},        // 2 -> 1 improvement
            {"open_xfr", "pass"},        // 3 -> 0 improvement
            {"tlsa", "pass"},            // 0 -> 0 unchanged
            {"new_bad", "exposed"},      // added (>0) -> has_regression = true
            {"new_clean", "info"}        // added (0)
        };
        auto diff = diff_audit_findings(prev, curr);
        assert(diff.has_regression);
        assert(diff.unchanged == 1);
        assert((diff.regressions == std::vector<std::string>{"caa", "dnssec"}));
        assert((diff.improvements == std::vector<std::string>{"dmarc", "open_xfr"}));
        assert((diff.added == std::vector<std::string>{"new_bad", "new_clean"}));
        assert((diff.removed == std::vector<std::string>{"legacy"}));

        // Clean diff with no regressions
        auto clean_diff = diff_audit_findings({{"a", "pass"}, {"b", "warning"}},
                                              {{"a", "ok"}, {"b", "pass"}, {"c", "info"}});
        assert(!clean_diff.has_regression);
        assert(clean_diff.unchanged == 1);
        assert(clean_diff.improvements.size() == 1);
        assert(clean_diff.added.size() == 1);

        // Unknown status fails safe to inconclusive (2) > pass (0)
        auto unk_diff = diff_audit_findings({{"x", "pass"}}, {{"x", "mystery_state"}});
        assert(unk_diff.has_regression && unk_diff.regressions.size() == 1);
    }

    // 7. Secret redaction & safe JSON event serialization
    {
        const std::string fake_jwt = std::string("eyJhbGciOiJIUzI1NiJ9") + ".abc.def";
        const std::string fake_ghp = std::string("ghp") + "_1234567890abcdef";
        const std::string fake_gho = std::string("gho") + "_abcdef123456";
        const std::string fake_sk = std::string("sk") + "-proj-abc_123-xyz";
        const std::string raw =
            "auth=Bearer " + fake_jwt + "; "
            "token=tok12345 api_key=\"k_999\" password='pw!' secret=topsecret " +
            fake_ghp + " " + fake_gho + " " + fake_sk;
        std::string red = redact_secrets(raw);
        assert(red.find(fake_jwt.substr(0, 12)) == std::string::npos);
        assert(red.find("tok12345") == std::string::npos);
        assert(red.find("k_999") == std::string::npos);
        assert(red.find("pw!") == std::string::npos);
        assert(red.find("topsecret") == std::string::npos);
        assert(red.find(fake_ghp) == std::string::npos);
        assert(red.find(fake_gho) == std::string::npos);
        assert(red.find(fake_sk) == std::string::npos);
        assert(red.find("Bearer [REDACTED]") != std::string::npos);
        assert(red.find("token=[REDACTED]") != std::string::npos);
        assert(red.find("api_key=\"[REDACTED]\"") != std::string::npos);
        assert(red.find("password='[REDACTED]'") != std::string::npos);
        assert(red.find("secret=[REDACTED]") != std::string::npos);

        // Non-secret prose stays intact
        assert(redact_secrets("desk-lamp task-1 disk-0") == "desk-lamp task-1 disk-0");

        AutomationEvent ev;
        ev.target = "example.com";
        ev.rule_id = "DNSSEC-VAL-001";
        ev.stage = "CONFIRMED";
        ev.telemetry_mode = "active_multi_vantage";
        ev.posture = "exposed";
        ev.fault_score = 82;
        ev.source_audit_digest = "deadbeef01234567";
        ev.has_ede = true;
        ev.ede_code = 6;
        ev.gates_passed = 5; // clamped to 3
        ev.suppression_checked = true;
        const std::string fake_bearer_val = std::string("unit") + "test-val-123";
        ev.summary = "Line1 \"quoted\"\\slash\nBearer " + fake_bearer_val + " token=xyz987\t" + std::string(1, '\x07');

        std::string json = build_automation_event_json(ev);
        assert(json.find("\"schema\":\"whitedns.automation.event.v1\"") != std::string::npos);
        assert(json.find("\"ede_code\":6") != std::string::npos);
        assert(json.find("\"gates_passed\":3") != std::string::npos);
        assert(json.find("\"suppression_checked\":true") != std::string::npos);
        assert(json.find(fake_bearer_val) == std::string::npos);
        assert(json.find("xyz987") == std::string::npos);
        assert(json.find("\\\"quoted\\\"") != std::string::npos);
        assert(json.find("\\\\slash") != std::string::npos);
        assert(json.find("\\n") != std::string::npos);
        assert(json.find("\\t") != std::string::npos);
        assert(json.find("\\u0007") != std::string::npos);

        // When has_ede is false, ede_code field is omitted
        AutomationEvent ev2 = ev;
        ev2.has_ede = false;
        ev2.gates_passed = -2; // clamped to 0
        std::string json2 = build_automation_event_json(ev2);
        assert(json2.find("\"ede_code\"") == std::string::npos);
        assert(json2.find("\"gates_passed\":0") != std::string::npos);
    }

    std::cout << "automation_engine tests passed\n";
    return 0;
}
