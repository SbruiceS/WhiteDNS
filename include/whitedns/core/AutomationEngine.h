#ifndef WHITEDNS_CORE_AUTOMATION_ENGINE_H
#define WHITEDNS_CORE_AUTOMATION_ENGINE_H

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <unordered_map>
#include <vector>

namespace whitedns::core {

// Per-scope token-bucket rate limiter for safe continuous active probing.
// Grounded in WhiteDNS AUTOMATION_BLUEPRINT.md Section 2.E (QueryControl QPS caps,
// deterministic jitter, and exponential backoff on SERVFAIL/REFUSED/timeout).
class TokenBucketLimiter {
public:
    TokenBucketLimiter(double qps_rate, double burst_capacity);

    // Attempt to consume `tokens` from `scope_key` at timestamp `now_sec`.
    // Returns true if allowed (and tokens are deducted), false otherwise.
    bool try_acquire(const std::string& scope_key, double now_sec, double tokens = 1.0);

    // Seconds until `tokens` will be available for `scope_key` at `now_sec`.
    // Returns 0.0 when immediately available, or +inf when impossible.
    double next_retry_delay_sec(const std::string& scope_key, double now_sec, double tokens = 1.0) const;

    // Deterministic exponential backoff:
    //   raw = min(max_sec, base_sec * 2^attempt)
    //   delay = min(max_sec, raw * (1.0 + 0.25 * clamp(jitter_unit, 0.0, 1.0)))
    // Caller supplies `jitter_unit` in [0, 1] so unit tests remain exact.
    static double exponential_backoff_sec(int attempt,
                                          double base_sec = 0.25,
                                          double max_sec = 30.0,
                                          double jitter_unit = 0.0);

private:
    struct BucketState {
        double tokens = 0.0;
        double last_refill_sec = 0.0;
    };

    double qps_rate_ = 0.0;
    double burst_capacity_ = 0.0;
    std::unordered_map<std::string, BucketState> buckets_;
};

// Empty-result / timeout non-dismissal guard.
// Grounded in AUTOMATION_BLUEPRINT.md (referencing arXiv:2511.02559 / differential invariants)
// and ARXIV_CLUSTER_AUTOMATION_OPS.md (arXiv:2610.10608 AIDA / Alert-Bench: empty query results
// caused 40-70% missed threats via premature dismissal; arXiv:2411.10188 timeout semantics).
enum class ProbeOutcome {
    Ok,
    EmptyAnswer,
    Timeout,
    Truncated,
    ServFail,
    Refused,
    ParseError
};

struct NonDismissalVerdict {
    std::string stage;
    bool dismissable_as_clean = false;
    std::string reason;
};

// Classify a probe outcome without ever silently dismissing failed, truncated,
// or unexpected-empty telemetry as clean.
NonDismissalVerdict classify_probe_outcome(ProbeOutcome outcome, bool expect_records = true);

// Concept-drift baseline detector using Jensen-Shannon divergence (log2),
// Iglewicz-Hoaglin robust MAD z-score, and one-sided Page's CUSUM.
// Confirms drift only after `>= confirm_windows` consecutive shifted windows
// to prevent alert storms (AUTOMATION_BLUEPRINT.md Section 2.C).
struct BaselineSnapshot {
    std::string target;
    std::string vantage;
    double nxdomain_ratio = 0.0;
    double median_rtt_ms = 0.0;
    double mad_rtt_ms = 0.0;
    double entropy_p95 = 0.0;
    double median_ttl = 0.0;
    std::vector<double> qtype_dist;
};

struct DriftVerdict {
    bool shifted = false;
    bool drift_confirmed = false;
    int consecutive_shifts = 0;
    double js_divergence = 0.0;
    double rtt_robust_z = 0.0;
    double cusum_pos = 0.0;
    std::string action;
};

class DriftDetector {
public:
    explicit DriftDetector(double js_threshold = 0.15,
                           int confirm_windows = 3,
                           double z_threshold = 3.5);

    void set_baseline(const BaselineSnapshot& b);
    DriftVerdict evaluate(const BaselineSnapshot& current);
    void reset_counters();

private:
    double js_threshold_ = 0.15;
    int confirm_windows_ = 3;
    double z_threshold_ = 3.5;
    bool has_baseline_ = false;
    BaselineSnapshot baseline_;
    int consecutive_shifts_ = 0;
    double cusum_pos_ = 0.0;
};

// Alert deduplicator and cooldown gate keyed by (target, rule_id, stage).
// Uses collision-free length-prefixed keys to prevent delimiter injection.
class AlertDeduplicator {
public:
    bool should_dispatch(const std::string& target,
                         const std::string& rule_id,
                         const std::string& stage,
                         double now_sec,
                         double cooldown_sec = 3600.0);

    size_t tracked_keys() const;
    void prune_expired(double now_sec, double cooldown_sec = 3600.0);

private:
    std::unordered_map<std::string, double> last_dispatched_;
};

// Audit finding diff and regression detector.
// Severity ranking: pass/ok/info=0 < warning=1 < inconclusive=2 < fail/exposed=3.
// Unknown statuses fail safe to rank 2 (inconclusive).
struct FindingDiffReport {
    std::vector<std::string> regressions;
    std::vector<std::string> improvements;
    std::vector<std::string> added;
    std::vector<std::string> removed;
    int unchanged = 0;
    bool has_regression = false;
};

FindingDiffReport diff_audit_findings(const std::map<std::string, std::string>& prev,
                                      const std::map<std::string, std::string>& curr);

// Safe webhook / automation event payload with secret redaction and RFC 8259 JSON escaping.
// Grounded in AUTOMATION_BLUEPRINT.md Section 4.
struct AutomationEvent {
    std::string schema = "whitedns.automation.event.v1";
    std::string target;
    std::string rule_id;
    std::string stage;
    std::string telemetry_mode;
    std::string posture;
    int fault_score = 0;
    std::string source_audit_digest;
    bool has_ede = false;
    uint16_t ede_code = 0;
    int gates_passed = 0;
    bool suppression_checked = true;
    std::string summary;
};

// Redact common credential/token patterns:
// Bearer ..., token=..., api_key=..., password=..., secret=..., ghp_..., gho_..., sk-...
std::string redact_secrets(const std::string& text);

// Serialize AutomationEvent to compact JSON with RFC 8259 escaping and secret redaction on summary.
std::string build_automation_event_json(const AutomationEvent& ev);

} // namespace whitedns::core

#endif // WHITEDNS_CORE_AUTOMATION_ENGINE_H
