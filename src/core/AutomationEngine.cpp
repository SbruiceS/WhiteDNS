#include "whitedns/core/AutomationEngine.h"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <iomanip>
#include <limits>
#include <sstream>

namespace whitedns::core {

namespace {

constexpr double kEps = 1e-12;
constexpr double kCusumSlack = 0.05;
constexpr double kIglewiczConstant = 0.6745;

double clamp_double(double v, double lo, double hi) {
    if (!std::isfinite(v)) return lo;
    return (std::max)(lo, (std::min)(hi, v));
}

std::string to_lower_trimmed(const std::string& s) {
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) {
        ++start;
    }
    size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) {
        --end;
    }
    std::string out;
    out.reserve(end - start);
    for (size_t i = start; i < end; ++i) {
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(s[i]))));
    }
    return out;
}

double compute_js_divergence(const std::vector<double>& p, const std::vector<double>& q) {
    if (p.empty() || p.size() != q.size()) return 0.0;
    double sum_p = 0.0;
    double sum_q = 0.0;
    for (size_t i = 0; i < p.size(); ++i) {
        double pi = (std::isfinite(p[i]) && p[i] > 0.0) ? p[i] : 0.0;
        double qi = (std::isfinite(q[i]) && q[i] > 0.0) ? q[i] : 0.0;
        sum_p += pi;
        sum_q += qi;
    }
    if (sum_p <= 0.0 || sum_q <= 0.0) return 0.0;

    double kl_pm = 0.0;
    double kl_qm = 0.0;
    for (size_t i = 0; i < p.size(); ++i) {
        double pi = ((std::isfinite(p[i]) && p[i] > 0.0) ? p[i] : 0.0) / sum_p;
        double qi = ((std::isfinite(q[i]) && q[i] > 0.0) ? q[i] : 0.0) / sum_q;
        double mi = 0.5 * (pi + qi);
        if (mi <= 0.0) continue;
        if (pi > 0.0) kl_pm += pi * std::log2(pi / mi);
        if (qi > 0.0) kl_qm += qi * std::log2(qi / mi);
    }
    double js = 0.5 * (kl_pm + kl_qm);
    return clamp_double(js, 0.0, 1.0);
}

std::string make_dedup_key(const std::string& target,
                           const std::string& rule_id,
                           const std::string& stage) {
    std::string key;
    key.reserve(target.size() + rule_id.size() + stage.size() + 24);
    key += std::to_string(target.size());
    key.push_back(':');
    key += target;
    key.push_back('|');
    key += std::to_string(rule_id.size());
    key.push_back(':');
    key += rule_id;
    key.push_back('|');
    key += std::to_string(stage.size());
    key.push_back(':');
    key += stage;
    return key;
}

int finding_status_rank(const std::string& raw_status) {
    const std::string s = to_lower_trimmed(raw_status);
    if (s == "pass" || s == "ok" || s == "info" || s == "clean" || s == "resolved") {
        return 0;
    }
    if (s == "warning" || s == "warn" || s == "degraded") {
        return 1;
    }
    if (s == "inconclusive" || s == "unknown" || s == "timeout" || s == "partial") {
        return 2;
    }
    if (s == "fail" || s == "failed" || s == "exposed" ||
        s == "critical" || s == "error" || s == "confirmed") {
        return 3;
    }
    // Fail safe: unknown status ranks as inconclusive rather than pass.
    return 2;
}

bool match_ci_at(const std::string& text, size_t pos, const char* literal) {
    size_t i = 0;
    while (literal[i] != '\0') {
        if (pos + i >= text.size()) return false;
        unsigned char a = static_cast<unsigned char>(text[pos + i]);
        unsigned char b = static_cast<unsigned char>(literal[i]);
        if (std::tolower(a) != std::tolower(b)) return false;
        ++i;
    }
    return true;
}

bool match_exact_at(const std::string& text, size_t pos, const char* literal) {
    size_t i = 0;
    while (literal[i] != '\0') {
        if (pos + i >= text.size() || text[pos + i] != literal[i]) return false;
        ++i;
    }
    return true;
}

bool is_word_char(char c) {
    unsigned char uc = static_cast<unsigned char>(c);
    return std::isalnum(uc) != 0 || c == '_';
}

bool is_kv_value_delimiter(char c) {
    unsigned char uc = static_cast<unsigned char>(c);
    return std::isspace(uc) != 0 || c == '&' || c == ';' || c == ',' ||
           c == '"' || c == '\'' || c == ')' || c == ']' || c == '}';
}

bool is_token_body_char(char c, bool allow_hyphen) {
    unsigned char uc = static_cast<unsigned char>(c);
    return std::isalnum(uc) != 0 || c == '_' || (allow_hyphen && c == '-');
}

std::string json_escape(const std::string& input) {
    std::string out;
    out.reserve(input.size() + 8);
    for (unsigned char c : input) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    static constexpr char kHex[] = "0123456789abcdef";
                    out += "\\u00";
                    out.push_back(kHex[(c >> 4) & 0x0F]);
                    out.push_back(kHex[c & 0x0F]);
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

bool is_kv_boundary_before(const std::string& text, size_t pos) {
    if (pos == 0) return true;
    unsigned char prev = static_cast<unsigned char>(text[pos - 1]);
    return std::isalnum(prev) == 0;
}

} // namespace

// ---------------------------------------------------------------------------
// TokenBucketLimiter
// ---------------------------------------------------------------------------

TokenBucketLimiter::TokenBucketLimiter(double qps_rate, double burst_capacity)
    : qps_rate_((std::isfinite(qps_rate) && qps_rate > 0.0) ? qps_rate : 0.0),
      burst_capacity_((std::isfinite(burst_capacity) && burst_capacity > 0.0) ? burst_capacity : 0.0) {}

bool TokenBucketLimiter::try_acquire(const std::string& scope_key, double now_sec, double tokens) {
    if (!std::isfinite(now_sec) || !std::isfinite(tokens) || tokens < 0.0) {
        return false;
    }
    if (tokens == 0.0) {
        return true;
    }

    auto it = buckets_.find(scope_key);
    if (it == buckets_.end()) {
        BucketState fresh;
        fresh.tokens = burst_capacity_;
        fresh.last_refill_sec = now_sec;
        it = buckets_.emplace(scope_key, fresh).first;
    } else if (now_sec > it->second.last_refill_sec) {
        double elapsed = now_sec - it->second.last_refill_sec;
        double refilled = it->second.tokens + elapsed * qps_rate_;
        it->second.tokens = (std::min)(burst_capacity_, refilled);
        it->second.last_refill_sec = now_sec;
    }

    if (it->second.tokens + kEps >= tokens) {
        it->second.tokens = (std::max)(0.0, it->second.tokens - tokens);
        return true;
    }
    return false;
}

double TokenBucketLimiter::next_retry_delay_sec(const std::string& scope_key,
                                                double now_sec,
                                                double tokens) const {
    if (!std::isfinite(now_sec) || !std::isfinite(tokens)) {
        return std::numeric_limits<double>::infinity();
    }
    if (tokens <= 0.0) {
        return 0.0;
    }

    double available = burst_capacity_;
    auto it = buckets_.find(scope_key);
    if (it != buckets_.end()) {
        available = it->second.tokens;
        if (now_sec > it->second.last_refill_sec) {
            double elapsed = now_sec - it->second.last_refill_sec;
            available = (std::min)(burst_capacity_, available + elapsed * qps_rate_);
        }
    }

    if (available + kEps >= tokens) {
        return 0.0;
    }
    if (tokens > burst_capacity_ || qps_rate_ <= 0.0) {
        return std::numeric_limits<double>::infinity();
    }
    return (tokens - available) / qps_rate_;
}

double TokenBucketLimiter::exponential_backoff_sec(int attempt,
                                                   double base_sec,
                                                   double max_sec,
                                                   double jitter_unit) {
    if (!std::isfinite(base_sec) || base_sec <= 0.0 ||
        !std::isfinite(max_sec) || max_sec <= 0.0) {
        return 0.0;
    }
    int exp = (attempt < 0) ? 0 : attempt;
    double raw = (exp >= 62) ? max_sec : (std::min)(max_sec, base_sec * std::ldexp(1.0, exp));
    double j = clamp_double(jitter_unit, 0.0, 1.0);
    double with_jitter = raw * (1.0 + 0.25 * j);
    return (std::min)(max_sec, with_jitter);
}

// ---------------------------------------------------------------------------
// Empty-Result / Timeout Non-Dismissal Guard
// ---------------------------------------------------------------------------

NonDismissalVerdict classify_probe_outcome(ProbeOutcome outcome, bool expect_records) {
    switch (outcome) {
        case ProbeOutcome::Ok:
            return {"CHECKED_CLEAN", true,
                    "Probe succeeded with valid response telemetry."};
        case ProbeOutcome::EmptyAnswer:
            if (!expect_records) {
                return {"CHECKED_CLEAN", true,
                        "Empty answer matches expectation (no records expected)."};
            }
            return {"INCONCLUSIVE", false,
                    "Empty answer when records were expected; never dismiss as clean "
                    "(arXiv:2511.02559 / AIDA 2610.10608)."};
        case ProbeOutcome::Timeout:
            return {"INCONCLUSIVE", false,
                    "Probe timed out; missing telemetry cannot dismiss findings "
                    "(arXiv:2411.10188 / 2511.02559 / 2610.10608)."};
        case ProbeOutcome::Truncated:
            return {"INCONCLUSIVE", false,
                    "Response truncated (TC=1); TCP fallback required before dismissal "
                    "(arXiv:2205.00746 / 2511.02559)."};
        case ProbeOutcome::ServFail:
            return {"INCONCLUSIVE", false,
                    "SERVFAIL returned; run CD=0/CD=1 differential and record EDE "
                    "before dismissal."};
        case ProbeOutcome::Refused:
            return {"INCONCLUSIVE", false,
                    "REFUSED returned; policy or authorization denial is not proof "
                    "of cleanliness."};
        case ProbeOutcome::ParseError:
            return {"INCONCLUSIVE", false,
                    "Response parse error; malformed telemetry cannot dismiss findings."};
    }
    return {"INCONCLUSIVE", false,
            "Unknown probe outcome; fail-safe non-dismissal applied."};
}

// ---------------------------------------------------------------------------
// DriftDetector
// ---------------------------------------------------------------------------

DriftDetector::DriftDetector(double js_threshold, int confirm_windows, double z_threshold)
    : js_threshold_(clamp_double(js_threshold, 0.0, 1.0)),
      confirm_windows_((std::max)(1, confirm_windows)),
      z_threshold_((std::isfinite(z_threshold) && z_threshold >= 0.0) ? z_threshold : 3.5) {}

void DriftDetector::set_baseline(const BaselineSnapshot& b) {
    baseline_ = b;
    has_baseline_ = true;
    reset_counters();
}

void DriftDetector::reset_counters() {
    consecutive_shifts_ = 0;
    cusum_pos_ = 0.0;
}

DriftVerdict DriftDetector::evaluate(const BaselineSnapshot& current) {
    DriftVerdict v;
    if (!has_baseline_) {
        v.action = "no_baseline";
        return v;
    }

    v.js_divergence = compute_js_divergence(baseline_.qtype_dist, current.qtype_dist);

    if (std::isfinite(baseline_.mad_rtt_ms) && baseline_.mad_rtt_ms > 0.0 &&
        std::isfinite(current.median_rtt_ms) && std::isfinite(baseline_.median_rtt_ms)) {
        v.rtt_robust_z = kIglewiczConstant * (current.median_rtt_ms - baseline_.median_rtt_ms) /
                         baseline_.mad_rtt_ms;
    } else {
        v.rtt_robust_z = 0.0;
    }

    double nx_delta = 0.0;
    if (std::isfinite(current.nxdomain_ratio) && std::isfinite(baseline_.nxdomain_ratio)) {
        nx_delta = std::fabs(current.nxdomain_ratio - baseline_.nxdomain_ratio);
    }
    double ent_delta = 0.0;
    if (std::isfinite(current.entropy_p95) && std::isfinite(baseline_.entropy_p95)) {
        ent_delta = (std::max)(0.0, current.entropy_p95 - baseline_.entropy_p95);
    }

    double shift_stat = v.js_divergence + nx_delta + std::fabs(v.rtt_robust_z) * 0.1 + ent_delta * 0.1;
    cusum_pos_ = (std::max)(0.0, cusum_pos_ + shift_stat - kCusumSlack);
    v.cusum_pos = cusum_pos_;

    v.shifted = (v.js_divergence > js_threshold_) || (std::fabs(v.rtt_robust_z) > z_threshold_);
    if (v.shifted) {
        ++consecutive_shifts_;
    } else {
        consecutive_shifts_ = 0;
    }

    v.consecutive_shifts = consecutive_shifts_;
    v.drift_confirmed = (consecutive_shifts_ >= confirm_windows_);

    if (v.drift_confirmed) {
        v.action = "schedule_baseline_rotation";
    } else if (v.shifted) {
        v.action = "monitor_pending_confirmation";
    } else {
        v.action = "stable";
    }
    return v;
}

// ---------------------------------------------------------------------------
// AlertDeduplicator
// ---------------------------------------------------------------------------

bool AlertDeduplicator::should_dispatch(const std::string& target,
                                        const std::string& rule_id,
                                        const std::string& stage,
                                        double now_sec,
                                        double cooldown_sec) {
    if (!std::isfinite(now_sec)) {
        return false;
    }
    const double cd = (std::isfinite(cooldown_sec) && cooldown_sec > 0.0) ? cooldown_sec : 0.0;
    const std::string key = make_dedup_key(target, rule_id, stage);

    auto it = last_dispatched_.find(key);
    if (it == last_dispatched_.end()) {
        last_dispatched_.emplace(key, now_sec);
        return true;
    }
    if (now_sec - it->second + kEps >= cd) {
        it->second = now_sec;
        return true;
    }
    return false;
}

size_t AlertDeduplicator::tracked_keys() const {
    return last_dispatched_.size();
}

void AlertDeduplicator::prune_expired(double now_sec, double cooldown_sec) {
    if (!std::isfinite(now_sec)) {
        return;
    }
    const double cd = (std::isfinite(cooldown_sec) && cooldown_sec > 0.0) ? cooldown_sec : 0.0;
    for (auto it = last_dispatched_.begin(); it != last_dispatched_.end();) {
        if (now_sec - it->second + kEps >= cd) {
            it = last_dispatched_.erase(it);
        } else {
            ++it;
        }
    }
}

// ---------------------------------------------------------------------------
// Audit Finding Diff & Regression Detector
// ---------------------------------------------------------------------------

FindingDiffReport diff_audit_findings(const std::map<std::string, std::string>& prev,
                                      const std::map<std::string, std::string>& curr) {
    FindingDiffReport report;
    auto it_p = prev.begin();
    auto it_c = curr.begin();

    while (it_p != prev.end() && it_c != curr.end()) {
        if (it_p->first < it_c->first) {
            report.removed.push_back(it_p->first);
            ++it_p;
        } else if (it_c->first < it_p->first) {
            report.added.push_back(it_c->first);
            if (finding_status_rank(it_c->second) > 0) {
                report.has_regression = true;
            }
            ++it_c;
        } else {
            int rank_p = finding_status_rank(it_p->second);
            int rank_c = finding_status_rank(it_c->second);
            if (rank_c > rank_p) {
                report.regressions.push_back(it_c->first);
                report.has_regression = true;
            } else if (rank_c < rank_p) {
                report.improvements.push_back(it_c->first);
            } else {
                ++report.unchanged;
            }
            ++it_p;
            ++it_c;
        }
    }

    while (it_p != prev.end()) {
        report.removed.push_back(it_p->first);
        ++it_p;
    }
    while (it_c != curr.end()) {
        report.added.push_back(it_c->first);
        if (finding_status_rank(it_c->second) > 0) {
            report.has_regression = true;
        }
        ++it_c;
    }
    return report;
}

// ---------------------------------------------------------------------------
// Secret Redaction & Safe Webhook JSON Serializer
// ---------------------------------------------------------------------------

std::string redact_secrets(const std::string& text) {
    static constexpr const char* kKvKeys[] = {"token=", "api_key=", "password=", "secret="};
    static constexpr size_t kKvLens[] = {6, 8, 9, 7};

    std::string out;
    out.reserve(text.size());

    size_t i = 0;
    while (i < text.size()) {
        // 1. Bearer <credential>
        if (match_ci_at(text, i, "bearer") &&
            (i == 0 || !is_word_char(text[i - 1])) &&
            i + 6 < text.size() &&
            std::isspace(static_cast<unsigned char>(text[i + 6])) != 0) {
            out.append(text, i, 6);
            i += 6;
            while (i < text.size() &&
                   (text[i] == ' ' || text[i] == '\t')) {
                out.push_back(text[i]);
                ++i;
            }
            size_t tok_start = i;
            while (i < text.size() && !is_kv_value_delimiter(text[i])) {
                ++i;
            }
            if (i > tok_start) {
                out += "[REDACTED]";
            }
            continue;
        }

        // 2. Key-value secret pairs: token=, api_key=, password=, secret=
        bool matched_kv = false;
        if (is_kv_boundary_before(text, i)) {
            for (size_t k = 0; k < 4; ++k) {
                if (match_ci_at(text, i, kKvKeys[k])) {
                    out.append(text, i, kKvLens[k]);
                    i += kKvLens[k];
                    // Handle optional quote wrapper: token="value" or token='value'
                    if (i < text.size() && (text[i] == '"' || text[i] == '\'')) {
                        char quote = text[i];
                        out.push_back(quote);
                        ++i;
                        size_t val_start = i;
                        while (i < text.size() && text[i] != quote) {
                            ++i;
                        }
                        if (i > val_start) {
                            out += "[REDACTED]";
                        }
                        if (i < text.size() && text[i] == quote) {
                            out.push_back(quote);
                            ++i;
                        }
                    } else {
                        size_t val_start = i;
                        while (i < text.size() && !is_kv_value_delimiter(text[i])) {
                            ++i;
                        }
                        if (i > val_start) {
                            out += "[REDACTED]";
                        }
                    }
                    matched_kv = true;
                    break;
                }
            }
        }
        if (matched_kv) {
            continue;
        }

        // 3. Prefixed tokens: ghp_..., gho_..., sk-...
        if (i == 0 || !is_word_char(text[i - 1])) {
            if ((match_exact_at(text, i, "ghp_") || match_exact_at(text, i, "gho_")) &&
                i + 4 < text.size() && is_token_body_char(text[i + 4], false)) {
                i += 4;
                while (i < text.size() && is_token_body_char(text[i], false)) {
                    ++i;
                }
                out += "[REDACTED]";
                continue;
            }
            if (match_exact_at(text, i, "sk-") &&
                i + 3 < text.size() && is_token_body_char(text[i + 3], true)) {
                i += 3;
                while (i < text.size() && is_token_body_char(text[i], true)) {
                    ++i;
                }
                out += "[REDACTED]";
                continue;
            }
        }

        out.push_back(text[i]);
        ++i;
    }

    return out;
}

std::string build_automation_event_json(const AutomationEvent& ev) {
    const int gates = (std::max)(0, (std::min)(3, ev.gates_passed));
    const std::string safe_summary = redact_secrets(ev.summary);

    std::ostringstream oss;
    oss << "{\"schema\":\"" << json_escape(ev.schema) << "\""
        << ",\"target\":\"" << json_escape(ev.target) << "\""
        << ",\"rule_id\":\"" << json_escape(ev.rule_id) << "\""
        << ",\"stage\":\"" << json_escape(ev.stage) << "\""
        << ",\"telemetry_mode\":\"" << json_escape(ev.telemetry_mode) << "\""
        << ",\"posture\":\"" << json_escape(ev.posture) << "\""
        << ",\"fault_score\":" << ev.fault_score
        << ",\"source_audit_digest\":\"" << json_escape(ev.source_audit_digest) << "\"";
    if (ev.has_ede) {
        oss << ",\"ede_code\":" << ev.ede_code;
    }
    oss << ",\"gates_passed\":" << gates
        << ",\"suppression_checked\":" << (ev.suppression_checked ? "true" : "false")
        << ",\"summary\":\"" << json_escape(safe_summary) << "\""
        << "}";
    return oss.str();
}

} // namespace whitedns::core
