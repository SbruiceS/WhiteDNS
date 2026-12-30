#include "whitedns/core/ChaosGate.h"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <set>
#include <sstream>
#include <string>
#include <vector>

namespace whitedns::core {

namespace {

constexpr double kEps = 1e-12;

std::string normalize_token(const std::string& input) {
    size_t start = 0;
    while (start < input.size() &&
           std::isspace(static_cast<unsigned char>(input[start]))) {
        ++start;
    }
    size_t end = input.size();
    while (end > start &&
           std::isspace(static_cast<unsigned char>(input[end - 1]))) {
        --end;
    }
    std::string out;
    out.reserve(end - start);
    for (size_t i = start; i < end; ++i) {
        out.push_back(static_cast<char>(
            std::tolower(static_cast<unsigned char>(input[i]))));
    }
    return out;
}

std::string normalize_endpoint(const std::string& input) {
    std::string norm = normalize_token(input);
    // Canonicalize FQDN single trailing dot (e.g., "good.whitedns.lab." == "good.whitedns.lab").
    if (norm.size() > 1 && norm.back() == '.' && norm[norm.size() - 2] != '.') {
        norm.pop_back();
    }
    return norm;
}

std::set<std::string> build_endpoint_set(const std::vector<std::string>& raw,
                                           size_t* skipped_empty = nullptr) {
    std::set<std::string> out;
    size_t empty_count = 0;
    for (const auto& item : raw) {
        std::string norm = normalize_endpoint(item);
        if (norm.empty()) {
            ++empty_count;
            continue;
        }
        out.insert(std::move(norm));
    }
    if (skipped_empty != nullptr) {
        *skipped_empty = empty_count;
    }
    return out;
}

bool ends_with(const std::string& value, const std::string& suffix) {
    return value.size() >= suffix.size() &&
           value.compare(value.size() - suffix.size(), suffix.size(), suffix) == 0;
}

bool starts_with(const std::string& value, const std::string& prefix) {
    return value.size() >= prefix.size() &&
           value.compare(0, prefix.size(), prefix) == 0;
}

// Matches a normalized target against a normalized forbidden pattern:
//   - ".prod.local" or "*.prod.local" -> exact domain or dot-boundary suffix
//   - "prod-*"                        -> prefix match
//   - otherwise                       -> exact match
bool matches_forbidden_pattern(const std::string& target,
                               const std::string& raw_pattern) {
    std::string pat = normalize_endpoint(raw_pattern);
    if (pat.empty() || target.empty()) {
        return false;
    }

    if (pat.size() >= 2 && pat[0] == '*' && pat[1] == '.') {
        pat = pat.substr(1); // turn "*.foo" into ".foo"
    }

    if (pat[0] == '.') {
        const std::string bare = pat.substr(1);
        return !bare.empty() && (target == bare || ends_with(target, pat));
    }

    if (pat.back() == '*') {
        const std::string prefix = pat.substr(0, pat.size() - 1);
        return !prefix.empty() && starts_with(target, prefix);
    }

    return target == pat;
}

uint64_t sat_add_u64(uint64_t a, uint64_t b) {
    const uint64_t max_v = std::numeric_limits<uint64_t>::max();
    return (b > max_v - a) ? max_v : (a + b);
}

std::string format_ratio(double v) {
    std::ostringstream oss;
    oss.precision(4);
    oss << v;
    return oss.str();
}

} // namespace

// ---------------------------------------------------------------------------
// 1. Bounded Chaos Plan Guard
// ---------------------------------------------------------------------------
const char* chaos_fault_kind_name(ChaosFaultKind kind) {
    switch (kind) {
        case ChaosFaultKind::Delay:
            return "delay";
        case ChaosFaultKind::Loss:
            return "loss";
        case ChaosFaultKind::Jitter:
            return "jitter";
        case ChaosFaultKind::Partition:
            return "partition";
        case ChaosFaultKind::Corrupt:
            return "corrupt";
        case ChaosFaultKind::CpuStress:
            return "cpu_stress";
        case ChaosFaultKind::BgpWithdraw:
            return "bgp_withdraw";
    }
    return "unknown";
}

ChaosValidationResult validate_chaos_plan(const ChaosPlan& plan,
                                          const ChaosPolicy& policy) {
    ChaosValidationResult res;
    res.dry_run_only = plan.dry_run;

    // Validate policy parameters (fail-closed on misconfigured policy).
    if (!std::isfinite(policy.max_blast_radius_ratio) ||
        policy.max_blast_radius_ratio < 0.0 ||
        policy.max_blast_radius_ratio > 1.0) {
        res.violations.push_back(
            "invalid policy max_blast_radius_ratio: must be finite in [0, 1]");
    }
    if (policy.max_ttl_sec <= 0) {
        res.violations.push_back("invalid policy max_ttl_sec: must be > 0");
    }
    if (!std::isfinite(policy.max_recovery_slo_sec)) {
        res.violations.push_back(
            "invalid policy max_recovery_slo_sec: must be finite");
    }

    // Forbidden environment check.
    const std::string env = normalize_token(plan.environment);
    if (!env.empty()) {
        for (const auto& forbidden_env : policy.forbidden_environments) {
            const std::string norm_f = normalize_token(forbidden_env);
            if (!norm_f.empty() && env == norm_f) {
                res.violations.push_back(
                    "forbidden environment targeted: " + env);
                break;
            }
        }
    }

    // Dry-run enforcement.
    if (policy.require_dry_run && !plan.dry_run) {
        res.violations.push_back(
            "policy requires dry_run=true; live injection rejected");
    } else if (!plan.dry_run) {
        res.warnings.push_back(
            "plan is armed for live execution (dry_run=false)");
    }

    // Mandatory rollback TTL and ThorFI bounded teardown checks.
    if (plan.start_offset_sec < 0) {
        res.violations.push_back("start_offset_sec must be >= 0");
    }
    if (plan.ttl_sec <= 0) {
        res.violations.push_back(
            "mandatory rollback ttl_sec must be > 0");
    } else if (policy.max_ttl_sec > 0 && plan.ttl_sec > policy.max_ttl_sec) {
        res.violations.push_back(
            "ttl_sec (" + std::to_string(plan.ttl_sec) +
            ") exceeds policy max_ttl_sec (" +
            std::to_string(policy.max_ttl_sec) + ")");
    }
    if (policy.require_auto_rollback && !plan.auto_rollback_enabled) {
        res.violations.push_back(
            "auto_rollback_enabled must be true for bounded teardown");
    }

    // Fault magnitude sanity check.
    if (!std::isfinite(plan.fault_magnitude) || plan.fault_magnitude < 0.0) {
        res.violations.push_back(
            "fault_magnitude must be finite and >= 0");
    }

    // Normalize & deduplicate targets; check forbidden target patterns.
    std::set<std::string> unique_targets;
    size_t empty_targets = 0;
    size_t duplicate_targets = 0;
    for (const auto& raw_t : plan.targets) {
        const std::string t = normalize_endpoint(raw_t);
        if (t.empty()) {
            ++empty_targets;
            continue;
        }
        const auto [it, inserted] = unique_targets.insert(t);
        if (!inserted) {
            ++duplicate_targets;
        }
    }
    if (empty_targets > 0) {
        res.violations.push_back(
            "plan contains " + std::to_string(empty_targets) +
            " empty target identifier(s)");
    }
    if (duplicate_targets > 0) {
        res.warnings.push_back(
            "deduplicated " + std::to_string(duplicate_targets) +
            " duplicate target entry(ies)");
    }
    if (unique_targets.empty()) {
        res.violations.push_back("plan specifies no valid targets");
    }
    res.unique_target_count = unique_targets.size();

    for (const auto& t : unique_targets) {
        for (const auto& pat : policy.forbidden_targets) {
            if (matches_forbidden_pattern(t, pat)) {
                res.matched_forbidden_targets.push_back(t);
                res.violations.push_back(
                    "forbidden target matched: " + t + " (rule: " +
                    normalize_endpoint(pat) + ")");
                break;
            }
        }
    }

    // Blast-radius ratio and minimum healthy-node quorum.
    if (plan.total_topology_nodes == 0) {
        res.violations.push_back("total_topology_nodes must be > 0");
        res.blast_radius_ratio = unique_targets.empty() ? 0.0 : 1.0;
        res.remaining_healthy_nodes = 0;
    } else {
        const double total_d = static_cast<double>(plan.total_topology_nodes);
        const double affected_d = static_cast<double>(unique_targets.size());
        res.blast_radius_ratio = affected_d / total_d;

        if (std::isfinite(policy.max_blast_radius_ratio) &&
            policy.max_blast_radius_ratio >= 0.0 &&
            policy.max_blast_radius_ratio <= 1.0 &&
            res.blast_radius_ratio > policy.max_blast_radius_ratio + kEps) {
            res.violations.push_back(
                "blast_radius_ratio (" + format_ratio(res.blast_radius_ratio) +
                ") exceeds policy max_blast_radius_ratio (" +
                format_ratio(policy.max_blast_radius_ratio) + ")");
        }

        const size_t degraded =
            (plan.currently_unhealthy_nodes >
             std::numeric_limits<size_t>::max() - unique_targets.size())
                ? std::numeric_limits<size_t>::max()
                : (plan.currently_unhealthy_nodes + unique_targets.size());

        if (degraded > plan.total_topology_nodes) {
            res.remaining_healthy_nodes = 0;
            res.violations.push_back(
                "affected + currently_unhealthy nodes exceeds total_topology_nodes");
        } else {
            res.remaining_healthy_nodes = plan.total_topology_nodes - degraded;
        }

        if (res.remaining_healthy_nodes < policy.min_healthy_quorum) {
            res.violations.push_back(
                "remaining healthy nodes (" +
                std::to_string(res.remaining_healthy_nodes) +
                ") below min_healthy_quorum (" +
                std::to_string(policy.min_healthy_quorum) + ")");
        }
    }

    // ChaosEater steady-state hypothesis and recovery SLO validation.
    if (policy.require_steady_state) {
        if (!plan.steady_state_defined) {
            res.violations.push_back(
                "steady-state hypothesis must be defined before injection");
        } else {
            if (!std::isfinite(plan.steady_state_min) ||
                !std::isfinite(plan.steady_state_max)) {
                res.violations.push_back(
                    "steady-state bounds [H_min, H_max] must be finite");
            } else if (plan.steady_state_min > plan.steady_state_max) {
                res.violations.push_back(
                    "steady_state_min exceeds steady_state_max");
            }
            if (!std::isfinite(plan.recovery_slo_sec) ||
                plan.recovery_slo_sec <= 0.0) {
                res.violations.push_back(
                    "recovery_slo_sec must be finite and > 0");
            }
        }
    } else if (plan.steady_state_defined) {
        if (!std::isfinite(plan.steady_state_min) ||
            !std::isfinite(plan.steady_state_max) ||
            plan.steady_state_min > plan.steady_state_max) {
            res.violations.push_back(
                "steady-state bounds [H_min, H_max] are invalid");
        }
    }

    if (std::isfinite(policy.max_recovery_slo_sec) &&
        policy.max_recovery_slo_sec > 0.0 &&
        std::isfinite(plan.recovery_slo_sec) &&
        plan.recovery_slo_sec > policy.max_recovery_slo_sec + kEps) {
        res.violations.push_back(
            "recovery_slo_sec (" + format_ratio(plan.recovery_slo_sec) +
            ") exceeds policy max_recovery_slo_sec (" +
            format_ratio(policy.max_recovery_slo_sec) + ")");
    }

    // Auto-abort SLO triggers.
    size_t valid_abort_triggers = 0;
    for (const auto& trigger : plan.auto_abort_slos) {
        if (!normalize_token(trigger).empty()) {
            ++valid_abort_triggers;
        }
    }
    if (policy.require_auto_abort_slo && valid_abort_triggers == 0) {
        res.violations.push_back(
            "at least one auto_abort_slos trigger is required");
    }

    res.approved = res.violations.empty();
    if (!res.approved) {
        res.verdict = "rejected";
    } else if (plan.dry_run) {
        res.verdict = "approved_dry_run";
    } else {
        res.verdict = "approved_bounded";
    }
    return res;
}

// ---------------------------------------------------------------------------
// 2. Relational Pre/Post Config Equivalence Checker
// ---------------------------------------------------------------------------
ConfigDiffReport check_config_diff_safety(
    const std::vector<std::string>& before_endpoints,
    const std::vector<std::string>& after_endpoints,
    const std::vector<std::string>& protected_endpoints,
    double max_churn_ratio) {
    ConfigDiffReport report;

    const bool valid_threshold =
        std::isfinite(max_churn_ratio) && max_churn_ratio >= 0.0;
    if (!valid_threshold) {
        report.violations.push_back(
            "invalid max_churn_ratio: must be finite and >= 0");
    }

    size_t skipped_before = 0;
    size_t skipped_after = 0;
    size_t skipped_protected = 0;
    const std::set<std::string> before_set =
        build_endpoint_set(before_endpoints, &skipped_before);
    const std::set<std::string> after_set =
        build_endpoint_set(after_endpoints, &skipped_after);
    const std::set<std::string> protected_set =
        build_endpoint_set(protected_endpoints, &skipped_protected);

    if (skipped_before + skipped_after + skipped_protected > 0) {
        report.warnings.push_back(
            "ignored empty endpoint entries during normalization");
    }

    report.before_count = before_set.size();
    report.after_count = after_set.size();
    report.protected_count = protected_set.size();

    // Compute exact set differences and intersection via sorted iterators.
    std::set_difference(before_set.begin(), before_set.end(),
                        after_set.begin(), after_set.end(),
                        std::back_inserter(report.removed_endpoints));
    std::set_difference(after_set.begin(), after_set.end(),
                        before_set.begin(), before_set.end(),
                        std::back_inserter(report.added_endpoints));
    std::set_difference(protected_set.begin(), protected_set.end(),
                        after_set.begin(), after_set.end(),
                        std::back_inserter(report.missing_protected));

    report.preserved_count =
        before_set.size() - report.removed_endpoints.size();
    report.reachability_delta =
        report.removed_endpoints.size() + report.added_endpoints.size();
    report.policy_violations = report.missing_protected.size();
    report.equivalent = (report.reachability_delta == 0);
    report.protected_preserved = report.missing_protected.empty();

    for (const auto& ep : protected_set) {
        if (before_set.find(ep) == before_set.end()) {
            report.warnings.push_back(
                "protected endpoint was absent before change: " + ep);
        }
    }

    // Ratios: deletion = |B \ A| / |B|, churn = |B Δ A| / |B|.
    const size_t union_count = before_set.size() + report.added_endpoints.size();
    if (union_count > 0) {
        report.jaccard_distance =
            static_cast<double>(report.reachability_delta) /
            static_cast<double>(union_count);
    }
    if (before_set.empty()) {
        report.deletion_ratio = 0.0;
        report.churn_ratio = report.added_endpoints.empty() ? 0.0 : 1.0;
    } else {
        const double b_d = static_cast<double>(before_set.size());
        report.deletion_ratio =
            static_cast<double>(report.removed_endpoints.size()) / b_d;
        report.churn_ratio =
            static_cast<double>(report.reachability_delta) / b_d;
    }

    if (!report.protected_preserved) {
        for (const auto& ep : report.missing_protected) {
            report.violations.push_back(
                "protected endpoint lost after change: " + ep);
        }
    }

    if (valid_threshold) {
        report.deletion_excessive =
            (report.deletion_ratio > max_churn_ratio + kEps);
        report.churn_exceeded =
            (report.churn_ratio > max_churn_ratio + kEps);
        if (report.deletion_excessive) {
            report.violations.push_back(
                "deletion_ratio (" + format_ratio(report.deletion_ratio) +
                ") exceeds max_churn_ratio (" + format_ratio(max_churn_ratio) +
                ")");
        }
        if (report.churn_exceeded) {
            report.violations.push_back(
                "churn_ratio (" + format_ratio(report.churn_ratio) +
                ") exceeds max_churn_ratio (" + format_ratio(max_churn_ratio) +
                ")");
        }
    }

    report.safe =
        valid_threshold && report.protected_preserved && !report.churn_exceeded;

    if (!valid_threshold) {
        report.verdict = "rejected_invalid_policy";
    } else if (!report.protected_preserved && report.churn_exceeded) {
        report.verdict = "rejected_protected_and_churn";
    } else if (!report.protected_preserved) {
        report.verdict = "rejected_protected_loss";
    } else if (report.churn_exceeded) {
        report.verdict = "rejected_excessive_churn";
    } else if (report.equivalent) {
        report.verdict = "safe_equivalent";
    } else {
        report.verdict = "safe_bounded_diff";
    }
    return report;
}

// ---------------------------------------------------------------------------
// 3. Temporal Epoch Performance Drift Scorecard
// ---------------------------------------------------------------------------
EpochDriftReport score_epoch_drift(const std::vector<EpochMetricsInput>& epochs,
                                   double f1_drop_threshold,
                                   double slope_threshold,
                                   uint64_t min_samples_per_epoch) {
    EpochDriftReport report;

    if (!std::isfinite(f1_drop_threshold) || f1_drop_threshold < 0.0) {
        report.warnings.push_back(
            "invalid f1_drop_threshold; defaulted to 0.05");
        f1_drop_threshold = 0.05;
    }
    if (!std::isfinite(slope_threshold) || slope_threshold > 0.0) {
        report.warnings.push_back(
            "invalid slope_threshold; defaulted to -0.02");
        slope_threshold = -0.02;
    }

    if (epochs.empty()) {
        report.inconclusive = true;
        report.verdict = "inconclusive";
        report.warnings.push_back("no epochs supplied");
        return report;
    }

    // Order epochs chronologically only if caller populated timestamps.
    bool has_timestamps = false;
    for (const auto& ep : epochs) {
        if (ep.timestamp_sec > 0) {
            has_timestamps = true;
            break;
        }
    }

    std::vector<size_t> order(epochs.size());
    for (size_t i = 0; i < epochs.size(); ++i) {
        order[i] = i;
    }
    if (has_timestamps) {
        bool already_sorted = true;
        for (size_t i = 1; i < order.size(); ++i) {
            if (epochs[order[i]].timestamp_sec <
                epochs[order[i - 1]].timestamp_sec) {
                already_sorted = false;
                break;
            }
        }
        if (!already_sorted) {
            std::stable_sort(order.begin(), order.end(),
                             [&epochs](size_t a, size_t b) {
                                 return epochs[a].timestamp_sec <
                                        epochs[b].timestamp_sec;
                             });
            report.warnings.push_back(
                "epochs were stably sorted by timestamp_sec ascending");
        }
    }

    report.scores.reserve(order.size());
    std::vector<size_t> valid_indices;
    valid_indices.reserve(order.size());

    for (size_t idx : order) {
        const auto& ep = epochs[idx];
        EpochScore s;
        s.epoch_id = ep.epoch_id;
        s.timestamp_sec = ep.timestamp_sec;
        s.total_samples =
            sat_add_u64(sat_add_u64(ep.tp, ep.fp), sat_add_u64(ep.fn, ep.tn));

        const double tp_d = static_cast<double>(ep.tp);
        const double fp_d = static_cast<double>(ep.fp);
        const double fn_d = static_cast<double>(ep.fn);
        const double tn_d = static_cast<double>(ep.tn);

        const double p_denom = tp_d + fp_d;
        const double r_denom = tp_d + fn_d;
        const double f1_denom = 2.0 * tp_d + fp_d + fn_d;
        const double fpr_denom = fp_d + tn_d;

        s.precision = (p_denom > 0.0) ? (tp_d / p_denom) : 0.0;
        s.recall = (r_denom > 0.0) ? (tp_d / r_denom) : 0.0;
        s.f1 = (f1_denom > 0.0) ? ((2.0 * tp_d) / f1_denom) : 0.0;
        s.fpr = (fpr_denom > 0.0) ? (fp_d / fpr_denom) : 0.0;
        s.sparse = (s.total_samples < min_samples_per_epoch);

        if (s.sparse) {
            report.warnings.push_back(
                "sparse epoch excluded from drift gate: " +
                (s.epoch_id.empty() ? std::to_string(report.scores.size())
                                    : s.epoch_id) +
                " (samples=" + std::to_string(s.total_samples) + " < " +
                std::to_string(min_samples_per_epoch) + ")");
        } else {
            valid_indices.push_back(report.scores.size());
        }
        report.scores.push_back(std::move(s));
    }

    if (valid_indices.empty()) {
        report.inconclusive = true;
        report.verdict = "inconclusive";
        report.warnings.push_back("no non-sparse epochs available");
        return report;
    }

    const EpochScore& base = report.scores[valid_indices.front()];
    report.baseline_f1 = base.f1;
    report.latest_f1 = report.scores[valid_indices.back()].f1;

    for (size_t i : valid_indices) {
        EpochScore& s = report.scores[i];
        s.delta_f1_from_base = base.f1 - s.f1;
        s.delta_fpr_from_base = s.fpr - base.fpr;
        if (s.delta_f1_from_base > report.max_f1_drop) {
            report.max_f1_drop = s.delta_f1_from_base;
        }
        if (s.delta_fpr_from_base > report.max_fpr_increase) {
            report.max_fpr_increase = s.delta_fpr_from_base;
        }
        if (s.delta_f1_from_base > f1_drop_threshold + kEps) {
            s.drifted = true;
            report.drifted_epochs.push_back(s.epoch_id);
        }
    }

    if (valid_indices.size() < 2) {
        report.inconclusive = true;
        report.f1_intercept = base.f1;
        report.f1_slope_per_epoch = 0.0;
        report.f1_r_squared = 0.0;
        report.verdict = "inconclusive";
        report.warnings.push_back(
            "fewer than 2 non-sparse epochs; drift trend is inconclusive");
        return report;
    }

    // Exact OLS linear regression of F1 on sequential non-sparse index x = 0..m-1.
    const size_t m = valid_indices.size();
    const double m_d = static_cast<double>(m);
    const double mean_x = (m_d - 1.0) * 0.5;
    double mean_y = 0.0;
    for (size_t k = 0; k < m; ++k) {
        mean_y += report.scores[valid_indices[k]].f1;
    }
    mean_y /= m_d;

    double sxx = 0.0;
    double sxy = 0.0;
    double syy = 0.0;
    for (size_t k = 0; k < m; ++k) {
        const double dx = static_cast<double>(k) - mean_x;
        const double dy = report.scores[valid_indices[k]].f1 - mean_y;
        sxx += dx * dx;
        sxy += dx * dy;
        syy += dy * dy;
    }

    if (sxx > 0.0) {
        report.f1_slope_per_epoch = sxy / sxx;
    }
    report.f1_intercept = mean_y - report.f1_slope_per_epoch * mean_x;
    if (syy <= kEps) {
        report.f1_r_squared = 1.0;
    } else if (sxx > 0.0) {
        const double r2 = (sxy * sxy) / (sxx * syy);
        report.f1_r_squared = std::clamp(r2, 0.0, 1.0);
    }

    report.drift_detected = !report.drifted_epochs.empty();
    const bool negative_trend =
        (report.f1_slope_per_epoch < slope_threshold - kEps);
    report.stale_model = report.drift_detected || negative_trend;

    if (report.drift_detected) {
        report.verdict = "drifted_stale";
    } else if (negative_trend) {
        report.verdict = "degrading";
    } else {
        report.verdict = "stable";
    }
    return report;
}

} // namespace whitedns::core
