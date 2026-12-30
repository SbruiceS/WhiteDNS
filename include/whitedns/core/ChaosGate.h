#ifndef WHITEDNS_CORE_CHAOS_GATE_H
#define WHITEDNS_CORE_CHAOS_GATE_H

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace whitedns::core {

// Safety gates for automated CI/CD chaos engineering, relational pre/post
// configuration validation, and temporal epoch drift tracking.
// Zero external dependencies, portable C++17 (MSVC/GCC/Clang clean).
//
// Research grounding (see docs/labs/emulation.md):
//   - arXiv:2201.07521 (ThorFI bounded fault schedule & guaranteed teardown)
//   - arXiv:2501.11107 (ChaosEater steady-state hypothesis & rollback loop)
//   - arXiv:2510.13248 (NeTestLLM air-gapped offline protocol fuzz bounds)
//   - arXiv:2604.22513 (Cornetto regression-free config repair predicate)
//   - arXiv:2604.18233 (Aether temporal NDT pre/post impact diff)
//   - arXiv:2503.22663 (NetSSM versioned non-leaky regression traces)
//   - arXiv:2506.17041 (MAWIFlow temporal epoch drift scorecard)

// ---------------------------------------------------------------------------
// 1. Bounded Chaos Plan Guard (arXiv:2201.07521, arXiv:2501.11107)
// ---------------------------------------------------------------------------
// Models fault schedule tuple phi = (targets, kind, magnitude, t0, ttl)
// paired with steady-state hypothesis band [H_min, H_max] and recovery SLO.
enum class ChaosFaultKind {
    Delay,
    Loss,
    Jitter,
    Partition,
    Corrupt,
    CpuStress,
    BgpWithdraw
};

const char* chaos_fault_kind_name(ChaosFaultKind kind);

struct ChaosPlan {
    std::string plan_id;
    std::string environment = "lab"; // e.g., "lab", "staging", "production"
    ChaosFaultKind fault_kind = ChaosFaultKind::Delay;
    std::vector<std::string> targets;
    size_t total_topology_nodes = 0;
    size_t currently_unhealthy_nodes = 0;
    double fault_magnitude = 0.0; // Non-negative parameter (e.g., ms, %, pps)
    int start_offset_sec = 0;     // t0 >= 0
    int ttl_sec = 0;              // Mandatory rollback TTL (delta_t)
    bool dry_run = true;          // Gate 5 default: dry-run until explicit live arm
    bool auto_rollback_enabled = false;
    bool steady_state_defined = false;
    double steady_state_min = 0.0; // H_min
    double steady_state_max = 0.0; // H_max
    double recovery_slo_sec = 0.0; // tau_rec
    std::vector<std::string> auto_abort_slos; // e.g., "error_rate>0.01"
};

struct ChaosPolicy {
    double max_blast_radius_ratio = 0.25; // Max fraction of topology nodes affected
    int max_ttl_sec = 300;                // Hard rollback TTL cap (seconds)
    size_t min_healthy_quorum = 2;        // Minimum healthy nodes remaining
    std::vector<std::string> forbidden_targets;
    std::vector<std::string> forbidden_environments = {"prod", "production"};
    bool require_dry_run = false;         // When true, live plans are rejected
    bool require_auto_rollback = true;
    bool require_auto_abort_slo = true;
    bool require_steady_state = true;
    double max_recovery_slo_sec = 60.0;   // <= 0 disables upper cap
};

struct ChaosValidationResult {
    bool approved = false;
    bool dry_run_only = true;
    double blast_radius_ratio = 0.0;
    size_t unique_target_count = 0;
    size_t remaining_healthy_nodes = 0;
    std::vector<std::string> matched_forbidden_targets;
    std::vector<std::string> violations;
    std::vector<std::string> warnings;
    std::string verdict; // "approved_dry_run", "approved_bounded", "rejected"
};

ChaosValidationResult validate_chaos_plan(const ChaosPlan& plan,
                                          const ChaosPolicy& policy);

// ---------------------------------------------------------------------------
// 2. Relational Pre/Post Config Equivalence Checker (2604.22513, 2604.18233)
// ---------------------------------------------------------------------------
// Verifies that all protected reachability endpoints remain present after a
// candidate change (C -> C') and flags excessive churn/deletion before apply.
struct ConfigDiffReport {
    bool safe = false;
    bool equivalent = false;
    bool protected_preserved = true;
    bool churn_exceeded = false;
    bool deletion_excessive = false;
    size_t before_count = 0;
    size_t after_count = 0;
    size_t protected_count = 0;
    size_t preserved_count = 0;
    size_t reachability_delta = 0; // |B \ A| + |A \ B|
    size_t policy_violations = 0;  // |P \ A|
    double deletion_ratio = 0.0;   // |B \ A| / |B| (0 if B empty)
    double churn_ratio = 0.0;      // |B Δ A| / |B| (1 if B empty & A non-empty)
    double jaccard_distance = 0.0; // |B Δ A| / |B ∪ A| (0 if both empty)
    std::vector<std::string> added_endpoints;
    std::vector<std::string> removed_endpoints;
    std::vector<std::string> missing_protected;
    std::vector<std::string> violations;
    std::vector<std::string> warnings;
    std::string verdict; // "safe_equivalent", "safe_bounded_diff", "rejected_*"
};

ConfigDiffReport check_config_diff_safety(
    const std::vector<std::string>& before_endpoints,
    const std::vector<std::string>& after_endpoints,
    const std::vector<std::string>& protected_endpoints,
    double max_churn_ratio = 0.25);

// ---------------------------------------------------------------------------
// 3. Temporal Epoch Performance Drift Scorecard (2506.17041, 2503.22663)
// ---------------------------------------------------------------------------
// Evaluates Precision, Recall, F1, and FPR across versioned PCAP/Zeek epochs,
// fits ordinary least-squares (OLS) linear F1 trend, and flags staleness/drift.
struct EpochMetricsInput {
    std::string epoch_id;
    uint64_t timestamp_sec = 0; // Optional; if any non-zero, stably sorted ascending
    uint64_t tp = 0;
    uint64_t fp = 0;
    uint64_t fn = 0;
    uint64_t tn = 0;
};

struct EpochScore {
    std::string epoch_id;
    uint64_t timestamp_sec = 0;
    uint64_t total_samples = 0;
    double precision = 0.0;
    double recall = 0.0;
    double f1 = 0.0;
    double fpr = 0.0;
    double delta_f1_from_base = 0.0;  // F1(e_0) - F1(e_t); >0 means degradation
    double delta_fpr_from_base = 0.0; // FPR(e_t) - FPR(e_0); >0 means worsening
    bool sparse = false;
    bool drifted = false;
};

struct EpochDriftReport {
    std::vector<EpochScore> scores;
    double baseline_f1 = 0.0;
    double latest_f1 = 0.0;
    double max_f1_drop = 0.0;
    double max_fpr_increase = 0.0;
    double f1_slope_per_epoch = 0.0; // OLS slope over non-sparse epoch indices
    double f1_intercept = 0.0;       // OLS intercept at non-sparse index 0
    double f1_r_squared = 0.0;       // [0, 1]
    bool drift_detected = false;
    bool stale_model = false;
    bool inconclusive = false;
    std::vector<std::string> drifted_epochs;
    std::vector<std::string> warnings;
    std::string verdict; // "stable", "degrading", "drifted_stale", "inconclusive"
};

EpochDriftReport score_epoch_drift(const std::vector<EpochMetricsInput>& epochs,
                                   double f1_drop_threshold = 0.05,
                                   double slope_threshold = -0.02,
                                   uint64_t min_samples_per_epoch = 10);

} // namespace whitedns::core

#endif // WHITEDNS_CORE_CHAOS_GATE_H
