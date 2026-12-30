#include "whitedns/core/ChaosGate.h"

#include <cassert>
#include <cmath>
#include <cstdint>
#include <iostream>
#include <limits>
#include <string>
#include <vector>

namespace {

bool approx_eq(double a, double b, double tol = 1e-9) {
    return std::fabs(a - b) <= tol;
}

} // namespace

int main() {
    using namespace whitedns::core;

    // -----------------------------------------------------------------------
    // 1. Bounded Chaos Plan Guard (ThorFI 2201.07521, ChaosEater 2501.11107)
    // -----------------------------------------------------------------------
    {
        assert(std::string(chaos_fault_kind_name(ChaosFaultKind::Delay)) == "delay");
        assert(std::string(chaos_fault_kind_name(ChaosFaultKind::Loss)) == "loss");
        assert(std::string(chaos_fault_kind_name(ChaosFaultKind::Jitter)) == "jitter");
        assert(std::string(chaos_fault_kind_name(ChaosFaultKind::Partition)) == "partition");
        assert(std::string(chaos_fault_kind_name(ChaosFaultKind::Corrupt)) == "corrupt");
        assert(std::string(chaos_fault_kind_name(ChaosFaultKind::CpuStress)) == "cpu_stress");
        assert(std::string(chaos_fault_kind_name(ChaosFaultKind::BgpWithdraw)) == "bgp_withdraw");

        ChaosPolicy policy;
        policy.max_blast_radius_ratio = 0.25;
        policy.max_ttl_sec = 300;
        policy.min_healthy_quorum = 3;
        policy.forbidden_targets = {"core-prod-1", "*.prod.internal", "prod-edge-*"};
        policy.require_dry_run = false;
        policy.require_auto_rollback = true;
        policy.require_auto_abort_slo = true;
        policy.require_steady_state = true;
        policy.max_recovery_slo_sec = 30.0;

        // Clean bounded dry-run plan (2 / 8 = 0.25 exactly at boundary).
        ChaosPlan valid_dry;
        valid_dry.plan_id = "fab-delay-01";
        valid_dry.environment = "lab";
        valid_dry.fault_kind = ChaosFaultKind::Delay;
        valid_dry.targets = {"leaf1", "leaf2", "LEAF1"}; // duplicate deduplicated
        valid_dry.total_topology_nodes = 8;
        valid_dry.fault_magnitude = 40.0;
        valid_dry.ttl_sec = 120;
        valid_dry.dry_run = true;
        valid_dry.auto_rollback_enabled = true;
        valid_dry.steady_state_defined = true;
        valid_dry.steady_state_min = 0.99;
        valid_dry.steady_state_max = 1.00;
        valid_dry.recovery_slo_sec = 10.0;
        valid_dry.auto_abort_slos = {"error_rate>0.01", "p99_ms>250"};

        const auto ok_dry = validate_chaos_plan(valid_dry, policy);
        assert(ok_dry.approved);
        assert(ok_dry.dry_run_only);
        assert(ok_dry.unique_target_count == 2);
        assert(approx_eq(ok_dry.blast_radius_ratio, 0.25));
        assert(ok_dry.remaining_healthy_nodes == 6);
        assert(ok_dry.matched_forbidden_targets.empty());
        assert(ok_dry.violations.empty());
        assert(!ok_dry.warnings.empty()); // dedup advisory
        assert(ok_dry.verdict == "approved_dry_run");

        // Live bounded plan allowed when policy.require_dry_run == false.
        ChaosPlan valid_live = valid_dry;
        valid_live.dry_run = false;
        const auto ok_live = validate_chaos_plan(valid_live, policy);
        assert(ok_live.approved);
        assert(!ok_live.dry_run_only);
        assert(ok_live.verdict == "approved_bounded");

        // Same live plan rejected when policy.require_dry_run == true.
        ChaosPolicy strict_dry = policy;
        strict_dry.require_dry_run = true;
        const auto rej_dry = validate_chaos_plan(valid_live, strict_dry);
        assert(!rej_dry.approved);
        assert(rej_dry.verdict == "rejected");

        // Blast radius exceeded (3 / 8 = 0.375 > 0.25).
        ChaosPlan too_wide = valid_dry;
        too_wide.targets = {"leaf1", "leaf2", "spine1"};
        const auto rej_blast = validate_chaos_plan(too_wide, policy);
        assert(!rej_blast.approved);
        assert(approx_eq(rej_blast.blast_radius_ratio, 0.375));
        assert(rej_blast.remaining_healthy_nodes == 5);

        // Quorum violated by existing unhealthy nodes (8 - 4 - 2 = 2 < 3).
        ChaosPlan low_quorum = valid_dry;
        low_quorum.currently_unhealthy_nodes = 4;
        const auto rej_quorum = validate_chaos_plan(low_quorum, policy);
        assert(!rej_quorum.approved);
        assert(rej_quorum.remaining_healthy_nodes == 2);

        // Rollback TTL missing (0) or exceeding max_ttl_sec (301).
        ChaosPlan zero_ttl = valid_dry;
        zero_ttl.ttl_sec = 0;
        assert(!validate_chaos_plan(zero_ttl, policy).approved);

        ChaosPlan long_ttl = valid_dry;
        long_ttl.ttl_sec = 301;
        assert(!validate_chaos_plan(long_ttl, policy).approved);

        // Boundary TTL == max_ttl_sec passes.
        ChaosPlan cap_ttl = valid_dry;
        cap_ttl.ttl_sec = 300;
        assert(validate_chaos_plan(cap_ttl, policy).approved);

        // Forbidden targets: exact, dot-boundary wildcard suffix, prefix wildcard.
        ChaosPlan f_exact = valid_dry;
        f_exact.targets = {"CORE-PROD-1"};
        const auto rej_f1 = validate_chaos_plan(f_exact, policy);
        assert(!rej_f1.approved);
        assert(rej_f1.matched_forbidden_targets.size() == 1);

        ChaosPlan f_suffix = valid_dry;
        f_suffix.targets = {"ns1.prod.internal."};
        assert(!validate_chaos_plan(f_suffix, policy).approved);

        ChaosPlan f_prefix = valid_dry;
        f_prefix.targets = {"prod-edge-02"};
        assert(!validate_chaos_plan(f_prefix, policy).approved);

        // Non-matching lookalike target must NOT falsely match "*.prod.internal".
        ChaosPlan lookalike = valid_dry;
        lookalike.targets = {"notprod.internal"};
        assert(validate_chaos_plan(lookalike, policy).approved);

        // Forbidden production environment.
        ChaosPlan prod_env = valid_dry;
        prod_env.environment = "Production";
        assert(!validate_chaos_plan(prod_env, policy).approved);

        // Missing auto-rollback, auto-abort SLO, steady-state, or recovery SLO cap.
        ChaosPlan no_rb = valid_dry;
        no_rb.auto_rollback_enabled = false;
        assert(!validate_chaos_plan(no_rb, policy).approved);

        ChaosPlan no_slo = valid_dry;
        no_slo.auto_abort_slos = {"   "};
        assert(!validate_chaos_plan(no_slo, policy).approved);

        ChaosPlan no_ss = valid_dry;
        no_ss.steady_state_defined = false;
        assert(!validate_chaos_plan(no_ss, policy).approved);

        ChaosPlan bad_band = valid_dry;
        bad_band.steady_state_min = 2.0;
        bad_band.steady_state_max = 1.0;
        assert(!validate_chaos_plan(bad_band, policy).approved);

        ChaosPlan slow_rec = valid_dry;
        slow_rec.recovery_slo_sec = 31.0;
        assert(!validate_chaos_plan(slow_rec, policy).approved);

        // Invalid fault magnitude / start offset / empty targets / zero nodes.
        ChaosPlan nan_mag = valid_dry;
        nan_mag.fault_magnitude = std::numeric_limits<double>::quiet_NaN();
        assert(!validate_chaos_plan(nan_mag, policy).approved);

        ChaosPlan neg_off = valid_dry;
        neg_off.start_offset_sec = -5;
        assert(!validate_chaos_plan(neg_off, policy).approved);

        ChaosPlan no_targets = valid_dry;
        no_targets.targets.clear();
        assert(!validate_chaos_plan(no_targets, policy).approved);

        ChaosPlan zero_nodes = valid_dry;
        zero_nodes.total_topology_nodes = 0;
        assert(!validate_chaos_plan(zero_nodes, policy).approved);

        // Fail-closed on invalid policy max_blast_radius_ratio or max_ttl_sec.
        ChaosPolicy bad_policy = policy;
        bad_policy.max_blast_radius_ratio = 1.5;
        assert(!validate_chaos_plan(valid_dry, bad_policy).approved);
        bad_policy = policy;
        bad_policy.max_ttl_sec = 0;
        assert(!validate_chaos_plan(valid_dry, bad_policy).approved);
    }

    // -----------------------------------------------------------------------
    // 2. Relational Pre/Post Config Equivalence Checker (2604.22513, 2604.18233)
    // -----------------------------------------------------------------------
    {
        const std::vector<std::string> base = {
            "198.51.100.53/32",
            "auth-good.whitedns.lab.",
            "resolver-unbound:53",
            "telemetry-sink:6343",
            "rogue-node:53",
            "temp-canary-1",
            "temp-canary-2",
            "temp-canary-3"
        };
        const std::vector<std::string> prot = {
            "198.51.100.53/32",
            "auth-good.whitedns.lab",
            "resolver-unbound:53"
        };

        // Equivalent config (case/trailing-dot canonicalization).
        const auto eq = check_config_diff_safety(
            base,
            {
                "198.51.100.53/32",
                "AUTH-GOOD.WHITEDNS.LAB",
                "resolver-unbound:53",
                "telemetry-sink:6343",
                "rogue-node:53",
                "temp-canary-1",
                "temp-canary-2",
                "temp-canary-3"
            },
            prot, 0.25);
        assert(eq.safe);
        assert(eq.equivalent);
        assert(eq.protected_preserved);
        assert(!eq.churn_exceeded);
        assert(!eq.deletion_excessive);
        assert(eq.reachability_delta == 0);
        assert(eq.policy_violations == 0);
        assert(approx_eq(eq.deletion_ratio, 0.0));
        assert(approx_eq(eq.churn_ratio, 0.0));
        assert(approx_eq(eq.jaccard_distance, 0.0));
        assert(eq.verdict == "safe_equivalent");

        // Safe bounded change: drop 1 non-protected rogue endpoint + add 1 (2/8 = 0.25).
        const auto bounded = check_config_diff_safety(
            base,
            {
                "198.51.100.53/32",
                "auth-good.whitedns.lab",
                "resolver-unbound:53",
                "telemetry-sink:6343",
                "temp-canary-1",
                "temp-canary-2",
                "temp-canary-3",
                "canary-replacement"
            },
            prot, 0.25);
        assert(bounded.safe);
        assert(!bounded.equivalent);
        assert(bounded.protected_preserved);
        assert(!bounded.churn_exceeded);
        assert(bounded.removed_endpoints.size() == 1);
        assert(bounded.added_endpoints.size() == 1);
        assert(bounded.reachability_delta == 2);
        assert(approx_eq(bounded.deletion_ratio, 0.125));
        assert(approx_eq(bounded.churn_ratio, 0.25));
        assert(approx_eq(bounded.jaccard_distance, 2.0 / 9.0));
        assert(bounded.verdict == "safe_bounded_diff");

        // Protected endpoint dropped even with low churn (1/8 = 0.125 <= 0.25).
        const auto lost_prot = check_config_diff_safety(
            base,
            {
                "auth-good.whitedns.lab",
                "resolver-unbound:53",
                "telemetry-sink:6343",
                "rogue-node:53",
                "temp-canary-1",
                "temp-canary-2",
                "temp-canary-3"
            },
            prot, 0.25);
        assert(!lost_prot.safe);
        assert(!lost_prot.protected_preserved);
        assert(!lost_prot.churn_exceeded);
        assert(lost_prot.policy_violations == 1);
        assert(lost_prot.missing_protected.size() == 1);
        assert(lost_prot.missing_protected[0] == "198.51.100.53/32");
        assert(lost_prot.verdict == "rejected_protected_loss");

        // Excessive deletion/churn with all protected endpoints preserved (3/8 = 0.375 > 0.25).
        const auto high_churn = check_config_diff_safety(
            base,
            {
                "198.51.100.53/32",
                "auth-good.whitedns.lab",
                "resolver-unbound:53",
                "telemetry-sink:6343",
                "rogue-node:53"
            },
            prot, 0.25);
        assert(!high_churn.safe);
        assert(high_churn.protected_preserved);
        assert(high_churn.churn_exceeded);
        assert(high_churn.deletion_excessive);
        assert(approx_eq(high_churn.deletion_ratio, 0.375));
        assert(approx_eq(high_churn.churn_ratio, 0.375));
        assert(high_churn.verdict == "rejected_excessive_churn");

        // Both protected endpoint loss AND excessive churn.
        const auto both_bad = check_config_diff_safety(
            base, {"telemetry-sink:6343"}, prot, 0.25);
        assert(!both_bad.safe);
        assert(!both_bad.protected_preserved);
        assert(both_bad.churn_exceeded);
        assert(both_bad.policy_violations == 3);
        assert(both_bad.verdict == "rejected_protected_and_churn");

        // Empty before/after edge cases.
        const auto both_empty = check_config_diff_safety({}, {}, {}, 0.25);
        assert(both_empty.safe && both_empty.equivalent);
        assert(approx_eq(both_empty.churn_ratio, 0.0));

        const auto empty_to_new = check_config_diff_safety({}, {"a", "b"}, {}, 0.25);
        assert(!empty_to_new.safe && empty_to_new.churn_exceeded);
        assert(approx_eq(empty_to_new.churn_ratio, 1.0));

        const auto empty_missing_prot =
            check_config_diff_safety({}, {}, {"198.51.100.53/32"}, 0.25);
        assert(!empty_missing_prot.safe && !empty_missing_prot.protected_preserved);

        // Invalid threshold fails closed.
        const auto bad_thr = check_config_diff_safety(base, base, prot, -0.1);
        assert(!bad_thr.safe && bad_thr.verdict == "rejected_invalid_policy");
        const auto nan_thr = check_config_diff_safety(
            base, base, prot, std::numeric_limits<double>::quiet_NaN());
        assert(!nan_thr.safe && nan_thr.verdict == "rejected_invalid_policy");
    }

    // -----------------------------------------------------------------------
    // 3. Temporal Epoch Performance Drift Scorecard (2506.17041, 2503.22663)
    // -----------------------------------------------------------------------
    {
        // Empty input -> inconclusive.
        const auto empty_rep = score_epoch_drift({});
        assert(empty_rep.inconclusive);
        assert(!empty_rep.drift_detected);
        assert(!empty_rep.stale_model);
        assert(empty_rep.verdict == "inconclusive");

        // Sparse-only input (e.g., zeek-sparse.json: 5 < 10) -> inconclusive.
        const auto sparse_rep = score_epoch_drift({
            {"zeek-sparse-1", 100, 2, 0, 0, 3},
            {"zeek-sparse-2", 200, 1, 1, 1, 2}
        });
        assert(sparse_rep.inconclusive);
        assert(!sparse_rep.drift_detected);
        assert(sparse_rep.scores[0].sparse && sparse_rep.scores[1].sparse);
        assert(sparse_rep.verdict == "inconclusive");

        // Single valid epoch -> inconclusive.
        const auto single_rep = score_epoch_drift({
            {"ep0", 100, 10, 0, 0, 10}
        });
        assert(single_rep.inconclusive);
        assert(approx_eq(single_rep.baseline_f1, 1.0));
        assert(single_rep.verdict == "inconclusive");

        // Perfectly stable series (constant F1 = 0.90, slope = 0, R^2 = 1).
        const auto stable_rep = score_epoch_drift({
            {"ep0", 100, 90, 10, 10, 90},
            {"ep1", 200, 90, 10, 10, 90},
            {"ep2", 300, 90, 10, 10, 90}
        });
        assert(!stable_rep.inconclusive);
        assert(!stable_rep.drift_detected);
        assert(!stable_rep.stale_model);
        assert(approx_eq(stable_rep.baseline_f1, 0.9));
        assert(approx_eq(stable_rep.latest_f1, 0.9));
        assert(approx_eq(stable_rep.f1_slope_per_epoch, 0.0));
        assert(approx_eq(stable_rep.f1_intercept, 0.9));
        assert(approx_eq(stable_rep.f1_r_squared, 1.0));
        assert(approx_eq(stable_rep.max_f1_drop, 0.0));
        assert(approx_eq(stable_rep.max_fpr_increase, 0.0));
        assert(stable_rep.verdict == "stable");

        // Exact linear degradation: F1 = 0.90, 0.85, 0.80, 0.75 (slope = -0.05, R^2 = 1.0).
        // Deliberately passed out of timestamp order to verify chronological sorting.
        const auto drift_rep = score_epoch_drift({
            {"ep2", 300, 80, 20, 20, 80},
            {"ep0", 100, 90, 10, 10, 90},
            {"ep-sparse", 150, 1, 2, 2, 0}, // sparse: excluded from drift & OLS
            {"ep3", 400, 75, 25, 25, 75},
            {"ep1", 200, 85, 15, 15, 85}
        });
        assert(!drift_rep.inconclusive);
        assert(drift_rep.drift_detected);
        assert(drift_rep.stale_model);
        assert(drift_rep.verdict == "drifted_stale");
        assert(drift_rep.scores[0].epoch_id == "ep0");
        assert(drift_rep.scores[1].epoch_id == "ep-sparse");
        assert(drift_rep.scores[1].sparse);
        assert(drift_rep.scores[2].epoch_id == "ep1");
        assert(drift_rep.scores[3].epoch_id == "ep2");
        assert(drift_rep.scores[4].epoch_id == "ep3");

        assert(approx_eq(drift_rep.baseline_f1, 0.90));
        assert(approx_eq(drift_rep.latest_f1, 0.75));
        assert(approx_eq(drift_rep.max_f1_drop, 0.15));
        assert(approx_eq(drift_rep.max_fpr_increase, 0.15));
        assert(approx_eq(drift_rep.f1_slope_per_epoch, -0.05));
        assert(approx_eq(drift_rep.f1_intercept, 0.90));
        assert(approx_eq(drift_rep.f1_r_squared, 1.0));
        assert(drift_rep.drifted_epochs.size() == 2); // ep2 (-0.10), ep3 (-0.15)
        assert(drift_rep.drifted_epochs[0] == "ep2");
        assert(drift_rep.drifted_epochs[1] == "ep3");

        // Sub-threshold drop with degrading slope -> verdict "degrading", stale_model = true.
        const auto degrading = score_epoch_drift(
            {
                {"d0", 0, 95, 5, 5, 95},
                {"d1", 0, 93, 7, 7, 93},
                {"d2", 0, 91, 9, 9, 91}
            },
            0.05,  // max drop 0.04 <= 0.05
            -0.015 // slope -0.02 < -0.015
        );
        assert(!degrading.inconclusive);
        assert(!degrading.drift_detected);
        assert(degrading.stale_model);
        assert(approx_eq(degrading.f1_slope_per_epoch, -0.02));
        assert(degrading.verdict == "degrading");

        // Precision != Recall verification and zero-denominator safety.
        const auto asym = score_epoch_drift({
            {"a0", 0, 8, 2, 6, 4}, // P=0.8, R=8/14, F1=16/24=2/3, FPR=2/6=1/3
            {"a1", 0, 0, 0, 10, 10} // P=0, R=0, F1=0, FPR=0
        });
        assert(approx_eq(asym.scores[0].precision, 0.8));
        assert(approx_eq(asym.scores[0].recall, 8.0 / 14.0));
        assert(approx_eq(asym.scores[0].f1, 16.0 / 24.0));
        assert(approx_eq(asym.scores[0].fpr, 2.0 / 6.0));
        assert(approx_eq(asym.scores[1].precision, 0.0));
        assert(approx_eq(asym.scores[1].recall, 0.0));
        assert(approx_eq(asym.scores[1].f1, 0.0));
        assert(approx_eq(asym.scores[1].fpr, 0.0));
        assert(asym.drift_detected);

        // Overflow-safe total_samples with large uint64_t counts (no __uint128_t).
        const uint64_t big = std::numeric_limits<uint64_t>::max() / 2 + 1;
        const auto huge = score_epoch_drift({
            {"h0", 0, big, 0, 0, big},
            {"h1", 0, big, 0, 0, big}
        });
        assert(huge.scores[0].total_samples == std::numeric_limits<uint64_t>::max());
        assert(approx_eq(huge.scores[0].f1, 1.0));
        assert(huge.verdict == "stable");
    }

    std::cout << "PASS: test_chaos_gate\n";
    return 0;
}
