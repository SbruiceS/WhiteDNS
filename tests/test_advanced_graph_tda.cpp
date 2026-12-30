#include "whitedns/core/AdvancedGraphTda.h"

#include <cassert>
#include <cmath>
#include <iostream>
#include <set>
#include <tuple>
#include <vector>

namespace {

bool approx_eq(double a, double b, double tol = 1e-6) {
    return std::abs(a - b) <= tol;
}

void test_df_louvain() {
    using namespace whitedns::core;

    // Build 4 well-separated cliques of 6 nodes (24 nodes total) with weak bridges.
    const size_t cliques = 4;
    const size_t per_clique = 6;
    const size_t n = cliques * per_clique;
    std::vector<std::tuple<size_t, size_t, double>> edges;
    for (size_t c = 0; c < cliques; ++c) {
        const size_t base = c * per_clique;
        for (size_t i = 0; i < per_clique; ++i) {
            for (size_t j = i + 1; j < per_clique; ++j) {
                edges.emplace_back(base + i, base + j, 5.0);
            }
        }
    }
    // Weak bridges between cliques.
    edges.emplace_back(0, 6, 0.5);
    edges.emplace_back(6, 12, 0.5);
    edges.emplace_back(12, 18, 0.5);

    DynamicLouvain dl(1.0);
    dl.set_graph(n, edges);
    const auto& c0 = dl.communities();
    assert(c0.size() == n);

    // Every clique should be homogeneous and distinct from other cliques.
    std::set<int> unique_comms;
    for (size_t c = 0; c < cliques; ++c) {
        const size_t base = c * per_clique;
        const int cid = c0[base];
        unique_comms.insert(cid);
        for (size_t i = 1; i < per_clique; ++i) {
            assert(c0[base + i] == cid);
        }
    }
    assert(unique_comms.size() == cliques);
    const double q_before = dl.modularity();
    assert(q_before > 0.6);

    // Local edge update inside clique 0: frontier must be strictly smaller than full graph!
    const int evals = dl.update_edge(1, 2, 2.0);
    assert(evals > 0);
    assert(static_cast<size_t>(evals) < n);
    assert(dl.last_frontier_size() == static_cast<size_t>(evals));
    assert(dl.modularity() >= q_before - 1e-9);

    // Communities remain intact across all 4 cliques.
    for (size_t c = 0; c < cliques; ++c) {
        const size_t base = c * per_clique;
        const int cid = dl.communities()[base];
        for (size_t i = 1; i < per_clique; ++i) {
            assert(dl.communities()[base + i] == cid);
        }
    }

    // Remove the weak bridge between clique 0 and clique 1 -> modular Q increases slightly.
    const double q_mid = dl.modularity();
    const int evals_rm = dl.update_edge(0, 6, -0.5);
    assert(evals_rm > 0);
    assert(static_cast<size_t>(evals_rm) < n);
    assert(dl.modularity() >= q_mid - 1e-9);

    // No-op edge delta evaluates 0 nodes.
    assert(dl.update_edge(1, 2, 0.0) == 0);
    assert(dl.last_frontier_size() == 0);

    // Empty graph safety.
    DynamicLouvain empty_dl;
    empty_dl.set_graph(0, {});
    assert(empty_dl.communities().empty());
    assert(approx_eq(empty_dl.modularity(), 0.0));

    std::cout << "  [OK] DF Louvain (q=" << q_before << ", local_frontier=" << evals
              << "/" << n << ", bridge_rm_frontier=" << evals_rm << "/" << n << ")\n";
}

void test_dscore() {
    using namespace whitedns::core;

    // Two-community directed network with strong degree heterogeneity
    // (hub node 0 in community A, hub node 6 in community B).
    const size_t n = 12;
    std::vector<std::tuple<size_t, size_t, double>> edges;

    // Community A: nodes 0..5 (node 0 is a super-hub).
    for (size_t i = 1; i <= 5; ++i) {
        edges.emplace_back(0, i, 20.0);
        edges.emplace_back(i, 0, 10.0);
    }
    for (size_t i = 1; i <= 5; ++i) {
        edges.emplace_back(i, (i % 5) + 1, 2.0);
    }

    // Community B: nodes 6..11 (node 6 is a super-hub).
    for (size_t i = 7; i <= 11; ++i) {
        edges.emplace_back(6, i, 20.0);
        edges.emplace_back(i, 6, 10.0);
    }
    for (size_t i = 7; i <= 11; ++i) {
        edges.emplace_back(i, 6 + ((i - 6) % 5) + 1, 2.0);
    }

    // Sparse cross-community directed edge.
    edges.emplace_back(5, 11, 0.25);

    auto res = compute_dscore(n, edges, 2, 120);
    assert(res.k == 2);
    assert(res.converged);
    assert(res.labels.size() == n);
    assert(res.left_ratios.size() == n);
    assert(res.right_ratios.size() == n);
    assert(res.singular_values.size() == 2);
    assert(res.singular_values[0] > res.singular_values[1]);
    assert(res.singular_values[1] > 0.0);

    // Exact separation of Community A (0..5) vs Community B (6..11).
    const int label_a = res.labels[0];
    const int label_b = res.labels[6];
    assert(label_a != label_b);
    for (size_t i = 0; i < 6; ++i) {
        assert(res.labels[i] == label_a);
    }
    for (size_t i = 6; i < 12; ++i) {
        assert(res.labels[i] == label_b);
    }

    // Ratio normalization check: each node has k-1 = 1 ratio per side.
    for (size_t i = 0; i < n; ++i) {
        assert(res.left_ratios[i].size() == 1);
        assert(res.right_ratios[i].size() == 1);
        assert(std::isfinite(res.left_ratios[i][0]));
        assert(std::isfinite(res.right_ratios[i][0]));
    }

    // Degenerate edge cases.
    auto empty_res = compute_dscore(0, {}, 2);
    assert(empty_res.labels.empty());
    auto single_k = compute_dscore(3, {{0, 1, 1.0}}, 1);
    assert(single_k.converged && single_k.labels.size() == 3);
    auto no_edge = compute_dscore(4, {}, 2);
    assert(no_edge.converged && no_edge.labels.size() == 4);

    std::cout << "  [OK] D-SCORE (sigma0=" << res.singular_values[0]
              << ", sigma1=" << res.singular_values[1] << ")\n";
}

void test_persistence_tda() {
    using namespace whitedns::core;

    // 1. Triangle with equal weights w=1.0 -> distance d = 1/(1+1) = 0.5.
    //    2 finite merges of lifetime 0.5 -> equal probabilities (0.5, 0.5) -> entropy = ln(2).
    std::vector<std::tuple<size_t, size_t, double>> tri = {
        {0, 1, 1.0}, {1, 2, 1.0}, {0, 2, 1.0}
    };
    auto rt = compute_persistence_0d(3, tri, 6, true);
    assert(rt.num_nodes == 3);
    assert(rt.num_edges == 3);
    assert(rt.triangle_count == 1);
    assert(rt.euler_characteristic == 1); // 3 - 3 + 1
    assert(rt.beta0_final == 1);
    assert(rt.beta1_flag_lower_bound == 0);
    assert(rt.h0_intervals.size() == 3);
    assert(approx_eq(rt.h0_intervals[0].lifetime(), 0.5));
    assert(approx_eq(rt.h0_intervals[1].lifetime(), 0.5));
    assert(approx_eq(rt.persistence_entropy, std::log(2.0), 1e-9));
    assert(rt.betti0_curve.size() == 6);
    assert(rt.filtration_thresholds.size() == 6);
    assert(rt.betti0_curve.front() == 3);
    assert(rt.betti0_curve.back() == 1);
    for (size_t i = 1; i < rt.betti0_curve.size(); ++i) {
        assert(rt.betti0_curve[i] <= rt.betti0_curve[i - 1]);
    }
    assert(!rt.note.empty());

    // 2. 4-cycle (no diagonals) with explicit distances (invert_weights_as_distance=false).
    std::vector<std::tuple<size_t, size_t, double>> c4 = {
        {0, 1, 0.2}, {1, 2, 0.4}, {2, 3, 0.6}, {3, 0, 0.8}
    };
    auto rc = compute_persistence_0d(4, c4, 5, false);
    assert(rc.num_nodes == 4);
    assert(rc.num_edges == 4);
    assert(rc.triangle_count == 0);
    assert(rc.euler_characteristic == 0); // 4 - 4 + 0
    assert(rc.beta0_final == 1);
    assert(rc.beta1_flag_lower_bound == 1); // max(0, 1 - 0)
    // Thresholds: 0.0, 0.2, 0.4, 0.6, 0.8 -> Betti-0: 4, 3, 2, 1, 1.
    assert(rc.betti0_curve.size() == 5);
    assert(rc.betti0_curve[0] == 4);
    assert(rc.betti0_curve[1] == 3);
    assert(rc.betti0_curve[2] == 2);
    assert(rc.betti0_curve[3] == 1);
    assert(rc.betti0_curve[4] == 1);

    // Exact entropy over finite lifetimes {0.2, 0.4, 0.6}, sum = 1.2.
    const double p1 = 0.2 / 1.2;
    const double p2 = 0.4 / 1.2;
    const double p3 = 0.6 / 1.2;
    const double expected_h = -(p1 * std::log(p1) + p2 * std::log(p2) + p3 * std::log(p3));
    assert(approx_eq(rc.persistence_entropy, expected_h, 1e-9));

    // 3. Disconnected pair of edges -> beta0_final = 2.
    std::vector<std::tuple<size_t, size_t, double>> two = {
        {0, 1, 1.0}, {2, 3, 1.0}
    };
    auto r2 = compute_persistence_0d(4, two, 4, false);
    assert(r2.beta0_final == 2);
    assert(r2.triangle_count == 0);
    assert(r2.euler_characteristic == 2); // 4 - 2 + 0
    assert(r2.beta1_flag_lower_bound == 0);
    assert(r2.h0_intervals.size() == 4);
    assert(approx_eq(r2.persistence_entropy, std::log(2.0), 1e-9));

    // 4. Empty graph safety.
    auto r0 = compute_persistence_0d(0, {}, 4, true);
    assert(r0.num_nodes == 0 && r0.beta0_final == 0 && r0.euler_characteristic == 0);
    assert(r0.betti0_curve.size() == 4);

    // 5. Complete graph K4 (V=4, E=6, T=4 -> chi = 2, beta1_lower_bound = 0).
    std::vector<std::tuple<size_t, size_t, double>> k4;
    for (size_t i = 0; i < 4; ++i) {
        for (size_t j = i + 1; j < 4; ++j) {
            k4.emplace_back(i, j, 1.0);
        }
    }
    auto rk4 = compute_persistence_0d(4, k4, 4, false);
    assert(rk4.triangle_count == 4);
    assert(rk4.euler_characteristic == 2);
    assert(rk4.beta1_flag_lower_bound == 0);

    std::cout << "  [OK] Persistence0D TDA (tri_H=" << rt.persistence_entropy
              << ", c4_beta1_lb=" << rc.beta1_flag_lower_bound
              << ", k4_tri=" << rk4.triangle_count << ")\n";
}

} // namespace

int main() {
    std::cout << "Running AdvancedGraphTda tests...\n";
    test_df_louvain();
    test_dscore();
    test_persistence_tda();
    std::cout << "ALL AdvancedGraphTda tests passed.\n";
    return 0;
}
