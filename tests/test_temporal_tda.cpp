#include "whitedns/core/TemporalTda.h"

#include <cassert>
#include <cmath>
#include <iostream>
#include <limits>
#include <vector>

namespace {

bool approx_eq(double a, double b, double tol = 1e-9) {
    return std::abs(a - b) <= tol;
}

void test_graph_persistence() {
    using namespace whitedns::core;

    // 4-node graph with a triangle (0-1-2) and a pendant edge (2-3), plus
    // a duplicate parallel edge (0,1) with heavier weight (must keep min weight 1.0),
    // a self-loop, an out-of-range edge, and a negative/NaN weight edge (all ignored).
    std::vector<TemporalEdge> edges = {
        {0, 1, 1.0},
        {1, 0, 9.0}, // heavier duplicate -> ignored
        {1, 2, 2.0},
        {0, 2, 3.0}, // closes triangle -> H1 bar born at 3.0
        {2, 3, 4.0}, // connects node 3 -> H0 death at 4.0
        {1, 1, 0.5}, // self-loop -> ignored
        {0, 99, 0.1}, // out of range -> ignored
        {0, 3, -1.0}, // negative weight -> ignored
        {0, 3, std::numeric_limits<double>::quiet_NaN()}, // NaN -> ignored
    };

    const auto bc = compute_graph_persistence(4, edges);
    assert(bc.n_nodes == 4);
    assert(bc.n_edges == 4);
    assert(bc.betti0_final == 1);
    assert(bc.betti1_final == 1);
    assert(bc.h0_bars.size() == 4);
    assert(bc.h1_bars.size() == 1);
    assert(bc.all_bars().size() == 5);

    // Exact H0 finite deaths: 1.0, 2.0, 4.0 + 1 essential bar.
    assert(bc.h0_bars[0].dim == 0 && approx_eq(bc.h0_bars[0].birth, 0.0) &&
           approx_eq(bc.h0_bars[0].death, 1.0) && !bc.h0_bars[0].is_essential());
    assert(approx_eq(bc.h0_bars[1].death, 2.0));
    assert(approx_eq(bc.h0_bars[2].death, 4.0));
    assert(bc.h0_bars[3].is_essential() && std::isinf(bc.h0_bars[3].lifetime()));

    // Exact H1 cycle birth at 3.0, essential death (+inf).
    assert(bc.h1_bars[0].dim == 1 && approx_eq(bc.h1_bars[0].birth, 3.0) &&
           bc.h1_bars[0].is_essential());

    // Disconnected two-cycle graph (6 nodes, 2 triangles -> betti0=2, betti1=2).
    std::vector<TemporalEdge> two_tri = {
        {0, 1, 0.5}, {1, 2, 0.5}, {0, 2, 1.5},
        {3, 4, 1.0}, {4, 5, 1.0}, {3, 5, 2.5},
    };
    const auto bc2 = compute_graph_persistence(6, two_tri);
    assert(bc2.betti0_final == 2);
    assert(bc2.betti1_final == 2);
    assert(bc2.h1_bars.size() == 2);
    assert(approx_eq(bc2.h1_bars[0].birth, 1.5));
    assert(approx_eq(bc2.h1_bars[1].birth, 2.5));
    // Euler-Poincare identity: betti0 - betti1 == V - E
    assert(bc2.betti0_final - bc2.betti1_final ==
           static_cast<int>(bc2.n_nodes) - static_cast<int>(bc2.n_edges));

    // Empty graph and zero-edge graph.
    const auto bc0 = compute_graph_persistence(0, {});
    assert(bc0.n_nodes == 0 && bc0.betti0_final == 0 && bc0.betti1_final == 0);
    const auto bc_iso = compute_graph_persistence(3, {});
    assert(bc_iso.betti0_final == 3 && bc_iso.betti1_final == 0);

    std::cout << "  [OK] compute_graph_persistence\n";
}

void test_persistence_landscape() {
    using namespace whitedns::core;

    const double inf = std::numeric_limits<double>::infinity();
    std::vector<PersBar> bars = {
        {0, 0.0, 4.0}, // peak 2.0 at t=2.0
        {0, 1.0, 5.0}, // peak 2.0 at t=3.0
        {0, 2.0, 3.0}, // peak 0.5 at t=2.5
        {0, 0.0, inf}, // essential -> ignored
        {0, 2.0, 2.0}, // degenerate -> ignored
    };
    std::vector<double> grid = {-1.0, 0.0, 1.0, 2.0, 2.5, 3.0, 4.0, 5.0, 6.0};

    // Layer 1 (Lambda_1): max tent height.
    const auto l1 = persistence_landscape(bars, grid, 1);
    assert(l1.size() == grid.size());
    assert(approx_eq(l1[0], 0.0)); // t=-1
    assert(approx_eq(l1[1], 0.0)); // t=0
    assert(approx_eq(l1[2], 1.0)); // t=1 -> tents [1, 0, 0]
    assert(approx_eq(l1[3], 2.0)); // t=2 -> tents [2, 1, 0]
    assert(approx_eq(l1[4], 1.5)); // t=2.5 -> tents [1.5, 1.5, 0.5]
    assert(approx_eq(l1[5], 2.0)); // t=3 -> tents [1, 2, 0]
    assert(approx_eq(l1[6], 1.0)); // t=4 -> tents [0, 1, 0]
    assert(approx_eq(l1[7], 0.0)); // t=5
    assert(approx_eq(l1[8], 0.0)); // t=6

    // Layer 2 (Lambda_2): 2nd largest tent height.
    const auto l2 = persistence_landscape(bars, grid, 2);
    assert(approx_eq(l2[2], 0.0)); // t=1
    assert(approx_eq(l2[3], 1.0)); // t=2
    assert(approx_eq(l2[4], 1.5)); // t=2.5
    assert(approx_eq(l2[5], 1.0)); // t=3
    assert(approx_eq(l2[6], 0.0)); // t=4

    // Layer 3 (Lambda_3): 3rd largest tent height.
    const auto l3 = persistence_landscape(bars, grid, 3);
    assert(approx_eq(l3[4], 0.5)); // t=2.5
    assert(approx_eq(l3[3], 0.0)); // t=2.0

    // Monotonicity Lambda_1 >= Lambda_2 >= Lambda_3 >= 0.
    for (size_t i = 0; i < grid.size(); ++i) {
        assert(l1[i] >= l2[i] && l2[i] >= l3[i] && l3[i] >= 0.0);
    }

    // Out-of-range layer_k and layer_k=0 return zeros.
    const auto l4 = persistence_landscape(bars, grid, 4);
    const auto l0 = persistence_landscape(bars, grid, 0);
    for (size_t i = 0; i < grid.size(); ++i) {
        assert(approx_eq(l4[i], 0.0));
        assert(approx_eq(l0[i], 0.0));
    }

    std::cout << "  [OK] persistence_landscape\n";
}

void test_bottleneck_distance() {
    using namespace whitedns::core;

    const double inf = std::numeric_limits<double>::infinity();

    // Identical diagrams -> distance 0.
    std::vector<PersBar> a = {{0, 0.0, 2.0}, {0, 0.0, 6.0}, {0, 0.0, inf}};
    assert(approx_eq(bottleneck_distance_1d(a, a), 0.0));

    // Empty vs finite: max_i (d_i - b_i)/2.
    std::vector<PersBar> fin = {{0, 0.0, 2.0}, {0, 0.0, 8.0}};
    assert(approx_eq(bottleneck_distance_1d(fin, {}), 4.0));
    assert(approx_eq(bottleneck_distance_1d({}, fin), 4.0));

    // 1D equal-birth counterexample to naive sorted pairing:
    // A = {(0, 100), (0, 50)}, B = {(0, 99), (0, 1)}.
    // Naive sorted pairing gives max(|100-99|, |50-1|) = 49.
    // Optimal matching pairs (100,99) [cost 1] and sends 50->diag [25], 1->diag [0.5] => 25.
    std::vector<PersBar> xa = {{0, 0.0, 100.0}, {0, 0.0, 50.0}};
    std::vector<PersBar> xb = {{0, 0.0, 99.0}, {0, 0.0, 1.0}};
    assert(approx_eq(bottleneck_distance_1d(xa, xb), 25.0));
    assert(approx_eq(bottleneck_distance_1d(xb, xa), 25.0)); // symmetry

    // 1D shifted case where pairing is optimal: {(0, 10), (0, 4)} vs {(0, 6)}.
    // Pair (10,6)->4, 4->diag->2 => max = 4 (vs 10->diag->5).
    std::vector<PersBar> ya = {{0, 0.0, 10.0}, {0, 0.0, 4.0}};
    std::vector<PersBar> yb = {{0, 0.0, 6.0}};
    assert(approx_eq(bottleneck_distance_1d(ya, yb), 4.0));

    // Essential bar count mismatch -> +inf.
    std::vector<PersBar> one_ess = {{0, 0.0, inf}};
    assert(std::isinf(bottleneck_distance_1d(one_ess, {})));

    // Essential bar birth shift: max(|b1 - b2|, finite_dist).
    std::vector<PersBar> ea = {{1, 1.0, inf}, {1, 4.0, inf}};
    std::vector<PersBar> eb = {{1, 2.0, inf}, {1, 7.0, inf}};
    assert(approx_eq(bottleneck_distance_1d(ea, eb), 3.0));

    // General 2D case (varying births): exact L_inf matching with diagonal projection.
    // A = {(1, 5), (2, 10)}, B = {(1.5, 4.5), (2, 9)}.
    // Optimal matching: (1,5)<->(1.5,4.5) [0.5], (2,10)<->(2,9) [1.0] => 1.0.
    std::vector<PersBar> ga = {{1, 1.0, 5.0}, {1, 2.0, 10.0}};
    std::vector<PersBar> gb = {{1, 1.5, 4.5}, {1, 2.0, 9.0}};
    assert(approx_eq(bottleneck_distance_1d(ga, gb), 1.0));

    // Triangle inequality spot check.
    std::vector<PersBar> t1 = {{0, 0.0, 2.0}, {0, 0.0, 10.0}};
    std::vector<PersBar> t2 = {{0, 0.0, 3.0}, {0, 0.0, 8.0}};
    std::vector<PersBar> t3 = {{0, 0.0, 6.0}, {0, 0.0, 9.0}};
    const double d12 = bottleneck_distance_1d(t1, t2);
    const double d23 = bottleneck_distance_1d(t2, t3);
    const double d13 = bottleneck_distance_1d(t1, t3);
    assert(d13 <= d12 + d23 + 1e-9);

    std::cout << "  [OK] bottleneck_distance_1d\n";
}

void test_persistence_entropy() {
    using namespace whitedns::core;

    const double inf = std::numeric_limits<double>::infinity();

    // 2 equal bars -> ln(2).
    std::vector<PersBar> eq2 = {{0, 0.0, 3.0}, {0, 1.0, 4.0}, {0, 0.0, inf}};
    assert(approx_eq(persistence_entropy(eq2), std::log(2.0)));

    // 4 equal bars -> ln(4).
    std::vector<PersBar> eq4 = {
        {0, 0.0, 1.0}, {0, 0.0, 1.0}, {0, 0.0, 1.0}, {0, 0.0, 1.0}
    };
    assert(approx_eq(persistence_entropy(eq4), std::log(4.0)));

    // Unequal bars {1, 3}, L = 4 -> -(0.25 ln 0.25 + 0.75 ln 0.75).
    std::vector<PersBar> uneq = {{0, 0.0, 1.0}, {0, 2.0, 5.0}};
    const double expected = -(0.25 * std::log(0.25) + 0.75 * std::log(0.75));
    assert(approx_eq(persistence_entropy(uneq), expected));

    // Degenerate inputs -> 0.0.
    assert(approx_eq(persistence_entropy({}), 0.0));
    assert(approx_eq(persistence_entropy({{0, 0.0, 5.0}}), 0.0));
    assert(approx_eq(persistence_entropy({{0, 0.0, inf}, {0, 1.0, inf}}), 0.0));
    assert(approx_eq(persistence_entropy({{0, 2.0, 2.0}, {0, 3.0, 1.0}}), 0.0));

    std::cout << "  [OK] persistence_entropy\n";
}

void test_zigzag_window_summary() {
    using namespace whitedns::core;

    // Empty input safety.
    const auto empty_sum = zigzag_window_summary({}, 3);
    assert(empty_sum.num_snapshots == 0 && empty_sum.num_windows == 0);
    assert(empty_sum.windows.empty());

    // Simulate 8 temporal BGP+DNS graph snapshots (6 nodes):
    //   t=0..2: calm baseline tree (0-1, 1-2, 2-3 -> beta0=3, beta1=0)
    //   t=3..4: sudden hijack/fast-flux burst adds cycle edges creating 2 loops
    //           and connecting components (beta0=1, beta1=2)
    //   t=5..7: recovery back to baseline tree
    const std::vector<TemporalEdge> base_edges = {
        {0, 1, 1.0}, {1, 2, 1.0}, {2, 3, 1.0}
    };
    std::vector<TemporalEdge> burst_edges = base_edges;
    burst_edges.push_back({3, 4, 2.0});
    burst_edges.push_back({4, 5, 2.0});
    burst_edges.push_back({5, 0, 2.0}); // closes big cycle
    burst_edges.push_back({0, 2, 3.0}); // closes second cycle

    std::vector<GraphSnapshot> snaps = {
        {0.0, 6, base_edges},
        {1.0, 6, base_edges},
        {2.0, 6, base_edges},
        {3.0, 6, burst_edges},
        {4.0, 6, burst_edges},
        {5.0, 6, base_edges},
        {6.0, 6, base_edges},
        {7.0, 6, base_edges},
    };

    // window_size=2 produces 7 union windows:
    //   W0: [0,1] base (b0=3, b1=0)
    //   W1: [1,2] base (b0=3, b1=0) -> churn=0
    //   W2: [2,3] base U burst = burst (b0=1, b1=2) -> big spike!
    //   W3: [3,4] burst (b0=1, b1=2) -> churn=0
    //   W4: [4,5] burst (b0=1, b1=2) -> churn=0
    //   W5: [5,6] base (b0=3, b1=0) -> recovery spike!
    //   W6: [6,7] base (b0=3, b1=0) -> churn=0
    const auto sum = zigzag_window_summary(snaps, 2);
    assert(sum.window_size == 2);
    assert(sum.num_snapshots == 8);
    assert(sum.num_windows == 7);
    assert(sum.max_betti0 == 3);
    assert(sum.max_betti1 == 2);
    assert(sum.total_betti0_churn == 4); // |1-3| + |3-1|
    assert(sum.total_betti1_churn == 4); // |2-0| + |0-2|
    assert(sum.total_edge_insertions == 4);
    assert(sum.total_edge_deletions == 4);
    assert(sum.spike_count == 2);
    assert(sum.windows[2].is_spike);
    assert(sum.windows[5].is_spike);
    assert(!sum.windows[0].is_spike);
    assert(!sum.windows[1].is_spike);
    assert(!sum.windows[3].is_spike);
    assert(sum.windows[2].edge_insertions == 4);
    assert(sum.windows[2].edge_deletions == 0);
    assert(sum.windows[5].edge_insertions == 0);
    assert(sum.windows[5].edge_deletions == 4);
    assert(approx_eq(sum.windows[2].bridge_bottleneck, 1.0)); // max diag of extra {(0,2),(0,2)}
    assert(approx_eq(sum.windows[2].topology_spike_score, 5.0)); // 2 + 2 + 1.0
    assert(sum.mean_entropy_h0 > 0.0);
    assert(!sum.note.empty());

    // Constant sequence has zero churn and zero spikes.
    std::vector<GraphSnapshot> flat = {
        {0.0, 4, base_edges},
        {1.0, 4, base_edges},
        {2.0, 4, base_edges},
        {3.0, 4, base_edges},
    };
    const auto flat_sum = zigzag_window_summary(flat, 2);
    assert(flat_sum.total_betti0_churn == 0);
    assert(flat_sum.total_betti1_churn == 0);
    assert(flat_sum.spike_count == 0);
    assert(approx_eq(flat_sum.max_spike_score, 0.0));

    // window_size larger than snapshots clamps gracefully.
    const auto clamped = zigzag_window_summary(flat, 99);
    assert(clamped.window_size == 4 && clamped.num_windows == 1);

    std::cout << "  [OK] zigzag_window_summary (spikes=" << sum.spike_count
              << ", b0_churn=" << sum.total_betti0_churn
              << ", b1_churn=" << sum.total_betti1_churn << ")\n";
}

} // namespace

int main() {
    std::cout << "Running TemporalTda tests...\n";
    test_graph_persistence();
    test_persistence_landscape();
    test_bottleneck_distance();
    test_persistence_entropy();
    test_zigzag_window_summary();
    std::cout << "ALL TemporalTda tests passed.\n";
    return 0;
}
