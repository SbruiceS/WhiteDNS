#ifndef WHITEDNS_CORE_TEMPORAL_TDA_H
#define WHITEDNS_CORE_TEMPORAL_TDA_H

#include <cstddef>
#include <string>
#include <vector>

namespace whitedns {
namespace core {

// Weighted undirected edge for temporal graph filtrations.
struct TemporalEdge {
    size_t u = 0;
    size_t v = 0;
    double weight = 0.0;
};

// Persistence barcode interval [birth, death).
// Named PersBar to avoid colliding with PersistenceInterval (Topology.h)
// and TdaPersistenceInterval (AdvancedGraphTda.h).
// Essential (infinite) features have death = +infinity.
struct PersBar {
    int dim = 0;
    double birth = 0.0;
    double death = 0.0;

    bool is_essential() const;
    double lifetime() const;
};

// Exact 0-D and 1-D graph persistence barcode from a Kruskal union-find filtration.
// References:
//   - Kim & Memoli (2018), arXiv:1812.00949 (spatio-temporal persistence)
//   - Myers, Munch & Khasawneh (2019), arXiv:1904.07403 (dynamic state detection)
//   - Jeet, Karn & Kumar (2026), arXiv:2606.31619 (windowed TDA features)
//
// Epistemic invariant (WhiteDNS PoisonProof.h / docs/labs/control-math.md):
//   Topological invariants and spike scores are research/triage indicators only
//   and never standalone confirmation bypassing G_d && G_r && G_a.
struct GraphPersistenceBarcode {
    size_t n_nodes = 0;
    size_t n_edges = 0;
    int betti0_final = 0;
    int betti1_final = 0;
    std::vector<PersBar> h0_bars;
    std::vector<PersBar> h1_bars;

    std::vector<PersBar> all_bars() const;
};

// Computes exact H0 and H1 persistence barcodes over a 1-skeleton weighted graph
// filtration (sublevel sets sorted by non-decreasing edge weight):
//   - H0: birth = 0.0, death = merge weight (Kruskal union-find), plus one
//     essential bar (0.0, +inf) per remaining connected component.
//   - H1: birth = weight of each edge connecting already-connected vertices,
//     death = +inf (no 2-simplices are added in a pure graph filtration).
//
// Self-loops, out-of-range endpoints, negative weights, and non-finite weights
// are ignored. Parallel undirected edges are deduplicated by minimum weight.
GraphPersistenceBarcode compute_graph_persistence(
    size_t n_nodes,
    const std::vector<TemporalEdge>& weighted_edges);

// Evaluates the exact k-th Persistence Landscape (1-indexed: layer_k = 1 is the
// largest tent value, layer_k = 2 the second largest, etc.) over finite bars:
//   Lambda_k(t) = k-th largest max(0, min(t - b_i, d_i - t))
// Essential (infinite death) and degenerate (d_i <= b_i) bars are ignored.
// If layer_k == 0 or exceeds the number of finite positive bars, returns zeros.
std::vector<double> persistence_landscape(
    const std::vector<PersBar>& bars,
    const std::vector<double>& eval_grid,
    size_t layer_k = 1);

// Computes the bottleneck distance under the L_inf metric with diagonal projection
// cost (d_i - b_i) / 2.
//
// Exactness guarantees:
//   - 1D equal-birth case (e.g., Kruskal H0 barcodes where all finite births are
//     equal): exact O((n + m) log(n + m)) interval feasibility check via
//     Mendelsohn-Dulmage + greedy two-pointer matching over sorted thresholds.
//   - General 2D finite case (varying births): exact Mendelsohn-Dulmage
//     Hopcroft-Karp bipartite feasibility check over sorted candidate thresholds
//     (continuous binary search to 1e-12 relative tolerance for very large inputs).
//   - Essential (infinite death) bars cannot project to the diagonal: differing
//     essential counts return +infinity; equal counts contribute
//     max_i |b_{a,i} - b_{b,i}| over sorted births.
//
// Callers should normally pass bars from the same homological dimension.
double bottleneck_distance_1d(
    const std::vector<PersBar>& bars_a,
    const std::vector<PersBar>& bars_b);

// Computes exact Shannon persistence entropy over finite positive bar lifetimes
// l_i = d_i - b_i:
//   E_pers = -sum_i (l_i / L) * ln(l_i / L), where L = sum_i l_i.
// Essential and non-positive bars are ignored. Returns 0.0 when fewer than two
// finite positive bars exist.
double persistence_entropy(const std::vector<PersBar>& bars);

// Single temporal BGP/DNS graph snapshot.
struct GraphSnapshot {
    double timestamp = 0.0;
    size_t n_nodes = 0;
    std::vector<TemporalEdge> edges;
};

// Per-window metrics along a union-bridged sliding spatiotemporal filtration.
// References:
//   - Dey & Hou (2021), arXiv:2103.07353 (zigzag persistence on dynamic graphs)
//   - Myers et al. (2022), arXiv:2205.11338 (sliding-window union zigzag)
//   - Davies (2022), arXiv:2204.12919 (log-window TDA vectors)
//   - Kay et al. (2023), arXiv:2312.00023 (multi-entity graph/hypergraph TDA)
struct ZigzagStepMetrics {
    size_t window_index = 0;
    double start_time = 0.0;
    double end_time = 0.0;
    size_t n_nodes = 0;
    size_t union_edge_count = 0;
    int betti0 = 0;
    int betti1 = 0;
    int betti0_churn = 0;
    int betti1_churn = 0;
    size_t edge_insertions = 0;
    size_t edge_deletions = 0;
    double bridge_bottleneck = 0.0;
    double entropy_h0 = 0.0;
    double topology_spike_score = 0.0;
    bool is_spike = false;
};

// Aggregate sliding-window zigzag persistence churn and spike summary.
struct ZigzagWindowSummary {
    size_t window_size = 0;
    size_t num_snapshots = 0;
    size_t num_windows = 0;
    int max_betti0 = 0;
    int max_betti1 = 0;
    int total_betti0_churn = 0;
    int total_betti1_churn = 0;
    size_t total_edge_insertions = 0;
    size_t total_edge_deletions = 0;
    double mean_entropy_h0 = 0.0;
    double max_spike_score = 0.0;
    size_t spike_count = 0;
    std::vector<ZigzagStepMetrics> windows;
    std::string note;
};

// Summarizes Betti-0 / Betti-1 churn, edge insertions/deletions, H0 persistence
// entropy, bridge bottleneck distance, and topology spikes across sliding union
// windows U_i = union_{j=i}^{i+w-1} G_j (keeping minimum weight per undirected
// edge across snapshots in the window).
//
// window_size is clamped to [1, snapshots.size()] when snapshots is non-empty.
// Spike detection flags transitions (i > 0) whose topology_spike_score
// (betti0_churn + betti1_churn + bridge_bottleneck) strictly exceeds a robust
// MAD-based threshold (max(1.0, median + 3.5 * 1.4826 * MAD) when >= 4 windows
// and MAD > 0, else max(1.0, median + 1.0)).
ZigzagWindowSummary zigzag_window_summary(
    const std::vector<GraphSnapshot>& snapshots,
    size_t window_size = 3);

} // namespace core
} // namespace whitedns

#endif // WHITEDNS_CORE_TEMPORAL_TDA_H
