#ifndef WHITEDNS_CORE_ADVANCED_GRAPH_TDA_H
#define WHITEDNS_CORE_ADVANCED_GRAPH_TDA_H

#include <cstddef>
#include <map>
#include <string>
#include <tuple>
#include <vector>

namespace whitedns {
namespace core {

// Dynamic Frontier (DF) Louvain incremental community detection.
// Reference: Sahu (2024), arXiv:2404.19634 (dynamic extension of Blondel et al., arXiv:0803.0476).
//
// Epistemic invariant (WhiteDNS docs/GRAPH_INTELLIGENCE.md):
//   Community membership, D-SCORE embeddings, and topological invariants are
//   research indicators/anomalies, never standalone confirmation of compromise.
class DynamicLouvain {
public:
    explicit DynamicLouvain(double resolution = 1.0);

    // Replaces the undirected symmetric weighted graph and computes initial communities.
    // Tuple format: (u, v, weight). Self-loops, out-of-range indices, and non-positive
    // weights are ignored.
    void set_graph(size_t num_nodes,
                   const std::vector<std::tuple<size_t, size_t, double>>& edges);

    // Applies an incremental weight delta to undirected edge (u, v).
    // Edge weight is clamped at 0.0 (zero removes the edge). Inserts only the affected
    // endpoints and their immediate neighbors into the active frontier work queue, then
    // expands only through nodes whose community assignment changes.
    // Returns the number of nodes re-evaluated.
    int update_edge(size_t u, size_t v, double delta_weight);

    const std::vector<int>& communities() const;
    double modularity() const;
    size_t last_frontier_size() const;

private:
    int run_frontier(const std::vector<size_t>& seeds, size_t max_evals);
    int allocate_community();
    void release_community(int cid);
    void compact_communities();

    double resolution_ = 1.0;
    size_t n_ = 0;
    double total_weight_2m_ = 0.0;
    size_t last_frontier_size_ = 0;

    std::vector<std::map<size_t, double>> adj_;
    std::vector<double> deg_;
    std::vector<int> comm_;
    std::vector<double> comm_tot_;
    std::vector<size_t> comm_size_;
    std::vector<int> free_comms_;
};

// D-SCORE directed spectral ratio embedding result.
// Reference: Wang, Liang, Ji (2020), arXiv:2008.03820.
struct DScoreResult {
    std::vector<int> labels;
    std::vector<std::vector<double>> left_ratios;
    std::vector<std::vector<double>> right_ratios;
    std::vector<double> singular_values;
    int k = 0;
    bool converged = false;
};

// Computes regularized directed spectral clustering (D-SCORE) using:
//   - A_tau = A + tau * 1 * 1^T (implicit, O(|E|) matvecs) for sparse stability
//   - Power-deflation SVD with Gram-Schmidt re-orthogonalization
//   - Ratio normalization u_{ij} / max(|u_{i1}|, eps) clamped symmetrically
//   - Deterministic farthest-first seeded k-means over concatenated left/right ratios
DScoreResult compute_dscore(
    size_t num_nodes,
    const std::vector<std::tuple<size_t, size_t, double>>& directed_edges,
    int k = 2,
    int max_iters = 80);

// 0-dimensional persistent homology interval [birth, death).
// Note: If including alongside whitedns/core/Topology.h in the same translation unit,
// Named TdaPersistenceInterval to avoid colliding with Topology.h's PersistenceInterval.
struct TdaPersistenceInterval {
    double birth = 0.0;
    double death = 0.0;

    double lifetime() const;
};

// Topological Data Analysis summary for a weighted undirected graph.
// Reference: Jeet, Karn, Kumar (2026), arXiv:2606.31619.
struct TdaReport {
    size_t num_nodes = 0;
    size_t num_edges = 0;
    size_t triangle_count = 0;
    int euler_characteristic = 0;
    int beta0_final = 0;
    int beta1_flag_lower_bound = 0;
    double persistence_entropy = 0.0;
    std::vector<TdaPersistenceInterval> h0_intervals;
    std::vector<int> betti0_curve;
    std::vector<double> filtration_thresholds;
    std::string note;
};

// Computes 0-D persistent homology via Kruskal union-find filtration, Shannon
// persistence entropy over finite lifetimes, the Betti-0 curve across num_bins
// evenly spaced filtration thresholds, exact triangle count (bounded safely for
// very high-degree graphs), Euler characteristic chi = V - E + T, and the
// 2-skeleton flag-complex lower bound beta1 >= max(0, beta0 - chi).
TdaReport compute_persistence_0d(
    size_t num_nodes,
    const std::vector<std::tuple<size_t, size_t, double>>& weighted_edges,
    int num_bins = 16,
    bool invert_weights_as_distance = true);

} // namespace core
} // namespace whitedns

#endif // WHITEDNS_CORE_ADVANCED_GRAPH_TDA_H
