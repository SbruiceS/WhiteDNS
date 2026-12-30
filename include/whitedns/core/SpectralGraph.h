#ifndef WHITEDNS_CORE_SPECTRAL_GRAPH_H
#define WHITEDNS_CORE_SPECTRAL_GRAPH_H

#include <cstddef>
#include <vector>

namespace whitedns::core {

// Spectral graph signal processing, Hodge 1-Laplacian, and dynamic graph
// Laplacian Anomaly Detection (LAD) primitives for coupled BGP + DNS telemetry.
//
// References (see docs/labs/telemetry-math.md Section 5):
//   - arXiv:2007.01229 (LAD: Laplacian Change Point Detection for Dynamic Graphs)
//   - arXiv:2302.01204 (MultiLAD: Single and Multi-view Dynamic Graphs)
//   - arXiv:2505.24534 (HLSAD: Hodge Laplacian-based Simplicial Anomaly Detection)
//   - arXiv:1811.08609 (Sparse Graph Fourier Transform)
//   - arXiv:2008.10055 (MASE: Multiple Network Embedding for Anomaly Detection)
//   - arXiv:2301.12843 (Oscilloscope: Data-plane BGP hijack detection)
//   - arXiv:2507.14842 (Data-plane delay telemetry for BGP hijacks)
//   - arXiv:2506.17821 (Blind spot of reconstruction-based BGP anomaly detectors)
//
// Epistemic invariant: spectral shifts, Dirichlet energy spikes, curl energy,
// and LAD distances emit OBSERVATION or ANOMALY indicators only—never
// standalone confirmation of hijack, exfiltration, or compromise.
//
// Portable zero-dependency C++17 (MSVC / GCC / Clang clean).
// All dense matrices are stored in row-major order: entry (r, c) is at [r * n + c].

// Undirected weighted edge (u, v, weight).
struct WeightedEdge {
    std::size_t u = 0;
    std::size_t v = 0;
    double weight = 1.0;
};

// Oriented 1-simplex (edge u -> v) for simplicial incidence matrices and Hodge L1.
struct OrientedEdge {
    std::size_t u = 0;
    std::size_t v = 0;
};

// Oriented 2-simplex (triangle a -> b -> c -> a) for Hodge L1 boundary matrix B2.
struct Triangle {
    std::size_t a = 0;
    std::size_t b = 0;
    std::size_t c = 0;
};

// Result of symmetric eigendecomposition M = U * diag(eigenvalues) * U^T.
// eigenvalues are sorted ascending: lambda_0 <= lambda_1 <= ... <= lambda_{n-1}.
// eigenvectors is row-major n x n; column k (eigenvectors[r * n + k]) is the
// unit eigenvector corresponding to eigenvalues[k].
struct EigenResult {
    std::size_t n = 0;
    std::vector<double> eigenvalues;
    std::vector<double> eigenvectors;
    int sweeps = 0;
    bool converged = false;
};

// ---------------------------------------------------------------------------
// 1. Combinatorial & Symmetric Normalized Graph Laplacians
// ---------------------------------------------------------------------------
// Builds an n x n row-major Laplacian from undirected weighted edges.
//   - Self-loops (u == v), out-of-range indices, and non-positive / non-finite
//     weights are ignored. Parallel edges are summed symmetrically.
//   - normalized == false: combinatorial L = D - W.
//   - normalized == true:  symmetric normalized L_sym = I - D^{-1/2} W D^{-1/2}.
//     Isolated nodes (degree 0) have diagonal entry 0.0 so that the multiplicity
//     of eigenvalue 0 equals the number of connected components.
std::vector<double> build_laplacian(std::size_t n,
                                    const std::vector<WeightedEdge>& edges,
                                    bool normalized = false);

// ---------------------------------------------------------------------------
// 2. Jacobi Symmetric Eigendecomposition
// ---------------------------------------------------------------------------
// Computes all eigenvalues (ascending) and orthonormal eigenvectors of a real
// symmetric n x n row-major matrix using cyclic Jacobi Givens rotations.
// Symmetrizes the input as 0.5 * (M + M^T). Returns converged = false on
// dimension mismatch, non-finite entries, or exceeding max_sweeps.
EigenResult jacobi_eigen_symmetric(const std::vector<double>& mat,
                                   std::size_t n,
                                   double tol = 1e-12,
                                   int max_sweeps = 100);

// ---------------------------------------------------------------------------
// 3. Graph Fourier Transform & Dirichlet Energy
// ---------------------------------------------------------------------------
// Forward GFT: x_hat = U^T x, where column k of U (row-major n x n) is the
// k-th eigenvector. Returns empty vector on dimension mismatch.
std::vector<double> graph_fourier_transform(const std::vector<double>& U,
                                            std::size_t n,
                                            const std::vector<double>& signal);

// Quadratic Dirichlet energy: E(x) = x^T L x.
// For combinatorial L = D - W, equals sum_{(i,j)} w_{ij} (x_i - x_j)^2 >= 0.
// Returns 0.0 on empty input or dimension mismatch.
double dirichlet_energy(const std::vector<double>& L,
                        std::size_t n,
                        const std::vector<double>& signal);

// High-frequency spectral energy ratio E_high in [0, 1]:
//   sum_{lambda_k > cutoff_ratio * lambda_max} x_hat_k^2 / sum_k x_hat_k^2.
// cutoff_ratio is clamped to [0, 1]. Returns 0.0 when total energy or
// lambda_max is non-positive, or on empty/mismatched vectors.
double high_freq_energy_ratio(const std::vector<double>& eigenvals,
                              const std::vector<double>& gft_coeffs,
                              double cutoff_ratio = 0.5);

// ---------------------------------------------------------------------------
// 4. Simplicial Incidence Matrices & Hodge 1-Laplacian
// ---------------------------------------------------------------------------
// Node-edge incidence matrix B1 (row-major n_nodes x m, m = oriented_edges.size()).
// For valid edge e = (u -> v): B1[u, e] = -1, B1[v, e] = +1.
// Invalid edges (u == v or out of range) produce a zero column.
std::vector<double> build_incidence_b1(std::size_t n_nodes,
                                       const std::vector<OrientedEdge>& oriented_edges);

// Edge-triangle incidence matrix B2 (row-major m x t, where t is the number of
// valid closed triangles whose three boundary edges exist in oriented_edges).
// Verifying all three boundary edges exist preserves B1 * B2 = 0 identically.
std::vector<double> build_incidence_b2(const std::vector<OrientedEdge>& oriented_edges,
                                       const std::vector<Triangle>& triangles,
                                       std::size_t* out_valid_triangles = nullptr);

// Lower (gradient/divergence) 1-Laplacian L1_down = B1^T B1 (m x m).
// Quadratic form f^T L1_down f = ||B1 f||_2^2 vanishes on all cycle/harmonic flows.
std::vector<double> build_hodge_l1_down(std::size_t n_nodes,
                                        const std::vector<OrientedEdge>& oriented_edges);

// Upper (curl) 1-Laplacian L1_up = B2 B2^T (m x m).
// Quadratic form f^T L1_up f = ||B2^T f||_2^2 vanishes on all gradient flows
// f = B1^T phi and is strictly positive on non-zero triangle curl cycles.
std::vector<double> build_hodge_l1_up(const std::vector<OrientedEdge>& oriented_edges,
                                      const std::vector<Triangle>& triangles);

// Full Hodge 1-Laplacian L1 = B1^T B1 + B2 B2^T (row-major m x m).
// Its kernel consists precisely of harmonic routing loops (divergence-free and
// curl-free).
std::vector<double> build_hodge_l1(std::size_t n_nodes,
                                   const std::vector<OrientedEdge>& oriented_edges,
                                   const std::vector<Triangle>& triangles);

// Evaluates the quadratic edge-flow energy f^T M f for an m x m Hodge operator M
// (L1 for total Hodge energy, L1_up for pure curl/cycle energy, or L1_down for
// divergence energy). Returns 0.0 on empty input or dimension mismatch.
double hodge_cycle_energy(const std::vector<double>& L1,
                          const std::vector<double>& edge_flow);

// ---------------------------------------------------------------------------
// 5. LAD (Laplacian Anomaly Detection) — arXiv:2007.01229
// ---------------------------------------------------------------------------
// L2 distance between the top-k largest eigenvalues/singular values of two
// consecutive graph Laplacian snapshots. If top_k == 0 or exceeds either
// spectrum size, uses min(eigs_prev.size(), eigs_curr.size()).
// Input vectors do not need to be pre-sorted.
double lad_spectral_distance(const std::vector<double>& eigs_prev,
                             const std::vector<double>& eigs_curr,
                             std::size_t top_k = 0);

// Cosine dissimilarity score from LAD (arXiv:2007.01229) over the top-k largest
// eigenvalues/singular values:
//   z = 1 - |<sigma_base, sigma_curr>| / (||sigma_base||_2 * ||sigma_curr||_2)
// Returns value in [0, 1] (0 = identical spectral shape). Returns 0.0 if both
// top-k vectors are zero, or 1.0 if exactly one is zero.
double lad_anomaly_score(const std::vector<double>& eigs_baseline,
                         const std::vector<double>& eigs_curr,
                         std::size_t top_k = 0);

} // namespace whitedns::core

#endif // WHITEDNS_CORE_SPECTRAL_GRAPH_H
