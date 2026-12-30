#include "whitedns/core/SpectralGraph.h"

#include <algorithm>
#include <cmath>
#include <map>
#include <numeric>
#include <utility>

namespace whitedns::core {

namespace {

// Maps oriented edge (u -> v) to its index in oriented_edges.
using EdgeKey = std::pair<std::size_t, std::size_t>;

std::vector<double> extract_top_k_desc(const std::vector<double>& values,
                                       std::size_t k) {
    std::vector<double> sorted(values.begin(), values.end());
    std::sort(sorted.begin(), sorted.end(), std::greater<double>());
    if (sorted.size() > k) {
        sorted.resize(k);
    }
    return sorted;
}

// Finds an edge matching (p -> q) with sign +1 or (q -> p) with sign -1.
// Returns false if no matching edge exists.
bool lookup_oriented_edge(const std::map<EdgeKey, std::size_t>& edge_index,
                          std::size_t p,
                          std::size_t q,
                          std::size_t& out_idx,
                          double& out_sign) {
    auto it_fwd = edge_index.find(EdgeKey{p, q});
    if (it_fwd != edge_index.end()) {
        out_idx = it_fwd->second;
        out_sign = 1.0;
        return true;
    }
    auto it_rev = edge_index.find(EdgeKey{q, p});
    if (it_rev != edge_index.end()) {
        out_idx = it_rev->second;
        out_sign = -1.0;
        return true;
    }
    return false;
}

// Computes B^T * B for a row-major rows x cols matrix B (result is cols x cols).
std::vector<double> gram_bt_b(const std::vector<double>& B,
                              std::size_t rows,
                              std::size_t cols) {
    std::vector<double> out(cols * cols, 0.0);
    for (std::size_t r = 0; r < rows; ++r) {
        const std::size_t row_off = r * cols;
        for (std::size_t i = 0; i < cols; ++i) {
            const double bri = B[row_off + i];
            if (bri == 0.0) {
                continue;
            }
            for (std::size_t j = i; j < cols; ++j) {
                const double brj = B[row_off + j];
                if (brj == 0.0) {
                    continue;
                }
                const double prod = bri * brj;
                out[i * cols + j] += prod;
                if (i != j) {
                    out[j * cols + i] += prod;
                }
            }
        }
    }
    return out;
}

// Computes B * B^T for a row-major rows x cols matrix B (result is rows x rows).
std::vector<double> gram_b_bt(const std::vector<double>& B,
                              std::size_t rows,
                              std::size_t cols) {
    std::vector<double> out(rows * rows, 0.0);
    if (cols == 0) {
        return out;
    }
    for (std::size_t i = 0; i < rows; ++i) {
        const std::size_t row_i = i * cols;
        for (std::size_t j = i; j < rows; ++j) {
            const std::size_t row_j = j * cols;
            double acc = 0.0;
            for (std::size_t k = 0; k < cols; ++k) {
                acc += B[row_i + k] * B[row_j + k];
            }
            out[i * rows + j] = acc;
            if (i != j) {
                out[j * rows + i] = acc;
            }
        }
    }
    return out;
}

} // namespace

std::vector<double> build_laplacian(std::size_t n,
                                    const std::vector<WeightedEdge>& edges,
                                    bool normalized) {
    if (n == 0) {
        return {};
    }

    std::vector<double> L(n * n, 0.0);
    std::vector<double> deg(n, 0.0);

    for (const auto& e : edges) {
        if (e.u >= n || e.v >= n || e.u == e.v) {
            continue;
        }
        if (!(e.weight > 0.0) || !std::isfinite(e.weight)) {
            continue;
        }
        L[e.u * n + e.v] -= e.weight;
        L[e.v * n + e.u] -= e.weight;
        deg[e.u] += e.weight;
        deg[e.v] += e.weight;
    }

    if (!normalized) {
        for (std::size_t i = 0; i < n; ++i) {
            L[i * n + i] = deg[i];
        }
        return L;
    }

    std::vector<double> inv_sqrt(n, 0.0);
    for (std::size_t i = 0; i < n; ++i) {
        if (deg[i] > 0.0) {
            inv_sqrt[i] = 1.0 / std::sqrt(deg[i]);
        }
    }

    for (std::size_t i = 0; i < n; ++i) {
        L[i * n + i] = (deg[i] > 0.0) ? 1.0 : 0.0;
        for (std::size_t j = i + 1; j < n; ++j) {
            const double val = L[i * n + j] * inv_sqrt[i] * inv_sqrt[j];
            L[i * n + j] = val;
            L[j * n + i] = val;
        }
    }

    return L;
}

EigenResult jacobi_eigen_symmetric(const std::vector<double>& mat,
                                   std::size_t n,
                                   double tol,
                                   int max_sweeps) {
    EigenResult res;
    res.n = n;

    if (n == 0) {
        res.converged = true;
        return res;
    }
    if (mat.size() != n * n) {
        return res;
    }
    for (double v : mat) {
        if (!std::isfinite(v)) {
            return res;
        }
    }
    if (n == 1) {
        res.eigenvalues = {mat[0]};
        res.eigenvectors = {1.0};
        res.converged = true;
        return res;
    }

    const double effective_tol = (tol > 0.0 && std::isfinite(tol)) ? tol : 1e-12;
    const int effective_max_sweeps = (max_sweeps > 0) ? max_sweeps : 100;

    // Symmetrize input matrix A = 0.5 * (mat + mat^T)
    std::vector<double> A(n * n, 0.0);
    for (std::size_t i = 0; i < n; ++i) {
        A[i * n + i] = mat[i * n + i];
        for (std::size_t j = i + 1; j < n; ++j) {
            const double sym = 0.5 * (mat[i * n + j] + mat[j * n + i]);
            A[i * n + j] = sym;
            A[j * n + i] = sym;
        }
    }

    // Initialize eigenvectors U = I_n
    std::vector<double> U(n * n, 0.0);
    for (std::size_t i = 0; i < n; ++i) {
        U[i * n + i] = 1.0;
    }

    for (int sweep = 0; sweep < effective_max_sweeps; ++sweep) {
        double max_off = 0.0;
        double max_diag = 0.0;
        for (std::size_t i = 0; i < n; ++i) {
            const double d = std::fabs(A[i * n + i]);
            if (d > max_diag) {
                max_diag = d;
            }
            for (std::size_t j = i + 1; j < n; ++j) {
                const double off = std::fabs(A[i * n + j]);
                if (off > max_off) {
                    max_off = off;
                }
            }
        }

        const double scale = (max_diag > 1.0) ? max_diag : 1.0;
        if (max_off <= effective_tol * scale) {
            res.sweeps = sweep;
            res.converged = true;
            break;
        }

        const double skip_thresh = effective_tol * scale * 0.01;
        for (std::size_t p = 0; p < n; ++p) {
            for (std::size_t q = p + 1; q < n; ++q) {
                const double apq = A[p * n + q];
                if (std::fabs(apq) <= skip_thresh) {
                    continue;
                }

                const double app = A[p * n + p];
                const double aqq = A[q * n + q];
                const double tau = (aqq - app) / (2.0 * apq);
                const double t = (tau >= 0.0)
                    ? (1.0 / (tau + std::hypot(1.0, tau)))
                    : (-1.0 / (-tau + std::hypot(1.0, tau)));
                const double c = 1.0 / std::hypot(1.0, t);
                const double s = t * c;

                // Update diagonal and annihilate (p, q)
                A[p * n + p] = app - t * apq;
                A[q * n + q] = aqq + t * apq;
                A[p * n + q] = 0.0;
                A[q * n + p] = 0.0;

                // Update remaining entries of symmetric A
                for (std::size_t k = 0; k < n; ++k) {
                    if (k == p || k == q) {
                        continue;
                    }
                    const double akp = A[k * n + p];
                    const double akq = A[k * n + q];
                    const double new_akp = c * akp - s * akq;
                    const double new_akq = s * akp + c * akq;
                    A[k * n + p] = new_akp;
                    A[p * n + k] = new_akp;
                    A[k * n + q] = new_akq;
                    A[q * n + k] = new_akq;
                }

                // Accumulate eigenvectors U <- U * J
                for (std::size_t k = 0; k < n; ++k) {
                    const double ukp = U[k * n + p];
                    const double ukq = U[k * n + q];
                    U[k * n + p] = c * ukp - s * ukq;
                    U[k * n + q] = s * ukp + c * ukq;
                }
            }
        }
        res.sweeps = sweep + 1;
    }

    if (!res.converged) {
        double max_off = 0.0;
        double max_diag = 0.0;
        for (std::size_t i = 0; i < n; ++i) {
            const double d = std::fabs(A[i * n + i]);
            if (d > max_diag) {
                max_diag = d;
            }
            for (std::size_t j = i + 1; j < n; ++j) {
                const double off = std::fabs(A[i * n + j]);
                if (off > max_off) {
                    max_off = off;
                }
            }
        }
        const double scale = (max_diag > 1.0) ? max_diag : 1.0;
        if (max_off <= effective_tol * scale) {
            res.converged = true;
        }
    }

    // Sort eigenvalues ascending and permute eigenvector columns accordingly.
    std::vector<std::size_t> order(n);
    std::iota(order.begin(), order.end(), 0);
    std::sort(order.begin(), order.end(), [&](std::size_t a, std::size_t b) {
        return A[a * n + a] < A[b * n + b];
    });

    res.eigenvalues.resize(n);
    res.eigenvectors.assign(n * n, 0.0);
    for (std::size_t k = 0; k < n; ++k) {
        const std::size_t src = order[k];
        res.eigenvalues[k] = A[src * n + src];
        for (std::size_t r = 0; r < n; ++r) {
            res.eigenvectors[r * n + k] = U[r * n + src];
        }
    }

    return res;
}

std::vector<double> graph_fourier_transform(const std::vector<double>& U,
                                            std::size_t n,
                                            const std::vector<double>& signal) {
    if (n == 0 || U.size() != n * n || signal.size() != n) {
        return {};
    }

    std::vector<double> gft(n, 0.0);
    for (std::size_t k = 0; k < n; ++k) {
        double acc = 0.0;
        for (std::size_t i = 0; i < n; ++i) {
            acc += U[i * n + k] * signal[i];
        }
        gft[k] = acc;
    }
    return gft;
}

double dirichlet_energy(const std::vector<double>& L,
                        std::size_t n,
                        const std::vector<double>& signal) {
    if (n == 0 || L.size() != n * n || signal.size() != n) {
        return 0.0;
    }

    double energy = 0.0;
    for (std::size_t i = 0; i < n; ++i) {
        const double xi = signal[i];
        if (xi == 0.0) {
            continue;
        }
        double row_dot = 0.0;
        const std::size_t row_off = i * n;
        for (std::size_t j = 0; j < n; ++j) {
            row_dot += L[row_off + j] * signal[j];
        }
        energy += xi * row_dot;
    }
    return energy;
}

double high_freq_energy_ratio(const std::vector<double>& eigenvals,
                              const std::vector<double>& gft_coeffs,
                              double cutoff_ratio) {
    const std::size_t n = eigenvals.size();
    if (n == 0 || gft_coeffs.size() != n) {
        return 0.0;
    }

    const double clamped_cutoff = std::max(0.0, std::min(1.0, cutoff_ratio));
    double max_eig = eigenvals[0];
    double total_energy = 0.0;
    for (std::size_t k = 0; k < n; ++k) {
        if (eigenvals[k] > max_eig) {
            max_eig = eigenvals[k];
        }
        total_energy += gft_coeffs[k] * gft_coeffs[k];
    }

    if (!(total_energy > 0.0) || !std::isfinite(total_energy) || !(max_eig > 0.0)) {
        return 0.0;
    }

    const double threshold = clamped_cutoff * max_eig;
    double high_energy = 0.0;
    for (std::size_t k = 0; k < n; ++k) {
        if (eigenvals[k] > threshold) {
            high_energy += gft_coeffs[k] * gft_coeffs[k];
        }
    }

    const double ratio = high_energy / total_energy;
    return std::max(0.0, std::min(1.0, ratio));
}

std::vector<double> build_incidence_b1(std::size_t n_nodes,
                                       const std::vector<OrientedEdge>& oriented_edges) {
    const std::size_t m = oriented_edges.size();
    if (n_nodes == 0 || m == 0) {
        return {};
    }

    std::vector<double> B1(n_nodes * m, 0.0);
    for (std::size_t e = 0; e < m; ++e) {
        const auto& edge = oriented_edges[e];
        if (edge.u >= n_nodes || edge.v >= n_nodes || edge.u == edge.v) {
            continue;
        }
        B1[edge.u * m + e] = -1.0;
        B1[edge.v * m + e] = 1.0;
    }
    return B1;
}

std::vector<double> build_incidence_b2(const std::vector<OrientedEdge>& oriented_edges,
                                       const std::vector<Triangle>& triangles,
                                       std::size_t* out_valid_triangles) {
    const std::size_t m = oriented_edges.size();
    if (out_valid_triangles) {
        *out_valid_triangles = 0;
    }
    if (m == 0 || triangles.empty()) {
        return {};
    }

    std::map<EdgeKey, std::size_t> edge_index;
    for (std::size_t e = 0; e < m; ++e) {
        const auto& edge = oriented_edges[e];
        if (edge.u == edge.v) {
            continue;
        }
        edge_index.emplace(EdgeKey{edge.u, edge.v}, e);
    }

    struct TriEntry {
        std::size_t e0, e1, e2;
        double s0, s1, s2;
    };
    std::vector<TriEntry> valid;
    valid.reserve(triangles.size());

    for (const auto& tri : triangles) {
        if (tri.a == tri.b || tri.b == tri.c || tri.c == tri.a) {
            continue;
        }
        TriEntry entry{};
        if (!lookup_oriented_edge(edge_index, tri.a, tri.b, entry.e0, entry.s0) ||
            !lookup_oriented_edge(edge_index, tri.b, tri.c, entry.e1, entry.s1) ||
            !lookup_oriented_edge(edge_index, tri.c, tri.a, entry.e2, entry.s2)) {
            continue;
        }
        valid.push_back(entry);
    }

    const std::size_t t = valid.size();
    if (out_valid_triangles) {
        *out_valid_triangles = t;
    }
    if (t == 0) {
        return {};
    }

    std::vector<double> B2(m * t, 0.0);
    for (std::size_t col = 0; col < t; ++col) {
        const auto& entry = valid[col];
        B2[entry.e0 * t + col] += entry.s0;
        B2[entry.e1 * t + col] += entry.s1;
        B2[entry.e2 * t + col] += entry.s2;
    }
    return B2;
}

std::vector<double> build_hodge_l1_down(std::size_t n_nodes,
                                        const std::vector<OrientedEdge>& oriented_edges) {
    const std::size_t m = oriented_edges.size();
    if (m == 0) {
        return {};
    }
    if (n_nodes == 0) {
        return std::vector<double>(m * m, 0.0);
    }
    const std::vector<double> B1 = build_incidence_b1(n_nodes, oriented_edges);
    return gram_bt_b(B1, n_nodes, m);
}

std::vector<double> build_hodge_l1_up(const std::vector<OrientedEdge>& oriented_edges,
                                      const std::vector<Triangle>& triangles) {
    const std::size_t m = oriented_edges.size();
    if (m == 0) {
        return {};
    }
    std::size_t t = 0;
    const std::vector<double> B2 = build_incidence_b2(oriented_edges, triangles, &t);
    if (t == 0) {
        return std::vector<double>(m * m, 0.0);
    }
    return gram_b_bt(B2, m, t);
}

std::vector<double> build_hodge_l1(std::size_t n_nodes,
                                   const std::vector<OrientedEdge>& oriented_edges,
                                   const std::vector<Triangle>& triangles) {
    const std::size_t m = oriented_edges.size();
    if (m == 0) {
        return {};
    }

    std::vector<double> L1 = build_hodge_l1_down(n_nodes, oriented_edges);
    std::size_t t = 0;
    const std::vector<double> B2 = build_incidence_b2(oriented_edges, triangles, &t);
    if (t > 0) {
        const std::vector<double> L1_up = gram_b_bt(B2, m, t);
        for (std::size_t i = 0; i < L1.size(); ++i) {
            L1[i] += L1_up[i];
        }
    }
    return L1;
}

double hodge_cycle_energy(const std::vector<double>& L1,
                          const std::vector<double>& edge_flow) {
    const std::size_t m = edge_flow.size();
    if (m == 0 || L1.size() != m * m) {
        return 0.0;
    }
    return dirichlet_energy(L1, m, edge_flow);
}

double lad_spectral_distance(const std::vector<double>& eigs_prev,
                             const std::vector<double>& eigs_curr,
                             std::size_t top_k) {
    const std::size_t max_k = std::min(eigs_prev.size(), eigs_curr.size());
    if (max_k == 0) {
        return 0.0;
    }
    const std::size_t k = (top_k == 0 || top_k > max_k) ? max_k : top_k;

    const std::vector<double> prev_top = extract_top_k_desc(eigs_prev, k);
    const std::vector<double> curr_top = extract_top_k_desc(eigs_curr, k);

    double sum_sq = 0.0;
    for (std::size_t i = 0; i < k; ++i) {
        const double diff = prev_top[i] - curr_top[i];
        sum_sq += diff * diff;
    }
    return std::sqrt(sum_sq);
}

double lad_anomaly_score(const std::vector<double>& eigs_baseline,
                         const std::vector<double>& eigs_curr,
                         std::size_t top_k) {
    const std::size_t max_k = std::min(eigs_baseline.size(), eigs_curr.size());
    if (max_k == 0) {
        return 0.0;
    }
    const std::size_t k = (top_k == 0 || top_k > max_k) ? max_k : top_k;

    const std::vector<double> base_top = extract_top_k_desc(eigs_baseline, k);
    const std::vector<double> curr_top = extract_top_k_desc(eigs_curr, k);

    double dot = 0.0;
    double norm_base_sq = 0.0;
    double norm_curr_sq = 0.0;
    for (std::size_t i = 0; i < k; ++i) {
        dot += base_top[i] * curr_top[i];
        norm_base_sq += base_top[i] * base_top[i];
        norm_curr_sq += curr_top[i] * curr_top[i];
    }

    const double norm_base = std::sqrt(norm_base_sq);
    const double norm_curr = std::sqrt(norm_curr_sq);
    if (norm_base == 0.0 && norm_curr == 0.0) {
        return 0.0;
    }
    if (norm_base == 0.0 || norm_curr == 0.0) {
        return 1.0;
    }

    const double cos_sim = std::fabs(dot) / (norm_base * norm_curr);
    const double score = 1.0 - std::min(1.0, cos_sim);
    return std::max(0.0, score);
}

} // namespace whitedns::core
