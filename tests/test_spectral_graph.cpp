#include "whitedns/core/SpectralGraph.h"

#include <cassert>
#include <cmath>
#include <iostream>
#include <vector>

using namespace whitedns::core;

namespace {

bool approx(double a, double b, double eps = 1e-9) {
    return std::fabs(a - b) <= eps;
}

void verify_eigen_decomposition(const std::vector<double>& mat,
                                std::size_t n,
                                const EigenResult& eig,
                                double eps = 1e-9) {
    assert(eig.converged);
    assert(eig.n == n);
    assert(eig.eigenvalues.size() == n);
    assert(eig.eigenvectors.size() == n * n);

    // Ascending order check
    for (std::size_t i = 1; i < n; ++i) {
        assert(eig.eigenvalues[i] >= eig.eigenvalues[i - 1] - eps);
    }

    // Orthonormality check: U^T U = I
    for (std::size_t i = 0; i < n; ++i) {
        for (std::size_t j = 0; j < n; ++j) {
            double dot = 0.0;
            for (std::size_t r = 0; r < n; ++r) {
                dot += eig.eigenvectors[r * n + i] * eig.eigenvectors[r * n + j];
            }
            const double expected = (i == j) ? 1.0 : 0.0;
            assert(approx(dot, expected, eps));
        }
    }

    // Reconstruction check: U diag(lambda) U^T = mat
    for (std::size_t r = 0; r < n; ++r) {
        for (std::size_t c = 0; c < n; ++c) {
            double recon = 0.0;
            for (std::size_t k = 0; k < n; ++k) {
                recon += eig.eigenvectors[r * n + k] * eig.eigenvalues[k] *
                         eig.eigenvectors[c * n + k];
            }
            assert(approx(recon, mat[r * n + c], eps));
        }
    }
}

void test_connected_and_disconnected_laplacians() {
    // Path graph P4: 0-1-2-3 (connected)
    std::vector<WeightedEdge> p4 = {{0, 1, 1.0}, {1, 2, 1.0}, {2, 3, 1.0}};
    auto L = build_laplacian(4, p4, false);
    auto eigs = jacobi_eigen_symmetric(L, 4);
    verify_eigen_decomposition(L, 4, eigs);

    // Known eigenvalues of combinatorial P4: 2 - 2 cos(k*pi/4), k=0,1,2,3
    assert(approx(eigs.eigenvalues[0], 0.0));
    assert(approx(eigs.eigenvalues[1], 2.0 - std::sqrt(2.0)));
    assert(approx(eigs.eigenvalues[2], 2.0));
    assert(approx(eigs.eigenvalues[3], 2.0 + std::sqrt(2.0)));
    assert(eigs.eigenvalues[1] > 0.0);

    // Symmetric normalized Laplacian of P4: spectrum in [0, 2]
    auto Ln = build_laplacian(4, p4, true);
    auto eigsn = jacobi_eigen_symmetric(Ln, 4);
    verify_eigen_decomposition(Ln, 4, eigsn);
    assert(approx(eigsn.eigenvalues[0], 0.0));
    assert(eigsn.eigenvalues[1] > 0.0);
    assert(eigsn.eigenvalues[3] <= 2.0 + 1e-9);

    // 2-component graph: K3 (0-1-2) and edge (3-4)
    std::vector<WeightedEdge> two_comp = {
        {0, 1, 1.0}, {1, 2, 1.0}, {2, 0, 1.0}, {3, 4, 1.0}
    };
    auto L2 = build_laplacian(5, two_comp, false);
    auto eigs2 = jacobi_eigen_symmetric(L2, 5);
    verify_eigen_decomposition(L2, 5, eigs2);
    assert(approx(eigs2.eigenvalues[0], 0.0));
    assert(approx(eigs2.eigenvalues[1], 0.0));
    assert(eigs2.eigenvalues[2] > 0.5);

    auto L2n = build_laplacian(5, two_comp, true);
    auto eigs2n = jacobi_eigen_symmetric(L2n, 5);
    verify_eigen_decomposition(L2n, 5, eigs2n);
    assert(approx(eigs2n.eigenvalues[0], 0.0));
    assert(approx(eigs2n.eigenvalues[1], 0.0));
    assert(eigs2n.eigenvalues[2] > 0.5);

    // Isolated node handling: triangle (0-1-2) + isolated node 3
    std::vector<WeightedEdge> with_iso = {
        {0, 1, 2.0}, {1, 2, 2.0}, {2, 0, 2.0},
        {3, 3, 5.0},   // self-loop ignored
        {0, 99, 1.0},  // out-of-range ignored
        {1, 2, -3.0}   // non-positive ignored
    };
    auto Liso = build_laplacian(4, with_iso, true);
    for (double v : Liso) {
        assert(std::isfinite(v));
    }
    auto eigs_iso = jacobi_eigen_symmetric(Liso, 4);
    verify_eigen_decomposition(Liso, 4, eigs_iso);
    assert(approx(eigs_iso.eigenvalues[0], 0.0));
    assert(approx(eigs_iso.eigenvalues[1], 0.0));
    assert(approx(eigs_iso.eigenvalues[2], 1.5));
    assert(approx(eigs_iso.eigenvalues[3], 1.5));

    // All-isolated graph (0 edges)
    auto Lempty = build_laplacian(3, {}, true);
    auto eigs_empty = jacobi_eigen_symmetric(Lempty, 3);
    verify_eigen_decomposition(Lempty, 3, eigs_empty);
    for (double lam : eigs_empty.eigenvalues) {
        assert(approx(lam, 0.0));
    }
    assert(high_freq_energy_ratio(eigs_empty.eigenvalues, {1.0, 2.0, 3.0}, 0.5) == 0.0);
}

void test_jacobi_edge_cases() {
    // n = 0
    auto e0 = jacobi_eigen_symmetric({}, 0);
    assert(e0.converged && e0.n == 0 && e0.eigenvalues.empty());

    // n = 1
    auto e1 = jacobi_eigen_symmetric({-3.5}, 1);
    assert(e1.converged && e1.eigenvalues.size() == 1 && approx(e1.eigenvalues[0], -3.5));
    assert(approx(e1.eigenvectors[0], 1.0));

    // Size mismatch returns converged = false
    auto bad = jacobi_eigen_symmetric({1.0, 0.0}, 2);
    assert(!bad.converged);

    // Non-finite entry returns converged = false
    auto bad_nan = jacobi_eigen_symmetric({1.0, 0.0, 0.0, std::nan("")}, 2);
    assert(!bad_nan.converged);

    // General indefinite symmetric 3x3 matrix
    std::vector<double> M = {
         2.0, -1.0,  0.5,
        -1.0, -3.0,  2.0,
         0.5,  2.0,  1.0
    };
    auto em = jacobi_eigen_symmetric(M, 3);
    verify_eigen_decomposition(M, 3, em);
    assert(em.eigenvalues[0] < 0.0 && em.eigenvalues[2] > 0.0);
}

void test_gft_and_dirichlet_energy() {
    // Complete graph K4 (symmetric eigenvalues: 0, 4, 4, 4)
    std::vector<WeightedEdge> k4 = {
        {0, 1, 1.0}, {0, 2, 1.0}, {0, 3, 1.0},
        {1, 2, 1.0}, {1, 3, 1.0}, {2, 3, 1.0}
    };
    auto L = build_laplacian(4, k4, false);
    auto eig = jacobi_eigen_symmetric(L, 4);
    verify_eigen_decomposition(L, 4, eig);

    // Constant signal: 0 Dirichlet energy, 0 high-frequency energy ratio
    std::vector<double> c_sig = {5.0, 5.0, 5.0, 5.0};
    auto gft_c = graph_fourier_transform(eig.eigenvectors, 4, c_sig);
    assert(approx(dirichlet_energy(L, 4, c_sig), 0.0));
    assert(approx(high_freq_energy_ratio(eig.eigenvalues, gft_c, 0.5), 0.0));

    // Parseval's identity: ||x||_2^2 == ||x_hat||_2^2
    // Spectral Dirichlet identity: x^T L x == sum_k lambda_k * x_hat_k^2
    std::vector<double> sig = {10.0, 0.0, 0.0, 0.0}; // localized anomaly on node 0
    auto gft_s = graph_fourier_transform(eig.eigenvectors, 4, sig);

    double norm_x_sq = 0.0;
    double norm_xhat_sq = 0.0;
    double spectral_energy = 0.0;
    for (std::size_t k = 0; k < 4; ++k) {
        norm_x_sq += sig[k] * sig[k];
        norm_xhat_sq += gft_s[k] * gft_s[k];
        spectral_energy += eig.eigenvalues[k] * gft_s[k] * gft_s[k];
    }
    const double spatial_energy = dirichlet_energy(L, 4, sig);
    assert(approx(norm_x_sq, norm_xhat_sq));
    assert(approx(spatial_energy, spectral_energy));
    assert(approx(spatial_energy, 300.0)); // 3 edges * (10 - 0)^2

    // For [10, 0, 0, 0] on K4: DC component energy = 25, high-freq = 75 -> ratio = 0.75
    const double hf = high_freq_energy_ratio(eig.eigenvalues, gft_s, 0.5);
    assert(approx(hf, 0.75));
    assert(hf > 0.0 && hf <= 1.0);

    // Alternating high-frequency signal on path/bipartite K2 has E_high = 1.0
    std::vector<WeightedEdge> k2 = {{0, 1, 1.0}};
    auto Lk2 = build_laplacian(2, k2, true);
    auto eigk2 = jacobi_eigen_symmetric(Lk2, 2);
    std::vector<double> alt = {1.0, -1.0};
    auto gft_alt = graph_fourier_transform(eigk2.eigenvectors, 2, alt);
    assert(approx(high_freq_energy_ratio(eigk2.eigenvalues, gft_alt, 0.5), 1.0));
}

void test_hodge_1_laplacian() {
    // Filled triangle (0, 1, 2) with one edge oriented oppositely (0 -> 2)
    std::vector<OrientedEdge> tri_edges = {
        {0, 1}, {1, 2}, {0, 2}
    };
    std::vector<Triangle> tris = {
        {0, 1, 2},
        {0, 0, 1}, // degenerate, ignored
        {0, 1, 5}  // missing boundary edges, ignored
    };

    const auto B1 = build_incidence_b1(3, tri_edges);
    std::size_t valid_t = 0;
    const auto B2 = build_incidence_b2(tri_edges, tris, &valid_t);
    assert(valid_t == 1);

    // Fundamental simplicial identity: B1 * B2 == 0
    for (std::size_t r = 0; r < 3; ++r) {
        double acc = 0.0;
        for (std::size_t e = 0; e < 3; ++e) {
            acc += B1[r * 3 + e] * B2[e];
        }
        assert(approx(acc, 0.0));
    }

    const auto L1_down = build_hodge_l1_down(3, tri_edges);
    const auto L1_up = build_hodge_l1_up(tri_edges, tris);
    const auto L1 = build_hodge_l1(3, tri_edges, tris);
    assert(L1.size() == 9);
    for (std::size_t i = 0; i < 9; ++i) {
        assert(approx(L1[i], L1_down[i] + L1_up[i]));
    }

    // Gradient flow f = B1^T * phi for node potential phi = [0, 2, 5]:
    // f(0->1) = 2, f(1->2) = 3, f(0->2) = 5.
    std::vector<double> grad_flow = {2.0, 3.0, 5.0};
    assert(approx(hodge_cycle_energy(L1_up, grad_flow), 0.0));   // zero curl!
    assert(hodge_cycle_energy(L1_down, grad_flow) > 0.0);        // non-zero divergence

    // Pure triangle cycle flow matching orientation 0->1->2->0:
    // on edges (0->1, 1->2, 0->2) this is [1, 1, -1].
    std::vector<double> cycle_flow = {1.0, 1.0, -1.0};
    assert(approx(hodge_cycle_energy(L1_down, cycle_flow), 0.0)); // zero divergence!
    assert(approx(hodge_cycle_energy(L1_up, cycle_flow), 9.0));   // ||B2^T f||^2 = 3^2 = 9
    assert(approx(hodge_cycle_energy(L1, cycle_flow), 9.0));      // equals curl energy

    // Harmonic cycle on an unfilled 4-cycle (0->1->2->3->0) lies in ker(L1)
    std::vector<OrientedEdge> c4_edges = {
        {0, 1}, {1, 2}, {2, 3}, {3, 0}
    };
    const auto L1_c4 = build_hodge_l1(4, c4_edges, {});
    std::vector<double> harmonic_flow = {1.0, 1.0, 1.0, 1.0};
    assert(approx(hodge_cycle_energy(L1_c4, harmonic_flow), 0.0));

    // Confirm L1_up detects cyclic routing loop inside a mixed flow (grad + curl)
    std::vector<double> mixed = {
        grad_flow[0] + cycle_flow[0],
        grad_flow[1] + cycle_flow[1],
        grad_flow[2] + cycle_flow[2]
    };
    assert(approx(hodge_cycle_energy(L1_up, mixed), 9.0));
}

void test_lad_spectral_anomaly_detection() {
    // Baseline 5-node ring + cross-links (healthy fabric topology)
    std::vector<WeightedEdge> healthy = {
        {0, 1, 1.0}, {1, 2, 1.0}, {2, 3, 1.0}, {3, 4, 1.0}, {4, 0, 1.0},
        {0, 2, 1.0}, {1, 3, 1.0}
    };
    // Anomalous snapshot: cut two critical links (partitioning / hijack reroute)
    std::vector<WeightedEdge> edge_cut = {
        {0, 1, 1.0}, {1, 2, 1.0}, {2, 3, 1.0}, {3, 4, 1.0}, {4, 0, 1.0}
    };

    auto L_base = build_laplacian(5, healthy, true);
    auto L_cut = build_laplacian(5, edge_cut, true);
    auto e_base = jacobi_eigen_symmetric(L_base, 5);
    auto e_cut = jacobi_eigen_symmetric(L_cut, 5);

    // Identical snapshots have zero distance and zero anomaly score
    assert(approx(lad_spectral_distance(e_base.eigenvalues, e_base.eigenvalues, 0), 0.0));
    assert(approx(lad_anomaly_score(e_base.eigenvalues, e_base.eigenvalues, 0), 0.0));

    // Edge-cut snapshot triggers strictly positive LAD distance and anomaly score
    const double d_all = lad_spectral_distance(e_base.eigenvalues, e_cut.eigenvalues, 0);
    const double d_top3 = lad_spectral_distance(e_base.eigenvalues, e_cut.eigenvalues, 3);
    const double z_top3 = lad_anomaly_score(e_base.eigenvalues, e_cut.eigenvalues, 3);
    assert(d_all > 0.1);
    assert(d_top3 > 0.05);
    assert(d_top3 <= d_all + 1e-12);
    assert(z_top3 > 0.0 && z_top3 <= 1.0);

    // Unsorted input gives exact same distance
    std::vector<double> rev_base(e_base.eigenvalues.rbegin(), e_base.eigenvalues.rend());
    std::vector<double> rev_cut(e_cut.eigenvalues.rbegin(), e_cut.eigenvalues.rend());
    assert(approx(lad_spectral_distance(rev_base, rev_cut, 3), d_top3));

    // Different spectrum lengths safely use min size
    assert(lad_spectral_distance({0.0, 1.0, 2.0}, {0.0, 1.0}, 5) >= 0.0);
    assert(approx(lad_spectral_distance({0.0, 1.0, 2.0}, {1.0, 2.0}, 2), 0.0));
    assert(approx(lad_anomaly_score({0.0, 0.0}, {0.0, 0.0}, 2), 0.0));
    assert(approx(lad_anomaly_score({0.0, 0.0}, {1.0, 0.0}, 2), 1.0));
}

} // namespace

int main() {
    test_connected_and_disconnected_laplacians();
    test_jacobi_edge_cases();
    test_gft_and_dirichlet_energy();
    test_hodge_1_laplacian();
    test_lad_spectral_anomaly_detection();
    std::cout << "test_spectral_graph: ALL TESTS PASSED\n";
    return 0;
}
