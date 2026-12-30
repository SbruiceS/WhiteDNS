#include "whitedns/core/AdvancedGraphTda.h"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <limits>
#include <numeric>
#include <queue>
#include <unordered_map>

namespace whitedns {
namespace core {

namespace {

constexpr double kEps = 1e-12;

double vec_norm2(const std::vector<double>& x) {
    double s = 0.0;
    for (double v : x) {
        s += v * v;
    }
    return std::sqrt(s);
}

double vec_dot(const std::vector<double>& a, const std::vector<double>& b) {
    double s = 0.0;
    const size_t n = a.size();
    for (size_t i = 0; i < n; ++i) {
        s += a[i] * b[i];
    }
    return s;
}

void vec_normalize(std::vector<double>& x) {
    const double nrm = vec_norm2(x);
    if (nrm > kEps) {
        const double inv = 1.0 / nrm;
        for (double& v : x) {
            v *= inv;
        }
    }
}

void orthogonalize_against(std::vector<double>& x,
                           const std::vector<std::vector<double>>& basis) {
    // Two-pass modified Gram-Schmidt for numerical stability.
    for (int pass = 0; pass < 2; ++pass) {
        for (const auto& b : basis) {
            const double proj = vec_dot(x, b);
            const size_t n = x.size();
            for (size_t i = 0; i < n; ++i) {
                x[i] -= proj * b[i];
            }
        }
    }
}

uint64_t splitmix64(uint64_t& state) {
    uint64_t z = (state += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

double sq_dist(const std::vector<double>& a, const std::vector<double>& b) {
    double s = 0.0;
    const size_t d = a.size();
    for (size_t j = 0; j < d; ++j) {
        const double diff = a[j] - b[j];
        s += diff * diff;
    }
    return s;
}

struct UnionFind {
    std::vector<size_t> parent;
    std::vector<unsigned char> rank;

    explicit UnionFind(size_t n) : parent(n), rank(n, 0) {
        std::iota(parent.begin(), parent.end(), size_t{0});
    }

    size_t find(size_t x) {
        size_t root = x;
        while (parent[root] != root) {
            root = parent[root];
        }
        while (parent[x] != root) {
            const size_t next = parent[x];
            parent[x] = root;
            x = next;
        }
        return root;
    }

    bool unite(size_t a, size_t b) {
        a = find(a);
        b = find(b);
        if (a == b) {
            return false;
        }
        if (rank[a] < rank[b]) {
            std::swap(a, b);
        }
        parent[b] = a;
        if (rank[a] == rank[b]) {
            ++rank[a];
        }
        return true;
    }
};

struct WeightedEdge {
    size_t u = 0;
    size_t v = 0;
    double w = 0.0;
};

} // namespace

// ============================================================================
// Dynamic Frontier (DF) Louvain (arXiv:2404.19634)
// ============================================================================

DynamicLouvain::DynamicLouvain(double resolution)
    : resolution_((std::max)(0.0, resolution)) {}

void DynamicLouvain::set_graph(
    size_t num_nodes,
    const std::vector<std::tuple<size_t, size_t, double>>& edges) {
    n_ = num_nodes;
    total_weight_2m_ = 0.0;
    last_frontier_size_ = 0;
    adj_.assign(n_, {});
    deg_.assign(n_, 0.0);
    comm_.resize(n_);
    comm_tot_.assign(n_, 0.0);
    comm_size_.assign(n_, 1);
    free_comms_.clear();

    for (size_t i = 0; i < n_; ++i) {
        comm_[i] = static_cast<int>(i);
    }

    for (const auto& e : edges) {
        const size_t u = std::get<0>(e);
        const size_t v = std::get<1>(e);
        const double w = std::get<2>(e);
        if (u >= n_ || v >= n_ || u == v || !std::isfinite(w) || w <= 0.0) {
            continue;
        }
        adj_[u][v] += w;
        adj_[v][u] += w;
        deg_[u] += w;
        deg_[v] += w;
        total_weight_2m_ += 2.0 * w;
    }

    for (size_t i = 0; i < n_; ++i) {
        comm_tot_[i] = deg_[i];
    }

    if (n_ == 0 || total_weight_2m_ <= kEps) {
        return;
    }

    std::vector<size_t> all_nodes(n_);
    std::iota(all_nodes.begin(), all_nodes.end(), size_t{0});
    const size_t max_evals = (std::max)(size_t{64}, n_ * 20);
    last_frontier_size_ = static_cast<size_t>(run_frontier(all_nodes, max_evals));
    compact_communities();
}

int DynamicLouvain::allocate_community() {
    if (!free_comms_.empty()) {
        const int cid = free_comms_.back();
        free_comms_.pop_back();
        return cid;
    }
    const int cid = static_cast<int>(comm_tot_.size());
    comm_tot_.push_back(0.0);
    comm_size_.push_back(0);
    return cid;
}

void DynamicLouvain::release_community(int cid) {
    if (cid >= 0 && static_cast<size_t>(cid) < comm_size_.size() &&
        comm_size_[static_cast<size_t>(cid)] == 0) {
        comm_tot_[static_cast<size_t>(cid)] = 0.0;
        free_comms_.push_back(cid);
    }
}

void DynamicLouvain::compact_communities() {
    if (n_ == 0) {
        return;
    }
    std::map<int, int> remap;
    int next_id = 0;
    for (size_t i = 0; i < n_; ++i) {
        const int old_c = comm_[i];
        auto it = remap.find(old_c);
        if (it == remap.end()) {
            it = remap.emplace(old_c, next_id++).first;
        }
        comm_[i] = it->second;
    }
    comm_tot_.assign(n_, 0.0);
    comm_size_.assign(n_, 0);
    for (size_t i = 0; i < n_; ++i) {
        const size_t c = static_cast<size_t>(comm_[i]);
        comm_tot_[c] += deg_[i];
        ++comm_size_[c];
    }
    free_comms_.clear();
    for (int c = next_id; c < static_cast<int>(n_); ++c) {
        free_comms_.push_back(c);
    }
}

int DynamicLouvain::run_frontier(const std::vector<size_t>& seeds, size_t max_evals) {
    if (n_ == 0 || total_weight_2m_ <= kEps || seeds.empty()) {
        return 0;
    }

    std::queue<size_t> q;
    std::vector<unsigned char> in_queue(n_, 0);
    for (size_t u : seeds) {
        if (u < n_ && !in_queue[u]) {
            in_queue[u] = 1;
            q.push(u);
        }
    }

    int evaluated = 0;
    std::map<int, double> nbr_weights;
    const double inv_2m = 1.0 / total_weight_2m_;

    while (!q.empty() && static_cast<size_t>(evaluated) < max_evals) {
        const size_t i = q.front();
        q.pop();
        in_queue[i] = 0;
        ++evaluated;

        const double ki = deg_[i];
        const int old_c = comm_[i];
        if (ki <= 0.0 || adj_[i].empty()) {
            if (comm_size_[static_cast<size_t>(old_c)] > 1) {
                comm_tot_[static_cast<size_t>(old_c)] =
                    (std::max)(0.0, comm_tot_[static_cast<size_t>(old_c)] - ki);
                --comm_size_[static_cast<size_t>(old_c)];
                const int iso_c = allocate_community();
                comm_[i] = iso_c;
                comm_tot_[static_cast<size_t>(iso_c)] = ki;
                comm_size_[static_cast<size_t>(iso_c)] = 1;
            }
            continue;
        }

        nbr_weights.clear();
        for (const auto& kv : adj_[i]) {
            nbr_weights[comm_[kv.first]] += kv.second;
        }

        // Remove node i from old_c temporarily.
        comm_tot_[static_cast<size_t>(old_c)] =
            (std::max)(0.0, comm_tot_[static_cast<size_t>(old_c)] - ki);
        --comm_size_[static_cast<size_t>(old_c)];

        // Evaluate gain relative to placing i in an isolated empty community (score 0.0).
        int best_c = -1; // -1 denotes empty singleton community
        double best_score = 0.0;
        double old_score = 0.0;

        auto old_it = nbr_weights.find(old_c);
        if (old_it != nbr_weights.end()) {
            old_score = old_it->second -
                        resolution_ * ki * comm_tot_[static_cast<size_t>(old_c)] * inv_2m;
            best_c = old_c;
            best_score = old_score;
        }

        for (const auto& cw : nbr_weights) {
            const int cand_c = cw.first;
            if (cand_c == old_c) {
                continue;
            }
            const double score =
                cw.second -
                resolution_ * ki * comm_tot_[static_cast<size_t>(cand_c)] * inv_2m;
            if (score > best_score + 1e-12) {
                best_score = score;
                best_c = cand_c;
            }
        }

        // Prefer staying in old_c unless another community (or singleton if old_score < 0)
        // strictly improves modularity.
        int target_c = old_c;
        if (best_c == -1) {
            if (comm_size_[static_cast<size_t>(old_c)] == 0) {
                // Already effectively isolated; keep old_c id to avoid churn.
                target_c = old_c;
            } else if (old_score < -1e-12) {
                target_c = allocate_community();
            } else {
                target_c = old_c;
            }
        } else if (best_c != old_c && best_score > old_score + 1e-12) {
            target_c = best_c;
        }

        comm_[i] = target_c;
        comm_tot_[static_cast<size_t>(target_c)] += ki;
        ++comm_size_[static_cast<size_t>(target_c)];

        if (target_c != old_c) {
            release_community(old_c);
            for (const auto& kv : adj_[i]) {
                const size_t nb = kv.first;
                if (!in_queue[nb]) {
                    in_queue[nb] = 1;
                    q.push(nb);
                }
            }
        }
    }

    return evaluated;
}

int DynamicLouvain::update_edge(size_t u, size_t v, double delta_weight) {
    if (u >= n_ || v >= n_ || u == v || !std::isfinite(delta_weight) ||
        delta_weight == 0.0) {
        last_frontier_size_ = 0;
        return 0;
    }

    double old_w = 0.0;
    auto it = adj_[u].find(v);
    if (it != adj_[u].end()) {
        old_w = it->second;
    }
    const double new_w = (std::max)(0.0, old_w + delta_weight);
    const double actual_delta = new_w - old_w;
    if (std::abs(actual_delta) <= 0.0) {
        last_frontier_size_ = 0;
        return 0;
    }

    if (new_w <= 0.0) {
        adj_[u].erase(v);
        adj_[v].erase(u);
    } else {
        adj_[u][v] = new_w;
        adj_[v][u] = new_w;
    }

    deg_[u] = (std::max)(0.0, deg_[u] + actual_delta);
    deg_[v] = (std::max)(0.0, deg_[v] + actual_delta);
    comm_tot_[static_cast<size_t>(comm_[u])] =
        (std::max)(0.0, comm_tot_[static_cast<size_t>(comm_[u])] + actual_delta);
    comm_tot_[static_cast<size_t>(comm_[v])] =
        (std::max)(0.0, comm_tot_[static_cast<size_t>(comm_[v])] + actual_delta);
    total_weight_2m_ = (std::max)(0.0, total_weight_2m_ + 2.0 * actual_delta);

    // Seed only the affected edge endpoints and their immediate neighbors.
    std::vector<size_t> seeds;
    seeds.reserve(2 + adj_[u].size() + adj_[v].size());
    seeds.push_back(u);
    seeds.push_back(v);
    for (const auto& kv : adj_[u]) {
        seeds.push_back(kv.first);
    }
    for (const auto& kv : adj_[v]) {
        seeds.push_back(kv.first);
    }

    const size_t max_evals = (std::max)(size_t{64}, n_ * 4);
    const int evals = run_frontier(seeds, max_evals);
    last_frontier_size_ = static_cast<size_t>(evals);
    return evals;
}

const std::vector<int>& DynamicLouvain::communities() const {
    return comm_;
}

double DynamicLouvain::modularity() const {
    if (n_ == 0 || total_weight_2m_ <= kEps) {
        return 0.0;
    }
    std::unordered_map<int, double> sigma_in;
    std::unordered_map<int, double> sigma_tot;
    for (size_t i = 0; i < n_; ++i) {
        const int ci = comm_[i];
        sigma_tot[ci] += deg_[i];
        for (const auto& kv : adj_[i]) {
            if (comm_[kv.first] == ci) {
                sigma_in[ci] += kv.second;
            }
        }
    }
    double q = 0.0;
    const double inv_2m = 1.0 / total_weight_2m_;
    for (const auto& kv : sigma_tot) {
        const double in_w = sigma_in[kv.first];
        const double tot_w = kv.second;
        q += (in_w * inv_2m) - resolution_ * (tot_w * inv_2m) * (tot_w * inv_2m);
    }
    return q;
}

size_t DynamicLouvain::last_frontier_size() const {
    return last_frontier_size_;
}

// ============================================================================
// D-SCORE Directed Spectral Ratio Embedding (arXiv:2008.03820)
// ============================================================================

DScoreResult compute_dscore(
    size_t num_nodes,
    const std::vector<std::tuple<size_t, size_t, double>>& directed_edges,
    int k,
    int max_iters) {
    DScoreResult res;
    if (num_nodes == 0) {
        return res;
    }

    const int eff_k = (std::max)(1, (std::min)(k, static_cast<int>(num_nodes)));
    const int eff_iters = (std::max)(1, max_iters);
    res.k = eff_k;
    res.labels.assign(num_nodes, 0);

    if (eff_k == 1) {
        res.left_ratios.assign(num_nodes, {});
        res.right_ratios.assign(num_nodes, {});
        res.converged = true;
        return res;
    }

    // Aggregate directed weighted edges into adjacency lists.
    std::vector<std::map<size_t, double>> out_map(num_nodes);
    double total_w = 0.0;
    for (const auto& e : directed_edges) {
        const size_t u = std::get<0>(e);
        const size_t v = std::get<1>(e);
        const double w = std::get<2>(e);
        if (u >= num_nodes || v >= num_nodes || !std::isfinite(w) || w <= 0.0) {
            continue;
        }
        out_map[u][v] += w;
        total_w += w;
    }

    if (total_w <= kEps) {
        res.left_ratios.assign(num_nodes, std::vector<double>(static_cast<size_t>(eff_k - 1), 0.0));
        res.right_ratios.assign(num_nodes, std::vector<double>(static_cast<size_t>(eff_k - 1), 0.0));
        res.singular_values.assign(static_cast<size_t>(eff_k), 0.0);
        res.converged = true;
        return res;
    }

    struct AdjEntry {
        size_t to;
        double w;
    };
    std::vector<std::vector<AdjEntry>> out_adj(num_nodes);
    std::vector<std::vector<AdjEntry>> in_adj(num_nodes);
    for (size_t u = 0; u < num_nodes; ++u) {
        out_adj[u].reserve(out_map[u].size());
        for (const auto& kv : out_map[u]) {
            out_adj[u].push_back({kv.first, kv.second});
            in_adj[kv.first].push_back({u, kv.second});
        }
    }

    // Regularization parameter tau for A_tau = A + tau * 1 * 1^T.
    const double n_dbl = static_cast<double>(num_nodes);
    const double tau = 0.05 * total_w / (n_dbl * n_dbl);

    std::vector<std::vector<double>> U;
    std::vector<std::vector<double>> V;
    U.reserve(static_cast<size_t>(eff_k));
    V.reserve(static_cast<size_t>(eff_k));
    res.singular_values.reserve(static_cast<size_t>(eff_k));

    auto apply_deflated_A = [&](const std::vector<double>& x, std::vector<double>& y) {
        double sum_x = 0.0;
        for (double val : x) {
            sum_x += val;
        }
        const double reg_shift = tau * sum_x;
        for (size_t u = 0; u < num_nodes; ++u) {
            double acc = reg_shift;
            for (const auto& e : out_adj[u]) {
                acc += e.w * x[e.to];
            }
            y[u] = acc;
        }
        for (size_t s = 0; s < U.size(); ++s) {
            const double coeff = res.singular_values[s] * vec_dot(V[s], x);
            for (size_t i = 0; i < num_nodes; ++i) {
                y[i] -= coeff * U[s][i];
            }
        }
    };

    auto apply_deflated_AT = [&](const std::vector<double>& y, std::vector<double>& x) {
        double sum_y = 0.0;
        for (double val : y) {
            sum_y += val;
        }
        const double reg_shift = tau * sum_y;
        for (size_t v = 0; v < num_nodes; ++v) {
            double acc = reg_shift;
            for (const auto& e : in_adj[v]) {
                acc += e.w * y[e.to];
            }
            x[v] = acc;
        }
        for (size_t s = 0; s < U.size(); ++s) {
            const double coeff = res.singular_values[s] * vec_dot(U[s], y);
            for (size_t i = 0; i < num_nodes; ++i) {
                x[i] -= coeff * V[s][i];
            }
        }
    };

    bool all_converged = true;
    std::vector<double> u(num_nodes, 0.0);
    std::vector<double> v(num_nodes, 0.0);
    std::vector<double> v_next(num_nodes, 0.0);

    for (int r = 0; r < eff_k; ++r) {
        if (r == 0) {
            std::fill(v.begin(), v.end(), 1.0 / std::sqrt(n_dbl));
        } else {
            uint64_t rng = 0xD1B54A32D192ED03ULL + static_cast<uint64_t>(r) * 0x9E3779B97F4A7C15ULL;
            for (size_t i = 0; i < num_nodes; ++i) {
                const double unit =
                    static_cast<double>(splitmix64(rng) >> 11) * (1.0 / 9007199254740992.0);
                v[i] = unit - 0.5;
            }
            orthogonalize_against(v, V);
            vec_normalize(v);
        }

        double sigma = 0.0;
        double prev_sigma = -1.0;
        bool comp_conv = false;

        for (int it = 0; it < eff_iters; ++it) {
            apply_deflated_A(v, u);
            orthogonalize_against(u, U);
            const double nu = vec_norm2(u);
            if (nu <= kEps) {
                std::fill(u.begin(), u.end(), 0.0);
                sigma = 0.0;
                comp_conv = true;
                break;
            }
            const double inv_nu = 1.0 / nu;
            for (double& val : u) {
                val *= inv_nu;
            }

            apply_deflated_AT(u, v_next);
            orthogonalize_against(v_next, V);
            const double nv = vec_norm2(v_next);
            if (nv <= kEps) {
                std::fill(v_next.begin(), v_next.end(), 0.0);
                sigma = 0.0;
                comp_conv = true;
                break;
            }
            const double inv_nv = 1.0 / nv;
            for (double& val : v_next) {
                val *= inv_nv;
            }

            const double align = std::abs(vec_dot(v, v_next));
            sigma = nv;
            v = v_next;

            if (it >= 2 && (1.0 - align) < 1e-8 &&
                std::abs(sigma - prev_sigma) < 1e-8 * (1.0 + sigma)) {
                comp_conv = true;
                break;
            }
            prev_sigma = sigma;
        }

        if (r == 0) {
            double u_sum = 0.0;
            for (double val : u) {
                u_sum += val;
            }
            if (u_sum < 0.0) {
                for (double& val : u) val = -val;
                for (double& val : v) val = -val;
            }
        }

        all_converged = all_converged && comp_conv;
        U.push_back(u);
        V.push_back(v);
        res.singular_values.push_back(sigma);
    }

    res.converged = all_converged;

    // Ratio normalization clamped symmetrically to [-T, T].
    const size_t ratio_dim = static_cast<size_t>(eff_k - 1);
    const double clamp_t = (std::max)(3.0, std::log((std::max)(n_dbl, 3.0)));
    const double ratio_eps = 1e-9;

    res.left_ratios.assign(num_nodes, std::vector<double>(ratio_dim, 0.0));
    res.right_ratios.assign(num_nodes, std::vector<double>(ratio_dim, 0.0));
    std::vector<std::vector<double>> features(num_nodes, std::vector<double>(2 * ratio_dim, 0.0));

    for (size_t i = 0; i < num_nodes; ++i) {
        const double u0 = U[0][i];
        const double v0 = V[0][i];
        const double u_denom = (u0 >= 0.0 ? 1.0 : -1.0) * (std::max)(std::abs(u0), ratio_eps);
        const double v_denom = (v0 >= 0.0 ? 1.0 : -1.0) * (std::max)(std::abs(v0), ratio_eps);

        for (size_t j = 0; j < ratio_dim; ++j) {
            const double lr = (std::max)(-clamp_t, (std::min)(clamp_t, U[j + 1][i] / u_denom));
            const double rr = (std::max)(-clamp_t, (std::min)(clamp_t, V[j + 1][i] / v_denom));
            res.left_ratios[i][j] = lr;
            res.right_ratios[i][j] = rr;
            features[i][j] = lr;
            features[i][ratio_dim + j] = rr;
        }
    }

    // Deterministic farthest-first seeding for k-means.
    std::vector<std::vector<double>> centers;
    centers.reserve(static_cast<size_t>(eff_k));

    size_t first_idx = 0;
    double max_norm2 = -1.0;
    for (size_t i = 0; i < num_nodes; ++i) {
        double n2 = 0.0;
        for (double val : features[i]) {
            n2 += val * val;
        }
        if (n2 > max_norm2) {
            max_norm2 = n2;
            first_idx = i;
        }
    }
    centers.push_back(features[first_idx]);

    std::vector<double> min_dists(num_nodes, std::numeric_limits<double>::max());
    for (int c = 1; c < eff_k; ++c) {
        size_t best_idx = 0;
        double best_d = -1.0;
        for (size_t i = 0; i < num_nodes; ++i) {
            const double d = sq_dist(features[i], centers.back());
            if (d < min_dists[i]) {
                min_dists[i] = d;
            }
            if (min_dists[i] > best_d) {
                best_d = min_dists[i];
                best_idx = i;
            }
        }
        centers.push_back(features[best_idx]);
    }

    // Lloyd k-means iterations.
    const size_t feat_dim = 2 * ratio_dim;
    std::vector<int> counts(static_cast<size_t>(eff_k), 0);
    std::vector<std::vector<double>> sums(
        static_cast<size_t>(eff_k), std::vector<double>(feat_dim, 0.0));

    for (int iter = 0; iter < 50; ++iter) {
        bool changed = false;
        for (size_t i = 0; i < num_nodes; ++i) {
            int best_c = 0;
            double best_d = sq_dist(features[i], centers[0]);
            for (int c = 1; c < eff_k; ++c) {
                const double d = sq_dist(features[i], centers[static_cast<size_t>(c)]);
                if (d < best_d) {
                    best_d = d;
                    best_c = c;
                }
            }
            if (res.labels[i] != best_c) {
                res.labels[i] = best_c;
                changed = true;
            }
        }
        if (!changed && iter > 0) {
            break;
        }

        std::fill(counts.begin(), counts.end(), 0);
        for (auto& s : sums) {
            std::fill(s.begin(), s.end(), 0.0);
        }
        for (size_t i = 0; i < num_nodes; ++i) {
            const size_t c = static_cast<size_t>(res.labels[i]);
            ++counts[c];
            for (size_t j = 0; j < feat_dim; ++j) {
                sums[c][j] += features[i][j];
            }
        }
        for (int c = 0; c < eff_k; ++c) {
            const size_t cu = static_cast<size_t>(c);
            if (counts[cu] > 0) {
                const double inv_cnt = 1.0 / static_cast<double>(counts[cu]);
                for (size_t j = 0; j < feat_dim; ++j) {
                    centers[cu][j] = sums[cu][j] * inv_cnt;
                }
            } else {
                // Re-seed empty cluster to point farthest from its assigned center.
                size_t far_i = 0;
                double far_d = -1.0;
                for (size_t i = 0; i < num_nodes; ++i) {
                    const double d =
                        sq_dist(features[i], centers[static_cast<size_t>(res.labels[i])]);
                    if (d > far_d) {
                        far_d = d;
                        far_i = i;
                    }
                }
                centers[cu] = features[far_i];
            }
        }
    }

    return res;
}

// ============================================================================
// 0-D Persistent Homology, Entropy, Betti-0 Curve & Flag Complex (arXiv:2606.31619)
// ============================================================================

double TdaPersistenceInterval::lifetime() const {
    return (death > birth) ? (death - birth) : 0.0;
}

TdaReport compute_persistence_0d(
    size_t num_nodes,
    const std::vector<std::tuple<size_t, size_t, double>>& weighted_edges,
    int num_bins,
    bool invert_weights_as_distance) {
    TdaReport report;
    report.num_nodes = num_nodes;
    const size_t bins = static_cast<size_t>((std::max)(1, num_bins));

    // Deduplicate undirected edges, keeping minimum filtration distance.
    std::map<std::pair<size_t, size_t>, double> edge_dist;
    for (const auto& e : weighted_edges) {
        size_t u = std::get<0>(e);
        size_t v = std::get<1>(e);
        const double raw_w = std::get<2>(e);
        if (u >= num_nodes || v >= num_nodes || u == v || !std::isfinite(raw_w)) {
            continue;
        }
        if (u > v) {
            std::swap(u, v);
        }
        const double dist = invert_weights_as_distance
                                ? (1.0 / (1.0 + (std::max)(0.0, raw_w)))
                                : (std::max)(0.0, raw_w);
        auto key = std::make_pair(u, v);
        auto it = edge_dist.find(key);
        if (it == edge_dist.end() || dist < it->second) {
            edge_dist[key] = dist;
        }
    }

    std::vector<WeightedEdge> edges;
    edges.reserve(edge_dist.size());
    for (const auto& kv : edge_dist) {
        edges.push_back({kv.first.first, kv.first.second, kv.second});
    }
    std::sort(edges.begin(), edges.end(), [](const WeightedEdge& a, const WeightedEdge& b) {
        if (a.w != b.w) return a.w < b.w;
        if (a.u != b.u) return a.u < b.u;
        return a.v < b.v;
    });

    report.num_edges = edges.size();

    if (num_nodes == 0) {
        report.filtration_thresholds.assign(bins, 0.0);
        report.betti0_curve.assign(bins, 0);
        report.note =
            "flag-complex approximation: beta1 >= max(0, beta0 - chi) is a lower bound on "
            "the 2-skeleton (tetrahedra/3-cliques not subtracted); research indicator only";
        return report;
    }

    // Kruskal union-find 0-D persistence filtration.
    UnionFind uf(num_nodes);
    size_t components = num_nodes;
    std::vector<double> finite_deaths;
    finite_deaths.reserve(num_nodes > 0 ? num_nodes - 1 : 0);
    report.h0_intervals.reserve(num_nodes);

    for (const auto& e : edges) {
        if (uf.unite(e.u, e.v)) {
            --components;
            report.h0_intervals.push_back({0.0, e.w});
            finite_deaths.push_back(e.w);
        }
    }

    const double max_d = edges.empty() ? 0.0 : edges.back().w;
    for (size_t c = 0; c < components; ++c) {
        report.h0_intervals.push_back({0.0, max_d});
    }
    report.beta0_final = static_cast<int>(components);

    // Shannon persistence entropy E_p = -sum(p_i * ln(p_i)) over finite lifetimes.
    double total_life = 0.0;
    for (double d : finite_deaths) {
        if (d > 0.0) {
            total_life += d;
        }
    }
    if (total_life > 0.0) {
        double entropy = 0.0;
        const double inv_total = 1.0 / total_life;
        for (double d : finite_deaths) {
            if (d > 0.0) {
                const double p = d * inv_total;
                entropy -= p * std::log(p);
            }
        }
        report.persistence_entropy = (entropy > 0.0) ? entropy : 0.0;
    }

    // Betti-0 curve across num_bins evenly spaced filtration thresholds [0, max_d].
    report.filtration_thresholds.resize(bins, 0.0);
    report.betti0_curve.resize(bins, static_cast<int>(num_nodes));
    size_t merge_idx = 0;
    for (size_t b = 0; b < bins; ++b) {
        const double t = (bins == 1)
                             ? max_d
                             : (max_d * static_cast<double>(b) / static_cast<double>(bins - 1));
        report.filtration_thresholds[b] = t;
        while (merge_idx < finite_deaths.size() && finite_deaths[merge_idx] <= t) {
            ++merge_idx;
        }
        report.betti0_curve[b] = static_cast<int>(num_nodes - merge_idx);
    }

    // Exact triangle counting with degree-ordered orientation and safety work cap.
    std::vector<size_t> deg(num_nodes, 0);
    for (const auto& e : edges) {
        ++deg[e.u];
        ++deg[e.v];
    }
    std::vector<std::vector<size_t>> oriented(num_nodes);
    for (const auto& e : edges) {
        const bool u_before_v = (deg[e.u] < deg[e.v]) || (deg[e.u] == deg[e.v] && e.u < e.v);
        if (u_before_v) {
            oriented[e.u].push_back(e.v);
        } else {
            oriented[e.v].push_back(e.u);
        }
    }
    for (auto& nbrs : oriented) {
        std::sort(nbrs.begin(), nbrs.end());
    }

    constexpr size_t kMaxTriangleChecks = 50000000ULL;
    size_t checks = 0;
    size_t triangles = 0;
    bool triangles_capped = false;
    std::vector<unsigned char> mark(num_nodes, 0);

    for (size_t u = 0; u < num_nodes && !triangles_capped; ++u) {
        for (size_t v : oriented[u]) {
            mark[v] = 1;
        }
        for (size_t v : oriented[u]) {
            for (size_t w : oriented[v]) {
                if (++checks > kMaxTriangleChecks) {
                    triangles_capped = true;
                    break;
                }
                if (mark[w]) {
                    ++triangles;
                }
            }
            if (triangles_capped) {
                break;
            }
        }
        for (size_t v : oriented[u]) {
            mark[v] = 0;
        }
    }

    report.triangle_count = triangles;
    report.euler_characteristic =
        static_cast<int>(report.num_nodes) - static_cast<int>(report.num_edges) +
        static_cast<int>(report.triangle_count);
    report.beta1_flag_lower_bound =
        (std::max)(0, report.beta0_final - report.euler_characteristic);

    report.note =
        "flag-complex approximation: chi = V - E + T, beta1 >= max(0, beta0 - chi) is a "
        "lower bound on the 2-skeleton (3-cliques/tetrahedra not subtracted); "
        "persistence entropy computed over finite H0 lifetimes; research indicator only";
    if (triangles_capped) {
        report.note += "; triangle_count capped at safety limit";
    }

    return report;
}

} // namespace core
} // namespace whitedns
