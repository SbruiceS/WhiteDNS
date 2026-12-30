#include "whitedns/core/TemporalTda.h"

#include <algorithm>
#include <cmath>
#include <functional>
#include <limits>
#include <numeric>
#include <queue>
#include <utility>

namespace whitedns {
namespace core {

namespace {

constexpr double kEps = 1e-12;
constexpr size_t kMaxExactCandidatePairs = 250000ULL;

struct CanonEdge {
    size_t u = 0;
    size_t v = 0;
    double w = 0.0;
};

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

// Canonicalize, filter invalid entries, and deduplicate undirected edges by min weight.
std::vector<CanonEdge> canonicalize_edges(size_t n_nodes,
                                          const std::vector<TemporalEdge>& raw_edges) {
    std::vector<CanonEdge> edges;
    edges.reserve(raw_edges.size());
    for (const auto& e : raw_edges) {
        if (e.u >= n_nodes || e.v >= n_nodes || e.u == e.v) {
            continue;
        }
        if (!std::isfinite(e.weight) || e.weight < 0.0) {
            continue;
        }
        const size_t a = (std::min)(e.u, e.v);
        const size_t b = (std::max)(e.u, e.v);
        edges.push_back({a, b, e.weight});
    }

    if (edges.empty()) {
        return edges;
    }

    std::sort(edges.begin(), edges.end(), [](const CanonEdge& lhs, const CanonEdge& rhs) {
        if (lhs.u != rhs.u) {
            return lhs.u < rhs.u;
        }
        if (lhs.v != rhs.v) {
            return lhs.v < rhs.v;
        }
        return lhs.w < rhs.w;
    });

    size_t write = 0;
    for (size_t i = 0; i < edges.size(); ++i) {
        if (write == 0 || edges[i].u != edges[write - 1].u ||
            edges[i].v != edges[write - 1].v) {
            edges[write++] = edges[i];
        }
    }
    edges.resize(write);
    return edges;
}

double linf_dist(const PersBar& a, const PersBar& b) {
    return (std::max)(std::abs(a.birth - b.birth), std::abs(a.death - b.death));
}

double diag_dist(const PersBar& p) {
    return 0.5 * (p.death - p.birth);
}

// Greedy two-pointer exact feasibility check for 1D equal-birth barcodes:
// returns true iff every mandatory point in `req` (with diag_dist > eps)
// can be matched to a distinct point in `pool` within distance <= eps.
// Both `req` and `pool` must be sorted ascending by death.
bool can_cover_mandatory_1d(const std::vector<double>& req,
                            const std::vector<double>& pool,
                            double birth_ref,
                            double eps) {
    const double tol = 1e-12 * (1.0 + eps);
    size_t j = 0;
    const size_t m = pool.size();
    for (double r : req) {
        if (0.5 * (r - birth_ref) <= eps + tol) {
            continue;
        }
        while (j < m && pool[j] < r - eps - tol) {
            ++j;
        }
        if (j == m || pool[j] > r + eps + tol) {
            return false;
        }
        ++j;
    }
    return true;
}

// Exact Hopcroft-Karp bipartite matching check:
// returns true iff every vertex in `mandatory` can be matched to a distinct
// vertex in `other` under L_inf distance <= eps.
bool can_cover_mandatory_2d(const std::vector<PersBar>& mandatory,
                            const std::vector<PersBar>& other,
                            double eps) {
    const size_t n = mandatory.size();
    const size_t m = other.size();
    if (n == 0) {
        return true;
    }
    if (n > m) {
        return false;
    }

    const double tol = 1e-12 * (1.0 + eps);
    std::vector<std::vector<size_t>> adj(n);
    for (size_t u = 0; u < n; ++u) {
        for (size_t v = 0; v < m; ++v) {
            if (linf_dist(mandatory[u], other[v]) <= eps + tol) {
                adj[u].push_back(v);
            }
        }
        if (adj[u].empty()) {
            return false;
        }
    }

    constexpr size_t kUnmatched = (std::numeric_limits<size_t>::max)();
    constexpr int kInfDist = (std::numeric_limits<int>::max)();
    std::vector<size_t> match_u(n, kUnmatched);
    std::vector<size_t> match_v(m, kUnmatched);
    std::vector<int> dist(n, kInfDist);

    auto bfs = [&]() -> bool {
        std::queue<size_t> q;
        bool found = false;
        for (size_t u = 0; u < n; ++u) {
            if (match_u[u] == kUnmatched) {
                dist[u] = 0;
                q.push(u);
            } else {
                dist[u] = kInfDist;
            }
        }
        while (!q.empty()) {
            const size_t u = q.front();
            q.pop();
            for (size_t v : adj[u]) {
                const size_t next_u = match_v[v];
                if (next_u == kUnmatched) {
                    found = true;
                } else if (dist[next_u] == kInfDist) {
                    dist[next_u] = dist[u] + 1;
                    q.push(next_u);
                }
            }
        }
        return found;
    };

    std::function<bool(size_t)> dfs = [&](size_t u) -> bool {
        for (size_t v : adj[u]) {
            const size_t next_u = match_v[v];
            if (next_u == kUnmatched || (dist[next_u] == dist[u] + 1 && dfs(next_u))) {
                match_u[u] = v;
                match_v[v] = u;
                return true;
            }
        }
        dist[u] = kInfDist;
        return false;
    };

    size_t matched = 0;
    while (bfs()) {
        for (size_t u = 0; u < n; ++u) {
            if (match_u[u] == kUnmatched && dfs(u)) {
                ++matched;
            }
        }
    }
    return matched == n;
}

double compute_median(std::vector<double> values) {
    if (values.empty()) {
        return 0.0;
    }
    const size_t n = values.size();
    const size_t mid = n / 2;
    std::nth_element(values.begin(), values.begin() + static_cast<std::ptrdiff_t>(mid),
                     values.end());
    const double hi = values[mid];
    if (n % 2 == 1) {
        return hi;
    }
    std::nth_element(values.begin(), values.begin() + static_cast<std::ptrdiff_t>(mid - 1),
                     values.begin() + static_cast<std::ptrdiff_t>(mid));
    return 0.5 * (values[mid - 1] + hi);
}

void diff_sorted_edges(const std::vector<CanonEdge>& prev,
                       const std::vector<CanonEdge>& curr,
                       size_t& insertions,
                       size_t& deletions) {
    insertions = 0;
    deletions = 0;
    size_t i = 0;
    size_t j = 0;
    while (i < prev.size() && j < curr.size()) {
        if (prev[i].u == curr[j].u && prev[i].v == curr[j].v) {
            ++i;
            ++j;
        } else if (prev[i].u < curr[j].u ||
                   (prev[i].u == curr[j].u && prev[i].v < curr[j].v)) {
            ++deletions;
            ++i;
        } else {
            ++insertions;
            ++j;
        }
    }
    deletions += prev.size() - i;
    insertions += curr.size() - j;
}

} // namespace

bool PersBar::is_essential() const {
    return std::isinf(death) && death > 0.0;
}

double PersBar::lifetime() const {
    if (is_essential()) {
        return std::numeric_limits<double>::infinity();
    }
    if (!std::isfinite(birth) || !std::isfinite(death) || death <= birth) {
        return 0.0;
    }
    return death - birth;
}

std::vector<PersBar> GraphPersistenceBarcode::all_bars() const {
    std::vector<PersBar> out;
    out.reserve(h0_bars.size() + h1_bars.size());
    out.insert(out.end(), h0_bars.begin(), h0_bars.end());
    out.insert(out.end(), h1_bars.begin(), h1_bars.end());
    return out;
}

GraphPersistenceBarcode compute_graph_persistence(
    size_t n_nodes,
    const std::vector<TemporalEdge>& weighted_edges) {
    GraphPersistenceBarcode barcode;
    barcode.n_nodes = n_nodes;
    if (n_nodes == 0) {
        return barcode;
    }

    auto edges = canonicalize_edges(n_nodes, weighted_edges);
    std::sort(edges.begin(), edges.end(), [](const CanonEdge& a, const CanonEdge& b) {
        if (a.w != b.w) {
            return a.w < b.w;
        }
        if (a.u != b.u) {
            return a.u < b.u;
        }
        return a.v < b.v;
    });
    barcode.n_edges = edges.size();

    UnionFind uf(n_nodes);
    size_t components = n_nodes;
    barcode.h0_bars.reserve(n_nodes);

    const double pos_inf = std::numeric_limits<double>::infinity();
    for (const auto& e : edges) {
        if (uf.unite(e.u, e.v)) {
            --components;
            barcode.h0_bars.push_back({0, 0.0, e.w});
        } else {
            // Edge connects already-connected vertices: births an H1 cycle.
            barcode.h1_bars.push_back({1, e.w, pos_inf});
        }
    }

    for (size_t c = 0; c < components; ++c) {
        barcode.h0_bars.push_back({0, 0.0, pos_inf});
    }

    barcode.betti0_final = static_cast<int>(components);
    barcode.betti1_final = static_cast<int>(barcode.h1_bars.size());
    return barcode;
}

std::vector<double> persistence_landscape(
    const std::vector<PersBar>& bars,
    const std::vector<double>& eval_grid,
    size_t layer_k) {
    std::vector<double> values(eval_grid.size(), 0.0);
    if (eval_grid.empty() || layer_k == 0) {
        return values;
    }

    std::vector<PersBar> finite_bars;
    finite_bars.reserve(bars.size());
    for (const auto& bar : bars) {
        if (std::isfinite(bar.birth) && std::isfinite(bar.death) && bar.death > bar.birth) {
            finite_bars.push_back(bar);
        }
    }
    if (layer_k > finite_bars.size()) {
        return values;
    }

    const size_t target_idx = layer_k - 1;
    std::vector<double> tents(finite_bars.size(), 0.0);
    for (size_t i = 0; i < eval_grid.size(); ++i) {
        const double t = eval_grid[i];
        if (!std::isfinite(t)) {
            values[i] = 0.0;
            continue;
        }
        size_t nonzero = 0;
        for (const auto& bar : finite_bars) {
            const double h = (std::min)(t - bar.birth, bar.death - t);
            if (h > 0.0) {
                tents[nonzero++] = h;
            }
        }
        if (nonzero >= layer_k) {
            auto begin = tents.begin();
            auto end = begin + static_cast<std::ptrdiff_t>(nonzero);
            auto nth = begin + static_cast<std::ptrdiff_t>(target_idx);
            std::nth_element(begin, nth, end, std::greater<double>());
            values[i] = *nth;
        } else {
            values[i] = 0.0;
        }
    }

    return values;
}

double bottleneck_distance_1d(
    const std::vector<PersBar>& bars_a,
    const std::vector<PersBar>& bars_b) {
    std::vector<PersBar> fin_a;
    std::vector<PersBar> fin_b;
    std::vector<double> ess_a;
    std::vector<double> ess_b;
    fin_a.reserve(bars_a.size());
    fin_b.reserve(bars_b.size());

    auto partition_bars = [](const std::vector<PersBar>& src,
                             std::vector<PersBar>& fin,
                             std::vector<double>& ess) {
        for (const auto& bar : src) {
            if (!std::isfinite(bar.birth)) {
                continue;
            }
            if (bar.is_essential()) {
                ess.push_back(bar.birth);
            } else if (std::isfinite(bar.death) && bar.death > bar.birth) {
                fin.push_back(bar);
            }
        }
    };

    partition_bars(bars_a, fin_a, ess_a);
    partition_bars(bars_b, fin_b, ess_b);

    if (ess_a.size() != ess_b.size()) {
        return std::numeric_limits<double>::infinity();
    }

    double best_ess = 0.0;
    if (!ess_a.empty()) {
        std::sort(ess_a.begin(), ess_a.end());
        std::sort(ess_b.begin(), ess_b.end());
        for (size_t i = 0; i < ess_a.size(); ++i) {
            best_ess = (std::max)(best_ess, std::abs(ess_a[i] - ess_b[i]));
        }
    }

    if (fin_a.empty() && fin_b.empty()) {
        return best_ess;
    }

    double max_diag = 0.0;
    for (const auto& p : fin_a) {
        max_diag = (std::max)(max_diag, diag_dist(p));
    }
    for (const auto& p : fin_b) {
        max_diag = (std::max)(max_diag, diag_dist(p));
    }
    if (fin_a.empty() || fin_b.empty()) {
        return (std::max)(best_ess, max_diag);
    }

    // Check if all finite bars share a common birth (exact 1D barcode case).
    const double birth_ref = fin_a.front().birth;
    bool equal_birth = true;
    for (const auto& p : fin_a) {
        if (std::abs(p.birth - birth_ref) > kEps) {
            equal_birth = false;
            break;
        }
    }
    if (equal_birth) {
        for (const auto& p : fin_b) {
            if (std::abs(p.birth - birth_ref) > kEps) {
                equal_birth = false;
                break;
            }
        }
    }

    double fin_dist = 0.0;
    const size_t n = fin_a.size();
    const size_t m = fin_b.size();
    const bool enumerate_candidates = (n == 0 || m <= kMaxExactCandidatePairs / n);

    if (equal_birth) {
        std::vector<double> da;
        std::vector<double> db;
        da.reserve(n);
        db.reserve(m);
        for (const auto& p : fin_a) {
            da.push_back(p.death);
        }
        for (const auto& p : fin_b) {
            db.push_back(p.death);
        }
        std::sort(da.begin(), da.end());
        std::sort(db.begin(), db.end());

        auto feasible = [&](double eps) -> bool {
            return can_cover_mandatory_1d(da, db, birth_ref, eps) &&
                   can_cover_mandatory_1d(db, da, birth_ref, eps);
        };

        if (enumerate_candidates) {
            std::vector<double> cands;
            cands.reserve(1 + n + m + n * m);
            cands.push_back(0.0);
            for (double x : da) {
                cands.push_back(0.5 * (x - birth_ref));
            }
            for (double y : db) {
                cands.push_back(0.5 * (y - birth_ref));
            }
            for (double x : da) {
                for (double y : db) {
                    const double d = std::abs(x - y);
                    if (d <= max_diag) {
                        cands.push_back(d);
                    }
                }
            }
            std::sort(cands.begin(), cands.end());
            cands.erase(std::unique(cands.begin(), cands.end(),
                                    [](double a, double b) {
                                        return std::abs(a - b) <= 1e-15 * (1.0 + (std::max)(a, b));
                                    }),
                        cands.end());
            size_t lo = 0;
            size_t hi = cands.size() - 1;
            while (lo < hi) {
                const size_t mid = lo + (hi - lo) / 2;
                if (feasible(cands[mid])) {
                    hi = mid;
                } else {
                    lo = mid + 1;
                }
            }
            fin_dist = cands[lo];
        } else {
            double lo = 0.0;
            double hi = max_diag;
            for (int iter = 0; iter < 64 && (hi - lo) > 1e-12 * (1.0 + hi); ++iter) {
                const double mid = 0.5 * (lo + hi);
                if (feasible(mid)) {
                    hi = mid;
                } else {
                    lo = mid;
                }
            }
            fin_dist = hi;
        }
    } else {
        auto feasible = [&](double eps) -> bool {
            const double tol = 1e-12 * (1.0 + eps);
            std::vector<PersBar> mand_a;
            std::vector<PersBar> mand_b;
            for (const auto& p : fin_a) {
                if (diag_dist(p) > eps + tol) {
                    mand_a.push_back(p);
                }
            }
            for (const auto& p : fin_b) {
                if (diag_dist(p) > eps + tol) {
                    mand_b.push_back(p);
                }
            }
            return can_cover_mandatory_2d(mand_a, fin_b, eps) &&
                   can_cover_mandatory_2d(mand_b, fin_a, eps);
        };

        if (enumerate_candidates) {
            std::vector<double> cands;
            cands.reserve(1 + n + m + n * m);
            cands.push_back(0.0);
            for (const auto& p : fin_a) {
                cands.push_back(diag_dist(p));
            }
            for (const auto& p : fin_b) {
                cands.push_back(diag_dist(p));
            }
            for (const auto& a : fin_a) {
                for (const auto& b : fin_b) {
                    const double d = linf_dist(a, b);
                    if (d <= max_diag) {
                        cands.push_back(d);
                    }
                }
            }
            std::sort(cands.begin(), cands.end());
            cands.erase(std::unique(cands.begin(), cands.end(),
                                    [](double a, double b) {
                                        return std::abs(a - b) <= 1e-15 * (1.0 + (std::max)(a, b));
                                    }),
                        cands.end());
            size_t lo = 0;
            size_t hi = cands.size() - 1;
            while (lo < hi) {
                const size_t mid = lo + (hi - lo) / 2;
                if (feasible(cands[mid])) {
                    hi = mid;
                } else {
                    lo = mid + 1;
                }
            }
            fin_dist = cands[lo];
        } else {
            double lo = 0.0;
            double hi = max_diag;
            for (int iter = 0; iter < 64 && (hi - lo) > 1e-12 * (1.0 + hi); ++iter) {
                const double mid = 0.5 * (lo + hi);
                if (feasible(mid)) {
                    hi = mid;
                } else {
                    lo = mid;
                }
            }
            fin_dist = hi;
        }
    }

    return (std::max)(best_ess, fin_dist);
}

double persistence_entropy(const std::vector<PersBar>& bars) {
    std::vector<double> lifetimes;
    lifetimes.reserve(bars.size());
    double total = 0.0;
    for (const auto& bar : bars) {
        if (std::isfinite(bar.birth) && std::isfinite(bar.death) && bar.death > bar.birth) {
            const double len = bar.death - bar.birth;
            lifetimes.push_back(len);
            total += len;
        }
    }
    if (lifetimes.size() < 2 || total <= 0.0) {
        return 0.0;
    }

    const double inv_total = 1.0 / total;
    double entropy = 0.0;
    for (double len : lifetimes) {
        const double p = len * inv_total;
        if (p > 0.0) {
            entropy -= p * std::log(p);
        }
    }
    return (entropy > 0.0) ? entropy : 0.0;
}

ZigzagWindowSummary zigzag_window_summary(
    const std::vector<GraphSnapshot>& snapshots,
    size_t window_size) {
    ZigzagWindowSummary summary;
    summary.num_snapshots = snapshots.size();
    summary.note =
        "union-bridged sliding-window zigzag summary (U_i = union of snapshots in window); "
        "Betti churn, bridge bottleneck, and spike flags are research/triage indicators only "
        "and never standalone confirmation bypassing G_d && G_r && G_a";

    if (snapshots.empty()) {
        summary.window_size = 0;
        return summary;
    }

    const size_t w = (std::max)(size_t{1}, (std::min)(window_size, snapshots.size()));
    summary.window_size = w;
    const size_t num_windows = snapshots.size() - w + 1;
    summary.num_windows = num_windows;
    summary.windows.reserve(num_windows);

    std::vector<CanonEdge> prev_union;
    std::vector<PersBar> prev_h0_finite;
    int prev_betti0 = 0;
    int prev_betti1 = 0;
    double entropy_sum = 0.0;

    for (size_t i = 0; i < num_windows; ++i) {
        size_t max_nodes = 0;
        std::vector<TemporalEdge> combined;
        for (size_t j = i; j < i + w; ++j) {
            max_nodes = (std::max)(max_nodes, snapshots[j].n_nodes);
            combined.insert(combined.end(), snapshots[j].edges.begin(), snapshots[j].edges.end());
        }

        auto curr_union = canonicalize_edges(max_nodes, combined);
        const auto bc = compute_graph_persistence(max_nodes, combined);

        std::vector<PersBar> curr_h0_finite;
        curr_h0_finite.reserve(bc.h0_bars.size());
        for (const auto& bar : bc.h0_bars) {
            if (!bar.is_essential() && bar.death > bar.birth) {
                curr_h0_finite.push_back(bar);
            }
        }

        ZigzagStepMetrics step;
        step.window_index = i;
        step.start_time = snapshots[i].timestamp;
        step.end_time = snapshots[i + w - 1].timestamp;
        step.n_nodes = max_nodes;
        step.union_edge_count = curr_union.size();
        step.betti0 = bc.betti0_final;
        step.betti1 = bc.betti1_final;
        step.entropy_h0 = persistence_entropy(bc.h0_bars);

        if (i > 0) {
            step.betti0_churn = std::abs(step.betti0 - prev_betti0);
            step.betti1_churn = std::abs(step.betti1 - prev_betti1);
            diff_sorted_edges(prev_union, curr_union, step.edge_insertions, step.edge_deletions);
            step.bridge_bottleneck = bottleneck_distance_1d(prev_h0_finite, curr_h0_finite);
            step.topology_spike_score =
                static_cast<double>(step.betti0_churn + step.betti1_churn) +
                step.bridge_bottleneck;
        }

        summary.max_betti0 = (std::max)(summary.max_betti0, step.betti0);
        summary.max_betti1 = (std::max)(summary.max_betti1, step.betti1);
        summary.total_betti0_churn += step.betti0_churn;
        summary.total_betti1_churn += step.betti1_churn;
        summary.total_edge_insertions += step.edge_insertions;
        summary.total_edge_deletions += step.edge_deletions;
        entropy_sum += step.entropy_h0;
        summary.max_spike_score = (std::max)(summary.max_spike_score, step.topology_spike_score);

        summary.windows.push_back(step);

        prev_union = std::move(curr_union);
        prev_h0_finite = std::move(curr_h0_finite);
        prev_betti0 = step.betti0;
        prev_betti1 = step.betti1;
    }

    summary.mean_entropy_h0 = entropy_sum / static_cast<double>(num_windows);

    // Robust MAD-based spike flagging across transitions (i > 0).
    if (num_windows > 1) {
        std::vector<double> scores;
        scores.reserve(num_windows - 1);
        for (size_t i = 1; i < num_windows; ++i) {
            scores.push_back(summary.windows[i].topology_spike_score);
        }
        const double med = compute_median(scores);
        std::vector<double> abs_devs;
        abs_devs.reserve(scores.size());
        for (double s : scores) {
            abs_devs.push_back(std::abs(s - med));
        }
        const double mad = compute_median(abs_devs);
        const double threshold =
            (num_windows >= 4 && mad > kEps)
                ? (std::max)(1.0, med + 3.5 * 1.4826 * mad)
                : (std::max)(1.0, med + 1.0);

        for (size_t i = 1; i < num_windows; ++i) {
            if (summary.windows[i].topology_spike_score > threshold) {
                summary.windows[i].is_spike = true;
                ++summary.spike_count;
            }
        }
    }

    return summary;
}

} // namespace core
} // namespace whitedns
