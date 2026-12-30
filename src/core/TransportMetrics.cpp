#include "whitedns/core/TransportMetrics.h"

#include <algorithm>
#include <array>
#include <cmath>
#include <limits>

namespace whitedns::core {

namespace {

constexpr double kTwoPi = 6.283185307179586476925286766559;
constexpr double kInv2Pow53 = 1.0 / 9007199254740992.0; // 1 / 2^53

// Portable deterministic PRNG (zero reliance on platform STL distribution quirks).
class SplitMix64 {
public:
    explicit SplitMix64(uint64_t seed) : state_(seed) {}

    uint64_t next_u64() {
        uint64_t z = (state_ += 0x9e3779b97f4a7c15ULL);
        z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
        z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
        return z ^ (z >> 31);
    }

    // Uniform in (0, 1) strictly away from 0 for safe log(u1).
    double next_open01() {
        const uint64_t r = next_u64() >> 11; // 53 bits
        return (static_cast<double>(r) + 0.5) * kInv2Pow53;
    }

    // Uniform in [0, 1).
    double next_half_open01() {
        const uint64_t r = next_u64() >> 11; // 53 bits
        return static_cast<double>(r) * kInv2Pow53;
    }

private:
    uint64_t state_;
};

// Box-Muller unit-sphere sampler onto S^{dim - 1}.
std::vector<double> sample_unit_vector(size_t dim, SplitMix64& rng) {
    std::vector<double> v(dim, 0.0);
    double norm_sq = 0.0;
    size_t k = 0;
    while (k < dim) {
        const double u1 = rng.next_open01();
        const double u2 = rng.next_half_open01();
        const double rad = std::sqrt(-2.0 * std::log(u1));
        const double angle = kTwoPi * u2;
        const double z0 = rad * std::cos(angle);
        v[k] = z0;
        norm_sq += z0 * z0;
        ++k;
        if (k < dim) {
            const double z1 = rad * std::sin(angle);
            v[k] = z1;
            norm_sq += z1 * z1;
            ++k;
        }
    }

    if (norm_sq <= 0.0 || !std::isfinite(norm_sq)) {
        v.assign(dim, 0.0);
        v[0] = 1.0;
        return v;
    }

    const double inv_norm = 1.0 / std::sqrt(norm_sq);
    for (double& x : v) {
        x *= inv_norm;
    }
    return v;
}

// Compares quantile endpoints (ia / n) vs (jb / m) exactly without __uint128_t
// whenever n * m fits in uint64_t; falls back to double otherwise.
int compare_quantile_step(size_t ia, size_t n, size_t jb, size_t m) {
    const uint64_t un = static_cast<uint64_t>(n);
    const uint64_t um = static_cast<uint64_t>(m);
    const uint64_t uia = static_cast<uint64_t>(ia);
    const uint64_t ujb = static_cast<uint64_t>(jb);
    if (um == 0 || un <= (std::numeric_limits<uint64_t>::max)() / um) {
        const uint64_t lhs = uia * um;
        const uint64_t rhs = ujb * un;
        if (lhs < rhs) return -1;
        if (lhs > rhs) return 1;
        return 0;
    }
    const double lhs = static_cast<double>(uia) / static_cast<double>(un);
    const double rhs = static_cast<double>(ujb) / static_cast<double>(um);
    if (lhs < rhs) return -1;
    if (lhs > rhs) return 1;
    return 0;
}

// Exact 1D W_p^p (p in {1, 2}) on already-sorted non-empty vectors.
double exact_quantile_wp_pow(const std::vector<double>& a_sorted,
                             const std::vector<double>& b_sorted,
                             bool squared) {
    const size_t n = a_sorted.size();
    const size_t m = b_sorted.size();
    if (n == 0 || m == 0) return 0.0;

    if (n == m) {
        double acc = 0.0;
        for (size_t i = 0; i < n; ++i) {
            const double diff = a_sorted[i] - b_sorted[i];
            acc += squared ? (diff * diff) : std::abs(diff);
        }
        return acc / static_cast<double>(n);
    }

    const double inv_n = 1.0 / static_cast<double>(n);
    const double inv_m = 1.0 / static_cast<double>(m);
    size_t i = 0;
    size_t j = 0;
    double u = 0.0;
    double acc = 0.0;

    while (i < n && j < m) {
        const int cmp = compare_quantile_step(i + 1, n, j + 1, m);
        double next_u = 1.0;
        if (cmp < 0) {
            next_u = static_cast<double>(i + 1) * inv_n;
        } else if (cmp > 0) {
            next_u = static_cast<double>(j + 1) * inv_m;
        } else {
            next_u = (i + 1 == n && j + 1 == m) ? 1.0 : static_cast<double>(i + 1) * inv_n;
        }

        const double du = next_u - u;
        if (du > 0.0) {
            const double diff = a_sorted[i] - b_sorted[j];
            acc += (squared ? (diff * diff) : std::abs(diff)) * du;
        }
        u = next_u;

        if (cmp <= 0) ++i;
        if (cmp >= 0) ++j;
    }

    return (std::max)(0.0, acc);
}

int alnum_index(char c) {
    if (c >= 'A' && c <= 'Z') {
        c = static_cast<char>(c - 'A' + 'a');
    }
    if (c >= 'a' && c <= 'z') {
        return static_cast<int>(c - 'a');
    }
    if (c >= '0' && c <= '9') {
        return 26 + static_cast<int>(c - '0');
    }
    return -1;
}

std::array<double, 36> build_zipf_alnum_prior() {
    // Standard English letter rank order followed by digits 0-9.
    static constexpr const char kOrder[37] = "etaoinshrdlcumwfgypbvkjxqz0123456789";
    std::array<double, 36> prior{};
    double sum = 0.0;
    for (size_t rank = 0; rank < 36; ++rank) {
        const int idx = alnum_index(kOrder[rank]);
        if (idx >= 0) {
            const double w = 1.0 / static_cast<double>(rank + 1);
            prior[static_cast<size_t>(idx)] = w;
            sum += w;
        }
    }
    for (double& q : prior) {
        q /= sum;
    }
    return prior;
}

double log_sum_exp(const std::vector<double>& vals, size_t count) {
    if (count == 0) {
        return -std::numeric_limits<double>::infinity();
    }
    double m = vals[0];
    for (size_t i = 1; i < count; ++i) {
        if (vals[i] > m) m = vals[i];
    }
    if (!std::isfinite(m)) {
        return m;
    }
    double sum = 0.0;
    for (size_t i = 0; i < count; ++i) {
        sum += std::exp(vals[i] - m);
    }
    return m + std::log(sum);
}

} // namespace

// ---------------------------------------------------------------------------
// 1. Exact 1D 2-Wasserstein Distance
// ---------------------------------------------------------------------------
double TransportMetrics::wasserstein_2_1d(const std::vector<double>& a,
                                          const std::vector<double>& b) {
    if (a.empty() || b.empty()) {
        return 0.0;
    }
    std::vector<double> sa = a;
    std::vector<double> sb = b;
    std::sort(sa.begin(), sa.end());
    std::sort(sb.begin(), sb.end());
    return std::sqrt(exact_quantile_wp_pow(sa, sb, true));
}

// ---------------------------------------------------------------------------
// 2. Log-Domain Stabilized Sinkhorn-Knopp Entropic OT (arXiv:1803.00567)
// ---------------------------------------------------------------------------
SinkhornResult TransportMetrics::sinkhorn_ot(
    const std::vector<double>& p,
    const std::vector<double>& q,
    const std::vector<std::vector<double>>& cost_matrix,
    double reg_eps,
    size_t max_iters,
    double tol) {
    SinkhornResult res;
    const size_t n = p.size();
    const size_t m = q.size();
    if (n == 0 || m == 0 || cost_matrix.size() != n) {
        return res;
    }
    if (reg_eps <= 0.0 || !std::isfinite(reg_eps) || max_iters == 0 ||
        tol < 0.0 || !std::isfinite(tol)) {
        return res;
    }

    double sum_p = 0.0;
    for (double x : p) {
        if (x < 0.0 || !std::isfinite(x)) return res;
        sum_p += x;
    }
    double sum_q = 0.0;
    for (double y : q) {
        if (y < 0.0 || !std::isfinite(y)) return res;
        sum_q += y;
    }
    if (sum_p <= 0.0 || sum_q <= 0.0) {
        return res;
    }

    for (size_t i = 0; i < n; ++i) {
        if (cost_matrix[i].size() != m) return res;
        for (size_t j = 0; j < m; ++j) {
            if (!std::isfinite(cost_matrix[i][j])) return res;
        }
    }

    const double neg_inf = -std::numeric_limits<double>::infinity();
    std::vector<double> pn(n, 0.0);
    std::vector<double> qn(m, 0.0);
    std::vector<double> log_p(n, neg_inf);
    std::vector<double> log_q(m, neg_inf);
    for (size_t i = 0; i < n; ++i) {
        pn[i] = p[i] / sum_p;
        if (pn[i] > 0.0) {
            log_p[i] = std::log(pn[i]);
        }
    }
    for (size_t j = 0; j < m; ++j) {
        qn[j] = q[j] / sum_q;
        if (qn[j] > 0.0) {
            log_q[j] = std::log(qn[j]);
        }
    }

    const double inv_eps = 1.0 / reg_eps;
    std::vector<double> f(n, 0.0);
    std::vector<double> g(m, 0.0);
    std::vector<double> buf((std::max)(n, m), 0.0);
    std::vector<double> row_sum(n, 0.0);
    std::vector<double> col_sum(m, 0.0);
    res.plan.assign(n, std::vector<double>(m, 0.0));

    for (size_t iter = 1; iter <= max_iters; ++iter) {
        // Dual row update: f_i = eps * log(p_i) - eps * logsumexp_j((g_j - C_ij) / eps)
        for (size_t i = 0; i < n; ++i) {
            if (pn[i] == 0.0) {
                f[i] = neg_inf;
                continue;
            }
            size_t cnt = 0;
            for (size_t j = 0; j < m; ++j) {
                if (qn[j] == 0.0) continue;
                buf[cnt++] = (g[j] - cost_matrix[i][j]) * inv_eps;
            }
            f[i] = reg_eps * (log_p[i] - log_sum_exp(buf, cnt));
        }

        // Dual column update: g_j = eps * log(q_j) - eps * logsumexp_i((f_i - C_ij) / eps)
        for (size_t j = 0; j < m; ++j) {
            if (qn[j] == 0.0) {
                g[j] = neg_inf;
                continue;
            }
            size_t cnt = 0;
            for (size_t i = 0; i < n; ++i) {
                if (pn[i] == 0.0) continue;
                buf[cnt++] = (f[i] - cost_matrix[i][j]) * inv_eps;
            }
            g[j] = reg_eps * (log_q[j] - log_sum_exp(buf, cnt));
        }

        std::fill(row_sum.begin(), row_sum.end(), 0.0);
        std::fill(col_sum.begin(), col_sum.end(), 0.0);

        for (size_t i = 0; i < n; ++i) {
            if (pn[i] == 0.0) continue;
            for (size_t j = 0; j < m; ++j) {
                if (qn[j] == 0.0) continue;
                const double log_gamma = (f[i] + g[j] - cost_matrix[i][j]) * inv_eps;
                const double val = (log_gamma < -745.0) ? 0.0 : std::exp(log_gamma);
                res.plan[i][j] = val;
                row_sum[i] += val;
                col_sum[j] += val;
            }
        }

        double err = 0.0;
        for (size_t i = 0; i < n; ++i) {
            err += std::abs(row_sum[i] - pn[i]);
        }
        for (size_t j = 0; j < m; ++j) {
            err += std::abs(col_sum[j] - qn[j]);
        }

        res.iterations = iter;
        if (std::isfinite(err) && err <= tol) {
            res.converged = true;
            break;
        }
    }

    double cost = 0.0;
    for (size_t i = 0; i < n; ++i) {
        for (size_t j = 0; j < m; ++j) {
            cost += res.plan[i][j] * cost_matrix[i][j];
        }
    }
    res.cost = cost;
    return res;
}

// ---------------------------------------------------------------------------
// 3. Deterministic Seeded Sliced-Wasserstein-1 Distance (arXiv:2410.21712)
// ---------------------------------------------------------------------------
double TransportMetrics::sliced_wasserstein_1d(
    const std::vector<std::vector<double>>& points_a,
    const std::vector<std::vector<double>>& points_b,
    size_t num_projections,
    uint64_t seed) {
    if (points_a.empty() || points_b.empty() || num_projections == 0) {
        return 0.0;
    }

    const size_t dim = points_a[0].size();
    if (dim == 0) {
        return 0.0;
    }
    for (const auto& pt : points_a) {
        if (pt.size() != dim) return 0.0;
    }
    for (const auto& pt : points_b) {
        if (pt.size() != dim) return 0.0;
    }

    std::vector<double> proj_a(points_a.size(), 0.0);
    std::vector<double> proj_b(points_b.size(), 0.0);

    // In 1D, both unit vectors {-1, +1} yield the exact same W_1 distance.
    if (dim == 1) {
        for (size_t i = 0; i < points_a.size(); ++i) {
            proj_a[i] = points_a[i][0];
        }
        for (size_t j = 0; j < points_b.size(); ++j) {
            proj_b[j] = points_b[j][0];
        }
        std::sort(proj_a.begin(), proj_a.end());
        std::sort(proj_b.begin(), proj_b.end());
        return exact_quantile_wp_pow(proj_a, proj_b, false);
    }

    SplitMix64 rng(seed);
    double total = 0.0;

    for (size_t l = 0; l < num_projections; ++l) {
        const std::vector<double> theta = sample_unit_vector(dim, rng);

        for (size_t i = 0; i < points_a.size(); ++i) {
            double dot = 0.0;
            const auto& pt = points_a[i];
            for (size_t d = 0; d < dim; ++d) {
                dot += pt[d] * theta[d];
            }
            proj_a[i] = dot;
        }
        for (size_t j = 0; j < points_b.size(); ++j) {
            double dot = 0.0;
            const auto& pt = points_b[j];
            for (size_t d = 0; d < dim; ++d) {
                dot += pt[d] * theta[d];
            }
            proj_b[j] = dot;
        }

        std::sort(proj_a.begin(), proj_a.end());
        std::sort(proj_b.begin(), proj_b.end());
        total += exact_quantile_wp_pow(proj_a, proj_b, false);
    }

    return total / static_cast<double>(num_projections);
}

// ---------------------------------------------------------------------------
// 4. AnoShift Temporal Drift Regime & Baseline Staleness (arXiv:2206.15476)
// ---------------------------------------------------------------------------
AnoShiftRegime TransportMetrics::anoshift_regime(double distance_score,
                                                 double near_thresh,
                                                 double far_thresh) {
    if (!std::isfinite(distance_score)) {
        return AnoShiftRegime::FAR;
    }
    const double safe_far = (far_thresh < near_thresh) ? near_thresh : far_thresh;
    if (distance_score >= safe_far) {
        return AnoShiftRegime::FAR;
    }
    if (distance_score >= near_thresh) {
        return AnoShiftRegime::NEAR;
    }
    return AnoShiftRegime::IID;
}

const char* TransportMetrics::anoshift_regime_name(AnoShiftRegime regime) {
    switch (regime) {
        case AnoShiftRegime::IID:
            return "IID";
        case AnoShiftRegime::NEAR:
            return "NEAR";
        case AnoShiftRegime::FAR:
            return "FAR";
    }
    return "FAR";
}

bool TransportMetrics::is_baseline_stale(double baseline_age_sec,
                                         double max_baseline_age_sec,
                                         AnoShiftRegime regime) {
    if (regime == AnoShiftRegime::FAR) {
        return true;
    }
    if (!std::isfinite(baseline_age_sec) || baseline_age_sec < 0.0) {
        return true;
    }
    if (!std::isfinite(max_baseline_age_sec) || max_baseline_age_sec <= 0.0) {
        return baseline_age_sec > 0.0;
    }
    return baseline_age_sec > max_baseline_age_sec;
}

AnoShiftReport TransportMetrics::evaluate_anoshift(double distance_score,
                                                   double near_thresh,
                                                   double far_thresh,
                                                   double baseline_age_sec,
                                                   double max_baseline_age_sec) {
    AnoShiftReport report;
    report.distance_score = distance_score;
    report.baseline_age_sec = baseline_age_sec;
    report.max_baseline_age_sec = max_baseline_age_sec;
    report.regime = anoshift_regime(distance_score, near_thresh, far_thresh);
    report.label = anoshift_regime_name(report.regime);
    report.stale = is_baseline_stale(baseline_age_sec, max_baseline_age_sec, report.regime);

    if (report.regime == AnoShiftRegime::FAR) {
        report.stage = "INCONCLUSIVE";
        report.reason = "far_distribution_shift_rebaseline_required";
    } else if (report.stale) {
        report.stage = "INCONCLUSIVE";
        report.reason = "baseline_age_exceeded_rebaseline_required";
    } else if (report.regime == AnoShiftRegime::NEAR) {
        report.stage = "ANOMALY";
        report.reason = "near_distribution_shift_detected";
    } else {
        report.stage = "OBSERVATION";
        report.reason = "within_iid_baseline";
    }
    return report;
}

// ---------------------------------------------------------------------------
// 5. Zipf Rank-Frequency KL Divergence (arXiv:1004.4358)
// ---------------------------------------------------------------------------
double TransportMetrics::zipf_kl_divergence(const std::string& text) {
    static const std::array<double, 36> kPrior = build_zipf_alnum_prior();
    std::array<size_t, 36> counts{};
    size_t total = 0;

    for (char c : text) {
        const int idx = alnum_index(c);
        if (idx >= 0) {
            counts[static_cast<size_t>(idx)] += 1;
            ++total;
        }
    }

    if (total == 0) {
        return 0.0;
    }

    const double inv_total = 1.0 / static_cast<double>(total);
    double kl = 0.0;
    for (size_t i = 0; i < 36; ++i) {
        if (counts[i] > 0) {
            const double p = static_cast<double>(counts[i]) * inv_total;
            const double q = kPrior[i];
            kl += p * std::log2(p / q);
        }
    }
    return (std::max)(0.0, kl);
}

} // namespace whitedns::core
