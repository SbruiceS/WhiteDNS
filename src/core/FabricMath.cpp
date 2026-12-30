#include "whitedns/core/FabricMath.h"
#include "whitedns/core/DnsMath.h"

#include <algorithm>
#include <cmath>
#include <limits>
#include <sstream>
#include <unordered_set>

namespace whitedns::core {

namespace {

constexpr double kEuler = 2.71828182845904523536;

uint64_t splitmix64(uint64_t x) {
    x += 0x9e3779b97f4a7c15ULL;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

uint64_t fnv1a_64(const std::string& s, uint64_t seed) {
    uint64_t h = 14695981039346656037ULL ^ splitmix64(seed);
    for (unsigned char c : s) {
        h ^= static_cast<uint64_t>(c);
        h *= 1099511628211ULL;
    }
    return splitmix64(h);
}

std::string to_lower_ascii(std::string s) {
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}

bool parse_ipv4_cidr(const std::string& cidr, uint32_t& start_out, uint32_t& end_out) {
    if (cidr.empty()) return false;
    std::string ip_part = cidr;
    int prefix = 32;
    auto slash = cidr.find('/');
    if (slash != std::string::npos) {
        ip_part = cidr.substr(0, slash);
        std::string pref_str = cidr.substr(slash + 1);
        if (pref_str.empty() || pref_str.size() > 2) return false;
        for (char c : pref_str) {
            if (c < '0' || c > '9') return false;
        }
        prefix = std::stoi(pref_str);
        if (prefix < 0 || prefix > 32) return false;
    }

    uint32_t addr = 0;
    size_t pos = 0;
    for (int octet = 0; octet < 4; ++octet) {
        if (pos >= ip_part.size()) return false;
        size_t dot = ip_part.find('.', pos);
        if (octet < 3 && dot == std::string::npos) return false;
        if (octet == 3 && dot != std::string::npos) return false;
        std::string part = (dot == std::string::npos) ? ip_part.substr(pos) : ip_part.substr(pos, dot - pos);
        if (part.empty() || part.size() > 3) return false;
        for (char c : part) {
            if (c < '0' || c > '9') return false;
        }
        int val = std::stoi(part);
        if (val < 0 || val > 255) return false;
        addr = (addr << 8) | static_cast<uint32_t>(val);
        if (dot != std::string::npos) pos = dot + 1;
    }

    uint32_t mask = (prefix == 0) ? 0U : (0xFFFFFFFFU << (32 - prefix));
    start_out = addr & mask;
    end_out = start_out | (~mask);
    return true;
}

bool interval_contains(uint32_t a_lo, uint32_t a_hi, uint32_t b_lo, uint32_t b_hi) {
    return a_lo <= b_lo && a_hi >= b_hi;
}

bool interval_overlaps(uint32_t a_lo, uint32_t a_hi, uint32_t b_lo, uint32_t b_hi) {
    return a_lo <= b_hi && b_lo <= a_hi;
}

bool proto_contains(const std::string& a, const std::string& b) {
    return a == "any" || a.empty() || a == b;
}

bool proto_overlaps(const std::string& a, const std::string& b) {
    return a == "any" || b == "any" || a.empty() || b.empty() || a == b;
}

} // namespace

// ---------------------------------------------------------------------------
// 1. Count-Min Sketch
// ---------------------------------------------------------------------------
CountMinSketch::CountMinSketch(double eps, double delta) {
    double safe_eps = std::clamp(eps, 1e-6, 1.0);
    double safe_delta = std::clamp(delta, 1e-12, 0.999999);
    width_ = std::max<size_t>(1, static_cast<size_t>(std::ceil(kEuler / safe_eps)));
    depth_ = std::max<size_t>(1, static_cast<size_t>(std::ceil(std::log(1.0 / safe_delta))));
    table_.assign(width_ * depth_, 0);
}

CountMinSketch::CountMinSketch(size_t width, size_t depth)
    : width_(std::max<size_t>(1, width)),
      depth_(std::max<size_t>(1, depth)),
      table_(width_ * depth_, 0) {}

size_t CountMinSketch::hash_index(const std::string& key, size_t row) const {
    uint64_t seed = 0x517cc1b727220a95ULL ^ (static_cast<uint64_t>(row) * 0x9e3779b97f4a7c15ULL);
    return static_cast<size_t>(fnv1a_64(key, seed) % static_cast<uint64_t>(width_));
}

void CountMinSketch::update(const std::string& key, uint64_t delta, bool conservative) {
    if (delta == 0) return;
    total_ += delta;
    if (!conservative) {
        for (size_t r = 0; r < depth_; ++r) {
            table_[r * width_ + hash_index(key, r)] += delta;
        }
        return;
    }
    uint64_t cur_min = std::numeric_limits<uint64_t>::max();
    std::vector<size_t> idxs(depth_);
    for (size_t r = 0; r < depth_; ++r) {
        size_t idx = r * width_ + hash_index(key, r);
        idxs[r] = idx;
        cur_min = std::min(cur_min, table_[idx]);
    }
    uint64_t target = cur_min + delta;
    for (size_t idx : idxs) {
        if (table_[idx] < target) table_[idx] = target;
    }
}

uint64_t CountMinSketch::estimate(const std::string& key) const {
    uint64_t est = std::numeric_limits<uint64_t>::max();
    for (size_t r = 0; r < depth_; ++r) {
        est = std::min(est, table_[r * width_ + hash_index(key, r)]);
    }
    return est;
}

bool CountMinSketch::merge(const CountMinSketch& other) {
    if (width_ != other.width_ || depth_ != other.depth_) return false;
    for (size_t i = 0; i < table_.size(); ++i) {
        table_[i] += other.table_[i];
    }
    total_ += other.total_;
    return true;
}

double CountMinSketch::theoretical_eps() const {
    return (width_ > 0) ? (kEuler / static_cast<double>(width_)) : 1.0;
}

double CountMinSketch::error_bound() const {
    return theoretical_eps() * static_cast<double>(total_);
}

// ---------------------------------------------------------------------------
// 2. Wald's SPRT
// ---------------------------------------------------------------------------
SprtDetector::SprtDetector(double alpha, double beta) {
    double a = std::clamp(alpha, 1e-12, 0.49);
    double b = std::clamp(beta, 1e-12, 0.49);
    upper_ = std::log((1.0 - b) / a);
    lower_ = std::log(b / (1.0 - a));
}

void SprtDetector::reset() {
    llr_ = 0.0;
    samples_ = 0;
    state_ = SprtState::Continue;
}

SprtState SprtDetector::evaluate_bounds() {
    if (llr_ >= upper_) state_ = SprtState::AcceptH1;
    else if (llr_ <= lower_) state_ = SprtState::AcceptH0;
    else state_ = SprtState::Continue;
    return state_;
}

SprtState SprtDetector::update_bernoulli(bool event, double p0, double p1) {
    if (state_ != SprtState::Continue) return state_;
    double q0 = std::clamp(p0, 1e-9, 1.0 - 1e-9);
    double q1 = std::clamp(p1, 1e-9, 1.0 - 1e-9);
    llr_ += event ? std::log(q1 / q0) : std::log((1.0 - q1) / (1.0 - q0));
    ++samples_;
    return evaluate_bounds();
}

SprtState SprtDetector::update_gaussian(double x, double mu0, double mu1, double sigma) {
    if (state_ != SprtState::Continue) return state_;
    double var = std::max(sigma * sigma, 1e-12);
    llr_ += ((mu1 - mu0) / var) * (x - 0.5 * (mu0 + mu1));
    ++samples_;
    return evaluate_bounds();
}

// ---------------------------------------------------------------------------
// 3. Hysteresis / Dwell-Time Controller
// ---------------------------------------------------------------------------
HysteresisController::HysteresisController(double trip_high,
                                           double clear_low,
                                           double min_dwell_sec,
                                           double cooldown_sec)
    : trip_high_(trip_high),
      clear_low_(std::min(clear_low, trip_high)),
      min_dwell_sec_(std::max(0.0, min_dwell_sec)),
      cooldown_sec_(std::max(0.0, cooldown_sec)) {}

ControlDecision HysteresisController::step(double score, double now_sec) {
    ControlDecision d;
    d.active = active_;
    d.transitions = transitions_;

    if (!active_) {
        if (has_cleared_ && (now_sec - last_clear_sec_) < cooldown_sec_) {
            d.cooled_down = false;
            d.reason = "cooldown_active";
            return d;
        }
        if (score >= trip_high_) {
            active_ = true;
            last_change_sec_ = now_sec;
            ++transitions_;
            d.active = true;
            d.changed = true;
            d.transitions = transitions_;
            d.reason = "tripped_high";
        } else {
            d.reason = "stay_idle";
        }
    } else {
        if (score <= clear_low_) {
            if ((now_sec - last_change_sec_) >= min_dwell_sec_) {
                active_ = false;
                has_cleared_ = true;
                last_change_sec_ = now_sec;
                last_clear_sec_ = now_sec;
                ++transitions_;
                d.active = false;
                d.changed = true;
                d.transitions = transitions_;
                d.reason = "cleared_low";
            } else {
                d.reason = "dwell_hold";
            }
        } else {
            d.reason = "hysteresis_hold";
        }
    }
    return d;
}

// ---------------------------------------------------------------------------
// 4. Queueing & Policer Math (M/M/1/K + Token Bucket)
// ---------------------------------------------------------------------------
PolicerMetrics analyze_policer(double lambda_pps,
                               double mu_pps,
                               size_t queue_k,
                               double burst_pkts,
                               double window_sec) {
    PolicerMetrics m;
    double lam = std::max(0.0, lambda_pps);
    double mu = std::max(mu_pps, 1e-9);
    double K = static_cast<double>(queue_k);
    m.rho = lam / mu;
    m.bucket_envelope = std::max(0.0, burst_pkts) + lam * std::max(0.0, window_sec);
    m.overloaded = (m.rho >= 1.0);
    m.mm1_wait_sec = (m.rho < 1.0) ? (1.0 / (mu - lam)) : -1.0;

    if (std::abs(m.rho - 1.0) < 1e-9) {
        m.p0 = 1.0 / (K + 1.0);
        m.drop_prob = m.p0;
        m.mean_queue_len = K * 0.5;
    } else if (m.rho < 1.0) {
        double rk = std::pow(m.rho, K + 1.0);
        m.p0 = (1.0 - m.rho) / (1.0 - rk);
        m.drop_prob = m.p0 * std::pow(m.rho, K);
        double num = m.rho * (1.0 - (K + 1.0) * std::pow(m.rho, K) + K * rk);
        double den = (1.0 - m.rho) * (1.0 - rk);
        m.mean_queue_len = (den > 0.0) ? (num / den) : 0.0;
    } else {
        // Rewrite in terms of inv = 1 / rho <= 1 to avoid overflow for large K.
        double inv = 1.0 / m.rho;
        double ik = std::pow(inv, K + 1.0);
        m.drop_prob = (1.0 - inv) / (1.0 - ik);
        m.p0 = m.drop_prob * std::pow(inv, K);
        // L = K - sum_{j=0}^{K} j * P_{K-j}
        double mean_free = 0.0;
        double p_j = m.drop_prob;
        for (size_t j = 0; j <= queue_k; ++j) {
            mean_free += static_cast<double>(j) * p_j;
            p_j *= inv;
        }
        m.mean_queue_len = std::max(0.0, K - mean_free);
    }

    m.effective_pps = lam * (1.0 - m.drop_prob);
    m.mean_sojourn_sec = (m.effective_pps > 1e-12) ? (m.mean_queue_len / m.effective_pps) : 0.0;
    // Target <= 70% utilization (plus burst buffer amortized over window).
    double burst_rate = (window_sec > 0.0) ? (std::max(0.0, burst_pkts) / window_sec) : 0.0;
    m.recommended_pps = std::max(lam / 0.70, lam + 0.25 * burst_rate);
    return m;
}

// ---------------------------------------------------------------------------
// 5. Exact 1D Wasserstein (W_1) Distance
// ---------------------------------------------------------------------------
double wasserstein_1d(std::vector<double> a, std::vector<double> b) {
    if (a.empty() || b.empty()) return 0.0;
    std::sort(a.begin(), a.end());
    std::sort(b.begin(), b.end());

    const double inv_n = 1.0 / static_cast<double>(a.size());
    const double inv_m = 1.0 / static_cast<double>(b.size());
    size_t i = 0, j = 0;
    double cdf_a = 0.0, cdf_b = 0.0;
    double prev_x = std::min(a.front(), b.front());
    double dist = 0.0;

    while (i < a.size() || j < b.size()) {
        double next_x;
        if (i < a.size() && (j >= b.size() || a[i] <= b[j])) {
            next_x = a[i];
            dist += std::abs(cdf_a - cdf_b) * (next_x - prev_x);
            prev_x = next_x;
            while (i < a.size() && a[i] == next_x) {
                cdf_a += inv_n;
                ++i;
            }
        } else {
            next_x = b[j];
            dist += std::abs(cdf_a - cdf_b) * (next_x - prev_x);
            prev_x = next_x;
            while (j < b.size() && b[j] == next_x) {
                cdf_b += inv_m;
                ++j;
            }
        }
    }
    return dist;
}

// ---------------------------------------------------------------------------
// 6. Gao-Rexford Valley-Free BGP Path & MOAS Checker
// ---------------------------------------------------------------------------
BgpPathReport evaluate_bgp_path(const std::vector<uint32_t>& as_path,
                                const std::vector<BgpRel>& relationships,
                                const std::vector<uint32_t>& authorized_origins) {
    BgpPathReport rep;
    if (as_path.empty()) return rep;

    // Prepend ratio + loop check (non-contiguous repeat indicates AS loop).
    std::unordered_set<uint32_t> unique_as;
    std::unordered_set<uint32_t> seen_runs;
    uint32_t prev = 0;
    for (size_t i = 0; i < as_path.size(); ++i) {
        uint32_t asn = as_path[i];
        unique_as.insert(asn);
        if (i == 0 || asn != prev) {
            if (seen_runs.count(asn) > 0) {
                rep.has_loop = true;
            }
            seen_runs.insert(asn);
            prev = asn;
        }
    }
    rep.prepend_ratio = static_cast<double>(as_path.size()) / static_cast<double>(unique_as.size());
    if (rep.has_loop) rep.findings.push_back("as_path_loop");

    // Gao-Rexford valley-free check: once a P2P or P2C edge is traversed,
    // subsequent edges MUST be P2C (never P2P or C2P).
    bool descending_only = false;
    for (BgpRel rel : relationships) {
        if (rel == BgpRel::Unknown) continue;
        if (descending_only && (rel == BgpRel::C2P || rel == BgpRel::P2P)) {
            rep.valley_free = false;
            rep.findings.push_back("valley_free_violation");
            break;
        }
        if (rel == BgpRel::P2P || rel == BgpRel::P2C) {
            descending_only = true;
        }
    }

    uint32_t origin = as_path.back();
    if (!authorized_origins.empty()) {
        bool ok = std::find(authorized_origins.begin(), authorized_origins.end(), origin) != authorized_origins.end();
        rep.origin_authorized = ok;
        if (!ok) {
            rep.moas_conflict = true;
            rep.findings.push_back("unauthorized_origin_as" + std::to_string(origin));
        }
    }

    double risk = 0.0;
    if (!rep.origin_authorized) risk += 0.55;
    if (!rep.valley_free) risk += 0.35;
    if (rep.has_loop) risk += 0.30;
    if (rep.prepend_ratio > 2.0) {
        risk += 0.10;
        rep.findings.push_back("excessive_as_prepending");
    }
    rep.risk_score = std::clamp(risk, 0.0, 1.0);
    return rep;
}

// ---------------------------------------------------------------------------
// 7. Formal IPv4 ACL / cpm-filter Shadowing & Conflict Verifier
// ---------------------------------------------------------------------------
std::vector<AclIssue> verify_acl_rules(const std::vector<AclRule>& rules) {
    struct ParsedRule {
        AclRule raw;
        uint32_t src_lo = 0, src_hi = 0;
        uint32_t dst_lo = 0, dst_hi = 0;
        std::string proto;
        std::string action;
        bool valid = false;
    };

    std::vector<ParsedRule> parsed;
    parsed.reserve(rules.size());
    std::vector<AclIssue> issues;

    for (const auto& r : rules) {
        ParsedRule pr;
        pr.raw = r;
        pr.proto = to_lower_ascii(r.proto.empty() ? "any" : r.proto);
        pr.action = to_lower_ascii(r.action);
        bool ok_s = parse_ipv4_cidr(r.src_cidr, pr.src_lo, pr.src_hi);
        bool ok_d = parse_ipv4_cidr(r.dst_cidr, pr.dst_lo, pr.dst_hi);
        bool ok_p = (r.dst_port_lo <= r.dst_port_hi);
        pr.valid = ok_s && ok_d && ok_p;
        if (!pr.valid) {
            issues.push_back({r.id, r.id, "invalid_cidr", "invalid src/dst CIDR or port range"});
        }
        parsed.push_back(pr);
    }

    for (size_t i = 0; i < parsed.size(); ++i) {
        if (!parsed[i].valid) continue;
        const auto& later = parsed[i];
        for (size_t j = 0; j < i; ++j) {
            if (!parsed[j].valid) continue;
            const auto& earlier = parsed[j];

            bool e_covers_l =
                interval_contains(earlier.src_lo, earlier.src_hi, later.src_lo, later.src_hi) &&
                interval_contains(earlier.dst_lo, earlier.dst_hi, later.dst_lo, later.dst_hi) &&
                proto_contains(earlier.proto, later.proto) &&
                interval_contains(earlier.raw.dst_port_lo, earlier.raw.dst_port_hi,
                                  later.raw.dst_port_lo, later.raw.dst_port_hi);

            if (e_covers_l) {
                if (earlier.action != later.action) {
                    issues.push_back({earlier.raw.id, later.raw.id, "shadowed",
                                      "rule " + std::to_string(later.raw.id) + " is shadowed by opposite-action rule " +
                                          std::to_string(earlier.raw.id)});
                } else {
                    issues.push_back({earlier.raw.id, later.raw.id, "redundant",
                                      "rule " + std::to_string(later.raw.id) + " is already covered by rule " +
                                          std::to_string(earlier.raw.id)});
                }
                continue;
            }

            bool overlap =
                interval_overlaps(earlier.src_lo, earlier.src_hi, later.src_lo, later.src_hi) &&
                interval_overlaps(earlier.dst_lo, earlier.dst_hi, later.dst_lo, later.dst_hi) &&
                proto_overlaps(earlier.proto, later.proto) &&
                interval_overlaps(earlier.raw.dst_port_lo, earlier.raw.dst_port_hi,
                                  later.raw.dst_port_lo, later.raw.dst_port_hi);

            bool l_covers_e =
                interval_contains(later.src_lo, later.src_hi, earlier.src_lo, earlier.src_hi) &&
                interval_contains(later.dst_lo, later.dst_hi, earlier.dst_lo, earlier.dst_hi) &&
                proto_contains(later.proto, earlier.proto) &&
                interval_contains(later.raw.dst_port_lo, later.raw.dst_port_hi,
                                  earlier.raw.dst_port_lo, earlier.raw.dst_port_hi);

            if (overlap && !l_covers_e && earlier.action != later.action) {
                issues.push_back({earlier.raw.id, later.raw.id, "correlated_conflict",
                                  "rules " + std::to_string(earlier.raw.id) + " and " +
                                      std::to_string(later.raw.id) + " partially overlap with opposite actions"});
            }
        }
    }
    return issues;
}

// ---------------------------------------------------------------------------
// 8. Anycast ECMP Balance & Convergence Metrics
// ---------------------------------------------------------------------------
EcmpReport analyze_ecmp_convergence(const std::vector<double>& node_hits,
                                    double pre_rtt_ms,
                                    double post_rtt_ms,
                                    double elapsed_sec,
                                    double decay_kappa,
                                    double slo_sec) {
    EcmpReport r;
    double sum = 0.0;
    for (double v : node_hits) {
        if (v > 0.0) sum += v;
    }
    if (node_hits.size() >= 2 && sum > 0.0) {
        double h = 0.0;
        for (double v : node_hits) {
            if (v > 0.0) {
                double p = v / sum;
                h -= p * std::log2(p);
            }
        }
        r.normalized_entropy = std::clamp(h / std::log2(static_cast<double>(node_hits.size())), 0.0, 1.0);
    } else if (node_hits.size() == 1 && sum > 0.0) {
        r.normalized_entropy = 1.0;
    }

    double k = std::max(decay_kappa, 1e-6);
    r.t95_sec = -std::log(0.05) / k;
    r.rtt_ratio = (pre_rtt_ms > 1e-9) ? (post_rtt_ms / pre_rtt_ms) : 1.0;
    r.balanced = (r.normalized_entropy >= 0.80);
    r.converged_in_slo = (elapsed_sec <= slo_sec && r.t95_sec <= slo_sec);
    return r;
}

// ---------------------------------------------------------------------------
// 9. UCB1 Adaptive Multi-Vantage Probe Scheduler
// ---------------------------------------------------------------------------
UcbProbeScheduler::UcbProbeScheduler(size_t arms, double explore_c)
    : c_(std::max(0.0, explore_c)),
      counts_(arms, 0),
      sums_(arms, 0.0) {}

void UcbProbeScheduler::record_reward(size_t arm, double reward) {
    if (arm >= counts_.size()) return;
    ++counts_[arm];
    sums_[arm] += reward;
    ++total_pulls_;
}

size_t UcbProbeScheduler::pulls(size_t arm) const {
    return (arm < counts_.size()) ? counts_[arm] : 0;
}

double UcbProbeScheduler::mean_reward(size_t arm) const {
    if (arm >= counts_.size() || counts_[arm] == 0) return 0.0;
    return sums_[arm] / static_cast<double>(counts_[arm]);
}

double UcbProbeScheduler::ucb_score(size_t arm) const {
    if (arm >= counts_.size()) return -std::numeric_limits<double>::infinity();
    if (counts_[arm] == 0) return std::numeric_limits<double>::infinity();
    double mean = sums_[arm] / static_cast<double>(counts_[arm]);
    double bonus = c_ * std::sqrt(std::log(static_cast<double>(std::max<size_t>(1, total_pulls_))) /
                                  static_cast<double>(counts_[arm]));
    return mean + bonus;
}

size_t UcbProbeScheduler::select_arm() const {
    size_t best = 0;
    double best_score = -std::numeric_limits<double>::infinity();
    for (size_t i = 0; i < counts_.size(); ++i) {
        double s = ucb_score(i);
        if (s > best_score) {
            best_score = s;
            best = i;
        }
    }
    return best;
}

// ---------------------------------------------------------------------------
// 10. Network Digital Twin Fidelity Score
// ---------------------------------------------------------------------------
TwinFidelityReport digital_twin_fidelity(const std::vector<double>& live_rtts_ms,
                                         const std::vector<double>& twin_rtts_ms,
                                         const std::vector<double>& live_qtype_dist,
                                         const std::vector<double>& twin_qtype_dist,
                                         double response_match_ratio,
                                         double rtt_scale_ms) {
    TwinFidelityReport rep;
    rep.rtt_wasserstein_ms = wasserstein_1d(live_rtts_ms, twin_rtts_ms);
    rep.qtype_jsd = jensen_shannon_divergence(live_qtype_dist, twin_qtype_dist);
    rep.response_match_ratio = std::clamp(response_match_ratio, 0.0, 1.0);

    double scale = std::max(rtt_scale_ms, 1e-6);
    double rtt_sim = std::exp(-rep.rtt_wasserstein_ms / scale);
    double dist_sim = 1.0 - std::clamp(rep.qtype_jsd, 0.0, 1.0);
    rep.fidelity_score = std::clamp(0.45 * rep.response_match_ratio + 0.30 * rtt_sim + 0.25 * dist_sim, 0.0, 1.0);
    if (rep.fidelity_score >= 0.85) rep.verdict = "high";
    else if (rep.fidelity_score >= 0.60) rep.verdict = "moderate";
    else rep.verdict = "low";
    return rep;
}

} // namespace whitedns::core
