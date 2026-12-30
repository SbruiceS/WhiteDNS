#include "whitedns/core/DnsKnowledgeGraph.h"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <iomanip>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

namespace whitedns::core {

namespace {

constexpr double kLn2 = 0.693147180559945309417232121458;
constexpr double kBenignHubAttenuation = 0.1;

double clamp01(double v) {
    return (std::min)(1.0, (std::max)(0.0, v));
}

double clamp_range(double v, double lo, double hi) {
    return (std::min)(hi, (std::max)(lo, v));
}

std::string json_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b";  break;
            case '\f': out += "\\f";  break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            case '\t': out += "\\t";  break;
            default:
                if (c < 0x20) {
                    char buf[7];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned int>(c));
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

uint64_t fnv1a_64(const std::string& s) {
    uint64_t hash = 14695981039346656037ULL;
    for (unsigned char c : s) {
        hash ^= static_cast<uint64_t>(c);
        hash *= 1099511628211ULL;
    }
    return hash;
}

std::string deterministic_uuid(const std::string& seed) {
    const uint64_t h1 = fnv1a_64("wdns1:" + seed);
    const uint64_t h2 = fnv1a_64("wdns2:" + seed);
    const uint32_t p1 = static_cast<uint32_t>(h1 >> 32);
    const uint16_t p2 = static_cast<uint16_t>((h1 >> 16) & 0xFFFFU);
    const uint16_t p3 = static_cast<uint16_t>((h1 & 0x0FFFU) | 0x4000U); // version 4
    const uint16_t p4 = static_cast<uint16_t>(((h2 >> 48) & 0x3FFFU) | 0x8000U); // variant 10
    const uint64_t p5 = h2 & 0x0000FFFFFFFFFFFFULL;

    char buf[40];
    std::snprintf(buf, sizeof(buf), "%08x-%04x-%04x-%04x-%012llx",
                  static_cast<unsigned int>(p1),
                  static_cast<unsigned int>(p2),
                  static_cast<unsigned int>(p3),
                  static_cast<unsigned int>(p4),
                  static_cast<unsigned long long>(p5));
    return std::string(buf);
}

const char* stix_object_type(KgNodeType t) {
    switch (t) {
        case KgNodeType::Domain:
        case KgNodeType::Nameserver:
        case KgNodeType::CnameTarget:
        case KgNodeType::MailExchange:
            return "domain-name";
        case KgNodeType::IPv4:
        case KgNodeType::Subnet24:
            return "ipv4-addr";
        case KgNodeType::IPv6:
            return "ipv6-addr";
        case KgNodeType::AutonomousSystem:
            return "autonomous-system";
        case KgNodeType::CertSan:
            return "x509-certificate";
        case KgNodeType::Resolver:
            return "infrastructure";
        case KgNodeType::Rule:
        case KgNodeType::Indicator:
            return "indicator";
    }
    return "domain-name";
}

const char* stix_relationship_type(KgEdgeType t) {
    switch (t) {
        case KgEdgeType::ResolvesTo:  return "resolves-to";
        case KgEdgeType::DelegatesTo: return "delegates-to";
        case KgEdgeType::AliasesTo:   return "aliases-to";
        case KgEdgeType::UsesMx:      return "uses-mx";
        case KgEdgeType::ObservedBy:  return "observed-by";
        case KgEdgeType::SharesCert:  return "shares-cert";
        case KgEdgeType::MatchesRule: return "matches-rule";
        case KgEdgeType::InSubnet:    return "in-subnet";
        case KgEdgeType::DerivedFrom: return "derived-from";
    }
    return "related-to";
}

std::string stix_id_for_node(const KgNode& n) {
    std::string seed = std::string(kg_node_type_name(n.type)) + ":" + n.key;
    return std::string(stix_object_type(n.type)) + "--" + deterministic_uuid(seed);
}

std::string extract_prefix24(const std::string& ip) {
    // IPv4: extract first three octets ("a.b.c.0/24")
    int dots = 0;
    size_t third_dot = std::string::npos;
    for (size_t i = 0; i < ip.size(); ++i) {
        if (ip[i] == '.') {
            ++dots;
            if (dots == 3) {
                third_dot = i;
                break;
            }
        }
    }
    if (third_dot != std::string::npos) {
        return ip.substr(0, third_dot) + ".0/24";
    }
    // IPv6 fallback: first 3 colon-separated groups
    int colons = 0;
    for (size_t i = 0; i < ip.size(); ++i) {
        if (ip[i] == ':') {
            ++colons;
            if (colons == 3) {
                return ip.substr(0, i) + "::/48";
            }
        }
    }
    return ip;
}

std::string format_double(double v) {
    std::ostringstream oss;
    oss << std::setprecision(6) << v;
    return oss.str();
}

} // namespace

const char* kg_node_type_name(KgNodeType t) {
    switch (t) {
        case KgNodeType::Domain:           return "Domain";
        case KgNodeType::IPv4:             return "IPv4";
        case KgNodeType::IPv6:             return "IPv6";
        case KgNodeType::Subnet24:         return "Subnet24";
        case KgNodeType::Nameserver:       return "Nameserver";
        case KgNodeType::CnameTarget:      return "CnameTarget";
        case KgNodeType::MailExchange:     return "MailExchange";
        case KgNodeType::CertSan:          return "CertSan";
        case KgNodeType::Resolver:         return "Resolver";
        case KgNodeType::Rule:             return "Rule";
        case KgNodeType::Indicator:        return "Indicator";
        case KgNodeType::AutonomousSystem: return "AutonomousSystem";
    }
    return "Unknown";
}

const char* kg_edge_type_name(KgEdgeType t) {
    switch (t) {
        case KgEdgeType::ResolvesTo:  return "ResolvesTo";
        case KgEdgeType::DelegatesTo: return "DelegatesTo";
        case KgEdgeType::AliasesTo:   return "AliasesTo";
        case KgEdgeType::UsesMx:      return "UsesMx";
        case KgEdgeType::ObservedBy:  return "ObservedBy";
        case KgEdgeType::SharesCert:  return "SharesCert";
        case KgEdgeType::MatchesRule: return "MatchesRule";
        case KgEdgeType::InSubnet:    return "InSubnet";
        case KgEdgeType::DerivedFrom: return "DerivedFrom";
    }
    return "Unknown";
}

uint32_t DnsKnowledgeGraph::upsert_node(KgNodeType type,
                                        const std::string& key,
                                        double prior_risk,
                                        int64_t ts_sec,
                                        bool benign_hub) {
    const double clamped_prior = clamp01(prior_risk);
    const auto map_key = std::make_pair(type, key);
    const auto it = index_.find(map_key);
    if (it != index_.end()) {
        KgNode& existing = nodes_[it->second];
        existing.prior_risk = (std::max)(existing.prior_risk, clamped_prior);
        existing.risk_score = (std::max)(existing.risk_score, existing.prior_risk);
        if (benign_hub) {
            existing.is_benign_hub = true;
        }
        if (ts_sec > 0) {
            if (existing.first_seen_sec == 0 || ts_sec < existing.first_seen_sec) {
                existing.first_seen_sec = ts_sec;
            }
            if (ts_sec > existing.last_seen_sec) {
                existing.last_seen_sec = ts_sec;
            }
        }
        return existing.id;
    }

    KgNode node;
    node.id = static_cast<uint32_t>(nodes_.size());
    node.type = type;
    node.key = key;
    node.prior_risk = clamped_prior;
    node.risk_score = clamped_prior;
    node.is_benign_hub = benign_hub;
    node.first_seen_sec = ts_sec;
    node.last_seen_sec = ts_sec;

    index_.emplace(map_key, node.id);
    nodes_.push_back(node);
    in_deg_.push_back(0);
    return node.id;
}

void DnsKnowledgeGraph::add_edge(uint32_t src,
                                 uint32_t dst,
                                 KgEdgeType type,
                                 double weight,
                                 double confidence,
                                 int64_t ts_sec,
                                 const std::string& source) {
    if (src >= nodes_.size() || dst >= nodes_.size()) {
        return;
    }
    KgEdge edge;
    edge.src = src;
    edge.dst = dst;
    edge.type = type;
    edge.weight = (std::max)(0.0, weight);
    edge.confidence = clamp01(confidence);
    edge.timestamp_sec = ts_sec;
    edge.source = source;

    edges_.push_back(std::move(edge));
    ++in_deg_[dst];

    if (ts_sec > 0) {
        KgNode& s = nodes_[src];
        KgNode& d = nodes_[dst];
        if (s.first_seen_sec == 0 || ts_sec < s.first_seen_sec) s.first_seen_sec = ts_sec;
        if (ts_sec > s.last_seen_sec) s.last_seen_sec = ts_sec;
        if (d.first_seen_sec == 0 || ts_sec < d.first_seen_sec) d.first_seen_sec = ts_sec;
        if (ts_sec > d.last_seen_sec) d.last_seen_sec = ts_sec;
    }
}

size_t DnsKnowledgeGraph::node_count() const {
    return nodes_.size();
}

size_t DnsKnowledgeGraph::edge_count() const {
    return edges_.size();
}

std::optional<KgNode> DnsKnowledgeGraph::find_node(KgNodeType type,
                                                   const std::string& key) const {
    const auto it = index_.find(std::make_pair(type, key));
    if (it == index_.end()) {
        return std::nullopt;
    }
    return nodes_[it->second];
}

std::vector<KgNode> DnsKnowledgeGraph::nodes() const {
    return nodes_;
}

std::vector<KgEdge> DnsKnowledgeGraph::edges() const {
    return edges_;
}

double DnsKnowledgeGraph::effective_edge_weight(const KgEdge& e,
                                                int64_t now_sec,
                                                double half_life_sec) const {
    if (e.src >= nodes_.size() || e.dst >= nodes_.size()) {
        return 0.0;
    }
    const double base_w = (std::max)(0.0, e.weight);
    const double conf = clamp01(e.confidence);
    double dt = 0.0;
    if (e.timestamp_sec > 0 && now_sec > e.timestamp_sec) {
        dt = static_cast<double>(now_sec - e.timestamp_sec);
    }
    const double decay = (half_life_sec > 0.0)
                             ? std::exp(-kLn2 * dt / half_life_sec)
                             : 1.0;
    const double deg_dst = static_cast<double>(in_deg_[e.dst]);
    const double denom = 1.0 + std::log(1.0 + deg_dst);
    const double hub_factor =
        (nodes_[e.dst].is_benign_hub || nodes_[e.src].is_benign_hub)
            ? kBenignHubAttenuation
            : 1.0;
    return base_w * conf * decay * hub_factor / denom;
}

std::map<uint32_t, double> DnsKnowledgeGraph::pagerank(int64_t now_sec,
                                                       double damping,
                                                       int max_iters,
                                                       double tol) const {
    std::map<uint32_t, double> result;
    const size_t n = nodes_.size();
    if (n == 0) {
        return result;
    }

    const double d = clamp01(damping);
    const double inv_n = 1.0 / static_cast<double>(n);

    std::vector<double> eff_w(edges_.size(), 0.0);
    std::vector<double> out_w(n, 0.0);
    for (size_t i = 0; i < edges_.size(); ++i) {
        const double w = effective_edge_weight(edges_[i], now_sec);
        eff_w[i] = w;
        if (w > 0.0) {
            out_w[edges_[i].src] += w;
        }
    }

    std::vector<double> pr(n, inv_n);
    std::vector<double> next(n, 0.0);

    for (int iter = 0; iter < max_iters; ++iter) {
        double dangling_mass = 0.0;
        for (size_t u = 0; u < n; ++u) {
            if (out_w[u] <= 0.0) {
                dangling_mass += pr[u];
            }
        }
        const double base = (1.0 - d) * inv_n + d * dangling_mass * inv_n;
        std::fill(next.begin(), next.end(), base);

        for (size_t i = 0; i < edges_.size(); ++i) {
            const double w = eff_w[i];
            if (w <= 0.0) continue;
            const uint32_t u = edges_[i].src;
            const uint32_t v = edges_[i].dst;
            if (out_w[u] > 0.0) {
                next[v] += d * pr[u] * (w / out_w[u]);
            }
        }

        double diff = 0.0;
        for (size_t u = 0; u < n; ++u) {
            diff += std::fabs(next[u] - pr[u]);
        }
        pr.swap(next);
        if (diff < tol) {
            break;
        }
    }

    double sum = 0.0;
    for (double v : pr) {
        sum += v;
    }
    if (sum > 0.0) {
        for (size_t u = 0; u < n; ++u) {
            result[static_cast<uint32_t>(u)] = pr[u] / sum;
        }
    } else {
        for (size_t u = 0; u < n; ++u) {
            result[static_cast<uint32_t>(u)] = inv_n;
        }
    }
    return result;
}

DnsKnowledgeGraph::HitsResult DnsKnowledgeGraph::hits(int64_t now_sec,
                                                      int max_iters,
                                                      double tol) const {
    HitsResult res;
    const size_t n = nodes_.size();
    if (n == 0) {
        return res;
    }

    std::vector<double> eff_w(edges_.size(), 0.0);
    for (size_t i = 0; i < edges_.size(); ++i) {
        eff_w[i] = effective_edge_weight(edges_[i], now_sec);
    }

    const double init = 1.0 / std::sqrt(static_cast<double>(n));
    std::vector<double> hub(n, init);
    std::vector<double> auth(n, init);
    std::vector<double> next_hub(n, 0.0);
    std::vector<double> next_auth(n, 0.0);

    for (int iter = 0; iter < max_iters; ++iter) {
        std::fill(next_auth.begin(), next_auth.end(), 0.0);
        std::fill(next_hub.begin(), next_hub.end(), 0.0);

        for (size_t i = 0; i < edges_.size(); ++i) {
            const double w = eff_w[i];
            if (w <= 0.0) continue;
            next_auth[edges_[i].dst] += w * hub[edges_[i].src];
        }
        double auth_norm_sq = 0.0;
        for (double a : next_auth) auth_norm_sq += a * a;
        const double auth_norm = std::sqrt(auth_norm_sq);
        if (auth_norm > 0.0) {
            for (double& a : next_auth) a /= auth_norm;
        }

        for (size_t i = 0; i < edges_.size(); ++i) {
            const double w = eff_w[i];
            if (w <= 0.0) continue;
            next_hub[edges_[i].src] += w * next_auth[edges_[i].dst];
        }
        double hub_norm_sq = 0.0;
        for (double h : next_hub) hub_norm_sq += h * h;
        const double hub_norm = std::sqrt(hub_norm_sq);
        if (hub_norm > 0.0) {
            for (double& h : next_hub) h /= hub_norm;
        }

        double diff = 0.0;
        for (size_t u = 0; u < n; ++u) {
            diff += std::fabs(next_auth[u] - auth[u]) + std::fabs(next_hub[u] - hub[u]);
        }
        auth.swap(next_auth);
        hub.swap(next_hub);
        if (diff < tol) {
            break;
        }
    }

    for (size_t u = 0; u < n; ++u) {
        res.hubs[static_cast<uint32_t>(u)] = hub[u];
        res.authorities[static_cast<uint32_t>(u)] = auth[u];
    }
    return res;
}

std::map<uint32_t, double> DnsKnowledgeGraph::propagate_risk_lbp(int64_t now_sec,
                                                                 int max_iters,
                                                                 double damping,
                                                                 bool require_multi_relation) const {
    std::map<uint32_t, double> beliefs;
    const size_t n = nodes_.size();
    if (n == 0) {
        return beliefs;
    }

    bool any_risky_seed = false;
    for (const auto& node : nodes_) {
        if (node.prior_risk > 0.0) {
            any_risky_seed = true;
            break;
        }
    }
    if (!any_risky_seed) {
        for (size_t i = 0; i < n; ++i) {
            beliefs[static_cast<uint32_t>(i)] = 0.0;
        }
        return beliefs;
    }

    // Build undirected directed-message list: each edge e spawns two opposite HalfEdges.
    struct HalfEdge {
        uint32_t src = 0;
        uint32_t dst = 0;
        size_t rev = 0;
        KgEdgeType rel = KgEdgeType::ResolvesTo;
        double homophily = 0.5;
        double msg_b = 0.5; // probability of Benign
        double msg_m = 0.5; // probability of Malicious
    };

    std::vector<HalfEdge> half_edges;
    half_edges.reserve(edges_.size() * 2);
    std::vector<std::vector<size_t>> incoming(n);

    for (const auto& e : edges_) {
        if (e.src == e.dst) continue;
        const double w = effective_edge_weight(e, now_sec);
        if (w <= 0.0) continue;
        // Adaptive homophily potential psi(x,x) in [0.5, 0.95] (arXiv:2501.06912).
        const double h = 0.5 + 0.45 * (1.0 - std::exp(-2.0 * w));

        const size_t id_fwd = half_edges.size();
        const size_t id_rev = id_fwd + 1;

        HalfEdge fwd;
        fwd.src = e.src;
        fwd.dst = e.dst;
        fwd.rev = id_rev;
        fwd.rel = e.type;
        fwd.homophily = h;

        HalfEdge rev;
        rev.src = e.dst;
        rev.dst = e.src;
        rev.rev = id_fwd;
        rev.rel = e.type;
        rev.homophily = h;

        half_edges.push_back(fwd);
        half_edges.push_back(rev);
        incoming[e.dst].push_back(id_fwd);
        incoming[e.src].push_back(id_rev);
    }

    // Node potentials phi(B), phi(M).
    std::vector<double> phi_b(n, 0.65);
    std::vector<double> phi_m(n, 0.35);
    for (size_t i = 0; i < n; ++i) {
        if (nodes_[i].prior_risk > 0.0) {
            const double pm = clamp_range(nodes_[i].prior_risk, 0.01, 0.99);
            phi_m[i] = pm;
            phi_b[i] = 1.0 - pm;
        } else if (nodes_[i].is_benign_hub) {
            phi_m[i] = 0.05;
            phi_b[i] = 0.95;
        } else {
            phi_m[i] = 0.35;
            phi_b[i] = 0.65;
        }
    }

    const double eta = clamp_range(damping, 0.05, 1.0);
    std::vector<double> next_b(half_edges.size(), 0.5);
    std::vector<double> next_m(half_edges.size(), 0.5);

    // Precompute incoming log-message totals per node to run in O(|E|) per iteration.
    std::vector<double> log_sum_b(n, 0.0);
    std::vector<double> log_sum_m(n, 0.0);

    for (int iter = 0; iter < max_iters; ++iter) {
        for (size_t u = 0; u < n; ++u) {
            double lb = std::log((std::max)(phi_b[u], 1e-12));
            double lm = std::log((std::max)(phi_m[u], 1e-12));
            for (size_t he_idx : incoming[u]) {
                lb += std::log((std::max)(half_edges[he_idx].msg_b, 1e-12));
                lm += std::log((std::max)(half_edges[he_idx].msg_m, 1e-12));
            }
            log_sum_b[u] = lb;
            log_sum_m[u] = lm;
        }

        double max_delta = 0.0;
        for (size_t i = 0; i < half_edges.size(); ++i) {
            const HalfEdge& he = half_edges[i];
            const HalfEdge& rev = half_edges[he.rev];

            const double excl_lb = log_sum_b[he.src] - std::log((std::max)(rev.msg_b, 1e-12));
            const double excl_lm = log_sum_m[he.src] - std::log((std::max)(rev.msg_m, 1e-12));
            const double lmax = (std::max)(excl_lb, excl_lm);
            const double src_b = std::exp(excl_lb - lmax);
            const double src_m = std::exp(excl_lm - lmax);

            const double h = he.homophily;
            const double raw_b = src_b * h + src_m * (1.0 - h);
            const double raw_m = src_b * (1.0 - h) + src_m * h;
            const double norm = raw_b + raw_m;
            const double tilde_b = (norm > 0.0) ? (raw_b / norm) : 0.5;
            const double tilde_m = (norm > 0.0) ? (raw_m / norm) : 0.5;

            const double nb = (1.0 - eta) * he.msg_b + eta * tilde_b;
            const double nm = (1.0 - eta) * he.msg_m + eta * tilde_m;
            const double nsum = nb + nm;
            next_b[i] = (nsum > 0.0) ? (nb / nsum) : 0.5;
            next_m[i] = (nsum > 0.0) ? (nm / nsum) : 0.5;

            max_delta = (std::max)(max_delta, std::fabs(next_m[i] - he.msg_m));
        }

        for (size_t i = 0; i < half_edges.size(); ++i) {
            half_edges[i].msg_b = next_b[i];
            half_edges[i].msg_m = next_m[i];
        }
        if (max_delta < 1e-6) {
            break;
        }
    }

    // Compute final raw beliefs in log-space.
    std::vector<double> raw_belief(n, 0.0);
    for (size_t u = 0; u < n; ++u) {
        if (incoming[u].empty()) {
            raw_belief[u] = nodes_[u].prior_risk;
            continue;
        }
        double lb = std::log((std::max)(phi_b[u], 1e-12));
        double lm = std::log((std::max)(phi_m[u], 1e-12));
        for (size_t he_idx : incoming[u]) {
            lb += std::log((std::max)(half_edges[he_idx].msg_b, 1e-12));
            lm += std::log((std::max)(half_edges[he_idx].msg_m, 1e-12));
        }
        const double lmax = (std::max)(lb, lm);
        const double eb = std::exp(lb - lmax);
        const double em = std::exp(lm - lmax);
        const double denom = eb + em;
        raw_belief[u] = (denom > 0.0) ? clamp01(em / denom) : nodes_[u].prior_risk;
    }

    // Anti-MintA multi-relation consensus guard (arXiv:2308.11754):
    // Unseeded nodes may only exceed 0.5 if supported by >= 2 distinct edge types
    // linking to risky neighbors (> 0.5 or direct prior > 0.5).
    for (size_t u = 0; u < n; ++u) {
        double b = raw_belief[u];
        if (nodes_[u].prior_risk > 0.5) {
            b = (std::max)(b, nodes_[u].prior_risk);
        } else if (require_multi_relation && b > 0.5) {
            std::set<KgEdgeType> risky_rels;
            for (size_t he_idx : incoming[u]) {
                const HalfEdge& he = half_edges[he_idx];
                if (nodes_[he.src].prior_risk > 0.5 || raw_belief[he.src] > 0.5) {
                    risky_rels.insert(he.rel);
                }
            }
            if (risky_rels.size() < 2) {
                b = 0.49;
            }
        }
        beliefs[static_cast<uint32_t>(u)] = clamp01(b);
    }

    return beliefs;
}

double DnsKnowledgeGraph::modularity(const std::map<uint32_t, int>& comm,
                                     int64_t now_sec,
                                     double resolution) const {
    const size_t n = nodes_.size();
    if (n == 0 || edges_.empty()) {
        return 0.0;
    }

    double m = 0.0;
    std::vector<double> deg(n, 0.0);
    std::map<int, double> sigma_in;
    std::map<int, double> sigma_tot;

    auto comm_of = [&](uint32_t id) -> int {
        const auto it = comm.find(id);
        return (it != comm.end()) ? it->second : static_cast<int>(id);
    };

    for (const auto& e : edges_) {
        const double w = effective_edge_weight(e, now_sec);
        if (w <= 0.0) continue;
        m += w;
        if (e.src == e.dst) {
            deg[e.src] += 2.0 * w;
            sigma_in[comm_of(e.src)] += 2.0 * w;
        } else {
            deg[e.src] += w;
            deg[e.dst] += w;
            const int cu = comm_of(e.src);
            const int cv = comm_of(e.dst);
            if (cu == cv) {
                sigma_in[cu] += 2.0 * w;
            }
        }
    }

    if (m <= 0.0) {
        return 0.0;
    }
    const double two_m = 2.0 * m;

    for (size_t u = 0; u < n; ++u) {
        sigma_tot[comm_of(static_cast<uint32_t>(u))] += deg[u];
    }

    double q = 0.0;
    for (const auto& kv : sigma_tot) {
        const int c = kv.first;
        const double tot = kv.second;
        const auto in_it = sigma_in.find(c);
        const double in_w = (in_it != sigma_in.end()) ? in_it->second : 0.0;
        const double ratio = tot / two_m;
        q += (in_w / two_m) - resolution * ratio * ratio;
    }
    return q;
}

std::map<uint32_t, int> DnsKnowledgeGraph::louvain_communities(int64_t now_sec,
                                                               double resolution,
                                                               int max_passes) const {
    std::map<uint32_t, int> result;
    const size_t n = nodes_.size();
    if (n == 0) {
        return result;
    }

    // Build initial undirected weighted super-graph.
    std::vector<std::map<int, double>> adj(n);
    std::vector<double> self_loop(n, 0.0);
    double total_m = 0.0;

    for (const auto& e : edges_) {
        const double w = effective_edge_weight(e, now_sec);
        if (w <= 0.0) continue;
        total_m += w;
        if (e.src == e.dst) {
            self_loop[e.src] += 2.0 * w;
        } else {
            adj[e.src][static_cast<int>(e.dst)] += w;
            adj[e.dst][static_cast<int>(e.src)] += w;
        }
    }

    if (total_m <= 0.0) {
        for (size_t u = 0; u < n; ++u) {
            result[static_cast<uint32_t>(u)] = static_cast<int>(u);
        }
        return result;
    }

    const double two_m = 2.0 * total_m;
    std::vector<int> orig_to_super(n, 0);
    for (size_t u = 0; u < n; ++u) {
        orig_to_super[u] = static_cast<int>(u);
    }

    size_t cur_n = n;
    for (int pass = 0; pass < max_passes; ++pass) {
        std::vector<double> k(cur_n, 0.0);
        for (size_t u = 0; u < cur_n; ++u) {
            k[u] = self_loop[u];
            for (const auto& kv : adj[u]) {
                k[u] += kv.second;
            }
        }

        std::vector<int> comm(cur_n, 0);
        std::vector<double> sigma_tot(cur_n, 0.0);
        for (size_t u = 0; u < cur_n; ++u) {
            comm[u] = static_cast<int>(u);
            sigma_tot[u] = k[u];
        }

        bool any_move = false;
        bool improved = true;
        int local_iters = 0;
        while (improved && local_iters < 50) {
            improved = false;
            ++local_iters;
            for (size_t u = 0; u < cur_n; ++u) {
                const int old_c = comm[u];
                const double ku = k[u];
                if (ku <= 0.0) continue;

                // Gather edge weights from u to each neighboring community.
                std::map<int, double> comm_w;
                for (const auto& kv : adj[u]) {
                    const int v = kv.first;
                    if (v == static_cast<int>(u)) continue;
                    comm_w[comm[static_cast<size_t>(v)]] += kv.second;
                }

                // Remove u from old_c.
                sigma_tot[static_cast<size_t>(old_c)] -= ku;
                const double old_in = (comm_w.count(old_c) > 0) ? comm_w[old_c] : 0.0;

                int best_c = old_c;
                double best_score = old_in - resolution * sigma_tot[static_cast<size_t>(old_c)] * ku / two_m;

                for (const auto& kv : comm_w) {
                    const int cand_c = kv.first;
                    if (cand_c == old_c) continue;
                    const double score =
                        kv.second - resolution * sigma_tot[static_cast<size_t>(cand_c)] * ku / two_m;
                    if (score > best_score + 1e-12) {
                        best_score = score;
                        best_c = cand_c;
                    }
                }

                comm[u] = best_c;
                sigma_tot[static_cast<size_t>(best_c)] += ku;
                if (best_c != old_c) {
                    improved = true;
                    any_move = true;
                }
            }
        }

        if (!any_move) {
            break;
        }

        // Relabel active communities to contiguous super-node IDs.
        std::map<int, int> relabel;
        int next_id = 0;
        for (size_t u = 0; u < cur_n; ++u) {
            const int c = comm[u];
            if (relabel.find(c) == relabel.end()) {
                relabel[c] = next_id++;
            }
        }
        const size_t new_n = static_cast<size_t>(next_id);
        if (new_n == cur_n) {
            break;
        }

        for (size_t i = 0; i < n; ++i) {
            const int old_super = orig_to_super[i];
            orig_to_super[i] = relabel[comm[static_cast<size_t>(old_super)]];
        }

        // Phase 2: contract communities into super-nodes.
        std::vector<std::map<int, double>> new_adj(new_n);
        std::vector<double> new_self(new_n, 0.0);
        for (size_t u = 0; u < cur_n; ++u) {
            const int cu = relabel[comm[u]];
            new_self[static_cast<size_t>(cu)] += self_loop[u];
            for (const auto& kv : adj[u]) {
                const int cv = relabel[comm[static_cast<size_t>(kv.first)]];
                if (cu == cv) {
                    // Each undirected edge (u, v) appears twice in adj, matching self_loop = 2*w.
                    new_self[static_cast<size_t>(cu)] += kv.second;
                } else {
                    new_adj[static_cast<size_t>(cu)][cv] += kv.second;
                }
            }
        }

        adj.swap(new_adj);
        self_loop.swap(new_self);
        cur_n = new_n;
    }

    // Final deterministic relabeling by node index order.
    std::map<int, int> final_map;
    int cid = 0;
    for (size_t u = 0; u < n; ++u) {
        const int g = orig_to_super[u];
        auto it = final_map.find(g);
        if (it == final_map.end()) {
            it = final_map.emplace(g, cid++).first;
        }
        result[static_cast<uint32_t>(u)] = it->second;
    }
    return result;
}

DnsKnowledgeGraph::FluxMetrics DnsKnowledgeGraph::analyze_fast_flux(
    const std::vector<std::string>& snapshot_a_ips,
    const std::vector<std::string>& snapshot_b_ips,
    double min_ttl_sec,
    bool cdn_allowlisted) {
    FluxMetrics fm;

    std::set<std::string> set_a(snapshot_a_ips.begin(), snapshot_a_ips.end());
    std::set<std::string> set_b(snapshot_b_ips.begin(), snapshot_b_ips.end());
    std::set<std::string> all_ips;
    all_ips.insert(set_a.begin(), set_a.end());
    all_ips.insert(set_b.begin(), set_b.end());

    fm.unique_ips = static_cast<int>(all_ips.size());
    if (all_ips.empty()) {
        return fm;
    }

    std::map<std::string, int> prefix_counts;
    for (const auto& ip : all_ips) {
        ++prefix_counts[extract_prefix24(ip)];
    }
    fm.unique_subnets24 = static_cast<int>(prefix_counts.size());

    // Static IP dispersion (arXiv:1804.06316):
    // d_IP = 1 - sum(n_p * (n_p - 1)) / (N * (N - 1))
    if (fm.unique_ips >= 2) {
        double same_prefix_pairs = 0.0;
        for (const auto& kv : prefix_counts) {
            const double np = static_cast<double>(kv.second);
            same_prefix_pairs += np * (np - 1.0);
        }
        const double total_pairs =
            static_cast<double>(fm.unique_ips) * static_cast<double>(fm.unique_ips - 1);
        fm.ip_dispersion = clamp01(1.0 - same_prefix_pairs / total_pairs);
    } else {
        fm.ip_dispersion = 0.0;
    }

    int inter_count = 0;
    for (const auto& ip : set_a) {
        if (set_b.count(ip) > 0) {
            ++inter_count;
        }
    }
    const double jaccard =
        static_cast<double>(inter_count) / static_cast<double>(all_ips.size());
    fm.jaccard_churn = clamp01(1.0 - jaccard);

    if (!cdn_allowlisted) {
        const bool ttl_ok = (min_ttl_sec <= 0.0 || min_ttl_sec <= 300.0);
        fm.flux_indicator = (fm.unique_ips >= 4 &&
                             fm.unique_subnets24 >= 2 &&
                             fm.ip_dispersion >= 0.5 &&
                             fm.jaccard_churn >= 0.5 &&
                             ttl_ok);
    } else {
        fm.flux_indicator = false;
    }

    return fm;
}

std::string DnsKnowledgeGraph::export_stix_sro_bundle(double min_risk) const {
    // Select nodes meeting min_risk, plus direct edge counterparts so emitted SROs
    // never dangle and capture structural context (arXiv:2608.13050).
    std::set<uint32_t> primary;
    for (const auto& n : nodes_) {
        const double r = (std::max)(n.risk_score, n.prior_risk);
        if (r >= min_risk) {
            primary.insert(n.id);
        }
    }

    std::set<uint32_t> included = primary;
    std::vector<size_t> included_edges;
    for (size_t i = 0; i < edges_.size(); ++i) {
        const auto& e = edges_[i];
        if (primary.count(e.src) > 0 || primary.count(e.dst) > 0) {
            included.insert(e.src);
            included.insert(e.dst);
            included_edges.push_back(i);
        }
    }

    std::ostringstream out;
    const std::string bundle_id = "bundle--" + deterministic_uuid(
        "whitedns-bundle:" + std::to_string(nodes_.size()) + ":" +
        std::to_string(edges_.size()) + ":" + format_double(min_risk));

    out << "{\"type\":\"bundle\",\"id\":\"" << bundle_id << "\",\"objects\":[";

    bool first_obj = true;
    for (uint32_t id : included) {
        const KgNode& n = nodes_[id];
        if (!first_obj) out << ",";
        first_obj = false;

        const char* stype = stix_object_type(n.type);
        const std::string sid = stix_id_for_node(n);
        out << "{\"type\":\"" << stype << "\""
            << ",\"spec_version\":\"2.1\""
            << ",\"id\":\"" << sid << "\"";

        if (n.type == KgNodeType::Rule || n.type == KgNodeType::Indicator) {
            out << ",\"name\":\"" << json_escape(n.key) << "\""
                << ",\"pattern_type\":\"stix\""
                << ",\"pattern\":\"[domain-name:value = '" << json_escape(n.key) << "']\"";
        } else if (n.type == KgNodeType::Resolver) {
            out << ",\"name\":\"" << json_escape(n.key) << "\"";
        } else if (n.type == KgNodeType::CertSan) {
            out << ",\"subject\":\"" << json_escape(n.key) << "\"";
        } else if (n.type == KgNodeType::AutonomousSystem) {
            out << ",\"name\":\"" << json_escape(n.key) << "\"";
        } else {
            out << ",\"value\":\"" << json_escape(n.key) << "\"";
        }

        out << ",\"x_whitedns_node_type\":\"" << kg_node_type_name(n.type) << "\""
            << ",\"x_whitedns_prior_risk\":" << format_double(n.prior_risk)
            << ",\"x_whitedns_risk_score\":" << format_double(n.risk_score)
            << ",\"x_whitedns_benign_hub\":" << (n.is_benign_hub ? "true" : "false")
            << ",\"x_whitedns_first_seen_sec\":" << n.first_seen_sec
            << ",\"x_whitedns_last_seen_sec\":" << n.last_seen_sec
            << "}";
    }

    for (size_t eidx : included_edges) {
        const KgEdge& e = edges_[eidx];
        const std::string src_id = stix_id_for_node(nodes_[e.src]);
        const std::string dst_id = stix_id_for_node(nodes_[e.dst]);
        const char* rel_name = stix_relationship_type(e.type);
        const std::string rel_seed =
            src_id + "|" + rel_name + "|" + dst_id + "|" +
            std::to_string(e.timestamp_sec) + "|" + std::to_string(eidx);
        const std::string rel_id = "relationship--" + deterministic_uuid(rel_seed);

        if (!first_obj) out << ",";
        first_obj = false;

        out << "{\"type\":\"relationship\""
            << ",\"spec_version\":\"2.1\""
            << ",\"id\":\"" << rel_id << "\""
            << ",\"relationship_type\":\"" << rel_name << "\""
            << ",\"source_ref\":\"" << src_id << "\""
            << ",\"target_ref\":\"" << dst_id << "\""
            << ",\"x_whitedns_edge_type\":\"" << kg_edge_type_name(e.type) << "\""
            << ",\"x_whitedns_weight\":" << format_double(e.weight)
            << ",\"x_whitedns_confidence\":" << format_double(e.confidence)
            << ",\"x_whitedns_timestamp_sec\":" << e.timestamp_sec
            << ",\"x_whitedns_source\":\"" << json_escape(e.source) << "\""
            << "}";
    }

    out << "]}";
    return out.str();
}

std::string DnsKnowledgeGraph::to_summary_json(int64_t now_sec) const {
    std::map<KgNodeType, size_t> node_types;
    size_t benign_hub_count = 0;
    for (const auto& n : nodes_) {
        ++node_types[n.type];
        if (n.is_benign_hub) {
            ++benign_hub_count;
        }
    }

    std::map<KgEdgeType, size_t> edge_types;
    for (const auto& e : edges_) {
        ++edge_types[e.type];
    }

    const auto comm = louvain_communities(now_sec);
    std::set<int> unique_comms;
    for (const auto& kv : comm) {
        unique_comms.insert(kv.second);
    }
    const double q = modularity(comm, now_sec);

    const auto pr = pagerank(now_sec);
    std::vector<std::pair<uint32_t, double>> pr_ranked(pr.begin(), pr.end());
    std::sort(pr_ranked.begin(), pr_ranked.end(),
              [](const auto& a, const auto& b) {
                  if (a.second != b.second) return a.second > b.second;
                  return a.first < b.first;
              });

    const auto lbp = propagate_risk_lbp(now_sec);
    std::vector<std::pair<uint32_t, double>> lbp_ranked(lbp.begin(), lbp.end());
    std::sort(lbp_ranked.begin(), lbp_ranked.end(),
              [](const auto& a, const auto& b) {
                  if (a.second != b.second) return a.second > b.second;
                  return a.first < b.first;
              });

    std::ostringstream out;
    out << "{"
        << "\"node_count\":" << nodes_.size()
        << ",\"edge_count\":" << edges_.size()
        << ",\"now_sec\":" << now_sec
        << ",\"benign_hub_count\":" << benign_hub_count
        << ",\"community_count\":" << unique_comms.size()
        << ",\"modularity\":" << format_double(q);

    out << ",\"node_type_counts\":{";
    bool first = true;
    for (const auto& kv : node_types) {
        if (!first) out << ",";
        first = false;
        out << "\"" << kg_node_type_name(kv.first) << "\":" << kv.second;
    }
    out << "}";

    out << ",\"edge_type_counts\":{";
    first = true;
    for (const auto& kv : edge_types) {
        if (!first) out << ",";
        first = false;
        out << "\"" << kg_edge_type_name(kv.first) << "\":" << kv.second;
    }
    out << "}";

    out << ",\"top_pagerank\":[";
    const size_t pr_limit = (std::min)(static_cast<size_t>(5), pr_ranked.size());
    for (size_t i = 0; i < pr_limit; ++i) {
        if (i > 0) out << ",";
        const auto& n = nodes_[pr_ranked[i].first];
        out << "{\"id\":" << n.id
            << ",\"type\":\"" << kg_node_type_name(n.type) << "\""
            << ",\"key\":\"" << json_escape(n.key) << "\""
            << ",\"score\":" << format_double(pr_ranked[i].second) << "}";
    }
    out << "]";

    out << ",\"top_risk_lbp\":[";
    const size_t lbp_limit = (std::min)(static_cast<size_t>(5), lbp_ranked.size());
    for (size_t i = 0; i < lbp_limit; ++i) {
        if (i > 0) out << ",";
        const auto& n = nodes_[lbp_ranked[i].first];
        out << "{\"id\":" << n.id
            << ",\"type\":\"" << kg_node_type_name(n.type) << "\""
            << ",\"key\":\"" << json_escape(n.key) << "\""
            << ",\"risk\":" << format_double(lbp_ranked[i].second) << "}";
    }
    out << "]}";

    return out.str();
}

std::string DnsKnowledgeGraph::to_full_json(int64_t now_sec) const {
    const auto comm = louvain_communities(now_sec);
    const double q = modularity(comm, now_sec);
    const auto pr = pagerank(now_sec);
    const auto h = hits(now_sec);
    const auto lbp = propagate_risk_lbp(now_sec);

    std::set<int> unique_comms;
    for (const auto& kv : comm) unique_comms.insert(kv.second);

    std::ostringstream out;
    out << "{"
        << "\"node_count\":" << nodes_.size()
        << ",\"edge_count\":" << edges_.size()
        << ",\"now_sec\":" << now_sec
        << ",\"community_count\":" << unique_comms.size()
        << ",\"modularity\":" << format_double(q);

    out << ",\"nodes\":[";
    for (size_t i = 0; i < nodes_.size(); ++i) {
        if (i > 0) out << ",";
        const auto& n = nodes_[i];
        const auto cit = comm.find(n.id);
        const auto pit = pr.find(n.id);
        const auto hhit = h.hubs.find(n.id);
        const auto hait = h.authorities.find(n.id);
        const auto lit = lbp.find(n.id);
        out << "{\"id\":" << n.id
            << ",\"type\":\"" << kg_node_type_name(n.type) << "\""
            << ",\"key\":\"" << json_escape(n.key) << "\""
            << ",\"community\":" << (cit != comm.end() ? cit->second : 0)
            << ",\"benign_hub\":" << (n.is_benign_hub ? "true" : "false")
            << ",\"prior_risk\":" << format_double(n.prior_risk)
            << ",\"pagerank\":" << format_double(pit != pr.end() ? pit->second : 0.0)
            << ",\"hits_hub\":" << format_double(hhit != h.hubs.end() ? hhit->second : 0.0)
            << ",\"hits_auth\":" << format_double(hait != h.authorities.end() ? hait->second : 0.0)
            << ",\"lbp_risk\":" << format_double(lit != lbp.end() ? lit->second : 0.0)
            << "}";
    }
    out << "]";

    out << ",\"edges\":[";
    for (size_t i = 0; i < edges_.size(); ++i) {
        if (i > 0) out << ",";
        const auto& e = edges_[i];
        const double ew = effective_edge_weight(e, now_sec);
        out << "{\"src\":" << e.src
            << ",\"dst\":" << e.dst
            << ",\"src_key\":\"" << json_escape(e.src < nodes_.size() ? nodes_[e.src].key : "") << "\""
            << ",\"dst_key\":\"" << json_escape(e.dst < nodes_.size() ? nodes_[e.dst].key : "") << "\""
            << ",\"type\":\"" << kg_edge_type_name(e.type) << "\""
            << ",\"weight\":" << format_double(e.weight)
            << ",\"confidence\":" << format_double(e.confidence)
            << ",\"effective_weight\":" << format_double(ew)
            << ",\"source\":\"" << json_escape(e.source) << "\""
            << "}";
    }
    out << "]}";
    return out.str();
}

std::string DnsKnowledgeGraph::render_gui(int64_t now_sec, const std::string& title) const {
    const auto comm = louvain_communities(now_sec);
    const double q = modularity(comm, now_sec);
    const auto pr = pagerank(now_sec);
    const auto h = hits(now_sec);
    const auto lbp = propagate_risk_lbp(now_sec);

    std::map<int, std::vector<uint32_t>> groups;
    for (const auto& kv : comm) groups[kv.second].push_back(kv.first);

    double max_pr = 1e-12;
    for (const auto& kv : pr) max_pr = (std::max)(max_pr, kv.second);

    auto bar = [](double val, double vmax, int width) -> std::string {
        int filled = vmax > 0.0 ? static_cast<int>((val / vmax) * width + 0.5) : 0;
        filled = (std::max)(0, (std::min)(width, filled));
        std::string s;
        for (int i = 0; i < filled; ++i) s += "#";
        for (int i = filled; i < width; ++i) s += ".";
        return s;
    };

    std::ostringstream out;
    out << "╔══════════════════════════════════════════════════════════════════════════════╗\n";
    out << "║ WhiteDNS Graph Intelligence GUI"
        << (title.empty() ? "" : ("  —  " + title)) << "\n";
    out << "║ Nodes: " << nodes_.size()
        << "  |  Edges: " << edges_.size()
        << "  |  Communities: " << groups.size()
        << "  |  Modularity Q: " << format_double(q) << "\n";
    out << "╚══════════════════════════════════════════════════════════════════════════════╝\n\n";

    out << "┌─ LOUVAIN COMMUNITIES (" << groups.size() << ") ───────────────────────────────────────────────┐\n";
    for (const auto& g : groups) {
        out << "│ [C" << g.first << "] (" << g.second.size() << " node" << (g.second.size() == 1 ? "" : "s") << ")\n";
        for (uint32_t id : g.second) {
            const auto& n = nodes_[id];
            const double pval = pr.count(id) ? pr.at(id) : 0.0;
            const double hval = h.hubs.count(id) ? h.hubs.at(id) : 0.0;
            const double aval = h.authorities.count(id) ? h.authorities.at(id) : 0.0;
            const double rval = lbp.count(id) ? lbp.at(id) : 0.0;
            out << "│   #" << id << " [" << kg_node_type_name(n.type) << "] " << n.key
                << (n.is_benign_hub ? " (benign-hub)" : "") << "\n"
                << "│      PR=" << format_double(pval) << " [" << bar(pval, max_pr, 16) << "]"
                << "  Hub=" << format_double(hval)
                << "  Auth=" << format_double(aval)
                << "  LBP=" << format_double(rval) << "\n";
        }
    }
    out << "└──────────────────────────────────────────────────────────────────────────────┘\n\n";

    // Aggregate duplicate (src, dst, edge_type) multi-relations for clean readability
    struct EdgeAgg {
        size_t count = 0;
        double sum_weight = 0.0;
        std::vector<std::string> sources;
    };
    std::map<std::tuple<uint32_t, uint32_t, std::string>, EdgeAgg> agg;
    for (const auto& e : edges_) {
        const std::string et = kg_edge_type_name(e.type);
        auto& entry = agg[{e.src, e.dst, et}];
        entry.count++;
        entry.sum_weight += effective_edge_weight(e, now_sec);
        if (!e.source.empty() &&
            std::find(entry.sources.begin(), entry.sources.end(), e.source) == entry.sources.end()) {
            entry.sources.push_back(e.source);
        }
    }

    out << "┌─ DIRECTED EDGES (" << agg.size() << " unique / " << edges_.size() << " raw) ──────────────────────────────────┐\n";
    size_t idx = 0;
    for (const auto& kv : agg) {
        ++idx;
        const uint32_t src_id = std::get<0>(kv.first);
        const uint32_t dst_id = std::get<1>(kv.first);
        const std::string& et = std::get<2>(kv.first);
        const auto& a = kv.second;
        const std::string sk = src_id < nodes_.size() ? nodes_[src_id].key : std::to_string(src_id);
        const std::string dk = dst_id < nodes_.size() ? nodes_[dst_id].key : std::to_string(dst_id);
        std::string srcs;
        for (size_t s = 0; s < a.sources.size(); ++s) {
            if (s > 0) srcs += ",";
            srcs += a.sources[s];
        }
        out << "│ " << idx << ". " << sk
            << " --[" << et << (a.count > 1 ? (" x" + std::to_string(a.count)) : "") << "]--> " << dk
            << "  (w=" << format_double(a.sum_weight)
            << (srcs.empty() ? "" : (", src=" + srcs)) << ")\n";
    }
    out << "└──────────────────────────────────────────────────────────────────────────────┘\n";
    return out.str();
}

} // namespace whitedns::core
