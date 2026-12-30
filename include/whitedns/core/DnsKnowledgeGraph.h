#ifndef WHITEDNS_CORE_DNS_KNOWLEDGE_GRAPH_H
#define WHITEDNS_CORE_DNS_KNOWLEDGE_GRAPH_H

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace whitedns::core {

// Heterogeneous DNS knowledge graph node types.
// Grounded in:
//   - HinDom (arXiv:1909.01590): heterogeneous Domain/IP/Client graph
//   - CGraph (arXiv:2202.07883): A/NS/MX/SOA/CNAME predictive DNS KG
//   - TRACE (arXiv:2602.11211): typed entity alignment & provenance
//   - arXiv:2603.21652: TLS certificate SAN correlation with DNS
enum class KgNodeType {
    Domain,
    IPv4,
    IPv6,
    Subnet24,
    Nameserver,
    CnameTarget,
    MailExchange,
    CertSan,
    Resolver,
    Rule,
    Indicator,
    AutonomousSystem
};

// Heterogeneous DNS knowledge graph relation types.
// Distinct edge types enable semantic weighting (HAN, arXiv:1903.07293) and
// multi-relation consensus guards against MintA poisoning (arXiv:2308.11754).
enum class KgEdgeType {
    ResolvesTo,
    DelegatesTo,
    AliasesTo,
    UsesMx,
    ObservedBy,
    SharesCert,
    MatchesRule,
    InSubnet,
    DerivedFrom
};

struct KgNode {
    uint32_t id = 0;
    KgNodeType type = KgNodeType::Domain;
    std::string key;
    double prior_risk = 0.0;      // [0, 1] seed/local risk prior
    double risk_score = 0.0;      // [0, 1] current/propagated research indicator
    bool is_benign_hub = false;   // e.g., public CDN, shared NS, major resolver
    int64_t first_seen_sec = 0;
    int64_t last_seen_sec = 0;
};

struct KgEdge {
    uint32_t src = 0;
    uint32_t dst = 0;
    KgEdgeType type = KgEdgeType::ResolvesTo;
    double weight = 1.0;
    double confidence = 1.0;
    int64_t timestamp_sec = 0;
    std::string source;
};

const char* kg_node_type_name(KgNodeType t);
const char* kg_edge_type_name(KgEdgeType t);

// Pure C++17, zero-dependency heterogeneous DNS knowledge graph library.
// Epistemic invariant (WhiteDNS docs/research/KNOWLEDGE_GRAPH.md):
//   Graph centrality, community membership, fast-flux dispersion, and LBP
//   posteriors are research indicators/anomalies, never standalone confirmation
//   of compromise.
class DnsKnowledgeGraph {
public:
    struct HitsResult {
        std::map<uint32_t, double> hubs;
        std::map<uint32_t, double> authorities;
    };

    struct FluxMetrics {
        int unique_ips = 0;
        int unique_subnets24 = 0;
        double ip_dispersion = 0.0;   // [0, 1] static /24 dispersion (arXiv:1804.06316)
        double jaccard_churn = 0.0;   // [0, 1] 1 - Jaccard(A, B) turnover
        bool flux_indicator = false;  // false if CDN allowlisted or low churn
    };

    uint32_t upsert_node(KgNodeType type,
                         const std::string& key,
                         double prior_risk = 0.0,
                         int64_t ts_sec = 0,
                         bool benign_hub = false);

    void add_edge(uint32_t src,
                  uint32_t dst,
                  KgEdgeType type,
                  double weight = 1.0,
                  double confidence = 1.0,
                  int64_t ts_sec = 0,
                  const std::string& source = "");

    size_t node_count() const;
    size_t edge_count() const;
    std::optional<KgNode> find_node(KgNodeType type, const std::string& key) const;
    std::vector<KgNode> nodes() const;
    std::vector<KgEdge> edges() const;

    // Temporal exponential decay + log-degree hub attenuation.
    // w_eff = weight * confidence * exp(-ln2 * dt / half_life) / (1 + ln(1 + deg(dst)))
    // with additional attenuation when src or dst is flagged is_benign_hub.
    double effective_edge_weight(const KgEdge& e,
                                 int64_t now_sec,
                                 double half_life_sec = 86400.0 * 7.0) const;

    // Weighted directed PageRank with dangling-node mass redistribution (sums to 1.0).
    std::map<uint32_t, double> pagerank(int64_t now_sec,
                                        double damping = 0.85,
                                        int max_iters = 50,
                                        double tol = 1e-7) const;

    // Weighted HITS (Hubs & Authorities), L2-normalized.
    HitsResult hits(int64_t now_sec,
                    int max_iters = 40,
                    double tol = 1e-6) const;

    // Damped Loopy Belief Propagation (arXiv:2501.06912) with Anti-MintA
    // multi-relation consensus guard (arXiv:2308.11754).
    // When require_multi_relation is true, risk > 0.5 is only propagated onto
    // an unseeded node if supported by >= 2 distinct KgEdgeType values.
    std::map<uint32_t, double> propagate_risk_lbp(int64_t now_sec,
                                                  int max_iters = 15,
                                                  double damping = 0.5,
                                                  bool require_multi_relation = true) const;

    // Louvain-style greedy hierarchical modularity optimization (arXiv:0803.0476).
    std::map<uint32_t, int> louvain_communities(int64_t now_sec,
                                                double resolution = 1.0,
                                                int max_passes = 20) const;

    // Weighted undirected Newman modularity Q for a community assignment.
    double modularity(const std::map<uint32_t, int>& comm,
                      int64_t now_sec,
                      double resolution = 1.0) const;

    // Fast-flux static IP-dispersion & Jaccard churn detector (arXiv:1804.06316).
    static FluxMetrics analyze_fast_flux(const std::vector<std::string>& snapshot_a_ips,
                                         const std::vector<std::string>& snapshot_b_ips,
                                         double min_ttl_sec = 0.0,
                                         bool cdn_allowlisted = false);

    // Export IOC-resilient behavioral STIX 2.1 bundle with SROs (arXiv:2608.13050).
    std::string export_stix_sro_bundle(double min_risk = 0.5) const;

    // Summary telemetry JSON snapshot of graph structure, communities, PageRank, and LBP risk.
    std::string to_summary_json(int64_t now_sec) const;

    // Complete JSON export containing every node (community, PageRank, HITS, LBP risk)
    // and every typed edge (weight, confidence, effective_weight, source).
    std::string to_full_json(int64_t now_sec) const;

    // Box-drawn terminal GUI showing summary, Louvain communities, PageRank bars,
    // HITS hub/authority scores, LBP risk, and complete edge table.
    std::string render_gui(int64_t now_sec, const std::string& title = "") const;

private:
    std::vector<KgNode> nodes_;
    std::vector<KgEdge> edges_;
    std::vector<size_t> in_deg_;
    std::map<std::pair<KgNodeType, std::string>, uint32_t> index_;
};

} // namespace whitedns::core

#endif // WHITEDNS_CORE_DNS_KNOWLEDGE_GRAPH_H
