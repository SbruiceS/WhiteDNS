#include "whitedns/core/DnsKnowledgeGraph.h"

#include <cassert>
#include <cmath>
#include <iostream>
#include <set>
#include <string>
#include <vector>

using namespace whitedns::core;

namespace {

bool approx_eq(double a, double b, double eps = 1e-6) {
    return std::fabs(a - b) <= eps;
}

void test_upsert_and_lookup() {
    DnsKnowledgeGraph g;
    assert(g.node_count() == 0);
    assert(g.edge_count() == 0);

    const uint32_t d1 = g.upsert_node(KgNodeType::Domain, "alpha.example", 0.2, 1000, false);
    const uint32_t d1_dup = g.upsert_node(KgNodeType::Domain, "alpha.example", 0.8, 2000, false);
    assert(d1 == d1_dup);
    assert(g.node_count() == 1);

    auto found = g.find_node(KgNodeType::Domain, "alpha.example");
    assert(found.has_value());
    assert(approx_eq(found->prior_risk, 0.8));
    assert(found->first_seen_sec == 1000);
    assert(found->last_seen_sec == 2000);

    assert(!g.find_node(KgNodeType::IPv4, "alpha.example").has_value());

    const uint32_t ip1 = g.upsert_node(KgNodeType::IPv4, "198.51.100.10", 0.0, 1500, false);
    g.add_edge(d1, ip1, KgEdgeType::ResolvesTo, 1.0, 0.9, 1500, "pdns");
    assert(g.edge_count() == 1);
    assert(g.nodes().size() == 2);
    assert(g.edges().size() == 1);

    // Invalid endpoint IDs are safely ignored.
    g.add_edge(999, ip1, KgEdgeType::ResolvesTo);
    assert(g.edge_count() == 1);

    assert(std::string(kg_node_type_name(KgNodeType::Domain)) == "Domain");
    assert(std::string(kg_node_type_name(KgNodeType::AutonomousSystem)) == "AutonomousSystem");
    assert(std::string(kg_edge_type_name(KgEdgeType::SharesCert)) == "SharesCert");
}

void test_temporal_decay_and_hub_attenuation() {
    DnsKnowledgeGraph g;
    const int64_t t0 = 1000000;
    const double half_life = 86400.0 * 7.0;

    const uint32_t d1 = g.upsert_node(KgNodeType::Domain, "a.example", 0.0, t0);
    const uint32_t d2 = g.upsert_node(KgNodeType::Domain, "b.example", 0.0, t0);
    const uint32_t ip_normal = g.upsert_node(KgNodeType::IPv4, "203.0.113.1", 0.0, t0, false);
    const uint32_t ns_hub = g.upsert_node(KgNodeType::Nameserver, "ns1.cdn.example", 0.0, t0, true);

    g.add_edge(d1, ip_normal, KgEdgeType::ResolvesTo, 1.0, 1.0, t0, "feed");
    g.add_edge(d1, ns_hub, KgEdgeType::DelegatesTo, 1.0, 1.0, t0, "feed");
    g.add_edge(d2, ns_hub, KgEdgeType::DelegatesTo, 1.0, 1.0, t0, "feed");

    const auto es = g.edges();
    const double w_now = g.effective_edge_weight(es[0], t0, half_life);
    const double w_half = g.effective_edge_weight(es[0], t0 + static_cast<int64_t>(half_life), half_life);
    assert(approx_eq(w_half, w_now * 0.5, 1e-6));

    // Benign hub edge must be strictly attenuated relative to normal node edge.
    const double w_hub = g.effective_edge_weight(es[1], t0, half_life);
    assert(w_hub < w_now * 0.2);
}

void test_pagerank_and_dangling_nodes() {
    DnsKnowledgeGraph g;
    const int64_t now = 100000;

    // Empty graph.
    assert(g.pagerank(now).empty());

    // Chain d1 -> d2 -> sink (dangling node).
    const uint32_t d1 = g.upsert_node(KgNodeType::Domain, "d1.example", 0.0, now);
    const uint32_t d2 = g.upsert_node(KgNodeType::Domain, "d2.example", 0.0, now);
    const uint32_t sink = g.upsert_node(KgNodeType::IPv4, "198.51.100.5", 0.0, now);
    g.add_edge(d1, d2, KgEdgeType::AliasesTo, 1.0, 1.0, now);
    g.add_edge(d2, sink, KgEdgeType::ResolvesTo, 1.0, 1.0, now);

    const auto pr = g.pagerank(now);
    assert(pr.size() == 3);
    double sum = 0.0;
    for (const auto& kv : pr) {
        assert(kv.second > 0.0);
        sum += kv.second;
    }
    assert(approx_eq(sum, 1.0, 1e-9));
    // Sink receives flow from d2, d2 from d1.
    assert(pr.at(sink) > pr.at(d1));
}

void test_hits_normalization() {
    DnsKnowledgeGraph g;
    const int64_t now = 50000;

    const uint32_t h1 = g.upsert_node(KgNodeType::Domain, "hub1.example", 0.0, now);
    const uint32_t h2 = g.upsert_node(KgNodeType::Domain, "hub2.example", 0.0, now);
    const uint32_t a1 = g.upsert_node(KgNodeType::IPv4, "198.51.100.20", 0.0, now);
    const uint32_t a2 = g.upsert_node(KgNodeType::IPv4, "198.51.100.21", 0.0, now);

    g.add_edge(h1, a1, KgEdgeType::ResolvesTo, 1.0, 1.0, now);
    g.add_edge(h1, a2, KgEdgeType::ResolvesTo, 1.0, 1.0, now);
    g.add_edge(h2, a1, KgEdgeType::ResolvesTo, 1.0, 1.0, now);

    const auto res = g.hits(now);
    double h_norm_sq = 0.0;
    double a_norm_sq = 0.0;
    for (const auto& kv : res.hubs) h_norm_sq += kv.second * kv.second;
    for (const auto& kv : res.authorities) a_norm_sq += kv.second * kv.second;
    assert(approx_eq(std::sqrt(h_norm_sq), 1.0, 1e-5));
    assert(approx_eq(std::sqrt(a_norm_sq), 1.0, 1e-5));
    assert(res.hubs.at(h1) > res.hubs.at(h2));
    assert(res.authorities.at(a1) > res.authorities.at(a2));
}

void test_lbp_and_anti_minta_guard() {
    const int64_t now = 1000000;

    // 1. Single-edge poisoning attempt: unseeded target linked by only 1 edge type.
    {
        DnsKnowledgeGraph g;
        const uint32_t seed = g.upsert_node(KgNodeType::Domain, "bad.example", 0.95, now);
        const uint32_t victim = g.upsert_node(KgNodeType::Domain, "victim.example", 0.0, now);
        g.add_edge(seed, victim, KgEdgeType::ResolvesTo, 2.0, 1.0, now, "single");

        const auto guarded = g.propagate_risk_lbp(now, 15, 0.5, true);
        const auto unguarded = g.propagate_risk_lbp(now, 15, 0.5, false);

        assert(guarded.at(seed) >= 0.95);
        assert(guarded.at(victim) <= 0.5);
        assert(unguarded.at(victim) > 0.5);
    }

    // 2. Multi-relation consensus: unseeded target supported by >= 2 distinct edge types.
    {
        DnsKnowledgeGraph g;
        const uint32_t seed = g.upsert_node(KgNodeType::Domain, "c2.example", 0.95, now);
        const uint32_t peer = g.upsert_node(KgNodeType::Domain, "c2-mirror.example", 0.0, now);
        g.add_edge(seed, peer, KgEdgeType::ResolvesTo, 2.0, 1.0, now, "pdns");
        g.add_edge(seed, peer, KgEdgeType::SharesCert, 2.0, 1.0, now, "ct");

        const auto guarded = g.propagate_risk_lbp(now, 15, 0.5, true);
        assert(guarded.at(peer) > 0.5);
    }

    // 3. No risky seeds => all beliefs remain 0.0.
    {
        DnsKnowledgeGraph g;
        const uint32_t a = g.upsert_node(KgNodeType::Domain, "clean1.example", 0.0, now);
        const uint32_t b = g.upsert_node(KgNodeType::Domain, "clean2.example", 0.0, now);
        g.add_edge(a, b, KgEdgeType::AliasesTo, 1.0, 1.0, now);
        const auto r = g.propagate_risk_lbp(now);
        assert(approx_eq(r.at(a), 0.0));
        assert(approx_eq(r.at(b), 0.0));
    }

    // 4. Benign hub resists contagion even with multiple edge types.
    {
        DnsKnowledgeGraph g;
        const uint32_t seed = g.upsert_node(KgNodeType::Domain, "phish.example", 0.95, now);
        const uint32_t hub = g.upsert_node(KgNodeType::Nameserver, "shared.ns.example", 0.0, now, true);
        g.add_edge(seed, hub, KgEdgeType::DelegatesTo, 1.0, 1.0, now);
        g.add_edge(seed, hub, KgEdgeType::ResolvesTo, 1.0, 1.0, now);
        const auto r = g.propagate_risk_lbp(now, 15, 0.5, true);
        assert(r.at(hub) < 0.3);
    }
}

void test_louvain_and_modularity() {
    DnsKnowledgeGraph g;
    const int64_t now = 1000;

    // Two disjoint triangles: exact modularity = 0.5.
    const uint32_t a0 = g.upsert_node(KgNodeType::Domain, "a0.example", 0.0, now);
    const uint32_t a1 = g.upsert_node(KgNodeType::Domain, "a1.example", 0.0, now);
    const uint32_t a2 = g.upsert_node(KgNodeType::Domain, "a2.example", 0.0, now);
    g.add_edge(a0, a1, KgEdgeType::AliasesTo, 1.0, 1.0, now);
    g.add_edge(a1, a2, KgEdgeType::AliasesTo, 1.0, 1.0, now);
    g.add_edge(a2, a0, KgEdgeType::AliasesTo, 1.0, 1.0, now);

    const uint32_t b0 = g.upsert_node(KgNodeType::Domain, "b0.example", 0.0, now);
    const uint32_t b1 = g.upsert_node(KgNodeType::Domain, "b1.example", 0.0, now);
    const uint32_t b2 = g.upsert_node(KgNodeType::Domain, "b2.example", 0.0, now);
    g.add_edge(b0, b1, KgEdgeType::AliasesTo, 1.0, 1.0, now);
    g.add_edge(b1, b2, KgEdgeType::AliasesTo, 1.0, 1.0, now);
    g.add_edge(b2, b0, KgEdgeType::AliasesTo, 1.0, 1.0, now);

    const auto comm = g.louvain_communities(now);
    assert(comm.size() == 6);
    assert(comm.at(a0) == comm.at(a1) && comm.at(a1) == comm.at(a2));
    assert(comm.at(b0) == comm.at(b1) && comm.at(b1) == comm.at(b2));
    assert(comm.at(a0) != comm.at(b0));

    const double q = g.modularity(comm, now);
    assert(q > 0.4);
}

void test_fast_flux_analysis() {
    // Rotating botnet across 4 distinct /24s with low TTL -> flux_indicator == true.
    const std::vector<std::string> snap_a = {"198.51.100.1", "203.0.113.1"};
    const std::vector<std::string> snap_b = {"192.0.2.1", "198.18.0.1"};
    const auto ff = DnsKnowledgeGraph::analyze_fast_flux(snap_a, snap_b, 60.0, false);
    assert(ff.unique_ips == 4);
    assert(ff.unique_subnets24 == 4);
    assert(approx_eq(ff.ip_dispersion, 1.0));
    assert(approx_eq(ff.jaccard_churn, 1.0));
    assert(ff.flux_indicator == true);

    // Same fast rotation but CDN-allowlisted -> suppressed.
    const auto cdn_sup = DnsKnowledgeGraph::analyze_fast_flux(snap_a, snap_b, 60.0, true);
    assert(cdn_sup.flux_indicator == false);

    // Stable multi-subnet CDN (zero churn) -> suppressed.
    const std::vector<std::string> stable = {"198.51.100.1", "203.0.113.1", "192.0.2.1", "198.18.0.1"};
    const auto cdn_stable = DnsKnowledgeGraph::analyze_fast_flux(stable, stable, 60.0, false);
    assert(approx_eq(cdn_stable.jaccard_churn, 0.0));
    assert(cdn_stable.flux_indicator == false);

    // Single /24 pool -> dispersion == 0.
    const std::vector<std::string> same24_a = {"198.51.100.1", "198.51.100.2"};
    const std::vector<std::string> same24_b = {"198.51.100.3", "198.51.100.4"};
    const auto same24 = DnsKnowledgeGraph::analyze_fast_flux(same24_a, same24_b, 60.0, false);
    assert(same24.unique_subnets24 == 1);
    assert(approx_eq(same24.ip_dispersion, 0.0));
    assert(same24.flux_indicator == false);
}

void test_stix_and_summary_json() {
    DnsKnowledgeGraph g;
    const int64_t now = 200000;
    const uint32_t d = g.upsert_node(KgNodeType::Domain, "evil\"\\test.example", 0.9, now);
    const uint32_t ip = g.upsert_node(KgNodeType::IPv4, "203.0.113.99", 0.0, now);
    const uint32_t low = g.upsert_node(KgNodeType::Domain, "unrelated.example", 0.1, now);
    (void)low;
    g.add_edge(d, ip, KgEdgeType::ResolvesTo, 1.0, 0.95, now, "sensor\"1");

    const std::string stix = g.export_stix_sro_bundle(0.5);
    assert(stix.find("\"type\":\"bundle\"") != std::string::npos);
    assert(stix.find("\"type\":\"domain-name\"") != std::string::npos);
    assert(stix.find("\"type\":\"ipv4-addr\"") != std::string::npos);
    assert(stix.find("\"type\":\"relationship\"") != std::string::npos);
    assert(stix.find("\"relationship_type\":\"resolves-to\"") != std::string::npos);
    // Verify JSON escaping for quotes and backslashes.
    assert(stix.find("evil\\\"\\\\test.example") != std::string::npos);
    assert(stix.find("sensor\\\"1") != std::string::npos);
    // Unrelated low-risk isolated node must be excluded.
    assert(stix.find("unrelated.example") == std::string::npos);

    const std::string summary = g.to_summary_json(now);
    assert(summary.find("\"node_count\":3") != std::string::npos);
    assert(summary.find("\"edge_count\":1") != std::string::npos);
    assert(summary.find("\"top_pagerank\":[") != std::string::npos);
    assert(summary.find("\"top_risk_lbp\":[") != std::string::npos);
}

} // namespace

int main() {
    test_upsert_and_lookup();
    test_temporal_decay_and_hub_attenuation();
    test_pagerank_and_dangling_nodes();
    test_hits_normalization();
    test_lbp_and_anti_minta_guard();
    test_louvain_and_modularity();
    test_fast_flux_analysis();
    test_stix_and_summary_json();

    std::cout << "test_knowledge_graph: ALL PASSED\n";
    return 0;
}
