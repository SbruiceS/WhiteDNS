#include "whitedns/core/LiveRuntime.h"
#include "whitedns/DnsTypes.h"

#include <cassert>
#include <cmath>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace {

bool approx(double a, double b, double eps = 1e-6) {
    return std::fabs(a - b) <= eps;
}

std::string read_file(const std::filesystem::path& p) {
    std::ifstream in(p, std::ios::binary);
    std::ostringstream buf;
    buf << in.rdbuf();
    return buf.str();
}

} // namespace

int main() {
    using namespace whitedns;
    using namespace whitedns::core;
    namespace fs = std::filesystem;

    const fs::path tmp_dir = fs::temp_directory_path() / "whitedns_test_live_runtime";
    std::error_code ec;
    fs::remove_all(tmp_dir, ec);
    fs::create_directories(tmp_dir, ec);

    // 1. parse_sinkhole_list
    {
        auto list = parse_sinkhole_list("  10.0.0.1 , 192.0.2.0/24;  \t 203.0.113.5\n\n 198.51.100.0/24  ");
        assert(list.size() == 4);
        assert(list[0] == "10.0.0.1");
        assert(list[1] == "192.0.2.0/24");
        assert(list[2] == "203.0.113.5");
        assert(list[3] == "198.51.100.0/24");
        assert(is_authorized_sinkhole("192.0.2.42", list));
        assert(!is_authorized_sinkhole("8.8.8.8", list));
        assert(parse_sinkhole_list("   , ; \t ").empty());
    }

    // 2. load_suppression_file (line-based + JSON array)
    {
        const fs::path line_file = tmp_dir / "suppress.txt";
        {
            std::ofstream out(line_file);
            out << "# Comment line\n"
                << "\n"
                << "// Another comment\n"
                << "DNS-001 *.internal.example 2030-01-01T00:00:00Z Approved lab host\n"
                << "DNS-002 sink.example - Permanent waiver\n";
        }
        auto rules = load_suppression_file(line_file.string());
        assert(rules.size() == 2);
        assert(rules[0].rule_id == "DNS-001");
        assert(rules[0].domain_pattern == "*.internal.example");
        assert(rules[0].expires_utc == "2030-01-01T00:00:00Z");
        assert(rules[0].justification == "Approved lab host");
        assert(rules[1].expires_utc.empty());
        assert(is_suppressed("DNS-001", "a.internal.example", "2026-06-01T00:00:00Z", rules));
        assert(!is_suppressed("DNS-001", "a.internal.example", "2031-01-01T00:00:00Z", rules));
        assert(is_suppressed("DNS-002", "sink.example", "2099-01-01T00:00:00Z", rules));

        const fs::path json_file = tmp_dir / "suppress.json";
        {
            std::ofstream out(json_file);
            out << "[\n"
                << "  {\"rule_id\": \"WDNS-10\", \"domain_pattern\": \"*.corp.test\", \"expires_utc\": \"2029-12-31T23:59:59Z\", \"justification\": \"Split-horizon \\\"OK\\\"\"},\n"
                << "  {\"rule_id\": \"*\", \"domain_pattern\": \"health.test\", \"expires_utc\": \"\", \"justification\": \"Canary\"}\n"
                << "]\n";
        }
        auto jrules = load_suppression_file(json_file.string());
        assert(jrules.size() == 2);
        assert(jrules[0].rule_id == "WDNS-10");
        assert(jrules[0].justification == "Split-horizon \"OK\"");
        assert(is_suppressed("WDNS-10", "ns1.corp.test", "2026-01-01T00:00:00Z", jrules));
        assert(is_suppressed("ANY-RULE", "health.test", "2026-01-01T00:00:00Z", jrules));
        assert(load_suppression_file((tmp_dir / "missing.txt").string()).empty());
    }

    // 3. run_tunnel_stream_scan (Zeek JSON + Zeek TSV + CSV + <10 INCONCLUSIVE rule)
    {
        // Fewer than 10 queries must strictly return INCONCLUSIVE
        std::istringstream small_in(
            "{\"ts\":1700000000.0,\"query\":\"a1b2c3.tun.example\",\"qtype_name\":\"TXT\",\"rcode\":0}\n"
            "{\"ts\":1700000001.0,\"query\":\"d4e5f6.tun.example\",\"qtype_name\":\"TXT\",\"rcode\":0}\n"
        );
        auto small_rep = run_tunnel_stream_scan(small_in);
        assert(small_rep.total_queries == 2);
        assert(small_rep.passive_telemetry);
        assert(small_rep.stage == "INCONCLUSIVE");
        assert(!small_rep.tunnel_anomaly);

        // Mixed 3-format stream with 12 queries (4 JSON + 4 TSV + 4 CSV)
        std::ostringstream mixed;
        for (int i = 0; i < 4; ++i) {
            mixed << "{\"ts\":" << (1000.0 + i)
                  << ",\"query\":\"zxq987mnb" << i << "plkjh0123456789abcdef.exfil.test\""
                  << ",\"qtype_name\":\"TXT\",\"rcode\":" << (i % 2 == 0 ? 0 : 3) << "}\n";
        }
        mixed << "#separator \\x09\n"
              << "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\ttrans_id\trtt\tquery\tqclass\tqclass_name\tqtype\tqtype_name\trcode_name\trcode\n";
        for (int i = 0; i < 4; ++i) {
            // 16 cols (index 0..15): ts=0, query=9, qtype_name=13, rcode=15
            mixed << (1004.0 + i) << "\tuid\t1.2.3.4\t1234\t8.8.8.8\t53\tudp\t1\t0.01\t"
                  << "qwert" << i << "asdfgzxcvbnm0987654321.exfil.test\t1\tC_INTERNET\t16\tTXT\tNOERROR\t0\n";
        }
        mixed << "qname,qtype,rcode,payload_bytes,timestamp_sec\n";
        for (int i = 0; i < 4; ++i) {
            mixed << "payload" << i << "00112233445566778899.exfil.test,TXT,0,40," << (1008.0 + i) << "\n";
        }
        std::istringstream mixed_in(mixed.str());
        auto rep = run_tunnel_stream_scan(mixed_in);
        assert(rep.total_queries == 12);
        assert(rep.unique_queries == 12);
        assert(rep.passive_telemetry);
        assert(rep.stage != "INCONCLUSIVE");
        assert(approx(rep.non_ip_rr_ratio, 1.0));
        assert(rep.window_sec > 0.0);

        // File scan test + missing file flag
        const fs::path log_path = tmp_dir / "dns.log";
        {
            std::ofstream out(log_path);
            out << mixed.str();
        }
        bool ok = false;
        auto frep = run_tunnel_log_scan(log_path.string(), &ok);
        assert(ok);
        assert(frep.total_queries == 12);

        bool missing_ok = true;
        auto mrep = run_tunnel_log_scan((tmp_dir / "no_such.log").string(), &missing_ok);
        assert(!missing_ok);
        assert(mrep.stage == "INCONCLUSIVE");
    }

    // 4. build_kg_from_records (offline deterministic KG + sinkhole + STIX SRO bundle)
    {
        std::vector<LiveKgRecord> records = {
            {"example.com.", DNS_TYPE_A, "93.184.216.34", "1.1.1.1", 1700000000, 300},
            {"example.com", DNS_TYPE_A, "192.0.2.55", "1.1.1.1", 1700000000, 60}, // authorized sinkhole
            {"example.com", DNS_TYPE_AAAA, "2606:2800:220:1:248:1893:25c8:1946", "1.1.1.1", 1700000000, 300},
            {"example.com", DNS_TYPE_NS, "a.iana-servers.net.", "8.8.8.8", 1700000000, 3600},
            {"example.com", DNS_TYPE_MX, "10 mail.example.com.", "8.8.8.8", 1700000000, 600},
            {"example.com", DNS_TYPE_CNAME, "alias.example.net.", "8.8.8.8", 1700000000, 300}
        };
        auto kg = build_kg_from_records("Example.COM.", records, {"192.0.2.0/24"}, 1700000010);
        assert(kg.domain == "example.com");
        assert(kg.sinkholes_matched == 1);
        assert(kg.edges_added == static_cast<int>(kg.graph.edge_count()));
        assert(kg.edges_added >= 8);

        auto sink_node = kg.graph.find_node(KgNodeType::IPv4, "192.0.2.55");
        assert(sink_node.has_value());
        assert(sink_node->is_benign_hub);
        assert(approx(sink_node->prior_risk, 0.0));

        auto res_node = kg.graph.find_node(KgNodeType::Resolver, "1.1.1.1");
        assert(res_node.has_value() && res_node->is_benign_hub);

        assert(kg.graph.find_node(KgNodeType::Subnet24, "93.184.216.0/24").has_value());
        assert(kg.graph.find_node(KgNodeType::IPv6, "2606:2800:220:1:248:1893:25c8:1946").has_value());
        assert(kg.graph.find_node(KgNodeType::Nameserver, "a.iana-servers.net").has_value());
        assert(kg.graph.find_node(KgNodeType::MailExchange, "mail.example.com").has_value());
        assert(kg.graph.find_node(KgNodeType::CnameTarget, "alias.example.net").has_value());

        assert(kg.summary_json.find("\"node_count\"") != std::string::npos);
        assert(kg.summary_json.find("\"edge_count\"") != std::string::npos);
        assert(kg.summary_json.find("\"benign_hub_count\"") != std::string::npos);
        assert(kg.stix_bundle_json.find("\"type\":\"bundle\"") != std::string::npos);
        assert(kg.stix_bundle_json.find("\"objects\":[") != std::string::npos);
    }

    // 5. default_baseline_path sanitization + save/load JSONL snapshots
    {
        const std::string p1 = default_baseline_path("../../etc/passwd");
        assert(p1.find("..") == std::string::npos);
        assert(p1.find("etc") != std::string::npos);
        assert(p1.find(".whitedns") != std::string::npos);

        const std::string p2 = default_baseline_path("Example.COM");
        assert(p2.find("example.com.jsonl") != std::string::npos);

        const fs::path bpath = tmp_dir / "nested" / "baselines" / "example.com.jsonl";
        BaselineSnapshot s1;
        s1.target = "example.com";
        s1.vantage = "8.8.8.8";
        s1.nxdomain_ratio = 0.25;
        s1.median_rtt_ms = 14.5;
        s1.mad_rtt_ms = 2.0;
        s1.entropy_p95 = 3.4;
        s1.median_ttl = 300.0;
        s1.qtype_dist = {0.4, 0.3, 0.1, 0.2};

        BaselineSnapshot s2 = s1;
        s2.median_rtt_ms = 15.0;
        s2.qtype_dist = {0.35, 0.3, 0.15, 0.2};

        assert(save_baseline_snapshot(bpath.string(), s1));
        assert(save_baseline_snapshot(bpath.string(), s2));

        auto loaded = load_baseline_snapshots(bpath.string());
        assert(loaded.size() == 2);
        assert(loaded[0].target == "example.com");
        assert(loaded[0].vantage == "8.8.8.8");
        assert(approx(loaded[0].nxdomain_ratio, 0.25));
        assert(approx(loaded[0].median_rtt_ms, 14.5));
        assert(approx(loaded[0].median_ttl, 300.0));
        assert(loaded[0].qtype_dist.size() == 4);
        assert(approx(loaded[1].median_rtt_ms, 15.0));
    }

    // 6. export_indicators_stix_file & export_indicators_rpz_file
    {
        std::vector<IndicatorRecord> indicators = {
            {"RULE-1", "bad.example", "CONFIRMED", "high", "Confirmed sinkhole evasion", "2026-12-01T00:00:00Z", {"198.51.100.9"}},
            {"RULE-2", "maybe.example", "ANOMALY", "low", "Unconfirmed anomaly", "2026-12-01T00:00:00Z", {"203.0.113.1"}}
        };

        const fs::path stix_out = tmp_dir / "exports" / "out.stix.json";
        const std::string stix_content = export_indicators_stix_file(indicators, stix_out.string(), true);
        assert(!stix_content.empty());
        assert(stix_content == read_file(stix_out));
        assert(stix_content.find("bad.example") != std::string::npos);
        assert(stix_content.find("maybe.example") == std::string::npos);

        const fs::path rpz_out = tmp_dir / "exports" / "out.rpz";
        const std::string rpz_content = export_indicators_rpz_file("rpz.whitedns.local", indicators, rpz_out.string(), true);
        assert(!rpz_content.empty());
        assert(rpz_content == read_file(rpz_out));
        assert(rpz_content.find("bad.example IN CNAME .") != std::string::npos);
        assert(rpz_content.find("maybe.example") == std::string::npos);
    }

    fs::remove_all(tmp_dir, ec);
    std::cout << "test_live_runtime: all assertions passed\n";
    return 0;
}
