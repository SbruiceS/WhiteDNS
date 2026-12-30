#include "whitedns/core/PassiveIngest.h"

#include <cassert>
#include <cmath>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace {

bool approx(double a, double b, double eps = 1e-3) {
    return std::fabs(a - b) <= eps;
}

void test_zeek_tsv_dynamic_schema() {
    using namespace whitedns::core;

    ZeekTsvSchema schema;
    assert(parse_zeek_tsv_header("#separator \\x09", schema));
    assert(schema.separator == "\t");
    assert(parse_zeek_tsv_header("#set_separator\t,", schema));
    assert(parse_zeek_tsv_header("#empty_field\t(empty)", schema));
    assert(parse_zeek_tsv_header("#unset_field\t-", schema));
    // Intentionally reordered columns (query first, ts last!)
    assert(parse_zeek_tsv_header(
        "#fields\tquery\tqtype_name\trcode\tAA\tTC\tanswers\tTTLs\tid.orig_h\tid.resp_h\tproto\tts",
        schema));
    assert(schema.has_fields());

    // Comment line must be skipped
    PassiveDnsEvent ev;
    assert(!parse_zeek_tsv_line("#types\tstring\tstring\tcount\tbool\tbool\tvector[string]\tvector[interval]\taddr\taddr\tenum\ttime", schema, ev));

    // Full valid row with multiple answers and TTLs
    const std::string row1 =
        "example.com\tA\t0\tT\tF\t93.184.216.34,93.184.216.35\t300.000000,120.500000\t10.0.0.10\t8.8.8.8\tudp\t1700000000.250";
    assert(parse_zeek_tsv_line(row1, schema, ev));
    assert(ev.format == PassiveFormat::ZeekTsv);
    assert(ev.qname == "example.com");
    assert(ev.qtype_name == "A");
    assert(ev.rcode == 0);
    assert(ev.aa == true);
    assert(ev.tc == false);
    assert(ev.is_answer == true);
    assert(ev.answers.size() == 2);
    assert(ev.answers[0] == "93.184.216.34");
    assert(ev.answers[1] == "93.184.216.35");
    assert(ev.min_ttl == 120U);
    assert(ev.client_ip == "10.0.0.10");
    assert(ev.server_ip == "8.8.8.8");
    assert(ev.proto == "UDP");
    assert(approx(ev.ts_sec, 1700000000.250));

    // Row with unset (-) and (empty) markers
    const std::string row2 =
        "missing.example\tAAAA\t3\tF\tF\t-\t(empty)\t10.0.0.11\t1.1.1.1\tudp\t1700000001.0\r";
    assert(parse_zeek_tsv_line(row2, schema, ev));
    assert(ev.qname == "missing.example");
    assert(ev.qtype_name == "AAAA");
    assert(ev.rcode == 3);
    assert(ev.answers.empty());
    assert(ev.min_ttl == 0U);
    assert(ev.is_answer == true); // rcode explicitly set
    assert(ev.client_ip == "10.0.0.11");
    assert(ev.server_ip == "1.1.1.1");

    // Pipe-separated custom separator
    ZeekTsvSchema pipe_schema;
    assert(parse_zeek_tsv_header("#separator \\x7c", pipe_schema));
    assert(pipe_schema.separator == "|");
    assert(parse_zeek_tsv_header("#fields|ts|id.orig_h|id.resp_h|proto|query|qtype_name|rcode_name|answers|TTLs", pipe_schema));
    const std::string row3 = "1700000010.0|192.168.1.5|9.9.9.9|tcp|txt.example|TXT|NOERROR|\"hello world\"|60.0";
    assert(parse_zeek_tsv_line(row3, pipe_schema, ev));
    assert(ev.proto == "TCP");
    assert(ev.qtype_name == "TXT");
    assert(ev.rcode == 0);
    assert(ev.answers.size() == 1);
    assert(ev.min_ttl == 60U);
    assert(ev.payload_bytes == ev.answers[0].size());

    // Empty query rejected
    assert(!parse_zeek_tsv_line("-\tA\t0\tF\tF\t-\t-\t10.0.0.1\t8.8.8.8\tudp\t1700000002.0", schema, ev));
}

void test_zeek_json_and_escapes() {
    using namespace whitedns::core;

    PassiveDnsEvent ev;
    const std::string line =
        R"({"ts":1700000100.5,"id.orig_h":"10.1.2.3","id.resp_h":"1.1.1.1","proto":"udp","query":"api.example.org","qtype_name":"TXT","rcode":0,"AA":true,"TC":false,"answers":["v=spf1 \"quoted\" \\path","ok"],"TTLs":[600,300.0]})";
    assert(parse_zeek_json_line(line, ev));
    assert(ev.format == PassiveFormat::ZeekJson);
    assert(approx(ev.ts_sec, 1700000100.5));
    assert(ev.client_ip == "10.1.2.3");
    assert(ev.server_ip == "1.1.1.1");
    assert(ev.proto == "UDP");
    assert(ev.qname == "api.example.org");
    assert(ev.qtype_name == "TXT");
    assert(ev.rcode == 0);
    assert(ev.aa == true);
    assert(ev.tc == false);
    assert(ev.is_answer == true);
    assert(ev.answers.size() == 2);
    assert(ev.answers[0] == "v=spf1 \"quoted\" \\path");
    assert(ev.answers[1] == "ok");
    assert(ev.min_ttl == 300U);
    assert(ev.payload_bytes == ev.answers[0].size() + ev.answers[1].size());

    // Malformed JSON and Suricata EVE lines rejected by parse_zeek_json_line
    assert(!parse_zeek_json_line("{not valid json", ev));
    assert(!parse_zeek_json_line(
        R"({"event_type":"dns","timestamp":1700000100,"src_ip":"10.0.0.1","dest_ip":"8.8.8.8","proto":"UDP","dns":{"type":"query","rrname":"a.com","rrtype":"A"}})",
        ev));
}

void test_suricata_eve_v1_v2() {
    using namespace whitedns::core;

    PassiveDnsEvent ev;

    // Suricata v1 with ISO-8601 +0000 offset
    const std::string v1 =
        R"({"timestamp":"2026-04-01T12:34:56.789000+0000","event_type":"dns","src_ip":"10.0.0.20","dest_ip":"8.8.4.4","proto":"UDP","dns":{"type":"answer","rrname":"v1.example.com","rrtype":"A","rcode":"NOERROR","rdata":"203.0.113.10","ttl":45}})";
    assert(parse_suricata_eve_line(v1, ev));
    assert(ev.format == PassiveFormat::SuricataEve);
    assert(ev.ts_sec > 1775000000.0 && ev.ts_sec < 1776000000.0);
    assert(ev.client_ip == "10.0.0.20");
    assert(ev.server_ip == "8.8.4.4");
    assert(ev.proto == "UDP");
    assert(ev.qname == "v1.example.com");
    assert(ev.qtype_name == "A");
    assert(ev.is_answer == true);
    assert(ev.rcode == 0);
    assert(ev.answers.size() == 1 && ev.answers[0] == "203.0.113.10");
    assert(ev.min_ttl == 45U);

    // Suricata v2 with answers[] array, numeric epoch, NXDOMAIN / flags
    const std::string v2 =
        R"({"timestamp":1700000200.125,"event_type":"dns","src_ip":"10.0.0.21","dest_ip":"9.9.9.9","proto":"tcp","dns":{"type":"answer","rrname":"v2.example.net","rrtype":"A","rcode":"NOERROR","aa":true,"tc":false,"answers":[{"rrtype":"CNAME","rdata":"alias.example.net","ttl":90},{"rrtype":"A","rdata":"198.51.100.7","ttl":30}]}})";
    assert(parse_suricata_eve_line(v2, ev));
    assert(ev.format == PassiveFormat::SuricataEve);
    assert(approx(ev.ts_sec, 1700000200.125));
    assert(ev.aa == true && ev.tc == false);
    assert(ev.answers.size() == 2);
    assert(ev.answers[0] == "alias.example.net");
    assert(ev.answers[1] == "198.51.100.7");
    assert(ev.min_ttl == 30U);

    // Suricata v2 with timezone offset +02:00 and NXDOMAIN
    const std::string v2_nx =
        R"({"timestamp":"2026-04-01T14:34:56.789000+02:00","event_type":"dns","src_ip":"10.0.0.22","dest_ip":"9.9.9.9","proto":"UDP","dns":{"type":"query","rrname":"nope.example.net","rrtype":"TXT","rcode":"NXDOMAIN"}})";
    assert(parse_suricata_eve_line(v2_nx, ev));
    assert(ev.is_answer == false);
    assert(ev.rcode == 3);
    assert(ev.qtype_name == "TXT");

    // Same instant as v1 (+0000 vs +02:00)
    PassiveDnsEvent ev_v1;
    assert(parse_suricata_eve_line(v1, ev_v1));
    assert(approx(ev.ts_sec, ev_v1.ts_sec, 1e-3));

    // Non-DNS event_type must be rejected
    assert(!parse_suricata_eve_line(
        R"({"timestamp":"2026-04-01T12:00:00Z","event_type":"flow","src_ip":"10.0.0.1","dest_ip":"8.8.8.8","proto":"TCP"})",
        ev));
}

void test_mixed_stream_graph_and_sinkhole() {
    using namespace whitedns::core;

    std::ostringstream ss;
    // Zeek TSV header + 2 rows
    ss << "#separator \\x09\n";
    ss << "#fields\tts\tid.orig_h\tid.resp_h\tproto\tquery\tqtype_name\trcode\tAA\tTC\tanswers\tTTLs\n";
    ss << "1700001000.0\t10.0.0.1\t8.8.8.8\tudp\texample.com\tA\t0\tT\tF\t93.184.216.34\t300\n";
    ss << "1700001001.0\t10.0.0.2\t8.8.8.8\tudp\tblocked.bad\tA\t0\tF\tF\t192.0.2.55\t60\n";
    // Non-DNS Suricata event (must be skipped)
    ss << R"({"timestamp":"2026-04-01T12:00:00Z","event_type":"http","src_ip":"10.0.0.9"})" << "\n";
    // Zeek JSON row
    ss << R"({"ts":1700001002.0,"id.orig_h":"10.0.0.3","id.resp_h":"1.1.1.1","proto":"udp","query":"mail.example.com","qtype_name":"MX","rcode":0,"answers":["mx1.example.com"],"TTLs":[180]})" << "\n";
    // Suricata EVE row (NXDOMAIN)
    ss << R"({"timestamp":1700001003.0,"event_type":"dns","src_ip":"10.0.0.1","dest_ip":"1.1.1.1","proto":"UDP","dns":{"type":"answer","rrname":"dga123.example","rrtype":"TXT","rcode":"NXDOMAIN"}})" << "\n";
    // Blank line
    ss << "\n";

    std::istringstream in(ss.str());
    DnsKnowledgeGraph kg;
    const std::vector<std::string> sinkholes = {"192.0.2.0/24"};

    PassiveIngestSummary sum = ingest_passive_stream(in, &kg, sinkholes);
    assert(sum.lines_read == 8);
    assert(sum.events_parsed == 4);
    assert(sum.skipped == 4); // 2 headers + 1 non-DNS http + 1 blank line
    assert(sum.zeek_tsv_count == 2);
    assert(sum.zeek_json_count == 1);
    assert(sum.suricata_eve_count == 1);
    assert(sum.unique_clients == 3);
    assert(sum.unique_queries == 4);
    assert(approx(sum.nxdomain_ratio, 0.25));
    assert(approx(sum.non_ip_rr_ratio, 0.50));
    // < 10 queries => strict epistemic discipline keeps INCONCLUSIVE
    assert(sum.tunnel_report.passive_telemetry == true);
    assert(sum.tunnel_report.stage == "INCONCLUSIVE");
    assert(sum.tunnel_report.tunnel_anomaly == false);
    assert(sum.summary_json.find("\"events_parsed\":4") != std::string::npos);
    assert(sum.summary_json.find("\"stage\":\"INCONCLUSIVE\"") != std::string::npos);

    // Knowledge graph assertions
    assert(kg.find_node(KgNodeType::Domain, "example.com").has_value());
    assert(kg.find_node(KgNodeType::IPv4, "93.184.216.34").has_value());
    assert(kg.find_node(KgNodeType::Subnet24, "93.184.216.0/24").has_value());
    assert(kg.find_node(KgNodeType::Resolver, "8.8.8.8").has_value());
    assert(kg.find_node(KgNodeType::Resolver, "1.1.1.1").has_value());
    assert(kg.find_node(KgNodeType::MailExchange, "mx1.example.com").has_value());

    // Authorized sinkhole must be flagged benign_hub
    auto sink_node = kg.find_node(KgNodeType::IPv4, "192.0.2.55");
    assert(sink_node.has_value());
    assert(sink_node->is_benign_hub == true);
    auto non_sink = kg.find_node(KgNodeType::IPv4, "93.184.216.34");
    assert(non_sink.has_value());
    assert(non_sink->is_benign_hub == false);
}

void test_tunneling_detection_and_file_ingest() {
    using namespace whitedns::core;

    std::ostringstream ss;
    // 12 unique high-entropy long-label TXT NXDOMAIN queries over 6 seconds
    const std::vector<std::string> labels = {
        "a7f9k2m4p8q1r3t5v7w9x2z4b6c8d0e2f4g6h8j1k3m5n7p9",
        "z9x8c7v6b5n4m3l2k1j0h9g8f7d6s5a4p3o2i1u0y9t8r7e6",
        "q1w2e3r4t5y6u7i8o9p0a1s2d3f4g5h6j7k8l9z0x1c2v3b4",
        "m4n6b8v1c3x5z7l9k2j4h6g8f0d2s4a6p8o1i3u5y7t9r2e4",
        "k9j7h5g3f1d8s6a4p2o9i7u5y3t1r8e6w4q2z9x7c5v3b1n8",
        "p0o9i8u7y6t5r4e3w2q1m0n9b8v7c6x5z4l3k2j1h0g9f8d7",
        "x2c4v6b8n0m1l3k5j7h9g2f4d6s8a0p1o3i5u7y9t2r4e6w8",
        "d3f5g7h9j1k3l5z7x9c1v3b5n7m9q2w4e6r8t0y2u4i6o8p0",
        "w8e6r4t2y0u8i6o4p2a0s8d6f4g2h0j8k6l4z2x0c8v6b4n2",
        "t1r3e5w7q9a2s4d6f8g0h2j4k6l8z1x3c5v7b9n1m3p5o7i9",
        "v9b7n5m3k1j9h7g5f3d1s9a7p5o3i1u9y7t5r3e1w9q7z5x3",
        "g0f2d4s6a8p0o2i4u6y8t0r2e4w6q8z0x2c4v6b8n0m2l4k6"
    };
    for (size_t i = 0; i < labels.size(); ++i) {
        ss << R"({"ts":)" << (1700002000.0 + static_cast<double>(i) * 0.5)
           << R"(,"id.orig_h":"10.9.9.9","id.resp_h":"8.8.8.8","proto":"udp","query":")"
           << labels[i] << R"(.tun.example.com","qtype_name":"TXT","rcode":3})" << "\n";
    }

    const std::string tmp_path = "/tmp/whitedns_test_passive_ingest.log";
    {
        std::ofstream ofs(tmp_path, std::ios::out | std::ios::binary);
        assert(ofs.is_open());
        ofs << ss.str();
    }

    bool ok = false;
    PassiveIngestSummary sum = ingest_passive_file(tmp_path, &ok);
    std::remove(tmp_path.c_str());

    assert(ok == true);
    assert(sum.events_parsed == 12);
    assert(sum.unique_queries == 12);
    assert(approx(sum.nxdomain_ratio, 1.0));
    assert(approx(sum.non_ip_rr_ratio, 1.0));
    assert(sum.tunnel_report.passive_telemetry == true);
    assert(sum.tunnel_report.stage == "ANOMALY");
    assert(sum.tunnel_report.tunnel_anomaly == true);

    // Non-existent file sets file_ok = false cleanly
    bool missing_ok = true;
    PassiveIngestSummary missing = ingest_passive_file("/tmp/definitely_missing_whitedns_file_12345.log", &missing_ok);
    assert(missing_ok == false);
    assert(missing.events_parsed == 0);
    assert(missing.tunnel_report.stage == "INCONCLUSIVE");
    assert(!missing.summary_json.empty());
}

} // namespace

int main() {
    test_zeek_tsv_dynamic_schema();
    test_zeek_json_and_escapes();
    test_suricata_eve_v1_v2();
    test_mixed_stream_graph_and_sinkhole();
    test_tunneling_detection_and_file_ingest();
    std::cout << "test_passive_ingest: ALL PASSED\n";
    return 0;
}
