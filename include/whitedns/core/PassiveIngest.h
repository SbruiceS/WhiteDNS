#ifndef WHITEDNS_CORE_PASSIVE_INGEST_H
#define WHITEDNS_CORE_PASSIVE_INGEST_H

#include "whitedns/core/DnsKnowledgeGraph.h"
#include "whitedns/core/TunnelingGuard.h"

#include <cstddef>
#include <cstdint>
#include <istream>
#include <string>
#include <unordered_map>
#include <vector>

namespace whitedns::core {

enum class PassiveFormat {
    Unknown,
    ZeekTsv,
    ZeekJson,
    SuricataEve
};

struct PassiveDnsEvent {
    PassiveFormat format = PassiveFormat::Unknown;
    double ts_sec = 0.0;
    std::string client_ip;
    std::string server_ip;
    std::string proto;
    std::string qname;
    std::string qtype_name;
    uint16_t rcode = 0;
    bool is_answer = false;
    bool aa = false;
    bool tc = false;
    std::vector<std::string> answers;
    uint32_t min_ttl = 0;
    size_t payload_bytes = 0;
};

struct PassiveIngestSummary {
    size_t lines_read = 0;
    size_t events_parsed = 0;
    size_t skipped = 0;
    size_t zeek_tsv_count = 0;
    size_t zeek_json_count = 0;
    size_t suricata_eve_count = 0;
    size_t unique_clients = 0;
    size_t unique_queries = 0;
    double nxdomain_ratio = 0.0;
    double non_ip_rr_ratio = 0.0;
    TunnelWindowReport tunnel_report;
    std::string summary_json;
};

struct ZeekTsvSchema {
    std::string separator = "\t";
    std::string set_separator = ",";
    std::string empty_field = "(empty)";
    std::string unset_field = "-";
    std::unordered_map<std::string, size_t> fields;

    bool has_fields() const { return !fields.empty(); }
};

// Parse a Zeek TSV header directive line (#separator, #set_separator,
// #empty_field, #unset_field, #fields, #types, #path, #open, #close).
// Updates schema for recognized directives and returns true on success.
bool parse_zeek_tsv_header(const std::string& line, ZeekTsvSchema& schema);

// Parse a single Zeek TSV data line using the dynamic column mapping in schema.
// Skips '#' comment lines, handles unset ('-') and empty ('(empty)') markers,
// and parses ts, id.orig_h, id.resp_h, proto, query, qtype_name, rcode, AA, TC,
// answers, and TTLs (with qtype / rcode_name fallbacks).
bool parse_zeek_tsv_line(const std::string& line,
                         const ZeekTsvSchema& schema,
                         PassiveDnsEvent& out);

// Parse a single Zeek dns.log JSON line using a pure C++17 JSON parser.
bool parse_zeek_json_line(const std::string& line, PassiveDnsEvent& out);

// Parse a single Suricata EVE JSON DNS line (v1 and v2 schemas).
// Accepts only events with "event_type":"dns" and supports ISO-8601 timestamps
// as well as numeric epoch timestamps.
bool parse_suricata_eve_line(const std::string& line, PassiveDnsEvent& out);

// Auto-detect format per line across Zeek TSV, Zeek JSON, and Suricata EVE JSON.
// Feeds every parsed event into TunnelWindow::evaluate(true) and optionally
// populates graph_out with Domain, IPv4, IPv6, Subnet24, Resolver, and related
// nodes/edges. Authorized sinkhole IPs are tagged as benign hubs to avoid
// cross-domain risk propagation.
PassiveIngestSummary ingest_passive_stream(
    std::istream& in,
    DnsKnowledgeGraph* graph_out = nullptr,
    const std::vector<std::string>& sinkholes = {});

// Open path and ingest via ingest_passive_stream.
// Sets *file_ok (when non-null) to true if the file opened successfully.
PassiveIngestSummary ingest_passive_file(
    const std::string& path,
    bool* file_ok = nullptr,
    DnsKnowledgeGraph* graph_out = nullptr,
    const std::vector<std::string>& sinkholes = {});

} // namespace whitedns::core

#endif // WHITEDNS_CORE_PASSIVE_INGEST_H
