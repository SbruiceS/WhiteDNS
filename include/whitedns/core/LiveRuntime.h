#ifndef WHITEDNS_CORE_LIVE_RUNTIME_H
#define WHITEDNS_CORE_LIVE_RUNTIME_H

#include "whitedns/core/AutomationEngine.h"
#include "whitedns/core/DnsKnowledgeGraph.h"
#include "whitedns/core/SiemExport.h"
#include "whitedns/core/TunnelingGuard.h"

#include <cstdint>
#include <istream>
#include <string>
#include <vector>

namespace whitedns::core {

// ---------------------------------------------------------------------------
// 1. Policy & Allowlist Loaders
// ---------------------------------------------------------------------------

// Splits comma-, semicolon-, or whitespace-separated IPs or CIDRs, trims each
// entry, and skips empty tokens.
std::vector<std::string> parse_sinkhole_list(const std::string& csv);

// Loads suppression rules from either:
//   - Line-based format: <rule_id> <domain_pattern> <expires_utc> <justification...>
//     (comments starting with '#' or '//' are ignored; '-' for expires_utc means no expiry)
//   - Minimal JSON array of objects with fields:
//     rule_id, domain_pattern, expires_utc, justification
// Pure C++17, zero external JSON dependencies.
std::vector<SuppressionRule> load_suppression_file(const std::string& path);

// ---------------------------------------------------------------------------
// 2. Passive Log Ingest into TunnelingGuard::TunnelWindow
// ---------------------------------------------------------------------------

// Scans a passive DNS log file into a TunnelWindow and returns evaluate(true).
// Sets *file_ok (when non-null) to indicate whether the file was opened.
TunnelWindowReport run_tunnel_log_scan(const std::string& path, bool* file_ok = nullptr);

// Scans a passive DNS log stream into a TunnelWindow and returns evaluate(true).
// Automatically detects per line:
//   - Zeek dns.log JSON lines (uses "query", optional "qtype_name", "rcode", "ts")
//   - Zeek dns.log TSV (skips '#' headers; ts=col 0, query=col 9, qtype_name=col 13, rcode=col 15)
//   - Simple CSV: qname,qtype,rcode,payload_bytes,timestamp_sec
// Respects TunnelWindow's strict total_queries < 10 -> INCONCLUSIVE rule.
TunnelWindowReport run_tunnel_stream_scan(std::istream& in);

// ---------------------------------------------------------------------------
// 3. Live DnsKnowledgeGraph Builder
// ---------------------------------------------------------------------------

struct LiveKgRecord {
    std::string qname;
    uint16_t qtype = 0;
    std::string value;
    std::string resolver;
    int64_t timestamp_sec = 0;
    uint32_t ttl = 0;
};

struct LiveKgResult {
    std::string domain;
    DnsKnowledgeGraph graph;
    std::string summary_json;
    std::string stix_bundle_json;
    int queries_sent = 0;
    int edges_added = 0;
    int sinkholes_matched = 0;
};

// Offline deterministic builder for tests and replay pipelines.
// Authorized sinkholes are marked benign_hub=true with prior_risk=0.0 so they
// never inflate risk scores.
LiveKgResult build_kg_from_records(const std::string& domain,
                                   const std::vector<LiveKgRecord>& records,
                                   const std::vector<std::string>& sinkholes = {},
                                   int64_t now_sec = 0);

// Queries A, AAAA, NS, MX, and CNAME across up to 3 resolvers via ResolverEngine
// and constructs a typed DnsKnowledgeGraph with summary JSON and STIX SRO bundle.
LiveKgResult build_live_kg(const std::string& domain,
                           const std::vector<std::string>& resolvers,
                           const std::vector<std::string>& sinkholes = {});

// ---------------------------------------------------------------------------
// 4. Baseline Persistence & DriftDetector Integration
// ---------------------------------------------------------------------------

// Returns $HOME/.whitedns/baselines/<sanitized_domain>.jsonl (or %USERPROFILE%
// on Windows, falling back to "."). Strictly sanitizes domain to [a-zA-Z0-9.-]
// and collapses ".." segments to prevent path traversal.
std::string default_baseline_path(const std::string& domain);

// Creates parent directories safely via std::filesystem and appends one JSONL
// snapshot record. Never invokes std::system.
bool save_baseline_snapshot(const std::string& path, const BaselineSnapshot& snap);

// Loads all valid JSONL baseline snapshots from path.
std::vector<BaselineSnapshot> load_baseline_snapshots(const std::string& path);

struct LiveDriftReport {
    std::string domain;
    std::string resolver;
    std::string baseline_path;
    int history_count = 0;
    ProbeOutcome probe_outcome = ProbeOutcome::Ok;
    NonDismissalVerdict non_dismissal;
    DriftVerdict drift;
    BaselineSnapshot current;
};

// Queries live A, NS, TXT plus a random NX label via ResolverEngine, computes
// drift features, runs classify_probe_outcome() non-dismissal guard, evaluates
// DriftDetector against saved history, and appends the new snapshot ONLY when
// probe_outcome == ProbeOutcome::Ok.
LiveDriftReport run_live_drift_check(const std::string& domain,
                                     const std::string& resolver = "8.8.8.8",
                                     const std::string& baseline_path_override = "");

// ---------------------------------------------------------------------------
// 5. Audit-to-SIEM Export Helpers
// ---------------------------------------------------------------------------

// Exports a STIX 2.1 bundle to out_path (creating parent directories as needed).
// Returns the written JSON string, or empty string on write failure.
std::string export_indicators_stix_file(const std::vector<IndicatorRecord>& indicators,
                                        const std::string& out_path,
                                        bool confirmed_only = true);

// Exports a BIND Response Policy Zone (RPZ) file to out_path (creating parent
// directories as needed). Returns the written zone text, or empty string on failure.
std::string export_indicators_rpz_file(const std::string& rpz_zone,
                                       const std::vector<IndicatorRecord>& indicators,
                                       const std::string& out_path,
                                       bool confirmed_only = true);

} // namespace whitedns::core

#endif // WHITEDNS_CORE_LIVE_RUNTIME_H
