#ifndef WHITEDNS_CORE_THREAT_INTEL_SYNC_H
#define WHITEDNS_CORE_THREAT_INTEL_SYNC_H

#include <functional>
#include <string>
#include <utility>
#include <vector>

namespace whitedns::core {

struct IntelIndicator {
    std::string source;           // "stix2.1", "misp"
    std::string id;
    std::string kind;             // "domain", "ipv4", "ipv6", "url"
    std::string value;
    int confidence = 0;           // 0..100
    std::string valid_from_utc;
    std::string valid_until_utc;
    std::string description;
    std::vector<std::string> labels;
    bool to_ids = true;
};

struct TaxiiRequestSpec {
    std::string url;
    std::vector<std::pair<std::string, std::string>> headers;
};

// Build a TAXII 2.1 collection objects GET request specification.
// Validates that api_root uses the https:// scheme and rejects control characters.
// Sets Accept: application/taxii+json;version=2.1 and adds Authorization only if
// bearer_token is non-empty. Returns an empty spec on invalid input.
// The bearer token is never logged.
TaxiiRequestSpec build_taxii21_objects_request(
    const std::string& api_root,
    const std::string& collection_id,
    const std::string& bearer_token = "",
    const std::string& added_after_utc = "");

// Parse STIX 2.1 indicator SDOs from a STIX Bundle or TAXII 2.1 envelope JSON.
// Extracts domain-name:value, ipv4-addr:value, ipv6-addr:value, and url:value
// pattern clauses, plus confidence, valid_from, valid_until, description, and labels.
// Safely skips non-indicator objects and malformed entries.
std::vector<IntelIndicator> parse_stix21_indicators(const std::string& bundle_json);

// Parse MISP attributes from either {"Event":{"Attribute":[...]}} or
// {"response":{"Attribute":[...]}} JSON payloads.
// Extracts domain, hostname, ip-src, ip-dst, domain|ip (split into domain + IP),
// url, to_ids, category, comment, and timestamp.
std::vector<IntelIndicator> parse_misp_attributes(const std::string& misp_event_json);

// Load and parse STIX 2.1 indicators from a local JSON file.
std::vector<IntelIndicator> load_stix_file(const std::string& path, bool* file_ok = nullptr);

// Load and parse MISP attributes from a local JSON file.
std::vector<IntelIndicator> load_misp_file(const std::string& path, bool* file_ok = nullptr);

// Pluggable HTTPS GET transport callback returning {ok, response_body}.
using HttpGetFn = std::function<std::pair<bool, std::string>(const TaxiiRequestSpec&)>;

// Synchronize indicators from a TAXII 2.1 collection via the supplied HttpGetFn.
// Rejects non-https:// api_root values safely without invoking http_get.
std::vector<IntelIndicator> sync_taxii21_collection(
    const std::string& api_root,
    const std::string& collection_id,
    const HttpGetFn& http_get,
    const std::string& bearer_token = "",
    const std::string& added_after_utc = "");

struct IntelMatch {
    std::string observed;
    std::string match_type;       // "exact", "parent_zone", "ip_exact"
    std::string stage;            // "ANOMALY" or "OBSERVATION" (never auto-confirmed)
    IntelIndicator indicator;
};

// Correlate observed domains and IPs against threat intelligence indicators.
// Honors valid_from_utc and valid_until_utc when now_utc is provided.
// Matched stages are strictly capped at "ANOMALY" or "OBSERVATION".
std::vector<IntelMatch> correlate_intel_indicators(
    const std::vector<std::string>& observed_domains,
    const std::vector<std::string>& observed_ips,
    const std::vector<IntelIndicator>& indicators,
    const std::string& now_utc = "");

} // namespace whitedns::core

#endif // WHITEDNS_CORE_THREAT_INTEL_SYNC_H
