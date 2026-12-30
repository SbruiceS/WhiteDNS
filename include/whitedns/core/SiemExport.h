#ifndef WHITEDNS_CORE_SIEM_EXPORT_H
#define WHITEDNS_CORE_SIEM_EXPORT_H

#include <string>
#include <vector>

namespace whitedns::core {

struct SiemEvent {
    std::string timestamp;
    std::string qname;
    std::string qtype_name;
    std::string resolver;
    std::string transport;
    int rcode = 0;
    double rtt_ms = 0.0;
    int ede_code = -1;
    std::string ede_text;
    std::string stage;
    std::string telemetry_mode;
    std::string confidence;
    std::string rule_id;
    std::vector<std::string> answers;
    std::vector<std::string> tags;
};

// Format a single DNS event using Zeek dns.log JSON fields plus WhiteDNS wdns_* extensions.
std::string format_zeek_dns_json(const SiemEvent& ev);

// Format a single DNS event using Sigma / ECS-aligned DNS JSON fields.
std::string format_sigma_json(const SiemEvent& ev);

struct IndicatorRecord {
    std::string rule_id;
    std::string domain;
    std::string stage;
    std::string confidence;
    std::string description;
    std::string valid_from_utc;
    std::vector<std::string> ipv4_targets;
};

// Export a valid STIX 2.1 bundle JSON containing indicator SDOs.
// When confirmed_only is true, non-CONFIRMED indicators are skipped.
std::string export_stix21_bundle(const std::vector<IndicatorRecord>& indicators,
                                 bool confirmed_only = true);

// Export a BIND Response Policy Zone (RPZ) snippet using CNAME . (NXDOMAIN) actions.
// Safely sanitizes domain names and zone names to prevent zone-file injection.
std::string export_bind_rpz(const std::string& rpz_zone,
                            const std::vector<IndicatorRecord>& indicators,
                            bool confirmed_only = true);

struct SuppressionRule {
    std::string rule_id;        // exact rule ID or "*" wildcard
    std::string domain_pattern; // exact domain, "*.suffix", or "*"
    std::string expires_utc;    // ISO-8601 UTC timestamp (empty = no expiry)
    std::string justification;
};

// Return true if any non-expired rule suppresses (rule_id, domain) at now_utc.
bool is_suppressed(const std::string& rule_id,
                   const std::string& domain,
                   const std::string& now_utc,
                   const std::vector<SuppressionRule>& rules);

// Return true if ip matches any exact IP or IPv4 CIDR entry in sinkholes.
bool is_authorized_sinkhole(const std::string& ip,
                            const std::vector<std::string>& sinkholes);

} // namespace whitedns::core

#endif // WHITEDNS_CORE_SIEM_EXPORT_H
