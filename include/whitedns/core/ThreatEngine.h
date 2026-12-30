#ifndef WHITEDNS_CORE_THREAT_ENGINE_H
#define WHITEDNS_CORE_THREAT_ENGINE_H

#include <cstdint>
#include <string>
#include <vector>

namespace whitedns {
namespace core {

struct ThreatRule {
    const char* id;
    const char* name;
    const char* category;
    const char* rfc;
    const char* vendor; // ITU / Cisco / Nokia / RFC
    const char* severity;
    const char* fp;
    const char* recommend;
    int eval; // 0 catalog-only, else evaluator id
    const char* telemetry_mode = "active_single"; // active_single, active_multi, passive
};

struct ThreatFinding {
    std::string rule_id;
    std::string kind; // OBSERVATION, ANOMALY, FINDING, INCONCLUSIVE
    std::string confidence;
    std::string evidence_strength;
    std::string detail;
    std::string stage = "OBSERVATION"; // OBSERVATION, ANOMALY, FINDING, CONFIRMED, INCONCLUSIVE
    std::string telemetry_mode = "active_single";
};

struct ThreatDetectReport {
    std::string qname;
    std::string evidence_sha256;
    int rules = 0;
    int evaluated = 0;
    int inconclusive = 0;
    std::vector<ThreatFinding> findings;
};

// Map legacy finding kind to standardized evidence stage.
const char* stage_from_kind(const std::string& kind);

// Pure, deterministic, unit-testable defensive helper evaluators (no network calls).
bool is_rebinding_or_metadata_ip(const std::string& ip, uint32_t ttl);
bool is_internal_leak_name(const std::string& qname);
bool is_idn_punycode_risk(const std::string& qname);
// Conservative heuristic — flags ANOMALY/SUSPICIOUS hints only; never claims takeover without verification.
bool is_dangling_cloud_cname_hint(const std::string& cname_target);
std::vector<ThreatFinding> evaluate_email_policy_signals(bool has_spf,
                                                         const std::string& dmarc_policy,
                                                         bool has_mta_sts,
                                                         bool has_tls_rpt,
                                                         bool has_bimi);

const std::vector<ThreatRule>& threat_catalog();
const ThreatRule* find_threat_rule(const std::string& id);
void print_threat_catalog();
void print_threat_categories();
void print_threat_info(const std::string& id);
ThreatDetectReport run_threat_detect(const std::string& qname);
void print_threat_detect(const ThreatDetectReport& report);
void print_threat_explain(const std::string& id);
bool validate_threat_rules();

} // namespace core
} // namespace whitedns

#endif
