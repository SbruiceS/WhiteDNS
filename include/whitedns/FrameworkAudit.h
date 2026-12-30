#ifndef WHITEDNS_FRAMEWORK_AUDIT_H
#define WHITEDNS_FRAMEWORK_AUDIT_H

#include "whitedns/Analyzer.h"

#include <string>
#include <vector>

namespace whitedns {

struct FrameworkFinding {
    std::string finding_id;
    std::string title;
    std::string status;       // pass, warning, fail, info, error
    std::string severity;     // low, medium, high, critical, info
    std::string message;
    std::string sans_class;
    std::string mitre_id;
    std::string mitre_tactic;
    std::string rfc_ref;
    std::string iana_ref;
    std::string isaca_control;
    std::string change_required;
    Json::Value evidence;
};

struct FrameworkAuditReport {
    std::string domain;
    std::string schema = "whitedns.framework.v1";
    int fault_score = 0;
    std::string posture;      // resilient, degraded, exposed, unknown
    std::vector<FrameworkFinding> findings;
    std::vector<DnsResponse> queries;
};

FrameworkAuditReport run_framework_audit(const std::string& domain,
                                         const std::vector<std::string>& resolvers);

// Unified posture band helper aligned with CLI exit codes.
// Mapping: 0-9 -> "ok", 10-29 -> "warning", 30-69 -> "degraded", 70+ -> "exposed".
std::string posture_from_score(int fault_score);

// Exit code helper aligned with WhiteDNS CLI semantics:
// "ok" (or legacy "resilient") -> 0, "warning" -> 4, "degraded" -> 2, "exposed" -> 3.
int exit_code_from_posture(const std::string& posture);

// Build additive whitedns.grc.workpaper.v2 JSON object with deterministic SHA-256 digest,
// multi-framework crosswalk, unified posture, and manual attestation requirements.
Json::Value build_grc_workpaper_v2(const FrameworkAuditReport& r);

Json::Value framework_audit_to_json(const FrameworkAuditReport& report);
Json::Value framework_workpaper_to_json(const FrameworkAuditReport& report);
void print_framework_audit(const FrameworkAuditReport& report);

} // namespace whitedns

#endif
