#include "whitedns/FrameworkAudit.h"

#include "whitedns/DnsClient.h"
#include "whitedns/Dnssec.h"
#include "whitedns/IanaDns.h"
#include "whitedns/core/DohClient.h"
#include "whitedns/core/Transport.h"
#include "whitedns/core/Wire.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <map>
#include <set>
#include <ctime>
#include <sstream>

namespace whitedns {
namespace {

FrameworkFinding make_finding(const std::string& id,
                              const std::string& title,
                              const std::string& status,
                              const std::string& severity,
                              const std::string& message,
                              const std::string& sans,
                              const std::string& mitre,
                              const std::string& tactic,
                              const std::string& rfc,
                              const std::string& isaca,
                              const std::string& change = "") {
    FrameworkFinding f;
    f.finding_id = id;
    f.title = title;
    f.status = status;
    f.severity = severity;
    f.message = message;
    f.sans_class = sans;
    f.mitre_id = mitre;
    f.mitre_tactic = tactic;
    f.rfc_ref = rfc;
    f.iana_ref = "IANA DNS Parameters RR TYPE / RCODE registries";
    f.isaca_control = isaca;
    f.change_required = change;
    f.evidence = Json::Value(Json::objectValue);
    return f;
}

std::vector<const DnsResponse*> of_type(const std::vector<DnsResponse>& queries, uint16_t type) {
    std::vector<const DnsResponse*> out;
    for (const auto& q : queries) {
        if (q.query_type == type) out.push_back(&q);
    }
    return out;
}

std::set<std::string> values(const std::vector<DnsResponse>& queries, uint16_t type) {
    std::set<std::string> out;
    for (const auto& q : queries) {
        if (q.error) continue;
        auto take = [&](const std::vector<DnsRecord>& recs) {
            for (const auto& rec : recs) {
                if (rec.type == type) out.insert(rec.value);
            }
        };
        if (q.query_type == type || type == DNS_TYPE_DS || type == DNS_TYPE_DNSKEY || type == DNS_TYPE_RRSIG) {
            take(q.answers);
            take(q.authority);
        }
    }
    return out;
}

std::string ipv4_slash16(const std::string& ip) {
    auto pos = ip.find('.');
    if (pos == std::string::npos) return {};
    auto pos2 = ip.find('.', pos + 1);
    if (pos2 == std::string::npos) return {};
    return ip.substr(0, pos2);
}

bool ends_with_domain(const std::string& host, const std::string& domain) {
    std::string h = host;
    if (!h.empty() && h.back() == '.') h.pop_back();
    std::string d = domain;
    if (!d.empty() && d.back() == '.') d.pop_back();
    if (h.size() < d.size()) return false;
    if (h == d) return true;
    return h.size() > d.size() && h.compare(h.size() - d.size(), d.size(), d) == 0 && h[h.size() - d.size() - 1] == '.';
}

double shannon_entropy(const std::string& text) {
    if (text.empty()) return 0.0;
    int freq[256] = {};
    for (unsigned char c : text) freq[c]++;
    double ent = 0.0;
    const double n = static_cast<double>(text.size());
    for (int f : freq) {
        if (!f) continue;
        double p = static_cast<double>(f) / n;
        ent -= p * std::log2(p);
    }
    return ent;
}

std::string provider_label(const std::string& ns) {
    std::string s = ns;
    if (!s.empty() && s.back() == '.') s.pop_back();
    auto pos = s.find_last_of('.');
    if (pos == std::string::npos || pos == 0) return s;
    auto prev = s.find_last_of('.', pos - 1);
    if (prev == std::string::npos) return s.substr(pos + 1);
    return s.substr(prev + 1);
}

bool looks_spf(const std::string& txt) {
    return txt.find("v=spf1") != std::string::npos;
}

bool looks_dmarc(const std::string& txt) {
    return txt.find("v=DMARC1") != std::string::npos;
}

std::string trim_trailing_dot(std::string s) {
    while (!s.empty() && s.back() == '.') s.pop_back();
    return s;
}

std::string trim_ascii_ws(const std::string& s) {
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) ++start;
    size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) --end;
    return s.substr(start, end - start);
}

// Conservative local heuristic mirroring ThreatEngine::is_dangling_cloud_cname_hint
// (kept local so whitedns_test_research does not require linking ThreatEngine.cpp).
bool is_dangling_cloud_cname_hint_local(const std::string& cname_target) {
    std::string t = trim_trailing_dot(cname_target);
    std::transform(t.begin(), t.end(), t.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (t.empty()) return false;

    static const char* kCloudSuffixes[] = {
        "s3.amazonaws.com",
        "elasticbeanstalk.com",
        "azurewebsites.net",
        "trafficmanager.net",
        "cloudapp.azure.com",
        "cloudapp.net",
        "blob.core.windows.net",
        "github.io",
        "herokuapp.com",
        "herokudns.com",
        "netlify.app",
        "vercel.app",
        "pages.dev",
        "myshopify.com",
        "zendesk.com",
        "surge.sh",
        "bitbucket.io",
        "gitlab.io",
        "pantheonsite.io",
        "ghost.io",
        "readme.io",
        "statuspage.io"
    };
    for (const char* sfx : kCloudSuffixes) {
        if (ends_with_domain(t, sfx)) return true;
    }
    return false;
}

std::string extract_dmarc_policy(const std::string& txt) {
    std::stringstream ss(txt);
    std::string part;
    while (std::getline(ss, part, ';')) {
        std::string item = trim_ascii_ws(part);
        auto eq = item.find('=');
        if (eq == std::string::npos) continue;
        std::string key = trim_ascii_ws(item.substr(0, eq));
        std::transform(key.begin(), key.end(), key.begin(),
                       [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        if (key == "p") {
            std::string val = trim_ascii_ws(item.substr(eq + 1));
            std::transform(val.begin(), val.end(), val.begin(),
                           [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
            return val;
        }
    }
    return "";
}

int severity_points(const std::string& severity, const std::string& status) {
    if (status == "pass" || status == "info") return 0;
    if (severity == "critical") return 40;
    if (severity == "high") return 25;
    if (severity == "medium") return 15;
    if (severity == "low") return 8;
    return 5;
}

std::string to_lower_ascii(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

std::string iso8601_utc_now() {
    std::time_t now = std::time(nullptr);
    std::tm utc_tm{};
#if defined(_WIN32)
    gmtime_s(&utc_tm, &now);
#else
    gmtime_r(&now, &utc_tm);
#endif
    std::ostringstream out;
    out << std::put_time(&utc_tm, "%Y-%m-%dT%H:%M:%SZ");
    return out.str();
}

// Self-contained RFC 6234 / FIPS 180-4 SHA-256 hex digest (zero external deps).
std::string sha256_hex(const std::string& input) {
    static const uint32_t k[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
    };
    auto rotr = [](uint32_t x, uint32_t n) -> uint32_t { return (x >> n) | (x << (32u - n)); };

    std::vector<uint8_t> msg(input.begin(), input.end());
    const uint64_t bit_len = static_cast<uint64_t>(msg.size()) * 8ULL;
    msg.push_back(0x80u);
    while ((msg.size() % 64u) != 56u) msg.push_back(0x00u);
    for (int i = 7; i >= 0; --i) {
        msg.push_back(static_cast<uint8_t>((bit_len >> (i * 8)) & 0xffu));
    }

    uint32_t h[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };

    for (size_t chunk = 0; chunk < msg.size(); chunk += 64u) {
        uint32_t w[64] = {};
        for (size_t i = 0; i < 16u; ++i) {
            size_t j = chunk + i * 4u;
            w[i] = (static_cast<uint32_t>(msg[j]) << 24) |
                   (static_cast<uint32_t>(msg[j + 1u]) << 16) |
                   (static_cast<uint32_t>(msg[j + 2u]) << 8) |
                   static_cast<uint32_t>(msg[j + 3u]);
        }
        for (size_t i = 16u; i < 64u; ++i) {
            uint32_t s0 = rotr(w[i - 15u], 7u) ^ rotr(w[i - 15u], 18u) ^ (w[i - 15u] >> 3);
            uint32_t s1 = rotr(w[i - 2u], 17u) ^ rotr(w[i - 2u], 19u) ^ (w[i - 2u] >> 10);
            w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
        uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
        for (size_t i = 0; i < 64u; ++i) {
            uint32_t S1 = rotr(e, 6u) ^ rotr(e, 11u) ^ rotr(e, 25u);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t temp1 = hh + S1 + ch + k[i] + w[i];
            uint32_t S0 = rotr(a, 2u) ^ rotr(a, 13u) ^ rotr(a, 22u);
            uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t temp2 = S0 + maj;
            hh = g;
            g = f;
            f = e;
            e = d + temp1;
            d = c;
            c = b;
            b = a;
            a = temp1 + temp2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }

    std::ostringstream out;
    out << std::hex << std::setfill('0');
    for (uint32_t word : h) {
        out << std::setw(8) << word;
    }
    return out.str();
}

std::string canonical_audit_payload(const FrameworkAuditReport& r) {
    std::ostringstream out;
    out << "domain=" << r.domain << "\n"
        << "schema=" << r.schema << "\n"
        << "fault_score=" << r.fault_score << "\n";
    for (const auto& f : r.findings) {
        out << f.finding_id << "|" << f.status << "|" << f.severity << "|"
            << f.rfc_ref << "|" << f.mitre_id << "|" << f.isaca_control << "|"
            << f.message << "\n";
    }
    return out.str();
}

std::string conclusion_from_statuses(const std::vector<std::string>& statuses, bool manual_only) {
    if (manual_only && statuses.empty()) return "manual_review_required";
    bool fail = false;
    bool warn = false;
    for (const auto& s : statuses) {
        if (s == "fail") fail = true;
        if (s == "warning") warn = true;
    }
    if (fail) return "ineffective";
    if (warn) return "partially_effective";
    if (statuses.empty()) return "manual_review_required";
    return "effective";
}

} // namespace

std::string posture_from_score(int fault_score) {
    if (fault_score < 10) return "ok";
    if (fault_score < 30) return "warning";
    if (fault_score < 70) return "degraded";
    return "exposed";
}

int exit_code_from_posture(const std::string& posture) {
    std::string p = to_lower_ascii(posture);
    if (p == "ok" || p == "resilient") return 0;
    if (p == "warning") return 4;
    if (p == "degraded") return 2;
    if (p == "exposed") return 3;
    return 1;
}

Json::Value build_grc_workpaper_v2(const FrameworkAuditReport& r) {
    const std::string unified_posture = posture_from_score(r.fault_score);
    const int rec_exit = exit_code_from_posture(unified_posture);
    const std::string digest = sha256_hex(canonical_audit_payload(r));

    Json::Value root(Json::objectValue);
    root["schema"] = "whitedns.grc.workpaper.v2";
    root["tool"] = "WhiteDNS";
    root["generated_at_utc"] = iso8601_utc_now();
    root["evidence_mode"] = "active_multi_resolver";
    root["source_audit_digest"] = digest;
    root["posture"] = unified_posture;
    root["fault_score"] = r.fault_score;
    root["recommended_exit_code"] = rec_exit;

    Json::Value integrity(Json::objectValue);
    integrity["algorithm"] = "sha256";
    integrity["source_audit_digest"] = digest;
    root["evidence_integrity"] = integrity;

    Json::Value engagement(Json::objectValue);
    engagement["subject"] = r.domain;
    engagement["scope"] = "external-authoritative";
    engagement["evidence_mode"] = "active_multi_resolver";
    engagement["posture"] = unified_posture;
    engagement["fault_score"] = r.fault_score;
    engagement["recommended_exit_code"] = rec_exit;
    engagement["attestation_notice"] =
        "Automated external probes cannot verify internal controls (e.g., PDNS, DNS query log retention, RPZ egress enforcement, key custody, internal DNSSEC validation).";
    root["engagement"] = engagement;

    struct CrosswalkDef {
        const char* framework;
        std::vector<const char*> controls;
        const char* evidence_mode;
        std::vector<const char*> finding_ids;
        bool manual_only;
        const char* notes;
    };

    const CrosswalkDef defs[] = {
        {
            "NIST SP 800-81r3",
            {"Authoritative DNSSEC", "Recursive/Authoritative Hardening", "Encrypted DNS (DoT/DoH/DoQ)", "DNS Hygiene (CNAME/Lame/Glue)"},
            "active_multi_resolver",
            {"RFC-SOA-001", "IANA-NS-002", "SANS-DNSSEC-009", "RFC-AXFR-014", "RFC-LAME-015", "RFC-GLUE-016", "RFC-CNAME-017"},
            false,
            "March 2026 Secure DNS Deployment Guide; internal recursive resolver settings and QNAME minimization require manual attestation."
        },
        {
            "NIST SP 800-53r5",
            {"SC-20", "SC-21", "SC-22", "SC-7", "SC-8", "SI-3", "SI-4", "AU-2", "AU-3", "AU-6", "CM-6", "CM-7", "RA-5"},
            "active_multi_resolver",
            {"RFC-SOA-001", "IANA-NS-002", "RFC-ADDR-003", "RFC-MX-004", "RFC-MAILAUTH-005", "MITRE-T1071-006",
             "SANS-POISON-007", "SANS-FLUX-008", "SANS-DNSSEC-009", "RFC-CAA-010", "IANA-RCODE-011",
             "SANS-NX-012", "SANS-WILD-013", "RFC-AXFR-014", "RFC-LAME-015", "RFC-GLUE-016", "RFC-CNAME-017"},
            false,
            "Direct controls SC-20/SC-22 partially evidenced externally; SC-21, SC-8, SI-3, AU-2/AU-3/AU-6 require internal evidence."
        },
        {
            "NIST CSF 2.0",
            {"GV.OC", "ID.AM", "ID.RA", "PR.DS", "PR.PS", "PR.IR", "DE.CM", "DE.AE", "RC.RP"},
            "active_multi_resolver",
            {"RFC-SOA-001", "IANA-NS-002", "RFC-MAILAUTH-005", "SANS-POISON-007", "SANS-DNSSEC-009",
             "RFC-CAA-010", "IANA-RCODE-011", "RFC-AXFR-014", "RFC-LAME-015", "RFC-CNAME-017"},
            false,
            "CSWP 29 6-function alignment spanning Govern, Identify, Protect, Detect, Respond, and Recover."
        },
        {
            "CIS Controls v8.1",
            {"1.1", "8.2", "8.6", "9.2"},
            "manual_review_required",
            {"RFC-CNAME-017", "SANS-POISON-007", "MITRE-T1071-006"},
            true,
            "Safeguard 9.2 (DNS filtering) and 8.6 (DNS query audit logging) require internal resolver and SIEM attestation."
        },
        {
            "EU NIS2",
            {"Directive (EU) 2022/2555", "Implementing Regulation (EU) 2024/2690", "ENISA DNSSEC Good Practices"},
            "active_multi_resolver",
            {"IANA-NS-002", "SANS-DNSSEC-009", "RFC-AXFR-014", "RFC-LAME-015", "RFC-GLUE-016", "IANA-RCODE-011"},
            false,
            "Covers DNS availability, authoritative resilience, and DNSSEC origin authentication best practices."
        },
        {
            "ITU-T X.800/X.805",
            {"Services/Control/DataIntegrity", "Services/Control/Availability", "Services/Management/AccessControl", "Services/Control/Confidentiality"},
            "active_multi_resolver",
            {"IANA-NS-002", "SANS-DNSSEC-009", "RFC-AXFR-014", "RFC-LAME-015", "SANS-POISON-007"},
            false,
            "3D security matrix mapping DNS data integrity, availability, access control, and communication security."
        }
    };

    Json::Value crosswalk(Json::arrayValue);
    Json::Value frameworks_mapped(Json::arrayValue);
    for (const auto& def : defs) {
        frameworks_mapped.append(def.framework);
        Json::Value entry(Json::objectValue);
        entry["framework"] = def.framework;
        entry["evidence_mode"] = def.evidence_mode;
        entry["notes"] = def.notes;

        Json::Value ctrl_arr(Json::arrayValue);
        for (const char* c : def.controls) ctrl_arr.append(c);
        entry["controls"] = ctrl_arr;

        Json::Value mapped(Json::arrayValue);
        std::vector<std::string> statuses;
        for (const auto& f : r.findings) {
            bool wanted = false;
            for (const char* fid : def.finding_ids) {
                if (f.finding_id == fid) {
                    wanted = true;
                    break;
                }
            }
            if (!wanted) continue;
            Json::Value mf(Json::objectValue);
            mf["finding_id"] = f.finding_id;
            mf["status"] = f.status;
            mf["severity"] = f.severity;
            mapped.append(mf);
            statuses.push_back(f.status);
        }
        entry["mapped_findings"] = mapped;
        entry["conclusion"] = conclusion_from_statuses(statuses, def.manual_only);
        crosswalk.append(entry);
    }
    root["frameworks_mapped"] = frameworks_mapped;
    root["crosswalk"] = crosswalk;

    struct AttestationItem {
        const char* id;
        const char* area;
        const char* controls;
        const char* requirement;
    };
    const AttestationItem attestations[] = {
        {"ATTEST-PDNS-001", "Protective DNS (PDNS)", "NIST SP 800-53r5 SI-3; CIS 9.2; OMB M-22-09",
         "Confirm enterprise endpoints resolve through Protective DNS with active threat-feed blocking."},
        {"ATTEST-LOG-002", "DNS query log retention", "NIST SP 800-53r5 AU-2/AU-3/AU-6; CIS 8.2/8.6",
         "Verify recursive DNS query logs capture timestamp, source IP, qname, qtype, RCODE, and are retained in SIEM per policy."},
        {"ATTEST-RPZ-003", "RPZ egress enforcement", "NIST SP 800-53r5 SC-7/SC-8; NIST SP 800-81r3; OMB M-22-09",
         "Confirm outbound UDP/TCP 53 and unmanaged DoH/DoT egress are blocked except via sanctioned corporate resolvers/RPZ."},
        {"ATTEST-KEY-004", "DNSSEC key custody", "NIST SP 800-53r5 SC-20; NIST SP 800-81r3; ENISA DNSSEC",
         "Confirm KSK/ZSK custody (HSM/KMS), automated rollover schedule, and approved signing algorithms."},
        {"ATTEST-VAL-005", "Internal DNSSEC validation", "NIST SP 800-53r5 SC-21; NIST SP 800-81r3",
         "Attest that internal recursive resolvers validate DNSSEC signatures and fail closed (SERVFAIL) on bogus responses."},
        {"ATTEST-SPLIT-006", "Split-horizon & registrar controls", "NIST SP 800-53r5 SC-22/CM-6; CIS 1.1",
         "Confirm internal/external DNS separation, registrar lock, MFA on DNS control plane, and change approval for SOA updates."}
    };
    Json::Value att_arr(Json::arrayValue);
    for (const auto& a : attestations) {
        Json::Value item(Json::objectValue);
        item["id"] = a.id;
        item["area"] = a.area;
        item["controls"] = a.controls;
        item["requirement"] = a.requirement;
        att_arr.append(item);
    }
    root["manual_attestations_required"] = att_arr;
    return root;
}

FrameworkAuditReport run_framework_audit(const std::string& domain,
                                         const std::vector<std::string>& resolvers) {
    FrameworkAuditReport report;
    report.domain = domain;

    std::vector<std::string> servers = resolvers.empty()
        ? std::vector<std::string>{"8.8.8.8", "1.1.1.1"}
        : resolvers;

    const uint16_t types[] = {
        DNS_TYPE_SOA, DNS_TYPE_NS, DNS_TYPE_A, DNS_TYPE_AAAA,
        DNS_TYPE_MX, DNS_TYPE_TXT, DNS_TYPE_CNAME, DNS_TYPE_CAA,
        DNS_TYPE_DNSKEY, DNS_TYPE_DS, DNS_TYPE_RRSIG
    };

    DnsClient client;
    for (const auto& server : servers) {
        for (uint16_t type : types) {
            report.queries.push_back(client.query(domain, server, type, type == DNS_TYPE_DNSKEY || type == DNS_TYPE_RRSIG || type == DNS_TYPE_DS));
        }
    }

    // RFC 1035 SOA — zone authority / fault finding
    auto soa = values(report.queries, DNS_TYPE_SOA);
    {
        auto f = make_finding(
            "RFC-SOA-001", "SOA authority record",
            soa.empty() ? "fail" : "pass",
            soa.empty() ? "high" : "info",
            soa.empty()
                ? "No SOA answer. Zone authority metadata is missing from this resolver path (RFC 1035)."
                : "SOA present. Serial and primary nameserver metadata can be used for change and lame-delegation fault finding.",
            "SANS: zone integrity / unauthorized DNS change monitoring",
            "T1584.002", "Resource Development",
            "RFC1035 §3.3.13",
            "ISACA COBIT BAI10 Change Management; MEA01 Performance Monitoring",
            soa.empty() ? "Publish a valid SOA at the zone apex and confirm every resolver path can see it." : "No zone-authority change required. Monitor SOA serial for unexpected jumps.");
        Json::Value ev(Json::arrayValue);
        for (const auto& v : soa) ev.append(v);
        f.evidence["soa"] = ev;
        report.findings.push_back(f);
    }

    // RFC 1035 / RFC 2182 NS diversity
    auto ns = values(report.queries, DNS_TYPE_NS);
    {
        std::set<std::string> providers;
        for (const auto& n : ns) providers.insert(provider_label(n));
        bool in_bailiwick = !ns.empty();
        for (const auto& n : ns) {
            if (!ends_with_domain(n, domain)) in_bailiwick = false;
        }
        std::string status = "pass";
        std::string sev = "info";
        std::string msg = "Authoritative NS set meets basic resilience expectations.";
        std::string change = "No NS architecture change required.";
        if (ns.size() < 2) {
            status = "fail";
            sev = "high";
            msg = "Fewer than two NS records. RFC 2182 recommends geographically and topologically diverse secondaries.";
            change = "Add at least one independent secondary nameserver on a different network and provider.";
        } else if (providers.size() < 2 && !in_bailiwick) {
            status = "warning";
            sev = "medium";
            msg = "Multiple NS records exist but they appear to share one third-party provider label.";
            change = "Add a secondary on a different DNS operator so a single vendor outage cannot hide the zone.";
        } else if (providers.size() < 2 && in_bailiwick) {
            status = "pass";
            sev = "info";
            msg = "NS hosts are in-bailiwick first-party names (" + std::to_string(ns.size()) +
                  " unique servers). Shared parent label is expected for self-hosted anycast sets such as ns1-ns4.google.com.";
            change = "No vendor-diversity change required solely because the NS names share the zone. Confirm the servers are anycast/multi-site internally.";
        }
        auto f = make_finding(
            "IANA-NS-002", "Name server architecture",
            status, sev, msg,
            "SANS ISC: distinct / diverse authoritative servers",
            "T1583.002", "Resource Development",
            "RFC1035 NS; RFC2182 selection and operation of secondary DNS servers",
            "ISACA COBIT DSS01 Operations; DSS04 Continuity",
            change);
        Json::Value ev(Json::arrayValue);
        for (const auto& v : ns) ev.append(v);
        f.evidence["ns"] = ev;
        f.evidence["provider_labels"] = static_cast<int>(providers.size());
        report.findings.push_back(f);
    }

    // Addressing + dual-stack fault
    auto a = values(report.queries, DNS_TYPE_A);
    auto aaaa = values(report.queries, DNS_TYPE_AAAA);
    {
        std::string status = "pass";
        std::string sev = "info";
        std::string msg = "Address records are present.";
        if (a.empty() && aaaa.empty()) {
            status = "warning";
            sev = "medium";
            msg = "No A or AAAA at apex. This can be valid for alias-only or MX-only zones, but it is a common misconfiguration fault.";
        } else if (a.empty()) {
            status = "info";
            msg = "IPv6-only apex (AAAA without A).";
        } else if (aaaa.empty()) {
            status = "info";
            msg = "IPv4-only apex. Dual-stack is not required by RFC 3596 but is an availability consideration.";
        }
        auto f = make_finding(
            "RFC-ADDR-003", "A / AAAA addressing",
            status, sev, msg,
            "SANS: resolution integrity and availability",
            "T1590.002", "Reconnaissance",
            "RFC1035 A; RFC3596 AAAA",
            "ISACA COBIT DSS05 Managed Security Services");
        Json::Value ev4(Json::arrayValue);
        Json::Value ev6(Json::arrayValue);
        for (const auto& v : a) ev4.append(v);
        for (const auto& v : aaaa) ev6.append(v);
        f.evidence["a"] = ev4;
        f.evidence["aaaa"] = ev6;
        report.findings.push_back(f);
    }

    // Mail exchange faults
    auto mx = values(report.queries, DNS_TYPE_MX);
    {
        std::string status = mx.empty() ? "info" : "pass";
        std::string sev = "info";
        std::string msg = mx.empty()
            ? "No MX records. Acceptable if the domain does not receive mail; otherwise mail delivery will fail (RFC 5321 / RFC 1035)."
            : "MX records are published.";
        auto f = make_finding(
            "RFC-MX-004", "Mail exchanger set",
            status, sev, msg,
            "SANS: infrastructure enumeration and hijack surface",
            "T1590.002", "Reconnaissance",
            "RFC1035 MX; RFC7505 null MX",
            "ISACA COBIT DSS05; APO12 Risk");
        Json::Value ev(Json::arrayValue);
        for (const auto& v : mx) ev.append(v);
        f.evidence["mx"] = ev;
        report.findings.push_back(f);
    }

    // SPF / DMARC (email authentication as DNS policy)
    auto txt = values(report.queries, DNS_TYPE_TXT);
    DnsResponse dmarc_resp = client.query("_dmarc." + domain, servers.front(), DNS_TYPE_TXT);
    report.queries.push_back(dmarc_resp);
    bool has_spf = false;
    bool long_txt = false;
    double max_ent = 0.0;
    for (const auto& t : txt) {
        if (looks_spf(t)) has_spf = true;
        if (t.size() > 200) long_txt = true;
        max_ent = std::max(max_ent, shannon_entropy(t));
    }
    bool has_dmarc = false;
    for (const auto& rec : dmarc_resp.answers) {
        if (looks_dmarc(rec.value)) has_dmarc = true;
    }
    {
        std::string status = (has_spf && has_dmarc) ? "pass" : "warning";
        std::string sev = (has_spf && has_dmarc) ? "info" : "medium";
        auto f = make_finding(
            "RFC-MAILAUTH-005", "SPF and DMARC policy in DNS",
            status, sev,
            has_spf && has_dmarc
                ? "SPF and DMARC policy records are present."
                : "Missing SPF and/or DMARC. This is an email-spoofing and brand-abuse control gap, not a protocol crash.",
            "SANS: DNS as a security control plane (policy records)",
            "T1586", "Resource Development",
            "RFC7208 SPF; RFC7489 DMARC",
            "ISACA COBIT DSS05.02 Manage network and connectivity security; APO13 Security");
        f.evidence["spf"] = has_spf;
        f.evidence["dmarc"] = has_dmarc;
        report.findings.push_back(f);
    }

    // Tunneling heuristic — detection only
    {
        std::string status = "pass";
        std::string sev = "info";
        std::string msg = "TXT set does not show obvious high-entropy tunneling payload at the apex.";
        if (long_txt && max_ent >= 4.5) {
            status = "warning";
            sev = "medium";
            msg = "Long high-entropy TXT data at apex. Treat as a T1071.004 review item (possible tunneling/payload abuse), not proof of compromise.";
        }
        auto f = make_finding(
            "MITRE-T1071-006", "DNS application-layer abuse heuristic",
            status, sev, msg,
            "SANS: DNS tunneling / covert channel review",
            "T1071.004", "Command and Control",
            "RFC1035 TXT; RFC6891 EDNS0 size considerations",
            "ISACA COBIT DSS05.07 Monitor security; MEA01");
        f.evidence["max_txt_entropy"] = std::to_string(max_ent);
        f.evidence["long_txt"] = long_txt;
        report.findings.push_back(f);
    }

    // Resolver disagreement — cache poisoning / hijack signal
    {
        std::map<std::string, std::set<std::string>> by_server;
        for (const auto& q : report.queries) {
            if (q.query_type != DNS_TYPE_A || q.error) continue;
            for (const auto& rec : q.answers) {
                if (rec.type == DNS_TYPE_A) by_server[q.server].insert(rec.value);
            }
        }
        bool exact_disagree = false;
        std::set<std::string> first;
        bool have_first = false;
        std::set<std::string> prefixes;
        bool prefix_overlap = true;
        for (const auto& item : by_server) {
            if (!have_first) {
                first = item.second;
                have_first = true;
                for (const auto& ip : item.second) prefixes.insert(ipv4_slash16(ip));
            } else if (item.second != first) {
                exact_disagree = true;
                bool share = false;
                for (const auto& ip : item.second) {
                    if (prefixes.count(ipv4_slash16(ip))) share = true;
                }
                if (!share) prefix_overlap = false;
            }
        }
        bool poison_signal = exact_disagree && !prefix_overlap;
        auto f = make_finding(
            "SANS-POISON-007", "Multi-resolver A-record consistency",
            poison_signal ? "warning" : "pass",
            poison_signal ? "high" : "info",
            poison_signal
                ? "Resolvers returned A sets with no shared /16. Investigate cache poisoning or hijack."
                : (exact_disagree
                    ? "Resolvers returned different A sets that still share IPv4 /16 space. Treat as geo-DNS/anycast, not poisoning."
                    : "Compared resolvers returned a consistent A set for this vantage point."),
            "SANS: cache poisoning and DNS hijacking",
            "T1557", "Credential Access / Collection (adversary-in-the-middle class)",
            "RFC5452 measures against cache poisoning; RFC1034 resolution",
            "ISACA COBIT DSS05; MEA02 Internal control monitoring",
            poison_signal
                ? "Compare answers from a third resolver and from an authoritative NS. If only public resolvers disagree across ASNs, treat as incident."
                : "No poisoning change required. Continue multi-resolver monitoring.");
        f.evidence["resolver_count"] = static_cast<int>(by_server.size());
        f.evidence["exact_disagreement"] = exact_disagree;
        f.evidence["poison_signal"] = poison_signal;
        report.findings.push_back(f);
    }

    // Fast-flux TTL heuristic
    {
        std::vector<uint32_t> ttls;
        for (const auto& q : report.queries) {
            if (q.query_type != DNS_TYPE_A && q.query_type != DNS_TYPE_AAAA) continue;
            for (const auto& rec : q.answers) {
                if (rec.type == DNS_TYPE_A || rec.type == DNS_TYPE_AAAA) ttls.push_back(rec.ttl);
            }
        }
        bool low = !ttls.empty() && std::all_of(ttls.begin(), ttls.end(), [](uint32_t t) { return t > 0 && t < 60; });
        auto f = make_finding(
            "SANS-FLUX-008", "Address TTL fast-flux signal",
            low ? "warning" : "pass",
            low ? "medium" : "info",
            low
                ? "All observed address TTLs are under 60 seconds. Fast-flux botnets use this pattern; CDNs can as well."
                : "Address TTLs are not uniformly sub-minute.",
            "SANS: fast-flux detection",
            "T1568.001", "Command and Control",
            "RFC1035 TTL; RFC2181 TTL consistency",
            "ISACA COBIT DSS05; APO12");
        f.evidence["sample_ttl_count"] = static_cast<int>(ttls.size());
        report.findings.push_back(f);
    }

    // Cryptographic DNSSEC chain: DS digest must match a child DNSKEY (RFC 4034).
    {
        std::vector<DnsRecord> ds_recs, key_recs, sig_recs;
        auto harvest = [&]() {
            ds_recs.clear();
            key_recs.clear();
            sig_recs.clear();
            for (const auto& q : report.queries) {
                auto take = [&](const std::vector<DnsRecord>& recs) {
                    for (const auto& rec : recs) {
                        if (rec.type == DNS_TYPE_DS && !rec.rdata.empty()) ds_recs.push_back(rec);
                        if (rec.type == DNS_TYPE_DNSKEY && !rec.rdata.empty()) key_recs.push_back(rec);
                        if (rec.type == DNS_TYPE_RRSIG) sig_recs.push_back(rec);
                    }
                };
                take(q.answers);
                take(q.authority);
            }
        };
        harvest();
        if (ds_recs.empty() || key_recs.empty()) {
            auto inject = [&](uint16_t type) {
                auto doh = core::doh_lookup(domain, type);
                DnsResponse syn;
                syn.domain = domain;
                syn.server = doh.endpoint.empty() ? "doh" : doh.endpoint;
                syn.query_type = type;
                syn.query_type_name = dns_type_to_string(type);
                syn.error = !doh.ok;
                syn.error_message = doh.error;
                syn.rcode = doh.status < 0 ? 2 : static_cast<uint16_t>(doh.status);
                syn.answers = doh.records;
                syn.answer_count = static_cast<uint16_t>(doh.records.size());
                report.queries.push_back(syn);
            };
            if (ds_recs.empty()) inject(DNS_TYPE_DS);
            if (key_recs.empty()) inject(DNS_TYPE_DNSKEY);
            harvest();
        }
        DnssecChainResult chain = validate_ds_dnskey_chain(domain, ds_recs, key_recs, sig_recs);
        std::string status = chain.ds_matches_key ? "pass" : (chain.ds_present || chain.dnskey_present ? "warning" : "warning");
        std::string sev = chain.ds_matches_key ? "info" : "medium";
        auto f = make_finding(
            "SANS-DNSSEC-009", "DNSSEC cryptographic parent chain",
            status, sev, chain.message,
            "SANS Ed Skoudis: deploy DNSSEC signing and validation together",
            "T1557", "Adversary-in-the-middle class",
            "RFC4033/4034/4035",
            "ISACA COBIT DSS05.02; NIST-aligned SC-20/SC-21 via COBIT DSS05",
            chain.ds_matches_key
                ? "Keep DS at the parent in sync with the KSK. Enable validating resolvers in production."
                : "Publish DS at the parent that hashes the current KSK, or repair DNSKEY publication. Presence-only DNSSEC is not enough.");
        f.evidence = chain.evidence;
        f.evidence["ds_present"] = chain.ds_present;
        f.evidence["dnskey_present"] = chain.dnskey_present;
        f.evidence["cryptographic_ds_match"] = chain.ds_matches_key;
        f.evidence["ds_count"] = chain.ds_records;
        f.evidence["dnskey_count"] = chain.dnskey_records;
        report.findings.push_back(f);
    }

    // Lame delegation: SOA/AA from each listed NS
    {
        int lame = 0;
        int tested = 0;
        Json::Value rows(Json::arrayValue);
        for (const auto& nshost : ns) {
            std::string host = nshost;
            if (!host.empty() && host.back() == '.') host.pop_back();
            DnsResponse soa = client.query(domain, host, DNS_TYPE_SOA);
            report.queries.push_back(soa);
            tested++;
            bool ok = !soa.error && soa.rcode == 0 && soa.authoritative && !soa.answers.empty();
            if (!ok) lame++;
            Json::Value row(Json::objectValue);
            row["ns"] = host;
            row["error"] = soa.error_message;
            row["rcode"] = iana_rcode_name(soa.rcode);
            row["aa"] = soa.authoritative;
            row["answers"] = static_cast<int>(soa.answers.size());
            row["lame"] = !ok;
            rows.append(row);
        }
        auto f = make_finding(
            "RFC-LAME-015", "Lame delegation",
            (tested == 0) ? "warning" : (lame ? "fail" : "pass"),
            lame ? "high" : "info",
            tested == 0
                ? "No NS hosts to probe for lame delegation."
                : (lame
                    ? std::to_string(lame) + " of " + std::to_string(tested) + " nameservers failed SOA+AA. Those NS are lame or unreachable from this vantage point."
                    : "Every listed NS answered SOA with AA set."),
            "SANS ISC: authoritative server health",
            "T1498", "Impact",
            "RFC1034 lame delegation; RFC2182",
            "ISACA COBIT DSS01 Operations; DSS04 Continuity",
            lame ? "Fix or remove lame NS. Each listed NS must answer authoritatively for the zone." : "No lame-delegation change required.");
        f.evidence["servers"] = rows;
        report.findings.push_back(f);
    }

    // Glue for in-bailiwick NS
    {
        int missing = 0;
        Json::Value rows(Json::arrayValue);
        for (const auto& nshost : ns) {
            bool inb = ends_with_domain(nshost, domain);
            if (!inb) continue;
            std::string host = nshost;
            if (!host.empty() && host.back() == '.') host.pop_back();
            DnsResponse a4 = client.query(host, servers.front(), DNS_TYPE_A);
            DnsResponse a6 = client.query(host, servers.front(), DNS_TYPE_AAAA);
            report.queries.push_back(a4);
            report.queries.push_back(a6);
            bool has = false;
            for (const auto& rec : a4.answers) if (rec.type == DNS_TYPE_A) has = true;
            for (const auto& rec : a6.answers) if (rec.type == DNS_TYPE_AAAA) has = true;
            if (!has) missing++;
            Json::Value row(Json::objectValue);
            row["ns"] = host;
            row["in_bailiwick"] = true;
            row["resolved"] = has;
            rows.append(row);
        }
        auto f = make_finding(
            "RFC-GLUE-016", "In-bailiwick NS glue / address",
            missing ? "warning" : "pass",
            missing ? "medium" : "info",
            rows.empty()
                ? "No in-bailiwick NS names, so child-side glue is not required at this apex."
                : (missing
                    ? "One or more in-bailiwick NS names have no A/AAAA from this resolver path."
                    : "In-bailiwick NS names resolve to A and/or AAAA."),
            "SANS: delegation integrity",
            "T1590.002", "Reconnaissance",
            "RFC1034 glue; RFC4472 IPv6 glue",
            "ISACA COBIT DSS01; BAI10",
            missing ? "Publish A/AAAA (and parent glue) for every in-bailiwick NS host." : "Keep NS glue in sync when addresses change.");
        f.evidence["ns"] = rows;
        report.findings.push_back(f);
    }

    // Dangling CNAME
    {
        DnsResponse www = client.query("www." + domain, servers.front(), DNS_TYPE_CNAME);
        DnsResponse apex_c = client.query(domain, servers.front(), DNS_TYPE_CNAME);
        report.queries.push_back(www);
        report.queries.push_back(apex_c);
        std::vector<std::string> dangling;
        Json::Value rows(Json::arrayValue);
        auto follow = [&](const DnsResponse& cname_q, const std::string& owner) {
            for (const auto& rec : cname_q.answers) {
                if (rec.type != DNS_TYPE_CNAME) continue;
                std::string target = rec.value;
                if (!target.empty() && target.back() == '.') target.pop_back();
                DnsResponse dest = client.query(target, servers.front(), DNS_TYPE_A);
                report.queries.push_back(dest);
                bool ok = !dest.error && dest.rcode != 3 && !dest.answers.empty();
                if (!ok) dangling.push_back(owner + " -> " + target);
                Json::Value row(Json::objectValue);
                row["owner"] = owner;
                row["target"] = target;
                row["target_rcode"] = iana_rcode_name(dest.rcode);
                row["dangling"] = !ok;
                rows.append(row);
            }
        };
        follow(apex_c, domain);
        follow(www, "www." + domain);
        auto f = make_finding(
            "RFC-CNAME-017", "Dangling CNAME",
            dangling.empty() ? "pass" : "warning",
            dangling.empty() ? "info" : "medium",
            dangling.empty()
                ? "No dangling CNAME on apex or www from this vantage point."
                : "CNAME target does not resolve. This is a takeover and availability fault.",
            "SANS: stale DNS / dangling records",
            "T1584.001", "Resource Development",
            "RFC1034 CNAME; RFC1912 data hygiene",
            "ISACA COBIT BAI09 assets; BAI10 change",
            dangling.empty() ? "Re-check CNAMEs when a SaaS or CDN target is retired." : "Remove or retarget the dangling CNAME before the name can be claimed.");
        f.evidence["cnames"] = rows;
        report.findings.push_back(f);
    }

    // CAA
    auto caa = values(report.queries, DNS_TYPE_CAA);
    {
        auto f = make_finding(
            "RFC-CAA-010", "CAA certificate issuance policy",
            caa.empty() ? "warning" : "pass",
            caa.empty() ? "low" : "info",
            caa.empty()
                ? "No CAA records. Issuers are not constrained by RFC 8659 policy at this name."
                : "CAA policy is published.",
            "SANS: monitor certificates associated with the organization",
            "T1588.004", "Resource Development",
            "RFC8659",
            "ISACA COBIT DSS05; BAI10");
        Json::Value ev(Json::arrayValue);
        for (const auto& v : caa) ev.append(v);
        f.evidence["caa"] = ev;
        report.findings.push_back(f);
    }

    // Transport / SERVFAIL / REFUSED fault finding
    {
        int servfail = 0;
        int formerr = 0;
        int refused = 0;
        int ok = 0;
        for (const auto& q : report.queries) {
            if (q.error) continue;
            if (q.rcode == 0) ok++;
            else if (q.rcode == 1) formerr++;
            else if (q.rcode == 2) servfail++;
            else if (q.rcode == 5) refused++;
        }
        std::string status = (servfail > 3 || formerr > 0) ? "warning" : "pass";
        auto f = make_finding(
            "IANA-RCODE-011", "IANA RCODE health",
            status,
            status == "warning" ? "medium" : "info",
            status == "warning"
                ? "Repeated SERVFAIL or FORMERR across queries. Investigate lame delegation, broken DNSSEC, or resolver faults."
                : "Most answers used IANA RCODE NOERROR. Other RCODEs were within expected query mix.",
            "SANS ISC: monitor domains and resolver health",
            "T1498", "Impact (availability)",
            "RFC1035 RCODE; RFC6895 IANA considerations",
            "ISACA COBIT DSS01; DSS04; MEA01");
        f.evidence["noerror"] = ok;
        f.evidence["servfail"] = servfail;
        f.evidence["formerr"] = formerr;
        f.evidence["refused"] = refused;
        report.findings.push_back(f);
    }

    // Existing analyzer hooks reused as mapped controls
    CheckResult nx = check_nxdomain_redirect(client, servers.front(), domain);
    {
        auto f = make_finding(
            "SANS-NX-012", "NXDOMAIN integrity",
            nx.status, nx.status == "pass" ? "info" : "medium", nx.message,
            "SANS: NXDOMAIN flood / redirection and resolver integrity",
            "T1565", "Impact",
            "RFC1035 NXDOMAIN; RFC8020 NXDOMAIN convention",
            "ISACA COBIT DSS05; MEA01");
        f.evidence["analyzer"] = nx.name;
        report.findings.push_back(f);
    }

    CheckResult wild = check_wildcard_dns(client, servers.front(), domain);
    {
        auto f = make_finding(
            "SANS-WILD-013", "Wildcard coverage",
            wild.status, wild.status == "pass" ? "info" : "low", wild.message,
            "SANS: wildcard and catch-all resolution surface",
            "T1584.001", "Resource Development",
            "RFC4592 wildcards",
            "ISACA COBIT DSS05");
        report.findings.push_back(f);
    }

    {
        std::string axfr_target = ns.empty() ? servers.front() : *ns.begin();
        if (!axfr_target.empty() && axfr_target.back() == '.') axfr_target.pop_back();
        DnsClient axfr_client(std::chrono::milliseconds(1500));
    DnsResponse axfr = axfr_client.query(domain, axfr_target, DNS_TYPE_AXFR);
        report.queries.push_back(axfr);
        bool leaked = !axfr.error && axfr.rcode == 0 && !axfr.answers.empty();
        bool refused = axfr.rcode == 5 || axfr.rcode == 9 || axfr.rcode == 4;
        std::string status = leaked ? "fail" : "pass";
        std::string sev = leaked ? "high" : "info";
        std::string msg;
        if (axfr.error) {
            status = "pass";
            msg = "AXFR to " + axfr_target + " did not return a zone stream (" + axfr.error_message + "). Treat as not exposed from this vantage point.";
        } else if (leaked) {
            msg = "AXFR against " + axfr_target + " returned zone data. Restrict transfers to authorized secondaries (RFC 5936).";
        } else if (refused) {
            msg = "AXFR against " + axfr_target + " was refused (IANA RCODE " + iana_rcode_name(axfr.rcode) + ").";
        } else {
            msg = "AXFR against " + axfr_target + " did not leak a zone (RCODE " + iana_rcode_name(axfr.rcode) + ").";
        }
        auto f = make_finding(
            "RFC-AXFR-014", "AXFR exposure",
            status, sev, msg,
            "SANS: zone transfer leakage / reconnaissance",
            "T1590.002", "Reconnaissance",
            "RFC5936 AXFR",
            "ISACA COBIT DSS05.02 least functionality of name service",
            leaked ? "Disable public AXFR. Allow transfers only to listed secondaries with TSIG or ACL." : "Keep AXFR locked down. Re-test after nameserver changes.");
        f.evidence["target"] = axfr_target;
        f.evidence["rcode"] = iana_rcode_name(axfr.rcode);
        f.evidence["error"] = axfr.error_message;
        report.findings.push_back(f);
    }

    // RFC-CNAME-018: Expanded dangling-CNAME hygiene across common operational subdomains.
    {
        static const std::array<const char*, 10> kSubLabels = {
            "mail", "blog", "dev", "staging", "cdn", "api", "docs", "portal", "app", "status"
        };
        std::vector<std::string> dangling;
        int cnames_found = 0;
        int cloud_hint_count = 0;
        Json::Value rows(Json::arrayValue);
        Json::Value labels_ev(Json::arrayValue);

        for (const char* label : kSubLabels) {
            labels_ev.append(label);
            const std::string owner = std::string(label) + "." + domain;
            DnsResponse cname_q = client.query(owner, servers.front(), DNS_TYPE_CNAME);
            report.queries.push_back(cname_q);
            // Skip silently if NXDOMAIN or lookup error on the subdomain label itself.
            if (cname_q.error || cname_q.rcode == 3) continue;

            for (const auto& rec : cname_q.answers) {
                if (rec.type != DNS_TYPE_CNAME) continue;
                cnames_found++;
                std::string target = trim_trailing_dot(rec.value);
                DnsResponse dest_a = client.query(target, servers.front(), DNS_TYPE_A);
                report.queries.push_back(dest_a);
                bool resolved = !dest_a.error && dest_a.rcode != 3 && !dest_a.answers.empty();
                uint16_t final_rcode = dest_a.rcode;
                if (!resolved) {
                    DnsResponse dest_aaaa = client.query(target, servers.front(), DNS_TYPE_AAAA);
                    report.queries.push_back(dest_aaaa);
                    if (!dest_aaaa.error && dest_aaaa.rcode != 3 && !dest_aaaa.answers.empty()) {
                        resolved = true;
                        final_rcode = dest_aaaa.rcode;
                    }
                }
                bool cloud_hint = false;
                if (!resolved) {
                    cloud_hint = is_dangling_cloud_cname_hint_local(target);
                    if (cloud_hint) cloud_hint_count++;
                    dangling.push_back(owner + " -> " + target);
                }
                Json::Value row(Json::objectValue);
                row["owner"] = owner;
                row["target"] = target;
                row["target_rcode"] = iana_rcode_name(final_rcode);
                row["dangling"] = !resolved;
                row["cloud_hint"] = cloud_hint;
                if (cloud_hint) {
                    row["note"] = "Potential dangling cloud/SaaS suffix hint; verify ownership manually (not proof of takeover).";
                }
                rows.append(row);
            }
        }

        std::string msg;
        if (dangling.empty()) {
            msg = "No dangling CNAMEs observed across " + std::to_string(kSubLabels.size()) +
                  " common operational subdomains (" + std::to_string(cnames_found) + " CNAME record(s) resolved).";
        } else {
            msg = std::to_string(dangling.size()) + " operational subdomain CNAME target(s) failed to resolve";
            if (cloud_hint_count > 0) {
                msg += " (" + std::to_string(cloud_hint_count) +
                       " match a conservative cloud/SaaS suffix hint for manual ownership review; not proof of takeover)";
            }
            msg += ".";
        }
        auto f = make_finding(
            "RFC-CNAME-018", "Operational subdomain dangling CNAME hygiene",
            dangling.empty() ? "pass" : "warning",
            dangling.empty() ? "info" : "medium",
            msg,
            "SANS: stale DNS / dangling operational subdomain records",
            "T1584.001", "Resource Development",
            "RFC1034 CNAME; RFC1912 data hygiene",
            "ISACA COBIT BAI09 assets; BAI10 change",
            dangling.empty()
                ? "Audit retired SaaS/CDN CNAME entries during service decommissioning."
                : "Remove or retarget unresolved subdomain CNAME records and confirm external resource ownership.");
        f.evidence["checked_labels"] = labels_ev;
        f.evidence["cnames_found"] = cnames_found;
        f.evidence["dangling_count"] = static_cast<int>(dangling.size());
        f.evidence["cloud_hint_count"] = cloud_hint_count;
        f.evidence["cnames"] = rows;
        report.findings.push_back(f);
    }

    // RFC-AXFR-019: All-NS AXFR hygiene coverage (capped at 6 authoritative NS hosts,
    // reusing the RFC-AXFR-014 probe for the first host to avoid redundant packets).
    {
        constexpr size_t kMaxAxfrNs = 6;
        std::vector<std::string> targets;
        if (ns.empty()) {
            targets.push_back(trim_trailing_dot(servers.front()));
        } else {
            for (const auto& nshost : ns) {
                if (targets.size() >= kMaxAxfrNs) break;
                targets.push_back(trim_trailing_dot(nshost));
            }
        }

        int checked_ns = 0;
        int exposed_count = 0;
        int refused_count = 0;
        Json::Value rows(Json::arrayValue);

        for (const auto& host : targets) {
            const DnsResponse* cached = nullptr;
            std::string host_lc = to_lower_ascii(host);
            for (const auto& q : report.queries) {
                if (q.query_type == DNS_TYPE_AXFR && to_lower_ascii(trim_trailing_dot(q.server)) == host_lc) {
                    cached = &q;
                    break;
                }
            }
            DnsResponse resp;
            if (cached) {
                resp = *cached;
            } else {
                DnsClient axfr_client(std::chrono::milliseconds(1500));
                resp = axfr_client.query(domain, host, DNS_TYPE_AXFR);
                report.queries.push_back(resp);
            }
            checked_ns++;

            const bool refused = (resp.rcode == 5 || resp.rcode == 9 || resp.rcode == 4);
            const bool leaked = (!resp.error && resp.rcode == 0 && !resp.answers.empty());
            const bool exposed = (!refused && leaked);
            if (refused) refused_count++;
            if (exposed) exposed_count++;

            Json::Value row(Json::objectValue);
            row["ns"] = host;
            row["rcode"] = iana_rcode_name(resp.rcode);
            row["refused"] = refused;
            row["exposed"] = exposed;
            row["error"] = resp.error_message;
            rows.append(row);
        }

        std::string msg = "checked_ns=" + std::to_string(checked_ns);
        if (!ns.empty() && ns.size() > kMaxAxfrNs) {
            msg += " (capped from " + std::to_string(ns.size()) + " authoritative NS hosts)";
        }
        if (exposed_count > 0) {
            msg += "; " + std::to_string(exposed_count) + " authoritative NS host(s) returned zone data without REFUSED. Restrict AXFR with ACL/TSIG (RFC 5936).";
        } else {
            msg += "; no authoritative NS host exposed zone data (" + std::to_string(refused_count) + " returned REFUSED/NOTAUTH/NOTIMP).";
        }

        auto f = make_finding(
            "RFC-AXFR-019", "All-NS AXFR hygiene coverage",
            exposed_count > 0 ? "fail" : "pass",
            exposed_count > 0 ? "high" : "info",
            msg,
            "SANS: zone transfer leakage across full authoritative NS set",
            "T1590.002", "Reconnaissance",
            "RFC5936 AXFR",
            "ISACA COBIT DSS05.02 least functionality of name service",
            exposed_count > 0
                ? "Disable public AXFR on all listed authoritative servers; allow transfers only to authorized secondaries via ACL/TSIG."
                : "Maintain consistent AXFR refusal posture across all primary and secondary nameservers.");
        f.evidence["checked_ns"] = checked_ns;
        f.evidence["total_ns"] = static_cast<int>(ns.size());
        f.evidence["ns_cap"] = static_cast<int>(kMaxAxfrNs);
        f.evidence["exposed_count"] = exposed_count;
        f.evidence["refused_count"] = refused_count;
        f.evidence["servers"] = rows;
        report.findings.push_back(f);
    }

    // RFC-MTASTS-020: MTA-STS TXT policy (RFC 8461).
    {
        DnsResponse mta_resp = client.query("_mta-sts." + domain, servers.front(), DNS_TYPE_TXT);
        report.queries.push_back(mta_resp);
        bool has_mta_sts = false;
        Json::Value recs(Json::arrayValue);
        if (!mta_resp.error) {
            for (const auto& rec : mta_resp.answers) {
                if (rec.type != DNS_TYPE_TXT) continue;
                recs.append(rec.value);
                if (rec.value.find("v=STSv1") != std::string::npos) has_mta_sts = true;
            }
        }
        auto f = make_finding(
            "RFC-MTASTS-020", "MTA-STS policy record",
            has_mta_sts ? "pass" : "warning",
            has_mta_sts ? "info" : "low",
            has_mta_sts
                ? "MTA-STS policy record (v=STSv1) published at _mta-sts." + domain + "."
                : "No valid MTA-STS TXT record (v=STSv1) observed at _mta-sts." + domain + " (RFC 8461).",
            "SANS: mail transport downgrade and TLS enforcement",
            "T1557", "Adversary-in-the-middle class",
            "RFC8461 MTA-STS",
            "ISACA COBIT DSS05.02; APO13 Security",
            has_mta_sts
                ? "Keep MTA-STS policy mode and hosted policy file synchronized with MX records."
                : "Publish _mta-sts TXT (v=STSv1) and corresponding HTTPS policy file if domain handles SMTP.");
        f.evidence["present"] = has_mta_sts;
        f.evidence["records"] = recs;
        report.findings.push_back(f);
    }

    // RFC-TLSRPT-021: SMTP TLS Reporting TXT policy (RFC 8460).
    {
        DnsResponse tlsrpt_resp = client.query("_smtp._tls." + domain, servers.front(), DNS_TYPE_TXT);
        report.queries.push_back(tlsrpt_resp);
        bool has_tls_rpt = false;
        Json::Value recs(Json::arrayValue);
        if (!tlsrpt_resp.error) {
            for (const auto& rec : tlsrpt_resp.answers) {
                if (rec.type != DNS_TYPE_TXT) continue;
                recs.append(rec.value);
                if (rec.value.find("v=TLSRPTv1") != std::string::npos) has_tls_rpt = true;
            }
        }
        auto f = make_finding(
            "RFC-TLSRPT-021", "SMTP TLS Reporting (TLSRPT)",
            has_tls_rpt ? "pass" : "warning",
            has_tls_rpt ? "info" : "low",
            has_tls_rpt
                ? "SMTP TLS Reporting record (v=TLSRPTv1) published at _smtp._tls." + domain + "."
                : "No valid TLSRPT TXT record (v=TLSRPTv1) observed at _smtp._tls." + domain + " (RFC 8460).",
            "SANS: mail TLS failure telemetry and monitoring",
            "T1557", "Adversary-in-the-middle class",
            "RFC8460 SMTP TLS Reporting",
            "ISACA COBIT DSS05.07; MEA01 Performance Monitoring",
            has_tls_rpt
                ? "Review periodic TLSRPT reports for unexpected TLS validation failures."
                : "Publish _smtp._tls TXT (v=TLSRPTv1) with a monitored rua= reporting endpoint.");
        f.evidence["present"] = has_tls_rpt;
        f.evidence["records"] = recs;
        report.findings.push_back(f);
    }

    // RFC-BIMI-022: Brand Indicators for Message Identification (informational only).
    {
        DnsResponse bimi_resp = client.query("default._bimi." + domain, servers.front(), DNS_TYPE_TXT);
        report.queries.push_back(bimi_resp);
        bool has_bimi = false;
        Json::Value recs(Json::arrayValue);
        if (!bimi_resp.error) {
            for (const auto& rec : bimi_resp.answers) {
                if (rec.type != DNS_TYPE_TXT) continue;
                recs.append(rec.value);
                if (rec.value.find("v=BIMI1") != std::string::npos) has_bimi = true;
            }
        }
        auto f = make_finding(
            "RFC-BIMI-022", "BIMI brand indicator record",
            has_bimi ? "pass" : "info",
            "info",
            has_bimi
                ? "BIMI record (v=BIMI1) published at default._bimi." + domain + "."
                : "No BIMI record (v=BIMI1) at default._bimi." + domain + ". Informational only; optional once DMARC enforcement is active.",
            "SANS: email brand trust and anti-spoofing hygiene",
            "T1586", "Resource Development",
            "draft-blank-ietf-bimi / BIMI Group spec",
            "ISACA COBIT DSS05.02; APO13 Security",
            has_bimi
                ? "Maintain valid SVG logo and VMC certificate alignment if required by receiving providers."
                : "Optional: consider BIMI after enforcing DMARC p=quarantine or p=reject.");
        f.evidence["present"] = has_bimi;
        f.evidence["records"] = recs;
        report.findings.push_back(f);
    }

    // RFC-DMARCBIS-023: DMARCbis policy enforcement assessment (RFC 9989-9991).
    {
        std::string policy;
        bool dmarc_present = false;
        if (!dmarc_resp.error) {
            for (const auto& rec : dmarc_resp.answers) {
                if (rec.type != DNS_TYPE_TXT || !looks_dmarc(rec.value)) continue;
                dmarc_present = true;
                policy = extract_dmarc_policy(rec.value);
                break;
            }
        }
        const bool enforcing = (policy == "reject" || policy == "quarantine");
        std::string status = enforcing ? "pass" : "warning";
        std::string sev = enforcing ? "info" : "low";
        std::string msg;
        if (!dmarc_present) {
            msg = "No _dmarc TXT record observed; DMARCbis (RFC 9989-9991) domain-level spoofing protection is absent.";
        } else if (enforcing) {
            msg = "DMARC policy is enforcing (p=" + policy + "), aligned with DMARCbis (RFC 9989-9991) guidance.";
        } else if (policy == "none") {
            msg = "DMARC policy is monitor-only (p=none). Transition toward p=quarantine or p=reject per DMARCbis (RFC 9989-9991).";
        } else {
            msg = "DMARC record is present but policy tag p= is missing or unrecognized ('" + policy + "').";
        }
        auto f = make_finding(
            "RFC-DMARCBIS-023", "DMARCbis policy enforcement",
            status, sev, msg,
            "SANS: email authentication enforcement",
            "T1586", "Resource Development",
            "RFC9989-9991 DMARCbis; RFC7489 DMARC",
            "ISACA COBIT DSS05.02; APO13 Security",
            enforcing
                ? "Monitor aggregate reports and verify organizational domain alignment."
                : "Publish _dmarc TXT with p=quarantine or p=reject after validating legitimate sending sources.");
        f.evidence["dmarc_present"] = dmarc_present;
        f.evidence["policy"] = policy;
        f.evidence["enforcement"] = enforcing;
        report.findings.push_back(f);
    }

    // RFC-CAA-024: CAA certificate issuance governance (RFC 8659).
    {
        bool has_issue = false;
        bool has_issuewild = false;
        bool has_iodef = false;
        Json::Value ev(Json::arrayValue);
        for (const auto& v : caa) {
            ev.append(v);
            std::string lv = to_lower_ascii(v);
            if (lv.find("issuewild") != std::string::npos) has_issuewild = true;
            else if (lv.find("issue") != std::string::npos) has_issue = true;
            if (lv.find("iodef") != std::string::npos) has_iodef = true;
        }
        auto f = make_finding(
            "RFC-CAA-024", "CAA unauthorized-CA issuance governance",
            caa.empty() ? "warning" : "pass",
            caa.empty() ? "low" : "info",
            caa.empty()
                ? "No CAA record published (RFC 8659). Adding issue/issuewild CAA records helps prevent unauthorized CA certificate issuance."
                : "CAA record(s) published to restrict authorized certificate authorities (RFC 8659).",
            "SANS: TLS certificate issuance governance",
            "T1588.004", "Resource Development",
            "RFC8659 CAA",
            "ISACA COBIT DSS05.02; BAI10 Change Management",
            caa.empty()
                ? "Publish RFC 8659 CAA issue/issuewild records specifying approved Certificate Authorities and optionally iodef."
                : "Keep authorized CA list current before certificate renewals or CA migrations.");
        f.evidence["present"] = !caa.empty();
        f.evidence["caa"] = ev;
        f.evidence["has_issue"] = has_issue;
        f.evidence["has_issuewild"] = has_issuewild;
        f.evidence["has_iodef"] = has_iodef;
        report.findings.push_back(f);
    }

    // RFC-DNSSEC-025: DNSSEC-validating resolver sanity note (DO=1, AD flag / RRSIG check).
    {
        bool zone_dnssec_material = false;
        const std::string domain_lc = to_lower_ascii(trim_trailing_dot(domain));
        for (const auto& q : report.queries) {
            if (to_lower_ascii(trim_trailing_dot(q.domain)) != domain_lc) continue;
            if (q.error || q.rcode != 0) continue;
            for (const auto& rec : q.answers) {
                if (rec.type == DNS_TYPE_DS || rec.type == DNS_TYPE_DNSKEY) {
                    zone_dnssec_material = true;
                }
            }
        }

        const std::string probe_resolver = servers.front();
        const auto now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                std::chrono::system_clock::now().time_since_epoch())
                                .count();
        const uint16_t qid = static_cast<uint16_t>((now_ms ^ 0x5a3cu) & 0xffffu);
        auto pkt = core::build_query_message(domain, DNS_TYPE_SOA, qid, /*recursion_desired=*/true, /*edns_dnssec_ok=*/true);
        core::UdpTransport udp;
        auto raw = udp.query(probe_resolver, 53, pkt, std::chrono::milliseconds(2500));
        core::Message parsed;
        bool probe_ok = false;
        if (raw.ok) {
            parsed = core::parse_message(raw.bytes);
            if (parsed.flags.tc) {
                core::TcpTransport tcp;
                auto tcp_raw = tcp.query(probe_resolver, 53, pkt, std::chrono::milliseconds(2500));
                if (tcp_raw.ok) {
                    parsed = core::parse_message(tcp_raw.bytes);
                }
            }
            probe_ok = parsed.parse_error.empty();
        }

        int rrsig_count = 0;
        for (const auto& rec : parsed.answers) {
            if (rec.type == DNS_TYPE_RRSIG) rrsig_count++;
        }
        for (const auto& rec : parsed.authority) {
            if (rec.type == DNS_TYPE_RRSIG) rrsig_count++;
        }
        const bool ad_flag = probe_ok && parsed.flags.ad;
        const bool rrsig_present = probe_ok && rrsig_count > 0;

        std::string status = "info";
        std::string sev = "info";
        std::string msg;
        if (!probe_ok) {
            msg = "DNSSEC resolver sanity probe with dnssec_ok=true to " + probe_resolver + " did not complete (" +
                  (raw.ok ? parsed.parse_error : raw.error) + ").";
        } else if (ad_flag) {
            status = "pass";
            msg = "Resolver " + probe_resolver + " returned AD=1 with dnssec_ok=true (validating DNSSEC response observed" +
                  (rrsig_present ? "; " + std::to_string(rrsig_count) + " RRSIG record(s) returned)." : ").");
        } else if (rrsig_present) {
            status = "warning";
            sev = "low";
            msg = "Resolver " + probe_resolver + " returned " + std::to_string(rrsig_count) +
                  " RRSIG record(s) with dnssec_ok=true, but AD=0 (resolver did not assert DNSSEC validation).";
        } else if (!zone_dnssec_material) {
            status = "info";
            msg = "Zone appears unsigned (no DS/DNSKEY observed); AD=0 and absent RRSIG from " + probe_resolver +
                  " are expected and do not indicate a broken resolver or bogus zone.";
        } else {
            status = "warning";
            sev = "low";
            msg = "DNSSEC material (DS/DNSKEY) exists for the zone, but resolver " + probe_resolver +
                  " returned AD=0 and no RRSIG records with dnssec_ok=true.";
        }

        auto f = make_finding(
            "RFC-DNSSEC-025", "DNSSEC-validating resolver sanity check",
            status, sev, msg,
            "SANS: validating resolver behavior and AD-bit integrity",
            "T1557", "Adversary-in-the-middle class",
            "RFC4035 §3.2.3 AD flag; RFC6840; RFC8914",
            "ISACA COBIT DSS05.02; MEA01 Performance Monitoring",
            (status == "warning")
                ? "Verify recursive resolvers perform DNSSEC validation and return SERVFAIL for bogus signatures."
                : "No immediate resolver change required; keep validating DNSSEC enabled on recursive paths.");
        f.evidence["resolver"] = probe_resolver;
        f.evidence["qtype"] = "SOA";
        f.evidence["dnssec_ok_sent"] = true;
        f.evidence["edns_present"] = probe_ok && parsed.has_edns;
        f.evidence["ad_flag"] = ad_flag;
        f.evidence["rrsig_present"] = rrsig_present;
        f.evidence["rrsig_count"] = rrsig_count;
        f.evidence["zone_dnssec_material"] = zone_dnssec_material;
        f.evidence["rcode"] = probe_ok ? iana_rcode_name(parsed.flags.rcode) : "ERROR";
        f.evidence["probe_ok"] = probe_ok;
        report.findings.push_back(f);
    }

    // Deduplicate overlapping control-group findings so related checks
    // (e.g., RFC-CAA-010 + RFC-CAA-024, SANS-DNSSEC-009 + RFC-DNSSEC-025)
    // do not double-charge fault_score while preserving every finding ID.
    auto scoring_group = [](const std::string& id) -> std::string {
        if (id == "RFC-CAA-010" || id == "RFC-CAA-024") return "control:caa";
        if (id == "SANS-DNSSEC-009" || id == "RFC-DNSSEC-025") return "control:dnssec";
        if (id == "RFC-AXFR-014" || id == "RFC-AXFR-019") return "control:axfr";
        if (id == "RFC-CNAME-017" || id == "RFC-CNAME-018") return "control:cname";
        if (id == "RFC-MAILAUTH-005" || id == "RFC-DMARCBIS-023") return "control:dmarc";
        return id;
    };
    std::map<std::string, int> group_max_points;
    for (const auto& f : report.findings) {
        std::string g = scoring_group(f.finding_id);
        int pts = severity_points(f.severity, f.status);
        auto it = group_max_points.find(g);
        if (it == group_max_points.end() || pts > it->second) {
            group_max_points[g] = pts;
        }
    }
    int score = 0;
    for (const auto& kv : group_max_points) score += kv.second;
    report.fault_score = std::max(0, std::min(score, 100));
    report.posture = posture_from_score(report.fault_score);
    return report;
}

Json::Value framework_audit_to_json(const FrameworkAuditReport& report) {
    Json::Value root(Json::objectValue);
    root["tool"] = "WhiteDNS";
    root["schema"] = "whitedns.observation.v3";
    root["$schema"] = "docs/schema/whitedns.observation.v3.json";
    root["domain"] = report.domain;
    root["observed_at"] = std::to_string(std::time(nullptr));
    root["fault_score"] = report.fault_score;
    root["posture"] = report.posture;
    root["frameworks"]["sans"] = "SANS Institute DNS attack classes and ISC operational checklists";
    root["frameworks"]["mitre_attack"] = "MITRE ATT&CK Enterprise DNS-related techniques";
    root["frameworks"]["rfc"] = "RFC 1034/1035 plus record-specific RFCs";
    root["frameworks"]["iana"] = "IANA DNS Parameters";
    root["frameworks"]["isaca"] = "COBIT 2019 DSS05/APO12/BAI10/MEA01 mapped control language";

    Json::Value findings(Json::arrayValue);
    for (const auto& f : report.findings) {
        Json::Value item(Json::objectValue);
        item["id"] = f.finding_id;
        item["title"] = f.title;
        item["status"] = f.status;
        item["severity"] = f.severity;
        item["message"] = f.message;
        item["sans_class"] = f.sans_class;
        item["mitre"]["id"] = f.mitre_id;
        item["mitre"]["tactic"] = f.mitre_tactic;
        item["rfc"] = f.rfc_ref;
        item["iana"] = f.iana_ref;
        item["isaca"] = f.isaca_control;
        item["change_required"] = f.change_required;
        item["evidence"] = f.evidence;
        findings.append(item);
    }
    root["findings"] = findings;

    Json::Value queries(Json::arrayValue);
    for (const auto& q : report.queries) {
        Json::Value item = dns_response_to_json(q);
        item["rcode_name"] = iana_rcode_name(q.rcode);
        item["rfc"] = rfc_for_rrtype(q.query_type);
        item["architecture_role"] = architecture_role(q.query_type);
        queries.append(item);
    }
    root["queries"] = queries;

    // Typed observation blocks.
    Json::Value dns(Json::objectValue), dnssec(Json::objectValue), mail(Json::objectValue), resolvers(Json::arrayValue);
    dns["observed_at"] = root["observed_at"];
    dnssec["observed_at"] = root["observed_at"];
    mail["observed_at"] = root["observed_at"];
    Json::Value dns_answers(Json::arrayValue), dnssec_answers(Json::arrayValue), mail_answers(Json::arrayValue);
    std::set<std::string> seen_res;
    for (const auto& q : report.queries) {
        if (seen_res.insert(q.server).second) {
            Json::Value r(Json::objectValue);
            r["resolver"] = q.server;
            r["observed_at"] = root["observed_at"];
            resolvers.append(r);
        }
        for (const auto& rec : q.answers) {
            Json::Value a(Json::objectValue);
            a["type"] = rec.type_name;
            a["value"] = rec.value;
            a["ttl"] = static_cast<int>(rec.ttl);
            a["resolver"] = q.server;
            a["aa"] = q.authoritative;
            a["rtt_ms"] = 0;
            if (rec.type == DNS_TYPE_DS || rec.type == DNS_TYPE_DNSKEY || rec.type == DNS_TYPE_RRSIG)
                dnssec_answers.append(a);
            else if (rec.type == DNS_TYPE_MX || rec.type == DNS_TYPE_TXT)
                mail_answers.append(a);
            else
                dns_answers.append(a);
        }
    }
    dns["answers"] = dns_answers;
    dnssec["answers"] = dnssec_answers;
    mail["answers"] = mail_answers;
    root["dns"] = dns;
    root["dnssec"] = dnssec;
    root["mail"] = mail;
    root["resolvers"] = resolvers;

    // Diff block is filled by the caller when a previous fields file exists.
    Json::Value diff(Json::objectValue);
    diff["added"] = Json::Value(Json::arrayValue);
    diff["removed"] = Json::Value(Json::arrayValue);
    diff["changed"] = Json::Value(Json::arrayValue);
    root["diff"] = diff;

    // Compact evidence hash over domain + finding ids + statuses.
    std::string canon = report.domain;
    for (const auto& f : report.findings) canon += f.finding_id + f.status;
    unsigned long h = 1469598103934665603ull;
    for (unsigned char c : canon) { h ^= c; h *= 1099511628211ull; }
    std::ostringstream hex;
    hex << std::hex << h;
    root["evidence_sha256"] = hex.str();
    return root;
}

Json::Value framework_workpaper_to_json(const FrameworkAuditReport& report) {
    Json::Value root(Json::objectValue);
    root["schema"] = "whitedns.isaca.workpaper.v1";
    root["tool"] = "WhiteDNS";
    root["standard"] = "ISACA COBIT 2019";
    root["engagement"]["subject"] = report.domain;
    root["engagement"]["posture"] = report.posture;
    root["engagement"]["fault_score"] = report.fault_score;
    root["engagement"]["procedure"] = "Independent DNS control test using RFC/IANA observations mapped to COBIT management objectives.";

    struct Bucket {
        const char* id;
        const char* title;
        const char* procedure;
    };
    const Bucket buckets[] = {
        {"DSS05.02", "Manage network and connectivity security", "Inspect DNSSEC chain, resolver disagreement, NXDOMAIN integrity, and AXFR exposure."},
        {"DSS01.03", "Monitor IT infrastructure", "Query each NS for SOA+AA (lame delegation) and IANA RCODE health."},
        {"DSS04.03", "Continuity of essential services", "Test NS architecture, glue, and dual-stack addressing."},
        {"BAI10.02", "Manage configuration changes", "Record SOA serial, CAA, and CNAME targets as configuration evidence."},
        {"BAI09.01", "Manage assets", "Identify dangling CNAME and stale delegation records."},
        {"APO12.02", "Risk analysis", "Map residual DNS risk to MITRE ATT&CK and SANS classes."},
        {"MEA01.03", "Monitor, evaluate and assess performance", "Export scored findings and change-required statements."},
    };

    auto conclusion = [](const std::vector<std::string>& statuses) {
        bool fail = false, warn = false;
        for (const auto& s : statuses) {
            if (s == "fail") fail = true;
            if (s == "warning") warn = true;
        }
        if (fail) return "ineffective";
        if (warn) return "partially effective";
        return "effective";
    };

    Json::Value controls(Json::arrayValue);
    for (const auto& b : buckets) {
        Json::Value control(Json::objectValue);
        control["control_id"] = b.id;
        control["title"] = b.title;
        control["test_procedure"] = b.procedure;
        Json::Value tests(Json::arrayValue);
        std::vector<std::string> statuses;
        for (const auto& f : report.findings) {
            if (f.isaca_control.find(b.id) == std::string::npos &&
                !(std::string(b.id).rfind("DSS05", 0) == 0 && f.isaca_control.find("DSS05") != std::string::npos) &&
                !(std::string(b.id).rfind("DSS01", 0) == 0 && f.isaca_control.find("DSS01") != std::string::npos) &&
                !(std::string(b.id).rfind("DSS04", 0) == 0 && f.isaca_control.find("DSS04") != std::string::npos) &&
                !(std::string(b.id).rfind("BAI10", 0) == 0 && f.isaca_control.find("BAI10") != std::string::npos) &&
                !(std::string(b.id).rfind("BAI09", 0) == 0 && f.isaca_control.find("BAI09") != std::string::npos) &&
                !(std::string(b.id).rfind("APO12", 0) == 0 && f.isaca_control.find("APO12") != std::string::npos) &&
                !(std::string(b.id).rfind("MEA01", 0) == 0 && f.isaca_control.find("MEA01") != std::string::npos)) {
                continue;
            }
            Json::Value test(Json::objectValue);
            test["finding_id"] = f.finding_id;
            test["title"] = f.title;
            test["result"] = f.status;
            test["severity"] = f.severity;
            test["observation"] = f.message;
            test["corrective_action"] = f.change_required;
            test["rfc"] = f.rfc_ref;
            test["mitre"] = f.mitre_id;
            tests.append(test);
            statuses.push_back(f.status);
        }
        control["tests"] = tests;
        control["conclusion"] = conclusion(statuses);
        controls.append(control);
    }
    root["controls"] = controls;
    root["source_audit"] = framework_audit_to_json(report);
    root["grc_workpaper_v2"] = build_grc_workpaper_v2(report);
    return root;
}

void print_framework_audit(const FrameworkAuditReport& report) {
    std::cout << "WhiteDNS framework audit\n";
    std::cout << "Target: " << report.domain << "\n";
    std::cout << "Posture: " << report.posture << "  Fault score: " << report.fault_score << "/100\n";
    std::cout << "Sources: SANS | MITRE ATT&CK | RFC | IANA | ISACA COBIT\n";
    std::cout << "------------------------------------------------------------\n";
    for (const auto& f : report.findings) {
        std::cout << "[" << f.status << "] " << f.finding_id << "  " << f.title << "\n";
        std::cout << "        " << f.message << "\n";
        std::cout << "        SANS: " << f.sans_class << "\n";
        std::cout << "        MITRE: " << f.mitre_id << " (" << f.mitre_tactic << ")\n";
        std::cout << "        RFC: " << f.rfc_ref << "\n";
        std::cout << "        ISACA: " << f.isaca_control << "\n";
        if (!f.change_required.empty()) {
            std::cout << "        CHANGE: " << f.change_required << "\n";
        }
    }
}

} // namespace whitedns
