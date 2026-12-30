#include "whitedns/FrameworkAudit.h"
#include "whitedns/core/DohClient.h"
#include "whitedns/core/SiemExport.h"

#include <cctype>
#include <iostream>
#include <set>
#include <string>
#include <vector>

using namespace whitedns;
using namespace whitedns::core;

namespace {

int g_fails = 0;

void expect(bool cond, const std::string& what) {
    if (!cond) {
        std::cerr << "FAIL: " << what << "\n";
        ++g_fails;
    }
}

bool is_hex64_lower(const std::string& s) {
    if (s.size() != 64) return false;
    for (unsigned char c : s) {
        bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        if (!ok) return false;
    }
    return true;
}

void test_siem_formats() {
    SiemEvent ev;
    ev.timestamp = "2026-12-30T12:00:00Z";
    ev.qname = "bad\"quote.example.com";
    ev.qtype_name = "TXT";
    ev.resolver = "1.1.1.1";
    ev.transport = "udp";
    ev.rcode = 2;
    ev.rtt_ms = 25.5;
    ev.ede_code = 6;
    ev.ede_text = "DNSSEC Bogus\nline2";
    ev.stage = "FINDING";
    ev.telemetry_mode = "active_multi";
    ev.confidence = "high";
    ev.rule_id = "WDNS-DNSSEC-001";
    ev.answers = {"203.0.113.10"};
    ev.tags = {"dnssec", "rfc8914"};

    const std::string zeek = format_zeek_dns_json(ev);
    expect(zeek.find("\"ts\":\"2026-12-30T12:00:00Z\"") != std::string::npos, "zeek ts field");
    expect(zeek.find("\"id.resp_h\":\"1.1.1.1\"") != std::string::npos, "zeek id.resp_h");
    expect(zeek.find("\"query\":\"bad\\\"quote.example.com\"") != std::string::npos, "zeek escaped query");
    expect(zeek.find("\"qtype_name\":\"TXT\"") != std::string::npos, "zeek qtype_name");
    expect(zeek.find("\"rcode\":2") != std::string::npos, "zeek rcode");
    expect(zeek.find("\"rcode_name\":\"SERVFAIL\"") != std::string::npos, "zeek rcode_name");
    expect(zeek.find("\"rtt\":0.0255") != std::string::npos, "zeek rtt in seconds");
    expect(zeek.find("\"answers\":[\"203.0.113.10\"]") != std::string::npos, "zeek answers");
    expect(zeek.find("\"wdns_ede_code\":6") != std::string::npos, "zeek wdns_ede_code");
    expect(zeek.find("DNSSEC Bogus\\nline2") != std::string::npos, "zeek escaped newline");
    expect(zeek.find("\"wdns_stage\":\"FINDING\"") != std::string::npos, "zeek wdns_stage");
    expect(zeek.find("\"wdns_telemetry_mode\":\"active_multi\"") != std::string::npos, "zeek wdns_telemetry_mode");

    const std::string sigma = format_sigma_json(ev);
    expect(sigma.find("\"dns.question.name\":\"bad\\\"quote.example.com\"") != std::string::npos, "sigma question.name");
    expect(sigma.find("\"dns.question.type\":\"TXT\"") != std::string::npos, "sigma question.type");
    expect(sigma.find("\"dns.response_code\":\"SERVFAIL\"") != std::string::npos, "sigma response_code");
    expect(sigma.find("\"destination.ip\":\"1.1.1.1\"") != std::string::npos, "sigma destination.ip");
    expect(sigma.find("\"network.transport\":\"udp\"") != std::string::npos, "sigma network.transport");
    expect(sigma.find("\"rule.id\":\"WDNS-DNSSEC-001\"") != std::string::npos, "sigma rule.id");
    expect(sigma.find("\"event.outcome\":\"failure\"") != std::string::npos, "sigma failure outcome");
    expect(sigma.find("\"wdns.stage\":\"FINDING\"") != std::string::npos, "sigma wdns.stage");
    expect(sigma.find("\"wdns.telemetry_mode\":\"active_multi\"") != std::string::npos, "sigma wdns.telemetry_mode");

    ev.rcode = 0;
    ev.ede_code = -1;
    const std::string sigma_ok = format_sigma_json(ev);
    expect(sigma_ok.find("\"event.outcome\":\"success\"") != std::string::npos, "sigma success outcome");
    expect(sigma_ok.find("\"wdns.ede_code\":null") != std::string::npos, "sigma null ede_code when absent");
}

void test_stix_and_rpz() {
    std::vector<IndicatorRecord> inds;
    inds.push_back({
        "WDNS-POISON-001", "evil.example.com.", "CONFIRMED", "high",
        "Confirmed multi-gate poisoning", "2026-12-30T12:00:00Z", {"198.51.100.7"}
    });
    inds.push_back({
        "WDNS-DGA-001", "maybe.example.com", "ANOMALY", "low",
        "Unconfirmed DGA candidate", "2026-12-30T12:00:00Z", {}
    });
    inds.push_back({
        "WDNS-INJECT-001", "bad.com IN A 1.2.3.4\n; injected", "CONFIRMED", "high",
        "Injection test", "2026-12-30T12:00:00Z", {}
    });
    inds.push_back({
        "WDNS-INJECT-002", "$INCLUDE /etc/passwd", "CONFIRMED", "high",
        "Directive injection test", "2026-12-30T12:00:00Z", {}
    });
    inds.push_back({
        "WDNS-INJECT-003", "*.wildcard.example.com", "CONFIRMED", "high",
        "Wildcard label test", "2026-12-30T12:00:00Z", {}
    });
    inds.push_back({
        "WDNS-INJECT-004", "-leading-dash.example.com", "CONFIRMED", "high",
        "Leading dash label test", "2026-12-30T12:00:00Z", {}
    });

    const std::string stix_confirmed = export_stix21_bundle(inds, true);
    expect(stix_confirmed.find("\"type\": \"bundle\"") != std::string::npos, "stix bundle type");
    expect(stix_confirmed.find("\"spec_version\": \"2.1\"") != std::string::npos, "stix spec_version 2.1");
    expect(stix_confirmed.find("\"type\": \"indicator\"") != std::string::npos, "stix indicator type");
    expect(stix_confirmed.find("evil.example.com") != std::string::npos, "stix includes confirmed");
    expect(stix_confirmed.find("maybe.example.com") == std::string::npos, "stix excludes non-confirmed");
    expect(stix_confirmed.find("198.51.100.7") != std::string::npos, "stix includes ipv4 pattern");
    expect(stix_confirmed.find("\"confidence\": 90") != std::string::npos, "stix numeric confidence");

    const std::string stix_all = export_stix21_bundle(inds, false);
    expect(stix_all.find("maybe.example.com") != std::string::npos, "stix all includes anomaly");

    const std::string stix_repeat = export_stix21_bundle(inds, true);
    expect(stix_confirmed == stix_repeat, "stix bundle deterministic");

    const std::string rpz_confirmed = export_bind_rpz("rpz.corp.local.", inds, true);
    expect(rpz_confirmed.find("@ IN SOA rpz.corp.local. hostmaster.rpz.corp.local.") != std::string::npos, "rpz SOA header");
    expect(rpz_confirmed.find("@ IN NS localhost.") != std::string::npos, "rpz NS header");
    expect(rpz_confirmed.find("evil.example.com IN CNAME .") != std::string::npos, "rpz confirmed CNAME .");
    expect(rpz_confirmed.find("evil.example.com.") == std::string::npos, "rpz strips trailing dot on trigger");
    expect(rpz_confirmed.find("maybe.example.com") == std::string::npos, "rpz filters non-confirmed");
    expect(rpz_confirmed.find("injected") == std::string::npos, "rpz rejects newline/semicolon injection");
    expect(rpz_confirmed.find("$INCLUDE") == std::string::npos, "rpz rejects directive injection");
    expect(rpz_confirmed.find("*.wildcard.example.com") == std::string::npos, "rpz rejects wildcard label");
    expect(rpz_confirmed.find("-leading-dash") == std::string::npos, "rpz rejects leading dash label");

    const std::string rpz_bad_zone = export_bind_rpz("bad zone;\n$TTL 1", inds, true);
    expect(rpz_bad_zone.find("@ IN SOA rpz.local. hostmaster.rpz.local.") != std::string::npos, "rpz sanitizes invalid zone name");
}

void test_suppression_and_sinkholes() {
    std::vector<SuppressionRule> rules = {
        {"WDNS-DGA-001", "*.cdn.example.com", "2027-01-01T00:00:00Z", "Known CDN noise"},
        {"*", "verification.example.org", "2026-06-01T00:00:00Z", "Expired temporary suppression"},
        {"WDNS-FLUX-001", "exact.example.net.", "", "Permanent exact rule"},
        {"WDNS-TEST-001", "bad-date.example.com", "not-a-date", "Malformed expiry fails safe"},
        {"WDNS-TZ-001", "tz.example.com", "2026-12-30T14:00:00+02:00", "Equals 12:00:00Z"}
    };

    expect(is_suppressed("WDNS-DGA-001", "a.b.cdn.example.com", "2026-12-30T12:00:00Z", rules), "wildcard subdomain suppressed");
    expect(!is_suppressed("WDNS-DGA-001", "cdn.example.com", "2026-12-30T12:00:00Z", rules), "wildcard does not match bare suffix");
    expect(!is_suppressed("WDNS-DGA-001", "evilcdn.example.com", "2026-12-30T12:00:00Z", rules), "wildcard enforces dot boundary");
    expect(!is_suppressed("WDNS-OTHER-001", "a.cdn.example.com", "2026-12-30T12:00:00Z", rules), "rule id mismatch");
    expect(!is_suppressed("WDNS-ANY", "verification.example.org", "2026-12-30T12:00:00Z", rules), "expired wildcard rule ignored");
    expect(is_suppressed("WDNS-ANY", "verification.example.org", "2026-05-31T23:59:59Z", rules), "rule active before expiry");
    expect(is_suppressed("WDNS-FLUX-001", "EXACT.EXAMPLE.NET", "2030-01-01T00:00:00Z", rules), "non-expiring case-insensitive exact match");
    expect(!is_suppressed("WDNS-TEST-001", "bad-date.example.com", "2026-12-30T12:00:00Z", rules), "malformed expiry does not suppress");
    expect(!is_suppressed("WDNS-TZ-001", "tz.example.com", "2026-12-30T12:00:00Z", rules), "timezone-aware expiry enforced at boundary");
    expect(is_suppressed("WDNS-TZ-001", "tz.example.com", "2026-12-30T11:59:59Z", rules), "timezone-aware rule active 1s before expiry");

    std::vector<std::string> sinkholes = {"192.0.2.55", "10.255.0.0/16", "2001:db8::dead"};
    expect(is_authorized_sinkhole("192.0.2.55", sinkholes), "exact IPv4 sinkhole");
    expect(!is_authorized_sinkhole("192.0.2.56", sinkholes), "non-matching exact IPv4");
    expect(is_authorized_sinkhole("10.255.42.9", sinkholes), "CIDR /16 match");
    expect(!is_authorized_sinkhole("10.254.42.9", sinkholes), "CIDR /16 miss");
    expect(is_authorized_sinkhole("2001:DB8::DEAD", sinkholes), "exact IPv6 case-insensitive");
    expect(is_authorized_sinkhole("1.2.3.4", {"0.0.0.0/0"}), "CIDR /0 safe");
    expect(is_authorized_sinkhole("10.0.0.1", {"10.0.0.1/32"}), "CIDR /32 exact");
    expect(!is_authorized_sinkhole("10.0.0.1", {"10.0.0.1/33", "10.0.0.1/", "999.0.0.1/24"}), "malformed CIDRs ignored");
}

void test_framework_audit_posture_and_workpaper() {
    expect(posture_from_score(-5) == "ok", "negative score -> ok");
    expect(posture_from_score(0) == "ok", "0 -> ok");
    expect(posture_from_score(9) == "ok", "9 -> ok");
    expect(posture_from_score(10) == "warning", "10 -> warning");
    expect(posture_from_score(29) == "warning", "29 -> warning");
    expect(posture_from_score(30) == "degraded", "30 -> degraded");
    expect(posture_from_score(69) == "degraded", "69 -> degraded");
    expect(posture_from_score(70) == "exposed", "70 -> exposed");
    expect(posture_from_score(100) == "exposed", "100 -> exposed");

    expect(exit_code_from_posture("ok") == 0, "ok -> 0");
    expect(exit_code_from_posture("resilient") == 0, "legacy resilient -> 0");
    expect(exit_code_from_posture("warning") == 4, "warning -> 4");
    expect(exit_code_from_posture("WARNING") == 4, "case-insensitive warning -> 4");
    expect(exit_code_from_posture("degraded") == 2, "degraded -> 2");
    expect(exit_code_from_posture("exposed") == 3, "exposed -> 3");
    expect(exit_code_from_posture("unknown") == 1, "unknown -> 1");

    FrameworkAuditReport r;
    r.domain = "example.com";
    r.fault_score = 15;
    r.posture = "resilient";
    FrameworkFinding f1;
    f1.finding_id = "SANS-DNSSEC-009";
    f1.title = "DNSSEC cryptographic parent chain";
    f1.status = "warning";
    f1.severity = "medium";
    f1.message = "Missing DS record";
    f1.rfc_ref = "RFC4033/4034/4035";
    f1.mitre_id = "T1557";
    f1.isaca_control = "ISACA COBIT DSS05.02";
    r.findings.push_back(f1);

    FrameworkFinding f2;
    f2.finding_id = "RFC-SOA-001";
    f2.title = "SOA authority record";
    f2.status = "pass";
    f2.severity = "info";
    f2.message = "SOA present";
    f2.rfc_ref = "RFC1035";
    f2.mitre_id = "T1584.002";
    f2.isaca_control = "ISACA COBIT BAI10";
    r.findings.push_back(f2);

    const Json::Value wp1 = build_grc_workpaper_v2(r);
    const Json::Value wp2 = build_grc_workpaper_v2(r);
    expect(wp1["schema"].asString() == "whitedns.grc.workpaper.v2", "workpaper v2 schema");
    expect(wp1["evidence_mode"].asString() == "active_multi_resolver", "workpaper v2 evidence_mode");
    expect(wp1["posture"].asString() == "warning", "workpaper v2 unified posture");
    expect(wp1["recommended_exit_code"].asInt() == 4, "workpaper v2 recommended exit code");

    const std::string ts = wp1["generated_at_utc"].asString();
    expect(ts.size() == 20 && ts[10] == 'T' && ts[19] == 'Z', "workpaper v2 ISO-8601 UTC timestamp");

    const std::string d1 = wp1["source_audit_digest"].asString();
    const std::string d2 = wp2["source_audit_digest"].asString();
    expect(is_hex64_lower(d1), "workpaper v2 digest is 64-char hex SHA-256");
    expect(d1 == d2, "workpaper v2 digest is deterministic");

    r.findings[0].status = "pass";
    const Json::Value wp3 = build_grc_workpaper_v2(r);
    expect(wp3["source_audit_digest"].asString() != d1, "workpaper v2 digest changes with finding status");

    const Json::Value cw = wp1["crosswalk"];
    expect(cw.isArray(), "crosswalk is array");
    std::set<std::string> fw_names;
    for (const auto& entry : cw) {
        fw_names.insert(entry["framework"].asString());
    }
    const char* expected_fws[] = {
        "NIST SP 800-81r3",
        "NIST SP 800-53r5",
        "NIST CSF 2.0",
        "CIS Controls v8.1",
        "EU NIS2",
        "ITU-T X.800/X.805"
    };
    for (const char* fw : expected_fws) {
        expect(fw_names.count(fw) == 1, std::string("crosswalk includes ") + fw);
    }

    const Json::Value att = wp1["manual_attestations_required"];
    expect(att.isArray() && att.size() >= 4, "manual_attestations_required populated");
    const std::string att_json = att.toStyledString();
    expect(att_json.find("PDNS") != std::string::npos, "attestation mentions PDNS");
    expect(att_json.find("query log") != std::string::npos, "attestation mentions query log retention");
    expect(att_json.find("RPZ") != std::string::npos, "attestation mentions RPZ egress");
    expect(att_json.find("key custody") != std::string::npos, "attestation mentions key custody");

    // Verify legacy v1 workpaper preserves schema and embeds grc_workpaper_v2.
    r.findings[0].status = "warning";
    const Json::Value legacy = framework_workpaper_to_json(r);
    expect(legacy["schema"].asString() == "whitedns.isaca.workpaper.v1", "legacy v1 schema preserved");
    expect(legacy["grc_workpaper_v2"]["schema"].asString() == "whitedns.grc.workpaper.v2", "legacy v1 embeds grc_workpaper_v2");
}

} // namespace

void test_doh_answer_excludes_authority_soa() {
    // Negative-cache NODATA response from dns.google: contains Authority SOA ONLY (no Answer array).
    const std::string nodata_body = R"({"Status":0,"TC":false,"RD":true,"RA":true,"AD":false,"Question":[{"name":"accure.ai.","type":43}],"Authority":[{"name":"accure.ai.","type":6,"TTL":600,"data":"ns01.domaincontrol.com. dns.jomax.net. 2026123001 28800 7200 604800 600"}]})";
    int st = -1;
    auto recs = parse_doh_answer_json(nodata_body, &st);
    expect(st == 0, "doh status parsed");
    expect(recs.empty(), "doh Authority SOA must NOT leak into Answer records");

    // Positive response with Answer array + Authority SOA: only Answer record is returned.
    const std::string pos_body = R"({"Status":0,"Question":[{"name":"accure.ai.","type":1}],"Answer":[{"name":"accure.ai.","type":1,"TTL":300,"data":"198.51.100.10"}],"Authority":[{"name":"accure.ai.","type":6,"TTL":600,"data":"ns1.example. test.example. 1 2 3 4 5"}]})";
    auto pos_recs = parse_doh_answer_json(pos_body, &st);
    expect(pos_recs.size() == 1, "doh Answer only returns 1 record");
    expect(!pos_recs.empty() && pos_recs[0].type == 1 && pos_recs[0].value == "198.51.100.10", "doh Answer value preserved");
}

int main() {
    test_siem_formats();
    test_stix_and_rpz();
    test_suppression_and_sinkholes();
    test_framework_audit_posture_and_workpaper();
    test_doh_answer_excludes_authority_soa();

    if (g_fails > 0) {
        std::cerr << g_fails << " failure(s)\n";
        return 1;
    }
    std::cout << "test_research_suite ok\n";
    return 0;
}
