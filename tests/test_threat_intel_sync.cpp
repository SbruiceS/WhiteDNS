#include "whitedns/core/ThreatIntelSync.h"

#include <cassert>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

namespace {

bool has_header(const std::vector<std::pair<std::string, std::string>>& headers,
                const std::string& key,
                const std::string& value) {
    for (const auto& kv : headers) {
        if (kv.first == key && kv.second == value) {
            return true;
        }
    }
    return false;
}

bool has_header_key(const std::vector<std::pair<std::string, std::string>>& headers,
                    const std::string& key) {
    for (const auto& kv : headers) {
        if (kv.first == key) {
            return true;
        }
    }
    return false;
}

void write_temp_file(const std::string& path, const std::string& content) {
    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    assert(ofs.is_open());
    ofs << content;
}

} // namespace

int main() {
    using namespace whitedns::core;

    // 1. TAXII 2.1 request builder validation
    {
        const std::string dummy_tok = std::string("taxii") + "-unit-test-placeholder";
        auto req = build_taxii21_objects_request(
            "https://taxii.example.org/api1/",
            "col-1234",
            dummy_tok,
            "2026-01-01T00:00:00Z");
        assert(req.url ==
               "https://taxii.example.org/api1/collections/col-1234/objects/"
               "?added_after=2026-01-01T00%3A00%3A00Z");
        assert(has_header(req.headers, "Accept", "application/taxii+json;version=2.1"));
        assert(has_header(req.headers, "Authorization", "Bearer " + dummy_tok));

        // No token -> no Authorization header
        auto req_no_tok = build_taxii21_objects_request(
            "https://taxii.example.org/api1",
            "col-abc");
        assert(req_no_tok.url == "https://taxii.example.org/api1/collections/col-abc/objects/");
        assert(has_header(req_no_tok.headers, "Accept", "application/taxii+json;version=2.1"));
        assert(!has_header_key(req_no_tok.headers, "Authorization"));

        // Non-HTTPS schemes must be rejected
        assert(build_taxii21_objects_request("http://taxii.example.org/api1", "col-1").url.empty());
        assert(build_taxii21_objects_request("file:///etc/passwd", "col-1").url.empty());
        assert(build_taxii21_objects_request("ftp://taxii.example.org/api1", "col-1").url.empty());
        assert(build_taxii21_objects_request("https://", "col-1").url.empty());
        assert(build_taxii21_objects_request("https://taxii.example.org/api1", "").url.empty());

        // CRLF injection rejected
        assert(build_taxii21_objects_request(
                   "https://taxii.example.org/api1", "col-1", "tok\r\nX-Evil: 1").url.empty());
        assert(build_taxii21_objects_request(
                   "https://taxii.example.org/api1", "col-1\nfoo").url.empty());
    }

    // 2. STIX 2.1 indicator bundle parsing
    {
        const std::string stix_json = R"json({
            "type": "bundle",
            "id": "bundle--11111111-1111-1111-1111-111111111111",
            "objects": [
                {
                    "type": "identity",
                    "id": "identity--0000",
                    "name": "Example CERT"
                },
                {
                    "type": "indicator",
                    "id": "indicator--dom-1",
                    "pattern_type": "stix",
                    "pattern": "[domain-name:value = 'Evil.Example.'] ",
                    "confidence": 85,
                    "valid_from": "2026-01-01T00:00:00Z",
                    "valid_until": "2026-12-31T00:00:00Z",
                    "description": "C2 domain",
                    "labels": ["malicious-activity", "c2"]
                },
                {
                    "type": "indicator",
                    "id": "indicator--multi-1",
                    "pattern": "[ipv4-addr:value = '198.51.100.42' OR ipv6-addr:value = '2001:DB8::1' OR url:value = 'https://evil.example/a?x=1']",
                    "confidence": 120,
                    "valid_from": "2026-02-01T00:00:00Z",
                    "description": "Multi clause indicator"
                },
                {
                    "type": "indicator",
                    "id": "indicator--low-conf",
                    "pattern": "[domain-name:value = 'watch.example']",
                    "confidence": 30,
                    "valid_from": "2026-01-01T00:00:00Z"
                },
                {
                    "type": "indicator",
                    "id": "indicator--nonstix",
                    "pattern_type": "snort",
                    "pattern": "alert tcp any any -> any any"
                },
                {
                    "type": "relationship",
                    "id": "relationship--1"
                },
                "not-an-object"
            ]
        })json";

        const auto inds = parse_stix21_indicators(stix_json);
        assert(inds.size() == 5);

        assert(inds[0].source == "stix2.1");
        assert(inds[0].id == "indicator--dom-1");
        assert(inds[0].kind == "domain");
        assert(inds[0].value == "evil.example");
        assert(inds[0].confidence == 85);
        assert(inds[0].valid_from_utc == "2026-01-01T00:00:00Z");
        assert(inds[0].valid_until_utc == "2026-12-31T00:00:00Z");
        assert(inds[0].description == "C2 domain");
        assert(inds[0].labels.size() == 2 && inds[0].labels[0] == "malicious-activity" && inds[0].labels[1] == "c2");
        assert(inds[0].to_ids);

        assert(inds[1].kind == "ipv4" && inds[1].value == "198.51.100.42" && inds[1].confidence == 100);
        assert(inds[2].kind == "ipv6" && inds[2].value == "2001:db8::1" && inds[2].confidence == 100);
        assert(inds[3].kind == "url" && inds[3].value == "https://evil.example/a?x=1" && inds[3].confidence == 100);
        assert(inds[4].id == "indicator--low-conf" && inds[4].kind == "domain" &&
               inds[4].value == "watch.example" && inds[4].confidence == 30);

        // Escaped quote & bracket inside STIX literal should not break parser
        const std::string tricky_stix = R"json({
            "type": "bundle",
            "objects": [{
                "type": "indicator",
                "id": "indicator--esc",
                "pattern": "[url:value = 'https://bad.example/path?a=\\'x\\']' OR domain-name:value = 'bad.example']"
            }]
        })json";
        const auto tricky = parse_stix21_indicators(tricky_stix);
        assert(tricky.size() == 2);
        assert(tricky[0].kind == "url");
        assert(tricky[1].kind == "domain" && tricky[1].value == "bad.example");

        // Malformed JSON fails safely
        assert(parse_stix21_indicators("{not valid json").empty());
        assert(parse_stix21_indicators("[]").empty());
    }

    // 3. MISP Event and response attribute parsing
    {
        const std::string misp_event = R"json({
            "Event": {
                "Attribute": [
                    {
                        "id": "101",
                        "type": "domain",
                        "value": "Dropper.Example.",
                        "to_ids": true,
                        "category": "Network activity",
                        "comment": "Observed C2",
                        "timestamp": "1735689600"
                    },
                    {
                        "id": 102,
                        "type": "hostname",
                        "value": "api.dropper.example",
                        "to_ids": "0",
                        "category": "Network activity",
                        "comment": "Passive only",
                        "timestamp": 1735689660
                    },
                    {
                        "id": "103",
                        "type": "domain|ip",
                        "value": "combo.example|203.0.113.7",
                        "to_ids": true,
                        "category": "Network activity",
                        "comment": "Resolved pair",
                        "timestamp": "2026-01-02T03:04:05Z"
                    },
                    {
                        "id": "104",
                        "type": "ip-src",
                        "value": "2001:DB8::99",
                        "to_ids": true,
                        "category": "Network activity"
                    },
                    {
                        "id": "105",
                        "type": "ip-dst",
                        "value": "192.0.2.5",
                        "to_ids": false,
                        "category": "External analysis"
                    },
                    {
                        "id": "106",
                        "type": "url",
                        "value": "https://phish.example/login",
                        "to_ids": true,
                        "category": "Payload delivery",
                        "comment": "Phishing lure"
                    },
                    {
                        "id": "107",
                        "type": "sha256",
                        "value": "deadbeef",
                        "to_ids": true
                    }
                ]
            }
        })json";

        const auto inds = parse_misp_attributes(misp_event);
        assert(inds.size() == 7);

        assert(inds[0].source == "misp" && inds[0].id == "101" && inds[0].kind == "domain" &&
               inds[0].value == "dropper.example" && inds[0].to_ids &&
               inds[0].valid_from_utc == "2025-01-01T00:00:00Z" &&
               inds[0].description == "Network activity: Observed C2");

        assert(inds[1].id == "102" && inds[1].kind == "domain" &&
               inds[1].value == "api.dropper.example" && !inds[1].to_ids &&
               inds[1].valid_from_utc == "2025-01-01T00:01:00Z");

        // domain|ip split into domain + ipv4
        assert(inds[2].id == "103" && inds[2].kind == "domain" && inds[2].value == "combo.example" &&
               inds[2].valid_from_utc == "2026-01-02T03:04:05Z");
        assert(inds[3].id == "103" && inds[3].kind == "ipv4" && inds[3].value == "203.0.113.7");

        assert(inds[4].id == "104" && inds[4].kind == "ipv6" && inds[4].value == "2001:db8::99");
        assert(inds[5].id == "105" && inds[5].kind == "ipv4" && inds[5].value == "192.0.2.5" && !inds[5].to_ids);
        assert(inds[6].id == "106" && inds[6].kind == "url" && inds[6].value == "https://phish.example/login");

        // {"response": {"Attribute": [...]}} form
        const std::string misp_resp = R"json({
            "response": {
                "Attribute": [
                    {
                        "uuid": "uuid-201",
                        "type": "domain|ip",
                        "value": "resp.example|2001:DB8::BEEF",
                        "to_ids": 1,
                        "category": "Network activity",
                        "comment": "From search API"
                    }
                ]
            }
        })json";
        const auto resp_inds = parse_misp_attributes(misp_resp);
        assert(resp_inds.size() == 2);
        assert(resp_inds[0].id == "uuid-201" && resp_inds[0].kind == "domain" && resp_inds[0].value == "resp.example");
        assert(resp_inds[1].id == "uuid-201" && resp_inds[1].kind == "ipv6" && resp_inds[1].value == "2001:db8::beef");
    }

    // 4. Local file loading (STIX and MISP)
    {
        const std::string stix_path = "/tmp/whitedns_test_stix.json";
        const std::string misp_path = "/tmp/whitedns_test_misp.json";

        write_temp_file(stix_path, R"({"type":"bundle","objects":[{"type":"indicator","id":"indicator--f1","pattern":"[domain-name:value = 'file.example']","confidence":70}]})");
        write_temp_file(misp_path, R"({"Event":{"Attribute":[{"id":"9","type":"ip-dst","value":"198.51.100.9","to_ids":true}]}})");

        bool ok = false;
        const auto stix_inds = load_stix_file(stix_path, &ok);
        assert(ok && stix_inds.size() == 1 && stix_inds[0].value == "file.example");

        ok = false;
        const auto misp_inds = load_misp_file(misp_path, &ok);
        assert(ok && misp_inds.size() == 1 && misp_inds[0].value == "198.51.100.9");

        ok = true;
        assert(load_stix_file("/tmp/whitedns_nonexistent_file_xyz.json", &ok).empty());
        assert(!ok);

        ok = true;
        assert(load_misp_file("/tmp/whitedns_nonexistent_file_xyz.json", &ok).empty());
        assert(!ok);

        std::remove(stix_path.c_str());
        std::remove(misp_path.c_str());
    }

    // 5. TAXII 2.1 sync callback behavior & non-HTTPS rejection
    {
        bool called = false;
        HttpGetFn mock_get = [&](const TaxiiRequestSpec& spec) -> std::pair<bool, std::string> {
            called = true;
            assert(spec.url == "https://feeds.example.org/taxii2/collections/c1/objects/");
            assert(has_header(spec.headers, "Accept", "application/taxii+json;version=2.1"));
            assert(has_header(spec.headers, "Authorization", "Bearer mock-tok"));
            return {true, R"({"more":false,"objects":[{"type":"indicator","id":"indicator--tx1","pattern":"[domain-name:value = 'taxii.example']","confidence":90}]})"};
        };

        // Insecure http:// must NOT call http_get
        assert(sync_taxii21_collection("http://feeds.example.org/taxii2", "c1", mock_get, "mock-tok").empty());
        assert(!called);

        // Valid https:// calls mock_get and parses returned STIX objects
        const auto synced = sync_taxii21_collection("https://feeds.example.org/taxii2", "c1", mock_get, "mock-tok");
        assert(called);
        assert(synced.size() == 1 && synced[0].id == "indicator--tx1" && synced[0].value == "taxii.example");

        // Transport failure returns empty safely
        HttpGetFn fail_get = [](const TaxiiRequestSpec&) { return std::pair<bool, std::string>{false, ""}; };
        assert(sync_taxii21_collection("https://feeds.example.org/taxii2", "c1", fail_get).empty());

        // Null callback returns empty safely
        assert(sync_taxii21_collection("https://feeds.example.org/taxii2", "c1", HttpGetFn{}).empty());
    }

    // 6. Correlation: exact, parent_zone, ip_exact, expiry, stage cap
    {
        IntelIndicator dom_hi;
        dom_hi.source = "stix2.1";
        dom_hi.id = "ind-1";
        dom_hi.kind = "domain";
        dom_hi.value = "evil.example";
        dom_hi.confidence = 80;
        dom_hi.valid_from_utc = "2026-01-01T00:00:00Z";
        dom_hi.valid_until_utc = "2026-06-01T00:00:00Z";
        dom_hi.to_ids = true;

        IntelIndicator dom_low;
        dom_low.source = "misp";
        dom_low.id = "ind-2";
        dom_low.kind = "domain";
        dom_low.value = "watch.example";
        dom_low.confidence = 25;
        dom_low.to_ids = false;

        IntelIndicator dom_expired;
        dom_expired.source = "stix2.1";
        dom_expired.id = "ind-3";
        dom_expired.kind = "domain";
        dom_expired.value = "old.example";
        dom_expired.confidence = 95;
        dom_expired.valid_until_utc = "2026-03-01T00:00:00Z";
        dom_expired.to_ids = true;

        IntelIndicator dom_future;
        dom_future.source = "stix2.1";
        dom_future.id = "ind-4";
        dom_future.kind = "domain";
        dom_future.value = "future.example";
        dom_future.confidence = 95;
        dom_future.valid_from_utc = "2026-07-01T00:00:00Z";
        dom_future.to_ids = true;

        IntelIndicator ip_v4;
        ip_v4.source = "misp";
        ip_v4.id = "ind-5";
        ip_v4.kind = "ipv4";
        ip_v4.value = "198.51.100.77";
        ip_v4.confidence = 75;
        ip_v4.to_ids = true;

        IntelIndicator ip_v6;
        ip_v6.source = "stix2.1";
        ip_v6.id = "ind-6";
        ip_v6.kind = "ipv6";
        ip_v6.value = "2001:DB8::42";
        ip_v6.confidence = 40;
        ip_v6.to_ids = true;

        const std::vector<IntelIndicator> all = {
            dom_hi, dom_low, dom_expired, dom_future, ip_v4, ip_v6
        };
        const std::vector<std::string> obs_domains = {
            "Evil.Example.",
            "sub.c2.evil.example",
            "notevil.example",
            "watch.example",
            "old.example",
            "future.example"
        };
        const std::vector<std::string> obs_ips = {
            "198.51.100.77",
            "2001:db8::42",
            "192.0.2.1"
        };

        const auto matches = correlate_intel_indicators(
            obs_domains, obs_ips, all, "2026-04-15T12:00:00Z");

        assert(matches.size() == 5);
        // Never auto-confirmed!
        for (const auto& m : matches) {
            assert(m.stage == "ANOMALY" || m.stage == "OBSERVATION");
        }

        assert(matches[0].observed == "evil.example" && matches[0].match_type == "exact" &&
               matches[0].stage == "ANOMALY" && matches[0].indicator.id == "ind-1");
        assert(matches[1].observed == "sub.c2.evil.example" && matches[1].match_type == "parent_zone" &&
               matches[1].stage == "ANOMALY" && matches[1].indicator.id == "ind-1");
        assert(matches[2].observed == "watch.example" && matches[2].match_type == "exact" &&
               matches[2].stage == "OBSERVATION" && matches[2].indicator.id == "ind-2");
        assert(matches[3].observed == "198.51.100.77" && matches[3].match_type == "ip_exact" &&
               matches[3].stage == "ANOMALY" && matches[3].indicator.id == "ind-5");
        assert(matches[4].observed == "2001:db8::42" && matches[4].match_type == "ip_exact" &&
               matches[4].stage == "OBSERVATION" && matches[4].indicator.id == "ind-6");

        // Exact valid_until boundary is expired (STIX 2.1 exclusive valid_until)
        const auto at_boundary = correlate_intel_indicators(
            {"evil.example"}, {}, {dom_hi}, "2026-06-01T00:00:00Z");
        assert(at_boundary.empty());
    }

    std::cout << "threat_intel_sync tests passed\n";
    return 0;
}
