#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#ifndef _WIN32
#include <sys/stat.h>
#endif

#include "whitedns/FrameworkAudit.h"
#include "whitedns/core/Enrich.h"
#include "whitedns/core/PathSafe.h"
#include "whitedns/core/SiemExport.h"
#include "whitedns/core/TlsVerify.h"
#include "whitedns/core/Wire.h"

using namespace whitedns;
using namespace whitedns::core;

#define REQUIRE(cond)                                                          \
    do {                                                                       \
        if (!(cond)) {                                                         \
            std::cerr << "FAIL " << __FILE__ << ":" << __LINE__ << ": " #cond  \
                      << "\n";                                                 \
            std::exit(1);                                                      \
        }                                                                      \
    } while (0)

static bool is_lower_hex_64(const std::string& s) {
    if (s.size() != 64) return false;
    for (unsigned char c : s) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

static void test_path_safe() {
    const std::string sf = safe_filename("../../etc/passwd");
    REQUIRE(!sf.empty() && sf.find('/') == std::string::npos &&
            sf.find('\\') == std::string::npos && sf.find("..") == std::string::npos);
    REQUIRE(safe_filename("..") == "unknown");
    REQUIRE(safe_filename(".") == "unknown");
    REQUIRE(safe_filename("Example.COM") == "example.com");
    const std::string sf2 = safe_filename("a..b//c\\d\ne");
    REQUIRE(sf2.find("..") == std::string::npos && sf2.find('/') == std::string::npos &&
            sf2.find('\\') == std::string::npos && sf2.find('\n') == std::string::npos);
    REQUIRE(safe_filename(std::string(200, 'x')).size() == 128);

    const auto base = std::filesystem::temp_directory_path() / "wd_sec_base";
    REQUIRE(is_path_within(base, base / "ok.json"));
    REQUIRE(!is_path_within(base, base / ".." / "escape.json"));
    REQUIRE(!is_path_within(base, std::filesystem::temp_directory_path() / "wd_sec_base2" / "sib.json"));

    REQUIRE(is_valid_rfc1035_domain("accure.ai"));
    REQUIRE(is_valid_rfc1035_domain("_dmarc.accure.ai"));
    REQUIRE(is_valid_rfc1035_domain("_smtp._tls.example.com."));
    REQUIRE(!is_valid_rfc1035_domain(""));
    REQUIRE(!is_valid_rfc1035_domain("../evil.com"));
    REQUIRE(!is_valid_rfc1035_domain("-bad.example.com"));
    REQUIRE(!is_valid_rfc1035_domain("bad-.example.com"));
    REQUIRE(!is_valid_rfc1035_domain("bad\"quote.example.com"));
    REQUIRE(!is_valid_rfc1035_domain("bad\nline.example.com"));
    REQUIRE(!is_valid_rfc1035_domain(std::string(64, 'a') + ".com"));

    int out = 0;
    REQUIRE(parse_int_checked("42", 1, 100, out) && out == 42);
    REQUIRE(!parse_int_checked("0", 1, 100, out));
    REQUIRE(!parse_int_checked("999999999999999999999", 1, 100, out));
    REQUIRE(!parse_int_checked("12abc", 1, 100, out));

    REQUIRE(escape_html("<script>\"x\"&'y'</script>") ==
            "&lt;script&gt;&quot;x&quot;&amp;&#39;y&#39;&lt;/script&gt;");
    REQUIRE(escape_prometheus_label("a\"b\\c\nd\re") == "a\\\"b\\\\c\\nd\\re");

    // NIST FIPS 180-4 SHA-256 test vectors
    REQUIRE(sha256_hex_standalone("") ==
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    REQUIRE(sha256_hex_standalone("abc") ==
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    // Atomic private write creates 0600 file inside 0700 dir on POSIX
    const auto priv_dir = std::filesystem::temp_directory_path() / "wd_sec_priv_test";
    const auto priv_file = priv_dir / "state.json";
    REQUIRE(ensure_private_dir(priv_dir));
    REQUIRE(atomic_write_private(priv_file, "{\"ok\":true}\n"));
#ifndef _WIN32
    struct stat st_dir{}, st_file{};
    REQUIRE(::stat(priv_dir.c_str(), &st_dir) == 0 && (st_dir.st_mode & 0777) == 0700);
    REQUIRE(::stat(priv_file.c_str(), &st_file) == 0 && (st_file.st_mode & 0777) == 0600);
#endif
    std::error_code ec;
    std::filesystem::remove_all(priv_dir, ec);

    // Secret redaction (constructed dynamically to avoid secret-scanner noise)
    const std::string aws = std::string("AK") + "IAIOSFODNN7EXAMPLE";
    const std::string jwt = std::string("eyJhbGciOi") + "JIUzI1NiJ9." + "eyJzdWIiOiIxIn0." + "abcDEF123_-";
    const std::string url = std::string("https://") + "alice:supersecret@example.com/api";
    const std::string hdr = std::string("Authorization: ") + "Bearer tok_1234567890abcdef";
    const std::string kv = std::string("{\"api_key\": \"") + "mysecretvalue123\"}";
    const std::string ght = std::string("ghp_") + "1234567890abcdefghijklmnopqrstuvwxyz";
    const std::string pem = std::string("-----BEGIN ") + "PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----";
    const std::string r1 = redact_secrets_strict(aws + " " + jwt + " " + url + " " + hdr + " " + kv + " " + ght + " " + pem);
    REQUIRE(r1.find("IOSFODNN7EXAMPLE") == std::string::npos);
    REQUIRE(r1.find("eyJzdWIiOiIxIn0") == std::string::npos);
    REQUIRE(r1.find("supersecret") == std::string::npos);
    REQUIRE(r1.find("tok_1234567890abcdef") == std::string::npos);
    REQUIRE(r1.find("mysecretvalue123") == std::string::npos);
    REQUIRE(r1.find("1234567890abcdefghijklmnopqrstuvwxyz") == std::string::npos);
    REQUIRE(r1.find("BEGIN PRIVATE KEY") == std::string::npos);
    std::cout << "[ok] test_path_safe\n";
}

static void test_tls_ssrf_and_url() {
    REQUIRE(tls::is_public_routable_ip("8.8.8.8"));
    REQUIRE(tls::is_public_routable_ip("1.1.1.1"));
    REQUIRE(tls::is_public_routable_ip("2606:4700:4700::1111"));

    REQUIRE(!tls::is_public_routable_ip("127.0.0.1"));
    REQUIRE(!tls::is_public_routable_ip("0.0.0.0"));
    REQUIRE(!tls::is_public_routable_ip("169.254.169.254"));
    REQUIRE(!tls::is_public_routable_ip("10.0.0.1"));
    REQUIRE(!tls::is_public_routable_ip("172.16.0.1"));
    REQUIRE(!tls::is_public_routable_ip("192.168.1.1"));
    REQUIRE(!tls::is_public_routable_ip("224.0.0.1"));
    REQUIRE(!tls::is_public_routable_ip("::1"));
    REQUIRE(!tls::is_public_routable_ip("::"));
    REQUIRE(!tls::is_public_routable_ip("fe80::1"));
    REQUIRE(!tls::is_public_routable_ip("fc00::1"));
    REQUIRE(!tls::is_public_routable_ip("::ffff:127.0.0.1"));
    REQUIRE(!tls::is_public_routable_ip("64:ff9b::169.254.169.254"));

    // RFC 1918 allowed only when allow_private=true; loopback/IMDS still blocked
    REQUIRE(tls::is_ip_allowed("10.0.0.1", true));
    REQUIRE(tls::is_ip_allowed("172.31.254.10", true));
    REQUIRE(!tls::is_ip_allowed("127.0.0.1", true));
    REQUIRE(!tls::is_ip_allowed("169.254.169.254", true));

    std::string scheme, host, path;
    int port = 0;
    REQUIRE(tls::parse_url_parts("https://dns.google/resolve?name=a.b#frag", scheme, host, port, path));
    REQUIRE(scheme == "https" && host == "dns.google" && port == 443 && path == "/resolve?name=a.b");
    REQUIRE(!tls::parse_url_parts("https://user:pass@dns.google/resolve", scheme, host, port, path));
    REQUIRE(!tls::parse_url_parts("https://dns.google/\r\nX-Inject: 1", scheme, host, port, path));
    REQUIRE(!tls::parse_url_parts("file:///etc/passwd", scheme, host, port, path));

    REQUIRE(tls::parse_int_clamped("999", 1, 100, 5) == 100);
    REQUIRE(tls::parse_int_clamped("-5", 1, 100, 5) == 1);
    REQUIRE(tls::parse_int_clamped("bad", 1, 100, 5) == 5);
    REQUIRE(tls::url_encode_component("a b/c?d") == "a%20b%2Fc%3Fd");
    std::cout << "[ok] test_tls_ssrf_and_url\n";
}

static void test_evidence_sha256_and_siem() {
    FrameworkAuditReport rep;
    rep.domain = "example.com";
    rep.posture = "ok";
    FrameworkFinding f;
    f.finding_id = "WDNS-TEST-001";
    f.status = "PASS";
    f.severity = "info";
    f.message = "original message";
    f.rfc_ref = "RFC 1035";
    rep.findings.push_back(f);

    Json::Value j1 = framework_audit_to_json(rep);
    const std::string h1 = j1["evidence_sha256"].asString();
    REQUIRE(is_lower_hex_64(h1));

    // Mutating message or severity MUST change evidence_sha256 (unlike old FNV-1a).
    rep.findings[0].message = "tampered message";
    const std::string h2 = framework_audit_to_json(rep)["evidence_sha256"].asString();
    REQUIRE(is_lower_hex_64(h2) && h1 != h2);

    rep.findings[0].message = "original message";
    rep.findings[0].severity = "high";
    const std::string h3 = framework_audit_to_json(rep)["evidence_sha256"].asString();
    REQUIRE(is_lower_hex_64(h3) && h1 != h3);

    SiemEvent ev;
    ev.qname = "example.com";
    ev.qtype_name = "A";
    ev.rcode = 0;
    ev.ede_text = std::string("Authorization: ") + "Bearer supersecrettoken999";
    const std::string zeek = format_zeek_dns_json(ev);
    REQUIRE(zeek.find("\"schema_version\":\"1.0\"") != std::string::npos);
    REQUIRE(zeek.find("\"event_id\":\"") != std::string::npos);
    REQUIRE(zeek.find("\"trace_id\":\"") != std::string::npos);
    REQUIRE(zeek.find("supersecrettoken999") == std::string::npos);

    const std::string sigma = format_sigma_json(ev);
    REQUIRE(sigma.find("\"schema_version\":\"1.0\"") != std::string::npos);
    REQUIRE(sigma.find("supersecrettoken999") == std::string::npos);
    // Verify UUIDv5 version nibble ('5') in event_id
    auto pos = zeek.find("\"event_id\":\"");
    REQUIRE(pos != std::string::npos);
    std::string uuid = zeek.substr(pos + 12, 36);
    REQUIRE(uuid.size() == 36 && uuid[14] == '5');
    std::cout << "[ok] test_evidence_sha256_and_siem\n";
}

static bool decode_rejects(const std::vector<uint8_t>& pkt) {
    try {
        size_t off = 0;
        return decode_qname(pkt, off).empty();
    } catch (const std::exception&) {
        return true;
    }
}

static void test_wire_and_pcap_safety() {
    // Self-pointer compression bomb: offset 0 points to offset 0 (0xC0 0x00)
    std::vector<uint8_t> self_ptr = {0xC0, 0x00};
    REQUIRE(decode_rejects(self_ptr));

    // Forward-pointer jump: offset 0 points to offset 4 (0xC0 0x04)
    std::vector<uint8_t> fwd_ptr = {0xC0, 0x04, 0x00, 0x00, 0x01, 'a', 0x00};
    REQUIRE(decode_rejects(fwd_ptr));

    // Invalid label length > 63 (0x40 = 64)
    std::vector<uint8_t> bad_len(70, 'a');
    bad_len[0] = 0x40;
    REQUIRE(decode_rejects(bad_len));

    // Crafted PCAP with 4 GiB incl_len must not OOM or crash.
    const auto pcap_path = std::filesystem::temp_directory_path() / "whitedns_sec_oom.pcap";
    {
        std::ofstream f(pcap_path, std::ios::binary);
        const uint8_t gh[24] = {
            0xd4, 0xc3, 0xb2, 0xa1, 0x02, 0x00, 0x04, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0xff, 0xff, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00
        };
        f.write(reinterpret_cast<const char*>(gh), sizeof(gh));
        const uint8_t ph[16] = {
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
        };
        f.write(reinterpret_cast<const char*>(ph), sizeof(ph));
    }
    std::streambuf* saved = std::cout.rdbuf();
    std::ostringstream sink;
    std::cout.rdbuf(sink.rdbuf());
    print_pcap(pcap_path.string());
    std::cout.rdbuf(saved);
    std::error_code ec;
    std::filesystem::remove(pcap_path, ec);
    std::cout << "[ok] test_wire_and_pcap_safety\n";
}

int main() {
    test_path_safe();
    test_tls_ssrf_and_url();
    test_evidence_sha256_and_siem();
    test_wire_and_pcap_safety();
    std::cout << "ALL SECURITY HARDENING TESTS PASSED\n";
    return 0;
}
