#include "whitedns/core/DohClient.h"
#include "whitedns/core/TlsVerify.h"

#include <cctype>
#include <cstdlib>
#include <iostream>
#include <sstream>
#include <vector>

#ifdef WHITEDNS_HAVE_OPENSSL
#include <openssl/err.h>
#include <openssl/ssl.h>
#endif

#ifndef _WIN32
#include <arpa/inet.h>
#include <netdb.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace whitedns {
namespace core {
namespace {

std::string url_encode(const std::string& s) {
    return tls::url_encode_component(s);
}

int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

std::vector<uint8_t> parse_hex(const std::string& hex) {
    std::vector<uint8_t> out;
    std::string h;
    for (char c : hex) {
        if (std::isxdigit(static_cast<unsigned char>(c))) h.push_back(c);
    }
    if (h.size() % 2) return {};
    for (size_t i = 0; i + 1 < h.size(); i += 2) {
        int hi = hex_nibble(h[i]);
        int lo = hex_nibble(h[i + 1]);
        if (hi < 0 || lo < 0) return {};
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return out;
}

std::vector<uint8_t> b64_decode(const std::string& in) {
    static const int T[256] = {
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,62,-1,-1,-1,63,52,53,54,55,56,57,58,59,60,61,-1,-1,-1,-1,-1,-1,
        -1,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,-1,-1,-1,-1,-1,
        -1,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,41,42,43,44,45,46,47,48,49,50,51,-1,-1,-1,-1,-1
    };
    std::vector<uint8_t> out;
    int val = 0, bits = -8;
    for (unsigned char c : in) {
        if (c == '=' || c == ' ' || c == '\n') continue;
        if (T[c] < 0) continue;
        val = (val << 6) + T[c];
        bits += 6;
        if (bits >= 0) {
            out.push_back(static_cast<uint8_t>((val >> bits) & 0xff));
            bits -= 8;
        }
    }
    return out;
}

std::vector<std::string> split_ws(const std::string& s) {
    std::istringstream in(s);
    std::vector<std::string> parts;
    std::string p;
    while (in >> p) parts.push_back(p);
    return parts;
}

DnsRecord record_from_doh(int type, int ttl, const std::string& data) {
    DnsRecord rec;
    rec.type = static_cast<uint16_t>(type);
    rec.type_name = dns_type_to_string(rec.type);
    rec.ttl = ttl < 0 ? 0u : static_cast<uint32_t>(ttl);
    rec.value = data;
    auto parts = split_ws(data);
    if (type == DNS_TYPE_DS && parts.size() >= 4) {
        int tag_i = tls::parse_int_clamped(parts[0], 0, 65535, -1);
        int alg_i = tls::parse_int_clamped(parts[1], 0, 255, -1);
        int dt_i = tls::parse_int_clamped(parts[2], 0, 255, -1);
        if (tag_i >= 0 && alg_i >= 0 && dt_i >= 0) {
            uint16_t tag = static_cast<uint16_t>(tag_i);
            uint8_t alg = static_cast<uint8_t>(alg_i);
            uint8_t dt = static_cast<uint8_t>(dt_i);
            auto digest = parse_hex(parts[3]);
            rec.rdata.push_back(static_cast<uint8_t>(tag >> 8));
            rec.rdata.push_back(static_cast<uint8_t>(tag & 0xff));
            rec.rdata.push_back(alg);
            rec.rdata.push_back(dt);
            rec.rdata.insert(rec.rdata.end(), digest.begin(), digest.end());
        }
    } else if (type == DNS_TYPE_DNSKEY && parts.size() >= 4) {
        int flags_i = tls::parse_int_clamped(parts[0], 0, 65535, -1);
        int proto_i = tls::parse_int_clamped(parts[1], 0, 255, -1);
        int alg_i = tls::parse_int_clamped(parts[2], 0, 255, -1);
        if (flags_i >= 0 && proto_i >= 0 && alg_i >= 0) {
            uint16_t flags = static_cast<uint16_t>(flags_i);
            uint8_t proto = static_cast<uint8_t>(proto_i);
            uint8_t alg = static_cast<uint8_t>(alg_i);
            auto key = b64_decode(parts[3]);
            rec.rdata.push_back(static_cast<uint8_t>(flags >> 8));
            rec.rdata.push_back(static_cast<uint8_t>(flags & 0xff));
            rec.rdata.push_back(proto);
            rec.rdata.push_back(alg);
            rec.rdata.insert(rec.rdata.end(), key.begin(), key.end());
        }
    }
    return rec;
}

#ifdef WHITEDNS_HAVE_OPENSSL
#ifndef _WIN32
std::string https_get(const std::string& host, const std::string& path, bool allow_private = false) {
    if (tls::has_ctl_or_crlf(host) || tls::has_ctl_or_crlf(path)) return {};
    if (!tls::validate_url_target("https://" + host + path, allow_private)) return {};

    addrinfo hints{};
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_family = AF_UNSPEC;
    addrinfo* res = nullptr;
    if (getaddrinfo(host.c_str(), "443", &hints, &res) != 0) return {};
    tls::SocketFd sock = tls::kInvalidSocketFd;
    for (addrinfo* ai = res; ai; ai = ai->ai_next) {
        if (!tls::is_sockaddr_allowed(ai->ai_addr, allow_private)) continue;
        sock = tls::connect_nonblocking_with_timeout(
            ai->ai_addr, ai->ai_addrlen, ai->ai_family, ai->ai_socktype, ai->ai_protocol,
            tls::kDefaultNetTimeoutMs);
        if (sock != tls::kInvalidSocketFd) break;
    }
    freeaddrinfo(res);
    if (sock == tls::kInvalidSocketFd) return {};

    SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx || !tls::configure_strict_tls_ctx(ctx)) {
        if (ctx) SSL_CTX_free(ctx);
        tls::close_socket_fd(sock);
        return {};
    }
    SSL* ssl = SSL_new(ctx);
    if (!ssl || !tls::configure_tls_host_verify(ssl, host, true) ||
        SSL_set_fd(ssl, static_cast<int>(sock)) != 1) {
        if (ssl) SSL_free(ssl);
        SSL_CTX_free(ctx);
        tls::close_socket_fd(sock);
        return {};
    }
    if (!tls::ssl_connect_with_timeout(ssl, sock, tls::kDefaultNetTimeoutMs) ||
        !tls::verify_tls_post_handshake(ssl)) {
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        tls::close_socket_fd(sock);
        return {};
    }
    std::ostringstream req;
    req << "GET " << path << " HTTP/1.1\r\n"
        << "Host: " << host << "\r\n"
        << "Accept: application/dns-json\r\n"
        << "User-Agent: WhiteDNS/2.0\r\n"
        << "Connection: close\r\n\r\n";
    std::string r = req.str();
    if (!tls::ssl_write_all_with_timeout(ssl, sock, r.data(), r.size(), tls::kDefaultNetTimeoutMs)) {
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        tls::close_socket_fd(sock);
        return {};
    }

    int status = 0;
    std::string headers;
    std::string body;
    std::string err;
    bool ok = tls::read_http_response_ssl(
        ssl, sock, tls::kDefaultNetTimeoutMs,
        tls::kMaxHttpHeaderBytes, tls::kMaxHttpBodyBytes,
        true, status, headers, body, err);
    SSL_shutdown(ssl);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    tls::close_socket_fd(sock);
    if (!ok || status < 200 || status >= 300) return {};
    return body;
}
#else
std::string https_get(const std::string&, const std::string&, bool = false) { return {}; }
#endif
#else
std::string https_get(const std::string&, const std::string&, bool = false) { return {}; }
#endif

} // namespace

std::vector<DnsRecord> parse_doh_answer_json(const std::string& body, int* status_out) {
    std::vector<DnsRecord> out;
    auto find_int = [&](const std::string& key) -> int {
        auto p = body.find("\"" + key + "\"");
        if (p == std::string::npos) return -1;
        p = body.find(':', p);
        if (p == std::string::npos) return -1;
        return tls::parse_cstr_int_clamped(body.c_str() + p + 1, 0, 65535, -1);
    };
    if (status_out) *status_out = find_int("Status");

    // Isolate the "Answer": [ ... ] section ONLY so negative-cache "Authority"
    // SOA records and "Question" entries never leak into `answers`.
    auto ans_key = body.find("\"Answer\"");
    if (ans_key == std::string::npos) return out;
    auto lb = body.find('[', ans_key);
    if (lb == std::string::npos) return out;

    int depth = 0;
    bool in_str = false;
    bool esc = false;
    size_t rb = std::string::npos;
    for (size_t i = lb; i < body.size(); ++i) {
        char c = body[i];
        if (in_str) {
            if (esc) esc = false;
            else if (c == '\\') esc = true;
            else if (c == '"') in_str = false;
            continue;
        }
        if (c == '"') { in_str = true; continue; }
        if (c == '[') ++depth;
        else if (c == ']') {
            --depth;
            if (depth == 0) {
                rb = i;
                break;
            }
        }
    }
    if (rb == std::string::npos || rb <= lb) return out;
    const std::string slice = body.substr(lb + 1, rb - lb - 1);

    size_t cursor = 0;
    while (true) {
        auto type_at = slice.find("\"type\"", cursor);
        if (type_at == std::string::npos) break;
        auto colon = slice.find(':', type_at);
        if (colon == std::string::npos) break;
        int t = tls::parse_cstr_int_clamped(slice.c_str() + colon + 1, 0, 65535, 0);
        auto obj_end = slice.find('}', type_at);
        if (obj_end == std::string::npos) obj_end = slice.size();

        auto ttl_at = slice.find("\"TTL\"", type_at);
        int ttl = 0;
        if (ttl_at != std::string::npos && ttl_at < obj_end) {
            auto tc = slice.find(':', ttl_at);
            if (tc != std::string::npos) {
                ttl = tls::parse_cstr_int_clamped(slice.c_str() + tc + 1, 0, INT_MAX, 0);
            }
        }
        auto data_at = slice.find("\"data\"", type_at);
        std::string data;
        if (data_at != std::string::npos && data_at < obj_end) {
            auto dc = slice.find(':', data_at);
            if (dc != std::string::npos) {
                auto q1 = slice.find('"', dc + 1);
                if (q1 != std::string::npos && q1 < obj_end) {
                    for (size_t i = q1 + 1; i < slice.size(); ++i) {
                        if (slice[i] == '\\' && i + 1 < slice.size()) {
                            data.push_back(slice[i + 1]);
                            ++i;
                        } else if (slice[i] == '"') {
                            break;
                        } else {
                            data.push_back(slice[i]);
                        }
                    }
                }
            }
        }
        if (t > 0 && !data.empty()) out.push_back(record_from_doh(t, ttl, data));
        cursor = obj_end + 1;
    }
    return out;
}

DohQueryResult doh_lookup(const std::string& qname, uint16_t qtype) {
    DohQueryResult out;
    const char* type_name = "A";
    if (qtype == DNS_TYPE_DS) type_name = "DS";
    else if (qtype == DNS_TYPE_DNSKEY) type_name = "DNSKEY";
    else if (qtype == DNS_TYPE_RRSIG) type_name = "RRSIG";
    else if (qtype == DNS_TYPE_NS) type_name = "NS";
    else if (qtype == DNS_TYPE_SOA) type_name = "SOA";
    else if (qtype == DNS_TYPE_AAAA) type_name = "AAAA";
    else if (qtype == DNS_TYPE_MX) type_name = "MX";
    else if (qtype == DNS_TYPE_TXT) type_name = "TXT";
    else if (qtype == DNS_TYPE_CAA) type_name = "CAA";

    struct Ep { const char* host; const char* path_prefix; };
    Ep endpoints[] = {
        {"dns.google", "/resolve?name="},
        {"cloudflare-dns.com", "/dns-query?name="},
    };

    for (const auto& ep : endpoints) {
        std::string path = std::string(ep.path_prefix) + url_encode(qname) + "&type=" + type_name;
        out.endpoint = std::string("https://") + ep.host + path;
        std::string body = https_get(ep.host, path);
        if (body.empty()) {
            out.error = "doh/empty";
            continue;
        }
        out.records = parse_doh_answer_json(body, &out.status);
        out.ok = true;
        out.error.clear();
        if (!out.records.empty() || out.status == 0) return out;
    }
    return out;
}

DohQueryResult doh_lookup_url(const std::string& endpoint, const std::string& qname, uint16_t qtype) {
    DohQueryResult out;
    out.endpoint = endpoint;
    std::string ssrf_err;
    if (!tls::validate_url_target(endpoint, false, &ssrf_err)) {
        out.error = ssrf_err;
        return out;
    }
    (void)qname;
    (void)qtype;
    // Shell curl disabled (command injection). Temporary /tmp query dump removed.
    out.error = "doh/no-shell";
    return out;
}

} // namespace core
} // namespace whitedns
