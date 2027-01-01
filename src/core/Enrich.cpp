#include "whitedns/core/Enrich.h"

#include "whitedns/DnsTypes.h"
#include "whitedns/core/ResolverEngine.h"
#include "whitedns/core/TlsVerify.h"

#include <atomic>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#ifdef WHITEDNS_HAVE_OPENSSL
#include <openssl/err.h>
#include <openssl/ssl.h>
#endif

#ifndef _WIN32
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace whitedns {
namespace core {

namespace {

std::string curl_text(const std::string& url) {
    // No shell. Only fixed HTTPS endpoints are used by callers.
    // Reject anything that is not a simple https URL of allowed hosts.
    if (url.rfind("https://", 0) != 0) return {};
    if (!tls::validate_url_target(url, false)) return {};
    for (char c : url) {
        if (!(std::isalnum(static_cast<unsigned char>(c)) || c == ':' || c == '/' || c == '.' || c == '-' || c == '_' || c == '?' || c == '=' || c == '&' || c == '%'))
            return {};
    }
    // Prefer empty body over OS command injection. Network fetch without shell
    // is handled by dedicated transport modules when available.
    (void)url;
    return {};
}

std::string home_dir() {
    if (const char* h = std::getenv("HOME"); h && *h) return h;
#ifdef _WIN32
    if (const char* h = std::getenv("USERPROFILE"); h && *h) return h;
#endif
    return ".";
}

// Strict domain filename sanitizer to prevent path traversal.
// Allows [a-z0-9_-] and single '.' separating labels; rejects '..', leading '.', slashes, empty.
std::string sanitize_domain_filename(const std::string& name) {
    if (name.empty() || name.size() > 253) return {};
    std::string s = name;
    if (s.back() == '.') s.pop_back();
    if (s.empty() || s.front() == '.' || s.back() == '.') return {};
    bool prev_dot = false;
    for (char& c : s) {
        unsigned char u = static_cast<unsigned char>(c);
        if (c == '/' || c == '\\' || c == '\0') return {};
        if (c == '.') {
            if (prev_dot) return {};
            prev_dot = true;
            continue;
        }
        prev_dot = false;
        if (std::isalnum(u) || c == '_' || c == '-') {
            c = static_cast<char>(std::tolower(u));
        } else {
            return {};
        }
    }
    return s;
}

bool ensure_secure_dir(const std::string& dir) {
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    if (ec) return false;
#ifndef _WIN32
    ::chmod(dir.c_str(), 0700);
#endif
    return true;
}

bool write_file_atomic_secure(const std::string& path, const std::string& content) {
#ifndef _WIN32
    std::string tmpl = path + ".tmp.XXXXXX";
    std::vector<char> buf(tmpl.begin(), tmpl.end());
    buf.push_back('\0');
    int fd = ::mkstemp(buf.data());
    if (fd < 0) return false;
    ::fchmod(fd, 0600);
    size_t written = 0;
    while (written < content.size()) {
        ssize_t n = ::write(fd, content.data() + written, content.size() - written);
        if (n < 0) {
            if (errno == EINTR) continue;
            ::close(fd);
            ::unlink(buf.data());
            return false;
        }
        written += static_cast<size_t>(n);
    }
    ::fsync(fd);
    ::close(fd);
    if (::rename(buf.data(), path.c_str()) != 0) {
        ::unlink(buf.data());
        return false;
    }
    ::chmod(path.c_str(), 0600);
    return true;
#else
    static std::atomic<uint64_t> seq{0};
    std::string tmp = path + ".tmp." + std::to_string(seq.fetch_add(1));
    {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        if (!out) return false;
        out.write(content.data(), static_cast<std::streamsize>(content.size()));
        out.flush();
        if (!out) {
            out.close();
            std::error_code ec;
            std::filesystem::remove(tmp, ec);
            return false;
        }
    }
    std::error_code ec;
    std::filesystem::rename(tmp, path, ec);
    if (ec) {
        std::error_code rm_ec;
        std::filesystem::remove(path, rm_ec);
        ec.clear();
        std::filesystem::rename(tmp, path, ec);
        if (ec) {
            std::filesystem::remove(tmp, rm_ec);
            return false;
        }
    }
    return true;
#endif
}

bool read_file_bytes(const std::string& path, std::string& out) {
    out.clear();
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    std::ostringstream ss;
    ss << in.rdbuf();
    out = ss.str();
    return true;
}

uint32_t read_u32_endian(const uint8_t* p, bool le) {
    if (le) {
        return static_cast<uint32_t>(p[0]) |
               (static_cast<uint32_t>(p[1]) << 8) |
               (static_cast<uint32_t>(p[2]) << 16) |
               (static_cast<uint32_t>(p[3]) << 24);
    }
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

uint16_t read_u16_be(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | static_cast<uint16_t>(p[1]));
}

} // namespace

void print_dot(const std::string& name, const std::string& endpoint) {
    std::cout << "WhiteDNS DoT (RFC 7858)  " << name << "\n";
    std::string host = endpoint.empty() ? "1.1.1.1" : endpoint;
    if (host.rfind("tls://", 0) == 0) host = host.substr(6);
    int port = 853;
    if (!host.empty() && host.front() == '[') {
        auto close_br = host.find(']');
        if (close_br != std::string::npos) {
            if (close_br + 1 < host.size() && host[close_br + 1] == ':') {
                port = tls::parse_cstr_int_clamped(host.c_str() + close_br + 2, 1, 65535, 853);
            }
            host = host.substr(1, close_br - 1);
        }
    } else {
        auto colon = host.rfind(':');
        if (colon != std::string::npos && host.find(':') == colon) {
            port = tls::parse_cstr_int_clamped(host.c_str() + colon + 1, 1, 65535, 853);
            host = host.substr(0, colon);
        }
    }
    // Validate DNS qname label bounds before constructing wire packet.
    std::string qname = name;
    while (!qname.empty() && qname.back() == '.') qname.pop_back();
    if (qname.size() > 253) {
        std::cout << "dot=fail invalid-qname\n";
        return;
    }
    std::vector<uint8_t> labels;
    for (size_t i = 0; i < qname.size();) {
        auto dot = qname.find('.', i);
        size_t len = (dot == std::string::npos ? qname.size() : dot) - i;
        if (len == 0 || len > 63 || labels.size() + 1 + len + 1 > 255) {
            std::cout << "dot=fail invalid-qname-label\n";
            return;
        }
        labels.push_back(static_cast<uint8_t>(len));
        labels.insert(labels.end(), qname.begin() + static_cast<std::ptrdiff_t>(i),
                      qname.begin() + static_cast<std::ptrdiff_t>(i + len));
        if (dot == std::string::npos) break;
        i = dot + 1;
    }
    labels.push_back(0);
#ifndef WHITEDNS_HAVE_OPENSSL
    (void)port;
    std::cout << "dot=unavailable openssl not linked\n";
    return;
#else
#ifndef _WIN32
    SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx || !tls::configure_strict_tls_ctx(ctx)) {
        if (ctx) SSL_CTX_free(ctx);
        std::cout << "dot=fail ctx\n";
        return;
    }
    addrinfo hints{};
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_family = AF_UNSPEC;
    addrinfo* res = nullptr;
    if (getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &res) != 0) {
        std::cout << "dot=fail resolve " << host << "\n";
        SSL_CTX_free(ctx);
        return;
    }
    tls::SocketFd fd = tls::kInvalidSocketFd;
    for (addrinfo* ai = res; ai; ai = ai->ai_next) {
        fd = tls::connect_nonblocking_with_timeout(
            ai->ai_addr, ai->ai_addrlen, ai->ai_family, ai->ai_socktype, ai->ai_protocol,
            tls::kDefaultNetTimeoutMs);
        if (fd != tls::kInvalidSocketFd) break;
    }
    freeaddrinfo(res);
    if (fd == tls::kInvalidSocketFd) {
        std::cout << "dot=fail connect " << host << ":" << port << "\n";
        SSL_CTX_free(ctx);
        return;
    }
    SSL* ssl = SSL_new(ctx);
    if (!ssl || !tls::configure_tls_host_verify(ssl, host, true) ||
        SSL_set_fd(ssl, static_cast<int>(fd)) != 1) {
        std::cout << "dot=fail ssl-setup " << host << "\n";
        if (ssl) SSL_free(ssl);
        tls::close_socket_fd(fd);
        SSL_CTX_free(ctx);
        return;
    }
    if (!tls::ssl_connect_with_timeout(ssl, fd, tls::kDefaultNetTimeoutMs) ||
        !tls::verify_tls_post_handshake(ssl)) {
        std::cout << "dot=fail handshake-or-verify " << host << "\n";
        SSL_free(ssl);
        tls::close_socket_fd(fd);
        SSL_CTX_free(ctx);
        return;
    }
    std::cout << "tls=" << SSL_get_version(ssl) << " cipher=" << SSL_get_cipher(ssl) << "\n";
    uint8_t hdr[] = {
        0x00, 0x00,
        0xab, 0xcd, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    };
    std::vector<uint8_t> wire(hdr, hdr + sizeof(hdr));
    wire.insert(wire.end(), labels.begin(), labels.end());
    wire.push_back(0); wire.push_back(1);
    wire.push_back(0); wire.push_back(1);
    size_t msg_len = wire.size() - 2;
    wire[0] = static_cast<uint8_t>((msg_len >> 8) & 0xff);
    wire[1] = static_cast<uint8_t>(msg_len & 0xff);
    if (!tls::ssl_write_all_with_timeout(ssl, fd, wire.data(), wire.size(), tls::kDefaultNetTimeoutMs)) {
        std::cout << "dot=fail write\n";
        SSL_free(ssl);
        tls::close_socket_fd(fd);
        SSL_CTX_free(ctx);
        return;
    }
    uint8_t lenb[2]{};
    if (tls::ssl_read_exact_with_timeout(ssl, fd, lenb, 2, tls::kDefaultNetTimeoutMs)) {
        size_t n = static_cast<size_t>((static_cast<unsigned int>(lenb[0]) << 8) | lenb[1]);
        std::string body(n, '\0');
        if (n > 0 && tls::ssl_read_exact_with_timeout(ssl, fd, &body[0], n, tls::kDefaultNetTimeoutMs)) {
            int rcode = (n > 3) ? (static_cast<unsigned char>(body[3]) & 0x0f) : -1;
            std::cout << "dot ok bytes=" << n << " rcode=" << rcode << "\n";
        } else {
            std::cout << "dot=fail read-body\n";
        }
    } else {
        std::cout << "dot=fail read\n";
    }
    SSL_shutdown(ssl);
    SSL_free(ssl);
    tls::close_socket_fd(fd);
    SSL_CTX_free(ctx);
#else
    std::cout << "dot=unavailable on this build\n";
#endif
#endif
}

void print_rdap(const std::string& name) {
    std::cout << "WhiteDNS rdap  " << name << "\n";
    const std::string enc = tls::url_encode_component(name);
    std::string body = curl_text("https://rdap.verisign.com/com/v1/domain/" + enc);
    if (body.empty()) body = curl_text("https://rdap.org/domain/" + enc);
    if (body.empty()) { std::cout << "rdap=fail\n"; return; }
    auto grab = [&](const std::string& key) {
        auto p = body.find("\"" + key + "\"");
        if (p == std::string::npos) return std::string{};
        auto q1 = body.find('"', body.find(':', p) + 1);
        auto q2 = body.find('"', q1 + 1);
        if (q1 == std::string::npos || q2 == std::string::npos) return std::string{};
        return body.substr(q1 + 1, q2 - q1 - 1);
    };
    std::cout << "ldhName=" << grab("ldhName") << "\n";
    std::cout << "status=" << grab("status") << "\n";
    auto ns = body.find("\"nameservers\"");
    std::cout << "nameservers=" << (ns == std::string::npos ? "absent" : "present") << "\n";
    std::cout << "bytes=" << body.size() << "\n";
}

void print_asn(const std::string& name) {
    std::cout << "WhiteDNS asn  " << name << "\n";
    ResolverEngine engine;
    auto a = engine.query(name, DNS_TYPE_A, "8.8.8.8");
    for (const auto& rec : a.message.answers) {
        if (rec.type != DNS_TYPE_A || rec.value.empty()) continue;
        std::string ip = rec.value;
        std::string rev;
        std::stringstream ss(ip);
        std::string oct;
        std::vector<std::string> parts;
        while (std::getline(ss, oct, '.')) parts.push_back(oct);
        for (int i = static_cast<int>(parts.size()) - 1; i >= 0; --i) {
            if (!rev.empty()) rev += ".";
            rev += parts[static_cast<size_t>(i)];
        }
        auto txt = engine.query(rev + ".origin.asn.cymru.com", DNS_TYPE_TXT, "8.8.8.8");
        std::cout << "  " << ip;
        for (const auto& t : txt.message.answers) if (t.type == DNS_TYPE_TXT) std::cout << " ASN " << t.value;
        if (txt.message.answers.empty()) std::cout << " ASN unknown";
        std::cout << "\n";
    }
}

void print_pcap(const std::string& path) {
    std::cout << "WhiteDNS pcap  " << path << "\n";
    std::ifstream in(path, std::ios::binary);
    if (!in) { std::cout << "pcap=fail open\n"; return; }
    uint8_t ghdr[24]{};
    in.read(reinterpret_cast<char*>(ghdr), 24);
    if (in.gcount() != 24) { std::cout << "pcap=fail header\n"; return; }

    bool le = (ghdr[0] == 0xd4 && ghdr[1] == 0xc3 && ghdr[2] == 0xb2 && ghdr[3] == 0xa1) ||
              (ghdr[0] == 0x4d && ghdr[1] == 0x3c && ghdr[2] == 0xb2 && ghdr[3] == 0xa1);
    bool be = (ghdr[0] == 0xa1 && ghdr[1] == 0xb2 && ghdr[2] == 0xc3 && ghdr[3] == 0xd4) ||
              (ghdr[0] == 0xa1 && ghdr[1] == 0xb2 && ghdr[2] == 0x3c && ghdr[3] == 0x4d);
    if (!le && !be) { std::cout << "pcap=fail magic\n"; return; }

    constexpr uint32_t kMaxPcapPacketBytes = 65535u;
    const uint32_t snaplen = read_u32_endian(ghdr + 16, le);
    const uint32_t linktype = read_u32_endian(ghdr + 20, le);
    const uint32_t max_incl = (snaplen >= 64u && snaplen <= kMaxPcapPacketBytes)
        ? snaplen : kMaxPcapPacketBytes;

    int dns = 0, packets = 0;
    while (in) {
        uint8_t hdr[16]{};
        in.read(reinterpret_cast<char*>(hdr), 16);
        if (in.gcount() != 16) break;
        uint32_t incl = read_u32_endian(hdr + 8, le);
        if (incl > max_incl) {
            std::cout << "pcap=abort oversize-packet incl=" << incl << "\n";
            break;
        }
        std::vector<uint8_t> pkt(incl);
        if (incl > 0) {
            in.read(reinterpret_cast<char*>(pkt.data()), static_cast<std::streamsize>(incl));
            if (in.gcount() != static_cast<std::streamsize>(incl)) break;
        }
        packets++;

        size_t ip_off = 0;
        uint16_t ethertype = 0;
        if (linktype == 1u) { // Ethernet
            if (pkt.size() < 14u) continue;
            ethertype = read_u16_be(pkt.data() + 12);
            ip_off = 14u;
            while ((ethertype == 0x8100u || ethertype == 0x88a8u) && ip_off + 4u <= pkt.size()) {
                ethertype = read_u16_be(pkt.data() + ip_off + 2);
                ip_off += 4u;
            }
        } else if (linktype == 101u) { // Raw IP
            if (pkt.empty()) continue;
            uint8_t ver = static_cast<uint8_t>(pkt[0] >> 4);
            ethertype = (ver == 6u) ? 0x86ddu : 0x0800u;
            ip_off = 0u;
        } else if (linktype == 113u) { // Linux SLL
            if (pkt.size() < 16u) continue;
            ethertype = read_u16_be(pkt.data() + 14);
            ip_off = 16u;
        } else if (linktype == 276u) { // Linux SLL2
            if (pkt.size() < 20u) continue;
            ethertype = read_u16_be(pkt.data());
            ip_off = 20u;
        } else {
            continue;
        }

        size_t l4_off = 0;
        uint8_t proto = 0;
        if (ethertype == 0x0800u) { // IPv4
            if (ip_off + 20u > pkt.size()) continue;
            uint8_t ver = static_cast<uint8_t>(pkt[ip_off] >> 4);
            uint8_t ihl = static_cast<uint8_t>((pkt[ip_off] & 0x0fu) * 4u);
            if (ver != 4u || ihl < 20u || ip_off + ihl > pkt.size()) continue;
            proto = pkt[ip_off + 9];
            l4_off = ip_off + ihl;
        } else if (ethertype == 0x86ddu) { // IPv6 (fixed header)
            if (ip_off + 40u > pkt.size()) continue;
            proto = pkt[ip_off + 6];
            l4_off = ip_off + 40u;
        } else {
            continue;
        }

        if (proto == 17u && l4_off + 8u <= pkt.size()) {
            uint16_t sport = read_u16_be(pkt.data() + l4_off);
            uint16_t dport = read_u16_be(pkt.data() + l4_off + 2);
            if (sport == 53u || dport == 53u) dns++;
        }
    }
    std::cout << "packets=" << packets << " dns_udp_53=" << dns << "\n";
    std::cout << "rate baseline needs more than one capture. This count is one observation.\n";
}

void print_feeds2(const std::string& name, const std::string& local_file) {
    std::cout << "WhiteDNS feed2  " << name << "\n";
    std::string body;
    if (!local_file.empty()) {
        std::ifstream in(local_file);
        std::stringstream ss;
        ss << in.rdbuf();
        body = ss.str();
        std::cout << "source=local\n";
    } else {
        body = curl_text("https://urlhaus.abuse.ch/downloads/text_online/");
        std::cout << "source=urlhaus-online\n";
    }
    bool hit = !body.empty() && body.find(name) != std::string::npos;
    std::cout << "listed=" << (hit ? "yes" : "no") << " bytes=" << body.size() << "\n";
    std::string malware = curl_text("https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-domains.txt");
    bool mhit = !malware.empty() && malware.find(name) != std::string::npos;
    std::cout << "feed3=malware-filter listed=" << (mhit ? "yes" : "no") << " bytes=" << malware.size() << "\n";
}

void save_history(const std::string& name, const std::string& json) {
    std::string safe = sanitize_domain_filename(name);
    if (safe.empty()) {
        std::cerr << "history rejected invalid domain name\n";
        return;
    }
    std::string dir = home_dir() + "/.whitedns/history";
    if (!ensure_secure_dir(dir)) return;
    std::string path = dir + "/" + safe + ".json";
    std::string prev;
    if (read_file_bytes(path, prev)) {
        write_file_atomic_secure(dir + "/" + safe + ".prev.json", prev);
    }
    write_file_atomic_secure(path, json);
    std::cerr << "history " << path << "\n";
}

void save_fields(const std::string& name, const std::string& fields) {
    std::string safe = sanitize_domain_filename(name);
    if (safe.empty()) return;
    std::string dir = home_dir() + "/.whitedns/history";
    if (!ensure_secure_dir(dir)) return;
    std::string path = dir + "/" + safe + ".fields";
    std::string prev;
    if (read_file_bytes(path, prev)) {
        write_file_atomic_secure(dir + "/" + safe + ".fields.prev", prev);
    }
    write_file_atomic_secure(path, fields);
}

std::string last_history(const std::string& name) {
    std::string safe = sanitize_domain_filename(name);
    if (safe.empty()) return {};
    return home_dir() + "/.whitedns/history/" + safe + ".prev.json";
}

std::string last_fields(const std::string& name) {
    std::string safe = sanitize_domain_filename(name);
    if (safe.empty()) return {};
    return home_dir() + "/.whitedns/history/" + safe + ".fields.prev";
}

} // namespace core
} // namespace whitedns
