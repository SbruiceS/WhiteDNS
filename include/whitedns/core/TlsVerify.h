#ifndef WHITEDNS_CORE_TLS_VERIFY_H
#define WHITEDNS_CORE_TLS_VERIFY_H

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <climits>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <string>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#ifdef WHITEDNS_HAVE_OPENSSL
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#endif

namespace whitedns {
namespace core {
namespace tls {

constexpr size_t kMaxHttpHeaderBytes = 32u * 1024u;
constexpr size_t kMaxHttpBodyBytes = 1024u * 1024u;
constexpr int kDefaultNetTimeoutMs = 5000;

#ifdef _WIN32
using SocketFd = SOCKET;
constexpr SocketFd kInvalidSocketFd = INVALID_SOCKET;
#else
using SocketFd = int;
constexpr SocketFd kInvalidSocketFd = -1;
#endif

inline void close_socket_fd(SocketFd fd) {
    if (fd == kInvalidSocketFd) return;
#ifdef _WIN32
    closesocket(fd);
#else
    close(fd);
#endif
}

inline bool set_socket_nonblocking(SocketFd fd, bool enabled) {
#ifdef _WIN32
    u_long mode = enabled ? 1UL : 0UL;
    return ioctlsocket(fd, FIONBIO, &mode) == 0;
#else
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return false;
    if (enabled) flags |= O_NONBLOCK;
    else flags &= ~O_NONBLOCK;
    return fcntl(fd, F_SETFL, flags) == 0;
#endif
}

inline bool socket_would_block() {
#ifdef _WIN32
    int err = WSAGetLastError();
    return err == WSAEWOULDBLOCK || err == WSAEINPROGRESS;
#else
    return errno == EWOULDBLOCK || errno == EAGAIN || errno == EINPROGRESS;
#endif
}

inline bool wait_socket_fd(SocketFd fd, bool for_write, int timeout_ms) {
    if (fd == kInvalidSocketFd || timeout_ms <= 0) return false;
#ifdef _WIN32
    fd_set fds;
    FD_ZERO(&fds);
    FD_SET(fd, &fds);
    timeval tv;
    tv.tv_sec = static_cast<long>(timeout_ms / 1000);
    tv.tv_usec = static_cast<long>((timeout_ms % 1000) * 1000);
    int rc = select(0, for_write ? nullptr : &fds, for_write ? &fds : nullptr, nullptr, &tv);
    return rc > 0 && FD_ISSET(fd, &fds);
#else
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    for (;;) {
        auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now()).count();
        if (rem <= 0) return false;
        pollfd pfd{};
        pfd.fd = fd;
        pfd.events = for_write ? POLLOUT : POLLIN;
        int wait_ms = rem > static_cast<long long>(INT_MAX) ? INT_MAX : static_cast<int>(rem);
        int rc = poll(&pfd, 1, wait_ms);
        if (rc < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (rc == 0) return false;
        return (pfd.revents & (pfd.events | POLLERR | POLLHUP | POLLNVAL)) != 0;
    }
#endif
}

inline int remaining_timeout_ms(std::chrono::steady_clock::time_point deadline) {
    auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(
        deadline - std::chrono::steady_clock::now()).count();
    if (rem <= 0) return 0;
    return rem > static_cast<long long>(INT_MAX) ? INT_MAX : static_cast<int>(rem);
}

inline SocketFd connect_nonblocking_with_timeout(const struct sockaddr* addr,
                                                 socklen_t addrlen,
                                                 int family,
                                                 int socktype,
                                                 int protocol,
                                                 int timeout_ms) {
    if (!addr || timeout_ms <= 0) return kInvalidSocketFd;
    SocketFd fd = socket(family, socktype, protocol);
    if (fd == kInvalidSocketFd) return kInvalidSocketFd;
    if (!set_socket_nonblocking(fd, true)) {
        close_socket_fd(fd);
        return kInvalidSocketFd;
    }
    int rc = connect(fd, addr, addrlen);
    if (rc != 0) {
        if (!socket_would_block() || !wait_socket_fd(fd, true, timeout_ms)) {
            close_socket_fd(fd);
            return kInvalidSocketFd;
        }
        int so_err = 0;
#ifdef _WIN32
        int so_len = static_cast<int>(sizeof(so_err));
#else
        socklen_t so_len = sizeof(so_err);
#endif
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&so_err), &so_len) != 0 ||
            so_err != 0) {
            close_socket_fd(fd);
            return kInvalidSocketFd;
        }
    }
    return fd;
}

inline bool write_all_plain(SocketFd fd, const void* data, size_t len, int timeout_ms) {
    if (fd == kInvalidSocketFd || (!data && len > 0) || timeout_ms <= 0) return false;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    const char* ptr = static_cast<const char*>(data);
    size_t sent_total = 0;
    while (sent_total < len) {
        int rem = remaining_timeout_ms(deadline);
        if (rem <= 0 || !wait_socket_fd(fd, true, rem)) return false;
        size_t chunk = std::min<size_t>(len - sent_total, static_cast<size_t>(INT_MAX));
#ifdef _WIN32
        int n = send(fd, ptr + sent_total, static_cast<int>(chunk), 0);
#else
        int flags = 0;
#ifdef MSG_NOSIGNAL
        flags = MSG_NOSIGNAL;
#endif
        ssize_t n = send(fd, ptr + sent_total, chunk, flags);
#endif
        if (n <= 0) {
            if (n < 0 && socket_would_block()) continue;
#ifndef _WIN32
            if (n < 0 && errno == EINTR) continue;
#endif
            return false;
        }
        sent_total += static_cast<size_t>(n);
    }
    return true;
}

inline int read_some_plain(SocketFd fd, void* buf, size_t max_len, int timeout_ms) {
    if (fd == kInvalidSocketFd || !buf || max_len == 0 || timeout_ms <= 0) return -1;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    size_t want = std::min<size_t>(max_len, static_cast<size_t>(INT_MAX));
    for (;;) {
        int rem = remaining_timeout_ms(deadline);
        if (rem <= 0 || !wait_socket_fd(fd, false, rem)) return -1;
#ifdef _WIN32
        int n = recv(fd, static_cast<char*>(buf), static_cast<int>(want), 0);
#else
        ssize_t n = recv(fd, buf, want, 0);
#endif
        if (n < 0) {
            if (socket_would_block()) continue;
#ifndef _WIN32
            if (errno == EINTR) continue;
#endif
            return -1;
        }
        return static_cast<int>(n);
    }
}

inline int parse_cstr_int_clamped(const char* s, int min_v, int max_v, int fallback) {
    if (!s) return fallback;
    if (min_v > max_v) std::swap(min_v, max_v);
    while (*s && std::isspace(static_cast<unsigned char>(*s))) ++s;
    if (*s == '\0') return fallback;
    errno = 0;
    char* end = nullptr;
    long val = std::strtol(s, &end, 10);
    if (end == s) return fallback;
    if (errno == ERANGE) {
        return val < 0 ? min_v : max_v;
    }
    if (val < static_cast<long>(min_v)) return min_v;
    if (val > static_cast<long>(max_v)) return max_v;
    return static_cast<int>(val);
}

inline int parse_int_clamped(const std::string& s, int min_v, int max_v, int fallback) {
    return parse_cstr_int_clamped(s.c_str(), min_v, max_v, fallback);
}

inline bool has_ctl_or_crlf(const std::string& s) {
    for (unsigned char c : s) {
        if (c < 0x20 || c == 0x7f) return true;
    }
    return false;
}

inline std::string ascii_lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return s;
}

inline std::string strip_ipv6_brackets(const std::string& host) {
    if (host.size() >= 2 && host.front() == '[' && host.back() == ']') {
        return host.substr(1, host.size() - 2);
    }
    return host;
}

inline bool is_ip_literal(const std::string& host) {
    std::string clean = strip_ipv6_brackets(host);
    if (clean.empty()) return false;
    struct in_addr v4{};
    if (inet_pton(AF_INET, clean.c_str(), &v4) == 1) return true;
    struct in6_addr v6{};
    if (inet_pton(AF_INET6, clean.c_str(), &v6) == 1) return true;
    return false;
}

inline std::string url_encode_component(const std::string& s) {
    static const char kHex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(s.size());
    for (unsigned char c : s) {
        if (std::isalnum(c) || c == '-' || c == '.' || c == '_' || c == '~') {
            out.push_back(static_cast<char>(c));
        } else {
            out.push_back('%');
            out.push_back(kHex[(c >> 4) & 0x0f]);
            out.push_back(kHex[c & 0x0f]);
        }
    }
    return out;
}

inline bool is_ipv4_always_blocked(uint32_t hbo) {
    // Unspecified: 0.0.0.0/8
    if ((hbo & 0xff000000u) == 0x00000000u) return true;
    // Loopback: 127.0.0.0/8
    if ((hbo & 0xff000000u) == 0x7f000000u) return true;
    // Link-local / Cloud IMDS: 169.254.0.0/16
    if ((hbo & 0xffff0000u) == 0xa9fe0000u) return true;
    // IETF protocol assignments: 192.0.0.0/24
    if ((hbo & 0xffffff00u) == 0xc0000000u) return true;
    // Multicast: 224.0.0.0/4
    if ((hbo & 0xf0000000u) == 0xe0000000u) return true;
    // Reserved & limited broadcast: 240.0.0.0/4
    if ((hbo & 0xf0000000u) == 0xf0000000u) return true;
    return false;
}

inline bool is_ipv4_private(uint32_t hbo) {
    // RFC 1918: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
    if ((hbo & 0xff000000u) == 0x0a000000u) return true;
    if ((hbo & 0xfff00000u) == 0xac100000u) return true;
    if ((hbo & 0xffff0000u) == 0xc0a80000u) return true;
    // RFC 6598 CGNAT: 100.64.0.0/10
    if ((hbo & 0xffc00000u) == 0x64400000u) return true;
    return false;
}

inline bool is_ipv4_allowed(uint32_t hbo, bool allow_private) {
    if (is_ipv4_always_blocked(hbo)) return false;
    if (!allow_private && is_ipv4_private(hbo)) return false;
    return true;
}

inline bool is_ipv6_allowed_bytes(const uint8_t b[16], bool allow_private) {
    // Unspecified ::/128 or Loopback ::1/128
    bool first15_zero = true;
    for (int i = 0; i < 15; ++i) {
        if (b[i] != 0) {
            first15_zero = false;
            break;
        }
    }
    if (first15_zero && (b[15] == 0 || b[15] == 1)) return false;

    // IPv4-mapped ::ffff:0:0/96
    bool is_v4_mapped = true;
    for (int i = 0; i < 10; ++i) {
        if (b[i] != 0) {
            is_v4_mapped = false;
            break;
        }
    }
    if (is_v4_mapped && b[10] == 0xff && b[11] == 0xff) {
        uint32_t v4 = (static_cast<uint32_t>(b[12]) << 24) |
                      (static_cast<uint32_t>(b[13]) << 16) |
                      (static_cast<uint32_t>(b[14]) << 8) |
                      static_cast<uint32_t>(b[15]);
        return is_ipv4_allowed(v4, allow_private);
    }

    // NAT64 well-known prefix 64:ff9b::/96 -> inspect embedded IPv4
    if (b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xff && b[3] == 0x9b &&
        b[4] == 0 && b[5] == 0 && b[6] == 0 && b[7] == 0 &&
        b[8] == 0 && b[9] == 0 && b[10] == 0 && b[11] == 0) {
        uint32_t v4 = (static_cast<uint32_t>(b[12]) << 24) |
                      (static_cast<uint32_t>(b[13]) << 16) |
                      (static_cast<uint32_t>(b[14]) << 8) |
                      static_cast<uint32_t>(b[15]);
        return is_ipv4_allowed(v4, allow_private);
    }
    // NAT64 local-use prefix 64:ff9b:1::/48 (RFC 8215)
    if (!allow_private && b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xff && b[3] == 0x9b &&
        b[4] == 0x00 && b[5] == 0x01) {
        return false;
    }

    // Link-local fe80::/10
    if (b[0] == 0xfe && (b[1] & 0xc0) == 0x80) return false;
    // Deprecated site-local / reserved fec0::/10
    if (b[0] == 0xfe && (b[1] & 0xc0) == 0xc0) return false;
    // Multicast ff00::/8
    if (b[0] == 0xff) return false;
    // ULA fc00::/7
    if (!allow_private && (b[0] & 0xfe) == 0xfc) return false;

    return true;
}

inline bool is_ip_allowed(const std::string& ip, bool allow_private) {
    std::string clean = strip_ipv6_brackets(ip);
    if (clean.empty()) return false;
    struct in_addr v4{};
    if (inet_pton(AF_INET, clean.c_str(), &v4) == 1) {
        return is_ipv4_allowed(ntohl(v4.s_addr), allow_private);
    }
    struct in6_addr v6{};
    if (inet_pton(AF_INET6, clean.c_str(), &v6) == 1) {
        return is_ipv6_allowed_bytes(reinterpret_cast<const uint8_t*>(&v6), allow_private);
    }
    return false;
}

inline bool is_public_routable_ip(const std::string& ip) {
    return is_ip_allowed(ip, false);
}

inline bool is_sockaddr_allowed(const struct sockaddr* sa, bool allow_private) {
    if (!sa) return false;
    if (sa->sa_family == AF_INET) {
        const auto* s4 = reinterpret_cast<const struct sockaddr_in*>(sa);
        return is_ipv4_allowed(ntohl(s4->sin_addr.s_addr), allow_private);
    }
    if (sa->sa_family == AF_INET6) {
        const auto* s6 = reinterpret_cast<const struct sockaddr_in6*>(sa);
        return is_ipv6_allowed_bytes(reinterpret_cast<const uint8_t*>(&s6->sin6_addr), allow_private);
    }
    return false;
}

inline bool sockaddr_matches_ip_port(const struct sockaddr* a, const struct sockaddr* b) {
    if (!a || !b) return false;
    auto extract = [](const struct sockaddr* sa, bool& is_v4, uint32_t& v4, uint8_t v6[16], uint16_t& port) -> bool {
        if (sa->sa_family == AF_INET) {
            const auto* s4 = reinterpret_cast<const struct sockaddr_in*>(sa);
            is_v4 = true;
            v4 = ntohl(s4->sin_addr.s_addr);
            port = ntohs(s4->sin_port);
            return true;
        }
        if (sa->sa_family == AF_INET6) {
            const auto* s6 = reinterpret_cast<const struct sockaddr_in6*>(sa);
            const auto* bytes = reinterpret_cast<const uint8_t*>(&s6->sin6_addr);
            bool v4_mapped = true;
            for (int i = 0; i < 10; ++i) {
                if (bytes[i] != 0) {
                    v4_mapped = false;
                    break;
                }
            }
            port = ntohs(s6->sin6_port);
            if (v4_mapped && bytes[10] == 0xff && bytes[11] == 0xff) {
                is_v4 = true;
                v4 = (static_cast<uint32_t>(bytes[12]) << 24) |
                     (static_cast<uint32_t>(bytes[13]) << 16) |
                     (static_cast<uint32_t>(bytes[14]) << 8) |
                     static_cast<uint32_t>(bytes[15]);
            } else {
                is_v4 = false;
                std::memcpy(v6, bytes, 16);
            }
            return true;
        }
        return false;
    };

    bool av4 = false, bv4 = false;
    uint32_t a4 = 0, b4 = 0;
    uint8_t a6[16]{}, b6[16]{};
    uint16_t ap = 0, bp = 0;
    if (!extract(a, av4, a4, a6, ap) || !extract(b, bv4, b4, b6, bp)) return false;
    if (ap != bp || av4 != bv4) return false;
    if (av4) return a4 == b4;
    return std::memcmp(a6, b6, 16) == 0;
}

inline bool parse_url_parts(const std::string& url,
                            std::string& scheme,
                            std::string& host,
                            int& port,
                            std::string& path) {
    scheme.clear();
    host.clear();
    path.clear();
    port = 0;
    if (url.empty() || has_ctl_or_crlf(url)) return false;
    size_t scheme_end = url.find("://");
    if (scheme_end == std::string::npos) return false;
    scheme = ascii_lower(url.substr(0, scheme_end));
    if (scheme == "https") port = 443;
    else if (scheme == "http") port = 80;
    else return false;

    std::string rest = url.substr(scheme_end + 3);
    size_t slash = rest.find_first_of("/?#");
    std::string authority = slash == std::string::npos ? rest : rest.substr(0, slash);
    path = slash == std::string::npos ? "/" : rest.substr(slash);
    if (path.empty()) path = "/";
    if (path.front() == '?' || path.front() == '#') path.insert(path.begin(), '/');
    // Strip URL fragment for HTTP request-target safety.
    size_t frag = path.find('#');
    if (frag != std::string::npos) path.erase(frag);
    if (authority.empty() || authority.find('@') != std::string::npos) return false;

    if (authority.front() == '[') {
        size_t close_br = authority.find(']');
        if (close_br == std::string::npos) return false;
        host = authority.substr(1, close_br - 1);
        if (close_br + 1 < authority.size()) {
            if (authority[close_br + 1] != ':') return false;
            std::string port_str = authority.substr(close_br + 2);
            if (port_str.empty()) return false;
            for (char c : port_str) {
                if (!std::isdigit(static_cast<unsigned char>(c))) return false;
            }
            int p = parse_int_clamped(port_str, 0, 65536, -1);
            if (p < 1 || p > 65535) return false;
            port = p;
        }
        return is_ip_literal(host);
    }

    size_t colon = authority.find(':');
    if (colon != std::string::npos) {
        if (authority.find(':', colon + 1) != std::string::npos) return false;
        host = authority.substr(0, colon);
        std::string port_str = authority.substr(colon + 1);
        for (char c : port_str) {
            if (!std::isdigit(static_cast<unsigned char>(c))) return false;
        }
        int p = parse_int_clamped(port_str, 0, 65536, -1);
        if (p < 1 || p > 65535) return false;
        port = p;
    } else {
        host = authority;
    }

    if (host.empty() || host.size() > 253) return false;
    for (unsigned char c : host) {
        if (!(std::isalnum(c) || c == '.' || c == '-')) return false;
    }
    return true;
}

inline bool validate_url_target(const std::string& url, bool allow_private = false, std::string* error_out = nullptr) {
    auto fail = [&](const char* msg) {
        if (error_out) *error_out = msg;
        return false;
    };
    if (url.empty() || has_ctl_or_crlf(url)) return fail("ssrf/invalid-url");
    std::string scheme, host, path;
    int port = 0;
    if (!parse_url_parts(url, scheme, host, port, path)) return fail("ssrf/invalid-url");
    if (scheme != "http" && scheme != "https") return fail("ssrf/bad-scheme");
    if (is_ip_literal(host)) {
        if (!is_ip_allowed(host, allow_private)) return fail("ssrf/blocked-ip");
        return true;
    }
    std::string lhost = ascii_lower(host);
    while (!lhost.empty() && lhost.back() == '.') lhost.pop_back();
    if (lhost.empty()) return fail("ssrf/invalid-host");
    if (lhost == "localhost" || lhost == "localhost.localdomain" ||
        (lhost.size() > 10 && lhost.compare(lhost.size() - 10, 10, ".localhost") == 0)) {
        return fail("ssrf/blocked-host");
    }
    if (lhost == "metadata.google.internal" || lhost == "metadata.goog") {
        return fail("ssrf/blocked-host");
    }
    return true;
}

inline bool decode_chunked_body(const std::string& raw, size_t max_bytes, std::string& out) {
    out.clear();
    size_t pos = 0;
    while (pos < raw.size()) {
        size_t line_end = raw.find("\r\n", pos);
        if (line_end == std::string::npos) return false;
        std::string size_line = raw.substr(pos, line_end - pos);
        size_t semi = size_line.find(';');
        if (semi != std::string::npos) size_line.resize(semi);
        while (!size_line.empty() && std::isspace(static_cast<unsigned char>(size_line.front()))) {
            size_line.erase(size_line.begin());
        }
        while (!size_line.empty() && std::isspace(static_cast<unsigned char>(size_line.back()))) {
            size_line.pop_back();
        }
        if (size_line.empty()) return false;
        errno = 0;
        char* end = nullptr;
        unsigned long long chunk_len = std::strtoull(size_line.c_str(), &end, 16);
        if (errno == ERANGE || end != size_line.c_str() + size_line.size()) return false;
        pos = line_end + 2;
        if (chunk_len == 0) return true;
        if (chunk_len > max_bytes || out.size() > max_bytes - static_cast<size_t>(chunk_len)) return false;
        if (chunk_len > raw.size() - pos) return false;
        out.append(raw, pos, static_cast<size_t>(chunk_len));
        pos += static_cast<size_t>(chunk_len);
        if (pos + 2 > raw.size() || raw[pos] != '\r' || raw[pos + 1] != '\n') return false;
        pos += 2;
    }
    return false;
}

#ifdef WHITEDNS_HAVE_OPENSSL

inline bool configure_strict_tls_ctx(SSL_CTX* ctx) {
    if (!ctx) return false;
    if (SSL_CTX_set_default_verify_paths(ctx) != 1) return false;
    if (SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1) return false;
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, nullptr);
    return true;
}

inline bool configure_tls_host_verify(SSL* ssl, const std::string& host, bool send_sni = true) {
    if (!ssl || host.empty()) return false;
    std::string clean = strip_ipv6_brackets(host);
    if (clean.empty()) return false;
    bool ip_lit = is_ip_literal(clean);
    if (send_sni && !ip_lit) {
        if (SSL_set_tlsext_host_name(ssl, clean.c_str()) != 1) return false;
    }
    X509_VERIFY_PARAM* param = SSL_get0_param(ssl);
    if (!param) return false;
    if (ip_lit) {
        if (X509_VERIFY_PARAM_set1_ip_asc(param, clean.c_str()) != 1) return false;
    } else {
        X509_VERIFY_PARAM_set_hostflags(param, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
        if (SSL_set1_host(ssl, clean.c_str()) != 1) return false;
    }
    return true;
}

inline bool verify_tls_post_handshake(SSL* ssl) {
    if (!ssl) return false;
    return SSL_get_verify_result(ssl) == X509_V_OK;
}

inline bool ssl_connect_with_timeout(SSL* ssl, SocketFd fd, int timeout_ms) {
    if (!ssl || fd == kInvalidSocketFd || timeout_ms <= 0) return false;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    for (;;) {
        int rc = SSL_connect(ssl);
        if (rc == 1) return true;
        int err = SSL_get_error(ssl, rc);
        int rem = remaining_timeout_ms(deadline);
        if (rem <= 0) return false;
        if (err == SSL_ERROR_WANT_READ) {
            if (!wait_socket_fd(fd, false, rem)) return false;
        } else if (err == SSL_ERROR_WANT_WRITE) {
            if (!wait_socket_fd(fd, true, rem)) return false;
        } else {
            return false;
        }
    }
}

inline bool ssl_write_all_with_timeout(SSL* ssl, SocketFd fd, const void* data, size_t len, int timeout_ms) {
    if (!ssl || fd == kInvalidSocketFd || (!data && len > 0) || timeout_ms <= 0) return false;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    const unsigned char* ptr = static_cast<const unsigned char*>(data);
    size_t sent_total = 0;
    while (sent_total < len) {
        int chunk = static_cast<int>(std::min<size_t>(len - sent_total, static_cast<size_t>(INT_MAX)));
        int n = SSL_write(ssl, ptr + sent_total, chunk);
        if (n > 0) {
            sent_total += static_cast<size_t>(n);
            continue;
        }
        int err = SSL_get_error(ssl, n);
        int rem = remaining_timeout_ms(deadline);
        if (rem <= 0) return false;
        if (err == SSL_ERROR_WANT_READ) {
            if (!wait_socket_fd(fd, false, rem)) return false;
        } else if (err == SSL_ERROR_WANT_WRITE) {
            if (!wait_socket_fd(fd, true, rem)) return false;
        } else {
            return false;
        }
    }
    return true;
}

inline int ssl_read_some_with_timeout(SSL* ssl, SocketFd fd, void* buf, size_t max_len, int timeout_ms) {
    if (!ssl || fd == kInvalidSocketFd || !buf || max_len == 0 || timeout_ms <= 0) return -1;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    int want = static_cast<int>(std::min<size_t>(max_len, static_cast<size_t>(INT_MAX)));
    for (;;) {
        int n = SSL_read(ssl, buf, want);
        if (n > 0) return n;
        int err = SSL_get_error(ssl, n);
        if (err == SSL_ERROR_ZERO_RETURN) return 0;
        int rem = remaining_timeout_ms(deadline);
        if (rem <= 0) return -1;
        if (err == SSL_ERROR_WANT_READ) {
            if (!wait_socket_fd(fd, false, rem)) return -1;
        } else if (err == SSL_ERROR_WANT_WRITE) {
            if (!wait_socket_fd(fd, true, rem)) return -1;
        } else {
            return -1;
        }
    }
}

inline bool ssl_read_exact_with_timeout(SSL* ssl, SocketFd fd, void* buf, size_t len, int timeout_ms) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    unsigned char* ptr = static_cast<unsigned char*>(buf);
    size_t got = 0;
    while (got < len) {
        int rem = remaining_timeout_ms(deadline);
        if (rem <= 0) return false;
        int n = ssl_read_some_with_timeout(ssl, fd, ptr + got, len - got, rem);
        if (n <= 0) return false;
        got += static_cast<size_t>(n);
    }
    return true;
}

inline bool read_http_response_ssl(SSL* ssl,
                                   SocketFd fd,
                                   int timeout_ms,
                                   size_t max_header_bytes,
                                   size_t max_body_bytes,
                                   bool read_body,
                                   int& status_out,
                                   std::string& headers_out,
                                   std::string& body_out,
                                   std::string& error_out) {
    status_out = 0;
    headers_out.clear();
    body_out.clear();
    error_out.clear();
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);

    std::string buf;
    buf.reserve(4096);
    char chunk[4096];
    size_t header_end = std::string::npos;

    while (header_end == std::string::npos) {
        int rem = remaining_timeout_ms(deadline);
        if (rem <= 0) {
            error_out = "http/timeout";
            return false;
        }
        int n = ssl_read_some_with_timeout(ssl, fd, chunk, sizeof(chunk), rem);
        if (n < 0) {
            error_out = "http/read";
            return false;
        }
        if (n == 0) break;
        buf.append(chunk, static_cast<size_t>(n));
        header_end = buf.find("\r\n\r\n");
        if (header_end == std::string::npos && buf.size() > max_header_bytes) {
            error_out = "http/headers-too-large";
            return false;
        }
    }

    if (header_end == std::string::npos) {
        error_out = "http/incomplete-headers";
        return false;
    }
    if (header_end > max_header_bytes) {
        error_out = "http/headers-too-large";
        return false;
    }

    headers_out = buf.substr(0, header_end);
    size_t line_end = headers_out.find("\r\n");
    std::string status_line = line_end == std::string::npos ? headers_out : headers_out.substr(0, line_end);
    size_t sp = status_line.find(' ');
    if (sp == std::string::npos) {
        error_out = "http/bad-status";
        return false;
    }
    status_out = parse_cstr_int_clamped(status_line.c_str() + sp + 1, 0, 999, 0);
    if (status_out < 100 || status_out > 599) {
        error_out = "http/bad-status";
        return false;
    }

    if (!read_body) {
        return true;
    }

    std::string lower_headers = ascii_lower(headers_out);
    bool chunked = lower_headers.find("transfer-encoding:") != std::string::npos &&
                   lower_headers.find("chunked") != std::string::npos;
    long long content_length = -1;
    if (!chunked) {
        size_t cl_pos = lower_headers.find("\r\ncontent-length:");
        if (cl_pos != std::string::npos) {
            size_t val_pos = cl_pos + 17;
            while (val_pos < lower_headers.size() && (lower_headers[val_pos] == ' ' || lower_headers[val_pos] == '\t')) {
                ++val_pos;
            }
            errno = 0;
            char* end = nullptr;
            long long parsed = std::strtoll(lower_headers.c_str() + val_pos, &end, 10);
            if (errno == 0 && end != lower_headers.c_str() + val_pos && parsed >= 0) {
                content_length = parsed;
            }
        }
    }
    if (content_length >= 0 && static_cast<size_t>(content_length) > max_body_bytes) {
        error_out = "http/body-too-large";
        return false;
    }

    std::string raw_body = buf.substr(header_end + 4);
    if (raw_body.size() > max_body_bytes) {
        error_out = "http/body-too-large";
        return false;
    }

    for (;;) {
        if (content_length >= 0 && static_cast<long long>(raw_body.size()) >= content_length) {
            raw_body.resize(static_cast<size_t>(content_length));
            break;
        }
        if (chunked && raw_body.find("\r\n0\r\n\r\n") != std::string::npos) break;
        if (chunked && raw_body.rfind("0\r\n\r\n", 0) == 0) break;
        int rem = remaining_timeout_ms(deadline);
        if (rem <= 0) break;
        int n = ssl_read_some_with_timeout(ssl, fd, chunk, sizeof(chunk), rem);
        if (n <= 0) break;
        if (raw_body.size() + static_cast<size_t>(n) > max_body_bytes) {
            error_out = "http/body-too-large";
            return false;
        }
        raw_body.append(chunk, static_cast<size_t>(n));
    }

    if (chunked) {
        std::string decoded;
        if (!decode_chunked_body(raw_body, max_body_bytes, decoded)) {
            error_out = "http/bad-chunked";
            return false;
        }
        body_out = std::move(decoded);
    } else {
        body_out = std::move(raw_body);
    }
    return true;
}

#endif // WHITEDNS_HAVE_OPENSSL

} // namespace tls
} // namespace core
} // namespace whitedns

#endif // WHITEDNS_CORE_TLS_VERIFY_H
