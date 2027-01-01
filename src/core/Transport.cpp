#include "whitedns/core/Transport.h"
#include "whitedns/core/TlsVerify.h"

#include <cerrno>
#include <chrono>
#include <climits>
#include <cstring>

#ifdef _WIN32
#ifndef MSG_WAITALL
#define MSG_WAITALL 0
#endif
using socket_t = SOCKET;
using io_ret_t = int;
constexpr socket_t kInvalid = INVALID_SOCKET;
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <sys/socket.h>
#include <unistd.h>
using socket_t = int;
using io_ret_t = ssize_t;
constexpr socket_t kInvalid = -1;
#endif

namespace whitedns {
namespace core {
namespace {

#ifdef _WIN32
struct WinsockOnce {
    WinsockOnce() {
        WSADATA data;
        WSAStartup(MAKEWORD(2, 2), &data);
    }
};
void ensure_sockets() { static WinsockOnce once; }
void close_sock(socket_t s) { closesocket(s); }
#else
void ensure_sockets() {}
void close_sock(socket_t s) { close(s); }
#endif

bool set_nonblocking(socket_t sock, bool enabled) {
#ifdef _WIN32
    u_long mode = enabled ? 1UL : 0UL;
    return ioctlsocket(sock, FIONBIO, &mode) == 0;
#else
    int flags = fcntl(sock, F_GETFL, 0);
    if (flags < 0) return false;
    if (enabled) flags |= O_NONBLOCK;
    else flags &= ~O_NONBLOCK;
    return fcntl(sock, F_SETFL, flags) == 0;
#endif
}

bool would_block_err() {
#ifdef _WIN32
    int err = WSAGetLastError();
    return err == WSAEWOULDBLOCK || err == WSAEINPROGRESS;
#else
    return errno == EWOULDBLOCK || errno == EAGAIN || errno == EINPROGRESS;
#endif
}

bool wait_sock(socket_t sock, bool write, std::chrono::milliseconds timeout) {
    long long ms = timeout.count();
    if (ms <= 0) return false;
    int wait_ms = ms > static_cast<long long>(INT_MAX) ? INT_MAX : static_cast<int>(ms);
    return tls::wait_socket_fd(static_cast<tls::SocketFd>(sock), write, wait_ms);
}

} // namespace

const char* transport_name(TransportKind kind) {
    switch (kind) {
        case TransportKind::Udp: return "udp";
        case TransportKind::Tcp: return "tcp";
        case TransportKind::Tls: return "dot";
        case TransportKind::Https: return "doh";
    }
    return "unknown";
}

TransportResult UdpTransport::query(const std::string& server,
                                    uint16_t port,
                                    const std::vector<uint8_t>& packet,
                                    std::chrono::milliseconds timeout) {
    ensure_sockets();
    TransportResult out;
    out.kind = TransportKind::Udp;
    out.endpoint = server + ":" + std::to_string(port);
    auto start = std::chrono::steady_clock::now();
    if (packet.size() > 65535u) {
        out.error = "transport/packet-too-large";
        return out;
    }

    addrinfo hints{};
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_family = AF_UNSPEC;
    addrinfo* res = nullptr;
    if (getaddrinfo(server.c_str(), std::to_string(port).c_str(), &hints, &res) != 0) {
        out.error = "transport/resolve";
        return out;
    }
    for (addrinfo* ai = res; ai; ai = ai->ai_next) {
        socket_t sock = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (sock == kInvalid) continue;
        set_nonblocking(sock, true);
        io_ret_t sent = sendto(sock, reinterpret_cast<const char*>(packet.data()),
                               static_cast<int>(packet.size()), 0, ai->ai_addr, static_cast<int>(ai->ai_addrlen));
        if (sent != static_cast<io_ret_t>(packet.size())) {
            close_sock(sock);
            continue;
        }
        const auto deadline = std::chrono::steady_clock::now() + timeout;
        std::vector<uint8_t> buf(4096);
        while (std::chrono::steady_clock::now() < deadline) {
            auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
            if (rem.count() <= 0 || !wait_sock(sock, false, rem)) break;
            sockaddr_storage peer{};
#ifdef _WIN32
            int peer_len = static_cast<int>(sizeof(peer));
#else
            socklen_t peer_len = sizeof(peer);
#endif
            io_ret_t n = recvfrom(sock, reinterpret_cast<char*>(buf.data()), static_cast<int>(buf.size()), 0,
                                  reinterpret_cast<sockaddr*>(&peer), &peer_len);
            if (n < 0) {
                if (would_block_err()) continue;
#ifndef _WIN32
                if (errno == EINTR) continue;
#endif
                break;
            }
            if (n == 0) continue;
            // Verify responder IP and port match the queried resolver.
            if (!tls::sockaddr_matches_ip_port(reinterpret_cast<const sockaddr*>(&peer), ai->ai_addr)) {
                continue;
            }
            buf.resize(static_cast<size_t>(n));
            close_sock(sock);
            out.ok = true;
            out.bytes = std::move(buf);
            out.rtt = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start);
            freeaddrinfo(res);
            return out;
        }
        close_sock(sock);
    }
    freeaddrinfo(res);
    out.error = "transport/timeout";
    return out;
}

TransportResult TcpTransport::query(const std::string& server,
                                    uint16_t port,
                                    const std::vector<uint8_t>& packet,
                                    std::chrono::milliseconds timeout) {
    ensure_sockets();
    TransportResult out;
    out.kind = TransportKind::Tcp;
    out.endpoint = server + ":" + std::to_string(port);
    auto start = std::chrono::steady_clock::now();
    if (packet.size() > 65535u) {
        out.error = "transport/packet-too-large";
        return out;
    }

    addrinfo hints{};
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_family = AF_UNSPEC;
    addrinfo* res = nullptr;
    if (getaddrinfo(server.c_str(), std::to_string(port).c_str(), &hints, &res) != 0) {
        out.error = "transport/resolve";
        return out;
    }
    for (addrinfo* ai = res; ai; ai = ai->ai_next) {
        socket_t sock = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (sock == kInvalid) continue;
        const auto deadline = std::chrono::steady_clock::now() + timeout;
        auto remaining_ms = [&]() -> std::chrono::milliseconds {
            auto rem = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
            return rem.count() > 0 ? rem : std::chrono::milliseconds(0);
        };
        set_nonblocking(sock, true);
        int cres = connect(sock, ai->ai_addr, static_cast<int>(ai->ai_addrlen));
        if (cres != 0 && !would_block_err()) {
            close_sock(sock);
            continue;
        }
        if (cres != 0 && !wait_sock(sock, true, remaining_ms())) {
            close_sock(sock);
            continue;
        }
        int so_err = 0;
#ifdef _WIN32
        int so_len = sizeof(so_err);
#else
        socklen_t so_len = sizeof(so_err);
#endif
        if (getsockopt(sock, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&so_err), &so_len) != 0 || so_err != 0) {
            close_sock(sock);
            continue;
        }
        uint8_t lenbuf[2] = {static_cast<uint8_t>(packet.size() >> 8), static_cast<uint8_t>(packet.size() & 0xff)};
        std::vector<uint8_t> framed;
        framed.reserve(2 + packet.size());
        framed.push_back(lenbuf[0]);
        framed.push_back(lenbuf[1]);
        framed.insert(framed.end(), packet.begin(), packet.end());
        size_t sent_total = 0;
        while (sent_total < framed.size()) {
            auto rem = remaining_ms();
            if (rem.count() <= 0 || !wait_sock(sock, true, rem)) break;
            io_ret_t s = send(sock, reinterpret_cast<const char*>(framed.data() + sent_total), static_cast<int>(framed.size() - sent_total), 0);
            if (s <= 0) {
                if (s < 0 && would_block_err()) continue;
#ifndef _WIN32
                if (s < 0 && errno == EINTR) continue;
#endif
                break;
            }
            sent_total += static_cast<size_t>(s);
        }
        if (sent_total != framed.size()) {
            close_sock(sock);
            continue;
        }
        uint8_t nlen[2] = {0, 0};
        size_t lgot = 0;
        while (lgot < 2) {
            auto rem = remaining_ms();
            if (rem.count() <= 0 || !wait_sock(sock, false, rem)) break;
            io_ret_t r = recv(sock, reinterpret_cast<char*>(nlen + lgot), static_cast<int>(2 - lgot), 0);
            if (r <= 0) {
                if (r < 0 && would_block_err()) continue;
#ifndef _WIN32
                if (r < 0 && errno == EINTR) continue;
#endif
                break;
            }
            lgot += static_cast<size_t>(r);
        }
        if (lgot != 2) {
            close_sock(sock);
            continue;
        }
        uint16_t need = static_cast<uint16_t>((nlen[0] << 8) | nlen[1]);
        std::vector<uint8_t> buf(need);
        size_t got = 0;
        while (got < need) {
            auto rem = remaining_ms();
            if (rem.count() <= 0 || !wait_sock(sock, false, rem)) break;
            io_ret_t n = recv(sock, reinterpret_cast<char*>(buf.data() + got), static_cast<int>(need - got), 0);
            if (n <= 0) {
                if (n < 0 && would_block_err()) continue;
#ifndef _WIN32
                if (n < 0 && errno == EINTR) continue;
#endif
                break;
            }
            got += static_cast<size_t>(n);
        }
        close_sock(sock);
        if (got == need) {
            out.ok = true;
            out.bytes = std::move(buf);
            out.rtt = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start);
            freeaddrinfo(res);
            return out;
        }
    }
    freeaddrinfo(res);
    out.error = "transport/timeout";
    return out;
}

} // namespace core
} // namespace whitedns
