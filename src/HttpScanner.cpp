#include "whitedns/HttpScanner.h"
#include "whitedns/core/TlsVerify.h"

#ifdef _WIN32
#include <windows.h>
#include <winhttp.h>
#pragma comment(lib, "Ws2_32.lib")
using socket_t = SOCKET;
constexpr socket_t invalid_socket_value = INVALID_SOCKET;
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <sys/socket.h>
#include <unistd.h>
#include <cstring>
using socket_t = int;
constexpr socket_t invalid_socket_value = -1;
#endif

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <climits>
#include <mutex>
#include <sstream>
#include <stdexcept>
#include <thread>

namespace whitedns {
namespace {

class SocketRuntime {
public:
    SocketRuntime() {
#ifdef _WIN32
        WSADATA data;
        WSAStartup(MAKEWORD(2, 2), &data);
#endif
    }
    ~SocketRuntime() {
#ifdef _WIN32
        WSACleanup();
#endif
    }
};

SocketRuntime& socket_runtime() {
    static SocketRuntime runtime;
    return runtime;
}

std::string lowercase(std::string input) {
    std::transform(input.begin(), input.end(), input.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return input;
}

bool resolve_and_validate_host(const std::string& host,
                               int port,
                               bool allow_private,
                               addrinfo** resolved_out,
                               std::string& error_out) {
    *resolved_out = nullptr;
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* resolved = nullptr;
    if (getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &resolved) != 0) {
        error_out = "failed to resolve host";
        return false;
    }
    bool any_addr = false;
    bool all_allowed = true;
    for (addrinfo* addr = resolved; addr != nullptr; addr = addr->ai_next) {
        any_addr = true;
        if (!core::tls::is_sockaddr_allowed(addr->ai_addr, allow_private)) {
            all_allowed = false;
        }
    }
    if (!any_addr || !all_allowed) {
        freeaddrinfo(resolved);
        error_out = "ssrf/blocked-ip";
        return false;
    }
    *resolved_out = resolved;
    return true;
}

void parse_header_block(const std::string& header_block,
                        std::map<std::string, std::string>& headers,
                        std::string& server_header,
                        std::string& location) {
    std::istringstream header_stream(header_block);
    std::string line;
    while (std::getline(header_stream, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        size_t colon = line.find(':');
        if (colon == std::string::npos) continue;
        std::string name = lowercase(line.substr(0, colon));
        std::string value = line.substr(colon + 1);
        while (!value.empty() && (value.front() == ' ' || value.front() == '\t')) value.erase(value.begin());
        headers[name] = value;
        if (name == "server") server_header = value;
        if (name == "location") location = value;
    }
}

std::string socket_error_message(const std::string& prefix) {
#ifdef _WIN32
    return prefix + ": socket error " + std::to_string(WSAGetLastError());
#else
    return prefix + ": " + std::strerror(errno);
#endif
}

#ifdef _WIN32
std::wstring utf8_to_wstring(const std::string& utf8) {
    if (utf8.empty()) return L"";
    int size_needed = MultiByteToWideChar(CP_UTF8, 0, utf8.c_str(), static_cast<int>(utf8.size()), nullptr, 0);
    std::wstring wstr(size_needed, 0);
    MultiByteToWideChar(CP_UTF8, 0, utf8.c_str(), static_cast<int>(utf8.size()), &wstr[0], size_needed);
    return wstr;
}

std::string wstring_to_utf8(const std::wstring& wstr) {
    if (wstr.empty()) return "";
    int size_needed = WideCharToMultiByte(CP_UTF8, 0, wstr.c_str(), static_cast<int>(wstr.size()), nullptr, 0, nullptr, nullptr);
    std::string utf8(size_needed, 0);
    WideCharToMultiByte(CP_UTF8, 0, wstr.c_str(), static_cast<int>(wstr.size()), &utf8[0], size_needed, nullptr, nullptr);
    return utf8;
}

std::string winhttp_query_header(HINTERNET request, DWORD info_level) {
    DWORD size = 0;
    WinHttpQueryHeaders(request, info_level, WINHTTP_HEADER_NAME_BY_INDEX, WINHTTP_NO_OUTPUT_BUFFER, &size, WINHTTP_NO_HEADER_INDEX);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || size == 0) {
        return "";
    }
    std::wstring buffer(size / sizeof(wchar_t), 0);
    if (!WinHttpQueryHeaders(request, info_level, WINHTTP_HEADER_NAME_BY_INDEX, &buffer[0], &size, WINHTTP_NO_HEADER_INDEX)) {
        return "";
    }
    return wstring_to_utf8(buffer);
}
#endif

std::string build_redirect_url(const std::string& scheme,
                               const std::string& host,
                               int port,
                               const std::string& location) {
    if (location.rfind("http://", 0) == 0 || location.rfind("https://", 0) == 0) {
        return location;
    }

    std::ostringstream target;
    std::string host_part = (core::tls::is_ip_literal(host) && host.find(':') != std::string::npos)
        ? ("[" + host + "]") : host;
    target << scheme << "://" << host_part;
    if ((scheme == "http" && port != 80) || (scheme == "https" && port != 443)) {
        target << ":" << port;
    }
    if (location.empty() || location[0] != '/') {
        target << "/" << location;
    } else {
        target << location;
    }
    return target.str();
}
} // namespace

HttpScanner::HttpScanner(std::vector<std::string> urls,
                         std::vector<std::string> asset_paths,
                         bool fetch_body,
                         bool follow_redirects,
                         int timeout_ms)
    : urls_(std::move(urls)),
      asset_paths_(std::move(asset_paths)),
      fetch_body_(fetch_body),
      follow_redirects_(follow_redirects),
      timeout_ms_(timeout_ms) {}

bool HttpScanner::parse_url(const std::string& url,
                            std::string& scheme,
                            std::string& host,
                            int& port,
                            std::string& path) const {
    std::string normalized = url;
    if (normalized.find("://") == std::string::npos) {
        normalized = "http://" + normalized;
    }
    return core::tls::parse_url_parts(normalized, scheme, host, port, path);
}

#ifndef _WIN32
#ifdef WHITEDNS_HAVE_OPENSSL
#include <openssl/err.h>
#include <openssl/ssl.h>
#endif

HttpProbeResult HttpScanner::probe_https_url(const std::string& url) {
    socket_runtime();
    HttpProbeResult result;
    result.url = url;
    if (!parse_url(url, result.scheme, result.host, result.port, result.path)) {
        result.error = "invalid URL";
        return result;
    }
    if (!core::tls::validate_url_target("https://" + (core::tls::is_ip_literal(result.host) && result.host.find(':') != std::string::npos ? "[" + result.host + "]" : result.host) + ":" + std::to_string(result.port) + result.path, false, &result.error)) {
        return result;
    }

#ifndef WHITEDNS_HAVE_OPENSSL
    result.error = "HTTPS probe requires OpenSSL on this platform";
    return result;
#else
    addrinfo* resolved = nullptr;
    if (!resolve_and_validate_host(result.host, result.port, false, &resolved, result.error)) {
        return result;
    }

    int effective_timeout = timeout_ms_ > 0 ? timeout_ms_ : core::tls::kDefaultNetTimeoutMs;
    core::tls::SocketFd sock = core::tls::kInvalidSocketFd;
    for (addrinfo* addr = resolved; addr != nullptr; addr = addr->ai_next) {
        if (!core::tls::is_sockaddr_allowed(addr->ai_addr, false)) continue;
        sock = core::tls::connect_nonblocking_with_timeout(
            addr->ai_addr, addr->ai_addrlen, addr->ai_family, addr->ai_socktype, addr->ai_protocol,
            effective_timeout);
        if (sock != core::tls::kInvalidSocketFd) break;
    }
    freeaddrinfo(resolved);
    if (sock == core::tls::kInvalidSocketFd) {
        result.error = "TLS TCP connect failed";
        return result;
    }
    result.tls_port_open = true;

    SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx || !core::tls::configure_strict_tls_ctx(ctx)) {
        if (ctx) SSL_CTX_free(ctx);
        core::tls::close_socket_fd(sock);
        result.error = "SSL_CTX setup failed";
        return result;
    }
    SSL* ssl = SSL_new(ctx);
    if (!ssl || !core::tls::configure_tls_host_verify(ssl, result.host, true) ||
        SSL_set_fd(ssl, static_cast<int>(sock)) != 1) {
        if (ssl) SSL_free(ssl);
        SSL_CTX_free(ctx);
        core::tls::close_socket_fd(sock);
        result.error = "SSL setup failed";
        return result;
    }
    if (!core::tls::ssl_connect_with_timeout(ssl, sock, effective_timeout)) {
        result.error = "TLS handshake failed";
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        core::tls::close_socket_fd(sock);
        return result;
    }
    if (!core::tls::verify_tls_post_handshake(ssl)) {
        result.error = "TLS certificate verification failed";
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        core::tls::close_socket_fd(sock);
        return result;
    }

    std::ostringstream request;
    std::string host_hdr = (core::tls::is_ip_literal(result.host) && result.host.find(':') != std::string::npos)
        ? ("[" + result.host + "]") : result.host;
    request << "GET " << result.path << " HTTP/1.1\r\n"
            << "Host: " << host_hdr << "\r\n"
            << "User-Agent: WhiteDNS-Enterprise/1.0\r\n"
            << "Connection: close\r\n\r\n";
    std::string req = request.str();
    if (!core::tls::ssl_write_all_with_timeout(ssl, sock, req.data(), req.size(), effective_timeout)) {
        result.error = "TLS write failed";
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        core::tls::close_socket_fd(sock);
        return result;
    }

    std::string raw_headers;
    std::string body;
    std::string http_err;
    bool ok = core::tls::read_http_response_ssl(
        ssl, sock, effective_timeout,
        core::tls::kMaxHttpHeaderBytes, core::tls::kMaxHttpBodyBytes,
        fetch_body_, result.status_code, raw_headers, body, http_err);
    SSL_shutdown(ssl);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    core::tls::close_socket_fd(sock);

    if (!ok) {
        result.error = http_err.empty() ? "empty HTTPS response" : http_err;
        return result;
    }
    result.reachable = true;
    size_t header_start = raw_headers.find("\r\n");
    if (header_start != std::string::npos) {
        parse_header_block(raw_headers.substr(header_start + 2),
                           result.headers, result.server_header, result.location);
    }
    if (fetch_body_ && !body.empty()) {
        result.body_preview = body.substr(0, 512);
    }
    return result;
#endif
}
#endif

#ifdef _WIN32
HttpProbeResult HttpScanner::probe_https_url(const std::string& url) {
    socket_runtime();

    HttpProbeResult result;
    result.url = url;
    if (!parse_url(url, result.scheme, result.host, result.port, result.path)) {
        result.error = "invalid URL";
        return result;
    }
    std::string host_url = (core::tls::is_ip_literal(result.host) && result.host.find(':') != std::string::npos)
        ? ("[" + result.host + "]") : result.host;
    if (!core::tls::validate_url_target("https://" + host_url + ":" + std::to_string(result.port) + result.path, false, &result.error)) {
        return result;
    }

    addrinfo* resolved = nullptr;
    if (!resolve_and_validate_host(result.host, result.port, false, &resolved, result.error)) {
        return result;
    }
    freeaddrinfo(resolved);

    int effective_timeout = timeout_ms_ > 0 ? timeout_ms_ : core::tls::kDefaultNetTimeoutMs;
    HINTERNET session = WinHttpOpen(
        utf8_to_wstring("WhiteDNS-Enterprise/1.0").c_str(),
        WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
        WINHTTP_NO_PROXY_NAME,
        WINHTTP_NO_PROXY_BYPASS,
        0);
    if (!session) {
        result.error = "WinHTTP session failed";
        return result;
    }

    if (!WinHttpSetTimeouts(session, effective_timeout, effective_timeout, effective_timeout, effective_timeout)) {
        result.error = "WinHTTP timeout setup failed";
        WinHttpCloseHandle(session);
        return result;
    }

    HINTERNET connect = WinHttpConnect(
        session,
        utf8_to_wstring(result.host).c_str(),
        static_cast<INTERNET_PORT>(result.port),
        0);
    if (!connect) {
        result.error = "WinHTTP connect failed";
        WinHttpCloseHandle(session);
        return result;
    }

    HINTERNET request = WinHttpOpenRequest(
        connect,
        L"GET",
        utf8_to_wstring(result.path).c_str(),
        nullptr,
        WINHTTP_NO_REFERER,
        WINHTTP_DEFAULT_ACCEPT_TYPES,
        WINHTTP_FLAG_SECURE);
    if (!request) {
        result.error = "WinHTTP request initialization failed";
        WinHttpCloseHandle(connect);
        WinHttpCloseHandle(session);
        return result;
    }

    // Disable automatic redirects so every hop passes SSRF validation.
    DWORD disable_flags = WINHTTP_DISABLE_REDIRECTS;
    WinHttpSetOption(request, WINHTTP_OPTION_DISABLE_FEATURE, &disable_flags, sizeof(disable_flags));

    BOOL sent = WinHttpSendRequest(request,
                                   WINHTTP_NO_ADDITIONAL_HEADERS,
                                   0,
                                   WINHTTP_NO_REQUEST_DATA,
                                   0,
                                   0,
                                   0);
    if (!sent || !WinHttpReceiveResponse(request, nullptr)) {
        result.error = "WinHTTP request failed";
        WinHttpCloseHandle(request);
        WinHttpCloseHandle(connect);
        WinHttpCloseHandle(session);
        return result;
    }

    result.reachable = true;
    result.tls_port_open = true;

    DWORD status_size = sizeof(DWORD);
    DWORD status_code = 0;
    if (WinHttpQueryHeaders(request,
                            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                            WINHTTP_HEADER_NAME_BY_INDEX,
                            &status_code,
                            &status_size,
                            WINHTTP_NO_HEADER_INDEX)) {
        result.status_code = static_cast<int>(status_code);
    }

    std::string raw_headers = winhttp_query_header(request, WINHTTP_QUERY_RAW_HEADERS_CRLF);
    if (raw_headers.size() > core::tls::kMaxHttpHeaderBytes) {
        result.error = "http/headers-too-large";
        WinHttpCloseHandle(request);
        WinHttpCloseHandle(connect);
        WinHttpCloseHandle(session);
        return result;
    }
    parse_header_block(raw_headers, result.headers, result.server_header, result.location);

    if (fetch_body_ && result.status_code != 0) {
        DWORD bytes_available = 0;
        size_t total_read = 0;
        while (WinHttpQueryDataAvailable(request, &bytes_available) && bytes_available > 0) {
            if (total_read >= core::tls::kMaxHttpBodyBytes) break;
            DWORD to_read = static_cast<DWORD>(std::min<size_t>(
                bytes_available, core::tls::kMaxHttpBodyBytes - total_read));
            std::vector<char> buffer(to_read + 1);
            DWORD bytes_read = 0;
            if (!WinHttpReadData(request, buffer.data(), to_read, &bytes_read) || bytes_read == 0) {
                break;
            }
            total_read += bytes_read;
            if (result.body_preview.size() < 512) {
                size_t copy_n = std::min<size_t>(bytes_read, 512 - result.body_preview.size());
                result.body_preview.append(buffer.data(), copy_n);
            }
            if (result.body_preview.size() >= 512) break;
        }
    }

    WinHttpCloseHandle(request);
    WinHttpCloseHandle(connect);
    WinHttpCloseHandle(session);
    return result;
}
#endif

HttpProbeResult HttpScanner::probe_url(const std::string& url) {
    socket_runtime();

    std::string current_url = url.find("://") == std::string::npos ? ("http://" + url) : url;
    int redirects = 0;
    int effective_timeout = timeout_ms_ > 0 ? timeout_ms_ : core::tls::kDefaultNetTimeoutMs;

    while (true) {
        HttpProbeResult result;
        result.url = current_url;
        result.redirect_count = redirects;

        if (!parse_url(current_url, result.scheme, result.host, result.port, result.path)) {
            result.error = "invalid URL";
            return result;
        }
        if (!core::tls::validate_url_target(current_url, false, &result.error)) {
            return result;
        }

        if (result.scheme == "https") {
            result = probe_https_url(current_url);
            result.redirect_count = redirects;
        } else {
            addrinfo* resolved = nullptr;
            if (!resolve_and_validate_host(result.host, result.port, false, &resolved, result.error)) {
                return result;
            }

            std::string last_error;
            bool buffer_ready = false;
            std::string buffer;
            const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(effective_timeout);

            for (addrinfo* addr = resolved; addr != nullptr; addr = addr->ai_next) {
                if (!core::tls::is_sockaddr_allowed(addr->ai_addr, false)) continue;
                int rem = core::tls::remaining_timeout_ms(deadline);
                if (rem <= 0) {
                    last_error = "connection timed out";
                    break;
                }
                core::tls::SocketFd sock = core::tls::connect_nonblocking_with_timeout(
                    addr->ai_addr, addr->ai_addrlen, addr->ai_family, addr->ai_socktype, addr->ai_protocol, rem);
                if (sock == core::tls::kInvalidSocketFd) {
                    last_error = socket_error_message("connection failed");
                    continue;
                }

                result.reachable = true;

                std::string host_hdr = (core::tls::is_ip_literal(result.host) && result.host.find(':') != std::string::npos)
                    ? ("[" + result.host + "]") : result.host;
                std::ostringstream request;
                request << "GET " << result.path << " HTTP/1.1\r\n"
                        << "Host: " << host_hdr << "\r\n"
                        << "User-Agent: WhiteDNS-Enterprise/1.0\r\n"
                        << "Connection: close\r\n\r\n";
                std::string request_text = request.str();
                rem = core::tls::remaining_timeout_ms(deadline);
                if (!core::tls::write_all_plain(sock, request_text.data(), request_text.size(), rem)) {
                    last_error = socket_error_message("send failed");
                    core::tls::close_socket_fd(sock);
                    continue;
                }

                buffer.clear();
                buffer.reserve(4096);
                char chunk[2048];
                size_t header_end = std::string::npos;
                bool oversized = false;
                while (std::chrono::steady_clock::now() < deadline) {
                    rem = core::tls::remaining_timeout_ms(deadline);
                    if (rem <= 0) break;
                    int count = core::tls::read_some_plain(sock, chunk, sizeof(chunk), rem);
                    if (count <= 0) break;
                    if (buffer.size() + static_cast<size_t>(count) >
                        core::tls::kMaxHttpHeaderBytes + core::tls::kMaxHttpBodyBytes) {
                        oversized = true;
                        last_error = "http/response-too-large";
                        break;
                    }
                    buffer.append(chunk, static_cast<size_t>(count));
                    if (header_end == std::string::npos) {
                        header_end = buffer.find("\r\n\r\n");
                        if (header_end == std::string::npos && buffer.size() > core::tls::kMaxHttpHeaderBytes) {
                            oversized = true;
                            last_error = "http/headers-too-large";
                            break;
                        }
                        if (header_end != std::string::npos && !fetch_body_) {
                            buffer_ready = true;
                            break;
                        }
                    } else if (buffer.size() >= header_end + 4 + 512) {
                        buffer_ready = true;
                        break;
                    }
                }

                core::tls::close_socket_fd(sock);
                if (oversized) {
                    freeaddrinfo(resolved);
                    result.error = last_error;
                    return result;
                }
                if (!buffer.empty()) {
                    buffer_ready = true;
                    break;
                }
                last_error = "no HTTP response";
            }

            freeaddrinfo(resolved);

            if (!buffer_ready) {
                result.error = last_error.empty() ? "connection failed" : last_error;
                return result;
            }

            size_t status_end = buffer.find('\n');
            if (status_end == std::string::npos) {
                result.error = "invalid HTTP status line";
                return result;
            }

            std::string status_line = buffer.substr(0, status_end);
            size_t sp = status_line.find(' ');
            if (sp != std::string::npos) {
                result.status_code = core::tls::parse_cstr_int_clamped(status_line.c_str() + sp + 1, 0, 999, 0);
            }

            size_t first_crlf = buffer.find("\r\n");
            size_t header_end = buffer.find("\r\n\r\n");
            if (first_crlf != std::string::npos && header_end != std::string::npos && header_end > first_crlf + 2) {
                parse_header_block(buffer.substr(first_crlf + 2, header_end - first_crlf - 2),
                                   result.headers, result.server_header, result.location);
            }

            if (fetch_body_ && header_end != std::string::npos) {
                size_t body_start = header_end + 4;
                if (body_start < buffer.size()) {
                    result.body_preview = buffer.substr(body_start, 512);
                }
            }
        }

        if (follow_redirects_ &&
            (result.status_code == 301 || result.status_code == 302 ||
             result.status_code == 303 || result.status_code == 307 ||
             result.status_code == 308) &&
            !result.location.empty() && redirects < 5) {
            std::string next_url = build_redirect_url(result.scheme, result.host, result.port, result.location);
            std::string ssrf_err;
            if (!core::tls::validate_url_target(next_url, false, &ssrf_err)) {
                result.error = ssrf_err;
                return result;
            }
            redirects += 1;
            current_url = next_url;
            continue;
        }

        return result;
    }
}

WebAssetResult HttpScanner::probe_asset(const std::string& base_url, const std::string& asset_path) {
    WebAssetResult result;
    result.url = normalize_path(base_url, asset_path);
    result.reachable = false;
    result.status_code = 0;

    auto probe = probe_url(result.url);
    result.reachable = probe.reachable;
    result.status_code = probe.status_code;
    result.server_header = probe.server_header;
    result.error = probe.error;
    return result;
}

std::string HttpScanner::normalize_path(const std::string& prefix, const std::string& asset_path) const {
    std::string normalized = prefix;
    if (!asset_path.empty() && asset_path.front() != '/') {
        normalized.push_back('/');
    }
    normalized += asset_path;
    return normalized;
}

void HttpScanner::run() {
    if (urls_.empty()) {
        return;
    }

    constexpr size_t kMaxConcurrentWorkers = 8;

    {
        std::atomic<size_t> next_idx{0};
        const size_t n_workers = std::min(kMaxConcurrentWorkers, urls_.size());
        std::vector<std::thread> threads;
        threads.reserve(n_workers);
        for (size_t w = 0; w < n_workers; ++w) {
            threads.emplace_back([this, &next_idx]() {
                for (;;) {
                    size_t idx = next_idx.fetch_add(1);
                    if (idx >= urls_.size()) break;
                    HttpProbeResult probe = probe_url(urls_[idx]);
                    std::lock_guard<std::mutex> lock(results_mutex_);
                    probe_results_.push_back(std::move(probe));
                }
            });
        }
        for (auto& thread : threads) {
            if (thread.joinable()) thread.join();
        }
    }

    if (!asset_paths_.empty()) {
        std::vector<std::pair<std::string, std::string>> jobs;
        jobs.reserve(urls_.size() * asset_paths_.size());
        for (const auto& url : urls_) {
            for (const auto& path : asset_paths_) {
                jobs.emplace_back(url, path);
            }
        }
        std::atomic<size_t> next_idx{0};
        const size_t n_workers = std::min(kMaxConcurrentWorkers, jobs.size());
        std::vector<std::thread> asset_threads;
        asset_threads.reserve(n_workers);
        for (size_t w = 0; w < n_workers; ++w) {
            asset_threads.emplace_back([this, &jobs, &next_idx]() {
                for (;;) {
                    size_t idx = next_idx.fetch_add(1);
                    if (idx >= jobs.size()) break;
                    WebAssetResult result = probe_asset(jobs[idx].first, jobs[idx].second);
                    std::lock_guard<std::mutex> lock(results_mutex_);
                    asset_results_.push_back(std::move(result));
                }
            });
        }
        for (auto& thread : asset_threads) {
            if (thread.joinable()) thread.join();
        }
    }
}

const std::vector<HttpProbeResult>& HttpScanner::probes() const {
    return probe_results_;
}

const std::vector<WebAssetResult>& HttpScanner::assets() const {
    return asset_results_;
}

Json::Value HttpScanner::to_json() const {
    Json::Value root(Json::objectValue);
    Json::Value probes(Json::arrayValue);
    for (const auto& probe : probe_results_) {
        Json::Value item(Json::objectValue);
        item["url"] = probe.url;
        item["scheme"] = probe.scheme;
        item["host"] = probe.host;
        item["port"] = probe.port;
        item["path"] = probe.path;
        item["reachable"] = probe.reachable;
        item["tls_port_open"] = probe.tls_port_open;
        item["status_code"] = probe.status_code;
        item["server"] = probe.server_header;
        item["location"] = probe.location;
        item["error"] = probe.error;

        Json::Value headers(Json::objectValue);
        for (const auto& header : probe.headers) {
            headers[header.first] = header.second;
        }
        item["headers"] = headers;
        probes.append(item);
    }
    root["probes"] = probes;

    Json::Value assets(Json::arrayValue);
    for (const auto& asset : asset_results_) {
        Json::Value item(Json::objectValue);
        item["url"] = asset.url;
        item["reachable"] = asset.reachable;
        item["status_code"] = asset.status_code;
        item["server"] = asset.server_header;
        item["error"] = asset.error;
        assets.append(item);
    }
    root["assets"] = assets;
    return root;
}

} // namespace whitedns
