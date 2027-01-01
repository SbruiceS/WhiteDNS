#ifndef WHITEDNS_CORE_PATH_SAFE_H
#define WHITEDNS_CORE_PATH_SAFE_H

#include <array>
#include <cctype>
#include <cerrno>
#include <charconv>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <iomanip>
#include <limits>
#include <random>
#include <sstream>
#include <string>
#include <system_error>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <fcntl.h>
#include <io.h>
#include <process.h>
#include <share.h>
#include <sys/stat.h>
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace whitedns::core {

// Sanitize an arbitrary key or domain into a safe single path component:
// - ASCII lowercased
// - allows [a-z0-9_-] and single '.'
// - rejects '..', leading '.', '/', '\', and control characters
// - caps length to 128 bytes
// - falls back to "unknown" if empty
inline std::string safe_filename(const std::string& raw) {
    std::string out;
    out.reserve((raw.size() < 128u) ? raw.size() : 128u);
    for (unsigned char uc : raw) {
        if (uc < 0x20u || uc == 0x7fu) {
            if (!out.empty() && out.back() != '_') out.push_back('_');
            continue;
        }
        char c = static_cast<char>(std::tolower(uc));
        bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
        if (ok) {
            out.push_back(c);
        } else if (c == '.') {
            if (!out.empty() && out.back() != '.') {
                out.push_back('.');
            }
        } else {
            out.push_back('_');
        }
    }
    while (!out.empty() && out.front() == '.') out.erase(out.begin());
    while (!out.empty() && out.back() == '.') out.pop_back();
    if (out.size() > 128u) {
        out.resize(128u);
        while (!out.empty() && out.back() == '.') out.pop_back();
    }
    if (out.empty() || out == "." || out == "..") {
        return "unknown";
    }
    return out;
}

// Verify candidate resolves within base using weakly_canonical component comparison.
inline bool is_path_within(const std::filesystem::path& base,
                           const std::filesystem::path& candidate) {
    if (base.empty() || candidate.empty()) return false;
    std::error_code ec1, ec2;
    const auto canon_base = std::filesystem::weakly_canonical(base, ec1);
    const auto canon_cand = std::filesystem::weakly_canonical(candidate, ec2);
    if (ec1 || ec2) return false;

    auto b_it = canon_base.begin();
    auto c_it = canon_cand.begin();
    for (; b_it != canon_base.end(); ++b_it, ++c_it) {
        if (b_it->empty()) continue; // ignore trailing separator component
        if (c_it == canon_cand.end()) return false;
        if (*b_it != *c_it) return false;
    }
    return true;
}

// Create directory tree and restrict permissions to 0700 on POSIX.
inline bool ensure_private_dir(const std::filesystem::path& dir) {
    if (dir.empty()) return false;
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    if (ec) return false;
#ifndef _WIN32
    if (::chmod(dir.c_str(), 0700) != 0) return false;
#endif
    return true;
}

// Atomically write content to target via a sibling temp file created exclusively
// with mode 0600 on POSIX, fsync'd, and renamed into place.
inline bool atomic_write_private(const std::filesystem::path& target,
                                 const std::string& content) {
    if (target.empty()) return false;
    const std::filesystem::path parent = target.has_parent_path() && !target.parent_path().empty()
                                             ? target.parent_path()
                                             : std::filesystem::path(".");
    std::error_code ec;
    if (!std::filesystem::exists(parent, ec)) {
        // Only tighten permissions on directories we create ourselves; avoid chmod'ing /tmp.
        if (!ensure_private_dir(parent)) return false;
    } else if (ec) {
        return false;
    }

#ifndef _WIN32
    std::string tmpl = (parent / (".whitedns_tmp_" + safe_filename(target.filename().string()) + ".XXXXXX")).string();
    std::vector<char> buf(tmpl.begin(), tmpl.end());
    buf.push_back('\0');
    int fd = ::mkstemp(buf.data());
    if (fd < 0) return false;
    (void)::fchmod(fd, 0600);

    size_t written = 0;
    bool ok = true;
    while (written < content.size()) {
        ssize_t n = ::write(fd, content.data() + written, content.size() - written);
        if (n < 0) {
            if (errno == EINTR) continue;
            ok = false;
            break;
        }
        written += static_cast<size_t>(n);
    }
    if (ok && ::fsync(fd) != 0) ok = false;
    if (::close(fd) != 0) ok = false;
    if (!ok) {
        ::unlink(buf.data());
        return false;
    }
    if (::rename(buf.data(), target.c_str()) != 0) {
        ::unlink(buf.data());
        return false;
    }
    return true;
#else
    std::random_device rd;
    const auto nonce = (static_cast<uint64_t>(rd()) << 32) ^ static_cast<uint64_t>(rd());
    std::ostringstream tname;
    tname << ".whitedns_tmp_" << safe_filename(target.filename().string())
          << "." << ::_getpid() << "." << std::hex << nonce;
    const std::filesystem::path tmp_path = parent / tname.str();
    const std::string tmp_str = tmp_path.string();
    const std::string tgt_str = target.string();

    int fd = -1;
    if (::_sopen_s(&fd, tmp_str.c_str(),
                   _O_CREAT | _O_EXCL | _O_WRONLY | _O_BINARY,
                   _SH_DENYRW, _S_IREAD | _S_IWRITE) != 0 || fd < 0) {
        return false;
    }

    size_t written = 0;
    bool ok = true;
    while (written < content.size()) {
        const size_t rem = content.size() - written;
        const unsigned int chunk = rem > static_cast<size_t>((std::numeric_limits<int>::max)())
                                       ? static_cast<unsigned int>((std::numeric_limits<int>::max)())
                                       : static_cast<unsigned int>(rem);
        int n = ::_write(fd, content.data() + written, chunk);
        if (n <= 0) {
            ok = false;
            break;
        }
        written += static_cast<size_t>(n);
    }
    if (ok && ::_commit(fd) != 0) ok = false;
    if (::_close(fd) != 0) ok = false;
    if (!ok) {
        std::remove(tmp_str.c_str());
        return false;
    }
    if (!::MoveFileExA(tmp_str.c_str(), tgt_str.c_str(),
                       MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        std::remove(tmp_str.c_str());
        return false;
    }
    return true;
#endif
}

// Validate RFC 1035 domain name (also permitting '_' in labels such as _dmarc.example.com).
inline bool is_valid_rfc1035_domain(const std::string& raw) {
    if (raw.empty() || raw.size() > 254u) return false;
    std::string d = raw;
    if (d.back() == '.') d.pop_back();
    if (d.empty() || d.size() > 253u) return false;

    size_t label_len = 0;
    char prev = '\0';
    for (size_t i = 0; i < d.size(); ++i) {
        unsigned char uc = static_cast<unsigned char>(d[i]);
        if (uc <= 0x20u || uc >= 0x7fu) return false;
        char c = static_cast<char>(uc);
        if (c == '.') {
            if (label_len == 0 || label_len > 63u || prev == '-') return false;
            label_len = 0;
            prev = '.';
            continue;
        }
        bool allowed = (c >= 'a' && c <= 'z') ||
                       (c >= 'A' && c <= 'Z') ||
                       (c >= '0' && c <= '9') ||
                       c == '_' || c == '-';
        if (!allowed) return false;
        if (label_len == 0 && c == '-') return false;
        ++label_len;
        if (label_len > 63u) return false;
        prev = c;
    }
    if (label_len == 0 || label_len > 63u || prev == '-') return false;
    return true;
}

// Non-throwing checked integer parser using std::from_chars.
inline bool parse_int_checked(const std::string& s, int min_v, int max_v, int& out) {
    if (min_v > max_v) return false;
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) ++start;
    size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) --end;
    if (start >= end) return false;

    int val = 0;
    auto res = std::from_chars(s.data() + start, s.data() + end, val);
    if (res.ec != std::errc{} || res.ptr != s.data() + end) return false;
    if (val < min_v || val > max_v) return false;
    out = val;
    return true;
}

inline bool parse_uint32_checked(const std::string& s, uint32_t& out) {
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) ++start;
    size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) --end;
    if (start >= end) return false;

    uint32_t val = 0;
    auto res = std::from_chars(s.data() + start, s.data() + end, val);
    if (res.ec != std::errc{} || res.ptr != s.data() + end) return false;
    out = val;
    return true;
}

inline std::string escape_html(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 16u);
    for (unsigned char c : s) {
        switch (c) {
            case '&':  out += "&amp;"; break;
            case '<':  out += "&lt;"; break;
            case '>':  out += "&gt;"; break;
            case '"':  out += "&quot;"; break;
            case '\'': out += "&#39;"; break;
            default:   out.push_back(static_cast<char>(c)); break;
        }
    }
    return out;
}

inline std::string escape_prometheus_label(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8u);
    for (unsigned char c : s) {
        switch (c) {
            case '\\': out += "\\\\"; break;
            case '"':  out += "\\\""; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            default:   out.push_back(static_cast<char>(c)); break;
        }
    }
    return out;
}

// Pure C++17 FIPS 180-4 SHA-256 returning 32 raw digest bytes.
inline std::array<uint8_t, 32> sha256_bytes_standalone(const std::string& data) {
    static constexpr uint32_t k[64] = {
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

    std::vector<uint8_t> msg(data.begin(), data.end());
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

    std::array<uint8_t, 32> digest{};
    for (size_t i = 0; i < 8u; ++i) {
        digest[i * 4u]      = static_cast<uint8_t>((h[i] >> 24) & 0xffu);
        digest[i * 4u + 1u] = static_cast<uint8_t>((h[i] >> 16) & 0xffu);
        digest[i * 4u + 2u] = static_cast<uint8_t>((h[i] >> 8) & 0xffu);
        digest[i * 4u + 3u] = static_cast<uint8_t>(h[i] & 0xffu);
    }
    return digest;
}

// Pure C++17 FIPS 180-4 SHA-256 returning 64 lowercase hex characters.
inline std::string sha256_hex_standalone(const std::string& data) {
    static constexpr char kHex[] = "0123456789abcdef";
    const auto digest = sha256_bytes_standalone(data);
    std::string out;
    out.resize(64u);
    for (size_t i = 0; i < 32u; ++i) {
        out[i * 2u]      = kHex[(digest[i] >> 4) & 0x0fu];
        out[i * 2u + 1u] = kHex[digest[i] & 0x0fu];
    }
    return out;
}

namespace path_safe_detail {

inline bool match_ci(const std::string& s, size_t pos, const char* lit) {
    size_t i = 0;
    while (lit[i] != '\0') {
        if (pos + i >= s.size()) return false;
        if (std::tolower(static_cast<unsigned char>(s[pos + i])) !=
            std::tolower(static_cast<unsigned char>(lit[i]))) {
            return false;
        }
        ++i;
    }
    return true;
}

inline bool match_exact(const std::string& s, size_t pos, const char* lit) {
    size_t i = 0;
    while (lit[i] != '\0') {
        if (pos + i >= s.size() || s[pos + i] != lit[i]) return false;
        ++i;
    }
    return true;
}

inline bool is_word(char c) {
    return std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '_';
}

inline bool is_b64url(char c) {
    return std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '_' || c == '-';
}

inline bool is_kv_delim(char c) {
    return std::isspace(static_cast<unsigned char>(c)) != 0 ||
           c == '&' || c == ';' || c == ',' ||
           c == '"' || c == '\'' || c == ')' || c == ']' || c == '}';
}

inline bool is_aws_char(char c) {
    return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z');
}

inline bool is_gh_prefix(const std::string& s, size_t pos) {
    if (pos + 4 >= s.size()) return false;
    if (s[pos] != 'g' || s[pos + 1] != 'h' || s[pos + 3] != '_') return false;
    char t = s[pos + 2];
    return t == 'p' || t == 'o' || t == 'u' || t == 's' || t == 'r';
}

inline bool is_json_secret_key(const std::string& lower_key) {
    return lower_key == "password" || lower_key == "token" ||
           lower_key == "secret" || lower_key == "api_key" ||
           lower_key == "apikey" || lower_key == "access_token" ||
           lower_key == "refresh_token" || lower_key == "client_secret";
}

} // namespace path_safe_detail

// Strict secret redaction covering PEM private key blocks, URL userinfo,
// Authorization headers (Basic/Bearer), standalone Bearer tokens, JSON KV
// secret fields, query/env KV secret fields, JWTs, AWS access keys (AKIA...),
// GitHub tokens (gh[pousr]_...), and sk-... tokens.
inline std::string redact_secrets_strict(const std::string& s) {
    using namespace path_safe_detail;
    static constexpr const char* kKvKeys[] = {"token=", "api_key=", "password=", "secret="};
    static constexpr size_t kKvLens[] = {6, 8, 9, 7};

    std::string out;
    out.reserve(s.size());

    size_t i = 0;
    while (i < s.size()) {
        // 1. PEM private key blocks
        if (match_exact(s, i, "-----BEGIN ")) {
            const size_t hdr_end = s.find("-----", i + 11);
            if (hdr_end != std::string::npos) {
                const std::string label = s.substr(i + 11, hdr_end - (i + 11));
                if (label.find("PRIVATE KEY") != std::string::npos) {
                    const std::string end_marker = "-----END " + label + "-----";
                    const size_t end_pos = s.find(end_marker, hdr_end + 5);
                    out += "[REDACTED-PEM-PRIVATE-KEY]";
                    if (end_pos != std::string::npos) {
                        i = end_pos + end_marker.size();
                    } else {
                        i = s.size();
                    }
                    continue;
                }
            }
        }

        // 2. URL userinfo: ://user:pass@host
        if (match_exact(s, i, "://")) {
            size_t scan = i + 3;
            size_t colon = std::string::npos;
            size_t at = std::string::npos;
            while (scan < s.size()) {
                char c = s[scan];
                if (std::isspace(static_cast<unsigned char>(c)) ||
                    c == '/' || c == '?' || c == '#' || c == '"' || c == '\'') {
                    break;
                }
                if (c == ':' && colon == std::string::npos) colon = scan;
                if (c == '@') {
                    at = scan;
                    break;
                }
                ++scan;
            }
            if (at != std::string::npos && colon != std::string::npos && colon < at && colon > i + 3) {
                out += "://[REDACTED]@";
                i = at + 1;
                continue;
            }
        }

        // 3. Authorization: Basic/Bearer <value>
        if ((i == 0 || !is_word(s[i - 1])) && match_ci(s, i, "authorization:")) {
            size_t j = i + 14;
            while (j < s.size() && (s[j] == ' ' || s[j] == '\t')) ++j;
            const char* scheme = nullptr;
            size_t slen = 0;
            if (match_ci(s, j, "bearer") && j + 6 < s.size() && (s[j + 6] == ' ' || s[j + 6] == '\t')) {
                scheme = "bearer";
                slen = 6;
            } else if (match_ci(s, j, "basic") && j + 5 < s.size() && (s[j + 5] == ' ' || s[j + 5] == '\t')) {
                scheme = "basic";
                slen = 5;
            }
            if (scheme != nullptr) {
                size_t tok = j + slen;
                while (tok < s.size() && (s[tok] == ' ' || s[tok] == '\t')) ++tok;
                size_t tok_end = tok;
                while (tok_end < s.size() && !is_kv_delim(s[tok_end])) ++tok_end;
                if (tok_end > tok) {
                    out.append(s, i, tok - i);
                    out += "[REDACTED]";
                    i = tok_end;
                    continue;
                }
            }
        }

        // 4. Standalone Bearer <credential>
        if (match_ci(s, i, "bearer") &&
            (i == 0 || !is_word(s[i - 1])) &&
            i + 6 < s.size() &&
            std::isspace(static_cast<unsigned char>(s[i + 6])) != 0) {
            out.append(s, i, 6);
            i += 6;
            while (i < s.size() && (s[i] == ' ' || s[i] == '\t')) {
                out.push_back(s[i]);
                ++i;
            }
            size_t tok_start = i;
            while (i < s.size() && !is_kv_delim(s[i])) ++i;
            if (i > tok_start) out += "[REDACTED]";
            continue;
        }

        // 5. JSON KV pairs: "password"|"token"|"secret"|"api_key": "..."
        if (s[i] == '"') {
            size_t k_end = i + 1;
            while (k_end < s.size() && s[k_end] != '"' && s[k_end] != '\n' && s[k_end] != '\\') ++k_end;
            if (k_end < s.size() && s[k_end] == '"') {
                std::string key_lo;
                key_lo.reserve(k_end - (i + 1));
                for (size_t k = i + 1; k < k_end; ++k) {
                    key_lo.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(s[k]))));
                }
                if (is_json_secret_key(key_lo)) {
                    size_t p = k_end + 1;
                    while (p < s.size() && (s[p] == ' ' || s[p] == '\t')) ++p;
                    if (p < s.size() && s[p] == ':') {
                        ++p;
                        while (p < s.size() && (s[p] == ' ' || s[p] == '\t')) ++p;
                        if (p < s.size() && s[p] == '"') {
                            size_t v_start = p + 1;
                            size_t v_end = v_start;
                            bool esc = false;
                            while (v_end < s.size()) {
                                if (esc) {
                                    esc = false;
                                } else if (s[v_end] == '\\') {
                                    esc = true;
                                } else if (s[v_end] == '"') {
                                    break;
                                }
                                ++v_end;
                            }
                            if (v_end < s.size() && s[v_end] == '"') {
                                out.append(s, i, v_start - i);
                                if (v_end > v_start) out += "[REDACTED]";
                                out.push_back('"');
                                i = v_end + 1;
                                continue;
                            }
                        }
                    }
                }
            }
        }

        // 6. Query/env KV pairs: token=, api_key=, password=, secret=
        bool matched_kv = false;
        if (i == 0 || !std::isalnum(static_cast<unsigned char>(s[i - 1]))) {
            for (size_t k = 0; k < 4; ++k) {
                if (match_ci(s, i, kKvKeys[k])) {
                    out.append(s, i, kKvLens[k]);
                    i += kKvLens[k];
                    if (i < s.size() && (s[i] == '"' || s[i] == '\'')) {
                        char quote = s[i];
                        out.push_back(quote);
                        ++i;
                        size_t v_start = i;
                        while (i < s.size() && s[i] != quote) ++i;
                        if (i > v_start) out += "[REDACTED]";
                        if (i < s.size() && s[i] == quote) {
                            out.push_back(quote);
                            ++i;
                        }
                    } else {
                        size_t v_start = i;
                        while (i < s.size() && !is_kv_delim(s[i])) ++i;
                        if (i > v_start) out += "[REDACTED]";
                    }
                    matched_kv = true;
                    break;
                }
            }
        }
        if (matched_kv) continue;

        // 7. Prefixed credentials: JWT (eyJ...), AWS (AKIA...), GitHub (gh[pousr]_...), sk-...
        if (i == 0 || !is_word(s[i - 1])) {
            // JWT: eyJ<b64url>.<b64url>.<b64url>
            if (match_exact(s, i, "eyJ")) {
                size_t p = i + 3;
                while (p < s.size() && is_b64url(s[p])) ++p;
                if (p > i + 3 && p < s.size() && s[p] == '.') {
                    size_t dot1 = p++;
                    while (p < s.size() && is_b64url(s[p])) ++p;
                    if (p > dot1 + 1 && p < s.size() && s[p] == '.') {
                        ++p;
                        while (p < s.size() && is_b64url(s[p])) ++p;
                        out += "[REDACTED]";
                        i = p;
                        continue;
                    }
                }
            }
            // AWS Access Key ID: AKIA[0-9A-Z]{16}
            if (match_exact(s, i, "AKIA") && i + 20 <= s.size()) {
                bool ok = true;
                for (size_t k = 4; k < 20; ++k) {
                    if (!is_aws_char(s[i + k])) { ok = false; break; }
                }
                if (ok && (i + 20 == s.size() || !is_word(s[i + 20]))) {
                    out += "[REDACTED]";
                    i += 20;
                    continue;
                }
            }
            // GitHub tokens: ghp_, gho_, ghu_, ghs_, ghr_
            if (is_gh_prefix(s, i) && is_word(s[i + 4])) {
                i += 4;
                while (i < s.size() && is_word(s[i])) ++i;
                out += "[REDACTED]";
                continue;
            }
            // OpenAI/Stripe-style sk-...
            if (match_exact(s, i, "sk-") &&
                i + 3 < s.size() && is_b64url(s[i + 3])) {
                i += 3;
                while (i < s.size() && is_b64url(s[i])) ++i;
                out += "[REDACTED]";
                continue;
            }
        }

        out.push_back(s[i]);
        ++i;
    }

    return out;
}

} // namespace whitedns::core

#endif // WHITEDNS_CORE_PATH_SAFE_H
