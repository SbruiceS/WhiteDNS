#include "whitedns/core/ThreatIntelSync.h"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <limits>
#include <map>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

namespace whitedns::core {

namespace {

constexpr std::size_t kMaxJsonDepth = 64;
constexpr std::size_t kMaxFileBytes = 64u * 1024u * 1024u;

char to_lower_ascii(char c) {
    return static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
}

bool is_space_ascii(char c) {
    return std::isspace(static_cast<unsigned char>(c)) != 0;
}

bool is_digit_ascii(char c) {
    return std::isdigit(static_cast<unsigned char>(c)) != 0;
}

bool is_alnum_ascii(char c) {
    return std::isalnum(static_cast<unsigned char>(c)) != 0;
}

bool is_xdigit_ascii(char c) {
    return std::isxdigit(static_cast<unsigned char>(c)) != 0;
}

std::string trim(const std::string& s) {
    std::size_t start = 0;
    while (start < s.size() && is_space_ascii(s[start])) {
        ++start;
    }
    std::size_t end = s.size();
    while (end > start && is_space_ascii(s[end - 1])) {
        --end;
    }
    return s.substr(start, end - start);
}

std::string to_lower(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        out.push_back(to_lower_ascii(c));
    }
    return out;
}

bool has_ctl_chars(const std::string& s) {
    for (char c : s) {
        const auto uc = static_cast<unsigned char>(c);
        if (uc < 0x20u || uc == 0x7Fu) {
            return true;
        }
    }
    return false;
}

bool starts_with_icase(const std::string& s, const std::string& prefix) {
    if (s.size() < prefix.size()) {
        return false;
    }
    for (std::size_t i = 0; i < prefix.size(); ++i) {
        if (to_lower_ascii(s[i]) != to_lower_ascii(prefix[i])) {
            return false;
        }
    }
    return true;
}

std::string percent_encode_component(const std::string& s) {
    static constexpr char kHex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(s.size() * 2);
    for (char c : s) {
        const auto uc = static_cast<unsigned char>(c);
        const bool unreserved = is_alnum_ascii(c) || c == '-' || c == '_' || c == '.' || c == '~';
        if (unreserved) {
            out.push_back(c);
        } else {
            out.push_back('%');
            out.push_back(kHex[(uc >> 4) & 0x0Fu]);
            out.push_back(kHex[uc & 0x0Fu]);
        }
    }
    return out;
}

std::string normalize_domain(const std::string& raw) {
    std::string d = to_lower(trim(raw));
    while (!d.empty() && d.back() == '.') {
        d.pop_back();
    }
    return d;
}

std::string normalize_ip(const std::string& raw) {
    std::string ip = to_lower(trim(raw));
    if (ip.size() >= 2 && ip.front() == '[' && ip.back() == ']') {
        ip = ip.substr(1, ip.size() - 2);
    }
    return ip;
}

bool looks_like_ipv4(const std::string& s) {
    if (s.empty()) {
        return false;
    }
    int parts = 0;
    std::size_t i = 0;
    while (i < s.size()) {
        if (!is_digit_ascii(s[i])) {
            return false;
        }
        int val = 0;
        int digits = 0;
        while (i < s.size() && is_digit_ascii(s[i])) {
            val = val * 10 + (s[i] - '0');
            ++digits;
            if (digits > 3 || val > 255) {
                return false;
            }
            ++i;
        }
        ++parts;
        if (parts > 4) {
            return false;
        }
        if (i < s.size()) {
            if (s[i] != '.') {
                return false;
            }
            ++i;
            if (i == s.size()) {
                return false;
            }
        }
    }
    return parts == 4;
}

bool looks_like_ipv6(const std::string& s) {
    if (s.empty() || s.find(':') == std::string::npos) {
        return false;
    }
    for (char c : s) {
        if (!(is_xdigit_ascii(c) || c == ':' || c == '.')) {
            return false;
        }
    }
    return true;
}

int clamp_confidence(double val) {
    if (!std::isfinite(val)) {
        return 0;
    }
    const double clamped = (std::max)(0.0, (std::min)(100.0, val));
    return static_cast<int>(std::llround(clamped));
}

bool is_leap_year(int64_t year) {
    return (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
}

int days_in_month(int64_t year, int month) {
    static constexpr int kDays[12] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    if (month == 2 && is_leap_year(year)) {
        return 29;
    }
    if (month >= 1 && month <= 12) {
        return kDays[month - 1];
    }
    return 0;
}

// Howard Hinnant's civil-from-days / days-from-civil algorithms (UTC, pure integer math).
int64_t days_from_civil(int64_t y, unsigned m, unsigned d) {
    y -= (m <= 2) ? 1 : 0;
    const int64_t era = (y >= 0 ? y : y - 399) / 400;
    const unsigned yoe = static_cast<unsigned>(y - era * 400);
    const unsigned doy = (153u * (m + (m > 2 ? static_cast<unsigned>(-3) : 9u)) + 2u) / 5u + d - 1u;
    const unsigned doe = yoe * 365u + yoe / 4u - yoe / 100u + doy;
    return era * 146097 + static_cast<int64_t>(doe) - 719468;
}

std::string format_unix_utc(int64_t epoch_sec) {
    const int64_t day_sec = 86400;
    int64_t z = epoch_sec / day_sec;
    int64_t rem = epoch_sec % day_sec;
    if (rem < 0) {
        rem += day_sec;
        --z;
    }
    const int hour = static_cast<int>(rem / 3600);
    const int minute = static_cast<int>((rem % 3600) / 60);
    const int second = static_cast<int>(rem % 60);

    z += 719468;
    const int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    const unsigned doe = static_cast<unsigned>(z - era * 146097);
    const unsigned yoe = (doe - doe / 1460u + doe / 36524u - doe / 146096u) / 365u;
    int64_t y = static_cast<int64_t>(yoe) + era * 400;
    const unsigned doy = doe - (365u * yoe + yoe / 4u - yoe / 100u);
    const unsigned mp = (5u * doy + 2u) / 153u;
    const unsigned d = doy - (153u * mp + 2u) / 5u + 1u;
    const unsigned m = mp + (mp < 10u ? 3u : static_cast<unsigned>(-9));
    y += (m <= 2u) ? 1 : 0;

    char buf[64];
    std::snprintf(buf, sizeof(buf), "%04lld-%02u-%02uT%02d:%02d:%02dZ",
                  static_cast<long long>(y), m, d, hour, minute, second);
    return std::string(buf);
}

bool parse_uint_range(const std::string& s, std::size_t pos, std::size_t count, int& out) {
    if (pos + count > s.size()) {
        return false;
    }
    int val = 0;
    for (std::size_t i = 0; i < count; ++i) {
        if (!is_digit_ascii(s[pos + i])) {
            return false;
        }
        val = val * 10 + (s[pos + i] - '0');
    }
    out = val;
    return true;
}

bool parse_iso8601_utc_epoch(const std::string& raw, int64_t& out_epoch) {
    const std::string s = trim(raw);
    if (s.size() < 10) {
        return false;
    }
    int year = 0;
    int month = 0;
    int day = 0;
    if (!parse_uint_range(s, 0, 4, year) || s[4] != '-' ||
        !parse_uint_range(s, 5, 2, month) || s[7] != '-' ||
        !parse_uint_range(s, 8, 2, day)) {
        return false;
    }
    if (month < 1 || month > 12 || day < 1 || day > days_in_month(year, month)) {
        return false;
    }
    int hour = 0;
    int minute = 0;
    int second = 0;
    int64_t tz_offset_sec = 0;
    std::size_t pos = 10;
    if (pos < s.size()) {
        if (s[pos] != 'T' && s[pos] != 't' && s[pos] != ' ') {
            return false;
        }
        ++pos;
        if (!parse_uint_range(s, pos, 2, hour) || pos + 2 >= s.size() || s[pos + 2] != ':') {
            return false;
        }
        pos += 3;
        if (!parse_uint_range(s, pos, 2, minute)) {
            return false;
        }
        pos += 2;
        if (pos < s.size() && s[pos] == ':') {
            ++pos;
            if (!parse_uint_range(s, pos, 2, second)) {
                return false;
            }
            pos += 2;
        }
        if (hour < 0 || hour > 23 || minute < 0 || minute > 59 || second < 0 || second > 60) {
            return false;
        }
        if (second == 60) {
            second = 59;
        }
        if (pos < s.size() && s[pos] == '.') {
            ++pos;
            std::size_t frac_start = pos;
            while (pos < s.size() && is_digit_ascii(s[pos])) {
                ++pos;
            }
            if (pos == frac_start) {
                return false;
            }
        }
        if (pos < s.size()) {
            if (s[pos] == 'Z' || s[pos] == 'z') {
                ++pos;
            } else if (s[pos] == '+' || s[pos] == '-') {
                const int sign = (s[pos] == '+') ? 1 : -1;
                ++pos;
                int off_h = 0;
                int off_m = 0;
                if (!parse_uint_range(s, pos, 2, off_h)) {
                    return false;
                }
                pos += 2;
                if (pos < s.size() && s[pos] == ':') {
                    ++pos;
                }
                if (pos < s.size()) {
                    if (!parse_uint_range(s, pos, 2, off_m)) {
                        return false;
                    }
                    pos += 2;
                }
                if (off_h > 23 || off_m > 59) {
                    return false;
                }
                tz_offset_sec = static_cast<int64_t>(sign) * (off_h * 3600 + off_m * 60);
            } else {
                return false;
            }
        }
        if (pos != s.size()) {
            return false;
        }
    }
    const int64_t days = days_from_civil(year, static_cast<unsigned>(month), static_cast<unsigned>(day));
    out_epoch = days * 86400 + hour * 3600 + minute * 60 + second - tz_offset_sec;
    return true;
}

// ============================================================================
// Minimal strict RFC 8259 JSON parser (zero external dependencies)
// ============================================================================

struct JsonValue {
    enum class Type { Null, Bool, Number, String, Array, Object };

    Type type = Type::Null;
    bool bool_val = false;
    double num_val = 0.0;
    std::string str_val;
    std::vector<JsonValue> arr_val;
    std::map<std::string, JsonValue> obj_val;

    const JsonValue* get(const std::string& key) const {
        if (type != Type::Object) {
            return nullptr;
        }
        const auto it = obj_val.find(key);
        return (it == obj_val.end()) ? nullptr : &it->second;
    }

    std::string as_string(const std::string& fallback = "") const {
        return (type == Type::String) ? str_val : fallback;
    }

    std::string as_string_or_number() const {
        if (type == Type::String) {
            return str_val;
        }
        if (type == Type::Number && std::isfinite(num_val)) {
            if (std::floor(num_val) == num_val &&
                num_val >= static_cast<double>(std::numeric_limits<int64_t>::min()) &&
                num_val <= 9007199254740992.0) {
                return std::to_string(static_cast<int64_t>(num_val));
            }
            std::ostringstream oss;
            oss << num_val;
            return oss.str();
        }
        return "";
    }
};

void append_utf8(std::string& out, uint32_t cp) {
    if (cp <= 0x7Fu) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FFu) {
        out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0xFFFFu) {
        out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0x10FFFFu) {
        out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    }
}

class JsonParser {
public:
    explicit JsonParser(const std::string& input) : s_(input) {}

    bool parse(JsonValue& out) {
        skip_ws();
        if (!parse_value(out, 0)) {
            return false;
        }
        skip_ws();
        return pos_ == s_.size();
    }

private:
    const std::string& s_;
    std::size_t pos_ = 0;

    void skip_ws() {
        while (pos_ < s_.size()) {
            const char c = s_[pos_];
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                ++pos_;
            } else {
                break;
            }
        }
    }

    bool parse_value(JsonValue& out, std::size_t depth) {
        if (depth > kMaxJsonDepth || pos_ >= s_.size()) {
            return false;
        }
        const char c = s_[pos_];
        if (c == '{') {
            return parse_object(out, depth + 1);
        }
        if (c == '[') {
            return parse_array(out, depth + 1);
        }
        if (c == '"') {
            out.type = JsonValue::Type::String;
            return parse_string(out.str_val);
        }
        if (c == 't') {
            return parse_literal("true", JsonValue::Type::Bool, true, out);
        }
        if (c == 'f') {
            return parse_literal("false", JsonValue::Type::Bool, false, out);
        }
        if (c == 'n') {
            return parse_literal("null", JsonValue::Type::Null, false, out);
        }
        if (c == '-' || is_digit_ascii(c)) {
            return parse_number(out);
        }
        return false;
    }

    bool parse_literal(const char* lit, JsonValue::Type type, bool bval, JsonValue& out) {
        std::size_t i = 0;
        while (lit[i] != '\0') {
            if (pos_ + i >= s_.size() || s_[pos_ + i] != lit[i]) {
                return false;
            }
            ++i;
        }
        pos_ += i;
        out.type = type;
        out.bool_val = bval;
        return true;
    }

    bool parse_hex4(uint32_t& out) {
        if (pos_ + 4 > s_.size()) {
            return false;
        }
        uint32_t v = 0;
        for (int i = 0; i < 4; ++i) {
            const char c = s_[pos_++];
            v <<= 4;
            if (c >= '0' && c <= '9') {
                v |= static_cast<uint32_t>(c - '0');
            } else if (c >= 'a' && c <= 'f') {
                v |= static_cast<uint32_t>(10 + c - 'a');
            } else if (c >= 'A' && c <= 'F') {
                v |= static_cast<uint32_t>(10 + c - 'A');
            } else {
                return false;
            }
        }
        out = v;
        return true;
    }

    bool parse_string(std::string& out) {
        if (pos_ >= s_.size() || s_[pos_] != '"') {
            return false;
        }
        ++pos_;
        out.clear();
        while (pos_ < s_.size()) {
            const char c = s_[pos_++];
            if (c == '"') {
                return true;
            }
            if (static_cast<unsigned char>(c) < 0x20u) {
                return false;
            }
            if (c == '\\') {
                if (pos_ >= s_.size()) {
                    return false;
                }
                const char esc = s_[pos_++];
                switch (esc) {
                    case '"':  out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/':  out.push_back('/'); break;
                    case 'b':  out.push_back('\b'); break;
                    case 'f':  out.push_back('\f'); break;
                    case 'n':  out.push_back('\n'); break;
                    case 'r':  out.push_back('\r'); break;
                    case 't':  out.push_back('\t'); break;
                    case 'u': {
                        uint32_t cp = 0;
                        if (!parse_hex4(cp)) {
                            return false;
                        }
                        if (cp >= 0xD800u && cp <= 0xDBFFu) {
                            if (pos_ + 2 > s_.size() || s_[pos_] != '\\' || s_[pos_ + 1] != 'u') {
                                return false;
                            }
                            pos_ += 2;
                            uint32_t low = 0;
                            if (!parse_hex4(low) || low < 0xDC00u || low > 0xDFFFu) {
                                return false;
                            }
                            cp = 0x10000u + (((cp - 0xD800u) << 10) | (low - 0xDC00u));
                        } else if (cp >= 0xDC00u && cp <= 0xDFFFu) {
                            return false;
                        }
                        append_utf8(out, cp);
                        break;
                    }
                    default:
                        return false;
                }
            } else {
                out.push_back(c);
            }
        }
        return false;
    }

    bool parse_number(JsonValue& out) {
        const std::size_t start = pos_;
        if (s_[pos_] == '-') {
            ++pos_;
            if (pos_ >= s_.size()) {
                return false;
            }
        }
        if (s_[pos_] == '0') {
            ++pos_;
        } else if (is_digit_ascii(s_[pos_])) {
            while (pos_ < s_.size() && is_digit_ascii(s_[pos_])) {
                ++pos_;
            }
        } else {
            return false;
        }
        if (pos_ < s_.size() && s_[pos_] == '.') {
            ++pos_;
            if (pos_ >= s_.size() || !is_digit_ascii(s_[pos_])) {
                return false;
            }
            while (pos_ < s_.size() && is_digit_ascii(s_[pos_])) {
                ++pos_;
            }
        }
        if (pos_ < s_.size() && (s_[pos_] == 'e' || s_[pos_] == 'E')) {
            ++pos_;
            if (pos_ < s_.size() && (s_[pos_] == '+' || s_[pos_] == '-')) {
                ++pos_;
            }
            if (pos_ >= s_.size() || !is_digit_ascii(s_[pos_])) {
                return false;
            }
            while (pos_ < s_.size() && is_digit_ascii(s_[pos_])) {
                ++pos_;
            }
        }
        const std::string num_str = s_.substr(start, pos_ - start);
        char* end_ptr = nullptr;
        const double val = std::strtod(num_str.c_str(), &end_ptr);
        if (end_ptr != num_str.c_str() + num_str.size() || !std::isfinite(val)) {
            return false;
        }
        out.type = JsonValue::Type::Number;
        out.num_val = val;
        return true;
    }

    bool parse_array(JsonValue& out, std::size_t depth) {
        ++pos_; // skip '['
        out.type = JsonValue::Type::Array;
        out.arr_val.clear();
        skip_ws();
        if (pos_ < s_.size() && s_[pos_] == ']') {
            ++pos_;
            return true;
        }
        while (pos_ < s_.size()) {
            JsonValue elem;
            if (!parse_value(elem, depth)) {
                return false;
            }
            out.arr_val.push_back(std::move(elem));
            skip_ws();
            if (pos_ >= s_.size()) {
                return false;
            }
            if (s_[pos_] == ']') {
                ++pos_;
                return true;
            }
            if (s_[pos_] != ',') {
                return false;
            }
            ++pos_;
            skip_ws();
        }
        return false;
    }

    bool parse_object(JsonValue& out, std::size_t depth) {
        ++pos_; // skip '{'
        out.type = JsonValue::Type::Object;
        out.obj_val.clear();
        skip_ws();
        if (pos_ < s_.size() && s_[pos_] == '}') {
            ++pos_;
            return true;
        }
        while (pos_ < s_.size()) {
            std::string key;
            if (!parse_string(key)) {
                return false;
            }
            skip_ws();
            if (pos_ >= s_.size() || s_[pos_] != ':') {
                return false;
            }
            ++pos_;
            skip_ws();
            JsonValue val;
            if (!parse_value(val, depth)) {
                return false;
            }
            out.obj_val[std::move(key)] = std::move(val);
            skip_ws();
            if (pos_ >= s_.size()) {
                return false;
            }
            if (s_[pos_] == '}') {
                ++pos_;
                return true;
            }
            if (s_[pos_] != ',') {
                return false;
            }
            ++pos_;
            skip_ws();
        }
        return false;
    }
};

// ============================================================================
// STIX 2.1 pattern clause extractor
// ============================================================================

struct PatternClause {
    std::string kind;
    std::string value;
};

bool is_ident_char(char c) {
    return is_alnum_ascii(c) || c == '-' || c == '_' || c == ':' || c == '.';
}

std::vector<PatternClause> extract_stix_pattern_clauses(const std::string& pattern) {
    std::vector<PatternClause> clauses;
    std::size_t i = 0;
    const std::size_t n = pattern.size();

    while (i < n) {
        // Find opening bracket '[' of an observation expression, skipping single-quoted literals.
        if (pattern[i] == '\'') {
            ++i;
            while (i < n) {
                if (pattern[i] == '\\' && i + 1 < n) {
                    i += 2;
                } else if (pattern[i] == '\'') {
                    ++i;
                    break;
                } else {
                    ++i;
                }
            }
            continue;
        }
        if (pattern[i] != '[') {
            ++i;
            continue;
        }
        ++i; // inside '[ ... ]'

        while (i < n) {
            while (i < n && is_space_ascii(pattern[i])) {
                ++i;
            }
            if (i >= n) {
                break;
            }
            if (pattern[i] == ']') {
                ++i;
                break;
            }
            // Skip grouping parens or logical operators (AND/OR/NOT)
            if (pattern[i] == '(' || pattern[i] == ')') {
                ++i;
                continue;
            }
            if (pattern[i] == '\'') {
                ++i;
                while (i < n) {
                    if (pattern[i] == '\\' && i + 1 < n) {
                        i += 2;
                    } else if (pattern[i] == '\'') {
                        ++i;
                        break;
                    } else {
                        ++i;
                    }
                }
                continue;
            }
            if (is_ident_char(pattern[i])) {
                const std::size_t key_start = i;
                while (i < n && is_ident_char(pattern[i])) {
                    ++i;
                }
                const std::string key = to_lower(pattern.substr(key_start, i - key_start));
                while (i < n && is_space_ascii(pattern[i])) {
                    ++i;
                }
                if (i < n && pattern[i] == '=') {
                    ++i;
                    while (i < n && is_space_ascii(pattern[i])) {
                        ++i;
                    }
                    if (i < n && pattern[i] == '\'') {
                        ++i;
                        std::string val;
                        bool closed = false;
                        while (i < n) {
                            if (pattern[i] == '\\' && i + 1 < n) {
                                val.push_back(pattern[i + 1]);
                                i += 2;
                            } else if (pattern[i] == '\'') {
                                ++i;
                                closed = true;
                                break;
                            } else {
                                val.push_back(pattern[i]);
                                ++i;
                            }
                        }
                        if (closed) {
                            if (key == "domain-name:value") {
                                const std::string norm = normalize_domain(val);
                                if (!norm.empty()) {
                                    clauses.push_back({"domain", norm});
                                }
                            } else if (key == "ipv4-addr:value") {
                                const std::string norm = normalize_ip(val);
                                if (looks_like_ipv4(norm)) {
                                    clauses.push_back({"ipv4", norm});
                                }
                            } else if (key == "ipv6-addr:value") {
                                const std::string norm = normalize_ip(val);
                                if (looks_like_ipv6(norm)) {
                                    clauses.push_back({"ipv6", norm});
                                }
                            } else if (key == "url:value") {
                                const std::string norm = trim(val);
                                if (!norm.empty()) {
                                    clauses.push_back({"url", norm});
                                }
                            }
                        }
                    }
                }
                continue;
            }
            ++i;
        }
    }
    return clauses;
}

// ============================================================================
// MISP attribute helpers
// ============================================================================

bool parse_misp_to_ids(const JsonValue* v) {
    if (!v) {
        return true;
    }
    if (v->type == JsonValue::Type::Bool) {
        return v->bool_val;
    }
    if (v->type == JsonValue::Type::Number) {
        return v->num_val != 0.0;
    }
    if (v->type == JsonValue::Type::String) {
        const std::string low = to_lower(trim(v->str_val));
        if (low == "0" || low == "false" || low == "no") {
            return false;
        }
        return true;
    }
    return true;
}

std::string parse_misp_timestamp(const JsonValue* v) {
    if (!v) {
        return "";
    }
    if (v->type == JsonValue::Type::Number && std::isfinite(v->num_val) && v->num_val >= 0.0) {
        return format_unix_utc(static_cast<int64_t>(v->num_val));
    }
    if (v->type == JsonValue::Type::String) {
        const std::string s = trim(v->str_val);
        if (s.empty()) {
            return "";
        }
        bool all_digits = true;
        for (char c : s) {
            if (!is_digit_ascii(c)) {
                all_digits = false;
                break;
            }
        }
        if (all_digits) {
            char* end_ptr = nullptr;
            const long long epoch = std::strtoll(s.c_str(), &end_ptr, 10);
            if (end_ptr == s.c_str() + s.size() && epoch >= 0) {
                return format_unix_utc(static_cast<int64_t>(epoch));
            }
        }
        return s;
    }
    return "";
}

void emit_misp_ip(const std::string& raw,
                  const IntelIndicator& tmpl,
                  std::vector<IntelIndicator>& out) {
    const std::string norm = normalize_ip(raw);
    if (looks_like_ipv6(norm)) {
        IntelIndicator ind = tmpl;
        ind.kind = "ipv6";
        ind.value = norm;
        out.push_back(std::move(ind));
    } else if (looks_like_ipv4(norm)) {
        IntelIndicator ind = tmpl;
        ind.kind = "ipv4";
        ind.value = norm;
        out.push_back(std::move(ind));
    }
}

void extract_misp_attribute_array(const JsonValue& attr_arr,
                                  std::vector<IntelIndicator>& out) {
    if (attr_arr.type != JsonValue::Type::Array) {
        return;
    }
    for (const JsonValue& attr : attr_arr.arr_val) {
        if (attr.type != JsonValue::Type::Object) {
            continue;
        }
        const JsonValue* type_v = attr.get("type");
        const JsonValue* val_v = attr.get("value");
        if (!type_v || type_v->type != JsonValue::Type::String ||
            !val_v || val_v->type != JsonValue::Type::String) {
            continue;
        }
        const std::string attr_type = to_lower(trim(type_v->str_val));
        const std::string attr_val = trim(val_v->str_val);
        if (attr_val.empty()) {
            continue;
        }

        IntelIndicator tmpl;
        tmpl.source = "misp";
        if (const JsonValue* id_v = attr.get("id")) {
            tmpl.id = id_v->as_string_or_number();
        }
        if (tmpl.id.empty()) {
            if (const JsonValue* uuid_v = attr.get("uuid")) {
                tmpl.id = uuid_v->as_string();
            }
        }
        tmpl.to_ids = parse_misp_to_ids(attr.get("to_ids"));
        if (const JsonValue* conf_v = attr.get("confidence");
            conf_v && conf_v->type == JsonValue::Type::Number) {
            tmpl.confidence = clamp_confidence(conf_v->num_val);
        } else {
            tmpl.confidence = tmpl.to_ids ? 75 : 25;
        }
        tmpl.valid_from_utc = parse_misp_timestamp(attr.get("timestamp"));

        std::string category;
        if (const JsonValue* cat_v = attr.get("category")) {
            category = trim(cat_v->as_string());
        }
        std::string comment;
        if (const JsonValue* cmt_v = attr.get("comment")) {
            comment = trim(cmt_v->as_string());
        }
        if (!category.empty()) {
            tmpl.labels.push_back(category);
        }
        if (!category.empty() && !comment.empty()) {
            tmpl.description = category + ": " + comment;
        } else if (!comment.empty()) {
            tmpl.description = comment;
        } else {
            tmpl.description = category;
        }

        if (attr_type == "domain" || attr_type == "hostname") {
            const std::string norm = normalize_domain(attr_val);
            if (!norm.empty()) {
                tmpl.kind = "domain";
                tmpl.value = norm;
                out.push_back(std::move(tmpl));
            }
        } else if (attr_type == "ip-src" || attr_type == "ip-dst") {
            emit_misp_ip(attr_val, tmpl, out);
        } else if (attr_type == "domain|ip") {
            const std::size_t sep = attr_val.find('|');
            if (sep != std::string::npos) {
                const std::string dom = normalize_domain(attr_val.substr(0, sep));
                const std::string ip = attr_val.substr(sep + 1);
                if (!dom.empty()) {
                    IntelIndicator dom_ind = tmpl;
                    dom_ind.kind = "domain";
                    dom_ind.value = dom;
                    out.push_back(std::move(dom_ind));
                }
                emit_misp_ip(ip, tmpl, out);
            }
        } else if (attr_type == "url") {
            tmpl.kind = "url";
            tmpl.value = attr_val;
            out.push_back(std::move(tmpl));
        }
    }
}

bool read_file_bounded(const std::string& path, std::string& content_out) {
    content_out.clear();
    if (path.empty()) {
        return false;
    }
    std::ifstream ifs(path, std::ios::binary | std::ios::ate);
    if (!ifs.is_open()) {
        return false;
    }
    const std::streampos end_pos = ifs.tellg();
    if (end_pos < 0) {
        return false;
    }
    const auto file_size = static_cast<std::size_t>(end_pos);
    if (file_size > kMaxFileBytes) {
        return false;
    }
    ifs.seekg(0, std::ios::beg);
    content_out.resize(file_size);
    if (file_size > 0) {
        ifs.read(&content_out[0], static_cast<std::streamsize>(file_size));
        if (!ifs) {
            content_out.clear();
            return false;
        }
    }
    return true;
}

std::string stage_for_indicator(const IntelIndicator& ind) {
    return (ind.to_ids && ind.confidence >= 50) ? "ANOMALY" : "OBSERVATION";
}

} // namespace

TaxiiRequestSpec build_taxii21_objects_request(
    const std::string& api_root,
    const std::string& collection_id,
    const std::string& bearer_token,
    const std::string& added_after_utc) {
    TaxiiRequestSpec spec;

    std::string root = trim(api_root);
    const std::string col = trim(collection_id);
    const std::string tok = trim(bearer_token);
    const std::string after = trim(added_after_utc);

    if (root.empty() || col.empty()) {
        return spec;
    }
    if (has_ctl_chars(root) || has_ctl_chars(col) ||
        has_ctl_chars(tok) || has_ctl_chars(after)) {
        return spec;
    }
    if (!starts_with_icase(root, "https://")) {
        return spec;
    }
    // Require a non-empty host component after "https://".
    const std::string after_scheme = root.substr(8);
    if (after_scheme.empty() || after_scheme.front() == '/' ||
        after_scheme.front() == '?' || after_scheme.front() == '#') {
        return spec;
    }
    while (root.size() > 8 && root.back() == '/') {
        root.pop_back();
    }

    spec.url = root + "/collections/" + percent_encode_component(col) + "/objects/";
    if (!after.empty()) {
        spec.url += "?added_after=" + percent_encode_component(after);
    }

    spec.headers.emplace_back("Accept", "application/taxii+json;version=2.1");
    if (!tok.empty()) {
        spec.headers.emplace_back("Authorization", "Bearer " + tok);
    }
    return spec;
}

std::vector<IntelIndicator> parse_stix21_indicators(const std::string& bundle_json) {
    std::vector<IntelIndicator> out;
    JsonValue root;
    JsonParser parser(bundle_json);
    if (!parser.parse(root) || root.type != JsonValue::Type::Object) {
        return out;
    }

    const JsonValue* objects = root.get("objects");
    if (!objects || objects->type != JsonValue::Type::Array) {
        return out;
    }

    for (const JsonValue& obj : objects->arr_val) {
        if (obj.type != JsonValue::Type::Object) {
            continue;
        }
        const JsonValue* type_v = obj.get("type");
        if (!type_v || type_v->type != JsonValue::Type::String || type_v->str_val != "indicator") {
            continue;
        }
        if (const JsonValue* ptype_v = obj.get("pattern_type");
            ptype_v && ptype_v->type == JsonValue::Type::String) {
            if (to_lower(trim(ptype_v->str_val)) != "stix") {
                continue;
            }
        }
        const JsonValue* pattern_v = obj.get("pattern");
        if (!pattern_v || pattern_v->type != JsonValue::Type::String) {
            continue;
        }

        const auto clauses = extract_stix_pattern_clauses(pattern_v->str_val);
        if (clauses.empty()) {
            continue;
        }

        IntelIndicator tmpl;
        tmpl.source = "stix2.1";
        tmpl.to_ids = true;
        if (const JsonValue* id_v = obj.get("id")) {
            tmpl.id = id_v->as_string();
        }
        if (const JsonValue* conf_v = obj.get("confidence");
            conf_v && conf_v->type == JsonValue::Type::Number) {
            tmpl.confidence = clamp_confidence(conf_v->num_val);
        }
        if (const JsonValue* vf_v = obj.get("valid_from")) {
            tmpl.valid_from_utc = trim(vf_v->as_string());
        }
        if (const JsonValue* vu_v = obj.get("valid_until")) {
            tmpl.valid_until_utc = trim(vu_v->as_string());
        }
        if (const JsonValue* desc_v = obj.get("description")) {
            tmpl.description = desc_v->as_string();
        }
        if (const JsonValue* labels_v = obj.get("labels");
            labels_v && labels_v->type == JsonValue::Type::Array) {
            for (const JsonValue& lbl : labels_v->arr_val) {
                if (lbl.type == JsonValue::Type::String && !lbl.str_val.empty()) {
                    tmpl.labels.push_back(lbl.str_val);
                }
            }
        }

        for (const PatternClause& clause : clauses) {
            IntelIndicator ind = tmpl;
            ind.kind = clause.kind;
            ind.value = clause.value;
            out.push_back(std::move(ind));
        }
    }
    return out;
}

std::vector<IntelIndicator> parse_misp_attributes(const std::string& misp_event_json) {
    std::vector<IntelIndicator> out;
    JsonValue root;
    JsonParser parser(misp_event_json);
    if (!parser.parse(root) || root.type != JsonValue::Type::Object) {
        return out;
    }

    if (const JsonValue* event_v = root.get("Event");
        event_v && event_v->type == JsonValue::Type::Object) {
        if (const JsonValue* attrs = event_v->get("Attribute")) {
            extract_misp_attribute_array(*attrs, out);
        }
    }

    if (const JsonValue* resp_v = root.get("response"); resp_v != nullptr) {
        if (resp_v->type == JsonValue::Type::Object) {
            if (const JsonValue* attrs = resp_v->get("Attribute")) {
                extract_misp_attribute_array(*attrs, out);
            }
            if (const JsonValue* event_v = resp_v->get("Event");
                event_v && event_v->type == JsonValue::Type::Object) {
                if (const JsonValue* attrs = event_v->get("Attribute")) {
                    extract_misp_attribute_array(*attrs, out);
                }
            }
        }
    }
    return out;
}

std::vector<IntelIndicator> load_stix_file(const std::string& path, bool* file_ok) {
    std::string content;
    const bool ok = read_file_bounded(path, content);
    if (file_ok) {
        *file_ok = ok;
    }
    if (!ok) {
        return {};
    }
    return parse_stix21_indicators(content);
}

std::vector<IntelIndicator> load_misp_file(const std::string& path, bool* file_ok) {
    std::string content;
    const bool ok = read_file_bounded(path, content);
    if (file_ok) {
        *file_ok = ok;
    }
    if (!ok) {
        return {};
    }
    return parse_misp_attributes(content);
}

std::vector<IntelIndicator> sync_taxii21_collection(
    const std::string& api_root,
    const std::string& collection_id,
    const HttpGetFn& http_get,
    const std::string& bearer_token,
    const std::string& added_after_utc) {
    if (!http_get) {
        return {};
    }
    const TaxiiRequestSpec req = build_taxii21_objects_request(
        api_root, collection_id, bearer_token, added_after_utc);
    if (req.url.empty()) {
        return {};
    }
    const auto resp = http_get(req);
    if (!resp.first || resp.second.empty()) {
        return {};
    }
    return parse_stix21_indicators(resp.second);
}

std::vector<IntelMatch> correlate_intel_indicators(
    const std::vector<std::string>& observed_domains,
    const std::vector<std::string>& observed_ips,
    const std::vector<IntelIndicator>& indicators,
    const std::string& now_utc) {
    std::vector<IntelMatch> matches;

    int64_t now_epoch = 0;
    const bool has_now = !trim(now_utc).empty() && parse_iso8601_utc_epoch(now_utc, now_epoch);

    std::vector<std::string> norm_domains;
    norm_domains.reserve(observed_domains.size());
    for (const std::string& d : observed_domains) {
        const std::string nd = normalize_domain(d);
        if (!nd.empty()) {
            norm_domains.push_back(nd);
        }
    }

    std::vector<std::string> norm_ips;
    norm_ips.reserve(observed_ips.size());
    for (const std::string& ip : observed_ips) {
        const std::string nip = normalize_ip(ip);
        if (!nip.empty()) {
            norm_ips.push_back(nip);
        }
    }

    for (const IntelIndicator& ind : indicators) {
        if (has_now) {
            if (!trim(ind.valid_from_utc).empty()) {
                int64_t vf_epoch = 0;
                if (parse_iso8601_utc_epoch(ind.valid_from_utc, vf_epoch) && now_epoch < vf_epoch) {
                    continue;
                }
            }
            if (!trim(ind.valid_until_utc).empty()) {
                int64_t vu_epoch = 0;
                if (parse_iso8601_utc_epoch(ind.valid_until_utc, vu_epoch) && now_epoch >= vu_epoch) {
                    continue;
                }
            }
        }

        const std::string stage = stage_for_indicator(ind);

        if (ind.kind == "domain") {
            const std::string ind_dom = normalize_domain(ind.value);
            if (ind_dom.empty()) {
                continue;
            }
            for (const std::string& obs : norm_domains) {
                if (obs == ind_dom) {
                    matches.push_back({obs, "exact", stage, ind});
                } else if (obs.size() > ind_dom.size() + 1 &&
                           obs.compare(obs.size() - ind_dom.size(), ind_dom.size(), ind_dom) == 0 &&
                           obs[obs.size() - ind_dom.size() - 1] == '.') {
                    matches.push_back({obs, "parent_zone", stage, ind});
                }
            }
        } else if (ind.kind == "ipv4" || ind.kind == "ipv6") {
            const std::string ind_ip = normalize_ip(ind.value);
            if (ind_ip.empty()) {
                continue;
            }
            for (const std::string& obs : norm_ips) {
                if (obs == ind_ip) {
                    matches.push_back({obs, "ip_exact", stage, ind});
                }
            }
        }
    }

    return matches;
}

} // namespace whitedns::core
