#include "whitedns/core/PassiveIngest.h"
#include "whitedns/core/SiemExport.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <limits>
#include <sstream>
#include <unordered_set>

namespace whitedns::core {
namespace {

constexpr int kMaxJsonDepth = 64;
constexpr uint64_t kMaxPassiveFileBytes = 64ULL * 1024ULL * 1024ULL; // 64 MiB
constexpr size_t kMaxPassiveLineBytes = 1024ULL * 1024ULL;           // 1 MiB

bool read_line_capped(std::istream& in, std::string& out, size_t max_bytes, bool& too_long) {
    out.clear();
    too_long = false;
    int ch = in.get();
    if (ch == std::char_traits<char>::eof()) return false;
    while (ch != std::char_traits<char>::eof() && ch != '\n') {
        if (out.size() < max_bytes) {
            out.push_back(static_cast<char>(ch));
        } else {
            too_long = true;
        }
        ch = in.get();
    }
    return true;
}

std::string strip_trailing_cr(std::string line) {
    while (!line.empty() && line.back() == '\r') {
        line.pop_back();
    }
    return line;
}

std::string trim(const std::string& s) {
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) {
        ++start;
    }
    size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) {
        --end;
    }
    return s.substr(start, end - start);
}

std::string to_lower_ascii(std::string s) {
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') {
            c = static_cast<char>(c - 'A' + 'a');
        }
    }
    return s;
}

std::string to_upper_ascii(std::string s) {
    for (char& c : s) {
        if (c >= 'a' && c <= 'z') {
            c = static_cast<char>(c - 'a' + 'A');
        }
    }
    return s;
}

std::string normalize_domain(const std::string& raw) {
    std::string d = to_lower_ascii(trim(raw));
    while (!d.empty() && d.back() == '.') {
        d.pop_back();
    }
    return d;
}

bool is_non_ip_rr(const std::string& qtype_name) {
    const std::string qt = to_lower_ascii(trim(qtype_name));
    return qt == "txt" || qt == "null" || qt == "cname" || qt == "mx" || qt == "srv";
}

bool is_data_payload_rr(const std::string& qtype_name) {
    const std::string qt = to_lower_ascii(trim(qtype_name));
    return qt == "txt" || qt == "null";
}

size_t compute_payload_bytes(const PassiveDnsEvent& ev) {
    if (!is_data_payload_rr(ev.qtype_name) || ev.answers.empty()) {
        return 0;
    }
    size_t total = 0;
    for (const auto& ans : ev.answers) {
        total += ans.size();
    }
    return total;
}

uint16_t rcode_from_name(const std::string& name) {
    const std::string up = to_upper_ascii(trim(name));
    if (up == "NOERROR") return 0;
    if (up == "FORMERR") return 1;
    if (up == "SERVFAIL") return 2;
    if (up == "NXDOMAIN") return 3;
    if (up == "NOTIMP") return 4;
    if (up == "REFUSED") return 5;
    if (up == "YXDOMAIN") return 6;
    if (up == "YXRRSET") return 7;
    if (up == "NXRRSET") return 8;
    if (up == "NOTAUTH") return 9;
    if (up == "NOTZONE") return 10;
    if (up == "BADVERS" || up == "BADSIG") return 16;
    return 0;
}

bool is_known_rcode_name(const std::string& name) {
    const std::string up = to_upper_ascii(trim(name));
    return up == "NOERROR" || up == "FORMERR" || up == "SERVFAIL" ||
           up == "NXDOMAIN" || up == "NOTIMP" || up == "REFUSED" ||
           up == "YXDOMAIN" || up == "YXRRSET" || up == "NXRRSET" ||
           up == "NOTAUTH" || up == "NOTZONE" || up == "BADVERS" || up == "BADSIG";
}

std::string qtype_name_from_number(int qtype) {
    switch (qtype) {
        case 1: return "A";
        case 2: return "NS";
        case 5: return "CNAME";
        case 6: return "SOA";
        case 10: return "NULL";
        case 12: return "PTR";
        case 15: return "MX";
        case 16: return "TXT";
        case 28: return "AAAA";
        case 33: return "SRV";
        case 43: return "DS";
        case 46: return "RRSIG";
        case 48: return "DNSKEY";
        case 64: return "SVCB";
        case 65: return "HTTPS";
        case 255: return "ANY";
        default:
            if (qtype >= 0) return "TYPE" + std::to_string(qtype);
            return "";
    }
}

bool parse_strict_double(const std::string& s, double& out) {
    const std::string t = trim(s);
    if (t.empty()) return false;
    char* endp = nullptr;
    const double val = std::strtod(t.c_str(), &endp);
    if (endp == t.c_str() || *endp != '\0' || !std::isfinite(val)) {
        return false;
    }
    out = val;
    return true;
}

bool parse_strict_uint64(const std::string& s, uint64_t& out) {
    const std::string t = trim(s);
    if (t.empty()) return false;
    uint64_t val = 0;
    for (unsigned char c : t) {
        if (c < '0' || c > '9') return false;
        const uint64_t digit = static_cast<uint64_t>(c - '0');
        if (val > ((std::numeric_limits<uint64_t>::max)() - digit) / 10ULL) {
            return false;
        }
        val = val * 10ULL + digit;
    }
    out = val;
    return true;
}

bool parse_bool_token(const std::string& s, bool& out) {
    const std::string lo = to_lower_ascii(trim(s));
    if (lo == "t" || lo == "true" || lo == "1") {
        out = true;
        return true;
    }
    if (lo == "f" || lo == "false" || lo == "0") {
        out = false;
        return true;
    }
    return false;
}

int hex_digit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

std::string decode_zeek_escapes(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '\\' && i + 3 < s.size() && s[i + 1] == 'x') {
            const int hi = hex_digit(s[i + 2]);
            const int lo = hex_digit(s[i + 3]);
            if (hi >= 0 && lo >= 0) {
                out.push_back(static_cast<char>((hi << 4) | lo));
                i += 3;
                continue;
            }
        }
        out.push_back(s[i]);
    }
    return out;
}

std::vector<std::string> split_by_delim(const std::string& s, const std::string& delim) {
    std::vector<std::string> parts;
    if (delim.empty()) {
        parts.push_back(s);
        return parts;
    }
    size_t pos = 0;
    while (pos <= s.size()) {
        const size_t found = s.find(delim, pos);
        if (found == std::string::npos) {
            parts.push_back(s.substr(pos));
            break;
        }
        parts.push_back(s.substr(pos, found - pos));
        pos = found + delim.size();
    }
    return parts;
}

bool is_zeek_null(const std::string& field, const ZeekTsvSchema& schema) {
    return field.empty() || field == schema.unset_field || field == schema.empty_field ||
           field == "-" || field == "(empty)";
}

uint32_t clamp_ttl_from_double(double v) {
    if (!std::isfinite(v) || v <= 0.0) return 0;
    const double max_u32 = static_cast<double>((std::numeric_limits<uint32_t>::max)());
    if (v >= max_u32) return (std::numeric_limits<uint32_t>::max)();
    return static_cast<uint32_t>(std::floor(v));
}

bool parse_ipv4_octets(const std::string& s, std::array<unsigned int, 4>& octets) {
    const std::string t = trim(s);
    if (t.empty()) return false;
    size_t pos = 0;
    for (size_t i = 0; i < 4; ++i) {
        if (pos >= t.size()) return false;
        size_t end = (i < 3) ? t.find('.', pos) : t.size();
        if (end == std::string::npos) return false;
        const size_t len = end - pos;
        if (len == 0 || len > 3) return false;
        if (len > 1 && t[pos] == '0') return false;
        unsigned int v = 0;
        for (size_t j = pos; j < end; ++j) {
            const char c = t[j];
            if (c < '0' || c > '9') return false;
            v = v * 10U + static_cast<unsigned int>(c - '0');
        }
        if (v > 255U) return false;
        octets[i] = v;
        pos = end + 1;
    }
    return pos == t.size() + 1;
}

bool is_ipv6_literal(const std::string& s) {
    const std::string t = trim(s);
    if (t.size() < 2 || t.find(':') == std::string::npos) return false;
    bool has_colon = false;
    for (char c : t) {
        if (c == ':') {
            has_colon = true;
        } else if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
                   (c >= 'A' && c <= 'F') || c == '.') {
            continue;
        } else {
            return false;
        }
    }
    return has_colon;
}

std::string subnet24_from_octets(const std::array<unsigned int, 4>& o) {
    return std::to_string(o[0]) + "." + std::to_string(o[1]) + "." +
           std::to_string(o[2]) + ".0/24";
}

// ---------------------------------------------------------------------------
// Howard Hinnant civil-from/to-days ISO-8601 UTC/offset parser
// ---------------------------------------------------------------------------

int64_t days_from_civil(int64_t y, unsigned int m, unsigned int d) {
    y -= (m <= 2) ? 1 : 0;
    const int64_t era = (y >= 0 ? y : y - 399) / 400;
    const unsigned int yoe = static_cast<unsigned int>(y - era * 400);
    const unsigned int doy = (153U * (m + (m > 2 ? -3 : 9)) + 2U) / 5U + d - 1U;
    const unsigned int doe = yoe * 365U + yoe / 4U - yoe / 100U + doy;
    return era * 146097LL + static_cast<int64_t>(doe) - 719468LL;
}

bool parse_fixed_digits(const std::string& s, size_t pos, size_t count, unsigned int& out) {
    if (pos + count > s.size()) return false;
    unsigned int val = 0;
    for (size_t i = 0; i < count; ++i) {
        const char c = s[pos + i];
        if (c < '0' || c > '9') return false;
        val = val * 10U + static_cast<unsigned int>(c - '0');
    }
    out = val;
    return true;
}

bool is_leap_year(unsigned int y) {
    return (y % 4U == 0U && y % 100U != 0U) || (y % 400U == 0U);
}

bool parse_iso8601_epoch(const std::string& raw, double& out_sec) {
    const std::string s = trim(raw);
    if (s.size() < 19) return false;
    unsigned int year = 0, month = 0, day = 0, hour = 0, minute = 0, second = 0;
    if (!parse_fixed_digits(s, 0, 4, year)) return false;
    if (s[4] != '-') return false;
    if (!parse_fixed_digits(s, 5, 2, month)) return false;
    if (s[7] != '-') return false;
    if (!parse_fixed_digits(s, 8, 2, day)) return false;
    if (s[10] != 'T' && s[10] != 't' && s[10] != ' ') return false;
    if (!parse_fixed_digits(s, 11, 2, hour)) return false;
    if (s[13] != ':') return false;
    if (!parse_fixed_digits(s, 14, 2, minute)) return false;
    if (s[16] != ':') return false;
    if (!parse_fixed_digits(s, 17, 2, second)) return false;

    if (month < 1 || month > 12) return false;
    static const std::array<unsigned int, 12> kDays = {
        31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31
    };
    unsigned int max_day = kDays[month - 1];
    if (month == 2 && is_leap_year(year)) max_day = 29;
    if (day < 1 || day > max_day) return false;
    if (hour > 23 || minute > 59 || second > 60) return false;

    size_t pos = 19;
    double frac = 0.0;
    if (pos < s.size() && s[pos] == '.') {
        ++pos;
        double scale = 0.1;
        size_t frac_digits = 0;
        while (pos < s.size() && s[pos] >= '0' && s[pos] <= '9') {
            frac += static_cast<double>(s[pos] - '0') * scale;
            scale *= 0.1;
            ++pos;
            ++frac_digits;
        }
        if (frac_digits == 0) return false;
    }

    int64_t tz_offset_sec = 0;
    if (pos < s.size()) {
        if (s[pos] == 'Z' || s[pos] == 'z') {
            ++pos;
        } else if (s[pos] == '+' || s[pos] == '-') {
            const int64_t sign = (s[pos] == '+') ? 1 : -1;
            ++pos;
            unsigned int off_h = 0, off_m = 0;
            if (!parse_fixed_digits(s, pos, 2, off_h)) return false;
            pos += 2;
            if (pos < s.size() && s[pos] == ':') {
                ++pos;
            }
            if (pos < s.size()) {
                if (!parse_fixed_digits(s, pos, 2, off_m)) return false;
                pos += 2;
            }
            if (off_h > 23 || off_m > 59) return false;
            tz_offset_sec = sign * (static_cast<int64_t>(off_h) * 3600 +
                                    static_cast<int64_t>(off_m) * 60);
        } else {
            return false;
        }
    }
    if (pos != s.size()) return false;

    const int64_t days = days_from_civil(static_cast<int64_t>(year), month, day);
    const int64_t whole_sec = days * 86400LL +
                              static_cast<int64_t>(hour) * 3600LL +
                              static_cast<int64_t>(minute) * 60LL +
                              static_cast<int64_t>(second) - tz_offset_sec;
    out_sec = static_cast<double>(whole_sec) + frac;
    return true;
}

// ---------------------------------------------------------------------------
// Pure C++17 JSON DOM parser (safe on escaped quotes, \uXXXX, deep nesting)
// ---------------------------------------------------------------------------

struct JsonValue {
    enum class Type { Null, Bool, Number, String, Array, Object };

    Type type = Type::Null;
    bool bool_val = false;
    double num_val = 0.0;
    std::string str_val;
    std::vector<JsonValue> arr_val;
    std::unordered_map<std::string, JsonValue> obj_val;

    const JsonValue* get(const std::string& key) const {
        if (type != Type::Object) return nullptr;
        const auto it = obj_val.find(key);
        return (it == obj_val.end()) ? nullptr : &it->second;
    }

    bool as_string(std::string& out) const {
        if (type != Type::String) return false;
        out = str_val;
        return true;
    }

    bool as_double(double& out) const {
        if (type == Type::Number) {
            out = num_val;
            return std::isfinite(out);
        }
        if (type == Type::String) {
            return parse_strict_double(str_val, out);
        }
        return false;
    }

    bool as_bool(bool& out) const {
        if (type == Type::Bool) {
            out = bool_val;
            return true;
        }
        if (type == Type::String) {
            return parse_bool_token(str_val, out);
        }
        return false;
    }
};

void append_utf8(std::string& out, uint32_t cp) {
    if (cp <= 0x7FU) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FFU) {
        out.push_back(static_cast<char>(0xC0U | (cp >> 6)));
        out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    } else if (cp <= 0xFFFFU) {
        out.push_back(static_cast<char>(0xE0U | (cp >> 12)));
        out.push_back(static_cast<char>(0x80U | ((cp >> 6) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    } else if (cp <= 0x10FFFFU) {
        out.push_back(static_cast<char>(0xF0U | (cp >> 18)));
        out.push_back(static_cast<char>(0x80U | ((cp >> 12) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | ((cp >> 6) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    }
}

class JsonParser {
public:
    explicit JsonParser(const std::string& input) : s_(input) {}

    bool parse(JsonValue& out) {
        skip_ws();
        if (!parse_value(out, 0)) return false;
        skip_ws();
        return pos_ == s_.size();
    }

private:
    const std::string& s_;
    size_t pos_ = 0;

    void skip_ws() {
        while (pos_ < s_.size() &&
               (s_[pos_] == ' ' || s_[pos_] == '\t' || s_[pos_] == '\r' || s_[pos_] == '\n')) {
            ++pos_;
        }
    }

    bool parse_hex4(uint32_t& out) {
        if (pos_ + 4 > s_.size()) return false;
        uint32_t v = 0;
        for (size_t i = 0; i < 4; ++i) {
            const int d = hex_digit(s_[pos_ + i]);
            if (d < 0) return false;
            v = (v << 4) | static_cast<uint32_t>(d);
        }
        pos_ += 4;
        out = v;
        return true;
    }

    bool parse_string(std::string& out) {
        if (pos_ >= s_.size() || s_[pos_] != '"') return false;
        ++pos_;
        out.clear();
        while (pos_ < s_.size()) {
            const char c = s_[pos_++];
            if (c == '"') {
                return true;
            }
            if (static_cast<unsigned char>(c) < 0x20U) {
                return false;
            }
            if (c == '\\') {
                if (pos_ >= s_.size()) return false;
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
                        if (!parse_hex4(cp)) return false;
                        if (cp >= 0xD800U && cp <= 0xDBFFU) {
                            if (pos_ + 2 > s_.size() || s_[pos_] != '\\' || s_[pos_ + 1] != 'u') {
                                return false;
                            }
                            pos_ += 2;
                            uint32_t low = 0;
                            if (!parse_hex4(low) || low < 0xDC00U || low > 0xDFFFU) {
                                return false;
                            }
                            cp = 0x10000U + (((cp - 0xD800U) << 10) | (low - 0xDC00U));
                        } else if (cp >= 0xDC00U && cp <= 0xDFFFU) {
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

    bool parse_number(double& out) {
        const size_t start = pos_;
        if (pos_ < s_.size() && s_[pos_] == '-') ++pos_;
        if (pos_ >= s_.size()) return false;
        if (s_[pos_] == '0') {
            ++pos_;
        } else if (s_[pos_] >= '1' && s_[pos_] <= '9') {
            while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') ++pos_;
        } else {
            return false;
        }
        if (pos_ < s_.size() && s_[pos_] == '.') {
            ++pos_;
            if (pos_ >= s_.size() || s_[pos_] < '0' || s_[pos_] > '9') return false;
            while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') ++pos_;
        }
        if (pos_ < s_.size() && (s_[pos_] == 'e' || s_[pos_] == 'E')) {
            ++pos_;
            if (pos_ < s_.size() && (s_[pos_] == '+' || s_[pos_] == '-')) ++pos_;
            if (pos_ >= s_.size() || s_[pos_] < '0' || s_[pos_] > '9') return false;
            while (pos_ < s_.size() && s_[pos_] >= '0' && s_[pos_] <= '9') ++pos_;
        }
        const std::string token = s_.substr(start, pos_ - start);
        return parse_strict_double(token, out);
    }

    bool parse_array(JsonValue& out, int depth) {
        out.type = JsonValue::Type::Array;
        out.arr_val.clear();
        ++pos_; // skip '['
        skip_ws();
        if (pos_ < s_.size() && s_[pos_] == ']') {
            ++pos_;
            return true;
        }
        while (pos_ < s_.size()) {
            JsonValue elem;
            if (!parse_value(elem, depth + 1)) return false;
            out.arr_val.push_back(std::move(elem));
            skip_ws();
            if (pos_ >= s_.size()) return false;
            if (s_[pos_] == ']') {
                ++pos_;
                return true;
            }
            if (s_[pos_] != ',') return false;
            ++pos_;
            skip_ws();
        }
        return false;
    }

    bool parse_object(JsonValue& out, int depth) {
        out.type = JsonValue::Type::Object;
        out.obj_val.clear();
        ++pos_; // skip '{'
        skip_ws();
        if (pos_ < s_.size() && s_[pos_] == '}') {
            ++pos_;
            return true;
        }
        while (pos_ < s_.size()) {
            std::string key;
            if (!parse_string(key)) return false;
            skip_ws();
            if (pos_ >= s_.size() || s_[pos_] != ':') return false;
            ++pos_;
            skip_ws();
            JsonValue val;
            if (!parse_value(val, depth + 1)) return false;
            out.obj_val[std::move(key)] = std::move(val);
            skip_ws();
            if (pos_ >= s_.size()) return false;
            if (s_[pos_] == '}') {
                ++pos_;
                return true;
            }
            if (s_[pos_] != ',') return false;
            ++pos_;
            skip_ws();
        }
        return false;
    }

    bool parse_value(JsonValue& out, int depth) {
        if (depth > kMaxJsonDepth || pos_ >= s_.size()) return false;
        const char c = s_[pos_];
        if (c == '"') {
            out.type = JsonValue::Type::String;
            return parse_string(out.str_val);
        }
        if (c == '{') {
            return parse_object(out, depth);
        }
        if (c == '[') {
            return parse_array(out, depth);
        }
        if (c == 't') {
            if (s_.compare(pos_, 4, "true") == 0) {
                pos_ += 4;
                out.type = JsonValue::Type::Bool;
                out.bool_val = true;
                return true;
            }
            return false;
        }
        if (c == 'f') {
            if (s_.compare(pos_, 5, "false") == 0) {
                pos_ += 5;
                out.type = JsonValue::Type::Bool;
                out.bool_val = false;
                return true;
            }
            return false;
        }
        if (c == 'n') {
            if (s_.compare(pos_, 4, "null") == 0) {
                pos_ += 4;
                out.type = JsonValue::Type::Null;
                return true;
            }
            return false;
        }
        if (c == '-' || (c >= '0' && c <= '9')) {
            out.type = JsonValue::Type::Number;
            return parse_number(out.num_val);
        }
        return false;
    }
};

bool parse_json_object(const std::string& line, JsonValue& root) {
    const std::string trimmed = trim(line);
    if (trimmed.empty() || trimmed.front() != '{') return false;
    JsonParser parser(trimmed);
    if (!parser.parse(root)) return false;
    return root.type == JsonValue::Type::Object;
}

std::string json_escape(const std::string& value) {
    std::ostringstream out;
    static const char kHex[] = "0123456789abcdef";
    for (unsigned char c : value) {
        switch (c) {
            case '\\': out << "\\\\"; break;
            case '"':  out << "\\\""; break;
            case '\b': out << "\\b";  break;
            case '\f': out << "\\f";  break;
            case '\n': out << "\\n";  break;
            case '\r': out << "\\r";  break;
            case '\t': out << "\\t";  break;
            default:
                if (c < 0x20U) {
                    out << "\\u00" << kHex[(c >> 4) & 0x0f] << kHex[c & 0x0f];
                } else {
                    out << static_cast<char>(c);
                }
                break;
        }
    }
    return out.str();
}

std::string format_json_double(double v) {
    if (!std::isfinite(v)) return "0";
    std::ostringstream out;
    out << std::fixed << std::setprecision(6) << v;
    std::string s = out.str();
    while (s.size() > 1 && s.find('.') != std::string::npos && s.back() == '0') {
        s.pop_back();
    }
    if (!s.empty() && s.back() == '.') s.pop_back();
    return s;
}

const char* passive_format_name(PassiveFormat fmt) {
    switch (fmt) {
        case PassiveFormat::ZeekTsv: return "zeek_tsv";
        case PassiveFormat::ZeekJson: return "zeek_json";
        case PassiveFormat::SuricataEve: return "suricata_eve";
        case PassiveFormat::Unknown: return "unknown";
    }
    return "unknown";
}

std::string build_summary_json(const PassiveIngestSummary& s) {
    std::ostringstream oss;
    oss << "{"
        << "\"lines_read\":" << s.lines_read << ","
        << "\"events_parsed\":" << s.events_parsed << ","
        << "\"skipped\":" << s.skipped << ","
        << "\"zeek_tsv_count\":" << s.zeek_tsv_count << ","
        << "\"zeek_json_count\":" << s.zeek_json_count << ","
        << "\"suricata_eve_count\":" << s.suricata_eve_count << ","
        << "\"unique_clients\":" << s.unique_clients << ","
        << "\"unique_queries\":" << s.unique_queries << ","
        << "\"nxdomain_ratio\":" << format_json_double(s.nxdomain_ratio) << ","
        << "\"non_ip_rr_ratio\":" << format_json_double(s.non_ip_rr_ratio) << ","
        << "\"tunnel_report\":{"
        << "\"total_queries\":" << s.tunnel_report.total_queries << ","
        << "\"unique_queries\":" << s.tunnel_report.unique_queries << ","
        << "\"unique_q_ratio\":" << format_json_double(s.tunnel_report.unique_q_ratio) << ","
        << "\"non_ip_rr_ratio\":" << format_json_double(s.tunnel_report.non_ip_rr_ratio) << ","
        << "\"nxdomain_ratio\":" << format_json_double(s.tunnel_report.nxdomain_ratio) << ","
        << "\"info_bytes_per_sec\":" << format_json_double(s.tunnel_report.info_bytes_per_sec) << ","
        << "\"mean_zipf_kl\":" << format_json_double(s.tunnel_report.mean_zipf_kl) << ","
        << "\"max_label_len\":" << s.tunnel_report.max_label_len << ","
        << "\"window_sec\":" << format_json_double(s.tunnel_report.window_sec) << ","
        << "\"stage\":\"" << json_escape(s.tunnel_report.stage) << "\","
        << "\"passive_telemetry\":" << (s.tunnel_report.passive_telemetry ? "true" : "false") << ","
        << "\"tunnel_anomaly\":" << (s.tunnel_report.tunnel_anomaly ? "true" : "false") << ","
        << "\"reason\":\"" << json_escape(s.tunnel_report.reason) << "\""
        << "}"
        << "}";
    return oss.str();
}

void update_graph_from_event(const PassiveDnsEvent& ev,
                             DnsKnowledgeGraph& graph,
                             const std::vector<std::string>& sinkholes) {
    const std::string norm_qname = normalize_domain(ev.qname);
    if (norm_qname.empty()) return;

    int64_t ts_int = 0;
    if (std::isfinite(ev.ts_sec) && ev.ts_sec > 0.0) {
        ts_int = static_cast<int64_t>(std::floor(ev.ts_sec));
    }

    const std::string edge_src = std::string("passive_ingest:") + passive_format_name(ev.format);
    const uint32_t domain_id = graph.upsert_node(KgNodeType::Domain, norm_qname, 0.0, ts_int, false);

    // Attach Resolver observation edge (prefer server_ip; fall back to client_ip).
    const std::string resolver_key = !ev.server_ip.empty() ? trim(ev.server_ip) : trim(ev.client_ip);
    if (!resolver_key.empty()) {
        const uint32_t res_id = graph.upsert_node(KgNodeType::Resolver, resolver_key, 0.0, ts_int, false);
        graph.add_edge(domain_id, res_id, KgEdgeType::ObservedBy, 1.0, 1.0, ts_int, edge_src);
    }

    const std::string qtype_up = to_upper_ascii(trim(ev.qtype_name));
    for (const auto& raw_ans : ev.answers) {
        const std::string ans = trim(raw_ans);
        if (ans.empty()) continue;

        std::array<unsigned int, 4> octets{};
        if (parse_ipv4_octets(ans, octets)) {
            const bool sinkhole = is_authorized_sinkhole(ans, sinkholes);
            const uint32_t ip_id = graph.upsert_node(KgNodeType::IPv4, ans, 0.0, ts_int, sinkhole);
            const std::string src = sinkhole ? (edge_src + ":sinkhole") : edge_src;
            graph.add_edge(domain_id, ip_id, KgEdgeType::ResolvesTo, 1.0, 1.0, ts_int, src);

            const std::string subnet = subnet24_from_octets(octets);
            const uint32_t sub_id = graph.upsert_node(KgNodeType::Subnet24, subnet, 0.0, ts_int, sinkhole);
            graph.add_edge(ip_id, sub_id, KgEdgeType::InSubnet, 1.0, 1.0, ts_int, src);
        } else if (is_ipv6_literal(ans)) {
            const bool sinkhole = is_authorized_sinkhole(ans, sinkholes);
            const uint32_t ip6_id = graph.upsert_node(KgNodeType::IPv6, to_lower_ascii(ans), 0.0, ts_int, sinkhole);
            const std::string src = sinkhole ? (edge_src + ":sinkhole") : edge_src;
            graph.add_edge(domain_id, ip6_id, KgEdgeType::ResolvesTo, 1.0, 1.0, ts_int, src);
        } else if (qtype_up == "CNAME") {
            const std::string target = normalize_domain(ans);
            if (!target.empty()) {
                const uint32_t cname_id = graph.upsert_node(KgNodeType::CnameTarget, target, 0.0, ts_int, false);
                graph.add_edge(domain_id, cname_id, KgEdgeType::AliasesTo, 1.0, 1.0, ts_int, edge_src);
            }
        } else if (qtype_up == "NS") {
            const std::string target = normalize_domain(ans);
            if (!target.empty()) {
                const uint32_t ns_id = graph.upsert_node(KgNodeType::Nameserver, target, 0.0, ts_int, false);
                graph.add_edge(domain_id, ns_id, KgEdgeType::DelegatesTo, 1.0, 1.0, ts_int, edge_src);
            }
        } else if (qtype_up == "MX") {
            const std::string target = normalize_domain(ans);
            if (!target.empty()) {
                const uint32_t mx_id = graph.upsert_node(KgNodeType::MailExchange, target, 0.0, ts_int, false);
                graph.add_edge(domain_id, mx_id, KgEdgeType::UsesMx, 1.0, 1.0, ts_int, edge_src);
            }
        }
    }
}

} // namespace

// ---------------------------------------------------------------------------
// Zeek TSV header & line parsing
// ---------------------------------------------------------------------------

bool parse_zeek_tsv_header(const std::string& raw_line, ZeekTsvSchema& schema) {
    const std::string line = strip_trailing_cr(raw_line);
    if (line.empty() || line[0] != '#') {
        return false;
    }

    if (line.compare(0, 11, "#separator ") == 0) {
        const std::string sep_spec = line.substr(11);
        if (sep_spec.empty()) return false;
        const std::string decoded = decode_zeek_escapes(sep_spec);
        if (decoded.empty()) return false;
        schema.separator = decoded;
        return true;
    }

    const std::string& sep = schema.separator.empty() ? std::string("\t") : schema.separator;

    auto match_directive = [&](const std::string& directive, std::string& rest) -> bool {
        const size_t dlen = directive.size();
        if (line.compare(0, dlen, directive) != 0) return false;
        if (line.compare(dlen, sep.size(), sep) == 0) {
            rest = line.substr(dlen + sep.size());
            return true;
        }
        if (dlen < line.size() && line[dlen] == ' ') {
            rest = line.substr(dlen + 1);
            return true;
        }
        return false;
    };

    std::string rest;
    if (match_directive("#set_separator", rest)) {
        if (rest.empty()) return false;
        schema.set_separator = decode_zeek_escapes(rest);
        return true;
    }
    if (match_directive("#empty_field", rest)) {
        if (rest.empty()) return false;
        schema.empty_field = rest;
        return true;
    }
    if (match_directive("#unset_field", rest)) {
        if (rest.empty()) return false;
        schema.unset_field = rest;
        return true;
    }
    if (match_directive("#fields", rest)) {
        const auto cols = split_by_delim(rest, sep);
        if (cols.empty()) return false;
        std::unordered_map<std::string, size_t> parsed;
        for (size_t i = 0; i < cols.size(); ++i) {
            const std::string name = trim(cols[i]);
            if (!name.empty()) {
                parsed[name] = i;
            }
        }
        if (parsed.empty()) return false;
        schema.fields = std::move(parsed);
        return true;
    }
    if (match_directive("#types", rest) || match_directive("#path", rest) ||
        match_directive("#open", rest) || match_directive("#close", rest)) {
        return true;
    }
    return false;
}

bool parse_zeek_tsv_line(const std::string& raw_line,
                         const ZeekTsvSchema& schema,
                         PassiveDnsEvent& out) {
    const std::string line = strip_trailing_cr(raw_line);
    if (line.empty() || line[0] == '#' || !schema.has_fields()) {
        return false;
    }

    const std::string& sep = schema.separator.empty() ? std::string("\t") : schema.separator;
    const auto cols = split_by_delim(line, sep);
    if (cols.empty()) return false;

    auto field_at = [&](const std::string& name, std::string& val) -> bool {
        const auto it = schema.fields.find(name);
        if (it == schema.fields.end() || it->second >= cols.size()) {
            return false;
        }
        if (is_zeek_null(cols[it->second], schema)) {
            return false;
        }
        val = cols[it->second];
        return true;
    };

    std::string qname;
    if (!field_at("query", qname)) {
        return false;
    }

    PassiveDnsEvent ev;
    ev.format = PassiveFormat::ZeekTsv;
    ev.qname = trim(qname);

    std::string val;
    if (field_at("ts", val)) {
        double ts = 0.0;
        if (!parse_strict_double(val, ts)) {
            parse_iso8601_epoch(val, ts);
        }
        ev.ts_sec = ts;
    }
    if (field_at("id.orig_h", val)) {
        ev.client_ip = trim(val);
    }
    if (field_at("id.resp_h", val)) {
        ev.server_ip = trim(val);
    }
    if (field_at("proto", val)) {
        ev.proto = to_upper_ascii(trim(val));
    }
    if (field_at("qtype_name", val)) {
        ev.qtype_name = to_upper_ascii(trim(val));
    } else if (field_at("qtype", val)) {
        uint64_t qt = 0;
        if (parse_strict_uint64(val, qt)) {
            ev.qtype_name = qtype_name_from_number(static_cast<int>(qt));
        }
    }

    bool has_rcode = false;
    if (field_at("rcode", val)) {
        uint64_t rc = 0;
        if (parse_strict_uint64(val, rc) && rc <= 65535ULL) {
            ev.rcode = static_cast<uint16_t>(rc);
            has_rcode = true;
        }
    }
    if (!has_rcode && field_at("rcode_name", val)) {
        if (is_known_rcode_name(val)) {
            ev.rcode = rcode_from_name(val);
            has_rcode = true;
        }
    }

    if (field_at("AA", val)) {
        bool b = false;
        if (parse_bool_token(val, b)) ev.aa = b;
    }
    if (field_at("TC", val)) {
        bool b = false;
        if (parse_bool_token(val, b)) ev.tc = b;
    }

    const std::string& set_sep = schema.set_separator.empty() ? std::string(",") : schema.set_separator;
    if (field_at("answers", val)) {
        for (const auto& item : split_by_delim(val, set_sep)) {
            const std::string t = trim(item);
            if (!is_zeek_null(t, schema)) {
                ev.answers.push_back(t);
            }
        }
    }
    if (field_at("TTLs", val)) {
        bool have_ttl = false;
        uint32_t min_ttl = 0;
        for (const auto& item : split_by_delim(val, set_sep)) {
            const std::string t = trim(item);
            if (is_zeek_null(t, schema)) continue;
            double ttl_d = 0.0;
            if (parse_strict_double(t, ttl_d) && ttl_d >= 0.0) {
                const uint32_t ttl_u = clamp_ttl_from_double(ttl_d);
                if (!have_ttl || ttl_u < min_ttl) {
                    min_ttl = ttl_u;
                    have_ttl = true;
                }
            }
        }
        if (have_ttl) ev.min_ttl = min_ttl;
    }

    ev.is_answer = !ev.answers.empty() || has_rcode;
    ev.payload_bytes = compute_payload_bytes(ev);
    out = std::move(ev);
    return true;
}

// ---------------------------------------------------------------------------
// Zeek JSON line parsing
// ---------------------------------------------------------------------------

bool parse_zeek_json_line(const std::string& raw_line, PassiveDnsEvent& out) {
    JsonValue root;
    if (!parse_json_object(strip_trailing_cr(raw_line), root)) {
        return false;
    }

    // Reject Suricata EVE JSON objects.
    if (root.get("event_type") != nullptr) {
        return false;
    }

    const JsonValue* query_v = root.get("query");
    std::string qname;
    if (!query_v || !query_v->as_string(qname) || trim(qname).empty()) {
        return false;
    }

    PassiveDnsEvent ev;
    ev.format = PassiveFormat::ZeekJson;
    ev.qname = trim(qname);

    if (const JsonValue* v = root.get("ts")) {
        double ts = 0.0;
        if (v->as_double(ts)) {
            ev.ts_sec = ts;
        } else if (v->type == JsonValue::Type::String) {
            parse_iso8601_epoch(v->str_val, ev.ts_sec);
        }
    }
    if (const JsonValue* v = root.get("id.orig_h")) {
        std::string s;
        if (v->as_string(s)) ev.client_ip = trim(s);
    }
    if (const JsonValue* v = root.get("id.resp_h")) {
        std::string s;
        if (v->as_string(s)) ev.server_ip = trim(s);
    }
    if (const JsonValue* v = root.get("proto")) {
        std::string s;
        if (v->as_string(s)) ev.proto = to_upper_ascii(trim(s));
    }
    if (const JsonValue* v = root.get("qtype_name")) {
        std::string s;
        if (v->as_string(s)) ev.qtype_name = to_upper_ascii(trim(s));
    } else if (const JsonValue* qt_v = root.get("qtype")) {
        double qn = -1.0;
        if (qt_v->as_double(qn) && qn >= 0.0) {
            ev.qtype_name = qtype_name_from_number(static_cast<int>(std::floor(qn)));
        }
    }

    bool has_rcode = false;
    if (const JsonValue* v = root.get("rcode")) {
        double rc = 0.0;
        if (v->as_double(rc) && rc >= 0.0 && rc <= 65535.0) {
            ev.rcode = static_cast<uint16_t>(std::floor(rc));
            has_rcode = true;
        }
    }
    if (!has_rcode) {
        if (const JsonValue* v = root.get("rcode_name")) {
            std::string rname;
            if (v->as_string(rname) && is_known_rcode_name(rname)) {
                ev.rcode = rcode_from_name(rname);
                has_rcode = true;
            }
        }
    }

    if (const JsonValue* v = root.get("AA")) {
        bool b = false;
        if (v->as_bool(b)) ev.aa = b;
    }
    if (const JsonValue* v = root.get("TC")) {
        bool b = false;
        if (v->as_bool(b)) ev.tc = b;
    }

    if (const JsonValue* v = root.get("answers")) {
        if (v->type == JsonValue::Type::Array) {
            for (const auto& item : v->arr_val) {
                std::string ans;
                if (item.as_string(ans) && !trim(ans).empty()) {
                    ev.answers.push_back(trim(ans));
                }
            }
        } else if (v->type == JsonValue::Type::String && !trim(v->str_val).empty()) {
            ev.answers.push_back(trim(v->str_val));
        }
    }

    if (const JsonValue* v = root.get("TTLs")) {
        if (v->type == JsonValue::Type::Array) {
            bool have_ttl = false;
            uint32_t min_ttl = 0;
            for (const auto& item : v->arr_val) {
                double ttl_d = 0.0;
                if (item.as_double(ttl_d) && ttl_d >= 0.0) {
                    const uint32_t ttl_u = clamp_ttl_from_double(ttl_d);
                    if (!have_ttl || ttl_u < min_ttl) {
                        min_ttl = ttl_u;
                        have_ttl = true;
                    }
                }
            }
            if (have_ttl) ev.min_ttl = min_ttl;
        }
    }

    ev.is_answer = !ev.answers.empty() || has_rcode;
    ev.payload_bytes = compute_payload_bytes(ev);
    out = std::move(ev);
    return true;
}

// ---------------------------------------------------------------------------
// Suricata EVE JSON DNS line parsing (v1 and v2)
// ---------------------------------------------------------------------------

bool parse_suricata_eve_line(const std::string& raw_line, PassiveDnsEvent& out) {
    JsonValue root;
    if (!parse_json_object(strip_trailing_cr(raw_line), root)) {
        return false;
    }

    const JsonValue* ev_type_v = root.get("event_type");
    std::string ev_type;
    if (!ev_type_v || !ev_type_v->as_string(ev_type) || ev_type != "dns") {
        return false;
    }

    const JsonValue* dns = root.get("dns");
    if (!dns || dns->type != JsonValue::Type::Object) {
        return false;
    }

    PassiveDnsEvent ev;
    ev.format = PassiveFormat::SuricataEve;

    if (const JsonValue* v = root.get("timestamp")) {
        if (v->type == JsonValue::Type::Number && std::isfinite(v->num_val)) {
            ev.ts_sec = v->num_val;
        } else if (v->type == JsonValue::Type::String) {
            double ts = 0.0;
            if (parse_iso8601_epoch(v->str_val, ts) || parse_strict_double(v->str_val, ts)) {
                ev.ts_sec = ts;
            }
        }
    }
    if (const JsonValue* v = root.get("src_ip")) {
        std::string s;
        if (v->as_string(s)) ev.client_ip = trim(s);
    }
    if (const JsonValue* v = root.get("dest_ip")) {
        std::string s;
        if (v->as_string(s)) ev.server_ip = trim(s);
    }
    if (const JsonValue* v = root.get("proto")) {
        std::string s;
        if (v->as_string(s)) ev.proto = to_upper_ascii(trim(s));
    }

    // dns.rrname / fallback to dns.queries[0].rrname for Suricata v2 grouped format.
    if (const JsonValue* v = dns->get("rrname")) {
        std::string s;
        if (v->as_string(s)) ev.qname = trim(s);
    }
    if (const JsonValue* v = dns->get("rrtype")) {
        std::string s;
        if (v->as_string(s)) ev.qtype_name = to_upper_ascii(trim(s));
    }
    if (ev.qname.empty() || ev.qtype_name.empty()) {
        if (const JsonValue* qs = dns->get("queries")) {
            if (qs->type == JsonValue::Type::Array && !qs->arr_val.empty() &&
                qs->arr_val[0].type == JsonValue::Type::Object) {
                if (ev.qname.empty()) {
                    if (const JsonValue* qn = qs->arr_val[0].get("rrname")) {
                        std::string s;
                        if (qn->as_string(s)) ev.qname = trim(s);
                    }
                }
                if (ev.qtype_name.empty()) {
                    if (const JsonValue* qt = qs->arr_val[0].get("rrtype")) {
                        std::string s;
                        if (qt->as_string(s)) ev.qtype_name = to_upper_ascii(trim(s));
                    }
                }
            }
        }
    }
    if (ev.qname.empty()) {
        return false;
    }

    if (const JsonValue* v = dns->get("type")) {
        std::string s;
        if (v->as_string(s)) {
            const std::string lo = to_lower_ascii(trim(s));
            ev.is_answer = (lo == "answer");
        }
    }

    if (const JsonValue* v = dns->get("rcode")) {
        if (v->type == JsonValue::Type::Number && std::isfinite(v->num_val) &&
            v->num_val >= 0.0 && v->num_val <= 65535.0) {
            ev.rcode = static_cast<uint16_t>(std::floor(v->num_val));
        } else if (v->type == JsonValue::Type::String) {
            uint64_t rc_num = 0;
            if (parse_strict_uint64(v->str_val, rc_num) && rc_num <= 65535ULL) {
                ev.rcode = static_cast<uint16_t>(rc_num);
            } else if (is_known_rcode_name(v->str_val)) {
                ev.rcode = rcode_from_name(v->str_val);
            }
        }
    }

    if (const JsonValue* v = dns->get("aa")) {
        bool b = false;
        if (v->as_bool(b)) ev.aa = b;
    }
    if (const JsonValue* v = dns->get("tc")) {
        bool b = false;
        if (v->as_bool(b)) ev.tc = b;
    }
    if (const JsonValue* v = dns->get("flags")) {
        std::string fl;
        if (v->as_string(fl)) {
            const std::string up = to_upper_ascii(fl);
            if (up.find("AA") != std::string::npos) ev.aa = true;
            if (up.find("TC") != std::string::npos) ev.tc = true;
        }
    }

    bool have_ttl = false;
    uint32_t min_ttl = 0;
    auto consider_ttl = [&](double ttl_d) {
        if (std::isfinite(ttl_d) && ttl_d >= 0.0) {
            const uint32_t u = clamp_ttl_from_double(ttl_d);
            if (!have_ttl || u < min_ttl) {
                min_ttl = u;
                have_ttl = true;
            }
        }
    };

    // Suricata v1 top-level dns.rdata and dns.ttl
    if (const JsonValue* v = dns->get("rdata")) {
        if (v->type == JsonValue::Type::String && !trim(v->str_val).empty()) {
            ev.answers.push_back(trim(v->str_val));
        } else if (v->type == JsonValue::Type::Array) {
            for (const auto& item : v->arr_val) {
                std::string ans;
                if (item.as_string(ans) && !trim(ans).empty()) {
                    ev.answers.push_back(trim(ans));
                }
            }
        }
    }
    if (const JsonValue* v = dns->get("ttl")) {
        double ttl_d = 0.0;
        if (v->as_double(ttl_d)) consider_ttl(ttl_d);
    }

    // Suricata v2 dns.answers[] array of objects
    if (const JsonValue* ans_arr = dns->get("answers")) {
        if (ans_arr->type == JsonValue::Type::Array) {
            for (const auto& entry : ans_arr->arr_val) {
                if (entry.type != JsonValue::Type::Object) continue;
                if (const JsonValue* rdata_v = entry.get("rdata")) {
                    std::string ans;
                    if (rdata_v->as_string(ans) && !trim(ans).empty()) {
                        ev.answers.push_back(trim(ans));
                    }
                }
                if (const JsonValue* ttl_v = entry.get("ttl")) {
                    double ttl_d = 0.0;
                    if (ttl_v->as_double(ttl_d)) consider_ttl(ttl_d);
                }
            }
        }
    }

    // Suricata v2 dns.grouped fallback when dns.answers/rdata absent
    if (ev.answers.empty()) {
        if (const JsonValue* grouped = dns->get("grouped")) {
            if (grouped->type == JsonValue::Type::Object) {
                for (const auto& kv : grouped->obj_val) {
                    if (kv.second.type != JsonValue::Type::Array) continue;
                    for (const auto& item : kv.second.arr_val) {
                        std::string ans;
                        if (item.as_string(ans) && !trim(ans).empty()) {
                            ev.answers.push_back(trim(ans));
                        }
                    }
                }
            }
        }
    }

    if (have_ttl) {
        ev.min_ttl = min_ttl;
    }
    ev.payload_bytes = compute_payload_bytes(ev);
    out = std::move(ev);
    return true;
}

// ---------------------------------------------------------------------------
// Stream & file ingestion
// ---------------------------------------------------------------------------

PassiveIngestSummary ingest_passive_stream(
    std::istream& in,
    DnsKnowledgeGraph* graph_out,
    const std::vector<std::string>& sinkholes) {
    PassiveIngestSummary summary;
    ZeekTsvSchema schema;
    TunnelWindow window;
    std::unordered_set<std::string> clients;
    std::unordered_set<std::string> queries;
    size_t nxdomain_count = 0;
    size_t non_ip_rr_count = 0;

    std::string raw_line;
    bool too_long = false;
    uint64_t total_bytes = 0;
    while (read_line_capped(in, raw_line, kMaxPassiveLineBytes, too_long)) {
        total_bytes += static_cast<uint64_t>(raw_line.size()) + 1ULL;
        if (total_bytes > kMaxPassiveFileBytes) {
            break;
        }
        ++summary.lines_read;
        if (too_long) {
            ++summary.skipped;
            continue;
        }
        const std::string line = strip_trailing_cr(raw_line);
        const std::string trimmed = trim(line);
        if (trimmed.empty()) {
            ++summary.skipped;
            continue;
        }

        if (trimmed[0] == '#') {
            parse_zeek_tsv_header(line, schema);
            ++summary.skipped;
            continue;
        }

        PassiveDnsEvent ev;
        bool ok = false;
        if (trimmed[0] == '{') {
            if (parse_suricata_eve_line(trimmed, ev)) {
                ok = true;
            } else if (parse_zeek_json_line(trimmed, ev)) {
                ok = true;
            }
        } else {
            ok = parse_zeek_tsv_line(line, schema, ev);
        }

        if (!ok) {
            ++summary.skipped;
            continue;
        }

        ++summary.events_parsed;
        switch (ev.format) {
            case PassiveFormat::ZeekTsv: ++summary.zeek_tsv_count; break;
            case PassiveFormat::ZeekJson: ++summary.zeek_json_count; break;
            case PassiveFormat::SuricataEve: ++summary.suricata_eve_count; break;
            case PassiveFormat::Unknown: break;
        }

        if (!ev.client_ip.empty()) {
            clients.insert(ev.client_ip);
        }
        const std::string norm_q = normalize_domain(ev.qname);
        if (!norm_q.empty()) {
            queries.insert(norm_q);
        }
        if (ev.rcode == 3) {
            ++nxdomain_count;
        }
        if (is_non_ip_rr(ev.qtype_name)) {
            ++non_ip_rr_count;
        }

        TunnelQueryEvent tq;
        tq.qname = ev.qname;
        tq.qtype = ev.qtype_name;
        tq.rcode = ev.rcode;
        tq.payload_bytes = ev.payload_bytes;
        tq.timestamp_sec = ev.ts_sec;
        window.observe(tq);

        if (graph_out != nullptr) {
            update_graph_from_event(ev, *graph_out, sinkholes);
        }
    }

    summary.unique_clients = clients.size();
    summary.unique_queries = queries.size();
    if (summary.events_parsed > 0) {
        const double denom = static_cast<double>(summary.events_parsed);
        summary.nxdomain_ratio = static_cast<double>(nxdomain_count) / denom;
        summary.non_ip_rr_ratio = static_cast<double>(non_ip_rr_count) / denom;
    }
    summary.tunnel_report = window.evaluate(true);
    summary.summary_json = build_summary_json(summary);
    return summary;
}

PassiveIngestSummary ingest_passive_file(
    const std::string& path,
    bool* file_ok,
    DnsKnowledgeGraph* graph_out,
    const std::vector<std::string>& sinkholes) {
    auto empty_summary = [&]() {
        PassiveIngestSummary empty;
        empty.tunnel_report = TunnelWindow{}.evaluate(true);
        empty.summary_json = build_summary_json(empty);
        return empty;
    };
    std::error_code ec;
    const uint64_t fsz = std::filesystem::file_size(path, ec);
    if (!ec && fsz > kMaxPassiveFileBytes) {
        if (file_ok != nullptr) *file_ok = false;
        return empty_summary();
    }
    std::ifstream ifs(path, std::ios::in | std::ios::binary);
    if (!ifs.is_open()) {
        if (file_ok != nullptr) *file_ok = false;
        return empty_summary();
    }
    if (file_ok != nullptr) *file_ok = true;
    return ingest_passive_stream(ifs, graph_out, sinkholes);
}

} // namespace whitedns::core
