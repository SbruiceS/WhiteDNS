#include "whitedns/core/PathSafe.h"
#include "whitedns/core/SiemExport.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <iomanip>
#include <sstream>

namespace whitedns::core {
namespace {

std::string trim(const std::string& s) {
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) ++start;
    size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) --end;
    return s.substr(start, end - start);
}

std::string to_lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

std::string to_upper(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::toupper(c)); });
    return s;
}

std::string normalize_domain(std::string d) {
    d = to_lower(trim(d));
    while (!d.empty() && d.back() == '.') d.pop_back();
    return d;
}

std::string json_escape(const std::string& value) {
    std::ostringstream out;
    static const char kHex[] = "0123456789abcdef";
    for (unsigned char c : value) {
        switch (c) {
            case '\\': out << "\\\\"; break;
            case '"': out << "\\\""; break;
            case '\b': out << "\\b"; break;
            case '\f': out << "\\f"; break;
            case '\n': out << "\\n"; break;
            case '\r': out << "\\r"; break;
            case '\t': out << "\\t"; break;
            default:
                if (c < 0x20) {
                    out << "\\u00" << kHex[(c >> 4) & 0x0f] << kHex[c & 0x0f];
                } else {
                    out << static_cast<char>(c);
                }
        }
    }
    return out.str();
}

std::string json_string(const std::string& s) {
    return "\"" + json_escape(s) + "\"";
}

std::string json_string_array(const std::vector<std::string>& items) {
    std::ostringstream out;
    out << "[";
    for (size_t i = 0; i < items.size(); ++i) {
        if (i > 0) out << ",";
        out << json_string(items[i]);
    }
    out << "]";
    return out.str();
}

std::string format_double(double v) {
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

std::string rcode_name(int rcode) {
    switch (rcode) {
        case 0: return "NOERROR";
        case 1: return "FORMERR";
        case 2: return "SERVFAIL";
        case 3: return "NXDOMAIN";
        case 4: return "NOTIMP";
        case 5: return "REFUSED";
        case 6: return "YXDOMAIN";
        case 7: return "YXRRSET";
        case 8: return "NXRRSET";
        case 9: return "NOTAUTH";
        case 10: return "NOTZONE";
        case 16: return "BADVERS";
        default: return "RCODE-" + std::to_string(rcode);
    }
}

std::string stix_escape_single_quoted(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        if (c == '\\' || c == '\'') out.push_back('\\');
        if (static_cast<unsigned char>(c) >= 0x20) out.push_back(c);
    }
    return out;
}

int confidence_score_from_label(const std::string& label) {
    std::string l = to_lower(trim(label));
    if (l == "high") return 90;
    if (l == "medium") return 60;
    if (l == "low") return 30;
    return 0;
}

bool is_valid_dns_name(const std::string& name) {
    if (name.empty() || name.size() > 253) return false;
    size_t label_len = 0;
    char prev = '\0';
    for (size_t i = 0; i < name.size(); ++i) {
        unsigned char c = static_cast<unsigned char>(name[i]);
        if (c == '.') {
            if (label_len == 0 || label_len > 63 || prev == '-') return false;
            label_len = 0;
            prev = '.';
            continue;
        }
        bool is_alnum = std::isalnum(c) != 0;
        if (!is_alnum && c != '-') return false;
        if (label_len == 0 && c == '-') return false;
        ++label_len;
        if (label_len > 63) return false;
        prev = static_cast<char>(c);
    }
    if (label_len == 0 || prev == '-') return false;
    return true;
}

std::string sanitize_comment(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (unsigned char c : s) {
        if (c == '\r' || c == '\n' || c == '\t' || c < 0x20) continue;
        if (c == ';' || c == '"' || c == '\\') continue;
        out.push_back(static_cast<char>(c));
    }
    return out;
}

// Deterministic RFC 4122 UUIDv5-shaped identifier derived from SHA-256.
std::string deterministic_uuid(const std::string& input) {
    auto hash = sha256_bytes_standalone("whitedns.uuidv5:" + input);
    // Set RFC 4122 version 5 nibble (0x50) and variant bits (0x80).
    hash[6] = static_cast<uint8_t>((hash[6] & 0x0fu) | 0x50u);
    hash[8] = static_cast<uint8_t>((hash[8] & 0x3fu) | 0x80u);

    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(36);
    for (size_t i = 0; i < 16u; ++i) {
        if (i == 4u || i == 6u || i == 8u || i == 10u) out.push_back('-');
        out.push_back(kHex[(hash[i] >> 4) & 0x0fu]);
        out.push_back(kHex[hash[i] & 0x0fu]);
    }
    return out;
}

std::string event_correlation_seed(const SiemEvent& ev) {
    std::ostringstream seed;
    seed << ev.timestamp << "|" << ev.resolver << "|" << ev.transport << "|"
         << ev.qname << "|" << ev.qtype_name << "|" << ev.rcode << "|"
         << ev.rule_id << "|" << ev.stage;
    return seed.str();
}

std::string deterministic_trace_id(const SiemEvent& ev) {
    return sha256_hex_standalone("whitedns.trace:" + ev.timestamp + "|" + ev.qname + "|" + ev.resolver)
        .substr(0, 32);
}

bool parse_ipv4(const std::string& text, uint32_t& out) {
    std::string s = trim(text);
    if (s.empty()) return false;
    uint32_t result = 0;
    size_t pos = 0;
    for (int part = 0; part < 4; ++part) {
        if (pos >= s.size() || !std::isdigit(static_cast<unsigned char>(s[pos]))) return false;
        size_t start = pos;
        uint32_t val = 0;
        while (pos < s.size() && std::isdigit(static_cast<unsigned char>(s[pos]))) {
            val = val * 10u + static_cast<uint32_t>(s[pos] - '0');
            if (val > 255u) return false;
            ++pos;
        }
        if (pos - start > 1 && s[start] == '0') return false; // reject leading zeros
        result = (result << 8) | val;
        if (part < 3) {
            if (pos >= s.size() || s[pos] != '.') return false;
            ++pos;
        }
    }
    if (pos != s.size()) return false;
    out = result;
    return true;
}

bool parse_uint(const std::string& s, size_t pos, size_t len, int& out) {
    if (pos + len > s.size() || len == 0) return false;
    int v = 0;
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = static_cast<unsigned char>(s[pos + i]);
        if (!std::isdigit(c)) return false;
        v = v * 10 + (c - '0');
    }
    out = v;
    return true;
}

// Howard Hinnant's civil-to-days algorithm (public domain).
int64_t days_from_civil(int y, unsigned m, unsigned d) {
    y -= (m <= 2);
    const int era = (y >= 0 ? y : y - 399) / 400;
    const unsigned yoe = static_cast<unsigned>(y - era * 400);
    const unsigned doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return static_cast<int64_t>(era) * 146097 + static_cast<int64_t>(doe) - 719468;
}

bool is_leap_year(int y) {
    return (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0);
}

unsigned days_in_month(int y, unsigned m) {
    static const unsigned kDays[12] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    if (m == 2 && is_leap_year(y)) return 29;
    return (m >= 1 && m <= 12) ? kDays[m - 1] : 0;
}

// Parse ISO-8601 UTC timestamp into Unix seconds.
// Supports: YYYY-MM-DD, YYYY-MM-DDTHH:MM:SSZ, YYYY-MM-DDTHH:MM:SS.fffZ,
// and YYYY-MM-DDTHH:MM:SS[+-]HH:MM.
bool parse_iso8601_utc(const std::string& raw, int64_t& epoch_sec) {
    std::string s = trim(raw);
    if (s.size() < 10) return false;
    int year = 0, month = 0, day = 0;
    if (!parse_uint(s, 0, 4, year) || s[4] != '-' ||
        !parse_uint(s, 5, 2, month) || s[7] != '-' ||
        !parse_uint(s, 8, 2, day)) {
        return false;
    }
    if (month < 1 || month > 12) return false;
    unsigned dim = days_in_month(year, static_cast<unsigned>(month));
    if (day < 1 || static_cast<unsigned>(day) > dim) return false;

    int hour = 0, minute = 0, second = 0;
    int64_t tz_offset_sec = 0;

    if (s.size() > 10) {
        if (s.size() < 19 || (s[10] != 'T' && s[10] != 't' && s[10] != ' ')) return false;
        if (!parse_uint(s, 11, 2, hour) || s[13] != ':' ||
            !parse_uint(s, 14, 2, minute) || s[16] != ':' ||
            !parse_uint(s, 17, 2, second)) {
            return false;
        }
        if (hour > 23 || minute > 59 || second > 60) return false;
        size_t pos = 19;
        if (pos < s.size() && s[pos] == '.') {
            ++pos;
            size_t frac_start = pos;
            while (pos < s.size() && std::isdigit(static_cast<unsigned char>(s[pos]))) ++pos;
            if (pos == frac_start) return false;
        }
        if (pos < s.size()) {
            if ((s[pos] == 'Z' || s[pos] == 'z') && pos + 1 == s.size()) {
                tz_offset_sec = 0;
            } else if ((s[pos] == '+' || s[pos] == '-') && pos + 6 == s.size() && s[pos + 3] == ':') {
                int sign = (s[pos] == '+') ? 1 : -1;
                int tzh = 0, tzm = 0;
                if (!parse_uint(s, pos + 1, 2, tzh) || !parse_uint(s, pos + 4, 2, tzm)) return false;
                if (tzh > 23 || tzm > 59) return false;
                tz_offset_sec = sign * (static_cast<int64_t>(tzh) * 3600 + static_cast<int64_t>(tzm) * 60);
            } else {
                return false;
            }
        }
    }

    int64_t days = days_from_civil(year, static_cast<unsigned>(month), static_cast<unsigned>(day));
    epoch_sec = days * 86400LL + static_cast<int64_t>(hour) * 3600LL +
                static_cast<int64_t>(minute) * 60LL + static_cast<int64_t>(second) - tz_offset_sec;
    return true;
}

bool match_domain_pattern(const std::string& domain_norm, const std::string& pattern_raw) {
    std::string pattern = normalize_domain(pattern_raw);
    if (pattern.empty() || domain_norm.empty()) return false;
    if (pattern == "*") return true;
    if (pattern.size() > 2 && pattern[0] == '*' && pattern[1] == '.') {
        std::string suffix = pattern.substr(2);
        if (suffix.empty()) return false;
        if (domain_norm.size() <= suffix.size()) return false;
        size_t pos = domain_norm.size() - suffix.size();
        return domain_norm.compare(pos, suffix.size(), suffix) == 0 && domain_norm[pos - 1] == '.';
    }
    return domain_norm == pattern;
}

} // namespace

std::string format_zeek_dns_json(const SiemEvent& ev) {
    std::ostringstream out;
    double rtt_sec = ev.rtt_ms / 1000.0;
    const std::string event_id = deterministic_uuid(event_correlation_seed(ev));
    const std::string trace_id = deterministic_trace_id(ev);
    const std::string safe_ede = redact_secrets_strict(ev.ede_text);
    out << "{"
        << "\"schema_version\":\"1.0\""
        << ",\"event_id\":" << json_string(event_id)
        << ",\"trace_id\":" << json_string(trace_id)
        << ",\"ts\":" << json_string(ev.timestamp)
        << ",\"id.resp_h\":" << json_string(ev.resolver)
        << ",\"proto\":" << json_string(ev.transport)
        << ",\"query\":" << json_string(ev.qname)
        << ",\"qtype_name\":" << json_string(ev.qtype_name)
        << ",\"rcode\":" << ev.rcode
        << ",\"rcode_name\":" << json_string(rcode_name(ev.rcode))
        << ",\"rtt\":" << format_double(rtt_sec)
        << ",\"answers\":" << json_string_array(ev.answers);
    if (ev.ede_code >= 0) {
        out << ",\"wdns_ede_code\":" << ev.ede_code;
    } else {
        out << ",\"wdns_ede_code\":null";
    }
    out << ",\"wdns_ede_text\":" << json_string(safe_ede)
        << ",\"wdns_stage\":" << json_string(ev.stage)
        << ",\"wdns_telemetry_mode\":" << json_string(ev.telemetry_mode)
        << ",\"wdns_confidence\":" << json_string(ev.confidence)
        << ",\"wdns_rule_id\":" << json_string(ev.rule_id)
        << ",\"wdns_tags\":" << json_string_array(ev.tags)
        << "}";
    return out.str();
}

std::string format_sigma_json(const SiemEvent& ev) {
    std::ostringstream out;
    const std::string outcome = (ev.rcode == 0) ? "success" : "failure";
    const std::string event_id = deterministic_uuid(event_correlation_seed(ev));
    const std::string trace_id = deterministic_trace_id(ev);
    const std::string safe_ede = redact_secrets_strict(ev.ede_text);
    out << "{"
        << "\"schema_version\":\"1.0\""
        << ",\"event_id\":" << json_string(event_id)
        << ",\"trace_id\":" << json_string(trace_id)
        << ",\"@timestamp\":" << json_string(ev.timestamp)
        << ",\"dns.question.name\":" << json_string(ev.qname)
        << ",\"dns.question.type\":" << json_string(ev.qtype_name)
        << ",\"dns.response_code\":" << json_string(rcode_name(ev.rcode))
        << ",\"dns.resolved_ip\":" << json_string_array(ev.answers)
        << ",\"destination.ip\":" << json_string(ev.resolver)
        << ",\"network.transport\":" << json_string(ev.transport)
        << ",\"rule.id\":" << json_string(ev.rule_id)
        << ",\"event.outcome\":" << json_string(outcome)
        << ",\"event.duration_ms\":" << format_double(ev.rtt_ms);
    if (ev.ede_code >= 0) {
        out << ",\"wdns.ede_code\":" << ev.ede_code;
    } else {
        out << ",\"wdns.ede_code\":null";
    }
    out << ",\"wdns.ede_text\":" << json_string(safe_ede)
        << ",\"wdns.stage\":" << json_string(ev.stage)
        << ",\"wdns.telemetry_mode\":" << json_string(ev.telemetry_mode)
        << ",\"wdns.confidence\":" << json_string(ev.confidence)
        << ",\"tags\":" << json_string_array(ev.tags)
        << "}";
    return out.str();
}

std::string export_stix21_bundle(const std::vector<IndicatorRecord>& indicators,
                                 bool confirmed_only) {
    std::string bundle_seed = "whitedns.stix21.bundle";
    std::vector<const IndicatorRecord*> selected;
    for (const auto& ind : indicators) {
        if (confirmed_only && to_upper(trim(ind.stage)) != "CONFIRMED") continue;
        std::string dom = normalize_domain(ind.domain);
        if (dom.empty()) continue;
        selected.push_back(&ind);
        bundle_seed += "|" + ind.rule_id + ":" + dom + ":" + ind.valid_from_utc;
    }

    std::ostringstream out;
    out << "{\n"
        << "  \"type\": \"bundle\",\n"
        << "  \"id\": \"bundle--" << deterministic_uuid(bundle_seed) << "\",\n"
        << "  \"objects\": [";

    for (size_t i = 0; i < selected.size(); ++i) {
        const auto& ind = *selected[i];
        const std::string dom = normalize_domain(ind.domain);
        const std::string valid_from = ind.valid_from_utc.empty() ? "1970-01-01T00:00:00Z" : ind.valid_from_utc;
        const std::string id_seed = ind.rule_id + "|" + dom + "|" + ind.stage + "|" + valid_from;
        const std::string obj_id = "indicator--" + deterministic_uuid(id_seed);

        std::string pattern = "[domain-name:value = '" + stix_escape_single_quoted(dom) + "']";
        for (const auto& ip : ind.ipv4_targets) {
            uint32_t parsed = 0;
            if (!parse_ipv4(ip, parsed)) continue;
            pattern += " OR [ipv4-addr:value = '" + trim(ip) + "']";
        }

        std::vector<std::string> labels;
        if (!ind.rule_id.empty()) labels.push_back(ind.rule_id);
        if (!ind.stage.empty()) labels.push_back(to_lower(ind.stage));

        const std::string name = (ind.rule_id.empty() ? "WhiteDNS" : ind.rule_id) + ": " + dom;

        if (i > 0) out << ",";
        out << "\n    {\n"
            << "      \"type\": \"indicator\",\n"
            << "      \"spec_version\": \"2.1\",\n"
            << "      \"id\": " << json_string(obj_id) << ",\n"
            << "      \"created\": " << json_string(valid_from) << ",\n"
            << "      \"modified\": " << json_string(valid_from) << ",\n"
            << "      \"name\": " << json_string(name) << ",\n"
            << "      \"description\": " << json_string(ind.description) << ",\n"
            << "      \"indicator_types\": [\"malicious-activity\"],\n"
            << "      \"pattern\": " << json_string(pattern) << ",\n"
            << "      \"pattern_type\": \"stix\",\n"
            << "      \"valid_from\": " << json_string(valid_from) << ",\n"
            << "      \"confidence\": " << confidence_score_from_label(ind.confidence) << ",\n"
            << "      \"labels\": " << json_string_array(labels) << "\n"
            << "    }";
    }

    if (!selected.empty()) out << "\n  ";
    out << "]\n}\n";
    return out.str();
}

std::string export_bind_rpz(const std::string& rpz_zone,
                            const std::vector<IndicatorRecord>& indicators,
                            bool confirmed_only) {
    std::string zone = normalize_domain(rpz_zone);
    if (!is_valid_dns_name(zone)) zone = "rpz.local";

    std::ostringstream out;
    out << "$TTL 60\n"
        << "@ IN SOA " << zone << ". hostmaster." << zone << ". (\n"
        << "  1 ; serial\n"
        << "  3600 ; refresh\n"
        << "  600 ; retry\n"
        << "  86400 ; expire\n"
        << "  60 ; minimum\n"
        << ")\n"
        << "@ IN NS localhost.\n";

    for (const auto& ind : indicators) {
        if (confirmed_only && to_upper(trim(ind.stage)) != "CONFIRMED") continue;
        std::string dom = normalize_domain(ind.domain);
        if (!is_valid_dns_name(dom)) continue;
        out << dom << " IN CNAME .";
        std::string rule = sanitize_comment(ind.rule_id);
        std::string stage = sanitize_comment(ind.stage);
        if (!rule.empty() || !stage.empty()) {
            out << " ;";
            if (!rule.empty()) out << " rule=" << rule;
            if (!stage.empty()) out << " stage=" << stage;
        }
        out << "\n";
    }
    return out.str();
}

bool is_suppressed(const std::string& rule_id,
                   const std::string& domain,
                   const std::string& now_utc,
                   const std::vector<SuppressionRule>& rules) {
    const std::string norm_domain = normalize_domain(domain);
    const std::string norm_rule = to_lower(trim(rule_id));
    if (norm_domain.empty()) return false;

    int64_t now_epoch = 0;
    const bool have_now = parse_iso8601_utc(now_utc, now_epoch);

    for (const auto& r : rules) {
        const std::string pat_rule = to_lower(trim(r.rule_id));
        if (pat_rule.empty()) continue;
        if (pat_rule != "*" && pat_rule != norm_rule) continue;
        if (!match_domain_pattern(norm_domain, r.domain_pattern)) continue;

        if (!trim(r.expires_utc).empty()) {
            if (!have_now) continue; // fail-safe: cannot validate expiry without valid now_utc
            int64_t exp_epoch = 0;
            if (!parse_iso8601_utc(r.expires_utc, exp_epoch)) continue;
            if (now_epoch >= exp_epoch) continue; // expired rule
        }
        return true;
    }
    return false;
}

bool is_authorized_sinkhole(const std::string& ip,
                            const std::vector<std::string>& sinkholes) {
    const std::string target_raw = trim(ip);
    if (target_raw.empty()) return false;

    uint32_t target_v4 = 0;
    const bool target_is_v4 = parse_ipv4(target_raw, target_v4);
    const std::string target_lower = to_lower(target_raw);

    for (const auto& entry_raw : sinkholes) {
        const std::string entry = trim(entry_raw);
        if (entry.empty()) continue;

        const size_t slash = entry.find('/');
        if (slash == std::string::npos) {
            uint32_t exact_v4 = 0;
            if (target_is_v4 && parse_ipv4(entry, exact_v4)) {
                if (target_v4 == exact_v4) return true;
            } else if (to_lower(entry) == target_lower) {
                return true;
            }
            continue;
        }

        if (!target_is_v4) continue;
        const std::string net_str = entry.substr(0, slash);
        const std::string prefix_str = entry.substr(slash + 1);
        uint32_t net_v4 = 0;
        if (!parse_ipv4(net_str, net_v4)) continue;
        int prefix = -1;
        if (!parse_uint(prefix_str, 0, prefix_str.size(), prefix)) continue;
        if (prefix < 0 || prefix > 32) continue;
        if (prefix == 0) return true;
        const uint32_t mask = 0xffffffffu << (32 - prefix);
        if ((target_v4 & mask) == (net_v4 & mask)) return true;
    }
    return false;
}

} // namespace whitedns::core
