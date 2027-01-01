#include "whitedns/core/LiveRuntime.h"

#include "whitedns/DnsTypes.h"
#include "whitedns/core/DnsMath.h"
#include "whitedns/core/PathSafe.h"
#include "whitedns/core/ResolverEngine.h"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <limits>
#include <map>
#include <random>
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

constexpr size_t kMaxLineBytes = 1024ULL * 1024ULL;      // 1 MiB
constexpr uint64_t kMaxStateFileBytes = 16ULL * 1024ULL * 1024ULL; // 16 MiB
constexpr int kMaxJsonDepth = 64;
constexpr size_t kMaxJsonTokens = 100000u;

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

std::string sanitize_domain_filename(const std::string& raw) {
    return safe_filename(raw);
}

std::string json_escape(const std::string& input) {
    std::ostringstream out;
    static constexpr char kHex[] = "0123456789abcdef";
    for (unsigned char c : input) {
        switch (c) {
            case '"':  out << "\\\""; break;
            case '\\': out << "\\\\"; break;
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

std::string format_double(double v) {
    if (!std::isfinite(v)) return "0";
    std::ostringstream out;
    out << std::setprecision(10) << v;
    return out.str();
}

// ---------------------------------------------------------------------------
// Minimal pure C++17 JSON extraction helpers (zero external dependencies)
// ---------------------------------------------------------------------------

void skip_ws(const std::string& s, size_t& pos) {
    while (pos < s.size() && std::isspace(static_cast<unsigned char>(s[pos]))) ++pos;
}

bool parse_json_string(const std::string& s, size_t& pos, std::string& out) {
    skip_ws(s, pos);
    if (pos >= s.size() || s[pos] != '"') return false;
    ++pos;
    out.clear();
    while (pos < s.size()) {
        char c = s[pos++];
        if (c == '"') return true;
        if (c == '\\') {
            if (pos >= s.size()) return false;
            char esc = s[pos++];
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
                    if (pos + 4 > s.size()) return false;
                    uint32_t cp = 0;
                    for (int i = 0; i < 4; ++i) {
                        char h = s[pos + static_cast<size_t>(i)];
                        cp <<= 4;
                        if (h >= '0' && h <= '9') cp |= static_cast<uint32_t>(h - '0');
                        else if (h >= 'a' && h <= 'f') cp |= static_cast<uint32_t>(10 + h - 'a');
                        else if (h >= 'A' && h <= 'F') cp |= static_cast<uint32_t>(10 + h - 'A');
                        else return false;
                    }
                    pos += 4;
                    if (cp < 0x80) {
                        out.push_back(static_cast<char>(cp));
                    } else if (cp < 0x800) {
                        out.push_back(static_cast<char>(0xc0 | (cp >> 6)));
                        out.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
                    } else {
                        out.push_back(static_cast<char>(0xe0 | (cp >> 12)));
                        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3f)));
                        out.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
                    }
                    break;
                }
                default:
                    out.push_back(esc);
                    break;
            }
        } else {
            out.push_back(c);
        }
    }
    return false;
}

bool parse_json_number(const std::string& s, size_t& pos, double& out) {
    skip_ws(s, pos);
    size_t start = pos;
    if (pos < s.size() && (s[pos] == '-' || s[pos] == '+')) ++pos;
    bool has_digit = false;
    while (pos < s.size() && std::isdigit(static_cast<unsigned char>(s[pos]))) {
        has_digit = true;
        ++pos;
    }
    if (pos < s.size() && s[pos] == '.') {
        ++pos;
        while (pos < s.size() && std::isdigit(static_cast<unsigned char>(s[pos]))) {
            has_digit = true;
            ++pos;
        }
    }
    if (pos < s.size() && (s[pos] == 'e' || s[pos] == 'E')) {
        ++pos;
        if (pos < s.size() && (s[pos] == '-' || s[pos] == '+')) ++pos;
        while (pos < s.size() && std::isdigit(static_cast<unsigned char>(s[pos]))) ++pos;
    }
    if (!has_digit) return false;
    try {
        out = std::stod(s.substr(start, pos - start));
        return std::isfinite(out);
    } catch (...) {
        return false;
    }
}

bool skip_json_value(const std::string& s, size_t& pos, size_t* token_budget = nullptr) {
    skip_ws(s, pos);
    if (pos >= s.size()) return false;
    if (token_budget) {
        if (*token_budget == 0) return false;
        --(*token_budget);
    }
    if (s[pos] == '"') {
        std::string dummy;
        return parse_json_string(s, pos, dummy);
    }
    if (s[pos] == '{' || s[pos] == '[') {
        int depth = 0;
        std::vector<char> stack;
        stack.reserve(kMaxJsonDepth);
        while (pos < s.size()) {
            char c = s[pos];
            if (c == '"') {
                std::string dummy;
                if (!parse_json_string(s, pos, dummy)) return false;
                if (token_budget) {
                    if (*token_budget == 0) return false;
                    --(*token_budget);
                }
                continue;
            }
            if (c == '{' || c == '[') {
                ++depth;
                if (depth > kMaxJsonDepth) return false;
                stack.push_back(c == '{' ? '}' : ']');
                if (token_budget) {
                    if (*token_budget == 0) return false;
                    --(*token_budget);
                }
            } else if (c == '}' || c == ']') {
                if (stack.empty() || stack.back() != c) return false;
                stack.pop_back();
                --depth;
                ++pos;
                if (depth == 0) return true;
                continue;
            }
            ++pos;
        }
        return false;
    }
    while (pos < s.size() && s[pos] != ',' && s[pos] != '}' && s[pos] != ']') {
        ++pos;
    }
    return true;
}

// Parse a single flat JSON object into raw value slices (strings decoded,
// numbers/arrays/booleans kept as raw substrings).
bool parse_json_object_fields(const std::string& s,
                              size_t& pos,
                              std::map<std::string, std::string>& str_fields,
                              std::map<std::string, std::string>& raw_fields) {
    skip_ws(s, pos);
    if (pos >= s.size() || s[pos] != '{') return false;
    ++pos;
    skip_ws(s, pos);
    if (pos < s.size() && s[pos] == '}') {
        ++pos;
        return true;
    }
    size_t token_budget = kMaxJsonTokens;
    while (pos < s.size()) {
        if (token_budget == 0) return false;
        --token_budget;
        std::string key;
        if (!parse_json_string(s, pos, key)) return false;
        skip_ws(s, pos);
        if (pos >= s.size() || s[pos] != ':') return false;
        ++pos;
        skip_ws(s, pos);
        if (pos >= s.size()) return false;
        if (s[pos] == '"') {
            std::string val;
            if (!parse_json_string(s, pos, val)) return false;
            str_fields[key] = val;
        } else {
            size_t vstart = pos;
            if (!skip_json_value(s, pos, &token_budget)) return false;
            raw_fields[key] = trim(s.substr(vstart, pos - vstart));
        }
        skip_ws(s, pos);
        if (pos < s.size() && s[pos] == ',') {
            ++pos;
            continue;
        }
        if (pos < s.size() && s[pos] == '}') {
            ++pos;
            return true;
        }
        return false;
    }
    return false;
}

bool parse_json_double_array(const std::string& raw, std::vector<double>& out) {
    out.clear();
    size_t pos = 0;
    skip_ws(raw, pos);
    if (pos >= raw.size() || raw[pos] != '[') return false;
    ++pos;
    skip_ws(raw, pos);
    if (pos < raw.size() && raw[pos] == ']') return true;
    size_t count = 0;
    while (pos < raw.size()) {
        if (++count > kMaxJsonTokens) return false;
        double v = 0.0;
        if (!parse_json_number(raw, pos, v)) return false;
        out.push_back(v);
        skip_ws(raw, pos);
        if (pos < raw.size() && raw[pos] == ',') {
            ++pos;
            continue;
        }
        if (pos < raw.size() && raw[pos] == ']') return true;
        return false;
    }
    return false;
}

bool try_parse_double(const std::string& text, double& out) {
    std::string t = trim(text);
    if (t.empty() || t == "-") return false;
    size_t end_idx = 0;
    try {
        out = std::stod(t, &end_idx);
        return end_idx == t.size() && std::isfinite(out);
    } catch (...) {
        return false;
    }
}

uint16_t parse_rcode_value(const std::string& text) {
    std::string t = trim(text);
    if (t.empty() || t == "-") return 0;
    double numeric = 0.0;
    if (try_parse_double(t, numeric) && numeric >= 0.0 && numeric <= 65535.0) {
        return static_cast<uint16_t>(numeric);
    }
    std::string u = to_upper(t);
    if (u == "NOERROR") return 0;
    if (u == "FORMERR") return 1;
    if (u == "SERVFAIL") return 2;
    if (u == "NXDOMAIN") return 3;
    if (u == "NOTIMP") return 4;
    if (u == "REFUSED") return 5;
    if (u == "YXDOMAIN") return 6;
    if (u == "YXRRSET") return 7;
    if (u == "NXRRSET") return 8;
    if (u == "NOTAUTH") return 9;
    if (u == "NOTZONE") return 10;
    if (u == "BADVERS") return 16;
    return 0;
}

std::vector<std::string> split_char(const std::string& line, char delim) {
    std::vector<std::string> cols;
    size_t start = 0;
    while (start <= line.size()) {
        size_t pos = line.find(delim, start);
        if (pos == std::string::npos) {
            cols.push_back(line.substr(start));
            break;
        }
        cols.push_back(line.substr(start, pos - start));
        start = pos + 1;
    }
    return cols;
}

bool parse_tunnel_event_line(const std::string& raw_line, TunnelQueryEvent& ev) {
    std::string line = raw_line;
    if (!line.empty() && line.back() == '\r') line.pop_back();
    std::string trimmed = trim(line);
    if (trimmed.empty() || trimmed[0] == '#') return false;

    // Format 1: Zeek dns.log JSON line
    if (trimmed[0] == '{' && trimmed.find("\"query\"") != std::string::npos) {
        size_t pos = 0;
        std::map<std::string, std::string> str_fields;
        std::map<std::string, std::string> raw_fields;
        if (!parse_json_object_fields(trimmed, pos, str_fields, raw_fields)) return false;

        auto qit = str_fields.find("query");
        if (qit == str_fields.end()) return false;
        ev.qname = trim(qit->second);
        if (ev.qname.empty() || ev.qname == "-") return false;

        auto qtit = str_fields.find("qtype_name");
        if (qtit != str_fields.end()) {
            ev.qtype = to_upper(trim(qtit->second));
        } else {
            auto qtnit = raw_fields.find("qtype");
            double qtn = 0.0;
            if (qtnit != raw_fields.end() && try_parse_double(qtnit->second, qtn) && qtn >= 0.0 && qtn <= 65535.0) {
                ev.qtype = dns_type_to_string(static_cast<uint16_t>(qtn));
            }
        }

        auto rcit = raw_fields.find("rcode");
        if (rcit != raw_fields.end()) {
            ev.rcode = parse_rcode_value(rcit->second);
        } else {
            auto rcnit = str_fields.find("rcode_name");
            if (rcnit != str_fields.end()) ev.rcode = parse_rcode_value(rcnit->second);
        }

        double ts = 0.0;
        auto tsraw = raw_fields.find("ts");
        auto tsstr = str_fields.find("ts");
        if (tsraw != raw_fields.end() && try_parse_double(tsraw->second, ts)) {
            ev.timestamp_sec = ts;
        } else if (tsstr != str_fields.end() && try_parse_double(tsstr->second, ts)) {
            ev.timestamp_sec = ts;
        }

        double pbytes = 0.0;
        auto pbit = raw_fields.find("payload_bytes");
        if (pbit != raw_fields.end() && try_parse_double(pbit->second, pbytes) && pbytes >= 0.0) {
            ev.payload_bytes = static_cast<size_t>(pbytes);
        } else {
            ev.payload_bytes = ev.qname.size();
        }
        return true;
    }

    // Format 2: Zeek dns.log TSV (ts=0, query=9, qtype_name=13, rcode=15)
    if (line.find('\t') != std::string::npos) {
        auto cols = split_char(line, '\t');
        if (cols.size() <= 9) return false;
        std::string qname = trim(cols[9]);
        if (qname.empty() || qname == "-") return false;
        ev.qname = qname;

        double ts = 0.0;
        if (try_parse_double(cols[0], ts)) ev.timestamp_sec = ts;

        if (cols.size() > 13) {
            std::string qt = trim(cols[13]);
            if (!qt.empty() && qt != "-") ev.qtype = to_upper(qt);
        }
        if (cols.size() > 15) {
            std::string rc = trim(cols[15]);
            if (!rc.empty() && rc != "-") {
                ev.rcode = parse_rcode_value(rc);
            } else if (cols.size() > 16) {
                ev.rcode = parse_rcode_value(cols[16]);
            }
        }
        ev.payload_bytes = ev.qname.size();
        return true;
    }

    // Format 3: Simple CSV (qname,qtype,rcode,payload_bytes,timestamp_sec)
    if (trimmed.find(',') != std::string::npos) {
        auto cols = split_char(trimmed, ',');
        if (cols.empty()) return false;
        std::string qname = trim(cols[0]);
        if (qname.empty()) return false;

        std::string qlow = to_lower(qname);
        if ((qlow == "qname" || qlow == "query") && cols.size() > 1) {
            std::string h1 = to_lower(trim(cols[1]));
            if (h1 == "qtype" || h1 == "qtype_name" || h1 == "type") return false; // CSV header
        }

        ev.qname = qname;
        if (cols.size() > 1) ev.qtype = to_upper(trim(cols[1]));
        if (cols.size() > 2) ev.rcode = parse_rcode_value(cols[2]);

        double pbytes = 0.0;
        if (cols.size() > 3 && try_parse_double(cols[3], pbytes) && pbytes >= 0.0) {
            ev.payload_bytes = static_cast<size_t>(pbytes);
        } else {
            ev.payload_bytes = ev.qname.size();
        }

        double ts = 0.0;
        if (cols.size() > 4 && try_parse_double(cols[4], ts)) {
            ev.timestamp_sec = ts;
        }
        return true;
    }

    return false;
}

std::string strip_mx_preference(const std::string& raw) {
    std::string s = trim(raw);
    size_t pos = 0;
    while (pos < s.size() && std::isdigit(static_cast<unsigned char>(s[pos]))) ++pos;
    if (pos > 0 && pos < s.size() && std::isspace(static_cast<unsigned char>(s[pos]))) {
        return normalize_domain(s.substr(pos));
    }
    return normalize_domain(s);
}

std::string random_nx_label(const std::string& domain) {
    std::random_device rd;
    std::mt19937_64 rng(rd());
    uint64_t val = rng();
    std::ostringstream out;
    out << "wdns-nx-" << std::hex << val << "." << domain;
    return out.str();
}

double percentile_95(std::vector<double> values) {
    if (values.empty()) return 0.0;
    std::sort(values.begin(), values.end());
    const double idx = 0.95 * static_cast<double>(values.size() - 1);
    const size_t lo = static_cast<size_t>(std::floor(idx));
    const size_t hi = (std::min)(lo + 1, values.size() - 1);
    const double frac = idx - static_cast<double>(lo);
    return values[lo] + frac * (values[hi] - values[lo]);
}

bool write_text_file(const std::string& out_path, const std::string& content) {
    if (out_path.empty()) return false;
    return atomic_write_private(std::filesystem::path(out_path), content);
}

std::string serialize_baseline_snapshot(const BaselineSnapshot& snap) {
    std::ostringstream out;
    out << "{"
        << "\"target\":\"" << json_escape(snap.target) << "\""
        << ",\"vantage\":\"" << json_escape(snap.vantage) << "\""
        << ",\"nxdomain_ratio\":" << format_double(snap.nxdomain_ratio)
        << ",\"median_rtt_ms\":" << format_double(snap.median_rtt_ms)
        << ",\"mad_rtt_ms\":" << format_double(snap.mad_rtt_ms)
        << ",\"entropy_p95\":" << format_double(snap.entropy_p95)
        << ",\"median_ttl\":" << format_double(snap.median_ttl)
        << ",\"qtype_dist\":[";
    for (size_t i = 0; i < snap.qtype_dist.size(); ++i) {
        if (i > 0) out << ",";
        out << format_double(snap.qtype_dist[i]);
    }
    out << "]}";
    return out.str();
}

ProbeOutcome classify_obs_failure(const Observation& obs) {
    if (!obs.message.parse_error.empty()) return ProbeOutcome::ParseError;
    if (obs.message.flags.tc) return ProbeOutcome::Truncated;
    if (obs.ok) {
        if (obs.message.flags.rcode == 2) return ProbeOutcome::ServFail;
        if (obs.message.flags.rcode == 5) return ProbeOutcome::Refused;
    }
    return ProbeOutcome::Timeout;
}

} // namespace

// ---------------------------------------------------------------------------
// 1. Policy & Allowlist Loaders
// ---------------------------------------------------------------------------

std::vector<std::string> parse_sinkhole_list(const std::string& csv) {
    std::vector<std::string> out;
    size_t pos = 0;
    while (pos < csv.size()) {
        while (pos < csv.size() &&
               (csv[pos] == ',' || csv[pos] == ';' || std::isspace(static_cast<unsigned char>(csv[pos])))) {
            ++pos;
        }
        size_t start = pos;
        while (pos < csv.size() &&
               csv[pos] != ',' && csv[pos] != ';' && !std::isspace(static_cast<unsigned char>(csv[pos]))) {
            ++pos;
        }
        if (pos > start) {
            std::string tok = trim(csv.substr(start, pos - start));
            if (!tok.empty()) out.push_back(tok);
        }
    }
    return out;
}

std::vector<SuppressionRule> load_suppression_file(const std::string& path) {
    std::vector<SuppressionRule> rules;
    if (path.empty()) return rules;
    std::error_code ec;
    const uint64_t fsz = std::filesystem::file_size(path, ec);
    if (!ec && fsz > kMaxStateFileBytes) return rules;
    std::ifstream in(path);
    if (!in.is_open()) return rules;

    std::ostringstream buf;
    buf << in.rdbuf();
    std::string content = buf.str();
    std::string trimmed = trim(content);
    if (trimmed.empty()) return rules;

    // Minimal JSON array parser: [{"rule_id":..., "domain_pattern":..., "expires_utc":..., "justification":...}]
    if (trimmed[0] == '[') {
        size_t pos = 1;
        while (pos < trimmed.size()) {
            skip_ws(trimmed, pos);
            if (pos >= trimmed.size() || trimmed[pos] == ']') break;
            if (trimmed[pos] == ',') {
                ++pos;
                continue;
            }
            if (trimmed[pos] != '{') break;
            std::map<std::string, std::string> str_fields;
            std::map<std::string, std::string> raw_fields;
            if (!parse_json_object_fields(trimmed, pos, str_fields, raw_fields)) break;
            SuppressionRule r;
            r.rule_id = trim(str_fields["rule_id"]);
            r.domain_pattern = trim(str_fields["domain_pattern"]);
            r.expires_utc = trim(str_fields["expires_utc"]);
            r.justification = trim(str_fields["justification"]);
            if (!r.rule_id.empty() && !r.domain_pattern.empty()) {
                rules.push_back(std::move(r));
            }
        }
        return rules;
    }

    // Line-based parser: <rule_id> <domain_pattern> <expires_utc> <justification...>
    std::istringstream lines(content);
    std::string line;
    bool too_long = false;
    while (read_line_capped(lines, line, kMaxLineBytes, too_long)) {
        if (too_long) continue;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        std::string t = trim(line);
        if (t.empty() || t[0] == '#' || (t.size() >= 2 && t[0] == '/' && t[1] == '/')) continue;

        std::istringstream ls(t);
        SuppressionRule r;
        if (!(ls >> r.rule_id >> r.domain_pattern >> r.expires_utc)) continue;
        if (r.expires_utc == "-" || to_lower(r.expires_utc) == "none") r.expires_utc.clear();
        std::string rest;
        std::getline(ls, rest);
        r.justification = trim(rest);
        if (!r.rule_id.empty() && !r.domain_pattern.empty()) {
            rules.push_back(std::move(r));
        }
    }
    return rules;
}

// ---------------------------------------------------------------------------
// 2. Passive Log Ingest into TunnelingGuard::TunnelWindow
// ---------------------------------------------------------------------------

TunnelWindowReport run_tunnel_stream_scan(std::istream& in) {
    TunnelWindow window;
    std::string line;
    bool too_long = false;
    while (read_line_capped(in, line, kMaxLineBytes, too_long)) {
        if (too_long) continue;
        TunnelQueryEvent ev;
        if (parse_tunnel_event_line(line, ev)) {
            window.observe(ev);
        }
    }
    return window.evaluate(true);
}

TunnelWindowReport run_tunnel_log_scan(const std::string& path, bool* file_ok) {
    std::ifstream in(path);
    if (!in.is_open()) {
        if (file_ok) *file_ok = false;
        TunnelWindow empty;
        return empty.evaluate(true);
    }
    if (file_ok) *file_ok = true;
    return run_tunnel_stream_scan(in);
}

// ---------------------------------------------------------------------------
// 3. Live DnsKnowledgeGraph Builder
// ---------------------------------------------------------------------------

LiveKgResult build_kg_from_records(const std::string& domain,
                                   const std::vector<LiveKgRecord>& records,
                                   const std::vector<std::string>& sinkholes,
                                   int64_t now_sec) {
    LiveKgResult result;
    result.domain = normalize_domain(domain);
    const int64_t ts_now = (now_sec > 0) ? now_sec : static_cast<int64_t>(std::time(nullptr));

    if (!result.domain.empty()) {
        result.graph.upsert_node(KgNodeType::Domain, result.domain, 0.0, ts_now, false);
    }

    for (const auto& rec : records) {
        const std::string owner = normalize_domain(rec.qname.empty() ? result.domain : rec.qname);
        if (owner.empty()) continue;
        const int64_t ts = (rec.timestamp_sec > 0) ? rec.timestamp_sec : ts_now;
        const uint32_t owner_id = result.graph.upsert_node(KgNodeType::Domain, owner, 0.0, ts, false);

        const std::string res_name = trim(rec.resolver);
        if (!res_name.empty()) {
            const uint32_t res_id = result.graph.upsert_node(KgNodeType::Resolver, res_name, 0.0, ts, true);
            result.graph.add_edge(owner_id, res_id, KgEdgeType::ObservedBy, 1.0, 1.0, ts, res_name);
        }

        const std::string val = trim(rec.value);
        if (val.empty()) continue;

        if (rec.qtype == DNS_TYPE_A) {
            const bool is_sink = is_authorized_sinkhole(val, sinkholes);
            if (is_sink) ++result.sinkholes_matched;
            const uint32_t ip_id = result.graph.upsert_node(KgNodeType::IPv4, val, 0.0, ts, is_sink);
            result.graph.add_edge(owner_id, ip_id, KgEdgeType::ResolvesTo, 1.0, 1.0, ts, res_name);
            const std::string sub = ipv4_slash24(val);
            if (!sub.empty()) {
                const uint32_t sub_id = result.graph.upsert_node(KgNodeType::Subnet24, sub, 0.0, ts, is_sink);
                result.graph.add_edge(ip_id, sub_id, KgEdgeType::InSubnet, 1.0, 1.0, ts, res_name);
            }
        } else if (rec.qtype == DNS_TYPE_AAAA) {
            const std::string ip6 = to_lower(val);
            const bool is_sink = is_authorized_sinkhole(ip6, sinkholes);
            if (is_sink) ++result.sinkholes_matched;
            const uint32_t ip6_id = result.graph.upsert_node(KgNodeType::IPv6, ip6, 0.0, ts, is_sink);
            result.graph.add_edge(owner_id, ip6_id, KgEdgeType::ResolvesTo, 1.0, 1.0, ts, res_name);
        } else if (rec.qtype == DNS_TYPE_NS) {
            const std::string ns = normalize_domain(val);
            if (!ns.empty()) {
                const uint32_t ns_id = result.graph.upsert_node(KgNodeType::Nameserver, ns, 0.0, ts, false);
                result.graph.add_edge(owner_id, ns_id, KgEdgeType::DelegatesTo, 1.0, 1.0, ts, res_name);
            }
        } else if (rec.qtype == DNS_TYPE_MX) {
            const std::string mx = strip_mx_preference(val);
            if (!mx.empty()) {
                const uint32_t mx_id = result.graph.upsert_node(KgNodeType::MailExchange, mx, 0.0, ts, false);
                result.graph.add_edge(owner_id, mx_id, KgEdgeType::UsesMx, 1.0, 1.0, ts, res_name);
            }
        } else if (rec.qtype == DNS_TYPE_CNAME) {
            const std::string cname = normalize_domain(val);
            if (!cname.empty()) {
                const uint32_t cn_id = result.graph.upsert_node(KgNodeType::CnameTarget, cname, 0.0, ts, false);
                result.graph.add_edge(owner_id, cn_id, KgEdgeType::AliasesTo, 1.0, 1.0, ts, res_name);
            }
        }
    }

    result.edges_added = static_cast<int>(result.graph.edge_count());
    result.summary_json = result.graph.to_summary_json(ts_now);
    result.stix_bundle_json = result.graph.export_stix_sro_bundle(0.5);
    return result;
}

LiveKgResult build_live_kg(const std::string& domain,
                           const std::vector<std::string>& resolvers,
                           const std::vector<std::string>& sinkholes) {
    constexpr size_t kMaxResolvers = 3;
    const std::string norm_domain = normalize_domain(domain);
    const uint16_t kQueryTypes[] = {
        DNS_TYPE_A,
        DNS_TYPE_AAAA,
        DNS_TYPE_NS,
        DNS_TYPE_MX,
        DNS_TYPE_CNAME
    };

    std::vector<std::string> clean_resolvers;
    for (const auto& r : resolvers) {
        std::string t = trim(r);
        if (!t.empty()) clean_resolvers.push_back(t);
        if (clean_resolvers.size() >= kMaxResolvers) break;
    }

    ResolverEngine engine;
    std::vector<LiveKgRecord> records;
    int queries_sent = 0;

    if (!norm_domain.empty()) {
        for (const auto& res_ip : clean_resolvers) {
            for (uint16_t qt : kQueryTypes) {
                ++queries_sent;
                Observation obs = engine.query(norm_domain, qt, res_ip, TransportKind::Udp, false);
                if (!obs.ok || !obs.message.parse_error.empty()) continue;
                const int64_t ts_sec = (obs.unix_ms > 0)
                    ? static_cast<int64_t>(obs.unix_ms / 1000)
                    : static_cast<int64_t>(std::time(nullptr));
                for (const auto& ans : obs.message.answers) {
                    LiveKgRecord rec;
                    rec.qname = norm_domain;
                    rec.qtype = ans.type;
                    rec.value = ans.value;
                    rec.resolver = res_ip;
                    rec.timestamp_sec = ts_sec;
                    rec.ttl = ans.ttl;
                    records.push_back(std::move(rec));
                }
            }
        }
    }

    LiveKgResult result = build_kg_from_records(norm_domain, records, sinkholes);
    result.queries_sent = queries_sent;
    return result;
}

// ---------------------------------------------------------------------------
// 4. Baseline Persistence & DriftDetector Integration
// ---------------------------------------------------------------------------

std::string default_baseline_path(const std::string& domain) {
    const std::string safe_dom = sanitize_domain_filename(domain);
    const char* home = std::getenv("HOME");
    if (!home || *home == '\0') {
        home = std::getenv("USERPROFILE");
    }
    std::filesystem::path base = (home && *home != '\0') ? std::filesystem::path(home) : std::filesystem::path(".");
    std::filesystem::path full = base / ".whitedns" / "baselines" / (safe_dom + ".jsonl");
    return full.string();
}

bool save_baseline_snapshot(const std::string& path, const BaselineSnapshot& snap) {
    if (path.empty()) return false;
    std::filesystem::path p(path);
    std::string existing;
    {
        std::error_code ec;
        const uint64_t fsz = std::filesystem::file_size(p, ec);
        if (!ec && fsz <= kMaxStateFileBytes) {
            std::ifstream in(p, std::ios::binary);
            if (in.is_open()) {
                existing.resize(static_cast<size_t>(fsz));
                in.read(existing.data(), static_cast<std::streamsize>(fsz));
                existing.resize(static_cast<size_t>(in.gcount()));
            }
        }
    }
    existing += serialize_baseline_snapshot(snap);
    existing.push_back('\n');
    return atomic_write_private(p, existing);
}

std::vector<BaselineSnapshot> load_baseline_snapshots(const std::string& path) {
    std::vector<BaselineSnapshot> out;
    if (path.empty()) return out;
    std::error_code ec;
    const uint64_t fsz = std::filesystem::file_size(path, ec);
    if (!ec && fsz > kMaxStateFileBytes) return out;
    std::ifstream in(path);
    if (!in.is_open()) return out;

    std::string line;
    bool too_long = false;
    while (read_line_capped(in, line, kMaxLineBytes, too_long)) {
        if (too_long) continue;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        std::string t = trim(line);
        if (t.empty() || t[0] == '#') continue;

        size_t pos = 0;
        std::map<std::string, std::string> str_fields;
        std::map<std::string, std::string> raw_fields;
        if (!parse_json_object_fields(t, pos, str_fields, raw_fields)) continue;

        BaselineSnapshot snap;
        snap.target = str_fields["target"];
        snap.vantage = str_fields["vantage"];
        try_parse_double(raw_fields["nxdomain_ratio"], snap.nxdomain_ratio);
        try_parse_double(raw_fields["median_rtt_ms"], snap.median_rtt_ms);
        try_parse_double(raw_fields["mad_rtt_ms"], snap.mad_rtt_ms);
        try_parse_double(raw_fields["entropy_p95"], snap.entropy_p95);
        try_parse_double(raw_fields["median_ttl"], snap.median_ttl);
        auto qdit = raw_fields.find("qtype_dist");
        if (qdit != raw_fields.end()) {
            parse_json_double_array(qdit->second, snap.qtype_dist);
        }
        out.push_back(std::move(snap));
    }
    return out;
}

LiveDriftReport run_live_drift_check(const std::string& domain,
                                     const std::string& resolver,
                                     const std::string& baseline_path_override) {
    LiveDriftReport report;
    report.domain = normalize_domain(domain);
    report.resolver = trim(resolver).empty() ? "8.8.8.8" : trim(resolver);
    report.baseline_path = baseline_path_override.empty()
        ? default_baseline_path(report.domain)
        : baseline_path_override;

    const std::vector<BaselineSnapshot> history = load_baseline_snapshots(report.baseline_path);
    report.history_count = static_cast<int>(history.size());

    report.current.target = report.domain;
    report.current.vantage = report.resolver;

    if (report.domain.empty()) {
        report.probe_outcome = ProbeOutcome::ParseError;
        report.non_dismissal = classify_probe_outcome(report.probe_outcome, true);
        return report;
    }

    ResolverEngine engine;
    const Observation obs_a = engine.query(report.domain, DNS_TYPE_A, report.resolver, TransportKind::Udp, false);
    const Observation obs_ns = engine.query(report.domain, DNS_TYPE_NS, report.resolver, TransportKind::Udp, false);
    const Observation obs_txt = engine.query(report.domain, DNS_TYPE_TXT, report.resolver, TransportKind::Udp, false);
    const Observation obs_nx = engine.query(random_nx_label(report.domain), DNS_TYPE_A, report.resolver, TransportKind::Udp, false);

    std::vector<double> rtts;
    std::vector<double> ttls;
    std::vector<double> entropies;
    int ok_probes = 0;
    int nx_probes = 0;

    auto collect = [&](const Observation& obs, bool is_nx_probe) {
        if (!obs.ok || !obs.message.parse_error.empty()) return;
        ++ok_probes;
        rtts.push_back(static_cast<double>(obs.rtt.count()));
        if (obs.message.flags.rcode == 3) ++nx_probes;
        if (!is_nx_probe) {
            for (const auto& ans : obs.message.answers) {
                ttls.push_back(static_cast<double>(ans.ttl));
                if (!ans.value.empty()) entropies.push_back(shannon_entropy(ans.value));
            }
        }
    };
    collect(obs_a, false);
    collect(obs_ns, false);
    collect(obs_txt, false);
    collect(obs_nx, true);

    // Non-dismissal classification across core probes + NX probe.
    ProbeOutcome outcome = ProbeOutcome::Ok;
    const Observation* core_probes[] = { &obs_a, &obs_ns, &obs_txt };
    for (const Observation* p : core_probes) {
        if (!p->ok || !p->message.parse_error.empty() || p->message.flags.tc ||
            p->message.flags.rcode == 2 || p->message.flags.rcode == 5) {
            outcome = classify_obs_failure(*p);
            break;
        }
    }
    if (outcome == ProbeOutcome::Ok && (!obs_nx.ok || !obs_nx.message.parse_error.empty() || obs_nx.message.flags.tc)) {
        outcome = classify_obs_failure(obs_nx);
    }
    if (outcome == ProbeOutcome::Ok && obs_a.message.flags.rcode == 0 && obs_a.message.answers.empty()) {
        outcome = ProbeOutcome::EmptyAnswer;
    }

    report.probe_outcome = outcome;
    report.non_dismissal = classify_probe_outcome(outcome, true);

    report.current.nxdomain_ratio = (ok_probes > 0)
        ? static_cast<double>(nx_probes) / static_cast<double>(ok_probes)
        : 0.0;
    report.current.median_rtt_ms = median_value(rtts);
    report.current.mad_rtt_ms = mad_value(rtts);
    report.current.median_ttl = median_value(ttls);
    report.current.entropy_p95 = percentile_95(entropies);

    const double a_cnt = obs_a.ok ? static_cast<double>(obs_a.message.answers.size()) : 0.0;
    const double ns_cnt = obs_ns.ok ? static_cast<double>(obs_ns.message.answers.size()) : 0.0;
    const double txt_cnt = obs_txt.ok ? static_cast<double>(obs_txt.message.answers.size()) : 0.0;
    const double nx_cnt = (obs_nx.ok && obs_nx.message.flags.rcode == 3) ? 1.0 : 0.0;
    const double total = a_cnt + ns_cnt + txt_cnt + nx_cnt;
    if (total > 0.0) {
        report.current.qtype_dist = { a_cnt / total, ns_cnt / total, txt_cnt / total, nx_cnt / total };
    } else {
        report.current.qtype_dist = { 0.0, 0.0, 0.0, 0.0 };
    }

    DriftDetector detector;
    if (!history.empty()) {
        detector.set_baseline(history.front());
        for (size_t i = 1; i < history.size(); ++i) {
            detector.evaluate(history[i]);
        }
        report.drift = detector.evaluate(report.current);
    } else {
        detector.set_baseline(report.current);
        report.drift = detector.evaluate(report.current);
    }

    // Append new snapshot ONLY when the probe succeeded cleanly.
    if (report.probe_outcome == ProbeOutcome::Ok) {
        save_baseline_snapshot(report.baseline_path, report.current);
    }

    return report;
}

// ---------------------------------------------------------------------------
// 5. Audit-to-SIEM Export Helpers
// ---------------------------------------------------------------------------

std::string export_indicators_stix_file(const std::vector<IndicatorRecord>& indicators,
                                        const std::string& out_path,
                                        bool confirmed_only) {
    const std::string bundle = export_stix21_bundle(indicators, confirmed_only);
    if (!write_text_file(out_path, bundle)) return "";
    return bundle;
}

std::string export_indicators_rpz_file(const std::string& rpz_zone,
                                       const std::vector<IndicatorRecord>& indicators,
                                       const std::string& out_path,
                                       bool confirmed_only) {
    const std::string rpz = export_bind_rpz(rpz_zone, indicators, confirmed_only);
    if (!write_text_file(out_path, rpz)) return "";
    return rpz;
}

} // namespace whitedns::core
