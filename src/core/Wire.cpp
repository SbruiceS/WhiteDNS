#include "whitedns/core/Wire.h"

#include "whitedns/IanaDns.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <stdexcept>

namespace whitedns {
namespace core {
namespace {

void write_u16(std::vector<uint8_t>& out, uint16_t value) {
    out.push_back(static_cast<uint8_t>(value >> 8));
    out.push_back(static_cast<uint8_t>(value & 0xff));
}

void write_u32(std::vector<uint8_t>& out, uint32_t value) {
    write_u16(out, static_cast<uint16_t>(value >> 16));
    write_u16(out, static_cast<uint16_t>(value & 0xffff));
}

uint16_t read_u16(const std::vector<uint8_t>& data, size_t offset) {
    if (offset > data.size() || data.size() - offset < 2) throw std::runtime_error("parse/short");
    return static_cast<uint16_t>((data[offset] << 8) | data[offset + 1]);
}

uint32_t read_u32(const std::vector<uint8_t>& data, size_t offset) {
    if (offset > data.size() || data.size() - offset < 4) throw std::runtime_error("parse/short");
    return (static_cast<uint32_t>(read_u16(data, offset)) << 16) | read_u16(data, offset + 2);
}

std::string normalize_qname(std::string s) {
    while (!s.empty() && s.back() == '.') s.pop_back();
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return s.empty() ? "." : s;
}

bool is_ascii_alnum(unsigned char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
}

constexpr uint16_t kEdnsOptionCookie = 10;
constexpr uint16_t kEdnsOptionEde = 15;
constexpr uint16_t kDnsTypeSvcb = 64;
constexpr uint16_t kDnsTypeHttps = 65;

} // namespace

std::vector<uint8_t> encode_qname(const std::string& name) {
    std::string n = name;
    while (!n.empty() && n.back() == '.') n.pop_back();
    if (n.size() > 253) throw std::runtime_error("parse/name-too-long");
    std::vector<uint8_t> out;
    if (n.empty()) {
        out.push_back(0);
        return out;
    }
    size_t start = 0;
    while (start < n.size()) {
        size_t end = n.find('.', start);
        if (end == std::string::npos) end = n.size();
        size_t len = end - start;
        if (len == 0 || len > 63) throw std::runtime_error("parse/bad-label");
        out.push_back(static_cast<uint8_t>(len));
        out.insert(out.end(), n.begin() + static_cast<std::ptrdiff_t>(start),
                   n.begin() + static_cast<std::ptrdiff_t>(end));
        start = end + 1;
    }
    out.push_back(0);
    return out;
}

std::string decode_qname(const std::vector<uint8_t>& packet, size_t& offset, int jumps) {
    if (jumps > 20) throw std::runtime_error("parse/pointer-loop");
    std::string name;
    size_t cursor = offset;
    size_t wire_len = 0;
    bool jumped = false;
    int local_jumps = jumps;

    while (cursor < packet.size()) {
        uint8_t len = packet[cursor];
        if ((len & 0xc0) == 0xc0) {
            if (cursor + 1 >= packet.size()) throw std::runtime_error("parse/bad-pointer");
            uint16_t pointer = static_cast<uint16_t>(((len & 0x3f) << 8) | packet[cursor + 1]);
            // RFC 1035: compression pointers must target prior octets (reject self & forward jumps).
            if (pointer >= packet.size() || pointer >= cursor) {
                throw std::runtime_error("parse/bad-pointer");
            }
            if (local_jumps >= 20) throw std::runtime_error("parse/pointer-loop");
            if (!jumped) {
                offset = cursor + 2;
                jumped = true;
            }
            ++local_jumps;
            cursor = pointer;
            continue;
        }
        if (len == 0) {
            if (wire_len + 1 > 255) throw std::runtime_error("parse/name-too-long");
            if (!jumped) offset = cursor + 1;
            return name.empty() ? "." : name;
        }
        if (len > 63) throw std::runtime_error("parse/bad-label");
        wire_len += static_cast<size_t>(len) + 1;
        if (wire_len + 1 > 255) throw std::runtime_error("parse/name-too-long");
        ++cursor;
        if (len > packet.size() - cursor) throw std::runtime_error("parse/short");
        if (!name.empty()) name.push_back('.');
        name.append(reinterpret_cast<const char*>(&packet[cursor]), len);
        cursor += len;
    }
    throw std::runtime_error("parse/unterminated-name");
}

std::vector<uint8_t> build_query_message(const std::string& qname,
                                         uint16_t qtype,
                                         uint16_t id,
                                         bool recursion_desired,
                                         bool edns_dnssec_ok) {
    std::vector<uint8_t> packet;
    write_u16(packet, id);
    write_u16(packet, recursion_desired ? 0x0100 : 0x0000);
    write_u16(packet, 1);
    write_u16(packet, 0);
    write_u16(packet, 0);
    write_u16(packet, edns_dnssec_ok ? 1 : 0);
    auto name = encode_qname(qname);
    packet.insert(packet.end(), name.begin(), name.end());
    write_u16(packet, qtype);
    write_u16(packet, 1);
    if (edns_dnssec_ok) {
        packet.push_back(0);
        write_u16(packet, 41);
        write_u16(packet, 1232);
        write_u32(packet, 0x00008000);
        write_u16(packet, 0);
    }
    return packet;
}

std::vector<uint8_t> build_edns_cookie_opt(const std::vector<uint8_t>& client_cookie,
                                           const std::vector<uint8_t>& server_cookie) {
    if (client_cookie.size() != 8) {
        throw std::runtime_error("edns/bad-client-cookie");
    }
    if (!server_cookie.empty() && (server_cookie.size() < 8 || server_cookie.size() > 32)) {
        throw std::runtime_error("edns/bad-server-cookie");
    }
    std::vector<uint8_t> out;
    out.reserve(4 + client_cookie.size() + server_cookie.size());
    write_u16(out, kEdnsOptionCookie);
    write_u16(out, static_cast<uint16_t>(client_cookie.size() + server_cookie.size()));
    out.insert(out.end(), client_cookie.begin(), client_cookie.end());
    out.insert(out.end(), server_cookie.begin(), server_cookie.end());
    return out;
}

const char* ede_code_name(uint16_t code) {
    switch (code) {
        case 0: return "Other";
        case 1: return "Unsupported DNSKEY Algorithm";
        case 2: return "Unsupported DS Digest Type";
        case 3: return "Stale Answer";
        case 4: return "Forged Answer";
        case 5: return "DNSSEC Indeterminate";
        case 6: return "DNSSEC Bogus";
        case 7: return "Signature Expired";
        case 8: return "Signature Not Yet Valid";
        case 9: return "DNSKEY Missing";
        case 10: return "RRSIGs Missing";
        case 11: return "No Zone Key Bit Set";
        case 12: return "NSEC Missing";
        case 13: return "Cached Error";
        case 14: return "Not Ready";
        case 15: return "Blocked";
        case 16: return "Censored";
        case 17: return "Filtered";
        case 18: return "Prohibited";
        case 19: return "Stale NXDomain Answer";
        case 20: return "Not Authoritative";
        case 21: return "Not Supported";
        case 22: return "No Reachable Authority";
        case 23: return "Network Error";
        case 24: return "Invalid Data";
        case 25: return "Signature Expired before Valid";
        case 26: return "Too Early";
        case 27: return "Unsupported NSEC3 Iterations Value";
        case 28: return "Unable to conform to policy";
        case 29: return "Synthesized";
        default: return "Unknown";
    }
}

SvcbData parse_svcb_rdata(const std::vector<uint8_t>& rdata,
                          const std::vector<uint8_t>& packet) {
    (void)packet;
    SvcbData out;
    if (rdata.size() < 3) {
        out.error = "svcb/short";
        return out;
    }
    out.priority = read_u16(rdata, 0);
    size_t off = 2;
    size_t wire_len = 0;
    std::string target;
    bool terminated = false;
    while (off < rdata.size()) {
        uint8_t len = rdata[off++];
        if ((len & 0xc0) != 0) {
            out.error = "svcb/compressed-target";
            return out;
        }
        if (len == 0) {
            if (wire_len + 1 > 255) {
                out.error = "svcb/target-too-long";
                return out;
            }
            terminated = true;
            break;
        }
        if (len > 63) {
            out.error = "svcb/bad-target-label";
            return out;
        }
        wire_len += static_cast<size_t>(len) + 1;
        if (wire_len + 1 > 255) {
            out.error = "svcb/target-too-long";
            return out;
        }
        if (len > rdata.size() - off) {
            out.error = "svcb/short-target";
            return out;
        }
        if (!target.empty()) target.push_back('.');
        target.append(reinterpret_cast<const char*>(rdata.data() + off), len);
        off += len;
    }
    if (!terminated) {
        out.error = "svcb/unterminated-target";
        return out;
    }
    out.target_name = target.empty() ? "." : target;

    // RFC 9460 §2.4.2: AliasMode (SvcPriority == 0) ignores SvcParams.
    if (out.priority == 0) {
        out.valid = true;
        return out;
    }

    bool have_prev = false;
    uint16_t prev_key = 0;
    while (off < rdata.size()) {
        if (rdata.size() - off < 4) {
            out.error = "svcb/short-param";
            return out;
        }
        uint16_t key = read_u16(rdata, off);
        uint16_t vlen = read_u16(rdata, off + 2);
        off += 4;
        if (vlen > rdata.size() - off) {
            out.error = "svcb/param-overrun";
            return out;
        }
        if (have_prev && key <= prev_key) {
            out.error = (key == prev_key) ? "svcb/duplicate-param-key" : "svcb/param-order";
            return out;
        }
        have_prev = true;
        prev_key = key;

        if (key == 0 && (vlen == 0 || (vlen % 2) != 0)) {
            out.error = "svcb/bad-mandatory";
            return out;
        }
        if (key == 1) {
            size_t p = off;
            size_t end = off + vlen;
            if (vlen == 0) {
                out.error = "svcb/bad-alpn";
                return out;
            }
            while (p < end) {
                uint8_t alen = rdata[p++];
                if (alen == 0 || alen > end - p) {
                    out.error = "svcb/bad-alpn";
                    return out;
                }
                p += alen;
            }
        }
        if (key == 2 && vlen != 0) {
            out.error = "svcb/bad-no-default-alpn";
            return out;
        }
        if (key == 3 && vlen != 2) {
            out.error = "svcb/bad-port";
            return out;
        }
        if (key == 4 && (vlen == 0 || (vlen % 4) != 0)) {
            out.error = "svcb/bad-ipv4hint";
            return out;
        }
        if (key == 6 && (vlen == 0 || (vlen % 16) != 0)) {
            out.error = "svcb/bad-ipv6hint";
            return out;
        }

        SvcbParam param;
        param.key = key;
        param.value.assign(rdata.begin() + static_cast<std::ptrdiff_t>(off),
                           rdata.begin() + static_cast<std::ptrdiff_t>(off + vlen));
        out.params.push_back(std::move(param));
        off += vlen;
    }

    out.valid = true;
    return out;
}

CaaData parse_caa_rdata(const std::vector<uint8_t>& rdata) {
    CaaData out;
    if (rdata.size() < 2) {
        out.error = "caa/short";
        return out;
    }
    out.flags = rdata[0];
    uint8_t tag_len = rdata[1];
    if (tag_len == 0) {
        out.error = "caa/empty-tag";
        return out;
    }
    if (static_cast<size_t>(tag_len) > rdata.size() - 2) {
        out.error = "caa/short-tag";
        return out;
    }
    for (size_t i = 0; i < tag_len; ++i) {
        if (!is_ascii_alnum(rdata[2 + i])) {
            out.error = "caa/bad-tag";
            return out;
        }
    }
    out.tag.assign(reinterpret_cast<const char*>(rdata.data() + 2), tag_len);
    out.value.assign(reinterpret_cast<const char*>(rdata.data() + 2 + tag_len),
                     rdata.size() - 2 - tag_len);
    out.valid = true;
    return out;
}

bool validate_response_echo(const Message& query,
                            const Message& response,
                            std::string* reason) {
    auto fail = [&](const std::string& msg) {
        if (reason) *reason = msg;
        return false;
    };
    if (!response.parse_error.empty()) {
        return fail("parse-error: " + response.parse_error);
    }
    if (!response.flags.qr) {
        return fail("qr-not-set");
    }
    if (query.id != response.id) {
        return fail("txid-mismatch");
    }
    if (normalize_qname(query.question.qname) != normalize_qname(response.question.qname)) {
        return fail("qname-mismatch");
    }
    if (query.question.qtype != response.question.qtype) {
        return fail("qtype-mismatch");
    }
    if (query.question.qclass != response.question.qclass) {
        return fail("qclass-mismatch");
    }
    if (reason) reason->clear();
    return true;
}

Message parse_message(const std::vector<uint8_t>& packet) {
    Message msg;
    if (packet.size() < 12) {
        msg.parse_error = "parse/short";
        return msg;
    }
    try {
        msg.id = read_u16(packet, 0);
        uint16_t flags = read_u16(packet, 2);
        msg.flags.qr = (flags & 0x8000) != 0;
        msg.flags.opcode = static_cast<uint8_t>((flags >> 11) & 0x0f);
        msg.flags.aa = (flags & 0x0400) != 0;
        msg.flags.tc = (flags & 0x0200) != 0;
        msg.flags.rd = (flags & 0x0100) != 0;
        msg.flags.ra = (flags & 0x0080) != 0;
        msg.flags.ad = (flags & 0x0020) != 0;
        msg.flags.cd = (flags & 0x0010) != 0;
        msg.flags.rcode = flags & 0x000f;

        uint16_t qd = read_u16(packet, 4);
        uint16_t an = read_u16(packet, 6);
        uint16_t ns = read_u16(packet, 8);
        uint16_t ar = read_u16(packet, 10);
        size_t offset = 12;

        if (qd > 0) {
            msg.question.qname = decode_qname(packet, offset);
            msg.question.qtype = read_u16(packet, offset);
            offset += 2;
            msg.question.qclass = read_u16(packet, offset);
            offset += 2;
            for (uint16_t i = 1; i < qd; ++i) {
                decode_qname(packet, offset);
                if (offset > packet.size() || packet.size() - offset < 4) {
                    throw std::runtime_error("parse/short-question");
                }
                offset += 4;
            }
        }

        auto section = [&](uint16_t count, std::vector<DnsRecord>& out) {
            for (uint16_t i = 0; i < count; ++i) {
                decode_qname(packet, offset);
                DnsRecord rec;
                rec.type = read_u16(packet, offset);
                offset += 2;
                uint16_t rr_class = read_u16(packet, offset);
                offset += 2;
                rec.ttl = read_u32(packet, offset);
                offset += 4;
                uint16_t rdlen = read_u16(packet, offset);
                offset += 2;
                if (rdlen > packet.size() - offset) throw std::runtime_error("parse/short-rdata");
                rec.rdata.assign(packet.begin() + static_cast<std::ptrdiff_t>(offset),
                                 packet.begin() + static_cast<std::ptrdiff_t>(offset + rdlen));
                rec.type_name = dns_type_to_string(rec.type);
                size_t name_at = offset;
                if (rec.type == 41) {
                    // RFC 6891: CLASS carries sender's UDP payload size; TTL carries ext-rcode, version, DO.
                    msg.has_edns = true;
                    msg.edns_udp_payload = rr_class;
                    msg.edns_extended_rcode = static_cast<uint8_t>((rec.ttl >> 24) & 0xff);
                    msg.edns_version = static_cast<uint8_t>((rec.ttl >> 16) & 0xff);
                    msg.dnssec_ok = (rec.ttl & 0x00008000u) != 0;
                    msg.flags.rcode = static_cast<uint16_t>(
                        (static_cast<uint16_t>(msg.edns_extended_rcode) << 4) |
                        (msg.flags.rcode & 0x000f));

                    size_t opt_off = 0;
                    while (opt_off < rec.rdata.size()) {
                        if (rec.rdata.size() - opt_off < 4) {
                            throw std::runtime_error("parse/bad-edns-option");
                        }
                        uint16_t opt_code = read_u16(rec.rdata, opt_off);
                        uint16_t opt_len = read_u16(rec.rdata, opt_off + 2);
                        opt_off += 4;
                        if (opt_len > rec.rdata.size() - opt_off) {
                            throw std::runtime_error("parse/bad-edns-option");
                        }
                        EdnsOption opt;
                        opt.code = opt_code;
                        opt.data.assign(rec.rdata.begin() + static_cast<std::ptrdiff_t>(opt_off),
                                        rec.rdata.begin() + static_cast<std::ptrdiff_t>(opt_off + opt_len));
                        opt_off += opt_len;

                        if (opt.code == kEdnsOptionEde) {
                            if (opt.data.size() < 2) {
                                throw std::runtime_error("parse/bad-ede");
                            }
                            msg.ede.present = true;
                            msg.ede.info_code = read_u16(opt.data, 0);
                            msg.ede.extra_text.assign(
                                reinterpret_cast<const char*>(opt.data.data() + 2),
                                opt.data.size() - 2);
                        } else if (opt.code == kEdnsOptionCookie) {
                            if (opt.data.size() != 8 &&
                                (opt.data.size() < 16 || opt.data.size() > 40)) {
                                throw std::runtime_error("parse/bad-cookie");
                            }
                            msg.has_cookie = true;
                            msg.client_cookie.assign(opt.data.begin(), opt.data.begin() + 8);
                            msg.server_cookie.assign(opt.data.begin() + 8, opt.data.end());
                        }

                        msg.edns_options.push_back(std::move(opt));
                    }

                    offset += rdlen;
                    continue;
                }
                rec.value = rec.rdata.empty() ? "" : rec.type_name + "(" + std::to_string(rec.rdata.size()) + "B)";
                if (rec.type == DNS_TYPE_A && rec.rdata.size() == 4) {
                    rec.value = std::to_string(rec.rdata[0]) + "." + std::to_string(rec.rdata[1]) + "." +
                                std::to_string(rec.rdata[2]) + "." + std::to_string(rec.rdata[3]);
                } else if (rec.type == DNS_TYPE_AAAA && rec.rdata.size() == 16) {
                    char buf[64];
                    snprintf(buf, sizeof(buf),
                             "%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x",
                             rec.rdata[0], rec.rdata[1], rec.rdata[2], rec.rdata[3], rec.rdata[4], rec.rdata[5],
                             rec.rdata[6], rec.rdata[7], rec.rdata[8], rec.rdata[9], rec.rdata[10], rec.rdata[11],
                             rec.rdata[12], rec.rdata[13], rec.rdata[14], rec.rdata[15]);
                    rec.value = buf;
                } else if (rec.type == DNS_TYPE_NS || rec.type == DNS_TYPE_CNAME || rec.type == DNS_TYPE_PTR) {
                    try {
                        rec.value = decode_qname(packet, name_at);
                    } catch (...) {
                    }
                } else if (rec.type == DNS_TYPE_MX && rec.rdata.size() >= 3) {
                    uint16_t pref = static_cast<uint16_t>((rec.rdata[0] << 8) | rec.rdata[1]);
                    size_t n = name_at + 2;
                    try {
                        rec.value = std::to_string(pref) + " " + decode_qname(packet, n);
                    } catch (...) {
                        rec.value = std::to_string(pref);
                    }
                } else if (rec.type == DNS_TYPE_SOA && rec.rdata.size() >= 22) {
                    size_t n = name_at;
                    try {
                        auto mname = decode_qname(packet, n);
                        auto rname = decode_qname(packet, n);
                        rec.value = mname + " " + rname;
                    } catch (...) {
                    }
                } else if (rec.type == DNS_TYPE_TXT) {
                    std::string text;
                    size_t ti = 0;
                    while (ti < rec.rdata.size()) {
                        uint8_t len = rec.rdata[ti++];
                        if (len > rec.rdata.size() - ti) {
                            throw std::runtime_error("parse/invalid-rdata");
                        }
                        if (!text.empty()) text.push_back(' ');
                        text.append(reinterpret_cast<const char*>(rec.rdata.data() + ti), len);
                        ti += len;
                    }
                    rec.value = text;
                } else if (rec.type == kDnsTypeSvcb || rec.type == kDnsTypeHttps) {
                    SvcbData svcb = parse_svcb_rdata(rec.rdata, packet);
                    if (svcb.valid) {
                        rec.value = std::to_string(svcb.priority) + " " + svcb.target_name;
                    }
                } else if (rec.type == DNS_TYPE_CAA) {
                    CaaData caa = parse_caa_rdata(rec.rdata);
                    if (caa.valid) {
                        rec.value = std::to_string(caa.flags) + " " + caa.tag + " \"" + caa.value + "\"";
                    }
                }
                offset += rdlen;
                out.push_back(rec);
            }
        };

        section(an, msg.answers);
        section(ns, msg.authority);
        section(ar, msg.additional);
    } catch (const std::exception& ex) {
        msg.parse_error = ex.what();
    }
    return msg;
}

} // namespace core
} // namespace whitedns
