#include "whitedns/core/DnssecPath.h"

#include "whitedns/DnsTypes.h"
#include "whitedns/Dnssec.h"
#include "whitedns/IanaDns.h"
#include "whitedns/core/ResolverEngine.h"

#include <algorithm>
#include <cctype>
#include <ctime>
#include <iostream>
#include <set>

namespace whitedns {
namespace core {

namespace {

std::string rrsig_cover(const DnsRecord& rec) {
    if (rec.rdata.size() < 2) return rec.value.empty() ? "RRSIG" : rec.value;
    uint16_t covered = static_cast<uint16_t>((rec.rdata[0] << 8) | rec.rdata[1]);
    uint8_t algo = rec.rdata.size() > 2 ? rec.rdata[2] : 0;
    uint16_t tag = 0;
    if (rec.rdata.size() >= 18) tag = static_cast<uint16_t>((rec.rdata[16] << 8) | rec.rdata[17]);
    return std::string(dns_type_to_string(covered)) + " algo=" + std::to_string(algo) +
           " keytag=" + std::to_string(tag);
}

void collect(const Observation& obs, uint16_t type, std::vector<DnsRecord>& out) {
    for (const auto& r : obs.message.answers)
        if (r.type == type) out.push_back(r);
    for (const auto& r : obs.message.authority)
        if (r.type == type) out.push_back(r);
    for (const auto& r : obs.message.additional)
        if (r.type == type) out.push_back(r);
}

// RFC 4034 §4.1.2: check whether an NSEC/NSEC3 Type Bit Maps field contains target_type.
bool bitmap_has_type(const std::vector<uint8_t>& rdata, size_t offset, uint16_t target_type) {
    const uint8_t target_window = static_cast<uint8_t>(target_type >> 8);
    const uint8_t target_byte = static_cast<uint8_t>((target_type & 0xff) >> 3);
    const uint8_t target_mask = static_cast<uint8_t>(0x80 >> (target_type & 0x07));

    while (offset + 2 <= rdata.size()) {
        uint8_t window = rdata[offset];
        uint8_t len = rdata[offset + 1];
        offset += 2;
        if (len == 0 || len > 32 || offset + len > rdata.size()) return false;
        if (window == target_window && target_byte < len) {
            if ((rdata[offset + target_byte] & target_mask) != 0) return true;
        }
        offset += len;
    }
    return false;
}

// RFC 9824: Compact Denial of Existence signals NXDOMAIN using NXNAME (RRTYPE 128) in NSEC bitmap.
bool nsec_has_nxname(const std::vector<uint8_t>& rdata) {
    size_t offset = 0;
    while (offset < rdata.size()) {
        uint8_t label_len = rdata[offset++];
        if (label_len == 0) break;
        if ((label_len & 0xc0) == 0xc0) {
            if (offset >= rdata.size()) return false;
            offset++;
            break;
        }
        if (label_len > 63 || offset + label_len > rdata.size()) return false;
        offset += label_len;
    }
    return bitmap_has_type(rdata, offset, 128);
}

// RFC 5155: skip hash/flags/iterations/salt/next-hashed-owner-name to inspect NSEC3 bitmap for NXNAME.
bool nsec3_has_nxname(const std::vector<uint8_t>& rdata) {
    if (rdata.size() < 5) return false;
    size_t salt_len = rdata[4];
    size_t off = 5 + salt_len;
    if (off >= rdata.size()) return false;
    size_t hash_len = rdata[off++];
    off += hash_len;
    if (off >= rdata.size()) return false;
    return bitmap_has_type(rdata, off, 128);
}

int estimate_udp_wire_bytes(const Observation& obs) {
    size_t bytes = 12 + obs.qname.size() + 2 + 4;
    const size_t owner_est = obs.qname.size() + 2;
    auto add_rrs = [&](const std::vector<DnsRecord>& rrs) {
        for (const auto& r : rrs) {
            bytes += owner_est + 10 + r.rdata.size();
        }
    };
    add_rrs(obs.message.answers);
    add_rrs(obs.message.authority);
    add_rrs(obs.message.additional);
    if (obs.message.has_edns) bytes += 11;
    return static_cast<int>(bytes);
}

} // namespace

DnssecDiagnostic diagnose_dnssec_path(const DnssecPathReport& r) {
    DnssecDiagnostic d;
    d.max_dnskey_count = r.dnskey_count;
    d.max_udp_bytes = r.max_udp_response_bytes;

    // 1. Check SHA-1 deprecation (RFC 9905: algorithms 5 and 7).
    std::set<int> algs;
    for (uint8_t a : r.algorithms) algs.insert(static_cast<int>(a));
    for (const auto& cover : r.rrsig_covers) {
        auto pos = cover.find("algo=");
        if (pos == std::string::npos) continue;
        size_t i = pos + 5;
        int val = 0;
        bool has_digit = false;
        while (i < cover.size() && std::isdigit(static_cast<unsigned char>(cover[i]))) {
            val = val * 10 + (cover[i] - '0');
            has_digit = true;
            ++i;
        }
        if (has_digit) algs.insert(val);
    }
    if (algs.count(5) || algs.count(7)) {
        d.sha1_deprecated = true;
        d.warnings.push_back(
            "Deprecated SHA-1 DNSSEC algorithm detected (alg 5 RSASHA1 / alg 7 RSASHA1-NSEC3-SHA1; RFC 9905). Migrate to ECDSAP256SHA256 (13) or Ed25519 (15).");
    }

    // 2. Check NSEC3 iterations (RFC 9276 recommends iterations=0).
    if (r.nsec3_max_iterations > 0) {
        d.nsec3_high_iterations = true;
        d.warnings.push_back(
            "NSEC3 iterations=" + std::to_string(r.nsec3_max_iterations) +
            " exceeds RFC 9276 guidance (iterations=0 recommended to mitigate CPU exhaustion).");
    }

    // 3. Check Compact Denial of Existence / NXNAME (RFC 9824).
    std::string notes_low = r.notes;
    std::transform(notes_low.begin(), notes_low.end(), notes_low.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (r.has_nxname || notes_low.find("nxname") != std::string::npos ||
        notes_low.find("compact denial") != std::string::npos) {
        d.compact_denial_nxname = true;
        d.warnings.push_back(
            "Compact Denial of Existence (RFC 9824 NXNAME pseudo-type 128) observed; ensure downstream validators and parsers handle NXNAME without false NXDOMAIN/NODATA errors.");
    }

    // 4. Check >1232 B UDP fragmentation / amplification / PQC-readiness warning.
    if (r.max_udp_response_bytes > 1232) {
        d.oversized_udp_risk = true;
        d.warnings.push_back(
            "Estimated DNSSEC UDP response (" + std::to_string(r.max_udp_response_bytes) +
            " B) exceeds DNS Flag Day 2020 1232 B threshold (IP fragmentation, amplification, and PQC-readiness TCP-fallback risk).");
    }

    // 5. Key rollover transition detection (multiple KSK/ZSK DNSKEYs or multiple DS digests).
    std::set<uint16_t> unique_digests(r.ds_digests.begin(), r.ds_digests.end());
    bool key_rollover = (r.ksk_count > 1) || (r.zsk_count > 1) ||
                        (r.ksk_count == 0 && r.zsk_count == 0 && r.dnskey_count > 2);
    bool ds_rollover = (unique_digests.size() > 1) || (r.ds_count > 1);
    if (key_rollover || ds_rollover) {
        d.rollover_in_progress = true;
        d.warnings.push_back(
            "Possible DNSSEC key/DS rollover in progress (KSK=" + std::to_string(r.ksk_count) +
            " ZSK=" + std::to_string(r.zsk_count) +
            " DNSKEY=" + std::to_string(r.dnskey_count) +
            " DS=" + std::to_string(r.ds_count) +
            " digest_types=" + std::to_string(unique_digests.size()) + ").");
    }

    return d;
}

DnssecPathReport run_dnssec_path(const std::string& qname, const std::string& resolver) {
    DnssecPathReport report;
    report.qname = qname;
    ResolverEngine engine;
    const std::string res = resolver.empty() ? "8.8.8.8" : resolver;

    auto ds_o = engine.query(qname, DNS_TYPE_DS, res, TransportKind::Udp, true);
    auto key_o = engine.query(qname, DNS_TYPE_DNSKEY, res, TransportKind::Udp, true);
    auto sig_o = engine.query(qname, DNS_TYPE_RRSIG, res, TransportKind::Udp, true);
    auto nsec_o = engine.query(qname, DNS_TYPE_NSEC, res, TransportKind::Udp, true);
    auto n3_o = engine.query(qname, DNS_TYPE_NSEC3, res, TransportKind::Udp, true);
    auto a_o = engine.query(qname, DNS_TYPE_A, res, TransportKind::Udp, true);
    auto nx_o = engine.query("whitedns-p3-nx." + qname, DNS_TYPE_A, res, TransportKind::Udp, true);

    std::vector<DnsRecord> ds, keys, sigs, nsec, n3;
    collect(ds_o, DNS_TYPE_DS, ds);
    collect(key_o, DNS_TYPE_DNSKEY, keys);
    collect(sig_o, DNS_TYPE_RRSIG, sigs);
    collect(a_o, DNS_TYPE_RRSIG, sigs);
    collect(key_o, DNS_TYPE_RRSIG, sigs);
    collect(nsec_o, DNS_TYPE_NSEC, nsec);
    collect(nx_o, DNS_TYPE_NSEC, nsec);
    collect(n3_o, DNS_TYPE_NSEC3, n3);
    collect(nx_o, DNS_TYPE_NSEC3, n3);

    report.ds_count = static_cast<int>(ds.size());
    report.dnskey_count = static_cast<int>(keys.size());
    report.rrsig_count = static_cast<int>(sigs.size());
    report.ds_present = !ds.empty();
    report.dnskey_present = !keys.empty();
    report.rrsig_present = !sigs.empty();
    report.nsec_present = !nsec.empty();
    report.nsec3_present = !n3.empty();
    report.nx_has_nsec = nx_o.message.flags.rcode == 3 && (!nsec.empty() || !n3.empty());

    std::set<std::string> covers;
    for (const auto& s : sigs) covers.insert(rrsig_cover(s));
    for (const auto& c : covers) report.rrsig_covers.push_back(c);

    auto chain = validate_ds_dnskey_chain(qname, ds, keys, sigs);
    report.ds_matches_key = chain.ds_matches_key;
    report.chain_message = chain.message.empty() ? "(no DS/DNSKEY pair to hash)" : chain.message;

    std::set<int> tags;
    for (const auto& k : keys) {
        if (k.rdata.size() < 4) continue;
        uint32_t ac = 0;
        for (size_t i = 0; i < k.rdata.size(); ++i) ac += (i & 1) ? k.rdata[i] : (k.rdata[i] << 8);
        tags.insert(static_cast<int>(ac & 0xffff));
    }
    std::time_t now = std::time(nullptr);
    for (const auto& s : sigs) {
        if (s.rdata.size() < 18) continue;
        uint32_t exp = (s.rdata[4] << 24) | (s.rdata[5] << 16) | (s.rdata[6] << 8) | s.rdata[7];
        uint32_t inc = (s.rdata[8] << 24) | (s.rdata[9] << 16) | (s.rdata[10] << 8) | s.rdata[11];
        uint16_t tag = static_cast<uint16_t>((s.rdata[16] << 8) | s.rdata[17]);
        if (static_cast<std::time_t>(inc) <= now && now <= static_cast<std::time_t>(exp)) report.rrsig_in_window++;
        else report.rrsig_expired++;
        if (tags.count(tag)) report.rrsig_keytag_hit++;
    }
    std::vector<DnsRecord> a_set, ns_set, mx_set, txt_set, soa_set, aaaa_set;
    collect(a_o, DNS_TYPE_A, a_set);
    auto ns_o = engine.query(qname, DNS_TYPE_NS, res, TransportKind::Udp, true);
    auto mx_o = engine.query(qname, DNS_TYPE_MX, res, TransportKind::Udp, true);
    auto txt_o = engine.query(qname, DNS_TYPE_TXT, res, TransportKind::Udp, true);
    auto soa_o = engine.query(qname, DNS_TYPE_SOA, res, TransportKind::Udp, true);
    auto aaaa_o = engine.query(qname, DNS_TYPE_AAAA, res, TransportKind::Udp, true);
    collect(ns_o, DNS_TYPE_NS, ns_set);
    collect(mx_o, DNS_TYPE_MX, mx_set);
    collect(txt_o, DNS_TYPE_TXT, txt_set);
    collect(soa_o, DNS_TYPE_SOA, soa_set);
    collect(aaaa_o, DNS_TYPE_AAAA, aaaa_set);
    collect(ns_o, DNS_TYPE_RRSIG, sigs);
    collect(mx_o, DNS_TYPE_RRSIG, sigs);
    collect(txt_o, DNS_TYPE_RRSIG, sigs);
    collect(soa_o, DNS_TYPE_RRSIG, sigs);
    collect(aaaa_o, DNS_TYPE_RRSIG, sigs);
    report.sig_verified = verify_rrsig_over(qname, 48, keys, keys, sigs) +
                          verify_rrsig_over(qname, DNS_TYPE_A, a_set, keys, sigs) +
                          verify_rrsig_over(qname, DNS_TYPE_NS, ns_set, keys, sigs) +
                          verify_rrsig_over(qname, DNS_TYPE_MX, mx_set, keys, sigs) +
                          verify_rrsig_over(qname, DNS_TYPE_TXT, txt_set, keys, sigs) +
                          verify_rrsig_over(qname, DNS_TYPE_SOA, soa_set, keys, sigs) +
                          verify_rrsig_over(qname, DNS_TYPE_AAAA, aaaa_set, keys, sigs);

    if (chain.ds_matches_key && report.rrsig_in_window > 0 && report.rrsig_keytag_hit > 0) {
        report.klass = "CONFIRMED_BY_VALIDATION";
        report.notes = "DS digest matches a DNSKEY. sig_ok is RRSIG verification over DNSKEY, A, AAAA, NS, MX, TXT, and SOA (algorithms 8, 13, 15).";
    } else if (chain.ds_matches_key) {
        report.klass = "OBSERVATION";
        report.notes = "DS digest matches. RRSIG window or key tag did not confirm.";
    } else if (report.ds_present || report.dnskey_present || report.rrsig_present) {
        report.klass = "OBSERVATION";
        report.notes = "Presence is not validation. DS digest did not confirm.";
    } else {
        report.klass = "OBSERVATION";
        report.notes = "No DS, DNSKEY, or RRSIG on this resolver path.";
    }
    if (report.nx_has_nsec) {
        report.notes += " NXDOMAIN carried NSEC/NSEC3 in authority (authenticated-denial observation, not a full proof walk).";
    }

    // Populate additive DNSSEC diagnostic telemetry.
    std::set<uint8_t> algs;
    std::set<uint16_t> ds_digests;
    for (const auto& d : ds) {
        if (d.rdata.size() >= 4) {
            algs.insert(d.rdata[2]);
            ds_digests.insert(d.rdata[3]);
        }
    }
    for (const auto& k : keys) {
        if (k.rdata.size() >= 4) {
            uint16_t flags = static_cast<uint16_t>((k.rdata[0] << 8) | k.rdata[1]);
            algs.insert(k.rdata[3]);
            if (flags & 0x0001) report.ksk_count++;
            else if (flags & 0x0100) report.zsk_count++;
        }
    }
    for (const auto& s : sigs) {
        if (s.rdata.size() >= 3) algs.insert(s.rdata[2]);
    }
    report.algorithms.assign(algs.begin(), algs.end());
    report.ds_digests.assign(ds_digests.begin(), ds_digests.end());

    for (const auto& n : nsec) {
        if (nsec_has_nxname(n.rdata)) report.has_nxname = true;
    }
    for (const auto& n : n3) {
        if (n.rdata.size() >= 4) {
            int iters = static_cast<int>((n.rdata[2] << 8) | n.rdata[3]);
            if (iters > report.nsec3_max_iterations) report.nsec3_max_iterations = iters;
        }
        if (nsec3_has_nxname(n.rdata)) report.has_nxname = true;
    }

    int max_bytes = 0;
    for (const Observation* obs : {&ds_o, &key_o, &sig_o, &nsec_o, &n3_o, &a_o, &nx_o,
                                   &ns_o, &mx_o, &txt_o, &soa_o, &aaaa_o}) {
        int b = estimate_udp_wire_bytes(*obs);
        if (b > max_bytes) max_bytes = b;
    }
    report.max_udp_response_bytes = max_bytes;

    return report;
}

std::vector<std::string> walk_dnssec_chain(const std::string& qname, const std::string& resolver) {
    std::vector<std::string> hops;
    ResolverEngine engine;
    const std::string res = resolver.empty() ? "8.8.8.8" : resolver;
    std::string zone = qname;
    while (!zone.empty()) {
        auto ds = engine.query(zone, DNS_TYPE_DS, res, TransportKind::Udp, true);
        int n = 0;
        for (const auto& r : ds.message.answers) if (r.type == DNS_TYPE_DS) n++;
        hops.push_back(zone + " DS=" + std::to_string(n));
        auto dot = zone.find('.');
        if (dot == std::string::npos) break;
        zone = zone.substr(dot + 1);
        if (zone.empty() || zone == ".") break;
    }
    // Root.
    auto root = engine.query(".", DNS_TYPE_DNSKEY, res, TransportKind::Udp, true);
    int rk = 0;
    for (const auto& r : root.message.answers) if (r.type == DNS_TYPE_DNSKEY) rk++;
    hops.push_back(". DNSKEY=" + std::to_string(rk));
    return hops;
}

void print_dnssec_path(const DnssecPathReport& report) {
    std::cout << "WhiteDNS DNSSEC path (RFC 4033–4035 / 5155)\n";
    std::cout << "QNAME: " << report.qname << "\n";
    std::cout << "Class: " << report.klass << "\n";
    std::cout << "DS=" << (report.ds_present ? "yes" : "no") << "(" << report.ds_count << ")  "
              << "DNSKEY=" << (report.dnskey_present ? "yes" : "no") << "(" << report.dnskey_count << ")  "
              << "RRSIG=" << (report.rrsig_present ? "yes" : "no") << "(" << report.rrsig_count << ")\n";
    std::cout << "NSEC=" << (report.nsec_present ? "yes" : "no")
              << "  NSEC3=" << (report.nsec3_present ? "yes" : "no")
              << "  NX+NSEC=" << (report.nx_has_nsec ? "yes" : "no") << "\n";
    std::cout << "DS→DNSKEY: " << (report.ds_matches_key ? "MATCH" : "no-match") << "\n";
    std::cout << "RRSIG window=" << report.rrsig_in_window << " expired=" << report.rrsig_expired
              << " keytag_hit=" << report.rrsig_keytag_hit
              << " sig_ok=" << report.sig_verified << "\n";
    std::cout << "  " << report.chain_message << "\n";
    if (!report.rrsig_covers.empty()) {
        std::cout << "RRSIG covers:\n";
        for (const auto& c : report.rrsig_covers) std::cout << "  " << c << "\n";
    }
    std::cout << "Note: " << report.notes << "\n";
    auto diag = diagnose_dnssec_path(report);
    if (!diag.warnings.empty()) {
        std::cout << "Diagnostics:\n";
        for (const auto& w : diag.warnings) std::cout << "  [warn] " << w << "\n";
    }
}

} // namespace core
} // namespace whitedns
