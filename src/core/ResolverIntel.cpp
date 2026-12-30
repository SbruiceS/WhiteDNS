#include "whitedns/core/ResolverIntel.h"

#include "whitedns/DnsTypes.h"
#include "whitedns/IanaDns.h"
#include "whitedns/core/ResolverEngine.h"

#include <algorithm>
#include <cctype>
#include <iostream>
#include <sstream>

namespace whitedns {
namespace core {
namespace {

std::string join_vals(const Observation& obs) {
    std::ostringstream o;
    bool first = true;
    for (const auto& r : obs.message.answers) {
        if (r.value.empty()) continue;
        if (!first) o << " | ";
        first = false;
        o << r.value;
    }
    if (first) {
        for (const auto& r : obs.message.authority) {
            if (r.value.empty()) continue;
            if (!first) o << " | ";
            first = false;
            o << r.type_name << " " << r.value;
        }
    }
    return first ? "(none)" : o.str();
}

bool has_prefix(const std::string& s, const char* p) {
    return s.size() >= std::char_traits<char>::length(p) && s.compare(0, std::char_traits<char>::length(p), p) == 0;
}

std::string to_lower_copy(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return s;
}

std::string trim_copy(const std::string& s) {
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) ++start;
    size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) --end;
    return s.substr(start, end - start);
}

std::string strip_trailing_dot_lower(std::string s) {
    while (!s.empty() && s.back() == '.') s.pop_back();
    return to_lower_copy(std::move(s));
}

std::string summarize_dmarc_bis(const Observation& dmarc) {
    std::string record;
    for (const auto& r : dmarc.message.answers) {
        std::string lower = to_lower_copy(trim_copy(r.value));
        if (has_prefix(lower, "v=dmarc1")) {
            record = r.value;
            break;
        }
        if (record.empty() && !r.value.empty()) record = r.value;
    }
    if (record.empty()) return "missing (no v=DMARC1 TXT record)";

    std::string p_val, rua_val, adkim_val, aspf_val;
    std::istringstream iss(record);
    std::string part;
    while (std::getline(iss, part, ';')) {
        part = trim_copy(part);
        auto eq = part.find('=');
        if (eq == std::string::npos) continue;
        std::string key = to_lower_copy(trim_copy(part.substr(0, eq)));
        std::string val = trim_copy(part.substr(eq + 1));
        if (key == "p") p_val = to_lower_copy(val);
        else if (key == "rua") rua_val = val;
        else if (key == "adkim") adkim_val = to_lower_copy(val);
        else if (key == "aspf") aspf_val = to_lower_copy(val);
    }

    std::string enforcement = "unknown";
    if (p_val == "none") enforcement = "monitoring-only";
    else if (p_val == "quarantine" || p_val == "reject") enforcement = "enforced";

    std::ostringstream o;
    o << "p=" << (p_val.empty() ? "(missing)" : p_val) << " (" << enforcement << ")"
      << " rua=" << (rua_val.empty() ? "missing" : "present")
      << " adkim=" << (adkim_val.empty() ? "default(r)" : adkim_val)
      << " aspf=" << (aspf_val.empty() ? "default(r)" : aspf_val);
    return o.str();
}

} // namespace

ResolverIntelReport run_resolver_intel(const std::string& qname, const std::string& resolver) {
    ResolverIntelReport report;
    report.qname = qname;
    report.resolver = resolver.empty() ? "1.1.1.1" : resolver;
    ResolverEngine engine;

    auto q = [&](uint16_t t) { return engine.query(qname, t, report.resolver); };
    auto add = [&](const char* model, const char* rfc, const char* sans, const char* fact, const std::string& value) {
        IntelFact f;
        f.model = model;
        f.rfc = rfc;
        f.sans = sans;
        f.fact = fact;
        f.value = value;
        report.facts.push_back(f);
    };

    auto soa = q(DNS_TYPE_SOA);
    auto ns = q(DNS_TYPE_NS);
    auto a = q(DNS_TYPE_A);
    auto aaaa = q(DNS_TYPE_AAAA);
    auto mx = q(DNS_TYPE_MX);
    auto txt = q(DNS_TYPE_TXT);
    auto caa = q(DNS_TYPE_CAA);
    auto ds = q(DNS_TYPE_DS);
    auto dnskey = q(DNS_TYPE_DNSKEY);
    auto rrsig = q(DNS_TYPE_RRSIG);
    auto srv_sip = engine.query("_sip._tcp." + qname, DNS_TYPE_SRV, report.resolver);
    auto dmarc = engine.query("_dmarc." + qname, DNS_TYPE_TXT, report.resolver);
    auto nxd = engine.query("whitedns-nx-intel." + qname, DNS_TYPE_A, report.resolver);

    add("ZoneAuthority", "RFC1035 §3.3.13", "SANS zone integrity / change monitoring",
        "SOA (primary + mailbox + serial if present)", join_vals(soa));
    add("NameServers", "RFC1035 §3.3.11 / RFC2182", "SANS ISC: diverse authoritative servers",
        "NS set", join_vals(ns));
    add("AddressV4", "RFC1035 A", "SANS infrastructure enumeration",
        "A records", join_vals(a));
    add("AddressV6", "RFC3596", "SANS dual-stack exposure",
        "AAAA records",
        aaaa.message.answers.empty()
            ? (std::string("NODATA ") + iana_rcode_name(aaaa.message.flags.rcode))
            : join_vals(aaaa));
    add("MailExchangers", "RFC1035 MX / RFC5321", "SANS mail hijack surface",
        "MX preference + host", join_vals(mx));

    std::string spf = "(none)", other_txt;
    for (const auto& r : txt.message.answers) {
        if (has_prefix(r.value, "v=spf1")) {
            if (spf == "(none)") spf = r.value;
            else spf += " | " + r.value;
        } else if (!r.value.empty()) {
            if (!other_txt.empty()) other_txt += " | ";
            other_txt += r.value.size() > 80 ? r.value.substr(0, 80) + "…" : r.value;
        }
    }
    add("SpfPolicy", "RFC7208", "SANS DNS as policy plane", "SPF TXT", spf);
    add("TxtOther", "RFC1035 TXT", "SANS tunneling / vendor metadata review",
        "Non-SPF TXT (truncated)", other_txt.empty() ? "(none)" : other_txt);
    add("DmarcPolicy", "RFC7489", "SANS email authentication",
        "_dmarc TXT", join_vals(dmarc));
    add("CaaPolicy", "RFC8659", "SANS certificate issuance control",
        "CAA", join_vals(caa));
    add("DnssecParent", "RFC4034 DS", "SANS: presence ≠ validation",
        "Parent DS", join_vals(ds));
    add("DnssecChild", "RFC4034 DNSKEY/RRSIG", "SANS DNSSEC deployment",
        "DNSKEY / RRSIG counts",
        "DNSKEY=" + std::to_string(dnskey.message.answers.size()) +
            " RRSIG=" + std::to_string(rrsig.message.answers.size()) +
            " rcode_key=" + iana_rcode_name(dnskey.message.flags.rcode));
    add("ServiceDiscovery", "RFC2782", "SANS service mapping",
        "_sip._tcp SRV", join_vals(srv_sip));
    add("NxIntegrity", "RFC2308 / RFC8020", "SANS NXDOMAIN abuse",
        "Random label A",
        std::string("rcode=") + iana_rcode_name(nxd.message.flags.rcode) + " aa=" +
            (nxd.message.flags.aa ? "1" : "0"));
    add("HeaderFlags", "RFC1035 header", "SANS resolver honesty",
        "A-query flags",
        std::string("rcode=") + iana_rcode_name(a.message.flags.rcode) +
            " aa=" + (a.message.flags.aa ? "1" : "0") +
            " ra=" + (a.message.flags.ra ? "1" : "0") +
            " ad=" + (a.message.flags.ad ? "1" : "0") +
            " rtt=" + std::to_string(a.rtt.count()) + "ms");
    add("TtlSurface", "RFC1035 TTL / RFC2181", "SANS fast-flux signal",
        "Lowest A TTL", [&] {
            uint32_t t = 0;
            bool any = false;
            for (const auto& r : a.message.answers)
                if (r.type == DNS_TYPE_A) {
                    if (!any || r.ttl < t) t = r.ttl;
                    any = true;
                }
            if (!any) return std::string("(no A)");
            std::ostringstream o;
            o << t << "s" << (t < 60 ? " (sub-minute — flux observation, not proof)" : "");
            return o.str();
        }());
    add("CacheClass", "RFC1034 iterative vs recursive", "SANS cache poisoning class",
        "This path is recursive configured",
        "resolver=" + report.resolver + " RA=" + (a.message.flags.ra ? "yes" : "no") +
            " — disagreement with another resolver is OBSERVATION, not poisoning");

    auto mta_sts = engine.query("_mta-sts." + qname, DNS_TYPE_TXT, report.resolver);
    auto tls_rpt = engine.query("_smtp._tls." + qname, DNS_TYPE_TXT, report.resolver);
    auto bimi = engine.query("default._bimi." + qname, DNS_TYPE_TXT, report.resolver);
    // Use a dedicated engine so the DO=1 probe bypasses the earlier non-DO A cache entry.
    ResolverEngine edns_engine;
    auto a_edns = edns_engine.query(qname, DNS_TYPE_A, report.resolver, TransportKind::Udp, true);

    add("MtaStsPolicy", "RFC 8461", "SANS SMTP transport security",
        "_mta-sts TXT", join_vals(mta_sts));
    add("TlsRptPolicy", "RFC 8460", "SANS SMTP TLS failure reporting",
        "_smtp._tls TXT", join_vals(tls_rpt));
    add("BimiPolicy", "BIMI", "SANS email brand authenticity",
        "default._bimi TXT", join_vals(bimi));
    add("DmarcBisCheck", "RFC 9989-9991", "SANS email authentication enforcement",
        "_dmarc tag posture", summarize_dmarc_bis(dmarc));
    add("EdnsAndEde", "RFC 6891 / RFC 8914", "SANS EDNS capability & extended error diagnostics",
        "A query with DO=1", [&] {
            if (!a_edns.ok) {
                return std::string("error=") + (a_edns.error.empty() ? "query-failed" : a_edns.error);
            }
            if (!a_edns.message.has_edns) {
                return std::string("edns=absent");
            }
            std::ostringstream o;
            o << "payload=" << a_edns.message.edns_udp_payload
              << " DO=" << (a_edns.message.dnssec_ok ? "1" : "0")
              << " cookie=" << (a_edns.message.has_cookie ? "yes" : "no");
            if (a_edns.message.ede.present) {
                const std::string text = a_edns.message.ede.extra_text.empty()
                                             ? std::string(ede_code_name(a_edns.message.ede.info_code))
                                             : a_edns.message.ede.extra_text;
                o << " ede=" << a_edns.message.ede.info_code << " (" << text << ")";
            } else {
                o << " ede=none";
            }
            return o.str();
        }());
    add("QnameMinProbe", "RFC 9156", "SANS resolver privacy / QNAME minimization",
        "qnamemintest.internet.nl TXT", [&] {
            if (strip_trailing_dot_lower(qname) == "qnamemintest.internet.nl") {
                auto qmin = engine.query("qnamemintest.internet.nl", DNS_TYPE_TXT, report.resolver);
                if (!qmin.ok) {
                    return std::string("error=") + (qmin.error.empty() ? "query-failed" : qmin.error);
                }
                return join_vals(qmin);
            }
            return std::string("not-probed (opt-in: whitedns intel qnamemintest.internet.nl)");
        }());

    report.models = static_cast<int>(report.facts.size());
    return report;
}

void print_resolver_intel(const ResolverIntelReport& report) {
    std::cout << "WhiteDNS advanced resolver engine — RFC / SANS intel\n";
    std::cout << "QNAME: " << report.qname << "  resolver: " << report.resolver
              << "  models: " << report.models << "\n";
    std::cout << "------------------------------------------------------------\n";
    for (const auto& f : report.facts) {
        std::cout << "[" << f.model << "]\n";
        std::cout << "  RFC:  " << f.rfc << "\n";
        std::cout << "  SANS: " << f.sans << "\n";
        std::cout << "  " << f.fact << ": " << f.value << "\n";
    }
}

} // namespace core
} // namespace whitedns
