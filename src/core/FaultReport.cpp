#include "whitedns/core/FaultReport.h"

#include "whitedns/core/DnssecPath.h"
#include "whitedns/core/PoisonClassifier.h"
#include "whitedns/core/ResolverEngine.h"
#include "whitedns/core/ResolverIntel.h"
#include "whitedns/core/ThreatEngine.h"
#include "whitedns/core/Transport.h"
#include "whitedns/core/Wire.h"

#include <chrono>
#include <iostream>
#include <random>

namespace whitedns {
namespace core {

namespace {

bool is_dnssec_ede(uint16_t ede_code) {
    // RFC 8914 DNSSEC validation failure info codes:
    // 6=DNSSEC Bogus, 7=Signature Expired, 8=Signature Not Yet Valid,
    // 9=DNSKEY Missing, 10=RRSIGs Missing, 11=No Zone Key Bit Set, 12=NSEC Missing.
    return ede_code >= 6 && ede_code <= 12;
}

uint16_t next_txid() {
    static std::mt19937 rng{std::random_device{}()};
    return static_cast<uint16_t>(rng() & 0xffffu);
}

} // namespace

DifferentialDiag classify_cd_differential(const std::string& qname,
                                          const std::string& resolver,
                                          bool cd0_ok,
                                          uint16_t cd0_rcode,
                                          bool cd1_ok,
                                          uint16_t cd1_rcode,
                                          bool has_ede,
                                          uint16_t ede_code,
                                          const std::string& ede_text) {
    DifferentialDiag d;
    d.qname = qname;
    d.resolver = resolver;
    d.cd0_ok = cd0_ok;
    d.cd0_rcode = cd0_rcode;
    d.cd1_ok = cd1_ok;
    d.cd1_rcode = cd1_rcode;
    d.has_ede = has_ede;
    d.ede_code = ede_code;
    d.ede_text = ede_text;

    if (cd0_ok && cd0_rcode == 0) {
        d.classification = "healthy";
    } else if (cd0_ok && cd0_rcode == 2 && cd1_ok && cd1_rcode == 0) {
        d.classification = "dnssec_validation_failure";
    } else if (cd0_ok && cd0_rcode == 2 && has_ede && is_dnssec_ede(ede_code)) {
        d.classification = "dnssec_validation_failure";
    } else if (cd0_ok && cd0_rcode == 3 && (!cd1_ok || cd1_rcode == 3)) {
        d.classification = "nxdomain_or_nodata";
    } else if (!cd0_ok && !cd1_ok) {
        d.classification = "upstream_or_network_outage";
    } else if (cd0_ok && cd0_rcode == 2 && (!cd1_ok || cd1_rcode == 2)) {
        d.classification = "upstream_or_network_outage";
    } else {
        d.classification = "inconclusive";
    }
    return d;
}

DifferentialDiag run_cd_differential(const std::string& qname,
                                     const std::string& resolver,
                                     uint16_t qtype) {
    const std::string res = resolver.empty() ? "8.8.8.8" : resolver;
    const auto timeout = std::chrono::milliseconds(2500);
    UdpTransport udp;
    TcpTransport tcp;

    auto send_probe = [&](bool set_cd, bool& ok_out, uint16_t& rcode_out,
                          bool& has_ede_out, uint16_t& ede_code_out, std::string& ede_text_out) {
        ok_out = false;
        rcode_out = 0;
        has_ede_out = false;
        ede_code_out = 0;
        ede_text_out.clear();

        const uint16_t txid = next_txid();
        auto pkt = build_query_message(qname, qtype, txid, true, true);
        if (set_cd && pkt.size() >= 4) {
            // RFC 1035/4035 header flags byte 3: RA(0x80) Z(0x40) AD(0x20) CD(0x10) RCODE(0x0f).
            pkt[3] |= 0x10;
        }
        Message qmsg;
        qmsg.id = txid;
        qmsg.question.qname = qname;
        qmsg.question.qtype = qtype;
        qmsg.question.qclass = 1;

        auto tr = udp.query(res, 53, pkt, timeout);
        if (!tr.ok || tr.bytes.empty()) return;
        Message msg = parse_message(tr.bytes);
        if (!msg.parse_error.empty() || !validate_response_echo(qmsg, msg)) return;
        if (msg.flags.tc) {
            auto ttr = tcp.query(res, 53, pkt, timeout);
            if (ttr.ok && !ttr.bytes.empty()) {
                msg = parse_message(ttr.bytes);
                if (!msg.parse_error.empty() || !validate_response_echo(qmsg, msg)) return;
            }
        }
        ok_out = true;
        rcode_out = msg.flags.rcode;
        if (msg.ede.present) {
            has_ede_out = true;
            ede_code_out = msg.ede.info_code;
            ede_text_out = msg.ede.extra_text.empty()
                               ? std::string(ede_code_name(msg.ede.info_code))
                               : msg.ede.extra_text;
        }
    };

    bool cd0_ok = false, cd1_ok = false;
    uint16_t cd0_rcode = 0, cd1_rcode = 0;
    bool cd0_has_ede = false, cd1_has_ede = false;
    uint16_t cd0_ede_code = 0, cd1_ede_code = 0;
    std::string cd0_ede_text, cd1_ede_text;

    send_probe(false, cd0_ok, cd0_rcode, cd0_has_ede, cd0_ede_code, cd0_ede_text);
    // Query CD=1 whenever CD=0 failed or returned non-NOERROR (or always for differential proof on SERVFAIL).
    if (!cd0_ok || cd0_rcode != 0) {
        send_probe(true, cd1_ok, cd1_rcode, cd1_has_ede, cd1_ede_code, cd1_ede_text);
    } else {
        cd1_ok = cd0_ok;
        cd1_rcode = cd0_rcode;
    }

    const bool has_ede = cd0_has_ede || cd1_has_ede;
    const uint16_t ede_code = cd0_has_ede ? cd0_ede_code : cd1_ede_code;
    const std::string ede_text = cd0_has_ede ? cd0_ede_text : cd1_ede_text;

    return classify_cd_differential(qname, res, cd0_ok, cd0_rcode, cd1_ok, cd1_rcode,
                                    has_ede, ede_code, ede_text);
}

void run_print_faults(const std::string& qname) {
    std::cout << "WhiteDNS faults (defensive only — no vendor attack engine)\n";
    std::cout << "QNAME: " << qname << "\n";
    std::cout << "A finding is not a confirmed attack. See poison gates.\n";
    std::cout << "============================================================\n";

    auto poison = run_poison_classifier(qname, {});
    std::cout << "POISON verdict=" << poison.verdict
              << "  gates dnssec=" << (poison.gate_dnssec ? "1" : "0")
              << " resolver=" << (poison.gate_resolver ? "1" : "0")
              << " aa=" << (poison.gate_aa ? "1" : "0") << "\n";
    for (const auto& line : poison.a_sets) std::cout << "  " << line << "\n";
    for (const auto& line : poison.aa_sets) std::cout << "  " << line << "\n";
    if (poison.verdict == "confirmed")
        std::cout << "  CONFIRMED only because all three gates fired.\n";
    else
        std::cout << "  Not a confirmed poison event.\n";

    auto path = run_dnssec_path(qname, "8.8.8.8");
    std::cout << "DNSSEC class=" << path.klass
              << " DS→DNSKEY=" << (path.ds_matches_key ? "MATCH" : "no-match")
              << " DS=" << path.ds_count << " DNSKEY=" << path.dnskey_count
              << " RRSIG=" << path.rrsig_count << "\n";

    auto diff = run_cd_differential(qname, "8.8.8.8", DNS_TYPE_A);
    std::cout << "CD-DIFF class=" << diff.classification
              << " CD=0:" << (diff.cd0_ok ? std::string("rcode=") + std::to_string(diff.cd0_rcode) : "fail")
              << " CD=1:" << (diff.cd1_ok ? std::string("rcode=") + std::to_string(diff.cd1_rcode) : "fail");
    if (diff.has_ede) {
        std::cout << " EDE=" << diff.ede_code;
        if (!diff.ede_text.empty()) std::cout << " (" << diff.ede_text << ")";
    }
    std::cout << "\n";

    auto detect = run_threat_detect(qname);
    int faults = 0;
    std::cout << "------------------------------------------------------------\n";
    std::cout << "Security issues / faults from taxonomy (FINDING + ANOMALY only)\n";
    for (const auto& f : detect.findings) {
        if (f.kind != "FINDING" && f.kind != "ANOMALY") continue;
        faults++;
        std::cout << "[" << f.kind << "] " << f.rule_id << "  conf=" << f.confidence << "\n";
        std::cout << "        " << f.detail << "\n";
        auto* rule = find_threat_rule(f.rule_id);
        if (rule) std::cout << "        do: " << rule->recommend << "  fp: " << rule->fp << "\n";
    }
    if (faults == 0) std::cout << "(no FINDING/ANOMALY on this snapshot)\n";
    std::cout << "------------------------------------------------------------\n";
    std::cout << "issues=" << faults << "  evidence=" << detect.evidence_sha256 << "\n";
}

} // namespace core
} // namespace whitedns
