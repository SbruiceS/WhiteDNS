#include "whitedns/core/Wire.h"

#include <cstdlib>
#include <iostream>

using namespace whitedns::core;

static int fails = 0;

void expect(bool cond, const char* what) {
    if (!cond) {
        std::cerr << "FAIL " << what << "\n";
        ++fails;
    }
}

int main() {
    auto name = encode_qname("www.example.com");
    size_t off = 0;
    std::string back = decode_qname(name, off);
    expect(back == "www.example.com", "roundtrip name");

    try {
        encode_qname(std::string(64, 'a') + ".com");
        expect(false, "oversize label should throw");
    } catch (...) {
        expect(true, "oversize label throws");
    }

    auto pkt = build_query_message("example.com", 1, 0x1111, true, false);
    expect(pkt.size() > 12, "query size");
    expect(pkt[0] == 0x11 && pkt[1] == 0x11, "query id");

    // pointer-loop packet: compression pointer to itself at offset 12
    std::vector<uint8_t> loop(14, 0);
    loop[12] = 0xc0;
    loop[13] = 12;
    size_t p = 12;
    try {
        decode_qname(loop, p);
        expect(false, "pointer loop should throw");
    } catch (const std::exception& ex) {
        expect(std::string(ex.what()).find("pointer") != std::string::npos, "pointer loop error");
    }

    Message empty = parse_message({});
    expect(!empty.parse_error.empty(), "short packet error");

    auto append_u16 = [](std::vector<uint8_t>& buf, uint16_t v) {
        buf.push_back(static_cast<uint8_t>(v >> 8));
        buf.push_back(static_cast<uint8_t>(v & 0xff));
    };
    auto append_u32 = [](std::vector<uint8_t>& buf, uint32_t v) {
        buf.push_back(static_cast<uint8_t>((v >> 24) & 0xff));
        buf.push_back(static_cast<uint8_t>((v >> 16) & 0xff));
        buf.push_back(static_cast<uint8_t>((v >> 8) & 0xff));
        buf.push_back(static_cast<uint8_t>(v & 0xff));
    };
    auto make_header = [&](uint16_t id, uint16_t flags, uint16_t qd, uint16_t an, uint16_t ns, uint16_t ar) {
        std::vector<uint8_t> b;
        append_u16(b, id);
        append_u16(b, flags);
        append_u16(b, qd);
        append_u16(b, an);
        append_u16(b, ns);
        append_u16(b, ar);
        return b;
    };

    // 1. EDNS0 OPT record parsing (RFC 6891): CLASS=1232, TTL=0x01008000 (ext-rcode=1, ver=0, DO=1)
    {
        auto edns_pkt = make_header(0x2222, 0x8180, 1, 0, 0, 1);
        auto qn = encode_qname("example.com");
        edns_pkt.insert(edns_pkt.end(), qn.begin(), qn.end());
        append_u16(edns_pkt, 1);
        append_u16(edns_pkt, 1);
        edns_pkt.push_back(0); // root owner
        append_u16(edns_pkt, 41);
        append_u16(edns_pkt, 1232);
        append_u32(edns_pkt, 0x01008000u);
        append_u16(edns_pkt, 0);

        Message m = parse_message(edns_pkt);
        expect(m.parse_error.empty(), "edns opt parse no error");
        expect(m.has_edns, "edns present");
        expect(m.edns_udp_payload == 1232, "edns payload from CLASS");
        expect(m.dnssec_ok, "edns DO bit set");
        expect(m.edns_extended_rcode == 1, "edns extended rcode");
        expect(m.edns_version == 0, "edns version");
        expect(m.flags.rcode == 16, "combined rcode == 16 (BADVERS)");
    }

    // 2. Extended DNS Error (RFC 8914, Option 15) + code names
    {
        auto ede_pkt = make_header(0x3333, 0x8185, 1, 0, 0, 1);
        auto qn = encode_qname("blocked.example");
        ede_pkt.insert(ede_pkt.end(), qn.begin(), qn.end());
        append_u16(ede_pkt, 1);
        append_u16(ede_pkt, 1);
        ede_pkt.push_back(0);
        append_u16(ede_pkt, 41);
        append_u16(ede_pkt, 1232);
        append_u32(ede_pkt, 0x00008000u);
        // Option 15, len 7, info-code 15 (Blocked), "block"
        std::vector<uint8_t> opt = {0x00, 0x0f, 0x00, 0x07, 0x00, 0x0f, 'b', 'l', 'o', 'c', 'k'};
        append_u16(ede_pkt, static_cast<uint16_t>(opt.size()));
        ede_pkt.insert(ede_pkt.end(), opt.begin(), opt.end());

        Message m = parse_message(ede_pkt);
        expect(m.parse_error.empty(), "ede parse no error");
        expect(m.ede.present, "ede present");
        expect(m.ede.info_code == 15, "ede info_code == 15");
        expect(m.ede.extra_text == "block", "ede extra_text");
        expect(m.edns_options.size() == 1 && m.edns_options[0].code == 15, "edns_options recorded");
        expect(std::string(ede_code_name(6)) == "DNSSEC Bogus", "ede_code_name(6)");
        expect(std::string(ede_code_name(15)) == "Blocked", "ede_code_name(15)");
        expect(std::string(ede_code_name(29)) == "Synthesized", "ede_code_name(29)");

        // Truncated EDE (option length < 2) must fail
        auto bad_ede = make_header(0x3334, 0x8180, 0, 0, 0, 1);
        bad_ede.push_back(0);
        append_u16(bad_ede, 41);
        append_u16(bad_ede, 1232);
        append_u32(bad_ede, 0);
        append_u16(bad_ede, 5);
        bad_ede.insert(bad_ede.end(), {0x00, 0x0f, 0x00, 0x01, 0x00});
        Message bm = parse_message(bad_ede);
        expect(!bm.parse_error.empty(), "truncated EDE rejected");
    }

    // 3. DNS Cookie (RFC 7873, Option 10) build + parse + malformed rejection
    {
        std::vector<uint8_t> cc = {1, 2, 3, 4, 5, 6, 7, 8};
        std::vector<uint8_t> sc = {9, 10, 11, 12, 13, 14, 15, 16};
        auto opt_cs = build_edns_cookie_opt(cc, sc);
        auto ck_pkt = make_header(0x4444, 0x8180, 0, 0, 0, 1);
        ck_pkt.push_back(0);
        append_u16(ck_pkt, 41);
        append_u16(ck_pkt, 1232);
        append_u32(ck_pkt, 0);
        append_u16(ck_pkt, static_cast<uint16_t>(opt_cs.size()));
        ck_pkt.insert(ck_pkt.end(), opt_cs.begin(), opt_cs.end());

        Message m = parse_message(ck_pkt);
        expect(m.parse_error.empty(), "cookie parse no error");
        expect(m.has_cookie, "cookie present");
        expect(m.client_cookie == cc, "client cookie matches");
        expect(m.server_cookie == sc, "server cookie matches");

        auto opt_c = build_edns_cookie_opt(cc);
        expect(opt_c.size() == 12, "client-only cookie opt length");

        // Malformed cookie length (12 bytes) rejected
        auto bad_ck = make_header(0x4445, 0x8180, 0, 0, 0, 1);
        bad_ck.push_back(0);
        append_u16(bad_ck, 41);
        append_u16(bad_ck, 1232);
        append_u32(bad_ck, 0);
        append_u16(bad_ck, 16);
        bad_ck.insert(bad_ck.end(), {0x00, 0x0a, 0x00, 0x0c});
        bad_ck.insert(bad_ck.end(), 12, 0xaa);
        Message bm = parse_message(bad_ck);
        expect(!bm.parse_error.empty(), "malformed cookie length rejected");
    }

    // 4. Forward compression pointer rejection (RFC 1035)
    {
        std::vector<uint8_t> fwd(20, 0);
        fwd[12] = 0xc0;
        fwd[13] = 16; // points forward to offset 16
        fwd[16] = 0x01;
        fwd[17] = 'a';
        fwd[18] = 0x00;
        size_t pos = 12;
        bool threw = false;
        try {
            decode_qname(fwd, pos);
        } catch (const std::exception&) {
            threw = true;
        }
        expect(threw, "forward compression pointer rejected");
    }

    // 5. Decompressed name > 255 bytes rejection
    {
        std::vector<uint8_t> bomb(12, 0);
        auto push_chain = [&](size_t target_off, bool is_root) {
            size_t start = bomb.size();
            bomb.push_back(63);
            bomb.insert(bomb.end(), 63, 'a');
            if (is_root) {
                bomb.push_back(0);
            } else {
                bomb.push_back(static_cast<uint8_t>(0xc0 | ((target_off >> 8) & 0x3f)));
                bomb.push_back(static_cast<uint8_t>(target_off & 0xff));
            }
            return start;
        };
        size_t o0 = push_chain(0, true);
        size_t o1 = push_chain(o0, false);
        size_t o2 = push_chain(o1, false);
        size_t o3 = push_chain(o2, false); // 4 * 64 + 1 = 257 bytes
        size_t pos = o3;
        bool threw = false;
        try {
            decode_qname(bomb, pos);
        } catch (const std::exception& ex) {
            threw = std::string(ex.what()).find("name-too-long") != std::string::npos;
        }
        expect(threw, "decompressed name >255B rejected");
    }

    // 6. TXT character-string length overrun sets parse_error
    {
        auto txt_pkt = make_header(0x5555, 0x8180, 1, 1, 0, 0);
        auto qn = encode_qname("txt.example");
        txt_pkt.insert(txt_pkt.end(), qn.begin(), qn.end());
        append_u16(txt_pkt, 16);
        append_u16(txt_pkt, 1);
        txt_pkt.push_back(0xc0); txt_pkt.push_back(12);
        append_u16(txt_pkt, 16);
        append_u16(txt_pkt, 1);
        append_u32(txt_pkt, 60);
        append_u16(txt_pkt, 3);
        txt_pkt.insert(txt_pkt.end(), {0x05, 'h', 'i'}); // declares 5, only 2 present

        Message m = parse_message(txt_pkt);
        expect(!m.parse_error.empty(), "TXT overrun sets parse_error");
    }

    // 7. SVCB/HTTPS (RFC 9460): valid ServiceMode, AliasMode, and out-of-order rejection
    {
        std::vector<uint8_t> svcb_ok = {
            0x00, 0x01,                               // priority 1
            0x00,                                     // target "."
            0x00, 0x01, 0x00, 0x03, 0x02, 'h', '2',   // key 1 (alpn) = "h2"
            0x00, 0x04, 0x00, 0x04, 192, 0, 2, 1      // key 4 (ipv4hint) = 192.0.2.1
        };
        auto parsed = parse_svcb_rdata(svcb_ok);
        expect(parsed.valid, "valid SVCB parsed");
        expect(parsed.priority == 1, "SVCB priority == 1");
        expect(parsed.target_name == ".", "SVCB target root");
        expect(parsed.params.size() == 2 && parsed.params[0].key == 1 && parsed.params[1].key == 4,
               "SVCB params parsed in order");

        std::vector<uint8_t> svcb_bad_order = {
            0x00, 0x01,
            0x00,
            0x00, 0x04, 0x00, 0x04, 192, 0, 2, 1,
            0x00, 0x01, 0x00, 0x03, 0x02, 'h', '2'
        };
        auto bad = parse_svcb_rdata(svcb_bad_order);
        expect(!bad.valid, "SVCB out-of-order keys rejected");

        std::vector<uint8_t> svcb_alias = {0x00, 0x00, 0x03, 'c', 'd', 'n', 0x00};
        auto alias = parse_svcb_rdata(svcb_alias);
        expect(alias.valid && alias.priority == 0 && alias.target_name == "cdn",
               "SVCB AliasMode parsed");
    }

    // 8. CAA (RFC 8659): valid + invalid
    {
        std::vector<uint8_t> caa_ok = {0x00, 0x05, 'i', 's', 's', 'u', 'e', 'c', 'a', '.', 'o', 'r', 'g'};
        auto ok = parse_caa_rdata(caa_ok);
        expect(ok.valid && ok.flags == 0 && ok.tag == "issue" && ok.value == "ca.org",
               "valid CAA parsed");

        std::vector<uint8_t> caa_bad = {0x00, 0x00}; // empty tag
        expect(!parse_caa_rdata(caa_bad).valid, "CAA empty tag rejected");

        std::vector<uint8_t> caa_short = {0x00, 0x05, 'i', 's'}; // short tag
        expect(!parse_caa_rdata(caa_short).valid, "CAA truncated tag rejected");
    }

    // 9. RFC 5452 response echo check
    {
        Message q = parse_message(build_query_message("Example.COM", 1, 0xabcd, true, false));
        auto resp_wire = make_header(0xabcd, 0x8180, 1, 0, 0, 0);
        auto qn = encode_qname("example.com");
        resp_wire.insert(resp_wire.end(), qn.begin(), qn.end());
        append_u16(resp_wire, 1);
        append_u16(resp_wire, 1);
        Message r = parse_message(resp_wire);
        std::string reason;
        expect(validate_response_echo(q, r, &reason), "RFC 5452 echo valid (case-insensitive)");

        Message r_bad_id = r;
        r_bad_id.id = 0x9999;
        expect(!validate_response_echo(q, r_bad_id, &reason) && reason == "txid-mismatch",
               "RFC 5452 TXID mismatch detected");

        Message r_bad_qr = r;
        r_bad_qr.flags.qr = false;
        expect(!validate_response_echo(q, r_bad_qr, &reason) && reason == "qr-not-set",
               "RFC 5452 QR=0 detected");

        Message r_bad_qname = r;
        r_bad_qname.question.qname = "other.com";
        expect(!validate_response_echo(q, r_bad_qname, &reason) && reason == "qname-mismatch",
               "RFC 5452 QNAME mismatch detected");
    }

    if (fails) {
        std::cerr << fails << " failures\n";
        return 1;
    }
    std::cout << "test_wire ok\n";
    return 0;
}
