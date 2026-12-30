#include "whitedns/core/TunnelingGuard.h"

#include <cassert>
#include <cmath>
#include <iostream>
#include <string>
#include <vector>

namespace {

bool approx(double a, double b, double eps = 1e-6) {
    return std::fabs(a - b) <= eps;
}

} // namespace

int main() {
    using namespace whitedns::core;

    // 1. Damerau-Levenshtein (OSA) & normalized_edit_similarity
    assert(damerau_levenshtein("", "") == 0);
    assert(damerau_levenshtein("abc", "") == 3);
    assert(damerau_levenshtein("", "xyz") == 3);
    assert(damerau_levenshtein("google", "google") == 0);
    assert(damerau_levenshtein("google", "gogle") == 1);   // deletion
    assert(damerau_levenshtein("google", "gooogle") == 1); // insertion
    assert(damerau_levenshtein("google", "goolge") == 1);  // adjacent transposition
    assert(damerau_levenshtein("kitten", "sitting") == 3); // classic edit distance
    assert(damerau_levenshtein("ca", "abc") == 3);         // OSA characteristic (vs 2 unrestricted)

    assert(approx(normalized_edit_similarity("", ""), 1.0));
    assert(approx(normalized_edit_similarity("google", "google"), 1.0));
    assert(approx(normalized_edit_similarity("google", "goolge"), 5.0 / 6.0));
    assert(approx(normalized_edit_similarity("abc", "xyz"), 0.0));

    // 2. Character 3-gram MinHash (64 hashes)
    MinHash64 mh_empty1 = compute_minhash_3gram("");
    MinHash64 mh_empty2 = compute_minhash_3gram("");
    MinHash64 mh_a = compute_minhash_3gram("analytics");
    MinHash64 mh_a_case = compute_minhash_3gram("ANALYTICS");
    MinHash64 mh_a_near = compute_minhash_3gram("analytics1");
    MinHash64 mh_diff = compute_minhash_3gram("zq9x7w5v3");
    MinHash64 mh_short1 = compute_minhash_3gram("ab");
    MinHash64 mh_short2 = compute_minhash_3gram("AB");

    assert(approx(minhash_jaccard(mh_empty1, mh_empty2), 1.0));
    assert(approx(minhash_jaccard(mh_empty1, mh_a), 0.0));
    assert(approx(minhash_jaccard(mh_a, mh_a_case), 1.0));
    assert(approx(minhash_jaccard(mh_short1, mh_short2), 1.0));
    const double j_near = minhash_jaccard(mh_a, mh_a_near);
    const double j_diff = minhash_jaccard(mh_a, mh_diff);
    assert(j_near > 0.5 && j_near < 1.0);
    assert(j_diff < 0.25);

    // 3. RFC 3492 Punycode decoder
    {
        auto p_ascii = decode_punycode_label("example");
        assert(p_ascii.ok && !p_ascii.is_punycode && p_ascii.ascii_or_decoded == "example");

        // xn--mnchen-3ya -> "münchen" (U+00FC = UTF-8 0xC3 0xBC)
        auto p_de = decode_punycode_label("xn--mnchen-3ya");
        assert(p_de.ok && p_de.is_punycode);
        assert(p_de.ascii_or_decoded == "m\xC3\xBCnchen");
        assert(p_de.codepoints.size() == 7 && p_de.codepoints[1] == 0x00FCU);

        // xn--80ak6aa92e -> "аррӏе" (all Cyrillic: U+0430 U+0440 U+0440 U+04CF U+0435)
        auto p_cyr = decode_punycode_label("XN--80ak6aa92e");
        assert(p_cyr.ok && p_cyr.is_punycode);
        assert(p_cyr.codepoints.size() == 5);
        assert(p_cyr.codepoints[0] == 0x0430U); // а
        assert(p_cyr.codepoints[3] == 0x04CFU); // ӏ

        // xn--pple-43d -> "аpple" (mixed Cyrillic U+0430 + Latin pple)
        auto p_mix = decode_punycode_label("xn--pple-43d");
        assert(p_mix.ok && p_mix.is_punycode);
        assert(p_mix.codepoints.size() == 5);
        assert(p_mix.codepoints[0] == 0x0430U);
        assert(p_mix.codepoints[1] == 'p');

        // Error / edge cases rejected cleanly
        assert(!decode_punycode_label("xn--").ok);
        assert(!decode_punycode_label("xn--abc-").ok);             // trailing delimiter
        assert(!decode_punycode_label("xn--abc-bad_char").ok);     // invalid digit in delta segment
        assert(!decode_punycode_label("xn--a\xC3\xA9-1a").ok);     // non-ASCII in basic segment
        assert(!decode_punycode_label("xn--9999999999999").ok);    // overflow
        assert(!decode_punycode_label("xn--999").ok);              // truncated delta sequence
        assert(!decode_punycode_label("xn--99999a").ok);           // exceeds U+10FFFF
        assert(!decode_punycode_label("a.b").ok);                  // not a single label
    }

    // 4. IDN / Homograph Analyzer
    {
        // Exact legitimate brand -> low risk OBSERVATION
        auto h_legit = analyze_homograph("google.com", "google.com");
        assert(!h_legit.suspicious && h_legit.stage == "OBSERVATION");
        assert(approx(h_legit.risk_score, 0.0));

        // Legitimate single-script non-Cyrillic/Greek IDN stays OBSERVATION
        auto h_idn_ok = analyze_homograph("xn--mnchen-3ya.de");
        assert(h_idn_ok.has_punycode && !h_idn_ok.mixed_script && !h_idn_ok.has_cyrillic_or_greek);
        assert(!h_idn_ok.suspicious && h_idn_ok.stage == "OBSERVATION");

        // Mixed-script Cyrillic+Latin homograph targeting apple.com -> ANOMALY
        auto h_mix = analyze_homograph("xn--pple-43d.com", "apple.com");
        assert(h_mix.has_punycode && h_mix.mixed_script && h_mix.has_cyrillic_or_greek);
        assert(h_mix.edit_distance == 0);
        assert(h_mix.suspicious && h_mix.stage == "ANOMALY" && h_mix.risk_score >= 0.9);

        // Full-Cyrillic homograph (аррӏе.com) targeting apple.com -> ANOMALY
        auto h_cyr = analyze_homograph("xn--80ak6aa92e.com", "apple.com");
        assert(h_cyr.has_punycode && h_cyr.has_cyrillic_or_greek);
        assert(h_cyr.edit_distance == 0);
        assert(h_cyr.suspicious && h_cyr.stage == "ANOMALY");

        // ASCII confusables: 0->o, 1->l, rn->m, vv->w
        auto h_leet1 = analyze_homograph("g00g1e.com", "google.com");
        assert(h_leet1.ascii_confusable && h_leet1.edit_distance == 0);
        assert(h_leet1.suspicious && h_leet1.stage == "ANOMALY");

        auto h_leet2 = analyze_homograph("rnicrosoft.com", "microsoft.com");
        assert(h_leet2.ascii_confusable && h_leet2.edit_distance == 0);
        assert(h_leet2.suspicious && h_leet2.stage == "ANOMALY");

        auto h_leet3 = analyze_homograph("vvw.com", "ww.com");
        assert(h_leet3.ascii_confusable && h_leet3.edit_distance == 0);
        assert(h_leet3.suspicious && h_leet3.stage == "ANOMALY");

        // Invalid punycode -> ANOMALY
        auto h_bad = analyze_homograph("xn--abc-.com");
        assert(h_bad.has_punycode && h_bad.suspicious && h_bad.stage == "ANOMALY");
    }

    // 5. Zipf-KL Divergence
    {
        assert(approx(zipf_kl_divergence(""), 0.0));
        assert(approx(zipf_kl_divergence("..."), 0.0));
        const double kl_en = zipf_kl_divergence("documentation");
        const double kl_hex = zipf_kl_divergence("4a6f686e20446f6520657866696c7472");
        const double kl_b32 = zipf_kl_divergence("mfrggzdfmztwq2lkmnqxgylsmfwwkzls");
        const double kl_rand = zipf_kl_divergence("x7q9z2w4j8k1p5v3m6n0b8c2d4f6h8j0");
        assert(kl_en >= 0.0);
        assert(kl_hex > kl_en);
        assert(kl_b32 > kl_en);
        assert(kl_rand > kl_en);
        std::cout << "zipf_kl: en=" << kl_en << " hex=" << kl_hex
                  << " b32=" << kl_b32 << " rand=" << kl_rand << "\n";
    }

    // 6. Bounded-Memory Bloom Filter
    {
        DomainBloomFilter bf(8192);
        assert(bf.bit_count() == 8192);
        assert(bf.estimated_count() == 0);
        assert(!bf.possibly_contains("example.com"));

        bf.add("Example.COM.");
        assert(bf.possibly_contains("example.com"));
        assert(bf.possibly_contains("EXAMPLE.COM"));

        for (int i = 0; i < 200; ++i) {
            bf.add("sub" + std::to_string(i) + ".corp.invalid");
        }
        // Zero false negatives guaranteed
        for (int i = 0; i < 200; ++i) {
            assert(bf.possibly_contains("sub" + std::to_string(i) + ".corp.invalid"));
        }
        const size_t est = bf.estimated_count();
        assert(est >= 170 && est <= 230);

        // Low false positive rate on unseen items (m=8192, n=201, k=4 -> <1% FPR)
        int fps = 0;
        for (int i = 0; i < 500; ++i) {
            if (bf.possibly_contains("unseen" + std::to_string(i) + ".other.invalid")) {
                ++fps;
            }
        }
        assert(fps < 15);

        bf.clear();
        assert(bf.estimated_count() == 0);
        assert(bf.set_bits() == 0);
        assert(!bf.possibly_contains("example.com"));
    }

    // 7. Streaming Tunneling & Exfiltration Window (TunnelWindow)
    {
        TunnelWindow tw;

        // 7a. Active / non-passive telemetry MUST stay INCONCLUSIVE even with tunnel-like payloads
        for (int i = 0; i < 20; ++i) {
            TunnelQueryEvent ev;
            ev.qname = "4a6f686e20446f6520657866696c7472303132333435" + std::to_string(i) + ".tun.invalid";
            ev.qtype = "TXT";
            ev.rcode = 3;
            ev.payload_bytes = 32;
            ev.timestamp_sec = static_cast<double>(i);
            tw.observe(ev);
        }
        auto r_active = tw.evaluate(false);
        assert(r_active.stage == "INCONCLUSIVE" && !r_active.tunnel_anomaly);
        assert(!r_active.passive_telemetry);

        // 7b. Same window with passive_telemetry=true MUST flag ANOMALY
        auto r_passive = tw.evaluate(true);
        assert(r_passive.stage == "ANOMALY" && r_passive.tunnel_anomaly);
        assert(r_passive.passive_telemetry);
        assert(r_passive.total_queries == 20);
        assert(r_passive.unique_queries == 20);
        assert(approx(r_passive.unique_q_ratio, 1.0));
        assert(approx(r_passive.non_ip_rr_ratio, 1.0));
        assert(approx(r_passive.nxdomain_ratio, 1.0));
        assert(r_passive.info_bytes_per_sec > 0.7);
        assert(r_passive.max_label_len >= 40);

        // 7c. Fewer than 10 passive queries MUST stay INCONCLUSIVE
        tw.reset();
        for (int i = 0; i < 9; ++i) {
            tw.observe({"x7q9z2w4j8k1p5v3" + std::to_string(i) + ".tun.invalid", "TXT", 3, 20, static_cast<double>(i)});
        }
        auto r_small = tw.evaluate(true);
        assert(r_small.stage == "INCONCLUSIVE" && !r_small.tunnel_anomaly);

        // 7d. Benign passive browsing window stays OBSERVATION
        tw.reset();
        const std::vector<std::string> benign = {
            "www.example.com", "mail.example.com", "docs.example.com",
            "api.example.com", "www.example.com", "mail.example.com"
        };
        for (int i = 0; i < 30; ++i) {
            tw.observe({benign[static_cast<size_t>(i) % benign.size()], "A", 0, 0, static_cast<double>(i * 10)});
        }
        auto r_benign = tw.evaluate(true);
        assert(r_benign.stage == "OBSERVATION" && !r_benign.tunnel_anomaly);
        assert(r_benign.total_queries == 30);
        assert(r_benign.unique_queries == 4);
        assert(approx(r_benign.non_ip_rr_ratio, 0.0));
        assert(approx(r_benign.nxdomain_ratio, 0.0));

        // 7e. Short-label normal browsing over a short 16s window (high info_bps on short labels)
        // must NOT false-alarm as tunneling (regression for zeek-normal.json / suricata-eve.json).
        tw.reset();
        const std::vector<std::string> short_normal = {
            "www.whitedns.lab", "api.whitedns.lab", "docs.whitedns.lab", "mail.whitedns.lab",
            "ns1.whitedns.lab", "app.whitedns.lab", "cdn.whitedns.lab", "auth.whitedns.lab"
        };
        for (int i = 0; i < 16; ++i) {
            tw.observe({short_normal[static_cast<size_t>(i) % short_normal.size()],
                        (i % 5 == 0) ? "TXT" : "A", 0, 20, static_cast<double>(i)});
        }
        auto r_short_norm = tw.evaluate(true);
        assert(r_short_norm.stage == "OBSERVATION" && !r_short_norm.tunnel_anomaly);
    }

    std::cout << "ALL TunnelingGuard tests passed!\n";
    return 0;
}
