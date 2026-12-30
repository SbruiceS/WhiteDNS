#include "whitedns/core/CryptoHardening.h"

#include <cassert>
#include <cmath>
#include <iostream>
#include <string>
#include <vector>

int main() {
    using namespace whitedns::core;

    // --- 1. PQC DNSSEC Transition & MTU/Fragmentation Estimator ---
    {
        const auto ed = assess_pqc_dnssec(DnssecAlgProfile::Ed25519);
        assert(!ed.is_post_quantum);
        assert(ed.pubkey_bytes == 32 && ed.signature_bytes == 64);
        assert(!ed.exceeds_1232_ipv6 && !ed.exceeds_1472_ipv4 && !ed.exceeds_4096_edns);
        assert(!ed.requires_tcp_fallback);
        assert(ed.amplification_factor > 1.0);

        const auto ecdsa = assess_pqc_dnssec(DnssecAlgProfile::EcdsaP256);
        assert(!ecdsa.is_post_quantum);
        assert(ecdsa.pubkey_bytes == 64 && ecdsa.signature_bytes == 64);
        assert(!ecdsa.exceeds_1232_ipv6);

        const auto rsa = assess_pqc_dnssec(DnssecAlgProfile::Rsa2048);
        assert(!rsa.is_post_quantum);
        assert(rsa.pubkey_bytes == 256 && rsa.signature_bytes == 256);

        const auto f512 = assess_pqc_dnssec(DnssecAlgProfile::Falcon512);
        assert(f512.is_post_quantum);
        assert(f512.pubkey_bytes == 897 && f512.signature_bytes == 666);
        assert(f512.exceeds_1232_ipv6 && f512.exceeds_1472_ipv4 && !f512.exceeds_4096_edns);
        assert(f512.requires_tcp_fallback);

        const auto f1024 = assess_pqc_dnssec(DnssecAlgProfile::Falcon1024);
        assert(f1024.is_post_quantum);
        assert(f1024.pubkey_bytes == 1793 && f1024.signature_bytes == 1280);
        assert(f1024.exceeds_4096_edns && f1024.requires_tcp_fallback);

        const auto mldsa44 = assess_pqc_dnssec(DnssecAlgProfile::MlDsa44);
        assert(mldsa44.is_post_quantum);
        assert(mldsa44.pubkey_bytes == 1312 && mldsa44.signature_bytes == 2420);
        assert(mldsa44.exceeds_1232_ipv6 && mldsa44.exceeds_1472_ipv4 && mldsa44.exceeds_4096_edns);
        assert(mldsa44.requires_tcp_fallback);

        const auto mldsa65 = assess_pqc_dnssec(DnssecAlgProfile::MlDsa65);
        assert(mldsa65.is_post_quantum);
        assert(mldsa65.pubkey_bytes == 1952 && mldsa65.signature_bytes == 3309);
        assert(mldsa65.est_udp_response_bytes > mldsa44.est_udp_response_bytes);

        const auto mldsa87 = assess_pqc_dnssec(DnssecAlgProfile::MlDsa87);
        assert(mldsa87.is_post_quantum);
        assert(mldsa87.pubkey_bytes == 2592 && mldsa87.signature_bytes == 4627);
        assert(mldsa87.est_udp_response_bytes > mldsa65.est_udp_response_bytes);

        const auto slhs = assess_pqc_dnssec(DnssecAlgProfile::SlhDsa128s);
        assert(slhs.is_post_quantum);
        assert(slhs.pubkey_bytes == 32 && slhs.signature_bytes == 7856);
        assert(slhs.exceeds_4096_edns && slhs.requires_tcp_fallback);

        const auto slhf = assess_pqc_dnssec(DnssecAlgProfile::SlhDsa128f);
        assert(slhf.is_post_quantum);
        assert(slhf.pubkey_bytes == 32 && slhf.signature_bytes == 17088);
        assert(slhf.exceeds_4096_edns && slhf.requires_tcp_fallback);
        assert(slhf.amplification_factor > 300.0);
        assert(!slhf.recommendation.empty());

        // Edge case: zero or negative query_bytes clamped cleanly.
        const auto clamped = assess_pqc_dnssec(DnssecAlgProfile::Ed25519, 0, -5, -1, -2);
        assert(std::isfinite(clamped.amplification_factor));
        assert(clamped.est_udp_response_bytes > 0);
    }

    // --- 2. KeyTrap / Algorithmic Complexity DoS Guard ---
    {
        const auto clean = estimate_dnssec_complexity(2, 2, 0, {13, 15}, 2);
        assert(clean.hash_or_verify_pairs == 4);
        assert(!clean.keytrap_risk && !clean.nsec3_iter_risk &&
               !clean.sha1_deprecated && !clean.cname_chain_risk);
        assert(clean.verdict == "acceptable");
        assert(clean.warnings.empty());

        // Exactly at threshold 64 is not flagged; 65 is flagged.
        const auto at_cap = estimate_dnssec_complexity(8, 8, 0, {13}, 8);
        assert(at_cap.hash_or_verify_pairs == 64);
        assert(!at_cap.keytrap_risk && !at_cap.cname_chain_risk);

        const auto keytrap = estimate_dnssec_complexity(10, 8, 0, {13}, 1);
        assert(keytrap.hash_or_verify_pairs == 80);
        assert(keytrap.keytrap_risk);
        assert(keytrap.verdict == "high_risk");
        assert(!keytrap.warnings.empty());

        const auto nsec3_bad = estimate_dnssec_complexity(2, 1, 150, {13}, 0);
        assert(nsec3_bad.nsec3_iter_risk);
        assert(nsec3_bad.verdict == "elevated_risk");

        const auto sha1_5 = estimate_dnssec_complexity(2, 1, 0, {5}, 0);
        assert(sha1_5.sha1_deprecated);
        const auto sha1_7 = estimate_dnssec_complexity(2, 1, 0, {13, 7}, 0);
        assert(sha1_7.sha1_deprecated);

        const auto deep_cname = estimate_dnssec_complexity(1, 1, 0, {15}, 9);
        assert(deep_cname.cname_chain_risk);
        assert(deep_cname.verdict == "elevated_risk");

        // Negative counts clamped safely.
        const auto neg = estimate_dnssec_complexity(-5, -3, -1, {}, -2);
        assert(neg.hash_or_verify_pairs == 0);
        assert(neg.verdict == "acceptable");
    }

    // --- 3. Resolver Security Posture Scorecard ---
    {
        ResolverSecurityInput max_in;
        max_in.resolver = "1.1.1.1";
        max_in.edns0_do = true;
        max_in.dns_cookies_rfc7873 = true;
        max_in.ede_rfc8914 = true;
        max_in.qname_min_rfc9156 = true;
        max_in.case_0x20_preserved = true;
        max_in.encrypted_dot = true;
        max_in.encrypted_doh = true;
        max_in.encrypted_odoh = true;
        max_in.encrypted_doq = true;
        max_in.source_port_bits = 16;
        max_in.txid_randomized = true;

        const auto best = score_resolver_security(max_in);
        assert(best.resolver == "1.1.1.1");
        assert(best.score_0_to_100 == 100);
        assert(best.grade == "A");
        assert(best.gaps.empty());
        assert(!best.strengths.empty());

        ResolverSecurityInput min_in;
        min_in.resolver = "insecure.local";
        min_in.source_port_bits = 0;
        min_in.txid_randomized = false;

        const auto worst = score_resolver_security(min_in);
        assert(worst.score_0_to_100 == 0);
        assert(worst.grade == "F");
        assert(worst.strengths.empty());
        assert(!worst.gaps.empty());

        ResolverSecurityInput mid_in;
        mid_in.resolver = "8.8.8.8";
        mid_in.edns0_do = true;
        mid_in.ede_rfc8914 = true;
        mid_in.qname_min_rfc9156 = true;
        mid_in.encrypted_doh = true;
        mid_in.source_port_bits = 15;
        mid_in.txid_randomized = true;

        const auto mid = score_resolver_security(mid_in);
        assert(mid.score_0_to_100 > worst.score_0_to_100);
        assert(mid.score_0_to_100 < best.score_0_to_100);
        assert(mid.score_0_to_100 >= 65 && mid.score_0_to_100 < 90);
    }

    // --- 4. Differential Resolver Consistency Checker (3-Gate Safe!) ---
    {
        ResolverSnapshot a;
        a.resolver = "1.1.1.1";
        a.rcode = 0;
        a.ad = true;
        a.aa = false;
        a.edns_udp_payload = 1232;
        a.min_ttl = 300;
        a.answers = {"93.184.216.34"};

        ResolverSnapshot b = a;
        b.resolver = "8.8.8.8";
        b.min_ttl = 280; // Small TTL jitter must not trigger ttl_skew_high.

        const auto same = compare_resolver_differential(a, b, false, false);
        assert(same.consistent);
        assert(!same.rcode_mismatch && !same.ad_mismatch && !same.answer_disjoint &&
               !same.ttl_skew_high && !same.ede_mismatch);
        assert(!same.poison_confirmed);
        assert(same.verdict == "consistent");

        // Disjoint answers + AD mismatch + RCODE mismatch WITHOUT all 3 gates: NOT confirmed poison!
        ResolverSnapshot evil = a;
        evil.resolver = "198.51.100.99";
        evil.ad = false;
        evil.min_ttl = 3600;
        evil.has_ede = true;
        evil.ede_code = 6;
        evil.answers = {"203.0.113.66"};

        const auto only_two_a = compare_resolver_differential(a, evil, true, false);
        assert(!only_two_a.consistent);
        assert(only_two_a.answer_disjoint);
        assert(only_two_a.ad_mismatch);
        assert(only_two_a.ede_mismatch);
        assert(only_two_a.ttl_skew_high);
        assert(!only_two_a.poison_confirmed); // Missing aa_disagrees!
        assert(only_two_a.verdict == "divergent_needs_verification");

        const auto only_two_b = compare_resolver_differential(a, evil, false, true);
        assert(only_two_b.answer_disjoint);
        assert(!only_two_b.poison_confirmed); // Missing dnssec_contradiction!

        // Overlapping answers even if dnssec_contradiction && aa_disagrees: NOT confirmed!
        const auto not_disjoint = compare_resolver_differential(a, b, true, true);
        assert(!not_disjoint.answer_disjoint);
        assert(!not_disjoint.poison_confirmed);

        // ALL 3 gates satisfied: confirmed_poison == true.
        const auto confirmed = compare_resolver_differential(a, evil, true, true);
        assert(confirmed.answer_disjoint);
        assert(confirmed.poison_confirmed);
        assert(confirmed.verdict == "confirmed_poison");

        // Case-insensitive answer equality.
        ResolverSnapshot c1 = a;
        c1.answers = {"2001:DB8::1"};
        ResolverSnapshot c2 = a;
        c2.answers = {"2001:db8::1"};
        const auto ipv6_eq = compare_resolver_differential(c1, c2);
        assert(!ipv6_eq.answer_disjoint && ipv6_eq.consistent);
    }

    // --- 5. Core Security Utilities ---
    {
        // constant_time_eq
        assert(constant_time_eq("", ""));
        assert(constant_time_eq("whitedns-cookie", "whitedns-cookie"));
        assert(!constant_time_eq("whitedns-cookie", "whitedns-cookiE"));
        assert(!constant_time_eq("short", "shorter"));
        assert(!constant_time_eq("", "x"));

        // is_valid_rfc1035_hostname
        assert(is_valid_rfc1035_hostname("example.com"));
        assert(is_valid_rfc1035_hostname("sub-1.example.com."));
        assert(is_valid_rfc1035_hostname("a"));
        assert(is_valid_rfc1035_hostname(std::string(63, 'a') + ".com"));
        assert(!is_valid_rfc1035_hostname(""));
        assert(!is_valid_rfc1035_hostname("."));
        assert(!is_valid_rfc1035_hostname("..example.com"));
        assert(!is_valid_rfc1035_hostname("example..com"));
        assert(!is_valid_rfc1035_hostname("-bad.example.com"));
        assert(!is_valid_rfc1035_hostname("bad-.example.com"));
        assert(!is_valid_rfc1035_hostname(std::string(64, 'a') + ".com"));
        assert(!is_valid_rfc1035_hostname(std::string(254, 'a')));
        assert(!is_valid_rfc1035_hostname("bad host.com"));
        assert(!is_valid_rfc1035_hostname("bad;rm -rf /.com"));
        assert(!is_valid_rfc1035_hostname("bad$(id).com"));
        assert(!is_valid_rfc1035_hostname("bad\n.com"));
        assert(!is_valid_rfc1035_hostname("_underscore.example.com"));
        assert(!is_valid_rfc1035_hostname(std::string("a\0b", 3)));

        // is_safe_authorized_target (strict dot-boundary suffix matching)
        const std::vector<std::string> allowed = {"example.com", ".lab.internal."};
        assert(is_safe_authorized_target("example.com", allowed));
        assert(is_safe_authorized_target("EXAMPLE.COM.", allowed));
        assert(is_safe_authorized_target("ns1.example.com", allowed));
        assert(is_safe_authorized_target("a.b.lab.internal", allowed));
        assert(!is_safe_authorized_target("evilexample.com", allowed));
        assert(!is_safe_authorized_target("example.com.evil.net", allowed));
        assert(!is_safe_authorized_target("notlab.internal", allowed));
        assert(!is_safe_authorized_target("evil;example.com", allowed));
        assert(!is_safe_authorized_target("", allowed));
        assert(!is_safe_authorized_target("example.com", {}));
    }

    std::cout << "PASS: test_crypto_hardening\n";
    return 0;
}
