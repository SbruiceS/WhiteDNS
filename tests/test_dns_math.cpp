#include "whitedns/core/DnsMath.h"

#include <cassert>
#include <cmath>
#include <iostream>
#include <limits>
#include <string>
#include <vector>

namespace {

bool approx(double a, double b, double eps = 1e-9) {
    return std::fabs(a - b) <= eps;
}

} // namespace

int main() {
    using namespace whitedns::core;

    // 1. Existing functions regression checks
    assert(approx(shannon_entropy(""), 0.0));
    assert(approx(shannon_entropy("aaaa"), 0.0));
    assert(approx(shannon_entropy("abcd"), 2.0));
    assert(approx(kl_divergence({0.5, 0.5}, {0.5, 0.5}), 0.0));
    assert(approx(cusum({1.0, 1.0, 1.0, 1.0}, 1.0), 0.0));
    assert(approx(first_difference({10.0, 14.5}), 4.5));
    assert(ewma({10.0, 10.0, 10.0}, 0.3) > 9.99);
    Kalman1 kf;
    kf.update(20.0);
    kf.update(20.0);
    assert(kf.x > 19.0 && kf.x < 21.0);
    KalmanJoseph kj;
    kj.update(15.0);
    kj.update(15.0);
    assert(kj.x > 14.0 && kj.x < 16.0);
    Hmm2 hmm;
    assert(hmm.viterbi({0, 1, 0}).size() == 3);
    auto mr = score_name("example.com", {10.0, 12.0, 11.0});
    assert(mr.samples == 3 && mr.confidence > 0.0 && mr.confidence <= 1.0);

    // 2. normalized_shannon_entropy
    assert(approx(normalized_shannon_entropy(""), 0.0));
    assert(approx(normalized_shannon_entropy("a"), 0.0));
    assert(approx(normalized_shannon_entropy("aaaa"), 0.0));
    assert(approx(normalized_shannon_entropy("abcd"), 1.0));
    assert(normalized_shannon_entropy("aabbcc") > 0.0 && normalized_shannon_entropy("aabbcc") < 1.0);
    std::string long_s(400, 'a');
    for (size_t i = 0; i < long_s.size(); ++i) long_s[i] = static_cast<char>(i % 256);
    double nh_long = normalized_shannon_entropy(long_s);
    assert(nh_long >= 0.0 && nh_long <= 1.0 && nh_long > 0.95);

    // 3. jensen_shannon_divergence
    assert(approx(jensen_shannon_divergence({}, {}), 0.0));
    assert(approx(jensen_shannon_divergence({0.5, 0.5}, {0.5}), 0.0));
    assert(approx(jensen_shannon_divergence({0.0, 0.0}, {1.0, 0.0}), 0.0));
    assert(approx(jensen_shannon_divergence({0.3, 0.7}, {0.3, 0.7}), 0.0));
    assert(approx(jensen_shannon_divergence({1.0, 0.0}, {0.0, 1.0}), 1.0));
    double jsd_pq = jensen_shannon_divergence({2.0, 1.0, 1.0}, {1.0, 2.0, 1.0});
    double jsd_qp = jensen_shannon_divergence({1.0, 2.0, 1.0}, {2.0, 1.0, 1.0});
    assert(approx(jsd_pq, jsd_qp));
    assert(jsd_pq > 0.0 && jsd_pq < 1.0);

    // 4. jaccard_similarity
    assert(approx(jaccard_similarity({}, {}), 1.0));
    assert(approx(jaccard_similarity({"1.1.1.1", "8.8.8.8"}, {"8.8.8.8", "1.1.1.1"}), 1.0));
    assert(approx(jaccard_similarity({"1.1.1.1"}, {"8.8.8.8"}), 0.0));
    assert(approx(jaccard_similarity({"a", "a", "b"}, {"b", "c"}), 1.0 / 3.0));
    assert(approx(jaccard_similarity({"a"}, {}), 0.0));

    // 5. ipv4_slash24
    assert(ipv4_slash24("192.0.2.42") == "192.0.2.0/24");
    assert(ipv4_slash24("0.0.0.0") == "0.0.0.0/24");
    assert(ipv4_slash24("255.255.255.255") == "255.255.255.0/24");
    assert(ipv4_slash24("").empty());
    assert(ipv4_slash24("example.com").empty());
    assert(ipv4_slash24("2001:db8::1").empty());
    assert(ipv4_slash24("256.1.1.1").empty());
    assert(ipv4_slash24("1.2.3").empty());
    assert(ipv4_slash24("1.2.3.4.5").empty());
    assert(ipv4_slash24("1.2.3.4/24").empty());
    assert(ipv4_slash24("1.2.3.a").empty());

    // 6. slash24_jaccard (CDN geo-steering vs disjoint poison)
    assert(approx(slash24_jaccard({}, {}), 1.0));
    std::vector<std::string> cdn_a = {"198.51.100.10", "198.51.100.11"};
    std::vector<std::string> cdn_b = {"198.51.100.200", "198.51.100.201"};
    assert(approx(jaccard_similarity(cdn_a, cdn_b), 0.0));
    assert(approx(slash24_jaccard(cdn_a, cdn_b), 1.0));
    assert(approx(slash24_jaccard({"198.51.100.10"}, {"203.0.113.10"}), 0.0));
    assert(approx(slash24_jaccard({"198.51.100.1", "203.0.113.2"}, {"198.51.100.9", "192.0.2.3"}), 1.0 / 3.0));

    // 7. bigram_perplexity & freq_bigram_score
    assert(approx(bigram_perplexity(""), 0.0));
    assert(approx(bigram_perplexity("a"), 0.0));
    assert(approx(freq_bigram_score(""), 0.0));
    assert(approx(freq_bigram_score("a"), 0.0));
    double ppl_legit = bigram_perplexity("documentation.example.com");
    double ppl_dga = bigram_perplexity("x7q9z2w4j8k1p5v3.com");
    double score_legit = freq_bigram_score("documentation");
    double score_dga = freq_bigram_score("x7q9z2w4j8k1p5v3");
    assert(ppl_legit > 1.0 && ppl_dga > ppl_legit);
    assert(score_legit > score_dga);
    assert(score_legit >= 0.0 && score_legit <= 100.0);
    assert(score_dga >= 0.0 && score_dga <= 100.0);

    // 8. chi_square_uniformity
    assert(approx(chi_square_uniformity(""), 0.0));
    assert(approx(chi_square_uniformity("---..."), 0.0));
    std::string all36 = "abcdefghijklmnopqrstuvwxyz0123456789";
    assert(approx(chi_square_uniformity(all36), 0.0));
    std::string repeated(36, 'a');
    assert(approx(chi_square_uniformity(repeated), 35.0 * 36.0));
    assert(chi_square_uniformity(all36) < chi_square_uniformity("eeeeeeeeeeeeeeeeaaaaaaa"));

    // 9. cosine_similarity
    assert(approx(cosine_similarity({}, {}), 0.0));
    assert(approx(cosine_similarity({1.0, 2.0}, {1.0}), 0.0));
    assert(approx(cosine_similarity({0.0, 0.0}, {1.0, 2.0}), 0.0));
    assert(approx(cosine_similarity({1.0, 2.0, 3.0}, {2.0, 4.0, 6.0}), 1.0));
    assert(approx(cosine_similarity({1.0, 0.0}, {0.0, 1.0}), 0.0));
    assert(approx(cosine_similarity({1.0, -2.0}, {-1.0, 2.0}), -1.0));

    // 10. median_value, mad_value, robust_z_score
    assert(approx(median_value({}), 0.0));
    assert(approx(median_value({9.0, 1.0, 5.0}), 5.0));
    assert(approx(median_value({10.0, 2.0, 4.0, 8.0}), 6.0));
    assert(approx(mad_value({}), 0.0));
    assert(approx(mad_value({5.0, 5.0, 5.0}), 0.0));
    assert(approx(mad_value({1.0, 2.0, 3.0, 4.0, 5.0}), 1.0));
    assert(approx(robust_z_score(100.0, {}), 0.0));
    assert(approx(robust_z_score(100.0, {5.0, 5.0, 5.0}), 0.0));
    double rz = robust_z_score(13.0, {1.0, 2.0, 3.0, 4.0, 5.0}); // median=3, MAD=1
    assert(approx(rz, 0.6745 * 10.0));

    // 11. page_cusum
    auto cs_empty = page_cusum({}, 10.0, 1.0, 5.0);
    assert(!cs_empty.alarm && approx(cs_empty.max_pos, 0.0) && approx(cs_empty.max_neg, 0.0));
    auto cs_steady = page_cusum({10.0, 10.2, 9.8, 10.1, 9.9}, 10.0, 0.5, 5.0);
    assert(!cs_steady.alarm && approx(cs_steady.max_pos, 0.0) && approx(cs_steady.max_neg, 0.0));
    auto cs_up = page_cusum({10.0, 15.0, 16.0, 17.0, 18.0}, 10.0, 1.0, 10.0);
    assert(cs_up.alarm && cs_up.max_pos >= 10.0 && cs_up.pos >= 10.0);
    auto cs_down = page_cusum({10.0, 5.0, 4.0, 3.0, 2.0}, 10.0, 1.0, 10.0);
    assert(cs_down.alarm && cs_down.max_neg >= 10.0 && cs_down.neg >= 10.0);

    // 12. beacon_periodicity_score
    assert(approx(beacon_periodicity_score({}), 0.0));
    assert(approx(beacon_periodicity_score({1000.0, 1000.0}), 0.0));
    double b_const = beacon_periodicity_score({60000, 60000, 60000, 60000, 60000, 60000});
    assert(approx(b_const, 1.0));
    double b_jitter = beacon_periodicity_score({59000, 61000, 59500, 60500, 59200, 60800, 59400, 60600});
    double b_noise = beacon_periodicity_score({10, 5000, 25, 18000, 60, 400, 45000, 15});
    assert(b_jitter > 0.65 && b_jitter <= 1.0);
    assert(b_noise >= 0.0 && b_noise < 0.35);
    assert(b_jitter > b_noise);

    // 13. bayesian_posterior
    assert(approx(bayesian_posterior(0.5, 0.7, 0.7), 0.5));
    double bp = bayesian_posterior(0.01, 0.9, 0.1);
    assert(approx(bp, (0.01 * 0.9) / (0.01 * 0.9 + 0.99 * 0.1)));
    assert(approx(bayesian_posterior(0.25, 0.0, 0.0), 0.25));
    assert(approx(bayesian_posterior(-1.0, 0.9, 0.1), 0.0));
    assert(approx(bayesian_posterior(2.0, 0.9, 0.1), 1.0));
    double bp_nan = bayesian_posterior(0.3, std::numeric_limits<double>::quiet_NaN(), 0.5);
    assert(bp_nan >= 0.0 && bp_nan <= 1.0 && std::isfinite(bp_nan));

    // 14. score_dga_lexical
    auto dga_legit = score_dga_lexical("documentation.example.com");
    auto dga_rand = score_dga_lexical("x7q9z2w4j8k1p5v3m6n0.evil.invalid");
    assert(!dga_legit.lexical_indicator);
    assert(dga_rand.lexical_indicator);
    assert(dga_rand.composite_risk > dga_legit.composite_risk);
    assert(dga_rand.digit_ratio > dga_legit.digit_ratio);
    assert(dga_rand.reason.find("lexical") != std::string::npos);
    assert(dga_legit.reason.find("not a malware-family claim") != std::string::npos);

    std::cout << "dns_math tests passed"
              << " (ppl_legit=" << ppl_legit << " ppl_dga=" << ppl_dga
              << " score_legit=" << score_legit << " score_dga=" << score_dga
              << " b_jitter=" << b_jitter << " b_noise=" << b_noise
              << " risk_legit=" << dga_legit.composite_risk
              << " risk_dga=" << dga_rand.composite_risk << ")\n";
    return 0;
}
