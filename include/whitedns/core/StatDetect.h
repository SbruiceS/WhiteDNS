#ifndef WHITEDNS_CORE_STATDETECT_H
#define WHITEDNS_CORE_STATDETECT_H

#include <string>
#include <vector>

namespace whitedns {
namespace core {

struct StatReport {
    std::string qname;
    int samples = 0;
    double mean_rtt = 0;
    double var_rtt = 0;
    double z_rtt = 0;
    double sprt_llr = 0;          // Wald sequential log-likelihood ratio
    double poisson_p = 1;         // P(rate >= observed | baseline lambda)
    double amp_ratio = 0;         // response answers / 1 query
    double c2_entropy = 0;
    double poison_posterior = 0;  // Bayes, prior 0.01
    double robust_z = 0;          // Iglewicz-Hoaglin modified z-score vs RTT history
    double cusum_max = 0;         // Two-sided Page's CUSUM peak
    bool cusum_alarm = false;     // Page's CUSUM threshold exceeded (requires baseline)
    double beacon_score = 0;      // C2 beacon periodicity (0 unless inter-arrival timings supplied)
    double dga_bigram_score = 0;  // freq.py-style bigram score [0, 100]
    double dga_perplexity = 0;    // Laplace-smoothed bigram perplexity
    double chi_square = 0;        // Pearson chi-square uniformity over [a-z0-9]
    bool single_vantage_inconclusive = true; // Single vantage stays inconclusive
    std::string flood;
    std::string amplify;
    std::string c2;
    std::string poison;
    std::string note;
};

StatReport run_stat_detect(const std::string& qname);
void print_stat_detect(const StatReport& r);

} // namespace core
} // namespace whitedns

#endif
