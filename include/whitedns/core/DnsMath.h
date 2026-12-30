#ifndef WHITEDNS_CORE_DNSMATH_H
#define WHITEDNS_CORE_DNSMATH_H

#include <string>
#include <vector>

namespace whitedns {
namespace core {

// Scalar Kalman filter for RTT or TTL.
// State is one number. Process noise q, measurement noise r.
struct Kalman1 {
    double x = 0;
    double p = 1;
    double q = 1;
    double r = 4;
    int n = 0;
    void update(double z);
};

struct MathReport {
    std::string qname;
    double entropy = 0;
    double smoothed_rtt_ms = 0;
    double innovation_ms = 0;
    double residual_sq = 0;   // convex in the innovation
    double confidence = 0;    // 1 / (1 + residual), in (0, 1]
    int samples = 0;
    std::string note;
};

double shannon_entropy(const std::string& s);
double ewma(const std::vector<double>& x, double alpha = 0.3);
double first_difference(const std::vector<double>& x);
// DFT magnitude on a regularly sampled window. Irregular DNS events must be binned first.
std::vector<double> dft_magnitude(const std::vector<double>& x);
// Welch PSD: average of windowed DFTs. Window length and overlap are explicit.
std::vector<double> welch_psd(const std::vector<double>& x, int window = 8, int overlap = 4);
double kl_divergence(const std::vector<double>& p, const std::vector<double>& q);
double cusum(const std::vector<double>& x, double target);
// Joseph-form scalar Kalman. More stable covariance update.
struct KalmanJoseph {
    double x = 0;
    double p = 1;
    double q = 1;
    double r = 4;
    int n = 0;
    void update(double z);
};

// Two-state HMM. States 0=normal, 1=anomaly. Observations are binary.
struct Hmm2 {
    double a00 = 0.9, a01 = 0.1, a10 = 0.3, a11 = 0.7;
    double b0 = 0.9, b1 = 0.2;
    std::vector<int> viterbi(const std::vector<int>& obs) const;
    // Estimate emission probabilities from labeled observations.
    void train(const std::vector<int>& obs, const std::vector<int>& states);
};
MathReport score_name(const std::string& qname, const std::vector<double>& rtt_ms);

// Normalized Shannon entropy in [0, 1], divided by log2(min(|s|, 256)).
// Returns 0.0 for empty or single-character strings; 1.0 when all bytes are distinct (|s| <= 256).
double normalized_shannon_entropy(const std::string& s);

// Symmetric Jensen-Shannon divergence using log2, bounded in [0, 1].
// Normalizes non-negative input distributions; returns 0.0 on empty/mismatched/zero-sum inputs.
double jensen_shannon_divergence(const std::vector<double>& p, const std::vector<double>& q);

// Set-based Jaccard similarity |A n B| / |A u B|. Returns 1.0 when both sets are empty.
double jaccard_similarity(const std::vector<std::string>& a, const std::vector<std::string>& b);

// Converts a strict IPv4 dotted-quad to "a.b.c.0/24", or empty string if not valid IPv4.
std::string ipv4_slash24(const std::string& ip);

// Set-based Jaccard similarity over IPv4 /24 prefixes (non-IPv4 entries ignored).
// Reduces CDN geo-steering false positives; returns 1.0 if both /24 sets are empty.
double slash24_jaccard(const std::vector<std::string>& a, const std::vector<std::string>& b);

// Laplace-smoothed character bigram perplexity against a built-in English/legitimate-domain
// transition frequency table over DNS LDH characters [a-z0-9-]. Dots act as label boundaries.
// Returns 0.0 if no label contains at least 2 LDH characters.
double bigram_perplexity(const std::string& s);

// freq.py-style average/composite bigram likelihood score in [0, 100].
// Higher = more English/legitimate-like; lower = more random/algorithmic.
// Offline and explainable lexical signal; returns 0.0 if no label has >= 2 LDH chars.
double freq_bigram_score(const std::string& s);

// Pearson chi-square statistic against a uniform distribution over [a-z0-9] (36 bins).
// Low values (~0..50) match uniform random/encoded payloads; high values indicate skewed text.
// Returns 0.0 if s contains no ASCII alphanumeric characters.
double chi_square_uniformity(const std::string& s);

// Cosine similarity in [-1, 1]; returns 0.0 on empty, mismatched, or zero-norm vectors.
double cosine_similarity(const std::vector<double>& a, const std::vector<double>& b);

// Sample median; returns 0.0 on empty input.
double median_value(std::vector<double> values);

// Median Absolute Deviation (median(|x_i - median(x)|)); returns 0.0 on empty input.
double mad_value(const std::vector<double>& values);

// Iglewicz-Hoaglin modified z-score: 0.6745 * (x - median) / MAD.
// Returns 0.0 when baseline is empty or MAD is zero (safe, no Inf/NaN).
double robust_z_score(double x, const std::vector<double>& baseline);

struct CusumResult {
    double pos = 0;
    double neg = 0;
    double max_pos = 0;
    double max_neg = 0;
    bool alarm = false;
};

// Two-sided Page's CUSUM with explicit slack k and decision interval h.
CusumResult page_cusum(const std::vector<double>& x, double target, double slack, double threshold);

// Coefficient-of-variation + peak normalized autocorrelation score in [0, 1]
// for C2 beacon periodicity detection on inter-arrival intervals (ms).
double beacon_periodicity_score(const std::vector<double>& inter_arrival_ms);

// Numerically safe Bayesian posterior update clamped to [0, 1].
double bayesian_posterior(double prior, double likelihood_h1, double likelihood_h0);

struct DgaLexicalScore {
    double entropy = 0;
    double norm_entropy = 0;
    double bigram_score = 0;
    double perplexity = 0;
    double chi_square = 0;
    int first_label_len = 0;
    double digit_ratio = 0;
    double vowel_ratio = 0;
    double composite_risk = 0;
    bool lexical_indicator = false;
    std::string reason;
};

// Multi-feature offline lexical scorer for the first label of qname.
// Explicitly labeled as a lexical indicator only, never a malware-family claim.
DgaLexicalScore score_dga_lexical(const std::string& qname);

} // namespace core
} // namespace whitedns

#endif
