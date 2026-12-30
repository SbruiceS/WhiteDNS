#include "whitedns/core/DnsMath.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <map>
#include <set>
#include <sstream>

namespace whitedns {
namespace core {

void Kalman1::update(double z) {
    if (n == 0) {
        x = z;
        p = r;
        n = 1;
        return;
    }
    double p_pred = p + q;
    double k = p_pred / (p_pred + r);
    double innov = z - x;
    x = x + k * innov;
    p = (1.0 - k) * p_pred;
    n++;
}

double shannon_entropy(const std::string& s) {
    if (s.empty()) return 0;
    std::map<char, int> f;
    for (char c : s) f[c]++;
    double h = 0;
    for (const auto& kv : f) {
        double p = static_cast<double>(kv.second) / static_cast<double>(s.size());
        h -= p * std::log2(p);
    }
    return h;
}

double ewma(const std::vector<double>& x, double alpha) {
    if (x.empty()) return 0;
    double y = x[0];
    for (size_t i = 1; i < x.size(); ++i) y = alpha * x[i] + (1.0 - alpha) * y;
    return y;
}

double first_difference(const std::vector<double>& x) {
    if (x.size() < 2) return 0;
    return x.back() - x[x.size() - 2];
}

std::vector<double> dft_magnitude(const std::vector<double>& x) {
    std::vector<double> mag;
    int n = static_cast<int>(x.size());
    if (n < 2) return mag;
    int half = n / 2;
    mag.resize(half);
    for (int k = 0; k < half; ++k) {
        double re = 0, im = 0;
        for (int t = 0; t < n; ++t) {
            double ang = 2.0 * 3.141592653589793 * k * t / n;
            re += x[t] * std::cos(ang);
            im -= x[t] * std::sin(ang);
        }
        mag[k] = std::sqrt(re * re + im * im);
    }
    return mag;
}

std::vector<double> welch_psd(const std::vector<double>& x, int window, int overlap) {
    std::vector<double> acc;
    if (window < 4 || overlap >= window || static_cast<int>(x.size()) < window) return acc;
    int step = window - overlap;
    int count = 0;
    for (int start = 0; start + window <= static_cast<int>(x.size()); start += step) {
        std::vector<double> seg(x.begin() + start, x.begin() + start + window);
        auto mag = dft_magnitude(seg);
        if (acc.empty()) acc.assign(mag.size(), 0);
        for (size_t i = 0; i < mag.size() && i < acc.size(); ++i) acc[i] += mag[i] * mag[i];
        count++;
    }
    if (count > 0) for (double& v : acc) v /= count;
    return acc;
}

double kl_divergence(const std::vector<double>& p, const std::vector<double>& q) {
    if (p.size() != q.size() || p.empty()) return 0;
    double s = 0;
    for (size_t i = 0; i < p.size(); ++i) {
        if (p[i] <= 0 || q[i] <= 0) continue;
        s += p[i] * std::log2(p[i] / q[i]);
    }
    return s;
}

double cusum(const std::vector<double>& x, double target) {
    double s = 0, peak = 0;
    for (double v : x) {
        s = std::max(0.0, s + (v - target));
        peak = std::max(peak, s);
    }
    return peak;
}

void KalmanJoseph::update(double z) {
    if (n == 0) { x = z; p = r; n = 1; return; }
    double p_pred = p + q;
    double k = p_pred / (p_pred + r);
    double innov = z - x;
    x = x + k * innov;
    // Joseph form: P = (I-KH)P(I-KH)' + KRK'
    double ikh = 1.0 - k;
    p = ikh * p_pred * ikh + k * r * k;
    n++;
}

std::vector<int> Hmm2::viterbi(const std::vector<int>& obs) const {
    std::vector<int> path;
    if (obs.empty()) return path;
    double v0 = 0.5, v1 = 0.5;
    std::vector<int> prev0, prev1;
    for (int o : obs) {
        double e0 = (o == 0) ? b0 : (1.0 - b0);
        double e1 = (o == 0) ? b1 : (1.0 - b1);
        double n0 = std::max(v0 * a00, v1 * a10) * e0;
        double n1 = std::max(v0 * a01, v1 * a11) * e1;
        int p0 = (v0 * a00 >= v1 * a10) ? 0 : 1;
        int p1 = (v0 * a01 >= v1 * a11) ? 0 : 1;
        prev0.push_back(p0);
        prev1.push_back(p1);
        v0 = n0; v1 = n1;
    }
    int state = (v0 >= v1) ? 0 : 1;
    path.resize(obs.size());
    for (int t = static_cast<int>(obs.size()) - 1; t >= 0; --t) {
        path[t] = state;
        state = (state == 0) ? prev0[t] : prev1[t];
    }
    return path;
}

void Hmm2::train(const std::vector<int>& obs, const std::vector<int>& states) {
    if (obs.size() != states.size() || obs.empty()) return;
    int n0 = 0, n1 = 0, e0 = 0, e1 = 0;
    for (size_t i = 0; i < obs.size(); ++i) {
        if (states[i] == 0) { n0++; if (obs[i] == 0) e0++; }
        else { n1++; if (obs[i] == 0) e1++; }
    }
    if (n0 > 0) b0 = static_cast<double>(e0) / n0;
    if (n1 > 0) b1 = static_cast<double>(e1) / n1;
}

MathReport score_name(const std::string& qname, const std::vector<double>& rtt_ms) {
    MathReport rep;
    rep.qname = qname;
    rep.entropy = shannon_entropy(qname);
    Kalman1 kf;
    kf.q = 2.0;
    kf.r = 9.0;
    double last_innov = 0;
    for (double z : rtt_ms) {
        double before = kf.x;
        kf.update(z);
        if (kf.n > 1) last_innov = z - before;
    }
    rep.samples = kf.n;
    rep.smoothed_rtt_ms = kf.x;
    rep.innovation_ms = last_innov;
    rep.residual_sq = last_innov * last_innov;
    rep.confidence = 1.0 / (1.0 + rep.residual_sq / (kf.r > 0 ? kf.r : 1.0));
    rep.note = "entropy is Shannon. residual_sq is convex in the innovation. "
               "Kalman is a scalar filter on RTT. "
               "Manifold, Lie algebra, and AG codes are not used: they do not describe DNS records.";
    return rep;
}

namespace {

constexpr int kLdhVocab = 37; // 'a'-'z' (0..25), '0'-'9' (26..35), '-' (36)

int ldh_index(char c) {
    unsigned char uc = static_cast<unsigned char>(c);
    if (uc >= 'A' && uc <= 'Z') uc = static_cast<unsigned char>(uc - 'A' + 'a');
    if (uc >= 'a' && uc <= 'z') return uc - 'a';
    if (uc >= '0' && uc <= '9') return 26 + (uc - '0');
    if (uc == '-') return 36;
    return -1;
}

struct BigramModel {
    std::array<std::array<double, kLdhVocab>, kLdhVocab> prob{};
    std::array<std::array<double, kLdhVocab>, kLdhVocab> logp{};
    double min_logp = 0.0;
    double ref_high_logp = 0.0;

    BigramModel() {
        std::array<std::array<double, kLdhVocab>, kLdhVocab> counts{};

        // Built-in English + legitimate-domain bigram weights (scaled relative frequencies).
        // Derived from standard English letter-pair statistics and common web/DNS tokens.
        struct Pair { const char* bg; double w; };
        static const Pair kPairs[] = {
            // Very high frequency English bigrams
            {"th", 152}, {"he", 128}, {"in", 94}, {"er", 94}, {"an", 82}, {"re", 68},
            {"on", 57},  {"at", 59},  {"en", 55}, {"nd", 63}, {"ti", 53}, {"es", 56},
            {"or", 52},  {"te", 51},  {"of", 42}, {"ed", 53}, {"is", 46}, {"it", 47},
            {"al", 46},  {"ar", 46},  {"st", 55}, {"to", 52}, {"nt", 48}, {"ng", 42},
            {"se", 44},  {"ha", 40},  {"as", 39}, {"ou", 38}, {"io", 39}, {"le", 37},
            {"ve", 34},  {"co", 42},  {"me", 34}, {"de", 33}, {"hi", 30}, {"ri", 34},
            {"ro", 32},  {"ic", 31},  {"ne", 31}, {"ea", 31}, {"ra", 30}, {"ce", 29},
            {"li", 28},  {"ch", 27},  {"ll", 26}, {"be", 25}, {"ma", 26}, {"si", 26},
            {"om", 26},  {"ur", 24},  {"ca", 26}, {"el", 25}, {"ta", 25}, {"la", 24},
            {"ns", 24},  {"di", 23},  {"fo", 22}, {"ho", 22}, {"pe", 22}, {"ec", 23},
            {"pr", 23},  {"no", 22},  {"ct", 22}, {"us", 21},  {"ac", 22}, {"ot", 21},
            {"il", 21},  {"tr", 21},  {"ly", 20}, {"nc", 20}, {"et", 20}, {"ut", 19},
            {"ss", 19},  {"so", 20},  {"rs", 19}, {"un", 19}, {"lo", 19}, {"wa", 18},
            {"ge", 18},  {"ie", 18},  {"wh", 18}, {"ee", 18}, {"wi", 18}, {"em", 18},
            {"ad", 18},  {"ol", 18},  {"rt", 18}, {"po", 18}, {"we", 18}, {"na", 18},
            {"ul", 17},  {"ni", 17},  {"ts", 17}, {"mo", 17}, {"ow", 17}, {"pa", 17},
            {"im", 16},  {"mi", 17},  {"ai", 16}, {"sh", 16}, {"ir", 16}, {"su", 16},
            {"id", 16},  {"os", 16},  {"iv", 15}, {"ia", 15}, {"am", 16}, {"fi", 15},
            {"ci", 15},  {"vi", 15},  {"pl", 16}, {"ig", 15}, {"tu", 14}, {"ev", 14},
            {"ld", 14},  {"ry", 14},  {"mp", 14}, {"fe", 13}, {"bl", 13}, {"ab", 13},
            {"gh", 13},  {"ty", 13},  {"op", 14}, {"wo", 13}, {"sa", 13}, {"ay", 13},
            {"ex", 14},  {"ke", 12},  {"fr", 13}, {"ov", 12}, {"go", 16}, {"oo", 18},
            {"og", 14},  {"gl", 14},  {"do", 15}, {"oc", 14}, {"cs", 12}, {"cr", 13},
            {"cl", 12},  {"br", 12},  {"dr", 11}, {"fl", 11}, {"gr", 12}, {"ph", 11},
            {"qu", 11},  {"sc", 12}, {"sp", 12}, {"sw", 10}, {"wr", 10}, {"gu", 10},
            {"hu", 10},  {"ub", 11},  {"gi", 12}, {"ft", 12}, {"ap", 14}, {"pi", 12},
            {"ww", 14},  {"ht", 11},  {"tp", 11}, {"ds", 12}, {"dn", 10}, {"cd", 10},
            {"my", 10},  {"bu", 11},  {"ck", 12}, {"cu", 11}, {"da", 13}, {"du", 10},
            {"ep", 12},  {"eu", 10},  {"fa", 11}, {"ga", 11}, {"he", 128},{"hr", 9},
            {"ip", 12},  {"ja", 8},   {"jo", 9},  {"ju", 8},  {"ka", 8},  {"ki", 10},
            {"ko", 7},   {"lu", 9},   {"mb", 10}, {"mn", 7},  {"ms", 10}, {"mu", 10},
            {"nl", 7},   {"ny", 10},  {"ob", 10}, {"od", 11}, {"ok", 9},  {"oo", 18},
            {"pa", 17},  {"pu", 10},  {"rb", 9},  {"rc", 11}, {"rd", 12}, {"rg", 11},
            {"rk", 11},  {"rm", 11},  {"rn", 12}, {"rp", 9},  {"rr", 11}, {"ru", 11},
            {"rv", 9},   {"ry", 14},  {"sb", 7},  {"sl", 10}, {"sm", 10}, {"sn", 8},
            {"sy", 10},  {"tc", 9},   {"tt", 13}, {"tw", 9},  {"ua", 10}, {"ue", 11},
            {"ug", 10},  {"ui", 10},  {"uk", 7},  {"um", 11}, {"up", 11}, {"va", 11},
            {"vo", 9},   {"wl", 6},   {"ws", 9},  {"ye", 10}, {"yo", 10}, {"ze", 7},
            {"bo", 11},  {"ba", 12},  {"bi", 11}, {"bs", 9},  {"ch", 27}, {"cu", 11},
            {"dg", 8},   {"ea", 31},  {"ef", 12}, {"eg", 11}, {"ei", 12}, {"eo", 10},
            {"ew", 10},  {"ey", 11},  {"fo", 22}, {"fu", 10}, {"gm", 6},  {"gn", 9},
            {"gr", 12},  {"hn", 8},   {"hy", 8},  {"ib", 10}, {"if", 11}, {"ik", 8},
            {"ip", 12},  {"ix", 7},   {"ld", 14}, {"lf", 9},  {"lk", 8},  {"lm", 8},
            {"lp", 9},   {"ls", 11},  {"lt", 12}, {"lv", 8},  {"nc", 20}, {"nf", 10},
            {"nn", 11},  {"np", 8},   {"nw", 7},  {"oa", 10}, {"oe", 8},  {"oi", 10},
            {"on", 57},  {"ov", 12},  {"ox", 7},  {"oy", 8},  {"pt", 10}, {"rf", 8},
            {"rl", 10},  {"sk", 9},   {"uc", 11}, {"ud", 10}, {"uf", 7},  {"ux", 6},
            {"xa", 8},   {"xe", 8},   {"xi", 8},  {"xt", 9},  {"ya", 7},  {"ys", 10},
            {"za", 6},   {"zi", 6},   {"zo", 6},  {"zu", 6},
        };
        for (const auto& p : kPairs) {
            int i = ldh_index(p.bg[0]);
            int j = ldh_index(p.bg[1]);
            if (i >= 0 && j >= 0) counts[i][j] += p.w;
        }

        // Mild unigram-like backing for common letters and hyphen transitions
        // (avoids punishing normal compound labels like "api-docs" or "web2").
        for (int i = 0; i < 26; ++i) {
            counts[i][36] += 4.0; // letter -> '-'
            counts[36][i] += 6.0; // '-' -> letter
        }
        // Digit -> digit transitions moderately common in hostnames (e.g., "01", "24")
        for (int i = 26; i < 36; ++i) {
            for (int j = 26; j < 36; ++j) counts[i][j] += 1.5;
            counts[36][i] += 1.0;
        }

        // Standard English/domain unigram prior over [a-z0-9-] for Dirichlet backoff:
        // P(j | i) = (count(i, j) + m * U(j)) / (row_sum(i) + m).
        // Sums to exactly 1.0 per row and avoids inflating unseen transitions after rare chars/digits.
        std::array<double, kLdhVocab> unigram{};
        static const double kLetterFreq[26] = {
            8.17, 1.49, 2.78, 4.25, 12.70, 2.23, 2.02, 6.09, 6.97, 0.15,
            0.77, 4.03, 2.41, 6.75, 7.51,  1.93, 0.10, 5.99, 6.33, 9.06,
            2.76, 0.98, 2.36, 0.15, 1.97,  0.07
        };
        double u_sum = 0.0;
        for (int j = 0; j < 26; ++j) { unigram[j] = kLetterFreq[j]; u_sum += unigram[j]; }
        for (int j = 26; j < 36; ++j) { unigram[j] = 0.35; u_sum += unigram[j]; } // digits
        unigram[36] = 1.2; u_sum += unigram[36];                                  // hyphen
        for (int j = 0; j < kLdhVocab; ++j) unigram[j] /= u_sum;

        constexpr double kPriorStrength = 25.0;
        for (int i = 0; i < kLdhVocab; ++i) {
            double row_sum = 0.0;
            for (int j = 0; j < kLdhVocab; ++j) row_sum += counts[i][j];
            double denom = row_sum + kPriorStrength;
            for (int j = 0; j < kLdhVocab; ++j) {
                double p = (counts[i][j] + kPriorStrength * unigram[j]) / denom;
                prob[i][j] = p;
                logp[i][j] = std::log(p);
            }
        }
        // Calibrated log-probability bounds for [0, 100] freq.py-style scoring:
        // rare/random unseen transitions sit near ~0.0005..0.004; natural English sits near ~0.06..0.15.
        min_logp = std::log(0.0008);
        ref_high_logp = std::log(0.085);
    }
};

const BigramModel& get_bigram_model() {
    static const BigramModel kModel;
    return kModel;
}

std::string extract_first_label(const std::string& qname) {
    std::string s = qname;
    while (!s.empty() && s.back() == '.') s.pop_back();
    auto dot = s.find('.');
    return dot == std::string::npos ? s : s.substr(0, dot);
}

double clamp01(double v) {
    if (std::isnan(v)) return 0.0;
    if (v < 0.0) return 0.0;
    if (v > 1.0) return 1.0;
    return v;
}

} // namespace

double normalized_shannon_entropy(const std::string& s) {
    if (s.size() <= 1) return 0.0;
    double denom = std::log2(static_cast<double>(std::min<size_t>(s.size(), 256)));
    if (denom <= 0.0) return 0.0;
    return clamp01(shannon_entropy(s) / denom);
}

double jensen_shannon_divergence(const std::vector<double>& p, const std::vector<double>& q) {
    if (p.size() != q.size() || p.empty()) return 0.0;
    double sum_p = 0.0, sum_q = 0.0;
    for (size_t i = 0; i < p.size(); ++i) {
        if (p[i] > 0.0) sum_p += p[i];
        if (q[i] > 0.0) sum_q += q[i];
    }
    if (sum_p <= 0.0 || sum_q <= 0.0) return 0.0;

    std::vector<double> pn(p.size(), 0.0), qn(q.size(), 0.0), m(p.size(), 0.0);
    for (size_t i = 0; i < p.size(); ++i) {
        pn[i] = (p[i] > 0.0) ? (p[i] / sum_p) : 0.0;
        qn[i] = (q[i] > 0.0) ? (q[i] / sum_q) : 0.0;
        m[i] = 0.5 * (pn[i] + qn[i]);
    }
    double jsd = 0.5 * kl_divergence(pn, m) + 0.5 * kl_divergence(qn, m);
    return clamp01(jsd);
}

double jaccard_similarity(const std::vector<std::string>& a, const std::vector<std::string>& b) {
    std::set<std::string> sa(a.begin(), a.end());
    std::set<std::string> sb(b.begin(), b.end());
    if (sa.empty() && sb.empty()) return 1.0;
    size_t inter = 0;
    for (const auto& item : sa) {
        if (sb.count(item)) inter++;
    }
    size_t uni = sa.size() + sb.size() - inter;
    return uni == 0 ? 1.0 : static_cast<double>(inter) / static_cast<double>(uni);
}

std::string ipv4_slash24(const std::string& ip) {
    if (ip.empty()) return "";
    int octets[4] = {0, 0, 0, 0};
    int part = 0;
    int digits = 0;
    int val = 0;
    for (char c : ip) {
        if (c == '.') {
            if (digits == 0 || part >= 3 || val > 255) return "";
            octets[part++] = val;
            val = 0;
            digits = 0;
        } else if (c >= '0' && c <= '9') {
            if (digits >= 3) return "";
            val = val * 10 + (c - '0');
            digits++;
        } else {
            return "";
        }
    }
    if (part != 3 || digits == 0 || val > 255) return "";
    octets[3] = val;
    std::ostringstream oss;
    oss << octets[0] << '.' << octets[1] << '.' << octets[2] << ".0/24";
    return oss.str();
}

double slash24_jaccard(const std::vector<std::string>& a, const std::vector<std::string>& b) {
    std::vector<std::string> pa, pb;
    for (const auto& ip : a) {
        std::string p = ipv4_slash24(ip);
        if (!p.empty()) pa.push_back(std::move(p));
    }
    for (const auto& ip : b) {
        std::string p = ipv4_slash24(ip);
        if (!p.empty()) pb.push_back(std::move(p));
    }
    return jaccard_similarity(pa, pb);
}

double bigram_perplexity(const std::string& s) {
    const auto& model = get_bigram_model();
    double sum_logp = 0.0;
    int count = 0;
    int prev = -1;
    for (char c : s) {
        int idx = ldh_index(c);
        if (idx < 0) {
            prev = -1; // dot or non-LDH acts as label boundary
            continue;
        }
        if (prev >= 0) {
            sum_logp += model.logp[prev][idx];
            count++;
        }
        prev = idx;
    }
    if (count == 0) return 0.0;
    return std::exp(-sum_logp / static_cast<double>(count));
}

double freq_bigram_score(const std::string& s) {
    const auto& model = get_bigram_model();
    double sum_logp = 0.0;
    int count = 0;
    int prev = -1;
    for (char c : s) {
        int idx = ldh_index(c);
        if (idx < 0) {
            prev = -1;
            continue;
        }
        if (prev >= 0) {
            sum_logp += model.logp[prev][idx];
            count++;
        }
        prev = idx;
    }
    if (count == 0) return 0.0;
    double mean_logp = sum_logp / static_cast<double>(count);
    double span = model.ref_high_logp - model.min_logp;
    if (span <= 0.0) return 0.0;
    return 100.0 * clamp01((mean_logp - model.min_logp) / span);
}

double chi_square_uniformity(const std::string& s) {
    std::array<int, 36> counts{};
    int total = 0;
    for (char c : s) {
        unsigned char uc = static_cast<unsigned char>(c);
        if (uc >= 'A' && uc <= 'Z') {
            counts[uc - 'A']++;
            total++;
        } else if (uc >= 'a' && uc <= 'z') {
            counts[uc - 'a']++;
            total++;
        } else if (uc >= '0' && uc <= '9') {
            counts[26 + (uc - '0')]++;
            total++;
        }
    }
    if (total == 0) return 0.0;
    double expected = static_cast<double>(total) / 36.0;
    double chi2 = 0.0;
    for (int obs : counts) {
        double diff = static_cast<double>(obs) - expected;
        chi2 += (diff * diff) / expected;
    }
    return chi2;
}

double cosine_similarity(const std::vector<double>& a, const std::vector<double>& b) {
    if (a.size() != b.size() || a.empty()) return 0.0;
    double dot = 0.0, na = 0.0, nb = 0.0;
    for (size_t i = 0; i < a.size(); ++i) {
        dot += a[i] * b[i];
        na += a[i] * a[i];
        nb += b[i] * b[i];
    }
    if (na <= 0.0 || nb <= 0.0) return 0.0;
    double val = dot / (std::sqrt(na) * std::sqrt(nb));
    if (std::isnan(val)) return 0.0;
    return std::max(-1.0, std::min(1.0, val));
}

double median_value(std::vector<double> values) {
    if (values.empty()) return 0.0;
    std::sort(values.begin(), values.end());
    size_t mid = values.size() / 2;
    if (values.size() % 2 == 1) return values[mid];
    return 0.5 * (values[mid - 1] + values[mid]);
}

double mad_value(const std::vector<double>& values) {
    if (values.empty()) return 0.0;
    double med = median_value(values);
    std::vector<double> dev;
    dev.reserve(values.size());
    for (double v : values) dev.push_back(std::fabs(v - med));
    return median_value(std::move(dev));
}

double robust_z_score(double x, const std::vector<double>& baseline) {
    if (baseline.empty()) return 0.0;
    double med = median_value(baseline);
    double mad = mad_value(baseline);
    if (mad <= 0.0 || !std::isfinite(mad)) return 0.0;
    double z = 0.6745 * (x - med) / mad;
    return std::isfinite(z) ? z : 0.0;
}

CusumResult page_cusum(const std::vector<double>& x, double target, double slack, double threshold) {
    CusumResult res;
    double k = slack > 0.0 ? slack : 0.0;
    double sp = 0.0, sn = 0.0;
    for (double v : x) {
        if (!std::isfinite(v)) continue;
        sp = std::max(0.0, sp + (v - target - k));
        sn = std::max(0.0, sn + (target - v - k));
        res.max_pos = std::max(res.max_pos, sp);
        res.max_neg = std::max(res.max_neg, sn);
    }
    res.pos = sp;
    res.neg = sn;
    res.alarm = (threshold > 0.0) && (res.max_pos >= threshold || res.max_neg >= threshold);
    return res;
}

double beacon_periodicity_score(const std::vector<double>& inter_arrival_ms) {
    std::vector<double> vals;
    vals.reserve(inter_arrival_ms.size());
    for (double v : inter_arrival_ms) {
        if (std::isfinite(v) && v >= 0.0) vals.push_back(v);
    }
    if (vals.size() < 3) return 0.0;

    double sum = 0.0;
    for (double v : vals) sum += v;
    double mean = sum / static_cast<double>(vals.size());
    if (mean <= 0.0) return 0.0;

    double ss = 0.0;
    for (double v : vals) {
        double d = v - mean;
        ss += d * d;
    }
    double variance = ss / static_cast<double>(vals.size());
    double sd = std::sqrt(variance);
    double cv = sd / mean;
    double cv_score = std::exp(-1.5 * cv);

    double autocorr_peak = 0.0;
    if (ss <= 1e-12 * mean * mean * static_cast<double>(vals.size())) {
        // Strictly constant inter-arrival series -> perfect periodicity.
        autocorr_peak = 1.0;
    } else {
        size_t max_lag = vals.size() / 2;
        for (size_t lag = 1; lag <= max_lag; ++lag) {
            double num = 0.0;
            for (size_t i = 0; i + lag < vals.size(); ++i) {
                num += (vals[i] - mean) * (vals[i + lag] - mean);
            }
            double ac = num / ss;
            if (ac > autocorr_peak) autocorr_peak = ac;
        }
        autocorr_peak = clamp01(autocorr_peak);
    }

    return clamp01(0.65 * cv_score + 0.35 * autocorr_peak);
}

double bayesian_posterior(double prior, double likelihood_h1, double likelihood_h0) {
    double p = clamp01(prior);
    double l1 = (std::isfinite(likelihood_h1) && likelihood_h1 > 0.0) ? likelihood_h1 : 0.0;
    double l0 = (std::isfinite(likelihood_h0) && likelihood_h0 > 0.0) ? likelihood_h0 : 0.0;
    double num = p * l1;
    double den = num + (1.0 - p) * l0;
    if (den <= 0.0 || !std::isfinite(den)) return p;
    return clamp01(num / den);
}

DgaLexicalScore score_dga_lexical(const std::string& qname) {
    DgaLexicalScore out;
    std::string label = extract_first_label(qname);
    out.first_label_len = static_cast<int>(label.size());
    if (label.empty()) {
        out.reason = "empty label; lexical indicator only — not a malware-family claim";
        return out;
    }

    out.entropy = shannon_entropy(label);
    out.norm_entropy = normalized_shannon_entropy(label);
    out.bigram_score = freq_bigram_score(label);
    out.perplexity = bigram_perplexity(label);
    out.chi_square = chi_square_uniformity(label);

    int digits = 0, letters = 0, vowels = 0;
    for (char c : label) {
        unsigned char uc = static_cast<unsigned char>(c);
        if (uc >= 'A' && uc <= 'Z') uc = static_cast<unsigned char>(uc - 'A' + 'a');
        if (uc >= '0' && uc <= '9') {
            digits++;
        } else if (uc >= 'a' && uc <= 'z') {
            letters++;
            if (uc == 'a' || uc == 'e' || uc == 'i' || uc == 'o' || uc == 'u') vowels++;
        }
    }
    out.digit_ratio = static_cast<double>(digits) / static_cast<double>(label.size());
    out.vowel_ratio = letters > 0 ? static_cast<double>(vowels) / static_cast<double>(letters) : 0.0;

    // Combine lexical indicators into a bounded [0, 1] heuristic risk score.
    double f_entropy = clamp01((out.entropy - 2.6) / 1.4);
    double f_bigram = clamp01(1.0 - out.bigram_score / 100.0);
    double f_perp = out.perplexity > 1.0
                        ? clamp01((std::log(out.perplexity) - std::log(16.0)) /
                                  (std::log(450.0) - std::log(16.0)))
                        : 0.0;
    double f_digit = clamp01(out.digit_ratio / 0.45);
    double f_vowel = letters > 0 ? clamp01((0.30 - out.vowel_ratio) / 0.25) : 0.5;
    double len_weight = out.first_label_len >= 10 ? 1.0 : static_cast<double>(out.first_label_len) / 10.0;

    double raw = 0.25 * f_entropy + 0.30 * f_bigram + 0.20 * f_perp + 0.15 * f_digit + 0.10 * f_vowel;
    out.composite_risk = clamp01(raw * len_weight);
    out.lexical_indicator = (out.first_label_len >= 10 && out.composite_risk >= 0.55);

    std::ostringstream oss;
    oss << (out.lexical_indicator ? "elevated lexical randomness" : "normal lexical profile")
        << " (len=" << out.first_label_len
        << ", H=" << out.entropy
        << ", bigram=" << out.bigram_score
        << ", ppl=" << out.perplexity
        << "); lexical indicator only — not a malware-family claim";
    out.reason = oss.str();
    return out;
}

} // namespace core
} // namespace whitedns
