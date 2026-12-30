#include "whitedns/core/ChangeDetect.h"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <limits>
#include <utility>

namespace whitedns::core {

namespace {

constexpr double kLogSqrtTwoPi = 0.91893853320467274178; // 0.5 * log(2 * pi)
constexpr double kMinProb = 1e-12;
constexpr double kMinSigma = 1e-12;
constexpr double kMinBandwidth = 1e-6;
constexpr double kLogExpLimit = 709.0; // Below log(DBL_MAX) ~ 709.78

// Exact log(1 + exp(x)) avoiding overflow and underflow across IEEE-754 doubles.
double log1pexp(double x) {
    if (x == -std::numeric_limits<double>::infinity()) {
        return 0.0;
    }
    if (x > 35.0) {
        return x;
    }
    if (x < -35.0) {
        return std::exp(x);
    }
    if (x > 0.0) {
        return x + std::log1p(std::exp(-x));
    }
    return std::log1p(std::exp(x));
}

// Deterministic PRNG for reproducible Fisher-Yates shuffle of baseline samples.
uint64_t splitmix64(uint64_t& state) {
    state += 0x9e3779b97f4a7c15ULL;
    uint64_t z = state;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

void deterministic_shuffle(std::vector<double>& v, uint64_t seed) {
    if (v.size() < 2) return;
    uint64_t state = seed;
    for (size_t i = v.size() - 1; i > 0; --i) {
        size_t j = static_cast<size_t>(splitmix64(state) % static_cast<uint64_t>(i + 1));
        std::swap(v[i], v[j]);
    }
}

double median_pairwise_distance(const std::vector<double>& samples) {
    if (samples.size() < 2) return 1.0;

    // Deterministically subsample up to 64 evenly spaced points so construction
    // stays O(1) bounded even for very large baselines.
    constexpr size_t kMaxSub = 64;
    std::vector<double> sub;
    if (samples.size() <= kMaxSub) {
        sub = samples;
    } else {
        sub.reserve(kMaxSub);
        for (size_t i = 0; i < kMaxSub; ++i) {
            size_t idx = (i * (samples.size() - 1)) / (kMaxSub - 1);
            sub.push_back(samples[idx]);
        }
    }

    std::vector<double> dists;
    dists.reserve((sub.size() * (sub.size() - 1)) / 2);
    for (size_t i = 0; i < sub.size(); ++i) {
        for (size_t j = i + 1; j < sub.size(); ++j) {
            double d = std::abs(sub[i] - sub[j]);
            if (d > 0.0) {
                dists.push_back(d);
            }
        }
    }
    if (dists.empty()) return 1.0;

    size_t mid = dists.size() / 2;
    std::nth_element(dists.begin(), dists.begin() + static_cast<std::ptrdiff_t>(mid), dists.end());
    double med = dists[mid];
    if (dists.size() % 2 == 0) {
        auto left_max = *std::max_element(dists.begin(), dists.begin() + static_cast<std::ptrdiff_t>(mid));
        med = 0.5 * (left_max + med);
    }
    return std::max(med, kMinBandwidth);
}

double sample_stddev(const std::vector<double>& values, size_t count) {
    if (count < 2) return 0.0;
    double mean = 0.0;
    double m2 = 0.0;
    for (size_t i = 0; i < count; ++i) {
        double delta = values[i] - mean;
        mean += delta / static_cast<double>(i + 1);
        double delta2 = values[i] - mean;
        m2 += delta * delta2;
    }
    return std::sqrt(std::max(0.0, m2 / static_cast<double>(count - 1)));
}

} // namespace

// ---------------------------------------------------------------------------
// 1. PageHinkley
// ---------------------------------------------------------------------------
PageHinkley::PageHinkley(double delta, double lambda, size_t min_samples)
    : delta_(std::isfinite(delta) ? std::max(0.0, delta) : 0.0),
      lambda_(std::isfinite(lambda) ? std::max(0.0, lambda) : 0.0),
      min_samples_(std::max<size_t>(1, min_samples)) {}

PageHinkleyResult PageHinkley::update(double x) {
    if (!std::isfinite(x)) {
        return {up_stat_, down_stat_, mean_, alarm_up_, alarm_down_, alarm(), samples_};
    }

    ++samples_;
    mean_ += (x - mean_) / static_cast<double>(samples_);

    // Equivalent to U_t - min_{j<=t} U_j without catastrophic cancellation over long runs.
    const double dev = x - mean_;
    up_stat_ = std::max(0.0, up_stat_ + dev - delta_);
    down_stat_ = std::max(0.0, down_stat_ - dev - delta_);

    if (samples_ >= min_samples_) {
        alarm_up_ = (up_stat_ > lambda_);
        alarm_down_ = (down_stat_ > lambda_);
    } else {
        alarm_up_ = false;
        alarm_down_ = false;
    }

    return {up_stat_, down_stat_, mean_, alarm_up_, alarm_down_, alarm(), samples_};
}

void PageHinkley::reset() {
    mean_ = 0.0;
    up_stat_ = 0.0;
    down_stat_ = 0.0;
    alarm_up_ = false;
    alarm_down_ = false;
    samples_ = 0;
}

// ---------------------------------------------------------------------------
// 2. ShiryaevRoberts
// ---------------------------------------------------------------------------
ShiryaevRoberts::ShiryaevRoberts(double threshold_a)
    : threshold_(std::isfinite(threshold_a) ? std::max(kMinProb, threshold_a) : 100.0),
      log_threshold_(std::log(threshold_)),
      log_r_(-std::numeric_limits<double>::infinity()) {}

double ShiryaevRoberts::stat_r() const {
    if (log_r_ == -std::numeric_limits<double>::infinity()) {
        return 0.0;
    }
    if (log_r_ > kLogExpLimit) {
        return std::numeric_limits<double>::infinity();
    }
    return std::exp(log_r_);
}

ShiryaevRobertsResult ShiryaevRoberts::update_llr(double log_likelihood_ratio) {
    if (!std::isfinite(log_likelihood_ratio)) {
        return {log_r_, stat_r(), last_llr_, alarm_, samples_};
    }

    ++samples_;
    last_llr_ = log_likelihood_ratio;
    // R_t = (1 + R_{t-1}) * exp(llr_t)  =>  log(R_t) = log1pexp(log(R_{t-1})) + llr_t.
    log_r_ = log1pexp(log_r_) + log_likelihood_ratio;
    alarm_ = (log_r_ >= log_threshold_);

    return {log_r_, stat_r(), last_llr_, alarm_, samples_};
}

ShiryaevRobertsResult ShiryaevRoberts::update_bernoulli(bool event, double p0, double p1) {
    if (!std::isfinite(p0) || !std::isfinite(p1)) {
        return {log_r_, stat_r(), last_llr_, alarm_, samples_};
    }
    const double cp0 = std::clamp(p0, kMinProb, 1.0 - kMinProb);
    const double cp1 = std::clamp(p1, kMinProb, 1.0 - kMinProb);
    const double llr = event ? std::log(cp1 / cp0) : std::log((1.0 - cp1) / (1.0 - cp0));
    return update_llr(llr);
}

ShiryaevRobertsResult ShiryaevRoberts::update_gaussian(double x,
                                                       double mu0,
                                                       double mu1,
                                                       double sigma) {
    if (!std::isfinite(x) || !std::isfinite(mu0) || !std::isfinite(mu1) || !std::isfinite(sigma)) {
        return {log_r_, stat_r(), last_llr_, alarm_, samples_};
    }
    const double s = std::max(std::abs(sigma), kMinSigma);
    const double llr = ((mu1 - mu0) / (s * s)) * (x - 0.5 * (mu0 + mu1));
    return update_llr(llr);
}

ShiryaevRobertsResult ShiryaevRoberts::update_gaussian_var(double x,
                                                           double mu0,
                                                           double sigma0,
                                                           double mu1,
                                                           double sigma1) {
    if (!std::isfinite(x) || !std::isfinite(mu0) || !std::isfinite(sigma0) ||
        !std::isfinite(mu1) || !std::isfinite(sigma1)) {
        return {log_r_, stat_r(), last_llr_, alarm_, samples_};
    }
    const double s0 = std::max(std::abs(sigma0), kMinSigma);
    const double s1 = std::max(std::abs(sigma1), kMinSigma);
    const double d0 = (x - mu0) / s0;
    const double d1 = (x - mu1) / s1;
    const double llr = std::log(s0 / s1) + 0.5 * (d0 * d0 - d1 * d1);
    return update_llr(llr);
}

void ShiryaevRoberts::reset() {
    log_r_ = -std::numeric_limits<double>::infinity();
    last_llr_ = 0.0;
    alarm_ = false;
    samples_ = 0;
}

// ---------------------------------------------------------------------------
// 3. WindowedGlr
// ---------------------------------------------------------------------------
WindowedGlr::WindowedGlr(double mu0, double sigma, size_t window_size, double threshold)
    : mu0_(std::isfinite(mu0) ? mu0 : 0.0),
      sigma_(std::isfinite(sigma) ? std::max(std::abs(sigma), kMinSigma) : 1.0),
      window_size_(std::max<size_t>(1, window_size)),
      threshold_(std::isfinite(threshold) ? std::max(0.0, threshold) : 10.0),
      ring_(window_size_, 0.0),
      last_mean_(mu0_) {}

GlrResult WindowedGlr::update(double x) {
    if (!std::isfinite(x)) {
        return {last_stat_, alarm_, last_offset_, last_mean_, samples_};
    }

    ++samples_;
    ring_[head_] = x - mu0_;
    head_ = (head_ + 1) % window_size_;
    if (count_ < window_size_) {
        ++count_;
    }

    const double two_var = 2.0 * sigma_ * sigma_;
    double sum = 0.0;
    double best_stat = 0.0;
    size_t best_offset = 1;
    double best_mean = mu0_;

    // Scan backward over segment lengths m = 1..count_ in O(window_size) time.
    for (size_t m = 1; m <= count_; ++m) {
        size_t idx = (head_ + window_size_ - m) % window_size_;
        sum += ring_[idx];
        double glr_m = (sum * sum) / (two_var * static_cast<double>(m));
        if (m == 1 || glr_m > best_stat) {
            best_stat = glr_m;
            best_offset = m;
            best_mean = mu0_ + (sum / static_cast<double>(m));
        }
    }

    last_stat_ = best_stat;
    last_offset_ = best_offset;
    last_mean_ = best_mean;
    alarm_ = (best_stat > threshold_);

    return {last_stat_, alarm_, last_offset_, last_mean_, samples_};
}

void WindowedGlr::reset() {
    std::fill(ring_.begin(), ring_.end(), 0.0);
    head_ = 0;
    count_ = 0;
    last_stat_ = 0.0;
    last_offset_ = 0;
    last_mean_ = mu0_;
    alarm_ = false;
    samples_ = 0;
}

// ---------------------------------------------------------------------------
// 4. KernelMmdCusum
// ---------------------------------------------------------------------------
KernelMmdCusum::KernelMmdCusum(const std::vector<double>& baseline,
                               size_t block_size,
                               double bandwidth,
                               double drift_b,
                               double threshold)
    : block_size_(std::max<size_t>(1, block_size)),
      drift_b_(std::isfinite(drift_b) ? std::max(0.0, drift_b) : 0.05),
      threshold_(std::isfinite(threshold) ? std::max(0.0, threshold) : 2.0),
      x_ring_(block_size_, 0.0),
      y_ring_(block_size_, 0.0) {
    baseline_.reserve(baseline.size());
    for (double v : baseline) {
        if (std::isfinite(v)) {
            baseline_.push_back(v);
        }
    }
    // Shuffle deterministically so cyclic reference draws avoid ordering artifacts.
    deterministic_shuffle(baseline_, 0x9e3779b97f4a7c15ULL);

    if (std::isfinite(bandwidth) && bandwidth > 0.0) {
        bandwidth_ = std::max(bandwidth, kMinBandwidth);
    } else {
        bandwidth_ = median_pairwise_distance(baseline_);
    }
    inv_two_bw_sq_ = 0.5 / (bandwidth_ * bandwidth_);
}

double KernelMmdCusum::rbf(double a, double b) const {
    const double d = a - b;
    return std::exp(-d * d * inv_two_bw_sq_);
}

KernelMmdResult KernelMmdCusum::update(double x) {
    if (!std::isfinite(x) || baseline_.empty()) {
        return {stat_, 0.0, alarm_, samples_};
    }

    ++samples_;
    const double y = baseline_[ref_idx_];
    ref_idx_ = (ref_idx_ + 1) % baseline_.size();

    double block_mmd = 0.0;
    if (ring_count_ == block_size_) {
        double sum = 0.0;
        for (size_t j = 0; j < block_size_; ++j) {
            const double xj = x_ring_[j];
            const double yj = y_ring_[j];
            sum += rbf(x, xj) + rbf(y, yj) - rbf(x, yj) - rbf(y, xj);
        }
        block_mmd = sum / static_cast<double>(block_size_);
        stat_ = std::max(0.0, stat_ + block_mmd - drift_b_);
        alarm_ = (stat_ > threshold_);
    }

    x_ring_[ring_head_] = x;
    y_ring_[ring_head_] = y;
    ring_head_ = (ring_head_ + 1) % block_size_;
    if (ring_count_ < block_size_) {
        ++ring_count_;
    }

    return {stat_, block_mmd, alarm_, samples_};
}

void KernelMmdCusum::reset() {
    std::fill(x_ring_.begin(), x_ring_.end(), 0.0);
    std::fill(y_ring_.begin(), y_ring_.end(), 0.0);
    ref_idx_ = 0;
    ring_head_ = 0;
    ring_count_ = 0;
    stat_ = 0.0;
    alarm_ = false;
    samples_ = 0;
}

// ---------------------------------------------------------------------------
// 5. LooKdeCusum
// ---------------------------------------------------------------------------
LooKdeCusum::LooKdeCusum(double mu0,
                         double sigma0,
                         size_t window_size,
                         double threshold,
                         double bandwidth,
                         double llr_clip)
    : mu0_(std::isfinite(mu0) ? mu0 : 0.0),
      sigma0_(std::isfinite(sigma0) ? std::max(std::abs(sigma0), kMinSigma) : 1.0),
      use_gaussian_f0_(true),
      window_size_(std::max<size_t>(2, window_size)),
      min_window_(std::min<size_t>(5, window_size_)),
      threshold_(std::isfinite(threshold) ? std::max(0.0, threshold) : 10.0),
      bandwidth_(std::isfinite(bandwidth) && bandwidth > 0.0 ? bandwidth : 0.0),
      llr_clip_(std::isfinite(llr_clip) ? std::max(1.0, llr_clip) : 50.0),
      ring_(window_size_, 0.0) {}

LooKdeCusum::LooKdeCusum(std::function<double(double)> f0_fn,
                         size_t window_size,
                         double threshold,
                         double bandwidth,
                         double llr_clip)
    : f0_fn_(std::move(f0_fn)),
      use_gaussian_f0_(false),
      window_size_(std::max<size_t>(2, window_size)),
      min_window_(std::min<size_t>(5, window_size_)),
      threshold_(std::isfinite(threshold) ? std::max(0.0, threshold) : 10.0),
      bandwidth_(std::isfinite(bandwidth) && bandwidth > 0.0 ? bandwidth : 0.0),
      llr_clip_(std::isfinite(llr_clip) ? std::max(1.0, llr_clip) : 50.0),
      ring_(window_size_, 0.0) {}

double LooKdeCusum::eval_log_f0(double x) const {
    if (use_gaussian_f0_) {
        const double z = (x - mu0_) / sigma0_;
        return -0.5 * z * z - std::log(sigma0_) - kLogSqrtTwoPi;
    }
    if (!f0_fn_) {
        return -std::numeric_limits<double>::infinity();
    }
    const double val = f0_fn_(x);
    if (!std::isfinite(val) || val <= 0.0) {
        return -700.0;
    }
    return std::log(val);
}

double LooKdeCusum::eval_bandwidth() const {
    if (bandwidth_ > 0.0) {
        return std::max(bandwidth_, kMinBandwidth);
    }
    // Silverman's rule of thumb: h = 1.06 * s * m^(-1/5).
    const double s = sample_stddev(ring_, count_);
    const double floor_s = use_gaussian_f0_ ? std::max(1e-3 * sigma0_, kMinBandwidth) : kMinBandwidth;
    const double effective_s = std::max(s, floor_s);
    const double h = 1.06 * effective_s * std::pow(static_cast<double>(count_), -0.2);
    return std::max(h, kMinBandwidth);
}

double LooKdeCusum::eval_log_kde_loo(double x, double h) const {
    const double inv_two_h_sq = 0.5 / (h * h);
    double max_term = -std::numeric_limits<double>::infinity();
    for (size_t i = 0; i < count_; ++i) {
        const double d = x - ring_[i];
        const double term = -d * d * inv_two_h_sq;
        if (term > max_term) {
            max_term = term;
        }
    }
    double sum_exp = 0.0;
    for (size_t i = 0; i < count_; ++i) {
        const double d = x - ring_[i];
        sum_exp += std::exp(-d * d * inv_two_h_sq - max_term);
    }
    const double log_sum = max_term + std::log(std::max(sum_exp, std::numeric_limits<double>::min()));
    return log_sum - std::log(static_cast<double>(count_) * h) - kLogSqrtTwoPi;
}

LooKdeResult LooKdeCusum::update(double x) {
    if (!std::isfinite(x)) {
        return {stat_, 0.0, 0.0, 0.0, alarm_, samples_};
    }

    ++samples_;
    double llr = 0.0;
    double kde_val = 0.0;
    double f0_val = 0.0;

    // Evaluate leave-one-out KDE strictly BEFORE inserting x into the ring buffer.
    if (count_ >= min_window_) {
        const double h = eval_bandwidth();
        const double log_kde = eval_log_kde_loo(x, h);
        const double log_f0 = eval_log_f0(x);
        llr = std::clamp(log_kde - log_f0, -llr_clip_, llr_clip_);
        kde_val = (log_kde < -kLogExpLimit) ? 0.0 : std::exp(std::min(log_kde, kLogExpLimit));
        f0_val = (log_f0 < -kLogExpLimit) ? 0.0 : std::exp(std::min(log_f0, kLogExpLimit));
        stat_ = std::max(0.0, stat_ + llr);
        alarm_ = (stat_ > threshold_);
    }

    ring_[head_] = x;
    head_ = (head_ + 1) % window_size_;
    if (count_ < window_size_) {
        ++count_;
    }

    return {stat_, llr, kde_val, f0_val, alarm_, samples_};
}

void LooKdeCusum::reset() {
    std::fill(ring_.begin(), ring_.end(), 0.0);
    head_ = 0;
    count_ = 0;
    stat_ = 0.0;
    alarm_ = false;
    samples_ = 0;
}

// ---------------------------------------------------------------------------
// 6. MultiChannelCusum
// ---------------------------------------------------------------------------
MultiChannelCusum::MultiChannelCusum(std::vector<ChannelConfig> configs)
    : configs_(std::move(configs)) {
    for (auto& cfg : configs_) {
        cfg.mean0 = std::isfinite(cfg.mean0) ? cfg.mean0 : 0.0;
        cfg.std0 = std::isfinite(cfg.std0) ? std::max(std::abs(cfg.std0), kMinSigma) : 1.0;
        cfg.drift_nu = std::isfinite(cfg.drift_nu) ? std::max(0.0, cfg.drift_nu) : 0.5;
        cfg.threshold_h = std::isfinite(cfg.threshold_h) ? std::max(0.0, cfg.threshold_h) : 5.0;
    }
    scores_.assign(configs_.size(), 0.0);
    last_norm_.assign(configs_.size(), 0.0);
}

MultiChannelCusum MultiChannelCusum::srlinux_default() {
    // Matches Nokia SR Linux leaf1.cfg cpm-filter entries & distributed-policer
    // hierarchy (cp-bgp: 500 pps, cp-dns: 2000 pps, cp-mgmt: 300 pps, cp-excess: 50 pps).
    return MultiChannelCusum({
        {"eBGP",    10.0,  5.0, 0.5, 5.0}, // entry 10: TCP/179
        {"DNS/UDP", 50.0, 15.0, 0.5, 5.0}, // entry 20: UDP/53
        {"DNS/TCP",  5.0,  3.0, 0.5, 5.0}, // entry 30: TCP/53
        {"gNMI",    10.0,  4.0, 0.5, 5.0}, // entry 40: TCP/57400
        {"excess",   1.0,  1.0, 0.5, 4.0}, // entry 900: catch-all + log
    });
}

void MultiChannelCusum::update_one(size_t index, double value) {
    if (!std::isfinite(value)) return;
    const auto& cfg = configs_[index];
    const double z = (value - cfg.mean0) / cfg.std0;
    last_norm_[index] = z;
    scores_[index] = std::max(0.0, scores_[index] + z - cfg.drift_nu);
}

MultiChannelResult MultiChannelCusum::update(const std::vector<double>& values) {
    if (values.size() != configs_.size()) {
        return status();
    }
    ++samples_;
    for (size_t i = 0; i < configs_.size(); ++i) {
        update_one(i, values[i]);
    }
    return status();
}

MultiChannelResult MultiChannelCusum::update_channel(size_t index, double value) {
    if (index >= configs_.size() || !std::isfinite(value)) {
        return status();
    }
    ++samples_;
    update_one(index, value);
    return status();
}

MultiChannelResult MultiChannelCusum::update_channel(const std::string& name, double value) {
    for (size_t i = 0; i < configs_.size(); ++i) {
        if (configs_[i].name == name) {
            return update_channel(i, value);
        }
    }
    return status();
}

MultiChannelResult MultiChannelCusum::status() const {
    MultiChannelResult res;
    res.samples = samples_;
    res.channels.reserve(configs_.size());

    for (size_t i = 0; i < configs_.size(); ++i) {
        const bool ch_alarm = scores_[i] > configs_[i].threshold_h;
        res.channels.push_back({
            configs_[i].name,
            last_norm_[i],
            scores_[i],
            configs_[i].threshold_h,
            ch_alarm
        });
        if (i == 0 || scores_[i] > res.max_score) {
            res.max_score = scores_[i];
            res.max_channel_index = i;
            res.max_channel_name = configs_[i].name;
        }
        if (ch_alarm) {
            res.alarm = true;
            ++res.alarm_count;
        }
    }
    return res;
}

void MultiChannelCusum::reset() {
    std::fill(scores_.begin(), scores_.end(), 0.0);
    std::fill(last_norm_.begin(), last_norm_.end(), 0.0);
    samples_ = 0;
}

void MultiChannelCusum::reset_channel(size_t index) {
    if (index < configs_.size()) {
        scores_[index] = 0.0;
        last_norm_[index] = 0.0;
    }
}

} // namespace whitedns::core
