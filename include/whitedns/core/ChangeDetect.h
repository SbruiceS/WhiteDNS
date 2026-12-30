#ifndef WHITEDNS_CORE_CHANGE_DETECT_H
#define WHITEDNS_CORE_CHANGE_DETECT_H

#include <cstddef>
#include <functional>
#include <string>
#include <vector>

namespace whitedns::core {

// Sequential change-point detection primitives grounding Section 2 of
// docs/labs/telemetry-math.md (arXiv:1210.5552, 1202.2849, 1505.06770,
// 2211.15070, 2211.00223, 2305.16389).
//
// Complements (does not duplicate) DnsMath::cusum / page_cusum and
// FabricMath::SprtDetector. Zero external dependencies, portable C++17.
//
// Epistemic invariant: detector alarms emit OBSERVATION / ANOMALY signals
// only and never standalone confirmation of hijack, exfiltration, or attack.

// ---------------------------------------------------------------------------
// 1. Page-Hinkley Test (PHT) - Two-Sided Drift Detection
// ---------------------------------------------------------------------------
// Tracks cumulative deviations from the running mean x_bar_t with allowance
// delta and threshold lambda_PH:
//   U_t = sum_{i=1}^t (x_i - x_bar_i - delta),  up_stat   = U_t - min_{j<=t} U_j
//   D_t = sum_{i=1}^t (x_bar_i - x_i - delta),  down_stat = D_t - min_{j<=t} D_j
// Alarms when up_stat > lambda_PH (upward) or down_stat > lambda_PH (downward).
struct PageHinkleyResult {
    double up_stat = 0.0;
    double down_stat = 0.0;
    double mean = 0.0;
    bool alarm_up = false;
    bool alarm_down = false;
    bool alarm = false;
    size_t samples = 0;
};

class PageHinkley {
public:
    explicit PageHinkley(double delta = 0.005,
                         double lambda = 50.0,
                         size_t min_samples = 1);

    PageHinkleyResult update(double x);
    void reset();

    double up_stat() const { return up_stat_; }
    double down_stat() const { return down_stat_; }
    double mean() const { return mean_; }
    double delta() const { return delta_; }
    double lambda() const { return lambda_; }
    size_t samples() const { return samples_; }
    bool alarm_up() const { return alarm_up_; }
    bool alarm_down() const { return alarm_down_; }
    bool alarm() const { return alarm_up_ || alarm_down_; }

private:
    double delta_ = 0.005;
    double lambda_ = 50.0;
    size_t min_samples_ = 1;
    double mean_ = 0.0;
    double up_stat_ = 0.0;
    double down_stat_ = 0.0;
    bool alarm_up_ = false;
    bool alarm_down_ = false;
    size_t samples_ = 0;
};

// ---------------------------------------------------------------------------
// 2. Shiryaev-Roberts Procedure (Log-Space Numerically Stable)
// ---------------------------------------------------------------------------
// Optimal Bayesian-limit change-point recursion (arXiv:1202.2849, 1210.5552):
//   R_t = (1 + R_{t-1}) * p_1(x_t) / p_0(x_t),  R_0 = 0
// Computed in log space via log_R_t = log(1 + exp(log_R_{t-1})) + llr_t.
// Stopping rule T_A = inf{t >= 1 : R_t >= A} satisfies E_inf[T_A] >= A.
struct ShiryaevRobertsResult {
    double log_r = 0.0;
    double stat_r = 0.0;
    double last_llr = 0.0;
    bool alarm = false;
    size_t samples = 0;
};

class ShiryaevRoberts {
public:
    explicit ShiryaevRoberts(double threshold_a = 100.0);

    // Direct log-likelihood-ratio increment log(p1(x_t) / p0(x_t)).
    ShiryaevRobertsResult update_llr(double log_likelihood_ratio);

    // Bernoulli stream under H0: p = p0 vs H1: p = p1.
    ShiryaevRobertsResult update_bernoulli(bool event, double p0, double p1);

    // Equal-variance Gaussian stream under H0: N(mu0, sigma^2) vs H1: N(mu1, sigma^2).
    ShiryaevRobertsResult update_gaussian(double x, double mu0, double mu1, double sigma);

    // General Gaussian stream allowing distinct variances (e.g. overdispersed traffic).
    ShiryaevRobertsResult update_gaussian_var(double x,
                                              double mu0,
                                              double sigma0,
                                              double mu1,
                                              double sigma1);

    void reset();

    double log_r() const { return log_r_; }
    double stat_r() const;
    double threshold() const { return threshold_; }
    double log_threshold() const { return log_threshold_; }
    double arl0_lower_bound() const { return threshold_; }
    size_t samples() const { return samples_; }
    bool alarm() const { return alarm_; }

private:
    double threshold_ = 100.0;
    double log_threshold_ = 0.0;
    double log_r_ = 0.0; // -inf represents R_0 = 0
    double last_llr_ = 0.0;
    bool alarm_ = false;
    size_t samples_ = 0;
};

// ---------------------------------------------------------------------------
// 3. Windowed Generalized Likelihood Ratio (GLR) Detector
// ---------------------------------------------------------------------------
// Sliding-window GLR for known pre-change N(mu0, sigma^2) and unknown
// post-change mean mu1 (scalar specialization of arXiv:1505.06770):
//   G_t = max_{1 <= m <= min(t, w)} (sum_{i=t-m+1}^t (x_i - mu0))^2 / (2 * sigma^2 * m)
// change_offset is the maximizing segment length m in [1, window] (0 if empty).
struct GlrResult {
    double stat = 0.0;
    bool alarm = false;
    size_t change_offset = 0;
    double estimated_mean = 0.0;
    size_t samples = 0;
};

class WindowedGlr {
public:
    WindowedGlr(double mu0 = 0.0,
                double sigma = 1.0,
                size_t window_size = 32,
                double threshold = 10.0);

    GlrResult update(double x);
    void reset();

    double mu0() const { return mu0_; }
    double sigma() const { return sigma_; }
    size_t window_size() const { return window_size_; }
    double threshold() const { return threshold_; }
    double stat() const { return last_stat_; }
    size_t change_offset() const { return last_offset_; }
    double estimated_mean() const { return last_mean_; }
    bool alarm() const { return alarm_; }
    size_t samples() const { return samples_; }

private:
    double mu0_ = 0.0;
    double sigma_ = 1.0;
    size_t window_size_ = 32;
    double threshold_ = 10.0;
    std::vector<double> ring_;
    size_t head_ = 0;
    size_t count_ = 0;
    double last_stat_ = 0.0;
    size_t last_offset_ = 0;
    double last_mean_ = 0.0;
    bool alarm_ = false;
    size_t samples_ = 0;
};

// ---------------------------------------------------------------------------
// 4. Online Kernel MMD-CUSUM (RBF Kernel)
// ---------------------------------------------------------------------------
// Distribution-free online kernel CUSUM (arXiv:2211.15070):
//   S_t = max(0, S_{t-1} + h_t(k) - b)
//   h_t(k) = (1/B) sum_{j=1}^B [k(x_t, x_{t-j}) + k(y_t, y_{t-j})
//                              - k(x_t, y_{t-j}) - k(y_t, x_{t-j})]
// Detects mean, variance, and multimodal distribution shifts (e.g. RTT shifts).
// Passing bandwidth <= 0 selects bandwidth via median pairwise distance heuristic.
struct KernelMmdResult {
    double stat = 0.0;
    double block_mmd = 0.0;
    bool alarm = false;
    size_t samples = 0;
};

class KernelMmdCusum {
public:
    KernelMmdCusum(const std::vector<double>& baseline,
                   size_t block_size = 20,
                   double bandwidth = 0.0,
                   double drift_b = 0.05,
                   double threshold = 2.0);

    KernelMmdResult update(double x);
    void reset();

    double stat() const { return stat_; }
    double bandwidth() const { return bandwidth_; }
    size_t block_size() const { return block_size_; }
    double drift_b() const { return drift_b_; }
    double threshold() const { return threshold_; }
    bool alarm() const { return alarm_; }
    size_t samples() const { return samples_; }
    size_t baseline_size() const { return baseline_.size(); }

private:
    std::vector<double> baseline_;
    size_t block_size_ = 20;
    double bandwidth_ = 1.0;
    double inv_two_bw_sq_ = 0.5;
    double drift_b_ = 0.05;
    double threshold_ = 2.0;
    std::vector<double> x_ring_;
    std::vector<double> y_ring_;
    size_t ref_idx_ = 0;
    size_t ring_head_ = 0;
    size_t ring_count_ = 0;
    double stat_ = 0.0;
    bool alarm_ = false;
    size_t samples_ = 0;

    double rbf(double a, double b) const;
};

// ---------------------------------------------------------------------------
// 5. Leave-One-Out Gaussian KDE Adaptive CUSUM
// ---------------------------------------------------------------------------
// Nonparametric CUSUM for unknown post-change density f_1 (arXiv:2211.00223):
//   S_t = max(0, S_{t-1} + log(f_hat_{-t}(x_t) / f_0(x_t)))
// where f_hat_{-t} is a Gaussian KDE over the sliding window of strictly prior
// observations {x_{t-w}, ..., x_{t-1}}.
// Passing bandwidth <= 0 applies Silverman's rule of thumb h = 1.06 * s * m^(-1/5).
struct LooKdeResult {
    double stat = 0.0;
    double last_llr = 0.0;
    double kde_density = 0.0;
    double baseline_density = 0.0;
    bool alarm = false;
    size_t samples = 0;
};

class LooKdeCusum {
public:
    // Known Gaussian pre-change density f_0 = N(mu0, sigma0^2).
    LooKdeCusum(double mu0,
                double sigma0,
                size_t window_size = 40,
                double threshold = 10.0,
                double bandwidth = 0.0,
                double llr_clip = 50.0);

    // Custom pre-change density callback f_0(x) >= 0.
    LooKdeCusum(std::function<double(double)> f0_fn,
                size_t window_size = 40,
                double threshold = 10.0,
                double bandwidth = 0.0,
                double llr_clip = 50.0);

    LooKdeResult update(double x);
    void reset();

    double stat() const { return stat_; }
    double threshold() const { return threshold_; }
    size_t window_size() const { return window_size_; }
    bool alarm() const { return alarm_; }
    size_t samples() const { return samples_; }

private:
    std::function<double(double)> f0_fn_;
    double mu0_ = 0.0;
    double sigma0_ = 1.0;
    bool use_gaussian_f0_ = true;
    size_t window_size_ = 40;
    size_t min_window_ = 5;
    double threshold_ = 10.0;
    double bandwidth_ = 0.0;
    double llr_clip_ = 50.0;
    std::vector<double> ring_;
    size_t head_ = 0;
    size_t count_ = 0;
    double stat_ = 0.0;
    bool alarm_ = false;
    size_t samples_ = 0;

    double eval_log_f0(double x) const;
    double eval_bandwidth() const;
    double eval_log_kde_loo(double x, double h) const;
};

// ---------------------------------------------------------------------------
// 6. Multi-Channel Normalized CUSUM (SR Linux cpm-filter architecture)
// ---------------------------------------------------------------------------
// Parallel orthogonal normalized CUSUM channels (arXiv:2305.16389):
//   x_tilde_{t,c} = (x_{t,c} - mean0_c) / std0_c
//   g_{t,c}       = max(0, g_{t-1,c} + x_tilde_{t,c} - drift_nu_c)
// Alarm triggers when any channel satisfies g_{t,c} > threshold_h_c.
struct ChannelConfig {
    std::string name;
    double mean0 = 0.0;
    double std0 = 1.0;
    double drift_nu = 0.5;
    double threshold_h = 5.0;
};

struct ChannelStatus {
    std::string name;
    double normalized_value = 0.0;
    double score = 0.0;
    double threshold = 0.0;
    bool alarm = false;
};

struct MultiChannelResult {
    std::vector<ChannelStatus> channels;
    size_t max_channel_index = 0;
    std::string max_channel_name;
    double max_score = 0.0;
    bool alarm = false;
    size_t alarm_count = 0;
    size_t samples = 0;
};

class MultiChannelCusum {
public:
    explicit MultiChannelCusum(std::vector<ChannelConfig> configs);

    // Default 5 orthogonal channels matching SR Linux leaf1.cfg cpm-filter entries:
    //   10: eBGP (TCP/179), 20: DNS/UDP (UDP/53), 30: DNS/TCP (TCP/53),
    //   40: gNMI (TCP/57400), 900: excess (catch-all).
    // Rates are illustrative lab baseline defaults; calibrate per deployment.
    static MultiChannelCusum srlinux_default();

    MultiChannelResult update(const std::vector<double>& values);
    MultiChannelResult update_channel(size_t index, double value);
    MultiChannelResult update_channel(const std::string& name, double value);
    MultiChannelResult status() const;

    void reset();
    void reset_channel(size_t index);

    size_t channel_count() const { return configs_.size(); }
    const std::vector<ChannelConfig>& configs() const { return configs_; }
    size_t samples() const { return samples_; }

private:
    std::vector<ChannelConfig> configs_;
    std::vector<double> scores_;
    std::vector<double> last_norm_;
    size_t samples_ = 0;

    void update_one(size_t index, double value);
};

} // namespace whitedns::core

#endif // WHITEDNS_CORE_CHANGE_DETECT_H
