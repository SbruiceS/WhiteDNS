#ifndef WHITEDNS_CORE_SKETCH_PACK_H
#define WHITEDNS_CORE_SKETCH_PACK_H

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace whitedns::core {

// Portable, zero-dependency C++17 sublinear sketching, heavy-hitter, cardinality,
// and sFlow packet-sampling statistics primitives grounded in docs/labs/telemetry-math.md
// Section 1 (arXiv:2405.12034, 2203.14549, 2203.15496, 2012.07214, 1611.04825,
// 2503.13515, 0812.2544, 2307.02614).
//
// Note: CountMinSketch lives in FabricMath.h and is intentionally not duplicated here.

// ---------------------------------------------------------------------------
// 1. Count Sketch (Charikar-Chen-Farach-Colton, turnstile unbiased sketch)
// ---------------------------------------------------------------------------
// Unbiased median-of-rows sketch with pairwise +/-1 sign hashing supporting
// both increments and decrements (heavy changers across telemetry epochs).
//
// Sizing for (eps, delta):
//   width = ceil(4 / eps^2)   -> per-row Chebyshev failure prob <= 1/4 for |err| >= eps*||f_{-i}||_2
//   depth = odd >= ceil(ln(1/delta) / (0.5 * ln(4/3)))
//                             -> Chernoff-KL median failure prob <= delta
//
// Per-row variance satisfies Var(f_hat_{i,j}) <= ||f_{-i}||_2^2 / width.
// Mergeable across switches/epochs sharing identical (width, depth, seed)
// per arXiv:2503.13515.
class CountSketch {
public:
    static constexpr uint64_t kDefaultSeed = 0x123456789abcdef0ULL;

    CountSketch(double eps, double delta, uint64_t seed = kDefaultSeed);
    CountSketch(size_t width, size_t depth, uint64_t seed = kDefaultSeed);

    void update(const std::string& key, int64_t delta = 1);
    int64_t estimate(const std::string& key) const;
    bool merge(const CountSketch& other);
    void clear();

    size_t width() const { return width_; }
    size_t depth() const { return depth_; }
    uint64_t seed() const { return seed_; }
    int64_t net_delta() const { return net_delta_; }
    uint64_t abs_update_sum() const { return abs_update_sum_; }
    double row_variance_bound(double l2_tail_sq) const;

private:
    size_t width_ = 0;
    size_t depth_ = 0;
    uint64_t seed_ = kDefaultSeed;
    int64_t net_delta_ = 0;
    uint64_t abs_update_sum_ = 0;
    std::vector<int64_t> table_;

    size_t bucket_index(const std::string& key, size_t row) const;
    int64_t sign_value(const std::string& key, size_t row) const;
};

// ---------------------------------------------------------------------------
// 2. Misra-Gries Deterministic Heavy-Hitter Summary
// ---------------------------------------------------------------------------
// Maintains at most k counters over a non-negative stream of total weight N.
// Guarantees for every key x:
//   f_x - N / (k + 1) <= estimate(x) <= f_x
// Hence every heavy hitter with f_x > N / (k + 1) is guaranteed to appear in top().
// Exact mergeability when both summaries share the same capacity k.
struct MisraGriesEntry {
    std::string key;
    uint64_t count = 0;
};

class MisraGries {
public:
    explicit MisraGries(size_t k);

    void update(const std::string& key, uint64_t delta = 1);
    uint64_t estimate(const std::string& key) const;
    uint64_t upper_bound(const std::string& key) const;
    bool merge(const MisraGries& other);
    std::vector<MisraGriesEntry> top(size_t limit = 0) const;
    void clear();

    size_t capacity() const { return k_; }
    size_t size() const { return entries_.size(); }
    uint64_t total_count() const { return total_; }
    uint64_t error_bound() const { return total_ / (static_cast<uint64_t>(k_) + 1ULL); }

private:
    size_t k_ = 1;
    uint64_t total_ = 0;
    std::vector<MisraGriesEntry> entries_;

    void insert_weight(const std::string& key, uint64_t delta);
};

// ---------------------------------------------------------------------------
// 3. Space-Saving Top-k Stream Summary
// ---------------------------------------------------------------------------
// Tracks up to m entries (key, count, error) with total count sum == N.
// Guarantees for every tracked key x:
//   0 <= count - f_x <= error <= floor(N / m)
// Every heavy hitter with f_x > N / m is guaranteed to remain tracked.
// For untracked keys, estimate(key) returns {key, 0, is_full ? min_count() : 0}.
struct SpaceSavingEntry {
    std::string key;
    uint64_t count = 0;
    uint64_t error = 0;
};

class SpaceSaving {
public:
    explicit SpaceSaving(size_t capacity);

    void update(const std::string& key, uint64_t delta = 1);
    bool contains(const std::string& key) const;
    SpaceSavingEntry estimate(const std::string& key) const;
    std::vector<SpaceSavingEntry> top(size_t limit = 0) const;
    void clear();

    size_t capacity() const { return capacity_; }
    size_t size() const { return entries_.size(); }
    uint64_t total_count() const { return total_; }
    uint64_t min_count() const;
    uint64_t error_bound() const { return total_ / static_cast<uint64_t>(capacity_); }

private:
    size_t capacity_ = 1;
    uint64_t total_ = 0;
    std::vector<SpaceSavingEntry> entries_;
};

// ---------------------------------------------------------------------------
// 4. HyperLogLog Cardinality Estimator (64-bit hash, p in [4, 16])
// ---------------------------------------------------------------------------
// Estimates unique DNS clients/domains using m = 2^p 8-bit registers,
// standard bias-correction factor alpha_m, harmonic mean raw estimate,
// small-range Linear Counting, and 64-bit large-range correction.
// Theoretical relative standard error: ~1.04 / sqrt(m).
// Mergeable across collectors sharing identical (precision, seed).
class HyperLogLog {
public:
    static constexpr uint8_t kMinPrecision = 4;
    static constexpr uint8_t kMaxPrecision = 16;
    static constexpr uint64_t kDefaultSeed = 0x517cc1b727220a95ULL;

    explicit HyperLogLog(uint8_t precision = 12, uint64_t seed = kDefaultSeed);

    void add(const std::string& key);
    double estimate() const;
    bool merge(const HyperLogLog& other);
    void clear();

    uint8_t precision() const { return p_; }
    size_t register_count() const { return registers_.size(); }
    uint64_t seed() const { return seed_; }
    size_t zero_registers() const;
    double alpha_m() const;
    double standard_error() const;

private:
    uint8_t p_ = 12;
    uint64_t seed_ = kDefaultSeed;
    std::vector<uint8_t> registers_;
};

// ---------------------------------------------------------------------------
// 5. sFlow 1-in-R Packet Sampling Statistics (Horvitz-Thompson, arXiv:0812.2544)
// ---------------------------------------------------------------------------
// For sample rate R >= 1 (p = 1 / R), observed sample count S_i, and optional
// true/hypothesized flow length L = flow_len_l:
//   estimated_packets: F_hat = R * S_i
//   variance:          f_i * (R - 1)
//   rse:               sqrt((R - 1) / f_i)
//   detection_prob:    1 - (1 - 1/R)^L
// where f_i = flow_len_l if flow_len_l > 0, else the plug-in estimate F_hat.
struct SflowStats {
    double estimated_packets = 0.0;
    double variance = 0.0;
    double rse = 0.0;
    double detection_prob = 0.0;
};

SflowStats sflow_stats(uint64_t sample_count,
                       double sample_rate_r,
                       uint64_t flow_len_l = 0);

} // namespace whitedns::core

#endif // WHITEDNS_CORE_SKETCH_PACK_H
