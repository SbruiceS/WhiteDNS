#include "whitedns/core/SketchPack.h"

#include <algorithm>
#include <cmath>
#include <limits>

namespace whitedns::core {

namespace {

constexpr double kCountSketchKlQuarterHalf = 0.14384103622589045; // 0.5 * ln(4 / 3)

uint64_t splitmix64(uint64_t x) {
    x += 0x9e3779b97f4a7c15ULL;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

uint64_t fnv1a_64(const std::string& s, uint64_t seed) {
    uint64_t h = 14695981039346656037ULL ^ splitmix64(seed);
    for (unsigned char c : s) {
        h ^= static_cast<uint64_t>(c);
        h *= 1099511628211ULL;
    }
    return splitmix64(h);
}

// Portable C++17 count of leading zero bits in a 64-bit unsigned integer.
// Assumes x != 0.
uint8_t leading_zeros_64(uint64_t x) {
    uint8_t n = 0;
    if ((x & 0xFFFFFFFF00000000ULL) == 0) { n += 32; x <<= 32; }
    if ((x & 0xFFFF000000000000ULL) == 0) { n += 16; x <<= 16; }
    if ((x & 0xFF00000000000000ULL) == 0) { n += 8;  x <<= 8;  }
    if ((x & 0xF000000000000000ULL) == 0) { n += 4;  x <<= 4;  }
    if ((x & 0xC000000000000000ULL) == 0) { n += 2;  x <<= 2;  }
    if ((x & 0x8000000000000000ULL) == 0) { n += 1; }
    return n;
}

uint64_t abs_i64_saturating(int64_t v) {
    if (v >= 0) return static_cast<uint64_t>(v);
    if (v == std::numeric_limits<int64_t>::min()) {
        return static_cast<uint64_t>(std::numeric_limits<int64_t>::max()) + 1ULL;
    }
    return static_cast<uint64_t>(-v);
}

int64_t add_i64_saturating(int64_t a, int64_t b) {
    if (b > 0 && a > std::numeric_limits<int64_t>::max() - b) {
        return std::numeric_limits<int64_t>::max();
    }
    if (b < 0 && a < std::numeric_limits<int64_t>::min() - b) {
        return std::numeric_limits<int64_t>::min();
    }
    return a + b;
}

int64_t midpoint_i64(int64_t a, int64_t b) {
    return (a & b) + ((a ^ b) >> 1);
}

} // namespace

// ---------------------------------------------------------------------------
// 1. CountSketch
// ---------------------------------------------------------------------------
CountSketch::CountSketch(double eps, double delta, uint64_t seed)
    : seed_(seed) {
    const double safe_eps = std::clamp(eps, 1e-4, 1.0);
    const double safe_delta = std::clamp(delta, 1e-12, 0.999999);

    width_ = std::max<size_t>(1, static_cast<size_t>(std::ceil(4.0 / (safe_eps * safe_eps))));
    size_t d = std::max<size_t>(
        1,
        static_cast<size_t>(std::ceil(std::log(1.0 / safe_delta) / kCountSketchKlQuarterHalf)));
    if ((d & 1ULL) == 0) ++d; // odd depth gives unique median
    depth_ = d;

    table_.assign(width_ * depth_, 0);
}

CountSketch::CountSketch(size_t width, size_t depth, uint64_t seed)
    : width_(std::max<size_t>(1, width)),
      depth_(std::max<size_t>(1, depth)),
      seed_(seed),
      table_(width_ * depth_, 0) {}

size_t CountSketch::bucket_index(const std::string& key, size_t row) const {
    const uint64_t row_seed = seed_ ^ splitmix64(static_cast<uint64_t>(row) * 0x9e3779b97f4a7c15ULL + 0x243f6a8885a308d3ULL);
    return static_cast<size_t>(fnv1a_64(key, row_seed) % static_cast<uint64_t>(width_));
}

int64_t CountSketch::sign_value(const std::string& key, size_t row) const {
    const uint64_t row_seed = seed_ ^ splitmix64(static_cast<uint64_t>(row) * 0xbf58476d1ce4e5b9ULL + 0x13198a2e03707344ULL);
    return (fnv1a_64(key, row_seed) & 1ULL) == 0 ? int64_t{1} : int64_t{-1};
}

void CountSketch::update(const std::string& key, int64_t delta) {
    if (delta == 0) return;
    net_delta_ = add_i64_saturating(net_delta_, delta);
    abs_update_sum_ += abs_i64_saturating(delta);

    for (size_t r = 0; r < depth_; ++r) {
        const size_t idx = r * width_ + bucket_index(key, r);
        const int64_t signed_delta = (sign_value(key, r) > 0) ? delta : (delta == std::numeric_limits<int64_t>::min()
                                                                            ? std::numeric_limits<int64_t>::max()
                                                                            : -delta);
        table_[idx] = add_i64_saturating(table_[idx], signed_delta);
    }
}

int64_t CountSketch::estimate(const std::string& key) const {
    std::vector<int64_t> row_ests;
    row_ests.reserve(depth_);
    for (size_t r = 0; r < depth_; ++r) {
        const int64_t cell = table_[r * width_ + bucket_index(key, r)];
        const int64_t s = sign_value(key, r);
        row_ests.push_back(s > 0 ? cell : (cell == std::numeric_limits<int64_t>::min()
                                               ? std::numeric_limits<int64_t>::max()
                                               : -cell));
    }

    const size_t mid = depth_ / 2;
    std::nth_element(row_ests.begin(), row_ests.begin() + static_cast<std::ptrdiff_t>(mid), row_ests.end());
    if ((depth_ & 1ULL) == 1ULL) {
        return row_ests[mid];
    }
    const int64_t hi = row_ests[mid];
    const int64_t lo = *std::max_element(row_ests.begin(), row_ests.begin() + static_cast<std::ptrdiff_t>(mid));
    return midpoint_i64(lo, hi);
}

bool CountSketch::merge(const CountSketch& other) {
    if (width_ != other.width_ || depth_ != other.depth_ || seed_ != other.seed_) {
        return false;
    }
    for (size_t i = 0; i < table_.size(); ++i) {
        table_[i] = add_i64_saturating(table_[i], other.table_[i]);
    }
    net_delta_ = add_i64_saturating(net_delta_, other.net_delta_);
    abs_update_sum_ += other.abs_update_sum_;
    return true;
}

void CountSketch::clear() {
    std::fill(table_.begin(), table_.end(), int64_t{0});
    net_delta_ = 0;
    abs_update_sum_ = 0;
}

double CountSketch::row_variance_bound(double l2_tail_sq) const {
    return (l2_tail_sq <= 0.0) ? 0.0 : (l2_tail_sq / static_cast<double>(width_));
}

// ---------------------------------------------------------------------------
// 2. MisraGries
// ---------------------------------------------------------------------------
MisraGries::MisraGries(size_t k)
    : k_(std::max<size_t>(1, k)) {
    entries_.reserve(k_);
}

void MisraGries::insert_weight(const std::string& key, uint64_t delta) {
    uint64_t remaining = delta;
    while (remaining > 0) {
        auto it = std::find_if(entries_.begin(), entries_.end(),
                               [&key](const MisraGriesEntry& e) { return e.key == key; });
        if (it != entries_.end()) {
            it->count += remaining;
            return;
        }
        if (entries_.size() < k_) {
            entries_.push_back(MisraGriesEntry{key, remaining});
            return;
        }

        uint64_t min_val = entries_[0].count;
        for (size_t i = 1; i < entries_.size(); ++i) {
            if (entries_[i].count < min_val) min_val = entries_[i].count;
        }
        const uint64_t dec = std::min(remaining, min_val);
        remaining -= dec;

        size_t write = 0;
        for (size_t i = 0; i < entries_.size(); ++i) {
            entries_[i].count -= dec;
            if (entries_[i].count > 0) {
                if (write != i) entries_[write] = std::move(entries_[i]);
                ++write;
            }
        }
        entries_.resize(write);
    }
}

void MisraGries::update(const std::string& key, uint64_t delta) {
    if (delta == 0) return;
    total_ += delta;
    insert_weight(key, delta);
}

uint64_t MisraGries::estimate(const std::string& key) const {
    for (const auto& e : entries_) {
        if (e.key == key) return e.count;
    }
    return 0;
}

uint64_t MisraGries::upper_bound(const std::string& key) const {
    return estimate(key) + error_bound();
}

bool MisraGries::merge(const MisraGries& other) {
    if (k_ != other.k_) return false;
    // Snapshot in case &other == this
    const std::vector<MisraGriesEntry> other_entries = other.entries_;
    const uint64_t other_total = other.total_;
    total_ += other_total;
    for (const auto& e : other_entries) {
        insert_weight(e.key, e.count);
    }
    return true;
}

std::vector<MisraGriesEntry> MisraGries::top(size_t limit) const {
    std::vector<MisraGriesEntry> out = entries_;
    std::sort(out.begin(), out.end(), [](const MisraGriesEntry& a, const MisraGriesEntry& b) {
        if (a.count != b.count) return a.count > b.count;
        return a.key < b.key;
    });
    if (limit > 0 && out.size() > limit) {
        out.resize(limit);
    }
    return out;
}

void MisraGries::clear() {
    entries_.clear();
    total_ = 0;
}

// ---------------------------------------------------------------------------
// 3. SpaceSaving
// ---------------------------------------------------------------------------
SpaceSaving::SpaceSaving(size_t capacity)
    : capacity_(std::max<size_t>(1, capacity)) {
    entries_.reserve(capacity_);
}

void SpaceSaving::update(const std::string& key, uint64_t delta) {
    if (delta == 0) return;
    total_ += delta;

    for (auto& e : entries_) {
        if (e.key == key) {
            e.count += delta;
            return;
        }
    }

    if (entries_.size() < capacity_) {
        entries_.push_back(SpaceSavingEntry{key, delta, 0});
        return;
    }

    // Evict entry with smallest count (tie-break: largest error first, then key).
    size_t victim = 0;
    for (size_t i = 1; i < entries_.size(); ++i) {
        const auto& cand = entries_[i];
        const auto& best = entries_[victim];
        if (cand.count < best.count ||
            (cand.count == best.count && cand.error > best.error) ||
            (cand.count == best.count && cand.error == best.error && cand.key < best.key)) {
            victim = i;
        }
    }

    const uint64_t evicted_count = entries_[victim].count;
    entries_[victim].key = key;
    entries_[victim].count = evicted_count + delta;
    entries_[victim].error = evicted_count;
}

bool SpaceSaving::contains(const std::string& key) const {
    for (const auto& e : entries_) {
        if (e.key == key) return true;
    }
    return false;
}

uint64_t SpaceSaving::min_count() const {
    if (entries_.empty()) return 0;
    uint64_t m = entries_[0].count;
    for (size_t i = 1; i < entries_.size(); ++i) {
        if (entries_[i].count < m) m = entries_[i].count;
    }
    return m;
}

SpaceSavingEntry SpaceSaving::estimate(const std::string& key) const {
    for (const auto& e : entries_) {
        if (e.key == key) return e;
    }
    const uint64_t err = (entries_.size() >= capacity_) ? min_count() : 0;
    return SpaceSavingEntry{key, 0, err};
}

std::vector<SpaceSavingEntry> SpaceSaving::top(size_t limit) const {
    std::vector<SpaceSavingEntry> out = entries_;
    std::sort(out.begin(), out.end(), [](const SpaceSavingEntry& a, const SpaceSavingEntry& b) {
        if (a.count != b.count) return a.count > b.count;
        if (a.error != b.error) return a.error < b.error;
        return a.key < b.key;
    });
    if (limit > 0 && out.size() > limit) {
        out.resize(limit);
    }
    return out;
}

void SpaceSaving::clear() {
    entries_.clear();
    total_ = 0;
}

// ---------------------------------------------------------------------------
// 4. HyperLogLog
// ---------------------------------------------------------------------------
HyperLogLog::HyperLogLog(uint8_t precision, uint64_t seed)
    : p_(std::clamp(precision, kMinPrecision, kMaxPrecision)),
      seed_(seed),
      registers_(size_t{1} << p_, uint8_t{0}) {}

void HyperLogLog::add(const std::string& key) {
    const uint64_t h = fnv1a_64(key, seed_);
    const size_t idx = static_cast<size_t>(h >> (64U - p_));
    const uint64_t w = h << p_;
    const uint8_t rank = (w == 0)
                             ? static_cast<uint8_t>((64U - p_) + 1U)
                             : static_cast<uint8_t>(leading_zeros_64(w) + 1U);
    if (rank > registers_[idx]) {
        registers_[idx] = rank;
    }
}

double HyperLogLog::alpha_m() const {
    const size_t m = registers_.size();
    if (m == 16) return 0.673;
    if (m == 32) return 0.697;
    if (m == 64) return 0.709;
    return 0.7213 / (1.0 + 1.079 / static_cast<double>(m));
}

double HyperLogLog::standard_error() const {
    return 1.04 / std::sqrt(static_cast<double>(registers_.size()));
}

size_t HyperLogLog::zero_registers() const {
    size_t zeros = 0;
    for (uint8_t r : registers_) {
        if (r == 0) ++zeros;
    }
    return zeros;
}

double HyperLogLog::estimate() const {
    const double m = static_cast<double>(registers_.size());
    double inv_sum = 0.0;
    size_t zeros = 0;
    for (uint8_t r : registers_) {
        inv_sum += std::ldexp(1.0, -static_cast<int>(r));
        if (r == 0) ++zeros;
    }

    double est = alpha_m() * m * m / inv_sum;

    // Small-range correction: Linear Counting when registers still have zeros.
    if (est <= 2.5 * m && zeros > 0) {
        est = m * std::log(m / static_cast<double>(zeros));
    } else {
        // Large-range correction for 64-bit hash space (2^64).
        const double two_64 = std::ldexp(1.0, 64);
        if (est > two_64 / 30.0) {
            const double ratio = std::min(est / two_64, 1.0 - 1e-15);
            est = -two_64 * std::log(1.0 - ratio);
        }
    }

    return est;
}

bool HyperLogLog::merge(const HyperLogLog& other) {
    if (p_ != other.p_ || seed_ != other.seed_) {
        return false;
    }
    for (size_t i = 0; i < registers_.size(); ++i) {
        if (other.registers_[i] > registers_[i]) {
            registers_[i] = other.registers_[i];
        }
    }
    return true;
}

void HyperLogLog::clear() {
    std::fill(registers_.begin(), registers_.end(), uint8_t{0});
}

// ---------------------------------------------------------------------------
// 5. sFlow Packet Sampling Statistics
// ---------------------------------------------------------------------------
SflowStats sflow_stats(uint64_t sample_count,
                       double sample_rate_r,
                       uint64_t flow_len_l) {
    SflowStats out;
    const double r = (std::isfinite(sample_rate_r) && sample_rate_r >= 1.0) ? sample_rate_r : 1.0;

    out.estimated_packets = r * static_cast<double>(sample_count);

    const double f_i = (flow_len_l > 0) ? static_cast<double>(flow_len_l) : out.estimated_packets;
    out.variance = f_i * (r - 1.0);

    if (r <= 1.0) {
        out.rse = 0.0;
    } else if (f_i <= 0.0) {
        out.rse = std::numeric_limits<double>::infinity();
    } else {
        out.rse = std::sqrt((r - 1.0) / f_i);
    }

    if (flow_len_l == 0) {
        out.detection_prob = 0.0;
    } else if (r <= 1.0) {
        out.detection_prob = 1.0;
    } else {
        out.detection_prob = -std::expm1(static_cast<double>(flow_len_l) * std::log1p(-1.0 / r));
    }

    return out;
}

} // namespace whitedns::core
