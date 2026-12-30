#ifndef WHITEDNS_CORE_TUNNELING_GUARD_H
#define WHITEDNS_CORE_TUNNELING_GUARD_H

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace whitedns {
namespace core {

// Zero-dependency DNS tunneling, covert-channel, and homograph defense module.
//
// Research grounding:
// - arXiv:1004.4358 (Born & Gustafson 2010): Zipf character-frequency divergence
//   for detecting flat/encoded DNS tunneling labels.
// - arXiv:1709.08395 (Nadler, Aminov & Shabtai 2017): Low-throughput DNS
//   exfiltration features (unique query ratio, non-IP RR skew, NXDOMAIN ratio).
// - arXiv:1909.07539 (Suzuki et al. 2019, ShamFinder): IDN/Punycode homograph
//   analysis distinguishing legitimate single-script IDNs from mixed-script spoofs.
// - arXiv:2307.02614 (Ozery, Nadler & Shabtai 2023, ibHH): Streaming
//   information-rate heavy-hitter tracking in O(1) memory per query (>= 0.7 B/s).
// - arXiv:2511.20229 (Ruffing et al. 2025): LSH / MinHash subdomain similarity
//   for covert-channel clustering.
// - SANS Farnham (2013) & Jaworski (2016): Two-pillar payload + traffic analysis
//   and strict epistemic separation (OBSERVATION != ANOMALY != FINDING != CONFIRMED).

// ---------------------------------------------------------------------------
// 1. Damerau-Levenshtein (Optimal String Alignment) distance & similarity
// ---------------------------------------------------------------------------

// Optimal String Alignment (OSA) Damerau-Levenshtein distance supporting
// insertion, deletion, substitution, and adjacent transposition.
// Returns an exact non-negative edit distance in O(|a|*|b|) time, O(min(|a|,|b|)) space.
int damerau_levenshtein(const std::string& a, const std::string& b);

// Normalized OSA edit similarity: 1.0 - d(a, b) / max(|a|, |b|).
// Returns 1.0 when both strings are empty; bounded in [0.0, 1.0].
double normalized_edit_similarity(const std::string& a, const std::string& b);

// ---------------------------------------------------------------------------
// 2. Character 3-gram MinHash (64 hashes) — arXiv:2511.20229
// ---------------------------------------------------------------------------

struct MinHash64 {
    std::array<uint64_t, 64> sig{};
};

// Computes a 64-hash MinHash signature over lowercased overlapping character
// 3-grams of s. Strings shorter than 3 bytes are hashed as a single shingle.
// Empty strings receive UINT64_MAX in every slot as the empty-set sentinel.
MinHash64 compute_minhash_3gram(const std::string& s);

// Estimates Jaccard similarity in [0.0, 1.0] from two 64-hash MinHash signatures.
// Returns 1.0 when both signatures represent empty inputs, 0.0 when only one does.
double minhash_jaccard(const MinHash64& a, const MinHash64& b);

// ---------------------------------------------------------------------------
// 3. RFC 3492 Punycode decoder & IDN / Homograph Analyzer — arXiv:1909.07539
// ---------------------------------------------------------------------------

struct PunycodeResult {
    bool ok = false;
    bool is_punycode = false;
    std::vector<uint32_t> codepoints;
    std::string ascii_or_decoded;
    std::string error;
};

// Decodes a single DNS label using RFC 3492 Punycode if it carries the
// case-insensitive "xn--" ACE prefix. Rejects overflow, invalid digits,
// bad delimiters, surrogate code points, and values > U+10FFFF cleanly.
PunycodeResult decode_punycode_label(const std::string& label);

struct HomographReport {
    std::string candidate;
    std::string target_brand;
    bool has_punycode = false;
    bool mixed_script = false;
    bool has_cyrillic_or_greek = false;
    bool ascii_confusable = false;
    int edit_distance = 0;
    double minhash_sim = 0.0;
    double risk_score = 0.0;
    bool suspicious = false;
    std::string stage; // "OBSERVATION" or "ANOMALY" (never "CONFIRMED")
    std::vector<std::string> reasons;
};

// Analyzes candidate (single label or FQDN) optionally against target_brand.
// Decodes "xn--" labels, detects Cyrillic/Greek and cross-script mixing,
// folds common Unicode homoglyphs and ASCII confusables (0->o, 1->l, rn->m, vv->w),
// and computes Damerau-Levenshtein + 3-gram MinHash similarity against target_brand.
HomographReport analyze_homograph(const std::string& candidate,
                                  const std::string& target_brand = "");

// ---------------------------------------------------------------------------
// 4. Zipf-KL Divergence — arXiv:1004.4358
// ---------------------------------------------------------------------------

// Computes Kullback-Leibler divergence D_KL(P || Q_Zipf) (in bits, log2) between
// the empirical character distribution of label over DNS LDH characters [a-z0-9-]
// and a fixed English/benign-domain Zipf prior over the same 37-symbol alphabet.
// Higher values indicate flattened, digit-heavy, or encoded tunneling payloads.
// Returns 0.0 when label contains no ASCII LDH characters.
double zipf_kl_divergence(const std::string& label);

// ---------------------------------------------------------------------------
// 5. Bounded-Memory Bloom Filter (k=4 double-hashed FNV-1a / splitmix64)
// ---------------------------------------------------------------------------

class DomainBloomFilter {
public:
    // num_bits is rounded up to the next power of 2 (minimum 64 bits).
    explicit DomainBloomFilter(size_t num_bits = 65536);

    // Lowercases domain (RFC 1035) and sets k=4 double-hashed bit positions.
    void add(const std::string& domain);

    // Returns true if domain may have been added, false if definitely absent.
    bool possibly_contains(const std::string& domain) const;

    // Approximate cardinality via -(m/k) * ln(1 - X/m).
    size_t estimated_count() const;

    // Clears all bits back to zero.
    void clear();

    size_t bit_count() const { return num_bits_; }
    size_t set_bits() const { return set_bits_; }

private:
    size_t num_bits_ = 0;
    size_t mask_ = 0;
    size_t set_bits_ = 0;
    std::vector<uint64_t> words_;
};

// ---------------------------------------------------------------------------
// 6. Streaming Tunneling & Exfiltration Window — arXiv:1709.08395, 2307.02614
// ---------------------------------------------------------------------------

struct TunnelQueryEvent {
    std::string qname;
    std::string qtype;
    uint16_t rcode = 0;
    size_t payload_bytes = 0;
    double timestamp_sec = 0.0;
};

struct TunnelWindowReport {
    int total_queries = 0;
    int unique_queries = 0;
    double unique_q_ratio = 0.0;
    double non_ip_rr_ratio = 0.0;
    double nxdomain_ratio = 0.0;
    double info_bytes_per_sec = 0.0;
    double mean_zipf_kl = 0.0;
    int max_label_len = 0;
    double window_sec = 0.0;
    std::string stage; // "INCONCLUSIVE", "OBSERVATION", or "ANOMALY"
    bool passive_telemetry = false;
    bool tunnel_anomaly = false;
    std::string reason;
};

// Bounded-memory streaming window aggregating per-query DNS tunneling and
// low-rate exfiltration indicators.
// Epistemic discipline: evaluate() strictly returns stage="INCONCLUSIVE" and
// tunnel_anomaly=false whenever passive_telemetry == false or total_queries < 10.
class TunnelWindow {
public:
    explicit TunnelWindow(size_t bloom_bits = 65536);

    void observe(const TunnelQueryEvent& ev);
    TunnelWindowReport evaluate(bool passive_telemetry = false) const;
    void reset();

private:
    DomainBloomFilter seen_;
    int total_queries_ = 0;
    int unique_queries_ = 0;
    int non_ip_rr_count_ = 0;
    int nxdomain_count_ = 0;
    double cumulative_info_bytes_ = 0.0;
    double sum_zipf_kl_ = 0.0;
    int zipf_kl_count_ = 0;
    int max_label_len_ = 0;
    bool has_ts_ = false;
    double min_ts_ = 0.0;
    double max_ts_ = 0.0;
};

} // namespace core
} // namespace whitedns

#endif // WHITEDNS_CORE_TUNNELING_GUARD_H
