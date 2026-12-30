#include "whitedns/core/TunnelingGuard.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <limits>
#include <sstream>

namespace whitedns {
namespace core {

namespace {

constexpr uint64_t kFnvOffsetBasis = 14695981039346656037ULL;
constexpr uint64_t kFnvPrime = 1099511628211ULL;
constexpr uint64_t kEmptyMinHashSentinel = (std::numeric_limits<uint64_t>::max)();
constexpr uint32_t kMaxUnicodeCodepoint = 0x10FFFFU;

uint64_t splitmix64(uint64_t x) {
    x += 0x9e3779b97f4a7c15ULL;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

uint64_t fnv1a_64(const char* data, size_t len) {
    uint64_t h = kFnvOffsetBasis;
    for (size_t i = 0; i < len; ++i) {
        h ^= static_cast<uint64_t>(static_cast<unsigned char>(data[i]));
        h *= kFnvPrime;
    }
    return h;
}

char ascii_lower(char c) {
    if (c >= 'A' && c <= 'Z') {
        return static_cast<char>(c - 'A' + 'a');
    }
    return c;
}

std::string to_lower_ascii(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        out.push_back(ascii_lower(c));
    }
    return out;
}

std::string strip_trailing_dot(const std::string& s) {
    std::string out = s;
    while (!out.empty() && out.back() == '.') {
        out.pop_back();
    }
    return out;
}

std::string first_dns_label(const std::string& qname) {
    std::string s = strip_trailing_dot(qname);
    const size_t dot = s.find('.');
    if (dot == std::string::npos) {
        return to_lower_ascii(s);
    }
    return to_lower_ascii(s.substr(0, dot));
}

std::vector<std::string> split_labels(const std::string& s) {
    std::vector<std::string> labels;
    size_t start = 0;
    while (start <= s.size()) {
        const size_t dot = s.find('.', start);
        if (dot == std::string::npos) {
            if (start < s.size()) {
                labels.push_back(s.substr(start));
            }
            break;
        }
        labels.push_back(s.substr(start, dot - start));
        start = dot + 1;
    }
    return labels;
}

double label_shannon_entropy(const std::string& s) {
    if (s.empty()) {
        return 0.0;
    }
    std::array<size_t, 256> counts{};
    for (unsigned char c : s) {
        ++counts[c];
    }
    const double n = static_cast<double>(s.size());
    double h = 0.0;
    for (size_t c : counts) {
        if (c > 0) {
            const double p = static_cast<double>(c) / n;
            h -= p * std::log2(p);
        }
    }
    return h;
}

// ---------------------------------------------------------------------------
// RFC 3492 helpers
// ---------------------------------------------------------------------------

constexpr uint32_t kPunyBase = 36;
constexpr uint32_t kPunyTMin = 1;
constexpr uint32_t kPunyTMax = 26;
constexpr uint32_t kPunySkew = 38;
constexpr uint32_t kPunyDamp = 700;
constexpr uint32_t kPunyInitialBias = 72;
constexpr uint32_t kPunyInitialN = 128;

int puny_decode_digit(char c) {
    if (c >= 'a' && c <= 'z') return static_cast<int>(c - 'a');
    if (c >= 'A' && c <= 'Z') return static_cast<int>(c - 'A');
    if (c >= '0' && c <= '9') return static_cast<int>(c - '0') + 26;
    return -1;
}

uint32_t puny_adapt(uint32_t delta, uint32_t numpoints, bool firsttime) {
    delta = firsttime ? (delta / kPunyDamp) : (delta >> 1);
    delta += delta / numpoints;
    uint32_t k = 0;
    while (delta > ((kPunyBase - kPunyTMin) * kPunyTMax) / 2) {
        delta /= (kPunyBase - kPunyTMin);
        k += kPunyBase;
    }
    return k + (((kPunyBase - kPunyTMin + 1) * delta) / (delta + kPunySkew));
}

bool append_utf8(std::string& out, uint32_t cp) {
    if (cp > kMaxUnicodeCodepoint || (cp >= 0xD800U && cp <= 0xDFFFU)) {
        return false;
    }
    if (cp <= 0x7FU) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FFU) {
        out.push_back(static_cast<char>(0xC0U | (cp >> 6)));
        out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    } else if (cp <= 0xFFFFU) {
        out.push_back(static_cast<char>(0xE0U | (cp >> 12)));
        out.push_back(static_cast<char>(0x80U | ((cp >> 6) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    } else {
        out.push_back(static_cast<char>(0xF0U | (cp >> 18)));
        out.push_back(static_cast<char>(0x80U | ((cp >> 12) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | ((cp >> 6) & 0x3FU)));
        out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    }
    return true;
}

// Decodes a UTF-8 string into code points; falls back to byte values on invalid UTF-8.
std::vector<uint32_t> utf8_to_codepoints(const std::string& s) {
    std::vector<uint32_t> cps;
    size_t i = 0;
    while (i < s.size()) {
        const unsigned char b0 = static_cast<unsigned char>(s[i]);
        if (b0 < 0x80U) {
            cps.push_back(b0);
            ++i;
        } else if ((b0 & 0xE0U) == 0xC0U && i + 1 < s.size()) {
            const unsigned char b1 = static_cast<unsigned char>(s[i + 1]);
            if ((b1 & 0xC0U) == 0x80U) {
                cps.push_back(((b0 & 0x1FU) << 6) | (b1 & 0x3FU));
                i += 2;
            } else {
                cps.push_back(b0);
                ++i;
            }
        } else if ((b0 & 0xF0U) == 0xE0U && i + 2 < s.size()) {
            const unsigned char b1 = static_cast<unsigned char>(s[i + 1]);
            const unsigned char b2 = static_cast<unsigned char>(s[i + 2]);
            if ((b1 & 0xC0U) == 0x80U && (b2 & 0xC0U) == 0x80U) {
                cps.push_back(((b0 & 0x0FU) << 12) | ((b1 & 0x3FU) << 6) | (b2 & 0x3FU));
                i += 3;
            } else {
                cps.push_back(b0);
                ++i;
            }
        } else if ((b0 & 0xF8U) == 0xF0U && i + 3 < s.size()) {
            const unsigned char b1 = static_cast<unsigned char>(s[i + 1]);
            const unsigned char b2 = static_cast<unsigned char>(s[i + 2]);
            const unsigned char b3 = static_cast<unsigned char>(s[i + 3]);
            if ((b1 & 0xC0U) == 0x80U && (b2 & 0xC0U) == 0x80U && (b3 & 0xC0U) == 0x80U) {
                cps.push_back(((b0 & 0x07U) << 18) | ((b1 & 0x3FU) << 12) |
                              ((b2 & 0x3FU) << 6) | (b3 & 0x3FU));
                i += 4;
            } else {
                cps.push_back(b0);
                ++i;
            }
        } else {
            cps.push_back(b0);
            ++i;
        }
    }
    return cps;
}

enum ScriptBit : unsigned int {
    kScriptNone = 0,
    kScriptLatin = 1U << 0,
    kScriptCyrillic = 1U << 1,
    kScriptGreek = 1U << 2,
    kScriptHebrew = 1U << 3,
    kScriptArabic = 1U << 4,
    kScriptCjk = 1U << 5
};

unsigned int classify_script(uint32_t cp) {
    if ((cp >= 'A' && cp <= 'Z') || (cp >= 'a' && cp <= 'z') ||
        (cp >= 0x00C0U && cp <= 0x024FU) || (cp >= 0x1E00U && cp <= 0x1EFFU)) {
        return kScriptLatin;
    }
    if ((cp >= 0x0400U && cp <= 0x04FFU) || (cp >= 0x0500U && cp <= 0x052FU)) {
        return kScriptCyrillic;
    }
    if ((cp >= 0x0370U && cp <= 0x03FFU) || (cp >= 0x1F00U && cp <= 0x1FFFU)) {
        return kScriptGreek;
    }
    if (cp >= 0x0590U && cp <= 0x05FFU) {
        return kScriptHebrew;
    }
    if (cp >= 0x0600U && cp <= 0x06FFU) {
        return kScriptArabic;
    }
    if ((cp >= 0x3040U && cp <= 0x30FFU) || (cp >= 0x4E00U && cp <= 0x9FFFU)) {
        return kScriptCjk;
    }
    return kScriptNone;
}

bool is_multi_script(unsigned int mask) {
    int count = 0;
    while (mask != 0) {
        count += static_cast<int>(mask & 1U);
        mask >>= 1;
    }
    return count >= 2;
}

// Folds common Cyrillic/Greek/Latin-ext visual homoglyphs to lowercase ASCII skeleton.
char fold_unicode_confusable(uint32_t cp, bool& folded) {
    switch (cp) {
        // Cyrillic lowercase & uppercase
        case 0x0410U: case 0x0430U: folded = true; return 'a'; // А а
        case 0x0412U: case 0x0432U: folded = true; return 'b'; // В в
        case 0x0421U: case 0x0441U: folded = true; return 'c'; // С с
        case 0x0500U: case 0x0501U: folded = true; return 'd'; // Ԁ ԁ
        case 0x0415U: case 0x0435U: folded = true; return 'e'; // Е е
        case 0x0405U: case 0x0455U: folded = true; return 's'; // Ѕ ѕ
        case 0x041DU: case 0x043DU: folded = true; return 'h'; // Н н
        case 0x0406U: case 0x0456U: folded = true; return 'i'; // І і
        case 0x0408U: case 0x0458U: folded = true; return 'j'; // Ј ј
        case 0x041AU: case 0x043AU: folded = true; return 'k'; // К к
        case 0x04C0U: case 0x04CFU: folded = true; return 'l'; // Ӏ ӏ (palochka)
        case 0x041CU: case 0x043CU: folded = true; return 'm'; // М м
        case 0x041EU: case 0x043EU: folded = true; return 'o'; // О о
        case 0x0420U: case 0x0440U: folded = true; return 'p'; // Р р
        case 0x0422U: case 0x0442U: folded = true; return 't'; // Т т
        case 0x0423U: case 0x0443U: folded = true; return 'y'; // У у
        case 0x0425U: case 0x0445U: folded = true; return 'x'; // Х х
        case 0x04D4U: case 0x04D5U: folded = true; return 'a'; // Ӕ ӕ
        // Greek lowercase & uppercase
        case 0x0391U: case 0x03B1U: folded = true; return 'a'; // Α α
        case 0x0392U: case 0x03B2U: folded = true; return 'b'; // Β β
        case 0x0395U: case 0x03B5U: folded = true; return 'e'; // Ε ε
        case 0x0396U: folded = true; return 'z';              // Ζ
        case 0x0397U: folded = true; return 'h';              // Η
        case 0x0399U: case 0x03B9U: folded = true; return 'i'; // Ι ι
        case 0x039AU: case 0x03BAU: folded = true; return 'k'; // Κ κ
        case 0x039CU: folded = true; return 'm';              // Μ
        case 0x039DU: folded = true; return 'n';              // Ν
        case 0x03BDU: folded = true; return 'v';              // ν
        case 0x039FU: case 0x03BFU: folded = true; return 'o'; // Ο ο
        case 0x03A1U: case 0x03C1U: folded = true; return 'p'; // Ρ ρ
        case 0x03A4U: case 0x03C4U: folded = true; return 't'; // Τ τ
        case 0x03A5U: case 0x03C5U: folded = true; return 'u'; // Υ υ
        case 0x03A7U: case 0x03C7U: folded = true; return 'x'; // Χ χ
        // Latin Extended lookalikes
        case 0x0261U: folded = true; return 'g';              // ɡ
        case 0x0131U: folded = true; return 'i';              // ı
        case 0x00E4U: case 0x00E0U: case 0x00E1U: case 0x00E2U: case 0x00E3U:
            folded = true; return 'a';
        case 0x00E8U: case 0x00E9U: case 0x00EAU: case 0x00EBU:
            folded = true; return 'e';
        case 0x00F6U: case 0x00F2U: case 0x00F3U: case 0x00F4U: case 0x00F5U:
            folded = true; return 'o';
        case 0x00FCU: case 0x00F9U: case 0x00FAU: case 0x00FBU:
            folded = true; return 'u';
        default:
            break;
    }
    if (cp < 0x80U) {
        return ascii_lower(static_cast<char>(cp));
    }
    return '?';
}

// Normalizes ASCII visual confusables: 0->o, 1->l, rn->m, vv->w.
std::string fold_ascii_confusables(const std::string& input, bool& changed) {
    std::string out;
    out.reserve(input.size());
    for (size_t i = 0; i < input.size(); ++i) {
        const char c = ascii_lower(input[i]);
        if (i + 1 < input.size()) {
            const char next = ascii_lower(input[i + 1]);
            if (c == 'r' && next == 'n') {
                out.push_back('m');
                changed = true;
                ++i;
                continue;
            }
            if (c == 'v' && next == 'v') {
                out.push_back('w');
                changed = true;
                ++i;
                continue;
            }
        }
        if (c == '0') {
            out.push_back('o');
            changed = true;
        } else if (c == '1') {
            out.push_back('l');
            changed = true;
        } else {
            out.push_back(c);
        }
    }
    return out;
}

int ldh_index(char c) {
    const char lc = ascii_lower(c);
    if (lc >= 'a' && lc <= 'z') return static_cast<int>(lc - 'a');
    if (lc >= '0' && lc <= '9') return 26 + static_cast<int>(lc - '0');
    if (lc == '-') return 36;
    return -1;
}

// Builds normalized Zipf prior over the 37 DNS LDH symbols [a-z0-9-] ordered
// by typical English/benign-domain character frequency.
std::array<double, 37> build_zipf_prior() {
    // Ranks 1..37 from most frequent (e, a, t, o, i, n, ...) to rarest (z, q, digits).
    static constexpr const char kOrder[38] = "eatonisrlcdumfpgwybhvkxjqz-0123456789";
    std::array<double, 37> prior{};
    double sum = 0.0;
    for (size_t rank = 0; rank < 37; ++rank) {
        const int idx = ldh_index(kOrder[rank]);
        if (idx >= 0) {
            const double w = 1.0 / static_cast<double>(rank + 1);
            prior[static_cast<size_t>(idx)] = w;
            sum += w;
        }
    }
    for (double& p : prior) {
        p /= sum;
    }
    return prior;
}

size_t next_power_of_two(size_t n) {
    size_t p = 64;
    while (p < n && p < (size_t(1) << (sizeof(size_t) * 8 - 1))) {
        p <<= 1;
    }
    return p;
}

bool is_non_ip_rr(const std::string& qtype) {
    const std::string qt = to_lower_ascii(qtype);
    return qt == "txt" || qt == "null" || qt == "cname" || qt == "mx" || qt == "srv";
}

std::string format_double(double v) {
    std::ostringstream oss;
    oss.precision(3);
    oss << std::fixed << v;
    return oss.str();
}

} // namespace

// ---------------------------------------------------------------------------
// 1. Damerau-Levenshtein (OSA)
// ---------------------------------------------------------------------------

int damerau_levenshtein(const std::string& a, const std::string& b) {
    const size_t m = a.size();
    const size_t n = b.size();
    if (m == 0) return static_cast<int>(n);
    if (n == 0) return static_cast<int>(m);

    // Keep inner loop over the shorter string for cache locality and O(min(|a|,|b|)) memory.
    const std::string& s1 = (m >= n) ? a : b;
    const std::string& s2 = (m >= n) ? b : a;
    const size_t len1 = s1.size();
    const size_t len2 = s2.size();

    std::vector<int> prev2(len2 + 1, 0);
    std::vector<int> prev1(len2 + 1, 0);
    std::vector<int> curr(len2 + 1, 0);

    for (size_t j = 0; j <= len2; ++j) {
        prev1[j] = static_cast<int>(j);
    }

    for (size_t i = 1; i <= len1; ++i) {
        curr[0] = static_cast<int>(i);
        for (size_t j = 1; j <= len2; ++j) {
            const int cost = (s1[i - 1] == s2[j - 1]) ? 0 : 1;
            int best = (std::min)(prev1[j] + 1, curr[j - 1] + 1);
            best = (std::min)(best, prev1[j - 1] + cost);
            if (i > 1 && j > 1 && s1[i - 1] == s2[j - 2] && s1[i - 2] == s2[j - 1]) {
                best = (std::min)(best, prev2[j - 2] + 1);
            }
            curr[j] = best;
        }
        prev2.swap(prev1);
        prev1.swap(curr);
    }
    return prev1[len2];
}

double normalized_edit_similarity(const std::string& a, const std::string& b) {
    const size_t max_len = (std::max)(a.size(), b.size());
    if (max_len == 0) {
        return 1.0;
    }
    const int d = damerau_levenshtein(a, b);
    const double sim = 1.0 - (static_cast<double>(d) / static_cast<double>(max_len));
    return (std::max)(0.0, (std::min)(1.0, sim));
}

// ---------------------------------------------------------------------------
// 2. Character 3-gram MinHash (64 hashes)
// ---------------------------------------------------------------------------

MinHash64 compute_minhash_3gram(const std::string& s) {
    MinHash64 mh;
    mh.sig.fill(kEmptyMinHashSentinel);
    if (s.empty()) {
        return mh;
    }

    const std::string norm = to_lower_ascii(s);
    auto update_sig = [&](const char* data, size_t len) {
        const uint64_t base = fnv1a_64(data, len);
        for (size_t k = 0; k < mh.sig.size(); ++k) {
            const uint64_t salt = splitmix64(static_cast<uint64_t>(k) * 0x9e3779b97f4a7c15ULL +
                                             0xbf58476d1ce4e5b9ULL);
            const uint64_t h = splitmix64(base ^ salt);
            if (h < mh.sig[k]) {
                mh.sig[k] = h;
            }
        }
    };

    if (norm.size() < 3) {
        update_sig(norm.data(), norm.size());
        return mh;
    }

    for (size_t i = 0; i + 3 <= norm.size(); ++i) {
        update_sig(norm.data() + i, 3);
    }
    return mh;
}

double minhash_jaccard(const MinHash64& a, const MinHash64& b) {
    bool a_empty = true;
    bool b_empty = true;
    size_t matches = 0;
    for (size_t k = 0; k < a.sig.size(); ++k) {
        if (a.sig[k] != kEmptyMinHashSentinel) a_empty = false;
        if (b.sig[k] != kEmptyMinHashSentinel) b_empty = false;
        if (a.sig[k] == b.sig[k]) {
            ++matches;
        }
    }
    if (a_empty && b_empty) return 1.0;
    if (a_empty || b_empty) return 0.0;
    return static_cast<double>(matches) / static_cast<double>(a.sig.size());
}

// ---------------------------------------------------------------------------
// 3. RFC 3492 Punycode Decoder & IDN / Homograph Analyzer
// ---------------------------------------------------------------------------

PunycodeResult decode_punycode_label(const std::string& label) {
    PunycodeResult res;
    if (label.empty()) {
        res.ok = true;
        res.is_punycode = false;
        return res;
    }
    if (label.find('.') != std::string::npos) {
        res.ok = false;
        res.error = "expected single DNS label without '.'";
        return res;
    }

    const bool has_prefix = (label.size() >= 4 &&
                             ascii_lower(label[0]) == 'x' &&
                             ascii_lower(label[1]) == 'n' &&
                             label[2] == '-' &&
                             label[3] == '-');
    if (!has_prefix) {
        res.ok = true;
        res.is_punycode = false;
        res.codepoints = utf8_to_codepoints(label);
        res.ascii_or_decoded = label;
        return res;
    }

    res.is_punycode = true;
    const std::string encoded = label.substr(4);
    if (encoded.empty()) {
        res.ok = false;
        res.error = "empty punycode payload after xn--";
        return res;
    }

    const size_t delim = encoded.rfind('-');
    size_t pos = 0;
    if (delim != std::string::npos) {
        for (size_t j = 0; j < delim; ++j) {
            const unsigned char ch = static_cast<unsigned char>(encoded[j]);
            if (ch >= 0x80U) {
                res.ok = false;
                res.error = "non-ASCII character in basic punycode segment";
                return res;
            }
            res.codepoints.push_back(static_cast<uint32_t>(ch));
        }
        pos = delim + 1;
        if (pos >= encoded.size()) {
            res.ok = false;
            res.error = "trailing delimiter with no delta payload";
            return res;
        }
    }

    uint32_t n = kPunyInitialN;
    uint32_t i = 0;
    uint32_t bias = kPunyInitialBias;
    constexpr uint32_t kMaxU32 = (std::numeric_limits<uint32_t>::max)();

    while (pos < encoded.size()) {
        const uint32_t oldi = i;
        uint32_t w = 1;
        for (uint32_t k = kPunyBase;; k += kPunyBase) {
            if (pos >= encoded.size()) {
                res.ok = false;
                res.error = "truncated punycode delta sequence";
                res.codepoints.clear();
                return res;
            }
            const int digit = puny_decode_digit(encoded[pos++]);
            if (digit < 0) {
                res.ok = false;
                res.error = "invalid punycode digit";
                res.codepoints.clear();
                return res;
            }
            const uint32_t d = static_cast<uint32_t>(digit);
            if (d > (kMaxU32 - i) / w) {
                res.ok = false;
                res.error = "punycode integer overflow";
                res.codepoints.clear();
                return res;
            }
            i += d * w;

            uint32_t t = 0;
            if (k <= bias) {
                t = kPunyTMin;
            } else if (k >= bias + kPunyTMax) {
                t = kPunyTMax;
            } else {
                t = k - bias;
            }
            if (d < t) {
                break;
            }
            if (w > kMaxU32 / (kPunyBase - t)) {
                res.ok = false;
                res.error = "punycode weight overflow";
                res.codepoints.clear();
                return res;
            }
            w *= (kPunyBase - t);
        }

        const uint32_t out_len = static_cast<uint32_t>(res.codepoints.size()) + 1;
        bias = puny_adapt(i - oldi, out_len, oldi == 0);
        const uint32_t inc = i / out_len;
        if (inc > kMaxU32 - n) {
            res.ok = false;
            res.error = "punycode codepoint overflow";
            res.codepoints.clear();
            return res;
        }
        n += inc;
        if (n > kMaxUnicodeCodepoint || (n >= 0xD800U && n <= 0xDFFFU)) {
            res.ok = false;
            res.error = "decoded codepoint out of valid Unicode scalar range";
            res.codepoints.clear();
            return res;
        }
        i %= out_len;
        res.codepoints.insert(res.codepoints.begin() + static_cast<ptrdiff_t>(i), n);
        ++i;
    }

    std::string utf8;
    utf8.reserve(res.codepoints.size() * 2);
    for (uint32_t cp : res.codepoints) {
        if (!append_utf8(utf8, cp)) {
            res.ok = false;
            res.error = "failed UTF-8 encoding of decoded codepoint";
            res.codepoints.clear();
            return res;
        }
    }

    res.ok = true;
    res.ascii_or_decoded = std::move(utf8);
    return res;
}

HomographReport analyze_homograph(const std::string& candidate,
                                  const std::string& target_brand) {
    HomographReport report;
    report.candidate = candidate;
    report.target_brand = target_brand;
    report.stage = "OBSERVATION";

    const std::string clean_cand = strip_trailing_dot(candidate);
    const std::string clean_brand = to_lower_ascii(strip_trailing_dot(target_brand));
    const std::vector<std::string> labels = split_labels(clean_cand);

    std::vector<std::string> decoded_skeleton_labels;
    bool invalid_punycode = false;
    bool unicode_folded = false;

    for (const std::string& lbl : labels) {
        const PunycodeResult pr = decode_punycode_label(lbl);
        if (pr.is_punycode) {
            report.has_punycode = true;
        }
        if (!pr.ok) {
            invalid_punycode = true;
            report.reasons.push_back("invalid_punycode:" + pr.error);
            decoded_skeleton_labels.push_back(to_lower_ascii(lbl));
            continue;
        }

        unsigned int label_scripts = kScriptNone;
        std::string skel;
        skel.reserve(pr.codepoints.size());
        for (uint32_t cp : pr.codepoints) {
            const unsigned int sc = classify_script(cp);
            label_scripts |= sc;
            if (sc == kScriptCyrillic || sc == kScriptGreek) {
                report.has_cyrillic_or_greek = true;
            }
            bool folded = false;
            skel.push_back(fold_unicode_confusable(cp, folded));
            if (folded) {
                unicode_folded = true;
            }
        }
        if (is_multi_script(label_scripts)) {
            report.mixed_script = true;
        }
        decoded_skeleton_labels.push_back(skel);
    }

    if (report.has_punycode && !invalid_punycode) {
        report.reasons.push_back("punycode_label_present");
    }
    if (report.mixed_script) {
        report.reasons.push_back("mixed_unicode_scripts_in_label");
    }
    if (report.has_cyrillic_or_greek) {
        report.reasons.push_back("cyrillic_or_greek_characters_present");
    }

    // Reconstruct skeleton string and compare against target_brand if provided.
    std::string full_skel;
    for (size_t i = 0; i < decoded_skeleton_labels.size(); ++i) {
        if (i > 0) full_skel.push_back('.');
        full_skel += decoded_skeleton_labels[i];
    }

    // Pick comparison slice: if target_brand has a dot, compare full FQDN;
    // otherwise compare leftmost non-"www" label.
    std::string cand_cmp = full_skel;
    if (!clean_brand.empty() && clean_brand.find('.') == std::string::npos &&
        !decoded_skeleton_labels.empty()) {
        if (decoded_skeleton_labels.size() >= 2 && decoded_skeleton_labels[0] == "www") {
            cand_cmp = decoded_skeleton_labels[1];
        } else {
            cand_cmp = decoded_skeleton_labels[0];
        }
    }

    bool ascii_folded = false;
    const std::string cand_ascii_norm = fold_ascii_confusables(cand_cmp, ascii_folded);
    report.ascii_confusable = ascii_folded;
    if (report.ascii_confusable) {
        report.reasons.push_back("ascii_confusable_pattern_normalized");
    }

    // Risk accumulation (honest lexical scoring; never claims confirmed phishing).
    double risk = 0.0;
    if (invalid_punycode) {
        risk += 0.65;
    }
    if (report.mixed_script) {
        risk += 0.55;
    } else if (report.has_cyrillic_or_greek) {
        risk += 0.25;
    } else if (report.has_punycode) {
        // Legitimate single-script non-Cyrillic/Greek IDN stays low risk (arXiv:1909.07539).
        risk += 0.10;
    }

    if (!clean_brand.empty()) {
        bool brand_ascii_folded = false;
        const std::string brand_norm = fold_ascii_confusables(clean_brand, brand_ascii_folded);
        (void)brand_ascii_folded;

        report.edit_distance = damerau_levenshtein(cand_ascii_norm, brand_norm);
        const MinHash64 mh_cand = compute_minhash_3gram(cand_ascii_norm);
        const MinHash64 mh_brand = compute_minhash_3gram(brand_norm);
        report.minhash_sim = minhash_jaccard(mh_cand, mh_brand);

        const std::string raw_cmp =
            (clean_brand.find('.') == std::string::npos) ? first_dns_label(clean_cand) : to_lower_ascii(clean_cand);
        const bool is_exact_legit = (raw_cmp == clean_brand) &&
                                    !report.has_punycode &&
                                    !report.has_cyrillic_or_greek &&
                                    !report.mixed_script &&
                                    !unicode_folded;

        if (!is_exact_legit) {
            const double edit_sim = normalized_edit_similarity(cand_ascii_norm, brand_norm);
            if (report.edit_distance == 0 && (unicode_folded || report.ascii_confusable)) {
                risk += 0.65;
                report.reasons.push_back("confusable_skeleton_matches_brand");
            } else if (report.edit_distance > 0 && report.edit_distance <= 2) {
                risk += 0.45;
                report.reasons.push_back("low_edit_distance_to_brand");
            } else if (edit_sim >= 0.75 || report.minhash_sim >= 0.50) {
                risk += 0.30;
                report.reasons.push_back("high_lexical_similarity_to_brand");
            }
            if (report.ascii_confusable && report.edit_distance <= 2) {
                risk += 0.15;
            }
            if (unicode_folded && report.edit_distance <= 2) {
                risk += 0.20;
            }
        } else {
            // Exact legitimate brand match — reset any false ASCII confusable bump
            // (e.g., legitimate brand containing digits or "rn").
            risk = 0.0;
            report.reasons.clear();
            report.reasons.push_back("exact_match_to_target_brand");
        }
    }

    report.risk_score = (std::max)(0.0, (std::min)(1.0, risk));
    report.suspicious = (report.risk_score >= 0.50);
    report.stage = report.suspicious ? "ANOMALY" : "OBSERVATION";
    return report;
}

// ---------------------------------------------------------------------------
// 4. Zipf-KL Divergence — arXiv:1004.4358
// ---------------------------------------------------------------------------

double zipf_kl_divergence(const std::string& label) {
    static const std::array<double, 37> kPrior = build_zipf_prior();
    std::array<double, 37> counts{};
    size_t total = 0;
    for (char c : label) {
        const int idx = ldh_index(c);
        if (idx >= 0) {
            counts[static_cast<size_t>(idx)] += 1.0;
            ++total;
        }
    }
    if (total == 0) {
        return 0.0;
    }

    const double inv_total = 1.0 / static_cast<double>(total);
    double kl = 0.0;
    for (size_t i = 0; i < 37; ++i) {
        if (counts[i] > 0.0) {
            const double p = counts[i] * inv_total;
            const double q = kPrior[i];
            kl += p * std::log2(p / q);
        }
    }
    return (std::max)(0.0, kl);
}

// ---------------------------------------------------------------------------
// 5. Bounded-Memory Bloom Filter (k=4 double-hashed FNV-1a / splitmix64)
// ---------------------------------------------------------------------------

DomainBloomFilter::DomainBloomFilter(size_t num_bits)
    : num_bits_(next_power_of_two(num_bits)),
      mask_(num_bits_ - 1),
      set_bits_(0),
      words_(num_bits_ / 64, 0) {}

void DomainBloomFilter::add(const std::string& domain) {
    const std::string norm = to_lower_ascii(strip_trailing_dot(domain));
    const uint64_t h1 = fnv1a_64(norm.data(), norm.size());
    const uint64_t h2 = splitmix64(h1 ^ 0x9e3779b97f4a7c15ULL) | 1ULL;

    for (uint64_t i = 0; i < 4; ++i) {
        const size_t bit = static_cast<size_t>((h1 + i * h2) & mask_);
        const size_t word_idx = bit >> 6;
        const uint64_t bit_mask = uint64_t(1) << (bit & 63U);
        if ((words_[word_idx] & bit_mask) == 0) {
            words_[word_idx] |= bit_mask;
            ++set_bits_;
        }
    }
}

bool DomainBloomFilter::possibly_contains(const std::string& domain) const {
    const std::string norm = to_lower_ascii(strip_trailing_dot(domain));
    const uint64_t h1 = fnv1a_64(norm.data(), norm.size());
    const uint64_t h2 = splitmix64(h1 ^ 0x9e3779b97f4a7c15ULL) | 1ULL;

    for (uint64_t i = 0; i < 4; ++i) {
        const size_t bit = static_cast<size_t>((h1 + i * h2) & mask_);
        const size_t word_idx = bit >> 6;
        const uint64_t bit_mask = uint64_t(1) << (bit & 63U);
        if ((words_[word_idx] & bit_mask) == 0) {
            return false;
        }
    }
    return true;
}

size_t DomainBloomFilter::estimated_count() const {
    if (set_bits_ == 0) {
        return 0;
    }
    const double m = static_cast<double>(num_bits_);
    const double x = static_cast<double>(set_bits_);
    if (set_bits_ >= num_bits_) {
        return num_bits_ / 4;
    }
    const double est = -(m / 4.0) * std::log(1.0 - (x / m));
    return static_cast<size_t>(est + 0.5);
}

void DomainBloomFilter::clear() {
    std::fill(words_.begin(), words_.end(), uint64_t(0));
    set_bits_ = 0;
}

// ---------------------------------------------------------------------------
// 6. Streaming Tunneling & Exfiltration Window — arXiv:1709.08395, 2307.02614
// ---------------------------------------------------------------------------

TunnelWindow::TunnelWindow(size_t bloom_bits) : seen_(bloom_bits) {}

void TunnelWindow::observe(const TunnelQueryEvent& ev) {
    ++total_queries_;

    const std::string norm_qname = to_lower_ascii(strip_trailing_dot(ev.qname));
    const std::string first_lbl = first_dns_label(norm_qname);
    const int lbl_len = static_cast<int>(first_lbl.size());
    if (lbl_len > max_label_len_) {
        max_label_len_ = lbl_len;
    }

    if (is_non_ip_rr(ev.qtype)) {
        ++non_ip_rr_count_;
    }
    if (ev.rcode == 3) { // RFC 1035 NXDOMAIN
        ++nxdomain_count_;
    }

    if (!first_lbl.empty()) {
        sum_zipf_kl_ += zipf_kl_divergence(first_lbl);
        ++zipf_kl_count_;
    }

    if (!seen_.possibly_contains(norm_qname)) {
        seen_.add(norm_qname);
        ++unique_queries_;
        // ibHH (arXiv:2307.02614): accumulate marginal information bytes per unseen query.
        if (ev.payload_bytes > 0) {
            cumulative_info_bytes_ += static_cast<double>(ev.payload_bytes);
        } else if (!first_lbl.empty()) {
            const double h = label_shannon_entropy(first_lbl);
            cumulative_info_bytes_ += (static_cast<double>(first_lbl.size()) * h) / 8.0;
        }
    }

    if (!has_ts_) {
        has_ts_ = true;
        min_ts_ = ev.timestamp_sec;
        max_ts_ = ev.timestamp_sec;
    } else {
        min_ts_ = (std::min)(min_ts_, ev.timestamp_sec);
        max_ts_ = (std::max)(max_ts_, ev.timestamp_sec);
    }
}

TunnelWindowReport TunnelWindow::evaluate(bool passive_telemetry) const {
    TunnelWindowReport rep;
    rep.total_queries = total_queries_;
    rep.unique_queries = unique_queries_;
    rep.max_label_len = max_label_len_;
    rep.passive_telemetry = passive_telemetry;
    rep.window_sec = has_ts_ ? (std::max)(0.0, max_ts_ - min_ts_) : 0.0;

    if (total_queries_ > 0) {
        const double denom = static_cast<double>(total_queries_);
        rep.unique_q_ratio = static_cast<double>(unique_queries_) / denom;
        rep.non_ip_rr_ratio = static_cast<double>(non_ip_rr_count_) / denom;
        rep.nxdomain_ratio = static_cast<double>(nxdomain_count_) / denom;
    }
    if (zipf_kl_count_ > 0) {
        rep.mean_zipf_kl = sum_zipf_kl_ / static_cast<double>(zipf_kl_count_);
    }
    if (rep.window_sec > 0.0) {
        rep.info_bytes_per_sec = cumulative_info_bytes_ / rep.window_sec;
    }

    // Strict epistemic discipline: never claim tunneling/exfiltration anomaly
    // without passive stream telemetry and at least 10 observations.
    if (!passive_telemetry) {
        rep.stage = "INCONCLUSIVE";
        rep.tunnel_anomaly = false;
        rep.reason = "passive_telemetry=false: active/single-vantage queries cannot establish tunneling or exfiltration";
        return rep;
    }
    if (total_queries_ < 10) {
        rep.stage = "INCONCLUSIVE";
        rep.tunnel_anomaly = false;
        rep.reason = "insufficient_samples: need >= 10 passive queries for window evaluation";
        return rep;
    }

    std::vector<std::string> signals;
    const bool high_info_rate = (rep.window_sec > 0.0 && rep.info_bytes_per_sec >= 0.7);
    const bool high_unique = (rep.unique_q_ratio >= 0.80);
    const bool high_non_ip_rr = (rep.non_ip_rr_ratio >= 0.50);
    const bool high_nxdomain = (rep.nxdomain_ratio >= 0.40);
    // Short normal labels (<= 10 bytes, e.g. "google", "portal", "www") naturally
    // score high Zipf-KL; only count Zipf-KL when the max label is long enough to
    // represent encoded/random payload material (arXiv:1004.4358, arXiv:2307.02614).
    const bool high_zipf_kl = (rep.mean_zipf_kl >= 1.2 && rep.max_label_len >= 12);
    const bool long_label = (rep.max_label_len >= 40);

    if (high_info_rate) signals.push_back("ibhh_rate=" + format_double(rep.info_bytes_per_sec) + "B/s");
    if (high_unique) signals.push_back("unique_q_ratio=" + format_double(rep.unique_q_ratio));
    if (high_non_ip_rr) signals.push_back("non_ip_rr_ratio=" + format_double(rep.non_ip_rr_ratio));
    if (high_nxdomain) signals.push_back("nxdomain_ratio=" + format_double(rep.nxdomain_ratio));
    if (high_zipf_kl) signals.push_back("mean_zipf_kl=" + format_double(rep.mean_zipf_kl));
    if (long_label) signals.push_back("max_label_len=" + std::to_string(rep.max_label_len));

    // Correlate multiple independent signals to suppress single-metric false positives
    // on benign browsing windows (SANS §2.2, arXiv:1709.08395, arXiv:2307.02614).
    const bool triggered = (signals.size() >= 3) ||
                           (long_label && (high_info_rate || high_zipf_kl || high_unique)) ||
                           ((high_non_ip_rr || high_nxdomain) && (high_info_rate || high_unique));
    if (triggered) {
        rep.tunnel_anomaly = true;
        rep.stage = "ANOMALY";
        std::string joined;
        for (size_t i = 0; i < signals.size(); ++i) {
            if (i > 0) joined += ", ";
            joined += signals[i];
        }
        rep.reason = "passive window tunneling/exfiltration anomaly (" + joined +
                     "); endpoint/flow corroboration required before confirmation";
    } else {
        rep.tunnel_anomaly = false;
        rep.stage = "OBSERVATION";
        rep.reason = "passive window within normal multi-signal bounds";
    }
    return rep;
}

void TunnelWindow::reset() {
    seen_.clear();
    total_queries_ = 0;
    unique_queries_ = 0;
    non_ip_rr_count_ = 0;
    nxdomain_count_ = 0;
    cumulative_info_bytes_ = 0.0;
    sum_zipf_kl_ = 0.0;
    zipf_kl_count_ = 0;
    max_label_len_ = 0;
    has_ts_ = false;
    min_ts_ = 0.0;
    max_ts_ = 0.0;
}

} // namespace core
} // namespace whitedns
