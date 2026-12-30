#include "whitedns/core/DnsOracle.h"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <limits>
#include <map>
#include <set>
#include <sstream>

namespace whitedns {
namespace core {

namespace {

std::string trim_copy(const std::string& s) {
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) {
        ++start;
    }
    size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) {
        --end;
    }
    return s.substr(start, end - start);
}

std::string lower_trim(const std::string& s) {
    std::string out = trim_copy(s);
    for (char& ch : out) {
        ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    }
    return out;
}

// Normalizes a DNS record string for canonical comparison across resolvers:
// lowercases, trims whitespace, and strips a single trailing dot if present.
std::string normalize_rr_value(const std::string& s) {
    std::string out = lower_trim(s);
    if (out.size() > 1 && out.back() == '.') {
        out.pop_back();
    }
    return out;
}

std::vector<std::string> normalize_rr_list(const std::vector<std::string>& list) {
    std::vector<std::string> out;
    out.reserve(list.size());
    for (const auto& item : list) {
        std::string norm = normalize_rr_value(item);
        if (!norm.empty()) {
            out.push_back(std::move(norm));
        }
    }
    std::sort(out.begin(), out.end());
    return out;
}

std::string build_cluster_signature(uint16_t rcode,
                                    bool ad,
                                    bool aa,
                                    bool tc,
                                    const std::vector<std::string>& norm_answers,
                                    const std::vector<std::string>& norm_soas) {
    std::ostringstream os;
    os << "rcode=" << rcode
       << "|ad=" << (ad ? 1 : 0)
       << "|aa=" << (aa ? 1 : 0)
       << "|tc=" << (tc ? 1 : 0)
       << "|ans=[";
    for (size_t i = 0; i < norm_answers.size(); ++i) {
        if (i > 0) os << ',';
        os << norm_answers[i];
    }
    os << "]|soa=[";
    for (size_t i = 0; i < norm_soas.size(); ++i) {
        if (i > 0) os << ',';
        os << norm_soas[i];
    }
    os << ']';
    return os.str();
}

void push_unique_flag(std::vector<std::string>& flags, const std::string& flag) {
    if (std::find(flags.begin(), flags.end(), flag) == flags.end()) {
        flags.push_back(flag);
    }
}

// Normalizes a DNS owner/zone name to lowercase without trailing dots.
// Returns ok=false on empty input or consecutive dots ("..").
// The root zone "." normalizes to "" with ok=true, is_root=true.
bool normalize_dns_name(const std::string& raw,
                        std::string& out,
                        bool& is_root) {
    out = lower_trim(raw);
    is_root = false;
    if (out.empty()) {
        return false;
    }
    if (out == ".") {
        out.clear();
        is_root = true;
        return true;
    }
    while (!out.empty() && out.back() == '.') {
        out.pop_back();
    }
    if (out.empty() || out.front() == '.') {
        return false;
    }
    for (size_t i = 1; i < out.size(); ++i) {
        if (out[i] == '.' && out[i - 1] == '.') {
            return false;
        }
    }
    return true;
}

// Exact label-boundary bailiwick test: name == apex OR name ends with "." + apex.
// Empty normalized apex represents the DNS root zone ".".
bool is_within_bailiwick(const std::string& norm_name,
                         const std::string& norm_apex,
                         bool apex_is_root) {
    if (apex_is_root) {
        return true;
    }
    if (norm_name == norm_apex) {
        return true;
    }
    if (norm_name.size() <= norm_apex.size() + 1) {
        return false;
    }
    const size_t dot_pos = norm_name.size() - norm_apex.size() - 1;
    if (norm_name[dot_pos] != '.') {
        return false;
    }
    return norm_name.compare(dot_pos + 1, norm_apex.size(), norm_apex) == 0;
}

// Checks whether a wildcard owner "*.suffix" covers qname at the same or deeper
// subdomain level under suffix (RFC 4592 simplified bailiwick check).
bool wildcard_covers_qname(const std::string& norm_owner,
                           const std::string& norm_qname) {
    if (norm_owner == "*") {
        return !norm_qname.empty();
    }
    if (norm_owner.size() < 3 || norm_owner[0] != '*' || norm_owner[1] != '.') {
        return false;
    }
    const std::string suffix = norm_owner.substr(2);
    if (norm_qname.size() <= suffix.size() + 1) {
        return false;
    }
    const size_t dot_pos = norm_qname.size() - suffix.size() - 1;
    if (norm_qname[dot_pos] != '.') {
        return false;
    }
    return norm_qname.compare(dot_pos + 1, suffix.size(), suffix) == 0;
}

double clamp01(double v) {
    if (v < 0.0) return 0.0;
    if (v > 1.0) return 1.0;
    return v;
}

} // namespace

// ---------------------------------------------------------------------------
// 1. Differential Resolver Oracle
// ---------------------------------------------------------------------------
DifferentialOracleReport evaluate_differential(
    const std::vector<ResolverResponse>& responses) {
    DifferentialOracleReport report;
    const size_t k = responses.size();
    report.total_resolvers = k;
    if (k == 0) {
        return report;
    }

    struct NormalizedView {
        std::string resolver;
        uint16_t rcode = 0;
        bool ad = false;
        bool aa = false;
        bool tc = false;
        std::vector<std::string> answers;
        std::vector<std::string> soas;
        std::string sig;
    };

    std::vector<NormalizedView> views;
    views.reserve(k);
    std::map<std::string, size_t> cluster_index;

    for (const auto& r : responses) {
        NormalizedView v;
        v.resolver = r.resolver;
        v.rcode = r.rcode;
        v.ad = r.ad;
        v.aa = r.aa;
        v.tc = r.tc;
        v.answers = normalize_rr_list(r.answers);
        v.soas = normalize_rr_list(r.authority_soas);
        v.sig = build_cluster_signature(v.rcode, v.ad, v.aa, v.tc, v.answers, v.soas);

        auto it = cluster_index.find(v.sig);
        if (it == cluster_index.end()) {
            DifferentialCluster cluster;
            cluster.signature = v.sig;
            cluster.rcode = v.rcode;
            cluster.ad = v.ad;
            cluster.aa = v.aa;
            cluster.tc = v.tc;
            cluster.normalized_answers = v.answers;
            cluster.normalized_authority_soas = v.soas;
            cluster.resolvers.push_back(v.resolver);
            cluster_index[v.sig] = report.clusters.size();
            report.clusters.push_back(std::move(cluster));
        } else {
            report.clusters[it->second].resolvers.push_back(v.resolver);
        }

        views.push_back(std::move(v));
    }

    // Sort clusters by descending member count, then signature for determinism.
    std::sort(report.clusters.begin(), report.clusters.end(),
              [](const DifferentialCluster& a, const DifferentialCluster& b) {
                  if (a.resolvers.size() != b.resolvers.size()) {
                      return a.resolvers.size() > b.resolvers.size();
                  }
                  return a.signature < b.signature;
              });

    report.distinct_classes = report.clusters.size();
    report.all_agree = (report.distinct_classes == 1);

    // Pairwise disagreement count across all unordered pairs (i, j), i < j.
    report.total_pairs = (k * (k - 1)) / 2;
    size_t disagreeing = 0;
    for (size_t i = 0; i < k; ++i) {
        for (size_t j = i + 1; j < k; ++j) {
            if (views[i].sig != views[j].sig) {
                ++disagreeing;
                if (views[i].rcode != views[j].rcode) {
                    push_unique_flag(report.flags, "rcode_mismatch");
                }
                if (views[i].ad != views[j].ad) {
                    push_unique_flag(report.flags, "ad_mismatch");
                }
                if (views[i].aa != views[j].aa) {
                    push_unique_flag(report.flags, "aa_mismatch");
                }
                if (views[i].tc != views[j].tc) {
                    push_unique_flag(report.flags, "tc_mismatch");
                }
                if (views[i].answers != views[j].answers) {
                    push_unique_flag(report.flags, "answer_mismatch");
                }
                if (views[i].soas != views[j].soas) {
                    push_unique_flag(report.flags, "soa_mismatch");
                }
            }
        }
    }
    report.disagreeing_pairs = disagreeing;
    report.pairwise_disagreement_rate =
        (report.total_pairs > 0)
            ? static_cast<double>(disagreeing) / static_cast<double>(report.total_pairs)
            : 0.0;

    // ResolverFuzz-style semantic anomaly flags.
    bool saw_servfail = false;
    bool saw_ad_non_servfail = false;
    bool saw_nodata = false;
    bool saw_nxdomain = false;

    for (const auto& v : views) {
        if (v.rcode == kRcodeServFail) {
            saw_servfail = true;
            if (v.ad) {
                // Setting AD=1 on SERVFAIL is always contradictory.
                report.has_ad_vs_servfail = true;
                report.has_empty_answer_unexpected_ad = true;
            }
        } else if (v.ad) {
            saw_ad_non_servfail = true;
        }

        if (v.rcode == kRcodeNoError && v.answers.empty()) {
            saw_nodata = true;
            // Unexpected AD=1 on empty NOERROR when no authority SOA proof is
            // present, or when resolvers disagree about the record's existence.
            if (v.ad && (v.soas.empty() || !report.all_agree)) {
                report.has_empty_answer_unexpected_ad = true;
            }
        } else if (v.rcode == kRcodeNxDomain) {
            saw_nxdomain = true;
        } else if (v.rcode != kRcodeNoError && v.answers.empty() && v.ad) {
            // AD=1 on REFUSED/FORMERR/NOTIMP with empty answers.
            report.has_empty_answer_unexpected_ad = true;
        }
    }

    if (saw_servfail && saw_ad_non_servfail) {
        report.has_ad_vs_servfail = true;
    }
    if (saw_nodata && saw_nxdomain) {
        report.has_nodata_vs_nxdomain = true;
    }

    if (report.has_ad_vs_servfail) {
        push_unique_flag(report.flags, "ad_vs_servfail");
    }
    if (report.has_nodata_vs_nxdomain) {
        push_unique_flag(report.flags, "nodata_vs_nxdomain");
    }
    if (report.has_empty_answer_unexpected_ad) {
        push_unique_flag(report.flags, "empty_answer_unexpected_ad");
    }

    // Majority / single-vs-majority divergence detection (requires k >= 3 for
    // a strict majority cluster vs outlier(s)).
    if (k >= 3 && !report.clusters.empty()) {
        report.majority_count = report.clusters[0].resolvers.size();
        if (2 * report.majority_count > k) {
            report.has_majority = true;
            if (report.distinct_classes > 1) {
                for (size_t c = 1; c < report.clusters.size(); ++c) {
                    for (const auto& name : report.clusters[c].resolvers) {
                        report.divergent_resolvers.push_back(name);
                    }
                }
                if (k - report.majority_count == 1) {
                    report.has_single_vs_majority_divergence = true;
                    push_unique_flag(report.flags, "single_vs_majority");
                }
            }
        }
    } else if (!report.clusters.empty()) {
        report.majority_count = report.clusters[0].resolvers.size();
    }

    return report;
}

// ---------------------------------------------------------------------------
// 2. Effective Independent Vantage Count
// ---------------------------------------------------------------------------
EffectiveVantageReport effective_vantages(
    const std::vector<std::vector<double>>& correlation_matrix) {
    EffectiveVantageReport report;
    const size_t k = correlation_matrix.size();
    report.raw_vantages = k;

    if (k == 0) {
        report.k_eff = 0.0;
        report.variance_inflation_factor = 1.0;
        return report;
    }

    // Validate squareness, finiteness, bounds, diagonal ~= 1, and symmetry.
    constexpr double kTol = 1e-6;
    for (size_t i = 0; i < k; ++i) {
        if (correlation_matrix[i].size() != k) {
            report.matrix_valid = false;
            report.error = "correlation matrix must be square";
            return report;
        }
        for (size_t j = 0; j < k; ++j) {
            const double val = correlation_matrix[i][j];
            if (!std::isfinite(val)) {
                report.matrix_valid = false;
                report.error = "correlation matrix contains non-finite value";
                return report;
            }
            if (val < -1.0 - kTol || val > 1.0 + kTol) {
                report.matrix_valid = false;
                report.error = "correlation entries must be within [-1, 1]";
                return report;
            }
            if (i == j && std::abs(val - 1.0) > kTol) {
                report.matrix_valid = false;
                report.error = "correlation matrix diagonal entries must equal 1";
                return report;
            }
        }
    }

    for (size_t i = 0; i < k; ++i) {
        for (size_t j = i + 1; j < k; ++j) {
            if (std::abs(correlation_matrix[i][j] - correlation_matrix[j][i]) > kTol) {
                report.matrix_valid = false;
                report.error = "correlation matrix must be symmetric";
                return report;
            }
        }
    }

    double total_sum = 0.0;
    double off_diag_sum = 0.0;
    for (size_t i = 0; i < k; ++i) {
        for (size_t j = 0; j < k; ++j) {
            total_sum += correlation_matrix[i][j];
            if (i != j) {
                off_diag_sum += correlation_matrix[i][j];
            }
        }
    }

    report.corr_sum = total_sum;
    const double dk = static_cast<double>(k);
    report.mean_off_diag_corr = (k > 1) ? (off_diag_sum / (dk * (dk - 1.0))) : 0.0;
    report.variance_inflation_factor = total_sum / dk;

    if (total_sum <= 1e-12) {
        report.matrix_valid = false;
        report.k_eff = 0.0;
        report.error = "sum of correlation matrix entries must be strictly positive";
        return report;
    }

    // Exact formula: k_eff = k^2 / sum_{i,j} rho_{ij}
    report.k_eff = (dk * dk) / total_sum;
    return report;
}

double multi_vantage_disagreement_prob(const std::vector<double>& divergence_probs) {
    if (divergence_probs.empty()) {
        return 0.0;
    }
    double prod_agree = 1.0;
    for (double p : divergence_probs) {
        if (!std::isfinite(p)) {
            continue;
        }
        prod_agree *= (1.0 - clamp01(p));
    }
    return clamp01(1.0 - prod_agree);
}

double multi_vantage_disagreement_prob(size_t k, double p) {
    if (k == 0 || !std::isfinite(p)) {
        return 0.0;
    }
    const double cp = clamp01(p);
    return clamp01(1.0 - std::pow(1.0 - cp, static_cast<double>(k)));
}

double binomial_tail_prob(size_t k, size_t m, double p) {
    if (m == 0) {
        return 1.0;
    }
    if (m > k || !std::isfinite(p)) {
        return 0.0;
    }
    const double cp = clamp01(p);
    if (cp == 0.0) return 0.0;
    if (cp == 1.0) return 1.0;

    // Iterative PMF in log space avoids factorial overflow for larger k.
    const double log_p = std::log(cp);
    const double log_q = std::log(1.0 - cp);
    double log_comb = 0.0; // log C(k, j)
    double sum = 0.0;
    for (size_t j = 0; j <= k; ++j) {
        if (j > 0) {
            log_comb += std::log(static_cast<double>(k - j + 1))
                      - std::log(static_cast<double>(j));
        }
        if (j >= m) {
            const double log_term = log_comb
                + static_cast<double>(j) * log_p
                + static_cast<double>(k - j) * log_q;
            sum += std::exp(log_term);
        }
    }
    return clamp01(sum);
}

// ---------------------------------------------------------------------------
// 3. Cross-Zone Bailiwick & AD=1 Wildcard Guard
// ---------------------------------------------------------------------------
BailiwickSafetyReport check_bailiwick_safety(const std::string& qname,
                                             const std::string& owner_name,
                                             bool ad_flag,
                                             const std::string& zone_apex) {
    BailiwickSafetyReport report;
    report.ad_flag = ad_flag;

    bool qname_is_root = false;
    bool owner_is_root = false;
    bool apex_is_root = false;

    const bool qname_ok = normalize_dns_name(qname, report.normalized_qname, qname_is_root);
    const bool owner_ok = normalize_dns_name(owner_name, report.normalized_owner, owner_is_root);
    const bool apex_ok = normalize_dns_name(zone_apex, report.normalized_zone_apex, apex_is_root);

    if (!qname_ok || !owner_ok || !apex_ok) {
        report.safe = false;
        report.out_of_bailiwick = true;
        if (ad_flag) {
            report.suspicious_ad_wildcard = true;
        }
        report.findings.push_back("malformed_or_empty_name");
        return report;
    }

    report.owner_is_wildcard =
        (report.normalized_owner == "*" ||
         (report.normalized_owner.size() >= 2 &&
          report.normalized_owner[0] == '*' &&
          report.normalized_owner[1] == '.'));

    report.qname_in_bailiwick =
        is_within_bailiwick(report.normalized_qname, report.normalized_zone_apex, apex_is_root);
    report.owner_in_bailiwick =
        is_within_bailiwick(report.normalized_owner, report.normalized_zone_apex, apex_is_root);

    if (report.owner_is_wildcard) {
        report.wildcard_matches_qname =
            wildcard_covers_qname(report.normalized_owner, report.normalized_qname);
    }

    if (!report.owner_in_bailiwick) {
        report.out_of_bailiwick = true;
        report.findings.push_back("owner_out_of_bailiwick");
    }
    if (!report.qname_in_bailiwick) {
        report.out_of_bailiwick = true;
        report.findings.push_back("qname_out_of_bailiwick");
    }

    if (report.owner_is_wildcard && !report.wildcard_matches_qname) {
        report.findings.push_back("wildcard_qname_mismatch");
    }

    if (ad_flag && (!report.owner_in_bailiwick || !report.qname_in_bailiwick)) {
        report.suspicious_ad_wildcard = true;
        report.findings.push_back("ad_cross_zone_pollution");
    } else if (ad_flag && report.owner_is_wildcard && !report.wildcard_matches_qname) {
        report.suspicious_ad_wildcard = true;
        report.findings.push_back("ad_suspicious_wildcard_synthesis");
    }

    report.safe = report.owner_in_bailiwick &&
                  report.qname_in_bailiwick &&
                  !report.suspicious_ad_wildcard &&
                  !(report.owner_is_wildcard && !report.wildcard_matches_qname);

    return report;
}

// ---------------------------------------------------------------------------
// 4. KeyTrap-Style DNSSEC Verification Cost Estimator
// ---------------------------------------------------------------------------
DnssecVerifyCostReport estimate_dnssec_verify_cost(uint64_t num_dnskeys,
                                                   uint64_t num_rrsigs,
                                                   uint64_t num_nsec_hashes,
                                                   uint64_t max_budget) {
    DnssecVerifyCostReport report;
    report.num_dnskeys = num_dnskeys;
    report.num_rrsigs = num_rrsigs;
    report.num_nsec_hashes = num_nsec_hashes;
    report.max_budget = max_budget;

    constexpr uint64_t kMaxU64 = std::numeric_limits<uint64_t>::max();

    // Overflow-safe multiplication: sig_verify_ops = num_dnskeys * num_rrsigs.
    if (num_dnskeys > 0 && num_rrsigs > kMaxU64 / num_dnskeys) {
        report.overflow = true;
        report.sig_verify_ops = kMaxU64;
    } else {
        report.sig_verify_ops = num_dnskeys * num_rrsigs;
    }

    // Overflow-safe addition: worst_case_ops = sig_verify_ops + num_nsec_hashes.
    if (report.overflow || num_nsec_hashes > kMaxU64 - report.sig_verify_ops) {
        report.overflow = true;
        report.worst_case_ops = kMaxU64;
    } else {
        report.worst_case_ops = report.sig_verify_ops + num_nsec_hashes;
    }

    if (max_budget == 0) {
        report.budget_ratio = (report.worst_case_ops == 0 && !report.overflow)
                                  ? 0.0
                                  : std::numeric_limits<double>::infinity();
    } else {
        report.budget_ratio =
            static_cast<double>(report.worst_case_ops) / static_cast<double>(max_budget);
    }

    report.exceeds_budget = report.overflow || (report.worst_case_ops > max_budget);
    report.cpu_exhaustion_risk = report.exceeds_budget;

    if (report.overflow || report.budget_ratio > 10.0) {
        report.severity = "critical";
    } else if (report.exceeds_budget) {
        report.severity = "high";
    } else if (report.budget_ratio > 0.5) {
        report.severity = "moderate";
    } else {
        report.severity = "low";
    }

    std::ostringstream os;
    os << "ops=(" << num_dnskeys << "*" << num_rrsigs << ")+" << num_nsec_hashes;
    if (report.overflow) {
        os << "=OVERFLOW";
    } else {
        os << "=" << report.worst_case_ops;
    }
    os << ", budget=" << max_budget << ", risk=" << report.severity;
    report.detail = os.str();

    return report;
}

// ---------------------------------------------------------------------------
// 5. EDNS0 Fragmentation Grader
// ---------------------------------------------------------------------------
EdnsFragmentationReport grade_edns_udp_size(uint32_t udp_payload_bytes,
                                            bool tc_flag,
                                            uint32_t edns_buf_size) {
    EdnsFragmentationReport report;
    report.udp_payload_bytes = udp_payload_bytes;
    report.edns_buf_size = edns_buf_size;
    report.tc_flag = tc_flag;

    const uint32_t effective_buf =
        (edns_buf_size > 0) ? std::max(kClassicDnsUdpPayloadBytes, edns_buf_size)
                            : kClassicDnsUdpPayloadBytes;

    report.ipv6_fragment_risk = (udp_payload_bytes > kSafeEdnsUdpPayloadBytes);
    report.ipv4_fragment_risk = (udp_payload_bytes > kIpv4FragmentDangerBytes);
    report.edns_advertised_oversized = (edns_buf_size > kSafeEdnsUdpPayloadBytes);
    report.fragmentation_risk =
        report.ipv6_fragment_risk || report.edns_advertised_oversized;

    report.payload_exceeds_edns_buf = (udp_payload_bytes > effective_buf);
    report.requires_tcp_retry = tc_flag || report.payload_exceeds_edns_buf;
    report.truncated_safe_fallback = tc_flag && !report.ipv6_fragment_risk;

    if (report.ipv4_fragment_risk) {
        report.grade = "severe_fragmentation";
        report.detail = "UDP payload exceeds 1472B Ethernet IPv4/IPv6 unfragmented MTU; off-path poisoning risk";
    } else if (report.ipv6_fragment_risk) {
        report.grade = "fragmentation_risk";
        report.detail = "UDP payload exceeds 1232B safe EDNS0 MTU; IPv6 fragmentation and poisoning risk";
    } else if (report.edns_advertised_oversized) {
        report.grade = "elevated";
        report.detail = "Current payload <=1232B, but advertised EDNS0 buffer exceeds 1232B";
    } else if (report.truncated_safe_fallback) {
        report.grade = "safe";
        report.detail = "TC=1 set within <=1232B MTU; safe TCP retry expected";
    } else {
        report.grade = "safe";
        report.detail = "UDP payload and EDNS0 buffer within 1232B safe MTU";
    }

    return report;
}

} // namespace core
} // namespace whitedns
