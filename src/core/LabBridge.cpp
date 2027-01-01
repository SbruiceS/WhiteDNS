#include "whitedns/core/LabBridge.h"

#include "whitedns/DnsClient.h"
#include "whitedns/core/BanditProbe.h"
#include "whitedns/core/BayesDefense.h"
#include "whitedns/core/ChangeDetect.h"
#include "whitedns/core/ChaosGate.h"
#include "whitedns/core/DnsMath.h"
#include "whitedns/core/DnsOracle.h"
#include "whitedns/core/FabricMath.h"
#include "whitedns/core/NetCalculus.h"
#include "whitedns/core/PolicyVerify.h"
#include "whitedns/core/ResolverEngine.h"
#include "whitedns/core/RouteGuard.h"
#include "whitedns/core/SketchPack.h"
#include "whitedns/core/SpectralGraph.h"
#include "whitedns/core/StabilityCtrl.h"
#include "whitedns/core/TemporalTda.h"
#include "whitedns/core/TransportMetrics.h"
#include "whitedns/core/TwinChecks.h"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <vector>

namespace whitedns::core {

namespace {

std::string json_esc(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    std::ostringstream oss;
                    oss << "\\u" << std::hex << std::setw(4) << std::setfill('0') << static_cast<int>(c);
                    out += oss.str();
                } else {
                    out += static_cast<char>(c);
                }
        }
    }
    return out;
}

constexpr uint64_t kMaxLabFileBytes = 16ULL * 1024ULL * 1024ULL; // 16 MiB
constexpr int kMaxSplitDepth = 64;
constexpr size_t kMaxSplitIterations = 10000u;

std::string read_file_all(const std::string& path, bool* ok) {
    std::error_code ec;
    const uint64_t fsz = std::filesystem::file_size(path, ec);
    if (!ec && fsz > kMaxLabFileBytes) {
        if (ok) *ok = false;
        return {};
    }
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        if (ok) *ok = false;
        return {};
    }
    std::string buf;
    buf.reserve((!ec && fsz < 1024u * 1024u) ? static_cast<size_t>(fsz) : 4096u);
    char chunk[8192];
    while (in.read(chunk, sizeof(chunk)) || in.gcount() > 0) {
        const size_t got = static_cast<size_t>(in.gcount());
        if (buf.size() + got > kMaxLabFileBytes) {
            if (ok) *ok = false;
            return {};
        }
        buf.append(chunk, got);
    }
    if (ok) *ok = true;
    return buf;
}

std::string extract_string_field(const std::string& obj, const std::string& key) {
    std::string pat = "\"" + key + "\"";
    auto p = obj.find(pat);
    if (p == std::string::npos) return {};
    p = obj.find(':', p + pat.size());
    if (p == std::string::npos) return {};
    ++p;
    while (p < obj.size() && (obj[p] == ' ' || obj[p] == '\t' || obj[p] == '\n' || obj[p] == '\r')) ++p;
    if (p >= obj.size() || obj[p] != '"') return {};
    ++p;
    std::string out;
    while (p < obj.size()) {
        char c = obj[p++];
        if (c == '"') return out;
        if (c == '\\') {
            if (p >= obj.size()) return {};
            char esc = obj[p++];
            switch (esc) {
                case '"':  out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case '/':  out.push_back('/'); break;
                case 'b':  out.push_back('\b'); break;
                case 'f':  out.push_back('\f'); break;
                case 'n':  out.push_back('\n'); break;
                case 'r':  out.push_back('\r'); break;
                case 't':  out.push_back('\t'); break;
                default:   out.push_back(esc); break;
            }
        } else {
            out.push_back(c);
        }
    }
    return {};
}

bool extract_int_field(const std::string& obj, const std::string& key, int64_t& out) {
    std::string pat = "\"" + key + "\"";
    auto p = obj.find(pat);
    if (p == std::string::npos) return false;
    p = obj.find(':', p + pat.size());
    if (p == std::string::npos) return false;
    ++p;
    while (p < obj.size() && (obj[p] == ' ' || obj[p] == '\t' || obj[p] == '\n' || obj[p] == '\r')) ++p;
    bool neg = false;
    if (p < obj.size() && obj[p] == '-') {
        neg = true;
        ++p;
    }
    size_t start = p;
    while (p < obj.size() && obj[p] >= '0' && obj[p] <= '9') ++p;
    if (p == start) return false;
    try {
        out = std::stoll(obj.substr(start, p - start));
        if (neg) out = -out;
        return true;
    } catch (...) {
        return false;
    }
}

std::vector<std::string> split_json_objects_bounded(const std::string& text,
                                                     int rec_depth,
                                                     size_t& obj_budget) {
    if (rec_depth > kMaxSplitDepth || obj_budget == 0) return {};
    // Unwrap {"rules": [ ... ]} wrapper BEFORE scanning brace depth, otherwise
    // the outer object itself contains "src_cidr" and would be treated as 1 rule.
    auto rp = text.find("\"rules\"");
    if (rp != std::string::npos) {
        auto lb = text.find('[', rp);
        if (lb != std::string::npos) {
            return split_json_objects_bounded(text.substr(lb), rec_depth + 1, obj_budget);
        }
    }

    std::vector<std::string> objs;
    int depth = 0;
    size_t start = 0;
    bool in_str = false;
    bool esc = false;
    size_t iters = 0;
    const size_t max_chars = text.size();
    for (size_t i = 0; i < max_chars; ++i) {
        if (++iters > kMaxLabFileBytes || obj_budget == 0) break;
        char c = text[i];
        if (in_str) {
            if (esc) esc = false;
            else if (c == '\\') esc = true;
            else if (c == '"') in_str = false;
            continue;
        }
        if (c == '"') { in_str = true; continue; }
        if (c == '{') {
            if (depth == 0) start = i;
            ++depth;
            if (depth > kMaxSplitDepth) return objs;
        } else if (c == '}') {
            if (depth <= 0) continue;
            --depth;
            if (depth == 0) {
                --obj_budget;
                std::string candidate = text.substr(start, i - start + 1);
                if (candidate.find("\"src_cidr\"") != std::string::npos) {
                    objs.push_back(std::move(candidate));
                }
            }
        }
    }
    return objs;
}

std::vector<std::string> split_json_objects(const std::string& text) {
    size_t budget = kMaxSplitIterations;
    return split_json_objects_bounded(text, 0, budget);
}

std::vector<double> extract_double_array(const std::string& text, const std::string& key) {
    std::vector<double> out;
    std::string pat = "\"" + key + "\"";
    auto p = text.find(pat);
    if (p == std::string::npos) return out;
    auto lb = text.find('[', p + pat.size());
    if (lb == std::string::npos) return out;
    auto rb = text.find(']', lb + 1);
    if (rb == std::string::npos) return out;
    std::string inner = text.substr(lb + 1, rb - lb - 1);
    std::stringstream ss(inner);
    std::string tok;
    while (std::getline(ss, tok, ',')) {
        try {
            size_t idx = 0;
            double v = std::stod(tok, &idx);
            if (std::isfinite(v)) out.push_back(v);
        } catch (...) {}
    }
    return out;
}

PolicyAction parse_action_enum(const std::string& s) {
    if (s == "accept" || s == "ALLOW" || s == "allow") return PolicyAction::Accept;
    if (s == "rate-limit" || s == "rate_limit" || s == "policer") return PolicyAction::RateLimit;
    return PolicyAction::Drop;
}

} // namespace

// ---------------------------------------------------------------------------
// 1. fabric-check — unified diagnostics across all 15 research modules
// ---------------------------------------------------------------------------
std::string run_fabric_check(bool as_json) {
    CountMinSketch cms(0.05, 0.01);
    CountSketch cs(0.10, 0.05);
    HyperLogLog hll(10);
    for (int i = 0; i < 400; ++i) {
        cms.update("anycast.whitedns.lab", 1, true);
        cs.update("anycast.whitedns.lab", 1);
        hll.add("client-" + std::to_string(i % 120));
    }
    auto sf = sflow_stats(4, 100.0, 400);

    // Policer & Network Calculus (SR Linux leaf1.cfg cp-dns 2000 pps / 400 burst)
    auto pol = analyze_policer(1400.0, 2000.0, 64, 400.0, 1.0);
    ArrivalCurve arr{1400.0, 400.0};
    ServiceCurve svc = concat_service_curves({{2000.0, 0.002}, {2500.0, 0.001}});
    auto ncb = compute_nc_bounds(arr, svc);
    auto ec = erlang_c_wait_prob(1400.0, 600.0, 3);
    auto eb = effective_bandwidth(1400.0, 20000.0, 128.0, 1e-4);

    // ChangeDetect + SPRT
    SprtDetector sprt(0.01, 0.05);
    for (int i = 0; i < 6; ++i) sprt.update_bernoulli(false, 0.05, 0.50);
    PageHinkley ph(0.05, 5.0);
    ShiryaevRoberts sr(20.0);
    auto mc = MultiChannelCusum::srlinux_default();
    for (int i = 0; i < 10; ++i) {
        ph.update(10.0 + (i % 2) * 0.5);
        sr.update_gaussian(10.0, 10.0, 18.0, 3.0);
        mc.update({0.1, 0.2, 0.1, 0.05, 0.0});
    }

    // TransportMetrics + Wasserstein
    std::vector<double> rtt_base = {8.2, 8.5, 9.0, 9.1, 9.4, 9.8};
    std::vector<double> rtt_now = {8.4, 8.7, 9.2, 9.3, 9.6, 10.0};
    double w1 = wasserstein_1d(rtt_base, rtt_now);
    double w2 = TransportMetrics::wasserstein_2_1d(rtt_base, rtt_now);
    auto regime = TransportMetrics::anoshift_regime(w1, 1.0, 5.0);
    double zkl = TransportMetrics::zipf_kl_divergence("accure.ai");

    // SpectralGraph (3-node SR Linux spine1-leaf1-leaf2 triangle + Hodge L1)
    auto lap = build_laplacian(3, {{0, 1, 1.0}, {0, 2, 1.0}, {1, 2, 1.0}}, false);
    auto eig = jacobi_eigen_symmetric(lap, 3);
    auto l1 = build_hodge_l1(3, {{0, 1}, {1, 2}, {0, 2}}, {{0, 1, 2}});
    double cyc_e = hodge_cycle_energy(l1, {1.0, 1.0, -1.0});

    // StabilityCtrl + Hysteresis
    HysteresisController hyst(0.8, 0.3, 30.0, 60.0);
    auto hd = hyst.step(0.25, 10.0);
    AverageDwellTimeGuard adt(2.0, 10.0);
    ControlBarrierFilter cbf(2000.0, 0.5, 0.0, 2000.0);
    auto cbf_d = cbf.filter(1800.0, 1950.0);

    // BanditProbe + UCB1
    UcbProbeScheduler ucb(3);
    ucb.record_reward(0, 0.8);
    ucb.record_reward(1, 0.4);
    ucb.record_reward(2, 0.2);
    ThompsonBernoulli ts(3, 42);
    ts.update(0, true);
    KlUcbScheduler klucb(3);
    klucb.update(0, 0.8);

    // BayesDefense (hard 3/3 epistemic gate enforced)
    double post = bayes_log_odds_update(0.05, {2.0, 1.5});
    DefenseCostMatrix costs;
    auto act_unguarded = choose_defense_action(0.99, costs, false);

    // TemporalTda
    auto pers = compute_graph_persistence(3, {{0, 1, 1.0}, {1, 2, 2.0}, {0, 2, 3.0}});
    double pent = persistence_entropy(pers.h0_bars);

    // TwinChecks + ECMP
    auto backend = advise_emulation_backend(8, 1000.0, 4);
    auto ecmp = analyze_ecmp_convergence({500.0, 500.0}, 8.5, 9.0, 1.5, 0.5, 10.0);

    if (as_json) {
        std::ostringstream o;
        o << std::fixed << std::setprecision(4);
        o << "{\n"
          << "  \"schema\": \"whitedns.fabric_check.v1\",\n"
          << "  \"profile\": \"srlinux-leaf1-cp-dns\",\n"
          << "  \"modules_active\": 15,\n"
          << "  \"sketch\": {\"cms_est\": " << cms.estimate("anycast.whitedns.lab")
          << ", \"cs_est\": " << cs.estimate("anycast.whitedns.lab")
          << ", \"hll_clients\": " << static_cast<int>(std::round(hll.estimate()))
          << ", \"sflow_est_pkts\": " << sf.estimated_packets
          << ", \"sflow_rse\": " << sf.rse << "},\n"
          << "  \"policer\": {\"rho\": " << pol.rho
          << ", \"drop_prob\": " << pol.drop_prob
          << ", \"recommended_pps\": " << pol.recommended_pps
          << ", \"nc_delay_ms\": " << (ncb.delay_bound_sec * 1000.0)
          << ", \"nc_backlog_pkts\": " << ncb.backlog_bound
          << ", \"erlang_c_wait_prob\": " << ec.wait_prob
          << ", \"effective_bw_pps\": " << eb.effective_rate << "},\n"
          << "  \"drift\": {\"sprt_llr\": " << sprt.llr()
          << ", \"w1_ms\": " << w1
          << ", \"w2_ms\": " << w2
          << ", \"anoshift\": \"" << TransportMetrics::anoshift_regime_name(regime) << "\""
          << ", \"zipf_kl\": " << zkl
          << ", \"ph_alarm\": " << (ph.alarm() ? "true" : "false")
          << ", \"sr_alarm\": " << (sr.alarm() ? "true" : "false") << "},\n"
          << "  \"spectral_tda\": {\"lambda1\": " << (eig.eigenvalues.size() > 1 ? eig.eigenvalues[1] : 0.0)
          << ", \"hodge_cycle_energy\": " << cyc_e
          << ", \"h0_bars\": " << pers.h0_bars.size()
          << ", \"h1_bars\": " << pers.h1_bars.size()
          << ", \"h0_entropy\": " << pent << "},\n"
          << "  \"control\": {\"hysteresis_active\": " << (hd.active ? "true" : "false")
          << ", \"adt_can_switch\": " << (adt.can_switch(10.0) ? "true" : "false")
          << ", \"cbf_safe_rate\": " << cbf_d.u_safe
          << ", \"ecmp_entropy\": " << ecmp.normalized_entropy
          << ", \"ecmp_t95_sec\": " << ecmp.t95_sec
          << ", \"ucb_next_arm\": " << ucb.select_arm()
          << ", \"bayes_posterior\": " << post
          << ", \"block_guard_triggered\": " << (act_unguarded.block_guard_triggered ? "true" : "false")
          << ", \"unconfirmed_action\": \"" << defense_action_name(act_unguarded.action) << "\"},\n"
          << "  \"emulation\": {\"recommended_backend\": \"" << json_esc(backend.recommended_backend)
          << "\", \"tdf\": " << backend.time_dilation_factor << "}\n"
          << "}\n";
        return o.str();
    }

    std::ostringstream o;
    o << std::fixed << std::setprecision(4);
    o << "WhiteDNS fabric-check  profile=srlinux-leaf1-cp-dns (15 modules active)\n"
      << "  sketch      : cms_est=" << cms.estimate("anycast.whitedns.lab")
      << " cs_est=" << cs.estimate("anycast.whitedns.lab")
      << " hll=" << static_cast<int>(std::round(hll.estimate()))
      << " sflow_rse=" << sf.rse << "\n"
      << "  policer/nc  : rho=" << pol.rho << " drop_p=" << pol.drop_prob
      << " rec_pps=" << pol.recommended_pps
      << " nc_delay_ms=" << (ncb.delay_bound_sec * 1000.0)
      << " erlang_c=" << ec.wait_prob
      << " eff_bw=" << eb.effective_rate << "\n"
      << "  drift/sprt  : w1=" << w1 << "ms w2=" << w2
      << "ms regime=" << TransportMetrics::anoshift_regime_name(regime)
      << " zipf_kl=" << zkl << " sprt_llr=" << sprt.llr() << "\n"
      << "  spectral/tda: lambda1=" << (eig.eigenvalues.size() > 1 ? eig.eigenvalues[1] : 0.0)
      << " hodge_curl=" << cyc_e
      << " h0=" << pers.h0_bars.size() << " h1=" << pers.h1_bars.size()
      << " H_pers=" << pent << "\n"
      << "  control     : hyst=" << (hd.active ? "active" : "idle")
      << " adt_ok=" << (adt.can_switch(10.0) ? "yes" : "no")
      << " cbf_u=" << cbf_d.u_safe
      << " ecmp_H=" << ecmp.normalized_entropy
      << " t95=" << ecmp.t95_sec << "s"
      << " block_guard=" << (act_unguarded.block_guard_triggered ? "on" : "off")
      << " (" << defense_action_name(act_unguarded.action) << ")\n"
      << "  emulation   : backend=" << backend.recommended_backend
      << " tdf=" << backend.time_dilation_factor << "\n";
    return o.str();
}

// ---------------------------------------------------------------------------
// 2. route-check — RouteGuard + FabricMath BGP validation on SR Linux fabric
// ---------------------------------------------------------------------------
std::string run_route_check(const std::string& prefix_cidr, uint32_t origin_asn, bool as_json) {
    const std::string prefix = prefix_cidr.empty() ? "198.51.100.53/32" : prefix_cidr;
    const uint32_t origin = (origin_asn == 0) ? 65101U : origin_asn;

    std::vector<VrpRecord> vrps = {
        {"198.51.100.0/24", 32, 65101},
        {"198.51.100.0/24", 32, 65102},
    };
    auto rov = validate_rov(prefix, origin, vrps);

    std::vector<AnycastSet> allowed = {
        {"198.51.100.53/32", {65101, 65102}},
    };
    auto moas_clean = classify_moas(prefix, {65101, 65102}, allowed);
    auto moas_hijack = classify_moas(prefix, {65101, 65999}, allowed);

    AspaProviderMap aspa = {
        {65101, {65001}},
        {65102, {65002}},
        {65001, {65000}},
        {65002, {65000}},
        {65000, {}},
    };
    auto aspa_ok = verify_aspa_path({65000, 65001, 65101}, aspa);
    auto aspa_bad = verify_aspa_path({65000, 65001, 65999, 65002, 65102}, aspa);

    auto peerlock = check_peerlock({65001, 65999, 65101}, {65101}, {65001, 65002});
    auto hidden = detect_hidden_hijack({65101, 65102}, {65101, 65999}, "198.51.100.0/24", "198.51.100.53/32");
    auto gxr = evaluate_bgp_path({65001, 65000, origin}, {BgpRel::C2P, BgpRel::P2C}, {65101, 65102});

    const char* rov_str = (rov == RovStatus::Valid) ? "valid" : (rov == RovStatus::Invalid ? "invalid" : "not_found");
    const char* aspa_ok_str = (aspa_ok.status == AspaStatus::Valid) ? "valid" : (aspa_ok.status == AspaStatus::Invalid ? "invalid" : "unknown");
    const char* aspa_bad_str = (aspa_bad.status == AspaStatus::Valid) ? "valid" : (aspa_bad.status == AspaStatus::Invalid ? "invalid" : "unknown");

    if (as_json) {
        std::ostringstream o;
        o << "{\n"
          << "  \"schema\": \"whitedns.route_check.v1\",\n"
          << "  \"prefix\": \"" << json_esc(prefix) << "\",\n"
          << "  \"origin_asn\": " << origin << ",\n"
          << "  \"rov_status\": \"" << rov_str << "\",\n"
          << "  \"moas_anycast_suppressed\": " << (moas_clean.kind == MoasKind::AuthorizedAnycast ? "true" : "false") << ",\n"
          << "  \"moas_hijack_detected\": " << (moas_hijack.kind == MoasKind::SuspiciousMoas ? "true" : "false") << ",\n"
          << "  \"aspa_clean_path\": \"" << aspa_ok_str << "\",\n"
          << "  \"aspa_leak_path\": \"" << aspa_bad_str << "\",\n"
          << "  \"peerlock_leaked_as65999\": " << (peerlock.leaked ? "true" : "false") << ",\n"
          << "  \"hidden_subprefix_hijack\": " << (hidden.detected ? "true" : "false") << ",\n"
          << "  \"gao_rexford_valley_free\": " << (gxr.valley_free ? "true" : "false") << ",\n"
          << "  \"gao_rexford_risk\": " << gxr.risk_score << "\n"
          << "}\n";
        return o.str();
    }

    std::ostringstream o;
    o << "WhiteDNS route-check  prefix=" << prefix << " origin=AS" << origin << "\n"
      << "  RPKI/ROV (RFC 6811) : " << rov_str << "\n"
      << "  MOAS anycast guard  : clean_suppressed=" << (moas_clean.kind == MoasKind::AuthorizedAnycast ? "yes" : "no")
      << " rogue_as65999_flagged=" << (moas_hijack.kind == MoasKind::SuspiciousMoas ? "yes" : "no") << "\n"
      << "  ASPA valley-free    : clean=" << aspa_ok_str << " leak=" << aspa_bad_str << "\n"
      << "  Peerlock            : leaked_as65999=" << (peerlock.leaked ? "yes" : "no") << "\n"
      << "  NO_EXPORT hijack    : detected=" << (hidden.detected ? "yes" : "no") << "\n"
      << "  Gao-Rexford path    : valley_free=" << (gxr.valley_free ? "yes" : "no")
      << " risk=" << gxr.risk_score << "\n";
    return o.str();
}

// ---------------------------------------------------------------------------
// 3. oracle-check — live multi-resolver DnsOracle probe
// ---------------------------------------------------------------------------
std::string run_oracle_check(const std::string& domain,
                             const std::vector<std::string>& resolvers,
                             bool as_json) {
    std::vector<std::string> rs = resolvers.empty()
                                      ? std::vector<std::string>{"8.8.8.8", "1.1.1.1", "9.9.9.9"}
                                      : resolvers;
    ResolverEngine engine(std::chrono::milliseconds(2500));
    auto obs_list = engine.compare(domain, 1 /* A */, rs, true);

    std::vector<ResolverResponse> batch;
    batch.reserve(obs_list.size());
    uint32_t max_udp_bytes = 0;
    bool any_tc = false;
    size_t bailiwick_issues = 0;

    for (const auto& obs : obs_list) {
        ResolverResponse resp;
        resp.resolver = obs.resolver;
        resp.rcode = obs.ok ? obs.message.flags.rcode : kRcodeServFail;
        resp.ad = obs.ok && obs.message.flags.ad;
        resp.aa = obs.ok && obs.message.flags.aa;
        resp.tc = obs.ok && obs.message.flags.tc;
        any_tc = any_tc || resp.tc;
        uint32_t est_bytes = static_cast<uint32_t>(12 + domain.size() + 6);
        for (const auto& rec : obs.message.answers) {
            if (rec.type == DNS_TYPE_A || rec.type == DNS_TYPE_AAAA || rec.type == DNS_TYPE_CNAME) {
                resp.answers.push_back(rec.value);
                est_bytes += static_cast<uint32_t>(rec.value.size() + 16);
            }
        }
        for (const auto& rec : obs.message.authority) {
            if (rec.type == DNS_TYPE_SOA) {
                resp.authority_soas.push_back(rec.value);
                est_bytes += static_cast<uint32_t>(rec.value.size() + 16);
            }
        }
        max_udp_bytes = std::max(max_udp_bytes, est_bytes);
        auto bw = check_bailiwick_safety(domain, domain, resp.ad, domain);
        if (bw.suspicious_ad_wildcard || bw.out_of_bailiwick) {
            ++bailiwick_issues;
        }
        batch.push_back(std::move(resp));
    }

    auto diff = evaluate_differential(batch);
    auto edns = grade_edns_udp_size(max_udp_bytes, any_tc, kSafeEdnsUdpPayloadBytes);
    auto keytrap = estimate_dnssec_verify_cost(2, 2, 1, 64);

    std::vector<std::vector<double>> corr(batch.size(), std::vector<double>(batch.size(), 0.25));
    for (size_t i = 0; i < batch.size(); ++i) corr[i][i] = 1.0;
    auto eff = effective_vantages(corr);

    if (as_json) {
        std::ostringstream o;
        o << std::fixed << std::setprecision(4);
        o << "{\n"
          << "  \"schema\": \"whitedns.oracle_check.v1\",\n"
          << "  \"domain\": \"" << json_esc(domain) << "\",\n"
          << "  \"resolvers_queried\": " << batch.size() << ",\n"
          << "  \"effective_vantages_keff\": " << eff.k_eff << ",\n"
          << "  \"pairwise_disagreement\": " << diff.pairwise_disagreement_rate << ",\n"
          << "  \"all_agree\": " << (diff.all_agree ? "true" : "false") << ",\n"
          << "  \"single_vs_majority\": " << (diff.has_single_vs_majority_divergence ? "true" : "false") << ",\n"
          << "  \"ad_vs_servfail\": " << (diff.has_ad_vs_servfail ? "true" : "false") << ",\n"
          << "  \"nodata_vs_nxdomain\": " << (diff.has_nodata_vs_nxdomain ? "true" : "false") << ",\n"
          << "  \"empty_answer_unexpected_ad\": " << (diff.has_empty_answer_unexpected_ad ? "true" : "false") << ",\n"
          << "  \"bailiwick_issues\": " << bailiwick_issues << ",\n"
          << "  \"edns_max_udp_bytes\": " << max_udp_bytes << ",\n"
          << "  \"edns_grade\": \"" << json_esc(edns.grade) << "\",\n"
          << "  \"keytrap_baseline_ops\": " << keytrap.worst_case_ops << ",\n"
          << "  \"keytrap_risk\": \"" << json_esc(keytrap.severity) << "\"\n"
          << "}\n";
        return o.str();
    }

    std::ostringstream o;
    o << std::fixed << std::setprecision(4);
    o << "WhiteDNS oracle-check  domain=" << domain << " resolvers=" << batch.size() << "\n"
      << "  k_eff (rho=0.25)    : " << eff.k_eff << "\n"
      << "  disagreement rate   : " << diff.pairwise_disagreement_rate
      << "  all_agree=" << (diff.all_agree ? "yes" : "no")
      << "  single_vs_majority=" << (diff.has_single_vs_majority_divergence ? "yes" : "no") << "\n"
      << "  oracle anomalies    : ad_vs_servfail=" << (diff.has_ad_vs_servfail ? "yes" : "no")
      << " nodata_vs_nxdomain=" << (diff.has_nodata_vs_nxdomain ? "yes" : "no")
      << " empty_ad=" << (diff.has_empty_answer_unexpected_ad ? "yes" : "no") << "\n"
      << "  bailiwick issues    : " << bailiwick_issues << "\n"
      << "  EDNS0 UDP sizing    : est_bytes=" << max_udp_bytes
      << " grade=" << edns.grade << "\n"
      << "  KeyTrap baseline    : ops=" << keytrap.worst_case_ops
      << " severity=" << keytrap.severity << "\n";
    return o.str();
}

// ---------------------------------------------------------------------------
// 4. policy-check — PolicyVerify 5-tuple ACL verifier
// ---------------------------------------------------------------------------
std::string run_policy_check(const std::string& rules_json_path,
                             bool as_json,
                             bool* file_ok,
                             size_t* issue_count) {
    bool ok = false;
    std::string raw = read_file_all(rules_json_path, &ok);
    if (file_ok) *file_ok = ok;
    if (!ok) {
        if (issue_count) *issue_count = 0;
        return as_json ? "{\"error\":\"cannot_read_rules_file\"}\n"
                       : "Cannot read ACL rules file: " + rules_json_path + "\n";
    }

    auto objs = split_json_objects(raw);
    std::vector<FiveTupleRule> rules;
    rules.reserve(objs.size());
    for (const auto& obj : objs) {
        FiveTupleRule r;
        int64_t id = 0, slo = 0, shi = 65535, dlo = 0, dhi = 65535;
        extract_int_field(obj, "id", id);
        extract_int_field(obj, "src_port_lo", slo);
        extract_int_field(obj, "src_port_hi", shi);
        extract_int_field(obj, "dst_port_lo", dlo);
        extract_int_field(obj, "dst_port_hi", dhi);
        r.id = static_cast<uint32_t>(id);
        r.src_cidr = extract_string_field(obj, "src_cidr");
        r.dst_cidr = extract_string_field(obj, "dst_cidr");
        r.proto = extract_string_field(obj, "proto");
        if (r.proto.empty()) r.proto = "any";
        r.src_port_lo = static_cast<uint16_t>(std::clamp<int64_t>(slo, 0, 65535));
        r.src_port_hi = static_cast<uint16_t>(std::clamp<int64_t>(shi, 0, 65535));
        r.dst_port_lo = static_cast<uint16_t>(std::clamp<int64_t>(dlo, 0, 65535));
        r.dst_port_hi = static_cast<uint16_t>(std::clamp<int64_t>(dhi, 0, 65535));
        r.action = parse_action_enum(extract_string_field(obj, "action"));
        rules.push_back(std::move(r));
    }

    auto issues = verify_five_tuple_policy(rules);
    if (issue_count) *issue_count = issues.size();

    if (as_json) {
        std::ostringstream o;
        o << "{\n"
          << "  \"schema\": \"whitedns.policy_check.v1\",\n"
          << "  \"file\": \"" << json_esc(rules_json_path) << "\",\n"
          << "  \"rules_loaded\": " << rules.size() << ",\n"
          << "  \"issue_count\": " << issues.size() << ",\n"
          << "  \"issues\": [\n";
        for (size_t i = 0; i < issues.size(); ++i) {
            const auto& iss = issues[i];
            o << "    {\"earlier_id\": " << iss.earlier_id
              << ", \"later_id\": " << iss.later_id
              << ", \"kind\": \"" << json_esc(to_string(iss.kind))
              << "\", \"collective\": " << (iss.collective ? "true" : "false")
              << ", \"detail\": \"" << json_esc(iss.detail) << "\"}"
              << (i + 1 < issues.size() ? "," : "") << "\n";
        }
        o << "  ]\n}\n";
        return o.str();
    }

    std::ostringstream o;
    o << "WhiteDNS policy-check  file=" << rules_json_path
      << " rules=" << rules.size() << " issues=" << issues.size() << "\n";
    for (const auto& iss : issues) {
        o << "  - [" << to_string(iss.kind) << (iss.collective ? "/collective" : "")
          << "] earlier=" << iss.earlier_id << " later=" << iss.later_id
          << " : " << iss.detail << "\n";
    }
    return o.str();
}

// ---------------------------------------------------------------------------
// 5. twin-check — TwinChecks + FabricMath::digital_twin_fidelity
// ---------------------------------------------------------------------------
std::string run_twin_check(const std::string& live_json_path,
                           const std::string& lab_json_path,
                           bool as_json,
                           bool* file_ok) {
    bool ok1 = false, ok2 = false;
    std::string live_raw = read_file_all(live_json_path, &ok1);
    std::string lab_raw = read_file_all(lab_json_path, &ok2);
    if (file_ok) *file_ok = (ok1 && ok2);
    if (!ok1 || !ok2) {
        return as_json ? "{\"error\":\"cannot_read_twin_json\"}\n"
                       : "Cannot read live/lab RTT JSON files.\n";
    }

    auto live_rtt = extract_double_array(live_raw, "rtts_ms");
    auto lab_rtt = extract_double_array(lab_raw, "rtts_ms");
    auto live_qt = extract_double_array(live_raw, "qtype_dist");
    auto lab_qt = extract_double_array(lab_raw, "qtype_dist");
    if (live_qt.empty()) live_qt = {1.0};
    if (lab_qt.empty()) lab_qt = {1.0};

    int64_t node_count_i = 8, link_mbps_i = 1000, host_vcpus_i = 4;
    if (!extract_int_field(lab_raw, "node_count", node_count_i)) {
        extract_int_field(live_raw, "node_count", node_count_i);
    }
    if (!extract_int_field(lab_raw, "target_link_mbps", link_mbps_i)) {
        extract_int_field(live_raw, "target_link_mbps", link_mbps_i);
    }
    if (!extract_int_field(lab_raw, "host_vcpus", host_vcpus_i)) {
        extract_int_field(live_raw, "host_vcpus", host_vcpus_i);
    }
    const size_t node_count = static_cast<size_t>(std::max<int64_t>(1, node_count_i));
    const double link_mbps = static_cast<double>(std::max<int64_t>(1, link_mbps_i));
    const size_t host_vcpus = static_cast<size_t>(std::max<int64_t>(1, host_vcpus_i));

    auto gate = evaluate_twin_gate(live_rtt, lab_rtt, 0.25, 10.0);
    auto fid = digital_twin_fidelity(live_rtt, lab_rtt, live_qt, lab_qt, gate.passed ? 1.0 : 0.7);
    auto adv = advise_emulation_backend(node_count, link_mbps, host_vcpus);

    if (as_json) {
        std::ostringstream o;
        o << std::fixed << std::setprecision(4);
        o << "{\n"
          << "  \"schema\": \"whitedns.twin_check.v1\",\n"
          << "  \"gate_verdict\": \"" << json_esc(gate.verdict) << "\",\n"
          << "  \"ks_d\": " << gate.ks.statistic << ",\n"
          << "  \"ks_p\": " << gate.ks.p_value << ",\n"
          << "  \"median_bias_ms\": " << gate.median_bias_ms << ",\n"
          << "  \"wasserstein_1d_ms\": " << fid.rtt_wasserstein_ms << ",\n"
          << "  \"qtype_jsd\": " << fid.qtype_jsd << ",\n"
          << "  \"fidelity_score\": " << fid.fidelity_score << ",\n"
          << "  \"fidelity_verdict\": \"" << json_esc(fid.verdict) << "\",\n"
          << "  \"node_count\": " << node_count << ",\n"
          << "  \"target_link_mbps\": " << link_mbps << ",\n"
          << "  \"host_vcpus\": " << host_vcpus << ",\n"
          << "  \"recommended_backend\": \"" << json_esc(adv.recommended_backend) << "\"\n"
          << "}\n";
        return o.str();
    }

    std::ostringstream o;
    o << std::fixed << std::setprecision(4);
    o << "WhiteDNS twin-check  gate=" << gate.verdict
      << " ks_D=" << gate.ks.statistic << " p=" << gate.ks.p_value
      << " bias=" << gate.median_bias_ms << "ms"
      << " W1=" << fid.rtt_wasserstein_ms << "ms"
      << " JSD=" << fid.qtype_jsd
      << " fidelity=" << fid.fidelity_score << " (" << fid.verdict << ")"
      << " backend=" << adv.recommended_backend << "\n";
    return o.str();
}

} // namespace whitedns::core
