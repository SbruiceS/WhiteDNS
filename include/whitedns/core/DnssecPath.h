#ifndef WHITEDNS_CORE_DNSSEC_PATH_H
#define WHITEDNS_CORE_DNSSEC_PATH_H

#include <cstdint>
#include <string>
#include <vector>

namespace whitedns {
namespace core {

struct DnssecPathReport {
    std::string qname;
    bool ds_present = false;
    bool dnskey_present = false;
    bool ds_matches_key = false;
    bool rrsig_present = false;
    bool nsec_present = false;
    bool nsec3_present = false;
    bool nx_has_nsec = false;
    int ds_count = 0;
    int dnskey_count = 0;
    int rrsig_count = 0;
    std::string chain_message;
    std::string klass; // CONFIRMED_BY_VALIDATION, OBSERVATION, ANOMALY
    std::vector<std::string> rrsig_covers;
    std::string notes;
    int rrsig_in_window = 0;
    int rrsig_expired = 0;
    int rrsig_keytag_hit = 0;
    int sig_verified = 0;
    // Additive diagnostic telemetry (populated by run_dnssec_path)
    std::vector<uint8_t> algorithms;
    std::vector<uint16_t> ds_digests;
    int ksk_count = 0;
    int zsk_count = 0;
    int nsec3_max_iterations = 0;
    bool has_nxname = false;
    int max_udp_response_bytes = 0;
};

struct DnssecDiagnostic {
    std::vector<std::string> warnings;
    bool sha1_deprecated = false;
    bool nsec3_high_iterations = false;
    bool compact_denial_nxname = false;
    bool oversized_udp_risk = false;
    bool rollover_in_progress = false;
    int max_dnskey_count = 0;
    int max_udp_bytes = 0;
};

DnssecDiagnostic diagnose_dnssec_path(const DnssecPathReport& r);
DnssecPathReport run_dnssec_path(const std::string& qname, const std::string& resolver);
// Walk parent zones up to the root and report DS presence at each hop.
std::vector<std::string> walk_dnssec_chain(const std::string& qname, const std::string& resolver);
void print_dnssec_path(const DnssecPathReport& report);

} // namespace core
} // namespace whitedns

#endif
