#ifndef WHITEDNS_CORE_FAULT_REPORT_H
#define WHITEDNS_CORE_FAULT_REPORT_H

#include <cstdint>
#include <string>

namespace whitedns {
namespace core {

struct DifferentialDiag {
    std::string qname;
    std::string resolver;
    bool cd0_ok = false;
    uint16_t cd0_rcode = 0;
    bool cd1_ok = false;
    uint16_t cd1_rcode = 0;
    uint16_t ede_code = 0;
    std::string ede_text;
    bool has_ede = false;
    std::string classification;
};

// Pure deterministic classifier for CD=0 vs CD=1 differential results (+ optional RFC 8914 EDE).
// Returns one of: dnssec_validation_failure, upstream_or_network_outage,
// nxdomain_or_nodata, healthy, inconclusive.
DifferentialDiag classify_cd_differential(const std::string& qname,
                                          const std::string& resolver,
                                          bool cd0_ok,
                                          uint16_t cd0_rcode,
                                          bool cd1_ok,
                                          uint16_t cd1_rcode,
                                          bool has_ede = false,
                                          uint16_t ede_code = 0,
                                          const std::string& ede_text = "");

// Safe live CD=0 vs CD=1 differential probe against a resolver (does not assume new Wire.h fields).
DifferentialDiag run_cd_differential(const std::string& qname,
                                     const std::string& resolver = "8.8.8.8",
                                     uint16_t qtype = 1);

void run_print_faults(const std::string& qname);

} // namespace core
} // namespace whitedns

#endif
