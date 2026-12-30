#ifndef WHITEDNS_CORE_ODOH_LEAK_MODELS_H
#define WHITEDNS_CORE_ODOH_LEAK_MODELS_H

#include "whitedns/core/Odoh.h"

#include <string>
#include <vector>

namespace whitedns {
namespace core {

struct LeakFinding {
    std::string model;
    std::string id;
    std::string status;   // sealed, residual, leak, info
    std::string title;
    std::string detail;
};

struct OdohLeakReport {
    std::string qname;
    OdohResult a;
    OdohResult aaaa;
    OdohResult ns;
    int sealed = 0;
    int residual = 0;
    int leak = 0;
    int info = 0;
    std::vector<LeakFinding> findings;
};

struct PaddingLeakEstimate {
    size_t raw_bytes = 0;
    size_t bucket_size = 128;            // RFC 8467: 128B queries, 468B responses
    size_t padded_bytes = 0;
    size_t overhead_bytes = 0;
    double expansion_ratio = 1.0;
    double unpadded_entropy_bits = 0.0;
    double padded_entropy_bits = 0.0;
    double entropy_loss_bits = 0.0;
    double mi_upper_bound_bits = 0.0;    // I(L; B) <= log2(buckets)
    double timing_jitter_ms = 0.0;
    bool timing_residual = true;         // arXiv:1907.01317: padding does not hide timing/sequence
    std::string note;
};

PaddingLeakEstimate estimate_padding_leak(size_t raw_bytes,
                                          bool is_response = false,
                                          double observed_jitter_ms = 0.0);

OdohLeakReport run_odoh_leak_models(const std::string& qname,
                                    const std::string& target,
                                    const std::string& proxy);

void print_odoh_leak_models(const OdohLeakReport& report);

} // namespace core
} // namespace whitedns

#endif
