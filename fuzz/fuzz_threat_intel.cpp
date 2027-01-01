#include "whitedns/core/ThreatIntelSync.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (!data || size > (1u << 20)) {
        return 0;
    }

    std::string payload(reinterpret_cast<const char*>(data), size);

    auto stix = whitedns::core::parse_stix21_indicators(payload);
    auto misp = whitedns::core::parse_misp_attributes(payload);

    if (!stix.empty() && stix.size() <= 1024) {
        (void)whitedns::core::correlate_intel_indicators(
            {"example.com", "sub.example.com"},
            {"192.0.2.1"},
            stix,
            "2026-01-01T00:00:00Z");
    }
    if (!misp.empty() && misp.size() <= 1024) {
        (void)whitedns::core::correlate_intel_indicators(
            {"example.com"},
            {"198.51.100.1"},
            misp,
            "2026-01-01T00:00:00Z");
    }

    return 0;
}
