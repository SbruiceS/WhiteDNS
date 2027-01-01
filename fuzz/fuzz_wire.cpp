#include "whitedns/core/Wire.h"

#include <cstddef>
#include <cstdint>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (!data || size > 65536) {
        return 0;
    }

    std::vector<uint8_t> packet(data, data + size);

    // Exercise full DNS wire message parsing.
    auto msg = whitedns::core::parse_message(packet);
    (void)msg;

    // Exercise qname decoding from packet start and after the 12-byte DNS header.
    size_t offset = 0;
    (void)whitedns::core::decode_qname(packet, offset);
    if (packet.size() >= 12) {
        size_t qoffset = 12;
        (void)whitedns::core::decode_qname(packet, qoffset);
    }

    // Exercise SVCB and CAA RDATA parsers directly.
    (void)whitedns::core::parse_svcb_rdata(packet, packet);
    (void)whitedns::core::parse_caa_rdata(packet);

    return 0;
}
