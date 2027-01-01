#include "whitedns/core/DohClient.h"

#include <cstddef>
#include <cstdint>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (!data || size > (1u << 20)) {
        return 0;
    }

    std::string body(reinterpret_cast<const char*>(data), size);
    int status = -1;
    auto records = whitedns::core::parse_doh_answer_json(body, &status);
    (void)records;
    (void)status;
    return 0;
}
