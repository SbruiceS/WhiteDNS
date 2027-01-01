#include "whitedns/core/DnsKnowledgeGraph.h"
#include "whitedns/core/PassiveIngest.h"

#include <cstddef>
#include <cstdint>
#include <sstream>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (!data || size == 0 || size > (1u << 20)) {
        return 0;
    }

    const uint8_t mode = data[0];
    std::string input(reinterpret_cast<const char*>(data + 1), size - 1);

    whitedns::core::PassiveDnsEvent ev;
    (void)whitedns::core::parse_zeek_json_line(input, ev);
    (void)whitedns::core::parse_suricata_eve_line(input, ev);

    whitedns::core::ZeekTsvSchema schema;
    std::istringstream line_stream(input);
    std::string line;
    while (std::getline(line_stream, line)) {
        if (!line.empty() && line[0] == '#') {
            (void)whitedns::core::parse_zeek_tsv_header(line, schema);
        } else {
            (void)whitedns::core::parse_zeek_tsv_line(line, schema, ev);
        }
    }

    std::istringstream full_stream(input);
    if ((mode & 1u) != 0u) {
        whitedns::core::DnsKnowledgeGraph graph;
        (void)whitedns::core::ingest_passive_stream(full_stream, &graph);
    } else {
        (void)whitedns::core::ingest_passive_stream(full_stream, nullptr);
    }

    return 0;
}
