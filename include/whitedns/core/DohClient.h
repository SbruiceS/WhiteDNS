#ifndef WHITEDNS_CORE_DOH_CLIENT_H
#define WHITEDNS_CORE_DOH_CLIENT_H

#include "whitedns/DnsTypes.h"

#include <string>
#include <vector>

namespace whitedns {
namespace core {

struct DohQueryResult {
    bool ok = false;
    std::string endpoint;
    std::string error;
    int status = -1;
    std::vector<DnsRecord> records;
};

// Parse only the "Answer" array from RFC 8427 / dns.google DNS-JSON bodies.
// Excludes "Question" and negative-cache "Authority" SOA records.
std::vector<DnsRecord> parse_doh_answer_json(const std::string& body, int* status_out = nullptr);

// HTTPS DNS-JSON fallback when UDP resolvers strip or hide DS/DNSKEY.
DohQueryResult doh_lookup(const std::string& qname, uint16_t qtype);
DohQueryResult doh_lookup_url(const std::string& endpoint, const std::string& qname, uint16_t qtype);

} // namespace core
} // namespace whitedns

#endif
