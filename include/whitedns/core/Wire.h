#ifndef WHITEDNS_CORE_WIRE_H
#define WHITEDNS_CORE_WIRE_H

#include "whitedns/DnsTypes.h"

#include <cstdint>
#include <string>
#include <vector>

namespace whitedns {
namespace core {

struct HeaderFlags {
    bool qr = false;
    uint8_t opcode = 0;
    bool aa = false;
    bool tc = false;
    bool rd = false;
    bool ra = false;
    bool ad = false;
    bool cd = false;
    uint16_t rcode = 0;
};

struct Question {
    std::string qname;
    uint16_t qtype = 0;
    uint16_t qclass = 1;
};

struct EdnsOption {
    uint16_t code = 0;
    std::vector<uint8_t> data;
};

struct EdeInfo {
    uint16_t info_code = 0;
    std::string extra_text;
    bool present = false;
};

struct SvcbParam {
    uint16_t key = 0;
    std::vector<uint8_t> value;
};

struct SvcbData {
    uint16_t priority = 0;
    std::string target_name;
    std::vector<SvcbParam> params;
    bool valid = false;
    std::string error;
};

struct CaaData {
    uint8_t flags = 0;
    std::string tag;
    std::string value;
    bool valid = false;
    std::string error;
};

struct Message {
    uint16_t id = 0;
    HeaderFlags flags;
    Question question;
    std::vector<DnsRecord> answers;
    std::vector<DnsRecord> authority;
    std::vector<DnsRecord> additional;
    bool has_edns = false;
    uint16_t edns_udp_payload = 0;
    bool dnssec_ok = false;
    uint8_t edns_extended_rcode = 0;
    uint8_t edns_version = 0;
    std::vector<EdnsOption> edns_options;
    EdeInfo ede;
    bool has_cookie = false;
    std::vector<uint8_t> client_cookie;
    std::vector<uint8_t> server_cookie;
    std::string parse_error;
};

std::vector<uint8_t> encode_qname(const std::string& name);
std::string decode_qname(const std::vector<uint8_t>& packet, size_t& offset, int jumps = 0);

std::vector<uint8_t> build_query_message(const std::string& qname,
                                         uint16_t qtype,
                                         uint16_t id,
                                         bool recursion_desired,
                                         bool edns_dnssec_ok);

std::vector<uint8_t> build_edns_cookie_opt(const std::vector<uint8_t>& client_cookie,
                                           const std::vector<uint8_t>& server_cookie = {});

const char* ede_code_name(uint16_t code);

SvcbData parse_svcb_rdata(const std::vector<uint8_t>& rdata,
                          const std::vector<uint8_t>& packet = {});

CaaData parse_caa_rdata(const std::vector<uint8_t>& rdata);

bool validate_response_echo(const Message& query,
                            const Message& response,
                            std::string* reason = nullptr);

Message parse_message(const std::vector<uint8_t>& packet);

} // namespace core
} // namespace whitedns

#endif
