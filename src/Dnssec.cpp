#include "whitedns/Dnssec.h"

#include <algorithm>
#include <cctype>
#include <iomanip>
#include <sstream>
#include <vector>

#ifdef WHITEDNS_HAVE_OPENSSL
#include <openssl/evp.h>
#endif

namespace whitedns {
namespace {

std::string to_hex(const uint8_t* data, size_t len) {
    std::ostringstream out;
    out << std::hex << std::nouppercase << std::setfill('0');
    for (size_t i = 0; i < len; ++i) out << std::setw(2) << static_cast<int>(data[i]);
    return out.str();
}

std::vector<uint8_t> canonical_owner(std::string domain) {
    std::transform(domain.begin(), domain.end(), domain.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    while (!domain.empty() && domain.back() == '.') domain.pop_back();

    std::vector<uint8_t> wire;
    size_t start = 0;
    while (start < domain.size()) {
        size_t end = domain.find('.', start);
        if (end == std::string::npos) end = domain.size();
        size_t len = end - start;
        if (len == 0 || len > 63) break;
        wire.push_back(static_cast<uint8_t>(len));
        wire.insert(wire.end(), domain.begin() + static_cast<std::ptrdiff_t>(start),
                    domain.begin() + static_cast<std::ptrdiff_t>(end));
        start = end + 1;
    }
    wire.push_back(0);
    return wire;
}

uint16_t key_tag(const std::vector<uint8_t>& rdata) {
    unsigned long ac = 0;
    for (size_t i = 0; i < rdata.size(); ++i) {
        ac += (i & 1) ? rdata[i] : static_cast<unsigned long>(rdata[i]) << 8;
    }
    ac += (ac >> 16) & 0xFFFF;
    return static_cast<uint16_t>(ac & 0xFFFF);
}

#ifdef WHITEDNS_HAVE_OPENSSL
std::vector<uint8_t> digest_bytes(const std::vector<uint8_t>& data, int digest_type) {
    const EVP_MD* md = nullptr;
    if (digest_type == 1) md = EVP_sha1();
    else if (digest_type == 2) md = EVP_sha256();
    else if (digest_type == 4) md = EVP_sha384();
    if (!md) return {};

    std::vector<uint8_t> out(static_cast<size_t>(EVP_MD_size(md)));
    unsigned int len = 0;
    if (EVP_Digest(data.data(), data.size(), out.data(), &len, md, nullptr) != 1) return {};
    out.resize(len);
    return out;
}
#else
std::vector<uint8_t> digest_bytes(const std::vector<uint8_t>&, int) {
    return {};
}
#endif

struct DsParts {
    uint16_t key_tag = 0;
    uint8_t algorithm = 0;
    uint8_t digest_type = 0;
    std::vector<uint8_t> digest;
};

DsParts parse_ds(const DnsRecord& rec) {
    DsParts ds;
    if (rec.rdata.size() < 4) return ds;
    ds.key_tag = static_cast<uint16_t>((rec.rdata[0] << 8) | rec.rdata[1]);
    ds.algorithm = rec.rdata[2];
    ds.digest_type = rec.rdata[3];
    ds.digest.assign(rec.rdata.begin() + 4, rec.rdata.end());
    return ds;
}

} // namespace

DnssecChainResult validate_ds_dnskey_chain(const std::string& domain,
                                           const std::vector<DnsRecord>& ds_records,
                                           const std::vector<DnsRecord>& dnskey_records,
                                           const std::vector<DnsRecord>& rrsig_records) {
    DnssecChainResult result;
    result.attempted = true;
    result.evidence = Json::Value(Json::objectValue);
    result.ds_records = static_cast<int>(ds_records.size());
    result.dnskey_records = static_cast<int>(dnskey_records.size());
    result.ds_present = !ds_records.empty();
    result.dnskey_present = !dnskey_records.empty();
    result.rrsig_present = !rrsig_records.empty();

#ifndef WHITEDNS_HAVE_OPENSSL
    result.message = "OpenSSL is not linked; DS/DNSKEY digest comparison cannot run.";
    result.evidence["backend"] = "none";
    return result;
#else
    result.evidence["backend"] = "openssl";
    result.evidence["rfc"] = "RFC4034 §5.1.4 DS digest over owner|DNSKEY RDATA";

    if (ds_records.empty() || dnskey_records.empty()) {
        result.message = "Cannot validate the parent chain: DS or DNSKEY RDATA is missing.";
        return result;
    }

    auto owner = canonical_owner(domain);
    Json::Value matches(Json::arrayValue);

    for (const auto& ds_rec : ds_records) {
        DsParts ds = parse_ds(ds_rec);
        if (ds.digest.empty()) continue;
        for (const auto& key : dnskey_records) {
            if (key.rdata.size() < 4) continue;
            uint8_t algorithm = key.rdata[3];
            if (algorithm != ds.algorithm) continue;
            if (key_tag(key.rdata) != ds.key_tag) continue;

            std::vector<uint8_t> material = owner;
            material.insert(material.end(), key.rdata.begin(), key.rdata.end());
            auto digest = digest_bytes(material, ds.digest_type);
            if (digest.empty()) continue;

            bool ok = digest == ds.digest;
            Json::Value row(Json::objectValue);
            row["key_tag"] = ds.key_tag;
            row["algorithm"] = ds.algorithm;
            row["digest_type"] = ds.digest_type;
            row["computed"] = to_hex(digest.data(), digest.size());
            row["ds_digest"] = to_hex(ds.digest.data(), ds.digest.size());
            row["match"] = ok;
            matches.append(row);
            if (ok) result.matched_keys += 1;
        }
    }

    result.evidence["comparisons"] = matches;
    result.ds_matches_key = result.matched_keys > 0;
    if (result.ds_matches_key) {
        result.message = "Cryptographic DS→DNSKEY match succeeded (" +
                         std::to_string(result.matched_keys) +
                         " key(s)). Parent chain is valid. Full RRSIG RRSet validation of every record type is not claimed.";
    } else {
        result.message = "DS records did not hash-match any DNSKEY (RFC 4034). The parent chain is broken or the resolver returned incomplete RDATA.";
    }
    result.evidence["rrsig_present"] = result.rrsig_present;
    return result;
#endif
}

#ifdef WHITEDNS_HAVE_OPENSSL
#include <openssl/bn.h>
#include <openssl/core_names.h>
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
#include <openssl/param_build.h>
#else
#include <openssl/rsa.h>
#endif
#endif

int verify_dnskey_rrsig(const std::string& owner,
                        const std::vector<DnsRecord>& dnskey_records,
                        const std::vector<DnsRecord>& rrsig_records) {
    return verify_rrsig_over(owner, 48, dnskey_records, dnskey_records, rrsig_records);
}

int verify_rrsig_over(const std::string& owner,
                      uint16_t type_covered,
                      const std::vector<DnsRecord>& rrset,
                      const std::vector<DnsRecord>& dnskey_records,
                      const std::vector<DnsRecord>& rrsig_records) {
#ifndef WHITEDNS_HAVE_OPENSSL
    (void)owner;
    (void)type_covered;
    (void)rrset;
    (void)dnskey_records;
    (void)rrsig_records;
    return 0;
#else
    int verified = 0;
    std::vector<DnsRecord> set = rrset;
    std::sort(set.begin(), set.end(), [](const DnsRecord& a, const DnsRecord& b) { return a.rdata < b.rdata; });
    for (const auto& sig : rrsig_records) {
        if (sig.rdata.size() < 20) continue;
        uint16_t covered = static_cast<uint16_t>((sig.rdata[0] << 8) | sig.rdata[1]);
        if (covered != type_covered) continue;
        uint8_t alg = sig.rdata[2];
        if (alg != 8 && alg != 13 && alg != 15) continue;
        uint32_t orig_ttl = (sig.rdata[4] << 24) | (sig.rdata[5] << 16) | (sig.rdata[6] << 8) | sig.rdata[7];
        uint16_t tag = static_cast<uint16_t>((sig.rdata[16] << 8) | sig.rdata[17]);
        size_t name_at = 18;
        int guard = 0;
        while (name_at < sig.rdata.size() && sig.rdata[name_at] != 0 && guard < 128) {
            if ((sig.rdata[name_at] & 0xc0) == 0xc0) break;
            name_at += 1 + sig.rdata[name_at];
            guard++;
        }
        if (name_at >= sig.rdata.size() || sig.rdata[name_at] != 0) continue;
        name_at++;
        std::vector<uint8_t> blob(sig.rdata.begin(), sig.rdata.begin() + static_cast<std::ptrdiff_t>(name_at));
        auto own = canonical_owner(owner);
        for (const auto& rr : set) {
            blob.insert(blob.end(), own.begin(), own.end());
            blob.push_back(static_cast<uint8_t>((type_covered >> 8) & 0xff));
            blob.push_back(static_cast<uint8_t>(type_covered & 0xff));
            blob.push_back(0);
            blob.push_back(1);
            for (int s = 24; s >= 0; s -= 8) blob.push_back(static_cast<uint8_t>((orig_ttl >> s) & 0xff));
            blob.push_back(static_cast<uint8_t>((rr.rdata.size() >> 8) & 0xff));
            blob.push_back(static_cast<uint8_t>(rr.rdata.size() & 0xff));
            blob.insert(blob.end(), rr.rdata.begin(), rr.rdata.end());
        }
        const DnsRecord* key = nullptr;
        for (const auto& k : dnskey_records)
            if (k.rdata.size() > 4 && k.rdata[3] == alg && key_tag(k.rdata) == tag) key = &k;
        if (!key) continue;
        const uint8_t* pk = key->rdata.data() + 4;
        size_t pklen = key->rdata.size() - 4;
        const uint8_t* sigb = sig.rdata.data() + name_at;
        size_t siglen = sig.rdata.size() - name_at;
        EVP_PKEY* pkey = nullptr;
        std::vector<uint8_t> der_sig;
        const uint8_t* vsig = sigb;
        size_t vsiglen = siglen;
        if (alg == 15 && pklen == 32) {
            pkey = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, pk, 32);
        } else if (alg == 13 && pklen == 64 && siglen == 64) {
            unsigned char point[65] = {0x04};
            std::copy(pk, pk + 64, point + 1);
            EVP_PKEY_CTX* kctx = EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr);
            if (kctx && EVP_PKEY_fromdata_init(kctx) == 1) {
                OSSL_PARAM params[] = {
                    OSSL_PARAM_construct_utf8_string("group", const_cast<char*>("prime256v1"), 0),
                    OSSL_PARAM_construct_octet_string("pub", point, 65),
                    OSSL_PARAM_construct_end()};
                EVP_PKEY_fromdata(kctx, &pkey, EVP_PKEY_PUBLIC_KEY, params);
            }
            EVP_PKEY_CTX_free(kctx);
            auto part = [](const uint8_t* p) {
                std::vector<uint8_t> v(p, p + 32);
                if (v[0] & 0x80) v.insert(v.begin(), 0);
                return v;
            };
            auto r = part(sigb);
            auto s = part(sigb + 32);
            der_sig.push_back(0x30);
            der_sig.push_back(static_cast<uint8_t>(2 + r.size() + 2 + s.size()));
            der_sig.push_back(0x02);
            der_sig.push_back(static_cast<uint8_t>(r.size()));
            der_sig.insert(der_sig.end(), r.begin(), r.end());
            der_sig.push_back(0x02);
            der_sig.push_back(static_cast<uint8_t>(s.size()));
            der_sig.insert(der_sig.end(), s.begin(), s.end());
            vsig = der_sig.data();
            vsiglen = der_sig.size();
        } else if (alg == 8 && pklen > 3) {
            size_t elen = pk[0];
            size_t off = 1;
            if (elen == 0 && pklen > 3) {
                elen = (pk[1] << 8) | pk[2];
                off = 3;
            }
            if (off + elen < pklen) {
                BIGNUM* e = BN_bin2bn(pk + off, static_cast<int>(elen), nullptr);
                BIGNUM* n = BN_bin2bn(pk + off + elen, static_cast<int>(pklen - off - elen), nullptr);
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
                if (e && n) {
                    OSSL_PARAM_BLD* bld = OSSL_PARAM_BLD_new();
                    if (bld &&
                        OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_N, n) == 1 &&
                        OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_E, e) == 1) {
                        OSSL_PARAM* params = OSSL_PARAM_BLD_to_param(bld);
                        if (params) {
                            EVP_PKEY_CTX* kctx = EVP_PKEY_CTX_new_from_name(nullptr, "RSA", nullptr);
                            if (kctx && EVP_PKEY_fromdata_init(kctx) == 1) {
                                EVP_PKEY_fromdata(kctx, &pkey, EVP_PKEY_PUBLIC_KEY, params);
                            }
                            EVP_PKEY_CTX_free(kctx);
                            OSSL_PARAM_free(params);
                        }
                    }
                    OSSL_PARAM_BLD_free(bld);
                }
#else
                if (e && n) pkey = EVP_PKEY_new();
                if (pkey) {
                    RSA* rsa = RSA_new();
                    if (rsa && RSA_set0_key(rsa, n, e, nullptr) == 1) {
                        if (EVP_PKEY_assign_RSA(pkey, rsa) == 1) {
                            n = nullptr;
                            e = nullptr;
                        } else {
                            RSA_free(rsa);
                            EVP_PKEY_free(pkey);
                            pkey = nullptr;
                        }
                    } else {
                        RSA_free(rsa);
                        EVP_PKEY_free(pkey);
                        pkey = nullptr;
                    }
                }
#endif
                BN_free(e);
                BN_free(n);
            }
        }
        if (!pkey) continue;
        EVP_MD_CTX* ctx = EVP_MD_CTX_new();
        const EVP_MD* md = alg == 15 ? nullptr : EVP_sha256();
        if (ctx && EVP_DigestVerifyInit(ctx, nullptr, md, nullptr, pkey) == 1 &&
            EVP_DigestVerify(ctx, vsig, vsiglen, blob.data(), blob.size()) == 1)
            verified++;
        EVP_MD_CTX_free(ctx);
        EVP_PKEY_free(pkey);
    }
    return verified;
#endif
}

} // namespace whitedns
