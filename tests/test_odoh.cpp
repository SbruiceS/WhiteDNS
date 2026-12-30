#include "whitedns/core/Odoh.h"
#include "whitedns/core/Wire.h"

#include <iostream>
#ifdef WHITEDNS_HAVE_OPENSSL
#include <openssl/evp.h>
#include <openssl/hmac.h>
#endif

using namespace whitedns::core;

static int fails = 0;
void expect(bool c, const char* w) {
    if (!c) {
        std::cerr << "FAIL " << w << "\n";
        ++fails;
    }
}

int main() {
    // Live Cloudflare config captured 2026-09-17 (structure only; key rotates).
    const uint8_t sample[] = {
        0x00, 0x2c, 0x00, 0x01, 0x00, 0x28, 0x00, 0x20, 0x00, 0x01, 0x00, 0x01, 0x00, 0x20,
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
        0x0d, 0x0e, 0x0f, 0x10};
    auto cfgs = parse_odoh_configs(std::vector<uint8_t>(sample, sample + sizeof(sample)));
    expect(!cfgs.empty(), "parse at least one config");
    if (!cfgs.empty()) {
        expect(cfgs[0].version == 1, "version 1");
        expect(cfgs[0].kem_id == 0x0020, "X25519 KEM");
        expect(cfgs[0].kdf_id == 0x0001, "HKDF-SHA256");
        expect(cfgs[0].aead_id == 0x0001, "AES-128-GCM");
        expect(cfgs[0].public_key.size() == 32, "32-byte public key");
        expect(cfgs[0].key_id.size() == 32, "key_id Nh=32");
    }

    auto q = build_query_message("nasa.gov", 1, 1, true, false);
    std::vector<uint8_t> msg, enc, exp, plain;
    std::string err;
    bool ok = !cfgs.empty() && odoh_encrypt_query(cfgs[0], q, msg, enc, exp, plain, err);
    expect(ok, err.empty() ? "encrypt" : err.c_str());
    if (ok) {
        expect(!msg.empty() && msg[0] == 0x01, "query message type");
        expect(enc.size() == 32, "HPKE enc is X25519 public");
        expect(plain.size() >= q.size() + 4, "plaintext wraps dns+padding vectors");
    }

    auto read_u16 = [](const std::vector<uint8_t>& v, size_t off) -> uint16_t {
        return static_cast<uint16_t>((v[off] << 8) | v[off + 1]);
    };

    // 1. Padding vector boundary checks (RFC 9230 §4.1 & RFC 8467 128B block)
    if (ok) {
        uint16_t dns_len = read_u16(plain, 0);
        expect(dns_len == q.size(), "plaintext dns_len matches query");
        expect(2u + dns_len + 2u <= plain.size(), "plaintext contains padding length prefix");
        std::vector<uint8_t> recovered(plain.begin() + 2, plain.begin() + 2 + dns_len);
        expect(recovered == q, "plaintext embeds exact DNS query");
        uint16_t pad_len = read_u16(plain, 2 + dns_len);
        expect(2u + dns_len + 2u + pad_len == plain.size(), "padding vector fills exact plaintext");
        expect((plain.size() % 128) == 0, "query plaintext padded to 128B boundary");
        bool all_zero = true;
        for (size_t i = 2 + dns_len + 2; i < plain.size(); ++i) {
            if (plain[i] != 0) all_zero = false;
        }
        expect(all_zero, "padding bytes are strictly zero");

        // Verify query message envelope: 0x01 || u16(key_id_len) || key_id || u16(enc_ct_len) || enc || ct
        expect(msg.size() >= 5 + cfgs[0].key_id.size() + enc.size() + 16, "query envelope min size");
        uint16_t kid_len = read_u16(msg, 1);
        expect(kid_len == cfgs[0].key_id.size(), "query envelope key_id length");
        uint16_t ect_len = read_u16(msg, 3 + kid_len);
        expect(5u + kid_len + ect_len == msg.size(), "query envelope encrypted length exact");
        expect(ect_len == enc.size() + plain.size() + 16, "encrypted payload == enc + ct + tag");
    }

    // 2. Malformed length rejection in parse_odoh_configs
    {
        expect(parse_odoh_configs({}).empty(), "empty config buffer rejected");
        expect(parse_odoh_configs({0x00}).empty(), "1-byte config buffer rejected");

        // Outer length prefix exceeds buffer
        std::vector<uint8_t> trunc_outer = {0x00, 0x50, 0x00, 0x01, 0x00, 0x28};
        expect(parse_odoh_configs(trunc_outer).empty(), "truncated outer length yields no config");

        // contents_len exceeds remaining buffer
        std::vector<uint8_t> trunc_contents = {
            0x00, 0x0c, 0x00, 0x01, 0x00, 0x28, 0x00, 0x20, 0x00, 0x01, 0x00, 0x01, 0x00, 0x20
        };
        expect(parse_odoh_configs(trunc_contents).empty(), "truncated contents_len rejected");

        // pklen exceeds contents_len - 8
        std::vector<uint8_t> bad_pklen = {
            0x00, 0x0e, 0x00, 0x01, 0x00, 0x0a,
            0x00, 0x20, 0x00, 0x01, 0x00, 0x01,
            0x00, 0x20, 0xaa, 0xbb // declares 32B key, only 2B present
        };
        expect(parse_odoh_configs(bad_pklen).empty(), "pklen overrun rejected");

        // Unsupported version skipped while valid config preserved in multi-config list
        std::vector<uint8_t> multi = {
            0x00, 0x36, // total 54 bytes: 10B unsupported + 44B valid
            0x00, 0x02, 0x00, 0x06, 0x00, 0x20, 0x00, 0x01, 0x00, 0x01, // version 2 (skip)
            0x00, 0x01, 0x00, 0x28, 0x00, 0x20, 0x00, 0x01, 0x00, 0x01, 0x00, 0x20 // version 1
        };
        for (uint8_t i = 0; i < 32; ++i) multi.push_back(static_cast<uint8_t>(i + 1));
        auto mcfgs = parse_odoh_configs(multi);
        expect(mcfgs.size() == 1 && mcfgs[0].version == 1 && mcfgs[0].public_key.size() == 32,
               "multi-config skips unsupported version cleanly");
    }

    // 3. Unsupported cipher suite rejected by odoh_encrypt_query
    if (!cfgs.empty()) {
        OdohConfig bad = cfgs[0];
        bad.kem_id = 0x0010;
        std::vector<uint8_t> m2, e2, ex2, p2;
        std::string err2;
        expect(!odoh_encrypt_query(bad, q, m2, e2, ex2, p2, err2), "unsupported KEM rejected");
    }

#ifdef WHITEDNS_HAVE_OPENSSL
    // 4. Deterministic RFC 9230 target-side HPKE decrypt roundtrip + AAD tamper detection
    {
        auto hmac256 = [](const std::vector<uint8_t>& key, const std::vector<uint8_t>& data) {
            unsigned int len = 0;
            std::vector<uint8_t> out(EVP_MAX_MD_SIZE);
            HMAC(EVP_sha256(), key.data(), static_cast<int>(key.size()), data.data(), data.size(), out.data(), &len);
            out.resize(len);
            return out;
        };
        auto hkdf_ex = [&](const std::vector<uint8_t>& salt, const std::vector<uint8_t>& ikm) {
            std::vector<uint8_t> s = salt.empty() ? std::vector<uint8_t>(32, 0) : salt;
            return hmac256(s, ikm);
        };
        auto hkdf_xp = [&](const std::vector<uint8_t>& prk, const std::vector<uint8_t>& info, size_t l) {
            std::vector<uint8_t> out, t;
            uint8_t ctr = 1;
            while (out.size() < l) {
                std::vector<uint8_t> m = t;
                m.insert(m.end(), info.begin(), info.end());
                m.push_back(ctr++);
                t = hmac256(prk, m);
                out.insert(out.end(), t.begin(), t.end());
            }
            out.resize(l);
            return out;
        };
        auto lbl_ex = [&](const std::vector<uint8_t>& suite, const std::vector<uint8_t>& salt,
                          const std::string& label, const std::vector<uint8_t>& ikm) {
            std::vector<uint8_t> v{'H', 'P', 'K', 'E', '-', 'v', '1'};
            v.insert(v.end(), suite.begin(), suite.end());
            v.insert(v.end(), label.begin(), label.end());
            v.insert(v.end(), ikm.begin(), ikm.end());
            return hkdf_ex(salt, v);
        };
        auto lbl_xp = [&](const std::vector<uint8_t>& suite, const std::vector<uint8_t>& prk,
                          const std::string& label, const std::vector<uint8_t>& info, size_t l) {
            std::vector<uint8_t> v{static_cast<uint8_t>(l >> 8), static_cast<uint8_t>(l & 0xff),
                                   'H', 'P', 'K', 'E', '-', 'v', '1'};
            v.insert(v.end(), suite.begin(), suite.end());
            v.insert(v.end(), label.begin(), label.end());
            v.insert(v.end(), info.begin(), info.end());
            return hkdf_xp(prk, v, l);
        };
        auto open_gcm = [](const std::vector<uint8_t>& key, const std::vector<uint8_t>& nonce,
                           const std::vector<uint8_t>& aad, const std::vector<uint8_t>& ct,
                           std::vector<uint8_t>& pt) -> bool {
            if (ct.size() < 16) return false;
            EVP_CIPHER_CTX* c = EVP_CIPHER_CTX_new();
            if (!c) return false;
            int clen = static_cast<int>(ct.size() - 16);
            int outl = 0, len = 0, flen = 0;
            int ok_i = EVP_DecryptInit_ex(c, EVP_aes_128_gcm(), nullptr, nullptr, nullptr) == 1 &&
                       EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(nonce.size()), nullptr) == 1 &&
                       EVP_DecryptInit_ex(c, nullptr, nullptr, key.data(), nonce.data()) == 1;
            if (ok_i && !aad.empty()) ok_i = EVP_DecryptUpdate(c, nullptr, &outl, aad.data(), static_cast<int>(aad.size())) == 1;
            pt.assign(static_cast<size_t>(clen), 0);
            if (ok_i) ok_i = EVP_DecryptUpdate(c, pt.data(), &len, ct.data(), clen) == 1;
            if (ok_i) ok_i = EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, 16, const_cast<uint8_t*>(ct.data() + clen)) == 1;
            if (ok_i) ok_i = EVP_DecryptFinal_ex(c, pt.data() + len, &flen) == 1;
            EVP_CIPHER_CTX_free(c);
            if (!ok_i) return false;
            pt.resize(static_cast<size_t>(len + flen));
            return true;
        };

        // Generate recipient X25519 keypair
        EVP_PKEY* kp = EVP_PKEY_Q_keygen(nullptr, nullptr, "X25519");
        expect(kp != nullptr, "generate recipient X25519 keypair");
        if (kp) {
            std::vector<uint8_t> skR(32), pkR(32);
            size_t sl = 32, pl = 32;
            EVP_PKEY_get_raw_private_key(kp, skR.data(), &sl);
            EVP_PKEY_get_raw_public_key(kp, pkR.data(), &pl);
            EVP_PKEY_free(kp);

            std::vector<uint8_t> cfg_wire = {
                0x00, 0x2c, 0x00, 0x01, 0x00, 0x28, 0x00, 0x20, 0x00, 0x01, 0x00, 0x01, 0x00, 0x20
            };
            cfg_wire.insert(cfg_wire.end(), pkR.begin(), pkR.end());
            auto rcfgs = parse_odoh_configs(cfg_wire);
            expect(rcfgs.size() == 1, "recipient config parsed");

            auto q2 = build_query_message("example.org", 1, 0x4242, true, false);
            std::vector<uint8_t> rmsg, renc, rexp, rplain;
            std::string rerr;
            bool enc_ok = !rcfgs.empty() && odoh_encrypt_query(rcfgs[0], q2, rmsg, renc, rexp, rplain, rerr);
            expect(enc_ok, "roundtrip query encrypted");
            if (enc_ok) {
                EVP_PKEY* priv = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, skR.data(), skR.size());
                EVP_PKEY* pub = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, renc.data(), renc.size());
                EVP_PKEY_CTX* dctx = EVP_PKEY_CTX_new(priv, nullptr);
                std::vector<uint8_t> dh(32);
                size_t dhl = 32;
                bool dh_ok = dctx && EVP_PKEY_derive_init(dctx) == 1 &&
                             EVP_PKEY_derive_set_peer(dctx, pub) == 1 &&
                             EVP_PKEY_derive(dctx, dh.data(), &dhl) == 1;
                EVP_PKEY_CTX_free(dctx);
                EVP_PKEY_free(priv);
                EVP_PKEY_free(pub);
                expect(dh_ok, "recipient X25519 DH");

                std::vector<uint8_t> kem_id{'K', 'E', 'M', 0x00, 0x20};
                std::vector<uint8_t> kem_ctx = renc;
                kem_ctx.insert(kem_ctx.end(), pkR.begin(), pkR.end());
                auto shared = lbl_xp(kem_id, lbl_ex(kem_id, {}, "eae_prk", dh), "shared_secret", kem_ctx, 32);

                std::vector<uint8_t> suite{'H', 'P', 'K', 'E', 0x00, 0x20, 0x00, 0x01, 0x00, 0x01};
                auto psk_h = lbl_ex(suite, {}, "psk_id_hash", {});
                std::string info_s = "odoh query";
                auto info_h = lbl_ex(suite, {}, "info_hash", std::vector<uint8_t>(info_s.begin(), info_s.end()));
                std::vector<uint8_t> ks_ctx{0x00};
                ks_ctx.insert(ks_ctx.end(), psk_h.begin(), psk_h.end());
                ks_ctx.insert(ks_ctx.end(), info_h.begin(), info_h.end());
                auto sec = lbl_ex(suite, shared, "secret", {});
                auto key = lbl_xp(suite, sec, "key", ks_ctx, 16);
                auto nonce = lbl_xp(suite, sec, "base_nonce", ks_ctx, 12);

                uint16_t kid_len = read_u16(rmsg, 1);
                std::vector<uint8_t> aad(rmsg.begin(), rmsg.begin() + 3 + kid_len);
                uint16_t ect_len = read_u16(rmsg, 3 + kid_len);
                size_t ct_off = 5 + kid_len + renc.size();
                std::vector<uint8_t> ct(rmsg.begin() + static_cast<std::ptrdiff_t>(ct_off),
                                        rmsg.begin() + static_cast<std::ptrdiff_t>(5 + kid_len + ect_len));
                std::vector<uint8_t> dec;
                expect(open_gcm(key, nonce, aad, ct, dec), "target HPKE open succeeds");
                expect(dec == rplain, "target decrypted plaintext matches sender");

                // Flip 1 byte in key_id inside AAD -> must fail open
                std::vector<uint8_t> bad_aad = aad;
                bad_aad.back() ^= 0xff;
                std::vector<uint8_t> dec_bad;
                expect(!open_gcm(key, nonce, bad_aad, ct, dec_bad), "tampered query AAD rejected");
            }
        }
    }
#endif

    if (fails) {
        std::cerr << fails << " failures\n";
        return 1;
    }
    std::cout << "test_odoh ok\n";
    return 0;
}
