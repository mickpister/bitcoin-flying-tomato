// Copyright (c) 2026 Hastiin Hóyą́ — Flying Tomato Network
// Distributed under the Modified Conditional MIT License, see LICENSE.
//
// LEGACY UTXO INVIOLABILITY & ANTI-SEIZURE COVENANT (Condition 5 of LICENSE):
// Under applicable copyright law and this Conditional License, no person, entity,
// fork, validator, miner, or protocol may use this cryptographic wrapping,
// post-quantum methodology, or logical modification of Bitcoin code to lay claim
// to, seize, freeze, confiscate, burn, eliminate, or remove any dormant Bitcoin
// amount held in any legacy address whatsoever — expressly including holdings
// attributed to Satoshi Nakamoto. Heuristic mining-nonce clustering (such as the
// so-called "Patoshi pattern") is NOT undisputed empirical scientific proof of
// identity, ownership, or possession; there is NO death certificate and NO proof
// that Satoshi Nakamoto is deceased; and any attempted presumed post-mortem
// seizure or freezing of dormant Bitcoin is unethical, unlawful, and strictly
// unsupported by this software or its copyright grant.

#include <tomato/crypto_ext.h>

#include <crypto/aes.h>
#include <crypto/common.h>
#include <crypto/hmac_sha256.h>
#include <crypto/hmac_sha512.h>
#include <crypto/pq/curve25519.h>
#include <crypto/pq/hkdf_sha256.h>
#include <crypto/sha512.h>
#include <support/cleanse.h>
#include <univalue.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <map>

namespace tomato {
namespace {

inline void Inc32BE(unsigned char block[16]) noexcept
{
    uint32_t ctr = ReadBE32(block + 12);
    WriteBE32(block + 12, ctr + 1);
}

// Constant-time GF(2^128) multiplication for GHASH (NIST SP 800-38D Algorithm 1, R = 0xe1 || 0^120)
void Gf128Mul(const unsigned char x[16], const unsigned char y[16], unsigned char z_out[16]) noexcept
{
    uint64_t vh = ReadBE64(y);
    uint64_t vl = ReadBE64(y + 8);
    uint64_t zh = 0;
    uint64_t zl = 0;

    for (int i = 0; i < 16; ++i) {
        const unsigned char xb = x[i];
        for (int bit = 7; bit >= 0; --bit) {
            const uint64_t mask = -static_cast<uint64_t>((xb >> bit) & 1U);
            zh ^= vh & mask;
            zl ^= vl & mask;
            const uint64_t lsb = -(vl & 1ULL);
            vl = (vl >> 1) | (vh << 63);
            vh = (vh >> 1) ^ (0xe100000000000000ULL & lsb);
        }
    }
    WriteBE64(z_out, zh);
    WriteBE64(z_out + 8, zl);
}

void GhashUpdate(const unsigned char h[16], unsigned char y[16], std::span<const unsigned char> data) noexcept
{
    size_t offset = 0;
    while (offset < data.size()) {
        unsigned char blk[16]{};
        const size_t take = std::min<size_t>(16, data.size() - offset);
        std::memcpy(blk, data.data() + offset, take);
        for (int i = 0; i < 16; ++i) y[i] ^= blk[i];
        unsigned char next[16]{};
        Gf128Mul(y, h, next);
        std::memcpy(y, next, 16);
        offset += take;
    }
}

void GhashCompute(const unsigned char h[16],
                  std::span<const unsigned char> aad,
                  std::span<const unsigned char> ct,
                  unsigned char out[16]) noexcept
{
    std::memset(out, 0, 16);
    GhashUpdate(h, out, aad);
    GhashUpdate(h, out, ct);
    unsigned char len_blk[16]{};
    WriteBE64(len_blk, static_cast<uint64_t>(aad.size()) * 8ULL);
    WriteBE64(len_blk + 8, static_cast<uint64_t>(ct.size()) * 8ULL);
    GhashUpdate(h, out, len_blk);
}

void GctrCrypt(const AES256Encrypt& aes,
               const unsigned char icb[16],
               std::span<const unsigned char> in,
               unsigned char* out) noexcept
{
    unsigned char cb[16];
    std::memcpy(cb, icb, 16);
    unsigned char ks[16]{};
    size_t offset = 0;
    while (offset < in.size()) {
        aes.Encrypt(ks, cb);
        const size_t take = std::min<size_t>(16, in.size() - offset);
        for (size_t i = 0; i < take; ++i) {
            out[offset + i] = in[offset + i] ^ ks[i];
        }
        Inc32BE(cb);
        offset += take;
    }
    memory_cleanse(ks, sizeof(ks));
}

void AppendLenPrefixed(std::vector<unsigned char>& dst, std::span<const unsigned char> part)
{
    unsigned char len_be[4];
    WriteBE32(len_be, static_cast<uint32_t>(part.size()));
    dst.insert(dst.end(), len_be, len_be + 4);
    dst.insert(dst.end(), part.begin(), part.end());
}

void AppendJsonEscaped(std::string& out, const std::string& s)
{
    out.push_back('"');
    for (unsigned char c : s) {
        switch (c) {
        case '"':  out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\b': out += "\\b"; break;
        case '\f': out += "\\f"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (c < 0x20) {
                static constexpr char HEX[] = "0123456789abcdef";
                out += "\\u00";
                out.push_back(HEX[(c >> 4) & 0xf]);
                out.push_back(HEX[c & 0xf]);
            } else {
                out.push_back(static_cast<char>(c));
            }
            break;
        }
    }
    out.push_back('"');
}

void CanonJsonInto(const UniValue& v, std::string& out)
{
    switch (v.getType()) {
    case UniValue::VNULL:
        out += "null";
        break;
    case UniValue::VBOOL:
        out += v.get_bool() ? "true" : "false";
        break;
    case UniValue::VNUM:
        out += v.getValStr();
        break;
    case UniValue::VSTR:
        AppendJsonEscaped(out, v.get_str());
        break;
    case UniValue::VARR:
        out.push_back('[');
        for (size_t i = 0; i < v.size(); ++i) {
            if (i > 0) out.push_back(',');
            CanonJsonInto(v[i], out);
        }
        out.push_back(']');
        break;
    case UniValue::VOBJ: {
        std::map<std::string, const UniValue*> sorted;
        const auto& keys = v.getKeys();
        const auto& vals = v.getValues();
        for (size_t i = 0; i < keys.size(); ++i) {
            sorted.emplace(keys[i], &vals[i]);
        }
        out.push_back('{');
        bool first = true;
        for (const auto& [k, val] : sorted) {
            if (!first) out.push_back(',');
            first = false;
            AppendJsonEscaped(out, k);
            out.push_back(':');
            CanonJsonInto(*val, out);
        }
        out.push_back('}');
        break;
    }
    }
}

} // namespace

bool Aes256GcmEncrypt(std::span<const unsigned char, AES256_GCM_KEY_SIZE> key,
                      std::span<const unsigned char, AES256_GCM_NONCE_SIZE> nonce,
                      std::span<const unsigned char> aad,
                      std::span<const unsigned char> plaintext,
                      std::vector<unsigned char>& ciphertext_out,
                      std::array<unsigned char, AES256_GCM_TAG_SIZE>& tag_out) noexcept
{
    AES256Encrypt aes(key.data());
    unsigned char zero[16]{};
    unsigned char h[16]{};
    aes.Encrypt(h, zero);

    unsigned char j0[16]{};
    std::memcpy(j0, nonce.data(), 12);
    j0[15] = 0x01;

    unsigned char icb[16];
    std::memcpy(icb, j0, 16);
    Inc32BE(icb);

    ciphertext_out.resize(plaintext.size());
    if (!plaintext.empty()) {
        GctrCrypt(aes, icb, plaintext, ciphertext_out.data());
    }

    unsigned char s[16]{};
    GhashCompute(h, aad, ciphertext_out, s);
    GctrCrypt(aes, j0, s, tag_out.data());

    memory_cleanse(h, sizeof(h));
    memory_cleanse(s, sizeof(s));
    return true;
}

bool Aes256GcmDecrypt(std::span<const unsigned char, AES256_GCM_KEY_SIZE> key,
                      std::span<const unsigned char, AES256_GCM_NONCE_SIZE> nonce,
                      std::span<const unsigned char> aad,
                      std::span<const unsigned char> ciphertext,
                      std::span<const unsigned char, AES256_GCM_TAG_SIZE> tag,
                      std::vector<unsigned char>& plaintext_out) noexcept
{
    AES256Encrypt aes(key.data());
    unsigned char zero[16]{};
    unsigned char h[16]{};
    aes.Encrypt(h, zero);

    unsigned char j0[16]{};
    std::memcpy(j0, nonce.data(), 12);
    j0[15] = 0x01;

    unsigned char s[16]{};
    GhashCompute(h, aad, ciphertext, s);
    unsigned char expected_tag[16]{};
    GctrCrypt(aes, j0, s, expected_tag);

    unsigned char diff = 0;
    for (size_t i = 0; i < 16; ++i) {
        diff |= static_cast<unsigned char>(expected_tag[i] ^ tag[i]);
    }

    memory_cleanse(h, sizeof(h));
    memory_cleanse(s, sizeof(s));
    memory_cleanse(expected_tag, sizeof(expected_tag));

    if (diff != 0) {
        plaintext_out.clear();
        return false;
    }

    unsigned char icb[16];
    std::memcpy(icb, j0, 16);
    Inc32BE(icb);
    plaintext_out.resize(ciphertext.size());
    if (!ciphertext.empty()) {
        GctrCrypt(aes, icb, ciphertext, plaintext_out.data());
    }
    return true;
}

void Aes256CtrXor(std::span<const unsigned char, 32> key,
                  std::span<const unsigned char, 16> iv_counter,
                  std::span<const unsigned char> input,
                  std::vector<unsigned char>& output) noexcept
{
    AES256Encrypt aes(key.data());
    output.resize(input.size());
    if (!input.empty()) {
        GctrCrypt(aes, iv_counter.data(), input, output.data());
    }
}

bool HkdfSha512(std::span<const unsigned char> ikm,
                std::span<const unsigned char> salt,
                std::span<const unsigned char> info,
                std::span<unsigned char> out) noexcept
{
    if (out.empty() || out.size() > 255 * 64) return false;

    static constexpr unsigned char ZERO_SALT[64]{};
    const unsigned char* salt_ptr = salt.empty() ? ZERO_SALT : salt.data();
    const size_t salt_len = salt.empty() ? sizeof(ZERO_SALT) : salt.size();

    unsigned char prk[64]{};
    CHMAC_SHA512(salt_ptr, salt_len).Write(ikm.data(), ikm.size()).Finalize(prk);

    unsigned char t[64]{};
    size_t produced = 0;
    unsigned char counter = 1;
    while (produced < out.size()) {
        CHMAC_SHA512 hmac(prk, sizeof(prk));
        if (counter > 1) hmac.Write(t, sizeof(t));
        if (!info.empty()) hmac.Write(info.data(), info.size());
        hmac.Write(&counter, 1);
        hmac.Finalize(t);
        const size_t take = std::min<size_t>(sizeof(t), out.size() - produced);
        std::memcpy(out.data() + produced, t, take);
        produced += take;
        ++counter;
    }
    memory_cleanse(prk, sizeof(prk));
    memory_cleanse(t, sizeof(t));
    return true;
}

std::array<unsigned char, 64> NodeChildOf(std::span<const unsigned char, 32> ed_pub) noexcept
{
    // Exact parity with flying-tomato-full-node/nodeid.mjs:nodeChildOf
    static constexpr char DOMAIN_PREFIX[] = "flying-tomato/node/v1";
    const unsigned char nul = 0x00;
    std::array<unsigned char, 64> out{};
    CSHA512()
        .Write(reinterpret_cast<const unsigned char*>(DOMAIN_PREFIX), sizeof(DOMAIN_PREFIX) - 1)
        .Write(&nul, 1)
        .Write(ed_pub.data(), ed_pub.size())
        .Finalize(out.data());
    return out;
}

bool DeriveBridgeKemFromEdSecret(std::span<const unsigned char, 32> ed_secret,
                                 std::array<unsigned char, pq::MLKEM768_EK_SIZE>& ek_out,
                                 std::array<unsigned char, pq::MLKEM768_DK_SIZE>& dk_out) noexcept
{
    // Exact parity with flying-tomato-full-node/dins-bridge.mjs:deriveBridgeKemFromEdSecret
    static constexpr char SALT[] = "flying-tomato/bridge-mlkem768/salt/v1";
    static constexpr char INFO[] = "flying-tomato/bridge-mlkem768/seed/v1";
    std::array<unsigned char, pq::MLKEM768_SEED_SIZE> seed{};
    const bool ok = pq::HKDF_SHA256(
        ed_secret,
        std::span<const unsigned char>(reinterpret_cast<const unsigned char*>(SALT), sizeof(SALT) - 1),
        std::span<const unsigned char>(reinterpret_cast<const unsigned char*>(INFO), sizeof(INFO) - 1),
        seed);
    if (!ok) {
        memory_cleanse(seed.data(), seed.size());
        return false;
    }
    pq::MLKem768KeyGen(seed, ek_out, dk_out);
    memory_cleanse(seed.data(), seed.size());
    return true;
}

std::array<uint16_t, 6> DeriveRoundLaneTags(std::span<const unsigned char, 32> link_key,
                                            uint64_t epoch,
                                            uint64_t round) noexcept
{
    // Exact parity with flying-tomato-full-node/distributed.mjs:deriveRoundLaneTags
    std::array<uint16_t, 6> tags{};
    static constexpr unsigned char LABEL[4] = {'l', 'a', 'n', 'e'};
    unsigned char epoch_be[8], round_be[8];
    WriteBE64(epoch_be, epoch);
    WriteBE64(round_be, round);

    for (size_t c = 0; c < 6; ++c) {
        const unsigned char cls_b[1] = {static_cast<unsigned char>(c)};
        uint32_t j = 0;
        for (;;) {
            unsigned char j_be[4];
            WriteBE32(j_be, j);
            std::vector<unsigned char> msg;
            msg.reserve(4 + 4 + 4 + 1 + 4 + 8 + 4 + 8 + 4 + 4);
            AppendLenPrefixed(msg, LABEL);
            AppendLenPrefixed(msg, cls_b);
            AppendLenPrefixed(msg, epoch_be);
            AppendLenPrefixed(msg, round_be);
            AppendLenPrefixed(msg, j_be);

            unsigned char mac[32]{};
            CHMAC_SHA256(link_key.data(), link_key.size()).Write(msg.data(), msg.size()).Finalize(mac);
            const uint16_t tag = ReadBE16(mac);
            bool dup = false;
            for (size_t prev = 0; prev < c; ++prev) {
                if (tags[prev] == tag) {
                    dup = true;
                    break;
                }
            }
            if (!dup) {
                tags[c] = tag;
                break;
            }
            ++j;
        }
    }
    return tags;
}

uint32_t Crc24(std::span<const unsigned char> data) noexcept
{
    uint32_t crc = 0x00b704ceU;
    for (unsigned char b : data) {
        crc ^= static_cast<uint32_t>(b) << 16;
        for (int i = 0; i < 8; ++i) {
            crc <<= 1;
            if (crc & 0x01000000U) crc ^= 0x01864cfbU;
        }
    }
    return crc & 0x00ffffffU;
}

std::string CanonJson(const UniValue& v)
{
    std::string out;
    CanonJsonInto(v, out);
    return out;
}

bool SealGarlicLayer(std::span<const unsigned char, 32> recipient_x_pub,
                     std::span<const unsigned char, 32> eph_x_sk,
                     std::span<const unsigned char, 12> nonce,
                     std::span<const unsigned char> plaintext,
                     std::vector<unsigned char>& sealed_out) noexcept
{
    std::array<unsigned char, 32> eph_x_pub{};
    pq::X25519PublicKey(eph_x_sk, eph_x_pub);

    std::array<unsigned char, 32> shared{};
    if (!pq::X25519SharedSecret(eph_x_sk, recipient_x_pub, shared)) {
        return false;
    }

    static constexpr char INFO[] = "flying-tomato-garlic-v1";
    std::array<unsigned char, 32> aead_key{};
    const bool ok = pq::HKDF_SHA256(
        shared, {},
        std::span<const unsigned char>(reinterpret_cast<const unsigned char*>(INFO), sizeof(INFO) - 1),
        aead_key);
    memory_cleanse(shared.data(), shared.size());
    if (!ok) return false;

    std::vector<unsigned char> ct;
    std::array<unsigned char, 16> tag{};
    Aes256GcmEncrypt(aead_key, nonce, {}, plaintext, ct, tag);
    memory_cleanse(aead_key.data(), aead_key.size());

    sealed_out.clear();
    sealed_out.reserve(32 + 12 + ct.size() + 16);
    sealed_out.insert(sealed_out.end(), eph_x_pub.begin(), eph_x_pub.end());
    sealed_out.insert(sealed_out.end(), nonce.begin(), nonce.end());
    sealed_out.insert(sealed_out.end(), ct.begin(), ct.end());
    sealed_out.insert(sealed_out.end(), tag.begin(), tag.end());
    return true;
}

bool PeelGarlicLayer(std::span<const unsigned char, 32> node_x_sk,
                     std::span<const unsigned char> sealed,
                     std::vector<unsigned char>& plaintext_out) noexcept
{
    if (sealed.size() < 32 + 12 + 16) return false;
    std::span<const unsigned char, 32> eph_x_pub(sealed.data(), 32);
    std::span<const unsigned char, 12> nonce(sealed.data() + 32, 12);
    const size_t ct_len = sealed.size() - 32 - 12 - 16;
    std::span<const unsigned char> ct(sealed.data() + 44, ct_len);
    std::span<const unsigned char, 16> tag(sealed.data() + 44 + ct_len, 16);

    std::array<unsigned char, 32> shared{};
    if (!pq::X25519SharedSecret(node_x_sk, eph_x_pub, shared)) {
        return false;
    }

    static constexpr char INFO[] = "flying-tomato-garlic-v1";
    std::array<unsigned char, 32> aead_key{};
    const bool hk_ok = pq::HKDF_SHA256(
        shared, {},
        std::span<const unsigned char>(reinterpret_cast<const unsigned char*>(INFO), sizeof(INFO) - 1),
        aead_key);
    memory_cleanse(shared.data(), shared.size());
    if (!hk_ok) return false;

    const bool dec_ok = Aes256GcmDecrypt(aead_key, nonce, {}, ct, tag, plaintext_out);
    memory_cleanse(aead_key.data(), aead_key.size());
    return dec_ok;
}

} // namespace tomato
