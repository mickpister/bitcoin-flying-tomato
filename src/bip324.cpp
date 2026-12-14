// Copyright (c) 2023-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bip324.h>

#include <chainparams.h>
#include <crypto/chacha20.h>
#include <crypto/chacha20poly1305.h>
#include <crypto/hkdf_sha256_32.h>
#include <crypto/sha256.h>
#include <key.h>
#include <pubkey.h>
#include <random.h>
#include <span.h>
#include <support/cleanse.h>
#include <uint256.h>

#include <algorithm>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iterator>
#include <string>

BIP324Cipher::~BIP324Cipher() noexcept
{
    FinalizeClassical();
}

BIP324Cipher::BIP324Cipher(const CKey& key, std::span<const std::byte> ent32) noexcept
    : m_key(key)
{
    m_our_pubkey = m_key.EllSwiftCreate(ent32);
}

BIP324Cipher::BIP324Cipher(const CKey& key, const EllSwiftPubKey& pubkey) noexcept :
    m_key(key), m_our_pubkey(pubkey) {}

void BIP324Cipher::Initialize(const EllSwiftPubKey& their_pubkey, bool initiator, bool self_decrypt) noexcept
{
    // Determine salt (fixed string + network magic bytes)
    const auto& message_header = Params().MessageStart();
    std::string salt = std::string{"bitcoin_v2_shared_secret"} + std::string(std::begin(message_header), std::end(message_header));

    // Perform ECDH to derive shared secret.
    ECDHSecret ecdh_secret = m_key.ComputeBIP324ECDHSecret(their_pubkey, m_our_pubkey, initiator);
    m_their_pubkey = their_pubkey;
    m_ellswift_secret = ecdh_secret;

    // Derive encryption keys from shared secret, and initialize stream ciphers and AEADs.
    bool side = (initiator != self_decrypt);
    CHKDF_HMAC_SHA256_L32 hkdf(UCharCast(ecdh_secret.data()), ecdh_secret.size(), salt);
    std::array<std::byte, 32> hkdf_32_okm;
    hkdf.Expand32("initiator_L", UCharCast(hkdf_32_okm.data()));
    (side ? m_send_l_cipher : m_recv_l_cipher).emplace(hkdf_32_okm, REKEY_INTERVAL);
    hkdf.Expand32("initiator_P", UCharCast(hkdf_32_okm.data()));
    (side ? m_send_p_cipher : m_recv_p_cipher).emplace(hkdf_32_okm, REKEY_INTERVAL);
    hkdf.Expand32("responder_L", UCharCast(hkdf_32_okm.data()));
    (side ? m_recv_l_cipher : m_send_l_cipher).emplace(hkdf_32_okm, REKEY_INTERVAL);
    hkdf.Expand32("responder_P", UCharCast(hkdf_32_okm.data()));
    (side ? m_recv_p_cipher : m_send_p_cipher).emplace(hkdf_32_okm, REKEY_INTERVAL);

    // Derive garbage terminators from shared secret.
    hkdf.Expand32("garbage_terminators", UCharCast(hkdf_32_okm.data()));
    std::copy(std::begin(hkdf_32_okm), std::begin(hkdf_32_okm) + GARBAGE_TERMINATOR_LEN,
        (initiator ? m_send_garbage_terminator : m_recv_garbage_terminator).begin());
    std::copy(std::end(hkdf_32_okm) - GARBAGE_TERMINATOR_LEN, std::end(hkdf_32_okm),
        (initiator ? m_recv_garbage_terminator : m_send_garbage_terminator).begin());

    // Derive session id from shared secret.
    hkdf.Expand32("session_id", UCharCast(m_session_id.data()));

    // Wipe local copies and ephemeral classical key (m_ellswift_secret is wiped in UpgradeToHybridPQ / FinalizeClassical).
    memory_cleanse(ecdh_secret.data(), ecdh_secret.size());
    memory_cleanse(hkdf_32_okm.data(), sizeof(hkdf_32_okm));
    memory_cleanse(&hkdf, sizeof(hkdf));
    m_key = CKey();
}

void BIP324Cipher::FinalizeClassical() noexcept
{
    if (m_ellswift_secret) {
        memory_cleanse(m_ellswift_secret->data(), m_ellswift_secret->size());
        m_ellswift_secret.reset();
    }
}

bool BIP324Cipher::UpgradeToHybridPQ(std::span<const unsigned char, 32> x25519_pk_i,
                                     std::span<const unsigned char, 32> x25519_pk_r,
                                     std::span<const unsigned char, pq::MLKEM768_EK_SIZE> mlkem_ek_i,
                                     std::span<const unsigned char, pq::MLKEM768_CT_SIZE> mlkem_ct_r,
                                     std::span<const unsigned char, 32> x25519_shared,
                                     std::span<const unsigned char, 32> mlkem_shared,
                                     bool initiator,
                                     bool self_decrypt) noexcept
{
    if (!m_ellswift_secret || !(*this) || m_pq_active) return false;

    const auto& message_header = Params().MessageStart();
    const EllSwiftPubKey& ell_i = initiator ? m_our_pubkey : m_their_pubkey;
    const EllSwiftPubKey& ell_r = initiator ? m_their_pubkey : m_our_pubkey;

    // Transcript hash binds every public key & ciphertext across all 3 key-exchange groups
    static constexpr char TH_TAG[] = "bitcoin_v2_pq_transcript_v1";
    std::array<unsigned char, 32> th{};
    CSHA256()
        .Write(reinterpret_cast<const unsigned char*>(TH_TAG), sizeof(TH_TAG) - 1)
        .Write(message_header.data(), message_header.size())
        .Write(UCharCast(ell_i.data()), ell_i.size())
        .Write(UCharCast(ell_r.data()), ell_r.size())
        .Write(x25519_pk_i.data(), x25519_pk_i.size())
        .Write(x25519_pk_r.data(), x25519_pk_r.size())
        .Write(mlkem_ek_i.data(), mlkem_ek_i.size())
        .Write(mlkem_ct_r.data(), mlkem_ct_r.size())
        .Finalize(th.data());

    // Combined 96-byte IKM: ellswift_shared(32) || x25519_shared(32) || mlkem768_shared(32)
    std::array<unsigned char, 96> ikm{};
    std::memcpy(ikm.data(), UCharCast(m_ellswift_secret->data()), 32);
    std::memcpy(ikm.data() + 32, x25519_shared.data(), 32);
    std::memcpy(ikm.data() + 64, mlkem_shared.data(), 32);

    std::string salt = std::string{"bitcoin_v2_pq_tomato_shared_secret"} +
                       std::string(std::begin(message_header), std::end(message_header)) +
                       std::string(reinterpret_cast<const char*>(th.data()), th.size());

    bool side = (initiator != self_decrypt);
    CHKDF_HMAC_SHA256_L32 hkdf(ikm.data(), ikm.size(), salt);
    std::array<std::byte, 32> hkdf_32_okm{};
    hkdf.Expand32("pq_initiator_L", UCharCast(hkdf_32_okm.data()));
    (side ? m_send_l_cipher : m_recv_l_cipher).emplace(hkdf_32_okm, REKEY_INTERVAL);
    hkdf.Expand32("pq_initiator_P", UCharCast(hkdf_32_okm.data()));
    (side ? m_send_p_cipher : m_recv_p_cipher).emplace(hkdf_32_okm, REKEY_INTERVAL);
    hkdf.Expand32("pq_responder_L", UCharCast(hkdf_32_okm.data()));
    (side ? m_recv_l_cipher : m_send_l_cipher).emplace(hkdf_32_okm, REKEY_INTERVAL);
    hkdf.Expand32("pq_responder_P", UCharCast(hkdf_32_okm.data()));
    (side ? m_recv_p_cipher : m_send_p_cipher).emplace(hkdf_32_okm, REKEY_INTERVAL);
    hkdf.Expand32("pq_session_id", UCharCast(m_session_id.data()));

    m_pq_active = true;

    FinalizeClassical();
    memory_cleanse(ikm.data(), ikm.size());
    memory_cleanse(hkdf_32_okm.data(), hkdf_32_okm.size());
    memory_cleanse(&hkdf, sizeof(hkdf));
    return true;
}

void BIP324Cipher::Encrypt(std::span<const std::byte> contents, std::span<const std::byte> aad, bool ignore, std::span<std::byte> output) noexcept
{
    assert(output.size() == contents.size() + EXPANSION);

    // Encrypt length.
    std::byte len[LENGTH_LEN];
    len[0] = std::byte{(uint8_t)(contents.size() & 0xFF)};
    len[1] = std::byte{(uint8_t)((contents.size() >> 8) & 0xFF)};
    len[2] = std::byte{(uint8_t)((contents.size() >> 16) & 0xFF)};
    m_send_l_cipher->Crypt(len, output.first(LENGTH_LEN));

    // Encrypt plaintext.
    std::byte header[HEADER_LEN] = {ignore ? IGNORE_BIT : std::byte{0}};
    m_send_p_cipher->Encrypt(header, contents, aad, output.subspan(LENGTH_LEN));
}

uint32_t BIP324Cipher::DecryptLength(std::span<const std::byte> input) noexcept
{
    assert(input.size() == LENGTH_LEN);

    std::byte buf[LENGTH_LEN];
    // Decrypt length
    m_recv_l_cipher->Crypt(input, buf);
    // Convert to number.
    return uint32_t(buf[0]) + (uint32_t(buf[1]) << 8) + (uint32_t(buf[2]) << 16);
}

bool BIP324Cipher::Decrypt(std::span<const std::byte> input, std::span<const std::byte> aad, bool& ignore, std::span<std::byte> contents) noexcept
{
    assert(input.size() + LENGTH_LEN == contents.size() + EXPANSION);

    std::byte header[HEADER_LEN];
    if (!m_recv_p_cipher->Decrypt(input, aad, header, contents)) return false;

    ignore = (header[0] & IGNORE_BIT) == IGNORE_BIT;
    return true;
}
