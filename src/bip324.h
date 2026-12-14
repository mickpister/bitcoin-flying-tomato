// Copyright (c) 2023-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_BIP324_H
#define BITCOIN_BIP324_H

#include <array>
#include <cstddef>
#include <optional>

#include <crypto/chacha20.h>
#include <crypto/chacha20poly1305.h>
#include <crypto/pq/ml_kem_768.h>
#include <key.h>
#include <pubkey.h>
#include <span.h>

inline constexpr unsigned BIP324_SHORTIDS_IMPLEMENTED{38};

/** The BIP324 packet cipher, encapsulating its key derivation, stream cipher, and AEAD. */
class BIP324Cipher
{
public:
    static constexpr unsigned SESSION_ID_LEN{32};
    static constexpr unsigned GARBAGE_TERMINATOR_LEN{16};
    static constexpr unsigned REKEY_INTERVAL{224};
    static constexpr unsigned LENGTH_LEN{3};
    static constexpr unsigned HEADER_LEN{1};
    static constexpr unsigned EXPANSION = LENGTH_LEN + HEADER_LEN + FSChaCha20Poly1305::EXPANSION;
    static constexpr std::byte IGNORE_BIT{0x80};

    // Hybrid BIP-324-PQ (v2-pq-tomato) VERSION packet extension framing:
    // Initiator: "TMPQ" (4B) || 0x01 (1B) || X25519_pk_I (32B) || ML-KEM-768_ek_I (1184B) = 1221 B
    // Responder: "TMPQ" (4B) || 0x01 (1B) || X25519_pk_R (32B) || ML-KEM-768_ct_R (1088B) = 1125 B
    static constexpr std::array<unsigned char, 5> PQ_VERSION_HEADER = {'T', 'M', 'P', 'Q', 0x01};
    static constexpr size_t PQ_INITIATOR_VERSION_LEN = 5 + 32 + pq::MLKEM768_EK_SIZE; // 1221
    static constexpr size_t PQ_RESPONDER_VERSION_LEN = 5 + 32 + pq::MLKEM768_CT_SIZE; // 1125

private:
    std::optional<FSChaCha20> m_send_l_cipher;
    std::optional<FSChaCha20> m_recv_l_cipher;
    std::optional<FSChaCha20Poly1305> m_send_p_cipher;
    std::optional<FSChaCha20Poly1305> m_recv_p_cipher;

    CKey m_key;
    EllSwiftPubKey m_our_pubkey;
    EllSwiftPubKey m_their_pubkey;
    std::optional<ECDHSecret> m_ellswift_secret;
    bool m_pq_active{false};

    std::array<std::byte, SESSION_ID_LEN> m_session_id;
    std::array<std::byte, GARBAGE_TERMINATOR_LEN> m_send_garbage_terminator;
    std::array<std::byte, GARBAGE_TERMINATOR_LEN> m_recv_garbage_terminator;

public:
    /** No default constructor; keys must be provided to create a BIP324Cipher. */
    BIP324Cipher() = delete;
    ~BIP324Cipher() noexcept;

    /** Initialize a BIP324 cipher with specified key and encoding entropy (testing only). */
    BIP324Cipher(const CKey& key, std::span<const std::byte> ent32) noexcept;

    /** Initialize a BIP324 cipher with specified key (testing only). */
    BIP324Cipher(const CKey& key, const EllSwiftPubKey& pubkey) noexcept;

    /** Retrieve our public key. */
    const EllSwiftPubKey& GetOurPubKey() const noexcept { return m_our_pubkey; }

    /** Initialize when the other side's public key is received. Can only be called once.
     *
     * initiator is set to true if we are the initiator establishing the v2 P2P connection.
     * self_decrypt is only for testing, and swaps encryption/decryption keys, so that encryption
     * and decryption can be tested without knowing the other side's private key.
     */
    void Initialize(const EllSwiftPubKey& their_pubkey, bool initiator, bool self_decrypt = false) noexcept;

    /**
     * Upgrade an initialized classical BIP-324 cipher to hybrid post-quantum
     * EllSwift + X25519 + ML-KEM-768 (v2-pq-tomato), re-keying all 4 forward-secure
     * ciphers and session_id with full transcript binding, then cleansing all secrets.
     */
    bool UpgradeToHybridPQ(std::span<const unsigned char, 32> x25519_pk_i,
                           std::span<const unsigned char, 32> x25519_pk_r,
                           std::span<const unsigned char, pq::MLKEM768_EK_SIZE> mlkem_ek_i,
                           std::span<const unsigned char, pq::MLKEM768_CT_SIZE> mlkem_ct_r,
                           std::span<const unsigned char, 32> x25519_shared,
                           std::span<const unsigned char, 32> mlkem_shared,
                           bool initiator,
                           bool self_decrypt = false) noexcept;

    /** Cleanse retained EllSwift secret when staying on classical BIP-324 v2 (stock peer fallback). */
    void FinalizeClassical() noexcept;

    /** Whether hybrid post-quantum re-keying (v2-pq-tomato) is active. */
    bool IsPQActive() const noexcept { return m_pq_active; }

    /** Determine whether this cipher is fully initialized. */
    explicit operator bool() const noexcept { return m_send_l_cipher.has_value(); }

    /** Encrypt a packet. Only after Initialize().
     *
     * It must hold that output.size() == contents.size() + EXPANSION.
     */
    void Encrypt(std::span<const std::byte> contents, std::span<const std::byte> aad, bool ignore, std::span<std::byte> output) noexcept;

    /** Decrypt the length of a packet. Only after Initialize().
     *
     * It must hold that input.size() == LENGTH_LEN.
     */
    unsigned DecryptLength(std::span<const std::byte> input) noexcept;

    /** Decrypt a packet. Only after Initialize().
     *
     * It must hold that input.size() + LENGTH_LEN == contents.size() + EXPANSION.
     * Contents.size() must equal the length returned by DecryptLength.
     */
    bool Decrypt(std::span<const std::byte> input, std::span<const std::byte> aad, bool& ignore, std::span<std::byte> contents) noexcept;

    /** Get the Session ID. Only after Initialize(). */
    std::span<const std::byte> GetSessionID() const noexcept { return m_session_id; }

    /** Get the Garbage Terminator to send. Only after Initialize(). */
    std::span<const std::byte> GetSendGarbageTerminator() const noexcept { return m_send_garbage_terminator; }

    /** Get the expected Garbage Terminator to receive. Only after Initialize(). */
    std::span<const std::byte> GetReceiveGarbageTerminator() const noexcept { return m_recv_garbage_terminator; }
};

#endif // BITCOIN_BIP324_H
