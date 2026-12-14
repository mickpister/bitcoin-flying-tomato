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

#ifndef BITCOIN_TOMATO_CRYPTO_EXT_H
#define BITCOIN_TOMATO_CRYPTO_EXT_H

#include <crypto/pq/ml_kem_768.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

class UniValue;

namespace tomato {

inline constexpr size_t AES256_GCM_KEY_SIZE   = 32;
inline constexpr size_t AES256_GCM_NONCE_SIZE = 12;
inline constexpr size_t AES256_GCM_TAG_SIZE   = 16;

/**
 * Constant-time NIST SP 800-38D AES-256-GCM encryption built atop Bitcoin Core's ctaes.
 * Outputs `ciphertext` (same length as `plaintext`) and 16-byte authentication `tag_out`.
 */
bool Aes256GcmEncrypt(std::span<const unsigned char, AES256_GCM_KEY_SIZE> key,
                      std::span<const unsigned char, AES256_GCM_NONCE_SIZE> nonce,
                      std::span<const unsigned char> aad,
                      std::span<const unsigned char> plaintext,
                      std::vector<unsigned char>& ciphertext_out,
                      std::array<unsigned char, AES256_GCM_TAG_SIZE>& tag_out) noexcept;

/**
 * Constant-time NIST SP 800-38D AES-256-GCM decryption & tag verification.
 * Returns false and clears `plaintext_out` on authentication tag mismatch.
 */
bool Aes256GcmDecrypt(std::span<const unsigned char, AES256_GCM_KEY_SIZE> key,
                      std::span<const unsigned char, AES256_GCM_NONCE_SIZE> nonce,
                      std::span<const unsigned char> aad,
                      std::span<const unsigned char> ciphertext,
                      std::span<const unsigned char, AES256_GCM_TAG_SIZE> tag,
                      std::vector<unsigned char>& plaintext_out) noexcept;

/** AES-256-CTR stream XOR (used for 3-hop telescoping garlic circuits). */
void Aes256CtrXor(std::span<const unsigned char, 32> key,
                  std::span<const unsigned char, 16> iv_counter,
                  std::span<const unsigned char> input,
                  std::vector<unsigned char>& output) noexcept;

/** RFC 5869 HKDF-SHA512 (exact parity with @noble/hashes hkdf(sha512, ...)). */
bool HkdfSha512(std::span<const unsigned char> ikm,
                std::span<const unsigned char> salt,
                std::span<const unsigned char> info,
                std::span<unsigned char> out) noexcept;

/** Exact Flying Tomato nodeChildOf(edPub) = SHA-512("flying-tomato/node/v1\0" || edPub[32]). */
std::array<unsigned char, 64> NodeChildOf(std::span<const unsigned char, 32> ed_pub) noexcept;

/** Exact Flying Tomato deriveBridgeKemFromEdSecret (HKDF-SHA256 -> 64B seed -> ML-KEM-768). */
bool DeriveBridgeKemFromEdSecret(std::span<const unsigned char, 32> ed_secret,
                                 std::array<unsigned char, pq::MLKEM768_EK_SIZE>& ek_out,
                                 std::array<unsigned char, pq::MLKEM768_DK_SIZE>& dk_out) noexcept;

/**
 * Derive 6 unique rotating 16-bit PRF lane tags (classes 0..5) for `(link_key, epoch, round)`
 * 100% byte-identical to flying-tomato-full-node/distributed.mjs:deriveRoundLaneTags.
 * Ensures hidden local dispositions (0xeadd/0xe9dc/0x1098) NEVER appear on the wire.
 */
std::array<uint16_t, 6> DeriveRoundLaneTags(std::span<const unsigned char, 32> link_key,
                                            uint64_t epoch,
                                            uint64_t round) noexcept;

/** RFC-4880 CRC-24 (polynomial 0x1864cfb, init 0xb704ce) matching dins-cert.mjs. */
uint32_t Crc24(std::span<const unsigned char> data) noexcept;

/** Recursive sorted-key canonical JSON matching flying-tomato-full-node/contract.mjs:canon(). */
std::string CanonJson(const UniValue& v);

/**
 * Seal one garlic hop layer (ephemeral X25519 + HKDF-SHA256 "flying-tomato-garlic-v1" + AES-256-GCM).
 * Wire format: eph_x_pub[32] || nonce[12] || ct[N] || tag[16].
 */
bool SealGarlicLayer(std::span<const unsigned char, 32> recipient_x_pub,
                     std::span<const unsigned char, 32> eph_x_sk,
                     std::span<const unsigned char, 12> nonce,
                     std::span<const unsigned char> plaintext,
                     std::vector<unsigned char>& sealed_out) noexcept;

/** Peel one garlic hop layer with the node's X25519 secret key. */
bool PeelGarlicLayer(std::span<const unsigned char, 32> node_x_sk,
                     std::span<const unsigned char> sealed,
                     std::vector<unsigned char>& plaintext_out) noexcept;

} // namespace tomato

#endif // BITCOIN_TOMATO_CRYPTO_EXT_H
