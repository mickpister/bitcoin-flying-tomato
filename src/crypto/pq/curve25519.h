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

#ifndef BITCOIN_CRYPTO_PQ_CURVE25519_H
#define BITCOIN_CRYPTO_PQ_CURVE25519_H

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace pq {

inline constexpr size_t X25519_KEY_SIZE = 32;
inline constexpr size_t X25519_SHARED_SIZE = 32;
inline constexpr size_t ED25519_SECRET_SIZE = 32;
inline constexpr size_t ED25519_PUBKEY_SIZE = 32;
inline constexpr size_t ED25519_SIG_SIZE = 64;

/** RFC 7748 X25519 public key derivation from 32-byte scalar. */
void X25519PublicKey(std::span<const unsigned char, 32> sk,
                     std::span<unsigned char, 32> pk) noexcept;

/**
 * RFC 7748 X25519 Diffie-Hellman shared secret.
 * Returns false and zeroes `shared` if the result is the all-zero low-order
 * point (matching flying-tomato-full-node/dins-bridge.mjs).
 */
bool X25519SharedSecret(std::span<const unsigned char, 32> sk,
                        std::span<const unsigned char, 32> peer_pk,
                        std::span<unsigned char, 32> shared) noexcept;

/** RFC 8032 Ed25519 public key derivation from 32-byte seed. */
void Ed25519PublicKey(std::span<const unsigned char, 32> seed,
                      std::span<unsigned char, 32> pk) noexcept;

/**
 * Strict Ed25519 public key validation: canonical y < p, valid curve point,
 * torsion-free and non-small-order (matches flying-tomato-full-node/nodeid.mjs).
 */
bool Ed25519IsValidPublicKey(std::span<const unsigned char, 32> pk) noexcept;

/** RFC 8032 deterministic Ed25519 signing. */
void Ed25519Sign(std::span<const unsigned char> msg,
                 std::span<const unsigned char, 32> seed,
                 std::span<unsigned char, 64> sig) noexcept;

/**
 * Strict RFC 8032 Ed25519 verification (ZIP-215 disabled):
 * rejects non-canonical y >= p, non-canonical S >= L, and small/mixed-order
 * A or R points (exact parity with flying-tomato-full-node/nodeid.mjs).
 */
bool Ed25519VerifyStrict(std::span<const unsigned char> msg,
                         std::span<const unsigned char, 64> sig,
                         std::span<const unsigned char, 32> pk) noexcept;

} // namespace pq

#endif // BITCOIN_CRYPTO_PQ_CURVE25519_H
