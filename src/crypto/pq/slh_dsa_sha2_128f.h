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

#ifndef BITCOIN_CRYPTO_PQ_SLH_DSA_SHA2_128F_H
#define BITCOIN_CRYPTO_PQ_SLH_DSA_SHA2_128F_H

#include <cstddef>
#include <cstdint>
#include <span>

namespace pq {

// NIST FIPS 205 SLH-DSA-SHA2-128f parameter sizes (Category 1, n=16, h=66, d=22, a=6, k=33, w=16)
inline constexpr size_t SLHDSA128F_SEED_SIZE = 48;    // SK.seed(16) || SK.prf(16) || PK.seed(16)
inline constexpr size_t SLHDSA128F_PK_SIZE   = 32;    // PK.seed(16) || PK.root(16)
inline constexpr size_t SLHDSA128F_SK_SIZE   = 64;    // SK.seed(16) || SK.prf(16) || PK.seed(16) || PK.root(16)
inline constexpr size_t SLHDSA128F_SIG_SIZE  = 17088; // R(16) || FORS(3696) || HT(13376)

/** FIPS 205 Algorithm 18 slh_keygen_internal(SK.seed, SK.prf, PK.seed). */
void SlhDsa128fKeyGen(std::span<const unsigned char, SLHDSA128F_SEED_SIZE> seed,
                      std::span<unsigned char, SLHDSA128F_PK_SIZE> pk,
                      std::span<unsigned char, SLHDSA128F_SK_SIZE> sk) noexcept;

/**
 * FIPS 205 Algorithm 22 slh_sign(M, ctx, SK) in deterministic mode (opt_rand = PK.seed)
 * or hedged mode when `opt_rand` (16B) is non-empty.
 * Pure mode prepends domain separator 0x00 || len(ctx) || ctx || M (matching @noble/post-quantum).
 */
bool SlhDsa128fSign(std::span<const unsigned char> msg,
                    std::span<const unsigned char, SLHDSA128F_SK_SIZE> sk,
                    std::span<unsigned char, SLHDSA128F_SIG_SIZE> sig,
                    std::span<const unsigned char> ctx = {},
                    std::span<const unsigned char> opt_rand = {}) noexcept;

/**
 * FIPS 205 Algorithm 24 slh_verify(M, SIG, ctx, PK).
 * Pure mode prepends domain separator 0x00 || len(ctx) || ctx || M (matching @noble/post-quantum).
 */
bool SlhDsa128fVerify(std::span<const unsigned char> msg,
                      std::span<const unsigned char, SLHDSA128F_SIG_SIZE> sig,
                      std::span<const unsigned char, SLHDSA128F_PK_SIZE> pk,
                      std::span<const unsigned char> ctx = {}) noexcept;

} // namespace pq

#endif // BITCOIN_CRYPTO_PQ_SLH_DSA_SHA2_128F_H
