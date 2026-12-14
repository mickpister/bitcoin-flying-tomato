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

#ifndef BITCOIN_CRYPTO_PQ_HKDF_SHA256_H
#define BITCOIN_CRYPTO_PQ_HKDF_SHA256_H

#include <cstddef>
#include <cstdint>
#include <span>

namespace pq {

/**
 * General multi-round RFC 5869 HKDF-SHA256 supporting arbitrary output lengths
 * up to 255 * 32 = 8160 bytes (needed for 48-byte SLH-DSA-SHA2-128f seeds and
 * 64-byte ML-KEM-768 seeds in exact parity with Flying Tomato).
 */
bool HKDF_SHA256(std::span<const unsigned char> ikm,
                 std::span<const unsigned char> salt,
                 std::span<const unsigned char> info,
                 std::span<unsigned char> out) noexcept;

} // namespace pq

#endif // BITCOIN_CRYPTO_PQ_HKDF_SHA256_H
