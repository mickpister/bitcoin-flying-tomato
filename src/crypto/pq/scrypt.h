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

#ifndef BITCOIN_CRYPTO_PQ_SCRYPT_H
#define BITCOIN_CRYPTO_PQ_SCRYPT_H

#include <cstddef>
#include <cstdint>
#include <span>

namespace pq {

/**
 * RFC 7914 scrypt key derivation (PBKDF2-HMAC-SHA256 + Salsa20/8 + ROMix).
 * Used for blinded DINS .tomato token derivation (N=16384, r=8, p=1, dkLen=32)
 * in exact parity with flying-tomato-full-node/dins-cert.mjs & contract.mjs.
 */
bool Scrypt(std::span<const unsigned char> password,
            std::span<const unsigned char> salt,
            uint64_t N,
            uint32_t r,
            uint32_t p,
            std::span<unsigned char> out) noexcept;

} // namespace pq

#endif // BITCOIN_CRYPTO_PQ_SCRYPT_H
