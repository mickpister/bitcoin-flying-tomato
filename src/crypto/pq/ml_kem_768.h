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

#ifndef BITCOIN_CRYPTO_PQ_ML_KEM_768_H
#define BITCOIN_CRYPTO_PQ_ML_KEM_768_H

#include <cstddef>
#include <cstdint>
#include <span>

namespace pq {

// NIST FIPS 203 ML-KEM-768 parameter sizes
inline constexpr size_t MLKEM768_SEED_SIZE = 64;   // d (32B) || z (32B)
inline constexpr size_t MLKEM768_EK_SIZE   = 1184; // Encapsulation key
inline constexpr size_t MLKEM768_DK_SIZE   = 2400; // Decapsulation key
inline constexpr size_t MLKEM768_CT_SIZE   = 1088; // Ciphertext
inline constexpr size_t MLKEM768_SS_SIZE   = 32;   // Shared secret
inline constexpr size_t MLKEM768_MSG_SIZE  = 32;   // Randomness m for Encaps

/** FIPS 203 Section 7.2 Encapsulation key modulus check (all 12-bit coeffs < 3329). */
bool MLKem768ValidateEK(std::span<const unsigned char, MLKEM768_EK_SIZE> ek) noexcept;

/** FIPS 203 Algorithm 19 ML-KEM.KeyGen_internal(d, z) from 64-byte seed (d || z). */
void MLKem768KeyGen(std::span<const unsigned char, MLKEM768_SEED_SIZE> seed,
                    std::span<unsigned char, MLKEM768_EK_SIZE> ek,
                    std::span<unsigned char, MLKEM768_DK_SIZE> dk) noexcept;

/**
 * FIPS 203 Algorithm 20 ML-KEM.Encaps_internal(ek, m).
 * Returns false if `ek` fails FIPS 203 modulus validation.
 */
bool MLKem768Encaps(std::span<const unsigned char, MLKEM768_EK_SIZE> ek,
                    std::span<const unsigned char, MLKEM768_MSG_SIZE> m,
                    std::span<unsigned char, MLKEM768_CT_SIZE> ct,
                    std::span<unsigned char, MLKEM768_SS_SIZE> ss) noexcept;

/**
 * FIPS 203 Algorithm 21 ML-KEM.Decaps_internal(dk, ct).
 * Constant-time Fujisaki-Okamoto implicit rejection via conditional move.
 */
bool MLKem768Decaps(std::span<const unsigned char, MLKEM768_CT_SIZE> ct,
                    std::span<const unsigned char, MLKEM768_DK_SIZE> dk,
                    std::span<unsigned char, MLKEM768_SS_SIZE> ss) noexcept;

} // namespace pq

#endif // BITCOIN_CRYPTO_PQ_ML_KEM_768_H
