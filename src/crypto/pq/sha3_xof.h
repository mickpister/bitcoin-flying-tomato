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

#ifndef BITCOIN_CRYPTO_PQ_SHA3_XOF_H
#define BITCOIN_CRYPTO_PQ_SHA3_XOF_H

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace pq {

/**
 * Generic Keccak-f[1600] sponge supporting FIPS 202 SHA3-256, SHA3-512,
 * SHAKE128, and SHAKE256 directly atop Bitcoin Core's KeccakF().
 */
template <size_t RATE_BYTES, unsigned char DOMAIN_SEP>
class KeccakSponge
{
    static_assert(RATE_BYTES > 0 && RATE_BYTES < 200 && (RATE_BYTES % 8) == 0);

private:
    uint64_t m_state[25]{};
    size_t m_pos{0};
    bool m_squeezing{false};

    void Permute() noexcept;

public:
    KeccakSponge() noexcept = default;
    ~KeccakSponge() noexcept;

    void Reset() noexcept;
    KeccakSponge& Absorb(std::span<const unsigned char> data) noexcept;
    void FinalizeAbsorb() noexcept;
    void Squeeze(std::span<unsigned char> out) noexcept;
};

using SHA3_256_Sponge = KeccakSponge<136, 0x06>;
using SHA3_512_Sponge = KeccakSponge<72, 0x06>;
using SHAKE128 = KeccakSponge<168, 0x1F>;
using SHAKE256 = KeccakSponge<136, 0x1F>;

void Sha3_256(std::span<const unsigned char> in, std::span<unsigned char, 32> out) noexcept;
void Sha3_512(std::span<const unsigned char> in, std::span<unsigned char, 64> out) noexcept;
void Shake128(std::span<const unsigned char> in, std::span<unsigned char> out) noexcept;
void Shake256(std::span<const unsigned char> in, std::span<unsigned char> out) noexcept;

} // namespace pq

#endif // BITCOIN_CRYPTO_PQ_SHA3_XOF_H
