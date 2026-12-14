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

#include <crypto/pq/sha3_xof.h>

#include <crypto/common.h>
#include <crypto/sha3.h>
#include <support/cleanse.h>

#include <algorithm>
#include <cstring>

namespace pq {

template <size_t RATE_BYTES, unsigned char DOMAIN_SEP>
KeccakSponge<RATE_BYTES, DOMAIN_SEP>::~KeccakSponge() noexcept
{
    memory_cleanse(m_state, sizeof(m_state));
}

template <size_t RATE_BYTES, unsigned char DOMAIN_SEP>
void KeccakSponge<RATE_BYTES, DOMAIN_SEP>::Reset() noexcept
{
    memory_cleanse(m_state, sizeof(m_state));
    m_pos = 0;
    m_squeezing = false;
}

template <size_t RATE_BYTES, unsigned char DOMAIN_SEP>
void KeccakSponge<RATE_BYTES, DOMAIN_SEP>::Permute() noexcept
{
    KeccakF(m_state);
    m_pos = 0;
}

template <size_t RATE_BYTES, unsigned char DOMAIN_SEP>
KeccakSponge<RATE_BYTES, DOMAIN_SEP>&
KeccakSponge<RATE_BYTES, DOMAIN_SEP>::Absorb(std::span<const unsigned char> data) noexcept
{
    if (m_squeezing) Reset();
    size_t i = 0;
    while (i < data.size()) {
        const size_t lane = m_pos >> 3;
        const size_t shift = (m_pos & 7U) << 3;
        m_state[lane] ^= static_cast<uint64_t>(data[i]) << shift;
        ++m_pos;
        ++i;
        if (m_pos == RATE_BYTES) {
            Permute();
        }
    }
    return *this;
}

template <size_t RATE_BYTES, unsigned char DOMAIN_SEP>
void KeccakSponge<RATE_BYTES, DOMAIN_SEP>::FinalizeAbsorb() noexcept
{
    if (m_squeezing) return;
    // Domain separation byte at current position
    m_state[m_pos >> 3] ^= static_cast<uint64_t>(DOMAIN_SEP) << ((m_pos & 7U) << 3);
    // Final padding bit (0x80) at last byte of rate
    m_state[(RATE_BYTES - 1) >> 3] ^= uint64_t{0x80} << (((RATE_BYTES - 1) & 7U) << 3);
    Permute();
    m_squeezing = true;
}

template <size_t RATE_BYTES, unsigned char DOMAIN_SEP>
void KeccakSponge<RATE_BYTES, DOMAIN_SEP>::Squeeze(std::span<unsigned char> out) noexcept
{
    if (!m_squeezing) FinalizeAbsorb();
    size_t i = 0;
    while (i < out.size()) {
        if (m_pos == RATE_BYTES) {
            Permute();
        }
        const size_t lane = m_pos >> 3;
        const size_t shift = (m_pos & 7U) << 3;
        out[i] = static_cast<unsigned char>((m_state[lane] >> shift) & 0xFFU);
        ++m_pos;
        ++i;
    }
}

template class KeccakSponge<136, 0x06>;
template class KeccakSponge<72, 0x06>;
template class KeccakSponge<168, 0x1F>;
template class KeccakSponge<136, 0x1F>;

void Sha3_256(std::span<const unsigned char> in, std::span<unsigned char, 32> out) noexcept
{
    SHA3_256_Sponge s;
    s.Absorb(in);
    s.Squeeze(out);
}

void Sha3_512(std::span<const unsigned char> in, std::span<unsigned char, 64> out) noexcept
{
    SHA3_512_Sponge s;
    s.Absorb(in);
    s.Squeeze(out);
}

void Shake128(std::span<const unsigned char> in, std::span<unsigned char> out) noexcept
{
    SHAKE128 s;
    s.Absorb(in);
    s.Squeeze(out);
}

void Shake256(std::span<const unsigned char> in, std::span<unsigned char> out) noexcept
{
    SHAKE256 s;
    s.Absorb(in);
    s.Squeeze(out);
}

} // namespace pq
