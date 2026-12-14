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

#include <crypto/pq/scrypt.h>

#include <crypto/common.h>
#include <crypto/hmac_sha256.h>
#include <support/cleanse.h>

#include <algorithm>
#include <array>
#include <bit>
#include <cstring>
#include <vector>

namespace pq {
namespace {

void PBKDF2_SHA256_SingleIter(std::span<const unsigned char> password,
                              std::span<const unsigned char> salt,
                              std::span<unsigned char> out) noexcept
{
    constexpr size_t HLEN = CHMAC_SHA256::OUTPUT_SIZE;
    std::array<unsigned char, HLEN> u{};
    size_t offset = 0;
    uint32_t block_idx = 1;

    while (offset < out.size()) {
        unsigned char idx_be[4];
        WriteBE32(idx_be, block_idx);
        CHMAC_SHA256(password.data(), password.size())
            .Write(salt.data(), salt.size())
            .Write(idx_be, 4)
            .Finalize(u.data());
        const size_t take = std::min(HLEN, out.size() - offset);
        std::memcpy(out.data() + offset, u.data(), take);
        offset += take;
        ++block_idx;
    }
    memory_cleanse(u.data(), u.size());
}

inline uint32_t R(uint32_t a, int b) noexcept { return std::rotl(a, b); }

void Salsa20_8(uint32_t B[16]) noexcept
{
    uint32_t x[16];
    std::memcpy(x, B, sizeof(x));

    for (int i = 0; i < 8; i += 2) {
        x[ 4] ^= R(x[ 0] + x[12],  7); x[ 8] ^= R(x[ 4] + x[ 0],  9);
        x[12] ^= R(x[ 8] + x[ 4], 13); x[ 0] ^= R(x[12] + x[ 8], 18);
        x[ 9] ^= R(x[ 5] + x[ 1],  7); x[13] ^= R(x[ 9] + x[ 5],  9);
        x[ 1] ^= R(x[13] + x[ 9], 13); x[ 5] ^= R(x[ 1] + x[13], 18);
        x[14] ^= R(x[10] + x[ 6],  7); x[ 2] ^= R(x[14] + x[10],  9);
        x[ 6] ^= R(x[ 2] + x[14], 13); x[10] ^= R(x[ 6] + x[ 2], 18);
        x[ 3] ^= R(x[15] + x[11],  7); x[ 7] ^= R(x[ 3] + x[15],  9);
        x[11] ^= R(x[ 7] + x[ 3], 13); x[15] ^= R(x[11] + x[ 7], 18);

        x[ 1] ^= R(x[ 0] + x[ 3],  7); x[ 2] ^= R(x[ 1] + x[ 0],  9);
        x[ 3] ^= R(x[ 2] + x[ 1], 13); x[ 0] ^= R(x[ 3] + x[ 2], 18);
        x[ 6] ^= R(x[ 5] + x[ 4],  7); x[ 7] ^= R(x[ 6] + x[ 5],  9);
        x[ 4] ^= R(x[ 7] + x[ 6], 13); x[ 5] ^= R(x[ 4] + x[ 7], 18);
        x[11] ^= R(x[10] + x[ 9],  7); x[ 8] ^= R(x[11] + x[10],  9);
        x[ 9] ^= R(x[ 8] + x[11], 13); x[10] ^= R(x[ 9] + x[ 8], 18);
        x[12] ^= R(x[15] + x[14],  7); x[13] ^= R(x[12] + x[15],  9);
        x[14] ^= R(x[13] + x[12], 13); x[15] ^= R(x[14] + x[13], 18);
    }
    for (int i = 0; i < 16; ++i) {
        B[i] += x[i];
    }
    memory_cleanse(x, sizeof(x));
}

void BlockMix(const uint32_t* B, uint32_t* Y, uint32_t r) noexcept
{
    uint32_t X[16];
    std::memcpy(X, B + (2 * r - 1) * 16, sizeof(X));
    for (uint32_t i = 0; i < 2 * r; ++i) {
        const uint32_t* Bi = B + i * 16;
        for (int k = 0; k < 16; ++k) X[k] ^= Bi[k];
        Salsa20_8(X);
        uint32_t* dst = ((i & 1U) == 0) ? (Y + (i / 2) * 16) : (Y + (r + i / 2) * 16);
        std::memcpy(dst, X, sizeof(X));
    }
    memory_cleanse(X, sizeof(X));
}

void ROMix(unsigned char* B_bytes, uint64_t N, uint32_t r,
           std::vector<uint32_t>& V, std::vector<uint32_t>& X, std::vector<uint32_t>& Y) noexcept
{
    const size_t block_words = static_cast<size_t>(32) * r;
    for (size_t k = 0; k < block_words; ++k) {
        X[k] = ReadLE32(B_bytes + k * 4);
    }

    for (uint64_t i = 0; i < N; ++i) {
        std::memcpy(V.data() + i * block_words, X.data(), block_words * sizeof(uint32_t));
        BlockMix(X.data(), Y.data(), r);
        X.swap(Y);
    }

    const uint64_t mask = N - 1;
    for (uint64_t i = 0; i < N; ++i) {
        // Integerify(X) mod N: first 64-bit LE word of last 64-byte subblock
        const size_t last_sub = (2 * static_cast<size_t>(r) - 1) * 16;
        const uint64_t j = (static_cast<uint64_t>(X[last_sub]) | (static_cast<uint64_t>(X[last_sub + 1]) << 32)) & mask;
        const uint32_t* Vj = V.data() + j * block_words;
        for (size_t k = 0; k < block_words; ++k) {
            X[k] ^= Vj[k];
        }
        BlockMix(X.data(), Y.data(), r);
        X.swap(Y);
    }

    for (size_t k = 0; k < block_words; ++k) {
        WriteLE32(B_bytes + k * 4, X[k]);
    }
}

} // namespace

bool Scrypt(std::span<const unsigned char> password,
            std::span<const unsigned char> salt,
            uint64_t N,
            uint32_t r,
            uint32_t p,
            std::span<unsigned char> out) noexcept
{
    if (out.empty() || N < 2 || (N & (N - 1)) != 0 || r == 0 || p == 0) {
        return false;
    }
    // Guard against memory exhaustion (> 512 MiB)
    const uint64_t block_bytes = 128ULL * r;
    if (block_bytes > (1ULL << 24) || N > (1ULL << 20)) return false;
    if (block_bytes * N > (512ULL << 20)) return false;
    if (block_bytes * p > (64ULL << 20)) return false;

    std::vector<unsigned char> B(static_cast<size_t>(block_bytes * p));
    PBKDF2_SHA256_SingleIter(password, salt, B);

    const size_t block_words = static_cast<size_t>(32) * r;
    std::vector<uint32_t> V(static_cast<size_t>(N) * block_words);
    std::vector<uint32_t> X(block_words);
    std::vector<uint32_t> Y(block_words);

    for (uint32_t i = 0; i < p; ++i) {
        ROMix(B.data() + static_cast<size_t>(i) * static_cast<size_t>(block_bytes), N, r, V, X, Y);
    }

    PBKDF2_SHA256_SingleIter(password, B, out);

    memory_cleanse(B.data(), B.size());
    memory_cleanse(V.data(), V.size() * sizeof(uint32_t));
    memory_cleanse(X.data(), X.size() * sizeof(uint32_t));
    memory_cleanse(Y.data(), Y.size() * sizeof(uint32_t));
    return true;
}

} // namespace pq
