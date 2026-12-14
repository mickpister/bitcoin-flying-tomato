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

#include <crypto/pq/hkdf_sha256.h>

#include <crypto/hmac_sha256.h>
#include <support/cleanse.h>

#include <algorithm>
#include <array>
#include <cstring>

namespace pq {

bool HKDF_SHA256(std::span<const unsigned char> ikm,
                 std::span<const unsigned char> salt,
                 std::span<const unsigned char> info,
                 std::span<unsigned char> out) noexcept
{
    constexpr size_t HASH_LEN = CHMAC_SHA256::OUTPUT_SIZE;
    if (out.empty() || out.size() > 255 * HASH_LEN) {
        return false;
    }

    // RFC 5869 Section 2.2: HKDF-Extract(salt, IKM)
    std::array<unsigned char, HASH_LEN> zero_salt{};
    const unsigned char* salt_ptr = salt.empty() ? zero_salt.data() : salt.data();
    const size_t salt_len = salt.empty() ? zero_salt.size() : salt.size();

    std::array<unsigned char, HASH_LEN> prk{};
    CHMAC_SHA256(salt_ptr, salt_len).Write(ikm.data(), ikm.size()).Finalize(prk.data());

    // RFC 5869 Section 2.3: HKDF-Expand(PRK, info, L)
    std::array<unsigned char, HASH_LEN> t{};
    size_t t_len = 0;
    size_t offset = 0;
    unsigned char counter = 1;

    while (offset < out.size()) {
        CHMAC_SHA256 hmac(prk.data(), prk.size());
        if (t_len > 0) {
            hmac.Write(t.data(), t_len);
        }
        if (!info.empty()) {
            hmac.Write(info.data(), info.size());
        }
        hmac.Write(&counter, 1);
        hmac.Finalize(t.data());
        t_len = HASH_LEN;

        const size_t take = std::min(HASH_LEN, out.size() - offset);
        std::memcpy(out.data() + offset, t.data(), take);
        offset += take;
        ++counter;
    }

    memory_cleanse(prk.data(), prk.size());
    memory_cleanse(t.data(), t.size());
    return true;
}

} // namespace pq
