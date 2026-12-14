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

#include <crypto/pq/slh_dsa_sha2_128f.h>

#include <crypto/common.h>
#include <crypto/hmac_sha256.h>
#include <crypto/sha256.h>
#include <support/cleanse.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <vector>

namespace pq {
namespace {

constexpr size_t N = 16;
constexpr size_t D = 22;          // h = D * HP = 66
constexpr size_t HP = 3;          // 8 leaves per XMSS tree
constexpr size_t A = 6;           // FORS tree height = 6 (64 leaves per FORS tree)
constexpr size_t K_FORS = 33;     // Number of FORS trees
constexpr size_t W = 16;          // Winternitz parameter (lg_w = 4)
constexpr size_t WOTS_LEN = 35;   // len1(32) + len2(3)
constexpr size_t DIGEST_M = 34;   // 25 (FORS) + 8 (idx_tree) + 1 (idx_leaf)

// FIPS 205 Table 1 Address Types
constexpr uint32_t ADRS_WOTS_HASH  = 0;
constexpr uint32_t ADRS_WOTS_PK    = 1;
constexpr uint32_t ADRS_TREE       = 2;
constexpr uint32_t ADRS_FORS_TREE  = 3;
constexpr uint32_t ADRS_FORS_ROOTS = 4;
constexpr uint32_t ADRS_WOTS_PRF   = 5;
constexpr uint32_t ADRS_FORS_PRF   = 6;

// Compressed 22-byte SHA2 ADRS^c (FIPS 205 Section 11.2):
// [0]     = layer (1B)
// [1..8]  = tree  (8B BE)
// [9]     = type  (1B)
// [10..13]= word0 (keypair / padding / 0, 4B BE)
// [14..17]= word1 (chain / treeHeight, 4B BE)
// [18..21]= word2 (hash / treeIndex, 4B BE)
struct AdrsC {
    std::array<unsigned char, 22> b{};

    void SetLayer(uint32_t v) noexcept { b[0] = static_cast<unsigned char>(v & 0xFF); }
    void SetTree(uint64_t v) noexcept { WriteBE64(b.data() + 1, v); }
    void SetTypeAndClear(uint32_t t) noexcept
    {
        b[9] = static_cast<unsigned char>(t & 0xFF);
        std::memset(b.data() + 10, 0, 12);
    }
    void SetKeyPair(uint32_t v) noexcept { WriteBE32(b.data() + 10, v); }
    void SetChain(uint32_t v) noexcept { WriteBE32(b.data() + 14, v); }
    void SetTreeHeight(uint32_t v) noexcept { WriteBE32(b.data() + 14, v); }
    void SetHash(uint32_t v) noexcept { WriteBE32(b.data() + 18, v); }
    void SetTreeIndex(uint32_t v) noexcept { WriteBE32(b.data() + 18, v); }

    uint32_t GetKeyPair() const noexcept { return ReadBE32(b.data() + 10); }
    uint32_t GetTreeIndex() const noexcept { return ReadBE32(b.data() + 18); }
};

struct Sha2Ctx {
    CSHA256 pk_seed_padded; // Pre-absorbed PK.seed(16) || 0x00(48) = 1 SHA-256 block
    std::array<unsigned char, N> pk_seed{};

    explicit Sha2Ctx(const unsigned char* seed) noexcept
    {
        std::memcpy(pk_seed.data(), seed, N);
        unsigned char block[64]{};
        std::memcpy(block, seed, N);
        pk_seed_padded.Write(block, 64);
    }

    // F / H / T_l / PRF: Trunc_16(SHA-256(PK.seed || zeros[48] || ADRS^c || data))
    void HashTweak(const AdrsC& adrs, const unsigned char* data, size_t len, unsigned char out[N]) const noexcept
    {
        CSHA256 h = pk_seed_padded;
        h.Write(adrs.b.data(), adrs.b.size());
        h.Write(data, len);
        unsigned char full[32];
        h.Finalize(full);
        std::memcpy(out, full, N);
    }

    void HashPair(const AdrsC& adrs, const unsigned char left[N], const unsigned char right[N], unsigned char out[N]) const noexcept
    {
        CSHA256 h = pk_seed_padded;
        h.Write(adrs.b.data(), adrs.b.size());
        h.Write(left, N);
        h.Write(right, N);
        unsigned char full[32];
        h.Finalize(full);
        std::memcpy(out, full, N);
    }
};

// MGF1-SHA-256
void Mgf1Sha256(std::span<const unsigned char> seed, std::span<unsigned char> out) noexcept
{
    size_t offset = 0;
    uint32_t ctr = 0;
    unsigned char buf[32];
    unsigned char cbe[4];
    while (offset < out.size()) {
        WriteBE32(cbe, ctr++);
        CSHA256().Write(seed.data(), seed.size()).Write(cbe, 4).Finalize(buf);
        const size_t take = std::min(size_t{32}, out.size() - offset);
        std::memcpy(out.data() + offset, buf, take);
        offset += take;
    }
}

// H_msg(R, PK.seed, PK.root, M') -> 34 bytes
void HMsg(const unsigned char R[N],
          const unsigned char pk_seed[N],
          const unsigned char pk_root[N],
          unsigned char ctx_len_byte,
          std::span<const unsigned char> ctx,
          std::span<const unsigned char> msg,
          unsigned char out[DIGEST_M]) noexcept
{
    unsigned char inner_hash[32];
    const unsigned char domain_sep = 0x00;
    CSHA256()
        .Write(R, N)
        .Write(pk_seed, N)
        .Write(pk_root, N)
        .Write(&domain_sep, 1)
        .Write(&ctx_len_byte, 1)
        .Write(ctx.data(), ctx.size())
        .Write(msg.data(), msg.size())
        .Finalize(inner_hash);

    unsigned char mgf_seed[N + N + 32];
    std::memcpy(mgf_seed, R, N);
    std::memcpy(mgf_seed + N, pk_seed, N);
    std::memcpy(mgf_seed + 2 * N, inner_hash, 32);
    Mgf1Sha256(mgf_seed, std::span<unsigned char>(out, DIGEST_M));
}

// PRF_msg(SK.prf, opt_rand, M') -> 16 bytes
void PrfMsg(const unsigned char sk_prf[N],
            const unsigned char opt_rand[N],
            unsigned char ctx_len_byte,
            std::span<const unsigned char> ctx,
            std::span<const unsigned char> msg,
            unsigned char out[N]) noexcept
{
    unsigned char full[32];
    const unsigned char domain_sep = 0x00;
    CHMAC_SHA256(sk_prf, N)
        .Write(opt_rand, N)
        .Write(&domain_sep, 1)
        .Write(&ctx_len_byte, 1)
        .Write(ctx.data(), ctx.size())
        .Write(msg.data(), msg.size())
        .Finalize(full);
    std::memcpy(out, full, N);
    memory_cleanse(full, sizeof(full));
}

// FIPS 205 Algorithm 5: chain(X, i, s, PK.seed, ADRS)
void WotsChain(const Sha2Ctx& ctx, unsigned char val[N], uint32_t start, uint32_t steps, AdrsC& adrs) noexcept
{
    for (uint32_t j = start; j < start + steps; ++j) {
        adrs.SetHash(j);
        ctx.HashTweak(adrs, val, N, val);
    }
}

// Compute 35 base-16 WOTS+ digits (32 message nibbles + 3 checksum nibbles)
void WotsChainLengths(const unsigned char msg[N], uint32_t lengths[WOTS_LEN]) noexcept
{
    uint32_t csum = 0;
    for (size_t i = 0; i < N; ++i) {
        lengths[2 * i] = (msg[i] >> 4) & 0x0F;
        lengths[2 * i + 1] = msg[i] & 0x0F;
        csum += (W - 1) - lengths[2 * i];
        csum += (W - 1) - lengths[2 * i + 1];
    }
    // csum << 4 -> 3 base-16 digits (12 bits)
    lengths[32] = (csum >> 8) & 0x0F;
    lengths[33] = (csum >> 4) & 0x0F;
    lengths[34] = csum & 0x0F;
}

// FIPS 205 Algorithm 6: wots_pkGen(SK.seed, PK.seed, ADRS)
void WotsPkGen(const Sha2Ctx& ctx, const unsigned char sk_seed[N], const AdrsC& base_adrs, unsigned char pk_out[N]) noexcept
{
    AdrsC sk_adrs = base_adrs;
    sk_adrs.SetTypeAndClear(ADRS_WOTS_PRF);
    sk_adrs.SetKeyPair(base_adrs.GetKeyPair());

    AdrsC hash_adrs = base_adrs;
    unsigned char tmp[WOTS_LEN * N];
    for (uint32_t i = 0; i < WOTS_LEN; ++i) {
        sk_adrs.SetChain(i);
        unsigned char* slot = tmp + i * N;
        ctx.HashTweak(sk_adrs, sk_seed, N, slot);
        hash_adrs.SetChain(i);
        WotsChain(ctx, slot, 0, W - 1, hash_adrs);
    }

    AdrsC pk_adrs = base_adrs;
    pk_adrs.SetTypeAndClear(ADRS_WOTS_PK);
    pk_adrs.SetKeyPair(base_adrs.GetKeyPair());
    ctx.HashTweak(pk_adrs, tmp, sizeof(tmp), pk_out);
    memory_cleanse(tmp, sizeof(tmp));
}

// FIPS 205 Algorithm 7: wots_sign(M, SK.seed, PK.seed, ADRS)
void WotsSign(const Sha2Ctx& ctx, const unsigned char msg[N], const unsigned char sk_seed[N],
              const AdrsC& base_adrs, unsigned char sig_out[WOTS_LEN * N]) noexcept
{
    uint32_t lengths[WOTS_LEN];
    WotsChainLengths(msg, lengths);

    AdrsC sk_adrs = base_adrs;
    sk_adrs.SetTypeAndClear(ADRS_WOTS_PRF);
    sk_adrs.SetKeyPair(base_adrs.GetKeyPair());

    AdrsC hash_adrs = base_adrs;
    for (uint32_t i = 0; i < WOTS_LEN; ++i) {
        sk_adrs.SetChain(i);
        unsigned char* slot = sig_out + i * N;
        ctx.HashTweak(sk_adrs, sk_seed, N, slot);
        hash_adrs.SetChain(i);
        WotsChain(ctx, slot, 0, lengths[i], hash_adrs);
    }
}

// FIPS 205 Algorithm 8: wots_pkFromSig(sig, M, PK.seed, ADRS)
void WotsPkFromSig(const Sha2Ctx& ctx, const unsigned char sig[WOTS_LEN * N], const unsigned char msg[N],
                   const AdrsC& base_adrs, unsigned char pk_out[N]) noexcept
{
    uint32_t lengths[WOTS_LEN];
    WotsChainLengths(msg, lengths);

    AdrsC hash_adrs = base_adrs;
    unsigned char tmp[WOTS_LEN * N];
    for (uint32_t i = 0; i < WOTS_LEN; ++i) {
        unsigned char* slot = tmp + i * N;
        std::memcpy(slot, sig + i * N, N);
        hash_adrs.SetChain(i);
        WotsChain(ctx, slot, lengths[i], (W - 1) - lengths[i], hash_adrs);
    }

    AdrsC pk_adrs = base_adrs;
    pk_adrs.SetTypeAndClear(ADRS_WOTS_PK);
    pk_adrs.SetKeyPair(base_adrs.GetKeyPair());
    ctx.HashTweak(pk_adrs, tmp, sizeof(tmp), pk_out);
}

// FIPS 205 Algorithm 9: xmss_node (for HP=3, tree has only 8 leaves -> compute directly & cleanly)
void XmssTree(const Sha2Ctx& ctx, const unsigned char sk_seed[N], const AdrsC& tree_base,
              uint32_t idx_leaf, unsigned char root_out[N], unsigned char* auth_out) noexcept
{
    constexpr size_t LEAVES = 1U << HP; // 8
    unsigned char nodes[2 * LEAVES][N];

    for (uint32_t i = 0; i < LEAVES; ++i) {
        AdrsC leaf_adrs = tree_base;
        leaf_adrs.SetTypeAndClear(ADRS_WOTS_HASH);
        leaf_adrs.SetKeyPair(i);
        WotsPkGen(ctx, sk_seed, leaf_adrs, nodes[LEAVES + i]);
    }

    AdrsC tree_adrs = tree_base;
    tree_adrs.SetTypeAndClear(ADRS_TREE);
    for (uint32_t h = 0; h < HP; ++h) {
        if (auth_out) {
            const uint32_t sib = (idx_leaf >> h) ^ 1U;
            std::memcpy(auth_out + h * N, nodes[(LEAVES >> h) + sib], N);
        }
        tree_adrs.SetTreeHeight(h + 1);
        const uint32_t level_size = static_cast<uint32_t>(LEAVES >> (h + 1));
        for (uint32_t i = 0; i < level_size; ++i) {
            tree_adrs.SetTreeIndex(i);
            const size_t cur = (LEAVES >> h) + 2 * i;
            ctx.HashPair(tree_adrs, nodes[cur], nodes[cur + 1], nodes[level_size + i]);
        }
    }
    std::memcpy(root_out, nodes[1], N);
    memory_cleanse(nodes, sizeof(nodes));
}

// FIPS 205 Algorithm 11: xmss_pkFromSig
void XmssPkFromSig(const Sha2Ctx& ctx, uint32_t idx_leaf, const unsigned char* sig_xmss,
                   const unsigned char msg[N], const AdrsC& tree_base, unsigned char root_out[N]) noexcept
{
    AdrsC wots_adrs = tree_base;
    wots_adrs.SetTypeAndClear(ADRS_WOTS_HASH);
    wots_adrs.SetKeyPair(idx_leaf);

    unsigned char node[N];
    WotsPkFromSig(ctx, sig_xmss, msg, wots_adrs, node);

    const unsigned char* auth = sig_xmss + WOTS_LEN * N;
    AdrsC tree_adrs = tree_base;
    tree_adrs.SetTypeAndClear(ADRS_TREE);
    uint32_t idx = idx_leaf;
    for (uint32_t h = 0; h < HP; ++h) {
        tree_adrs.SetTreeHeight(h + 1);
        tree_adrs.SetTreeIndex(idx >> 1);
        if ((idx & 1U) == 0) {
            ctx.HashPair(tree_adrs, node, auth + h * N, node);
        } else {
            ctx.HashPair(tree_adrs, auth + h * N, node, node);
        }
        idx >>= 1;
    }
    std::memcpy(root_out, node, N);
}

// Extract K_FORS (33) 6-bit indices from 25-byte md (FIPS 205 Algorithm 4 base_2b)
void ExtractForsIndices(const unsigned char md[25], uint32_t indices[K_FORS]) noexcept
{
    size_t in_pos = 0;
    uint32_t bits = 0;
    uint32_t total = 0;
    for (size_t i = 0; i < K_FORS; ++i) {
        while (bits < A) {
            total = (total << 8) | md[in_pos++];
            bits += 8;
        }
        bits -= A;
        indices[i] = (total >> bits) & ((1U << A) - 1U);
    }
}

void ForsSkGen(const Sha2Ctx& ctx, const unsigned char sk_seed[N], const AdrsC& fors_base,
               uint32_t idx, unsigned char out[N]) noexcept
{
    AdrsC sk_adrs = fors_base;
    sk_adrs.SetTypeAndClear(ADRS_FORS_PRF);
    sk_adrs.SetKeyPair(fors_base.GetKeyPair());
    sk_adrs.SetTreeIndex(idx);
    ctx.HashTweak(sk_adrs, sk_seed, N, out);
}

// Compute single FORS tree (64 leaves, height A=6), outputting root + optional auth path + sk leaf
void ForsTree(const Sha2Ctx& ctx, const unsigned char sk_seed[N], const AdrsC& fors_base,
              uint32_t tree_i, uint32_t target_idx, unsigned char root_out[N],
              unsigned char* sig_slot) noexcept
{
    constexpr uint32_t LEAVES = 1U << A; // 64
    const uint32_t base_idx = tree_i * LEAVES;
    unsigned char nodes[2 * LEAVES][N];

    AdrsC leaf_adrs = fors_base;
    leaf_adrs.SetTypeAndClear(ADRS_FORS_TREE);
    leaf_adrs.SetKeyPair(fors_base.GetKeyPair());
    leaf_adrs.SetTreeHeight(0);

    for (uint32_t j = 0; j < LEAVES; ++j) {
        unsigned char sk_val[N];
        ForsSkGen(ctx, sk_seed, fors_base, base_idx + j, sk_val);
        if (sig_slot && j == target_idx) {
            std::memcpy(sig_slot, sk_val, N);
        }
        leaf_adrs.SetTreeIndex(base_idx + j);
        ctx.HashTweak(leaf_adrs, sk_val, N, nodes[LEAVES + j]);
        memory_cleanse(sk_val, sizeof(sk_val));
    }

    unsigned char* auth_out = sig_slot ? (sig_slot + N) : nullptr;
    for (uint32_t h = 0; h < A; ++h) {
        if (auth_out) {
            const uint32_t sib = (target_idx >> h) ^ 1U;
            std::memcpy(auth_out + h * N, nodes[(LEAVES >> h) + sib], N);
        }
        leaf_adrs.SetTreeHeight(h + 1);
        const uint32_t level_size = LEAVES >> (h + 1);
        const uint32_t level_base = base_idx >> (h + 1);
        for (uint32_t j = 0; j < level_size; ++j) {
            leaf_adrs.SetTreeIndex(level_base + j);
            const size_t cur = (LEAVES >> h) + 2 * j;
            ctx.HashPair(leaf_adrs, nodes[cur], nodes[cur + 1], nodes[level_size + j]);
        }
    }
    std::memcpy(root_out, nodes[1], N);
    memory_cleanse(nodes, sizeof(nodes));
}

// FIPS 205 Algorithm 17: fors_pkFromSig
void ForsPkFromSig(const Sha2Ctx& ctx, const unsigned char* sig_fors, const unsigned char md[25],
                   const AdrsC& fors_base, unsigned char pk_out[N]) noexcept
{
    uint32_t indices[K_FORS];
    ExtractForsIndices(md, indices);

    unsigned char roots[K_FORS * N];
    AdrsC adrs = fors_base;
    adrs.SetTypeAndClear(ADRS_FORS_TREE);
    adrs.SetKeyPair(fors_base.GetKeyPair());

    constexpr size_t SLOT_SIZE = (1 + A) * N; // 112 bytes per FORS tree
    for (uint32_t i = 0; i < K_FORS; ++i) {
        const unsigned char* slot = sig_fors + i * SLOT_SIZE;
        uint32_t global_idx = (i << A) + indices[i];
        adrs.SetTreeHeight(0);
        adrs.SetTreeIndex(global_idx);
        unsigned char node[N];
        ctx.HashTweak(adrs, slot, N, node);

        const unsigned char* auth = slot + N;
        uint32_t local_idx = indices[i];
        for (uint32_t h = 0; h < A; ++h) {
            global_idx >>= 1;
            adrs.SetTreeHeight(h + 1);
            adrs.SetTreeIndex(global_idx);
            if ((local_idx & 1U) == 0) {
                ctx.HashPair(adrs, node, auth + h * N, node);
            } else {
                ctx.HashPair(adrs, auth + h * N, node, node);
            }
            local_idx >>= 1;
        }
        std::memcpy(roots + i * N, node, N);
    }

    AdrsC roots_adrs = fors_base;
    roots_adrs.SetTypeAndClear(ADRS_FORS_ROOTS);
    roots_adrs.SetKeyPair(fors_base.GetKeyPair());
    ctx.HashTweak(roots_adrs, roots, sizeof(roots), pk_out);
}

} // namespace

void SlhDsa128fKeyGen(std::span<const unsigned char, SLHDSA128F_SEED_SIZE> seed,
                      std::span<unsigned char, SLHDSA128F_PK_SIZE> pk,
                      std::span<unsigned char, SLHDSA128F_SK_SIZE> sk) noexcept
{
    const unsigned char* sk_seed = seed.data();
    const unsigned char* sk_prf = seed.data() + N;
    const unsigned char* pk_seed = seed.data() + 2 * N;

    Sha2Ctx ctx(pk_seed);
    AdrsC top_adrs;
    top_adrs.SetLayer(static_cast<uint32_t>(D - 1));
    top_adrs.SetTree(0);

    unsigned char root[N];
    XmssTree(ctx, sk_seed, top_adrs, 0, root, nullptr);

    std::memcpy(pk.data(), pk_seed, N);
    std::memcpy(pk.data() + N, root, N);

    std::memcpy(sk.data(), sk_seed, N);
    std::memcpy(sk.data() + N, sk_prf, N);
    std::memcpy(sk.data() + 2 * N, pk_seed, N);
    std::memcpy(sk.data() + 3 * N, root, N);
}

bool SlhDsa128fSign(std::span<const unsigned char> msg,
                    std::span<const unsigned char, SLHDSA128F_SK_SIZE> sk,
                    std::span<unsigned char, SLHDSA128F_SIG_SIZE> sig,
                    std::span<const unsigned char> ctx_bytes,
                    std::span<const unsigned char> opt_rand_in) noexcept
{
    if (ctx_bytes.size() > 255) return false;
    if (!opt_rand_in.empty() && opt_rand_in.size() != N) return false;

    const unsigned char* sk_seed = sk.data();
    const unsigned char* sk_prf = sk.data() + N;
    const unsigned char* pk_seed = sk.data() + 2 * N;
    const unsigned char* pk_root = sk.data() + 3 * N;
    const unsigned char* opt_rand = opt_rand_in.empty() ? pk_seed : opt_rand_in.data();

    Sha2Ctx ctx(pk_seed);
    const unsigned char ctx_len_byte = static_cast<unsigned char>(ctx_bytes.size());

    // 1. R = PRF_msg(SK.prf, opt_rand, M')
    unsigned char* R = sig.data();
    PrfMsg(sk_prf, opt_rand, ctx_len_byte, ctx_bytes, msg, R);

    // 2. digest = H_msg(R, PK.seed, PK.root, M') [34 bytes]
    unsigned char digest[DIGEST_M];
    HMsg(R, pk_seed, pk_root, ctx_len_byte, ctx_bytes, msg, digest);

    const unsigned char* md = digest;
    const uint64_t idx_tree = ReadBE64(digest + 25) & ((uint64_t{1} << 63) - 1);
    const uint32_t idx_leaf = digest[33] & ((1U << HP) - 1U);

    // 3. FORS signature (33 trees * 7 * 16 = 3,696 bytes)
    AdrsC fors_adrs;
    fors_adrs.SetLayer(0);
    fors_adrs.SetTree(idx_tree);
    fors_adrs.SetTypeAndClear(ADRS_FORS_TREE);
    fors_adrs.SetKeyPair(idx_leaf);

    uint32_t indices[K_FORS];
    ExtractForsIndices(md, indices);

    unsigned char fors_roots[K_FORS * N];
    unsigned char* sig_fors = sig.data() + N;
    constexpr size_t FORS_SLOT = (1 + A) * N;
    for (uint32_t i = 0; i < K_FORS; ++i) {
        ForsTree(ctx, sk_seed, fors_adrs, i, indices[i], fors_roots + i * N, sig_fors + i * FORS_SLOT);
    }

    AdrsC roots_adrs = fors_adrs;
    roots_adrs.SetTypeAndClear(ADRS_FORS_ROOTS);
    roots_adrs.SetKeyPair(idx_leaf);
    unsigned char cur_root[N];
    ctx.HashTweak(roots_adrs, fors_roots, sizeof(fors_roots), cur_root);

    // 4. Hypertree signature (22 layers * (35 + 3) * 16 = 13,376 bytes)
    unsigned char* sig_ht = sig_fors + K_FORS * FORS_SLOT;
    constexpr size_t XMSS_SIG_SIZE = (WOTS_LEN + HP) * N;
    uint64_t tree = idx_tree;
    uint32_t leaf = idx_leaf;

    for (uint32_t layer = 0; layer < D; ++layer) {
        AdrsC layer_adrs;
        layer_adrs.SetLayer(layer);
        layer_adrs.SetTree(tree);

        AdrsC wots_adrs = layer_adrs;
        wots_adrs.SetTypeAndClear(ADRS_WOTS_HASH);
        wots_adrs.SetKeyPair(leaf);

        unsigned char* xmss_out = sig_ht + layer * XMSS_SIG_SIZE;
        WotsSign(ctx, cur_root, sk_seed, wots_adrs, xmss_out);
        XmssTree(ctx, sk_seed, layer_adrs, leaf, cur_root, xmss_out + WOTS_LEN * N);

        leaf = static_cast<uint32_t>(tree & ((1U << HP) - 1U));
        tree >>= HP;
    }

    memory_cleanse(digest, sizeof(digest));
    memory_cleanse(fors_roots, sizeof(fors_roots));
    memory_cleanse(cur_root, sizeof(cur_root));
    return true;
}

bool SlhDsa128fVerify(std::span<const unsigned char> msg,
                      std::span<const unsigned char, SLHDSA128F_SIG_SIZE> sig,
                      std::span<const unsigned char, SLHDSA128F_PK_SIZE> pk,
                      std::span<const unsigned char> ctx_bytes) noexcept
{
    if (ctx_bytes.size() > 255) return false;

    const unsigned char* pk_seed = pk.data();
    const unsigned char* pk_root = pk.data() + N;
    const unsigned char* R = sig.data();

    Sha2Ctx ctx(pk_seed);
    const unsigned char ctx_len_byte = static_cast<unsigned char>(ctx_bytes.size());

    unsigned char digest[DIGEST_M];
    HMsg(R, pk_seed, pk_root, ctx_len_byte, ctx_bytes, msg, digest);

    const unsigned char* md = digest;
    uint64_t tree = ReadBE64(digest + 25) & ((uint64_t{1} << 63) - 1);
    uint32_t leaf = digest[33] & ((1U << HP) - 1U);

    AdrsC fors_adrs;
    fors_adrs.SetLayer(0);
    fors_adrs.SetTree(tree);
    fors_adrs.SetTypeAndClear(ADRS_FORS_TREE);
    fors_adrs.SetKeyPair(leaf);

    const unsigned char* sig_fors = sig.data() + N;
    unsigned char cur_root[N];
    ForsPkFromSig(ctx, sig_fors, md, fors_adrs, cur_root);

    constexpr size_t FORS_SIZE = K_FORS * (1 + A) * N;
    constexpr size_t XMSS_SIG_SIZE = (WOTS_LEN + HP) * N;
    const unsigned char* sig_ht = sig_fors + FORS_SIZE;

    for (uint32_t layer = 0; layer < D; ++layer) {
        AdrsC layer_adrs;
        layer_adrs.SetLayer(layer);
        layer_adrs.SetTree(tree);

        XmssPkFromSig(ctx, leaf, sig_ht + layer * XMSS_SIG_SIZE, cur_root, layer_adrs, cur_root);

        leaf = static_cast<uint32_t>(tree & ((1U << HP) - 1U));
        tree >>= HP;
    }

    unsigned char diff = 0;
    for (size_t i = 0; i < N; ++i) {
        diff |= static_cast<unsigned char>(cur_root[i] ^ pk_root[i]);
    }
    return diff == 0;
}

} // namespace pq
