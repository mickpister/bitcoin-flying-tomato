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

#ifndef BITCOIN_CRYPTO_PQ_PQ2MATO_H
#define BITCOIN_CRYPTO_PQ_PQ2MATO_H

#include <crypto/pq/curve25519.h>
#include <crypto/pq/ml_kem_768.h>
#include <crypto/pq/slh_dsa_sha2_128f.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace pq {

// Exact frozen Flying Tomato Layer-0 constants (parity with flying-tomato-full-node/dins-cert.mjs)
inline constexpr std::array<unsigned char, 20> PCH_HEADER_BYTES = {
    0x50, 0x43, 0x00, 0x01, 0xe8, 0x6b, 0x14, 0x63, 0x1e, 0x11,
    0x1a, 0x88, 0xc4, 0xde, 0xeb, 0x09, 0x13, 0x3e, 0xd9, 0xf7
};

inline constexpr char GENESIS_PUBLICATION_STATEMENT[] =
    "The Times 05/Dec/2026 Q-Day: are AI and quantum computing about to break the internet?";

// 05/Dec/2026 double-SHA-512 Genesis Anchor [64 B]
inline constexpr std::array<unsigned char, 64> GENESIS_ANCHOR_BYTES = {
    0x6d, 0x8d, 0x8c, 0x4e, 0x02, 0xd9, 0x6f, 0x80, 0x9f, 0x3c, 0x7f, 0x40, 0x63, 0xef, 0x73, 0x61,
    0x35, 0xc9, 0x7c, 0xe3, 0x90, 0x7e, 0x02, 0x20, 0x3f, 0x59, 0x66, 0x7e, 0xfe, 0x43, 0xb7, 0x53,
    0x95, 0x7a, 0xc8, 0x92, 0x1c, 0xcd, 0x03, 0x97, 0xbb, 0xf8, 0xa9, 0xf4, 0x0e, 0xd3, 0x43, 0x54,
    0x19, 0xbb, 0x24, 0x4d, 0xac, 0x10, 0xb6, 0xc8, 0xf8, 0xa3, 0xfb, 0x79, 0xb5, 0x8b, 0x1b, 0x16
};

// Leaf-0 MERKLE_GENESIS_ROOT = SHA-256(GENESIS_ANCHOR_BYTES) [32 B]
inline constexpr std::array<unsigned char, 32> MERKLE_GENESIS_ROOT_BYTES = {
    0x4c, 0x0d, 0x1f, 0x4e, 0x50, 0x22, 0x8e, 0xc5, 0xf6, 0x7f, 0xa2, 0xda, 0xb0, 0xb4, 0xc1, 0xb5,
    0x4e, 0xe8, 0x96, 0x8c, 0x04, 0xde, 0x2f, 0x86, 0xc8, 0x8a, 0x85, 0x86, 0xa4, 0x70, 0xb6, 0x2e
};

inline constexpr size_t PQ2MATO_PROGRAM_SIZE = 32;
inline constexpr size_t PQ2MATO_OPENING_SIZE = 224; // P'_btc(32) || pk_slh(32) || H_kem(32) || childBlind(64) || tweak_out(32) || P_btc(32)

/** Decoded 224-byte spend opening preimage for a SegWit v2 2mato1z... output. */
struct PQ2MatoOpening {
    std::array<unsigned char, 32> p_prime_btc{}; // Tweaked x-only secp256k1 pubkey P'_btc
    std::array<unsigned char, 32> pk_slh{};      // FIPS 205 SLH-DSA-SHA2-128f public key
    std::array<unsigned char, 32> h_kem{};       // SHA-256("2mato/L1-ml-kem-768/v1\0" || ek_mlkem768)
    std::array<unsigned char, 64> child_blind{}; // SHA-512("2mato/L2-child-blind/v1\0" || childHash || tweak_out)
    std::array<unsigned char, 32> tweak_out{};   // Per-output stealth / HD blinding tweak
    std::array<unsigned char, 32> p_btc{};       // Base x-only secp256k1 pubkey P_btc_i
};

/** Full constituent material for generating & spending a 2mato1z... output. */
struct PQ2MatoConstituents {
    std::array<unsigned char, 32> ed_pub{};
    std::array<unsigned char, 64> child_hash{};
    std::array<unsigned char, SLHDSA128F_PK_SIZE> pk_slh{};
    std::array<unsigned char, SLHDSA128F_SK_SIZE> sk_slh{};
    std::array<unsigned char, MLKEM768_EK_SIZE> ek_kem{};
    std::array<unsigned char, MLKEM768_DK_SIZE> dk_kem{};
    std::array<unsigned char, 32> h_kem{};
    std::array<unsigned char, 32> tweak_out{};
    std::array<unsigned char, 64> child_blind{};
    std::array<unsigned char, 32> t_cls{};       // Classical secp256k1 BIP-340 tweak scalar
    std::array<unsigned char, 32> witness_prog{}; // 32-byte W_2mato SegWit v2 program
    PQ2MatoOpening opening{};
};

/** Exact Flying Tomato childOf(edPub) = SHA-512("flying-tomato/user/v1\0" || edPub[32]). */
std::array<unsigned char, 64> ChildHashOf(std::span<const unsigned char, 32> ed_pub) noexcept;

/** L0 consensus network anchor = SHA-256("2mato/L0-network/v1\0" || PCH_HEADER || MERKLE_GENESIS_ROOT). */
std::array<unsigned char, 32> PQ2MatoL0Anchor() noexcept;

/** Compute H_kem = SHA-256("2mato/L1-ml-kem-768/v1\0" || ek_kem[1184]). */
std::array<unsigned char, 32> ComputePQ2MatoKemHash(std::span<const unsigned char, MLKEM768_EK_SIZE> ek_kem) noexcept;

/** Compute L3 classical tweak t_cls = TaggedHash("2mato/ClassTweak", P_btc || H_pq_bundle || tweak_out). */
std::array<unsigned char, 32> ComputePQ2MatoClassTweak(
    std::span<const unsigned char, 32> p_btc,
    std::span<const unsigned char, 32> pk_slh,
    std::span<const unsigned char, 32> h_kem,
    std::span<const unsigned char, 32> tweak_out) noexcept;

/** Compute 32-byte SegWit v2 witness program W_2mato from the 5-layer sub-nested opening. */
std::array<unsigned char, 32> ComputePQ2MatoWitnessProgram(const PQ2MatoOpening& opening) noexcept;

/** Compute domain-separated SLH-DSA signing message M_pq from BIP-341-style 2mato sighash. */
std::array<unsigned char, 32> ComputePQ2MatoSigMessage(
    std::span<const unsigned char, 32> sighash_2mato,
    std::span<const unsigned char, 32> p_prime_btc,
    std::span<const unsigned char, 32> w_2mato) noexcept;

/** Serialize / deserialize the exact 224-byte witness opening preimage. */
std::array<unsigned char, PQ2MATO_OPENING_SIZE> EncodePQ2MatoOpening(const PQ2MatoOpening& opening) noexcept;
bool DecodePQ2MatoOpening(std::span<const unsigned char> bytes, PQ2MatoOpening& out) noexcept;

/**
 * Derive all Flying Tomato PQ constituents (Ed25519 -> childHash, SLH-DSA-SHA2-128f,
 * ML-KEM-768, childBlind, tweak_out, t_cls) from a Bitcoin secret key + chaincode/seed.
 * Note: caller supplies tweaked P'_btc computed via secp256k1_xonly_pubkey_tweak_add
 * and then calls FinalizePQ2MatoProgram().
 */
bool DerivePQ2MatoConstituents(std::span<const unsigned char, 32> sk_btc,
                               std::span<const unsigned char, 32> p_btc_xonly,
                               std::span<const unsigned char, 32> ed_secret,
                               uint32_t output_index,
                               std::span<const unsigned char> optional_stealth_tweak,
                               PQ2MatoConstituents& out) noexcept;

/** Finalize opening.p_prime_btc and compute 32-byte W_2mato after secp256k1 tweaking. */
void FinalizePQ2MatoProgram(std::span<const unsigned char, 32> p_prime_btc_xonly,
                            PQ2MatoConstituents& out) noexcept;

// Mode B (Mainnet-Safe Single-BTC Bridge): P2TR bc1p... tweaked by H_pq_commit + 0x50||"2MTO"||0x01 Annex
inline constexpr std::array<unsigned char, 6> PQ2MATO_ANNEX_MAGIC = {0x50, '2', 'M', 'T', 'O', 0x01};
inline constexpr size_t PQ2MATO_ANNEX_SIZE = PQ2MATO_ANNEX_MAGIC.size() + PQ2MATO_OPENING_SIZE + SLHDSA128F_SIG_SIZE; // 17,318 B

/** Compute 32-byte Mode B Taproot tweak commitment H_pq_commit (excludes p_prime_btc to avoid circularity). */
std::array<unsigned char, 32> ComputePQ2MatoP2TRCommit(const PQ2MatoOpening& opening) noexcept;

/** Compute 32-byte SLH-DSA signing digest M_pq for a Mode B P2TR+Annex spend (over tap_sighash_no_annex). */
std::array<unsigned char, 32> ComputePQ2MatoP2TRSigMessage(
    std::span<const unsigned char, 32> tap_sighash_no_annex,
    std::span<const unsigned char, 32> p_prime_btc,
    const PQ2MatoOpening& opening) noexcept;

/** Check whether a Taproot witness annex is a valid Mode B 2mato PQ annex (exact 17,318 B + 0x50||"2MTO"||0x01). */
bool IsPQ2MatoAnnex(std::span<const unsigned char> annex) noexcept;

/** Encode / decode Mode B 17,318-byte BIP-341 PQ annex: 0x50 || "2MTO" || 0x01 || opening(224B) || sig_slh(17,088B). */
std::vector<unsigned char> EncodePQ2MatoAnnex(
    const PQ2MatoOpening& opening,
    std::span<const unsigned char, SLHDSA128F_SIG_SIZE> sig_slh);
bool DecodePQ2MatoAnnex(
    std::span<const unsigned char> annex,
    PQ2MatoOpening& opening_out,
    std::array<unsigned char, SLHDSA128F_SIG_SIZE>& sig_slh_out) noexcept;

/**
 * Verify a Mode B P2TR+Annex SLH-DSA-SHA2-128f signature against tap_sighash_no_annex and output_xonly_pubkey.
 * Caller also checks that XOnlyPubKey(opening.p_btc).CreateTapTweak(&ComputePQ2MatoP2TRCommit(opening)) == output_xonly_pubkey.
 */
bool VerifyPQ2MatoP2TRAnnexSignature(
    std::span<const unsigned char, 32> tap_sighash_no_annex,
    std::span<const unsigned char, 32> output_xonly_pubkey,
    std::span<const unsigned char> annex,
    PQ2MatoOpening* decoded_opening_out = nullptr) noexcept;

/**
 * Derive a hybrid ECDH + ML-KEM-768 stealth tweak for interactive/garlic DINS payments
 * (matching flying-tomato-full-node/dins-bridge.mjs secret combiner).
 */
bool DerivePQ2MatoStealthTweak(std::span<const unsigned char, 32> ss_ecdh,
                               std::span<const unsigned char, 32> ss_kem,
                               std::span<const unsigned char, 64> child_hash,
                               std::span<const unsigned char, 32> tk_dins,
                               std::span<unsigned char, 32> tweak_out) noexcept;

} // namespace pq

#endif // BITCOIN_CRYPTO_PQ_PQ2MATO_H
