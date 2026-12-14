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

#include <crypto/pq/pq2mato.h>

#include <crypto/common.h>
#include <crypto/pq/hkdf_sha256.h>
#include <crypto/sha256.h>
#include <crypto/sha512.h>
#include <support/cleanse.h>

#include <cstring>
#include <string_view>

namespace pq {
namespace {

CSHA256 TaggedSha256(std::string_view tag) noexcept
{
    unsigned char tag_hash[32];
    CSHA256().Write(reinterpret_cast<const unsigned char*>(tag.data()), tag.size()).Finalize(tag_hash);
    CSHA256 h;
    h.Write(tag_hash, 32).Write(tag_hash, 32);
    return h;
}

std::array<unsigned char, 32> ComputePQBundle(std::span<const unsigned char, 32> pk_slh,
                                              std::span<const unsigned char, 32> h_kem) noexcept
{
    static constexpr char TAG_SLH[] = "2mato/L1-slh-dsa-sha2-128f/v1";
    static constexpr char TAG_BND[] = "2mato/L1-pq-bundle/v1";
    const unsigned char nul = 0x00;

    std::array<unsigned char, 32> h_slh{};
    CSHA256()
        .Write(reinterpret_cast<const unsigned char*>(TAG_SLH), sizeof(TAG_SLH) - 1)
        .Write(&nul, 1)
        .Write(pk_slh.data(), pk_slh.size())
        .Finalize(h_slh.data());

    std::array<unsigned char, 32> h_bundle{};
    CSHA256()
        .Write(reinterpret_cast<const unsigned char*>(TAG_BND), sizeof(TAG_BND) - 1)
        .Write(&nul, 1)
        .Write(h_slh.data(), h_slh.size())
        .Write(h_kem.data(), h_kem.size())
        .Finalize(h_bundle.data());
    return h_bundle;
}

} // namespace

std::array<unsigned char, 64> ChildHashOf(std::span<const unsigned char, 32> ed_pub) noexcept
{
    static constexpr char TAG[] = "flying-tomato/user/v1";
    const unsigned char nul = 0x00;
    std::array<unsigned char, 64> out{};
    CSHA512()
        .Write(reinterpret_cast<const unsigned char*>(TAG), sizeof(TAG) - 1)
        .Write(&nul, 1)
        .Write(ed_pub.data(), ed_pub.size())
        .Finalize(out.data());
    return out;
}

std::array<unsigned char, 32> PQ2MatoL0Anchor() noexcept
{
    static constexpr char TAG[] = "2mato/L0-network/v1";
    const unsigned char nul = 0x00;
    std::array<unsigned char, 32> out{};
    CSHA256()
        .Write(reinterpret_cast<const unsigned char*>(TAG), sizeof(TAG) - 1)
        .Write(&nul, 1)
        .Write(PCH_HEADER_BYTES.data(), PCH_HEADER_BYTES.size())
        .Write(MERKLE_GENESIS_ROOT_BYTES.data(), MERKLE_GENESIS_ROOT_BYTES.size())
        .Finalize(out.data());
    return out;
}

std::array<unsigned char, 32> ComputePQ2MatoKemHash(std::span<const unsigned char, MLKEM768_EK_SIZE> ek_kem) noexcept
{
    static constexpr char TAG[] = "2mato/L1-ml-kem-768/v1";
    const unsigned char nul = 0x00;
    std::array<unsigned char, 32> out{};
    CSHA256()
        .Write(reinterpret_cast<const unsigned char*>(TAG), sizeof(TAG) - 1)
        .Write(&nul, 1)
        .Write(ek_kem.data(), ek_kem.size())
        .Finalize(out.data());
    return out;
}

std::array<unsigned char, 32> ComputePQ2MatoClassTweak(
    std::span<const unsigned char, 32> p_btc,
    std::span<const unsigned char, 32> pk_slh,
    std::span<const unsigned char, 32> h_kem,
    std::span<const unsigned char, 32> tweak_out) noexcept
{
    const auto h_pq_bundle = ComputePQBundle(pk_slh, h_kem);
    std::array<unsigned char, 32> t_cls{};
    TaggedSha256("2mato/ClassTweak")
        .Write(p_btc.data(), p_btc.size())
        .Write(h_pq_bundle.data(), h_pq_bundle.size())
        .Write(tweak_out.data(), tweak_out.size())
        .Finalize(t_cls.data());
    return t_cls;
}

std::array<unsigned char, 32> ComputePQ2MatoWitnessProgram(const PQ2MatoOpening& opening) noexcept
{
    const unsigned char nul = 0x00;
    const auto l0_net = PQ2MatoL0Anchor();
    const auto h_pq_bundle = ComputePQBundle(opening.pk_slh, opening.h_kem);

    // L2: H_id = SHA-256("2mato/L2-identity/v1\0" || P_btc || childBlind || L0_net)
    static constexpr char TAG_ID[] = "2mato/L2-identity/v1";
    std::array<unsigned char, 32> h_id{};
    CSHA256()
        .Write(reinterpret_cast<const unsigned char*>(TAG_ID), sizeof(TAG_ID) - 1)
        .Write(&nul, 1)
        .Write(opening.p_btc.data(), opening.p_btc.size())
        .Write(opening.child_blind.data(), opening.child_blind.size())
        .Write(l0_net.data(), l0_net.size())
        .Finalize(h_id.data());

    // L3: H_pq_bound = SHA-256("2mato/L3-pq-bind/v1\0" || H_pq_bundle || tweak_out)
    static constexpr char TAG_PQB[] = "2mato/L3-pq-bind/v1";
    std::array<unsigned char, 32> h_pq_bound{};
    CSHA256()
        .Write(reinterpret_cast<const unsigned char*>(TAG_PQB), sizeof(TAG_PQB) - 1)
        .Write(&nul, 1)
        .Write(h_pq_bundle.data(), h_pq_bundle.size())
        .Write(opening.tweak_out.data(), opening.tweak_out.size())
        .Finalize(h_pq_bound.data());

    // L4: W_512 = SHA-512("2mato/L4-witness-v2/v1\0" || L0_net || H_id || H_pq_bound || P'_btc)
    static constexpr char TAG_W512[] = "2mato/L4-witness-v2/v1";
    std::array<unsigned char, 64> w_512{};
    CSHA512()
        .Write(reinterpret_cast<const unsigned char*>(TAG_W512), sizeof(TAG_W512) - 1)
        .Write(&nul, 1)
        .Write(l0_net.data(), l0_net.size())
        .Write(h_id.data(), h_id.size())
        .Write(h_pq_bound.data(), h_pq_bound.size())
        .Write(opening.p_prime_btc.data(), opening.p_prime_btc.size())
        .Finalize(w_512.data());

    // W_2mato = SHA-256("2mato/L4-compress/v1\0" || W_512)
    static constexpr char TAG_WCMP[] = "2mato/L4-compress/v1";
    std::array<unsigned char, 32> w_2mato{};
    CSHA256()
        .Write(reinterpret_cast<const unsigned char*>(TAG_WCMP), sizeof(TAG_WCMP) - 1)
        .Write(&nul, 1)
        .Write(w_512.data(), w_512.size())
        .Finalize(w_2mato.data());
    return w_2mato;
}

std::array<unsigned char, 32> ComputePQ2MatoSigMessage(
    std::span<const unsigned char, 32> sighash_2mato,
    std::span<const unsigned char, 32> p_prime_btc,
    std::span<const unsigned char, 32> w_2mato) noexcept
{
    static constexpr char TAG[] = "2mato/pq-sighash/v1";
    const unsigned char nul = 0x00;
    std::array<unsigned char, 32> out{};
    CSHA256()
        .Write(reinterpret_cast<const unsigned char*>(TAG), sizeof(TAG) - 1)
        .Write(&nul, 1)
        .Write(sighash_2mato.data(), sighash_2mato.size())
        .Write(p_prime_btc.data(), p_prime_btc.size())
        .Write(w_2mato.data(), w_2mato.size())
        .Finalize(out.data());
    return out;
}

std::array<unsigned char, PQ2MATO_OPENING_SIZE> EncodePQ2MatoOpening(const PQ2MatoOpening& opening) noexcept
{
    std::array<unsigned char, PQ2MATO_OPENING_SIZE> out{};
    unsigned char* p = out.data();
    std::memcpy(p, opening.p_prime_btc.data(), 32); p += 32;
    std::memcpy(p, opening.pk_slh.data(), 32);      p += 32;
    std::memcpy(p, opening.h_kem.data(), 32);       p += 32;
    std::memcpy(p, opening.child_blind.data(), 64); p += 64;
    std::memcpy(p, opening.tweak_out.data(), 32);   p += 32;
    std::memcpy(p, opening.p_btc.data(), 32);
    return out;
}

bool DecodePQ2MatoOpening(std::span<const unsigned char> bytes, PQ2MatoOpening& out) noexcept
{
    if (bytes.size() != PQ2MATO_OPENING_SIZE) return false;
    const unsigned char* p = bytes.data();
    std::memcpy(out.p_prime_btc.data(), p, 32); p += 32;
    std::memcpy(out.pk_slh.data(), p, 32);      p += 32;
    std::memcpy(out.h_kem.data(), p, 32);       p += 32;
    std::memcpy(out.child_blind.data(), p, 64); p += 64;
    std::memcpy(out.tweak_out.data(), p, 32);   p += 32;
    std::memcpy(out.p_btc.data(), p, 32);
    return true;
}

bool DerivePQ2MatoConstituents(std::span<const unsigned char, 32> sk_btc,
                               std::span<const unsigned char, 32> p_btc_xonly,
                               std::span<const unsigned char, 32> ed_secret,
                               uint32_t output_index,
                               std::span<const unsigned char> optional_stealth_tweak,
                               PQ2MatoConstituents& out) noexcept
{
    if (!optional_stealth_tweak.empty() && optional_stealth_tweak.size() != 32) {
        return false;
    }

    // 1. Ed25519 identity & Flying Tomato childHash
    Ed25519PublicKey(ed_secret, out.ed_pub);
    out.child_hash = ChildHashOf(out.ed_pub);

    // 2. Per-output FIPS 205 SLH-DSA-SHA2-128f keypair
    std::array<unsigned char, 64> slh_ikm{};
    std::memcpy(slh_ikm.data(), ed_secret.data(), 32);
    std::memcpy(slh_ikm.data() + 32, sk_btc.data(), 32);

    static constexpr char SLH_SALT[] = "flying-tomato/slh-dsa-sha2-128f/salt/v1";
    static constexpr char SLH_INFO_PFX[] = "flying-tomato/slh-dsa-sha2-128f/seed/v1|";
    std::array<unsigned char, (sizeof(SLH_INFO_PFX) - 1) + 4> slh_info{};
    std::memcpy(slh_info.data(), SLH_INFO_PFX, sizeof(SLH_INFO_PFX) - 1);
    WriteBE32(slh_info.data() + (sizeof(SLH_INFO_PFX) - 1), output_index);

    std::array<unsigned char, SLHDSA128F_SEED_SIZE> slh_seed{};
    if (!HKDF_SHA256(slh_ikm,
                     std::span<const unsigned char>(reinterpret_cast<const unsigned char*>(SLH_SALT), sizeof(SLH_SALT) - 1),
                     slh_info, slh_seed)) {
        memory_cleanse(slh_ikm.data(), slh_ikm.size());
        return false;
    }
    SlhDsa128fKeyGen(slh_seed, out.pk_slh, out.sk_slh);
    memory_cleanse(slh_ikm.data(), slh_ikm.size());
    memory_cleanse(slh_seed.data(), slh_seed.size());

    // 3. FIPS 203 ML-KEM-768 encapsulation/decapsulation keypair (exact dins-bridge.mjs derivation)
    static constexpr char KEM_SALT[] = "flying-tomato/bridge-mlkem768/salt/v1";
    static constexpr char KEM_INFO[] = "flying-tomato/bridge-mlkem768/seed/v1";
    std::array<unsigned char, MLKEM768_SEED_SIZE> kem_seed{};
    if (!HKDF_SHA256(ed_secret,
                     std::span<const unsigned char>(reinterpret_cast<const unsigned char*>(KEM_SALT), sizeof(KEM_SALT) - 1),
                     std::span<const unsigned char>(reinterpret_cast<const unsigned char*>(KEM_INFO), sizeof(KEM_INFO) - 1),
                     kem_seed)) {
        return false;
    }
    MLKem768KeyGen(kem_seed, out.ek_kem, out.dk_kem);
    memory_cleanse(kem_seed.data(), kem_seed.size());
    out.h_kem = ComputePQ2MatoKemHash(out.ek_kem);

    // 4. Per-output blinding tweak
    if (!optional_stealth_tweak.empty()) {
        std::memcpy(out.tweak_out.data(), optional_stealth_tweak.data(), 32);
    } else {
        static constexpr char BLIND_PFX[] = "2mato/L3-output-blind/v1|";
        std::array<unsigned char, (sizeof(BLIND_PFX) - 1) + 4> blind_info{};
        std::memcpy(blind_info.data(), BLIND_PFX, sizeof(BLIND_PFX) - 1);
        WriteBE32(blind_info.data() + (sizeof(BLIND_PFX) - 1), output_index);
        if (!HKDF_SHA256(sk_btc, MERKLE_GENESIS_ROOT_BYTES, blind_info, out.tweak_out)) {
            return false;
        }
    }

    // 5. Blinded childHash (raw childHash never touches blockchain)
    static constexpr char TAG_CB[] = "2mato/L2-child-blind/v1";
    const unsigned char nul = 0x00;
    CSHA512()
        .Write(reinterpret_cast<const unsigned char*>(TAG_CB), sizeof(TAG_CB) - 1)
        .Write(&nul, 1)
        .Write(out.child_hash.data(), out.child_hash.size())
        .Write(out.tweak_out.data(), out.tweak_out.size())
        .Finalize(out.child_blind.data());

    // 6. Classical BIP-340 tweak scalar t_cls
    out.t_cls = ComputePQ2MatoClassTweak(p_btc_xonly, out.pk_slh, out.h_kem, out.tweak_out);

    out.opening.p_btc = {};
    std::memcpy(out.opening.p_btc.data(), p_btc_xonly.data(), 32);
    out.opening.pk_slh = out.pk_slh;
    out.opening.h_kem = out.h_kem;
    out.opening.child_blind = out.child_blind;
    out.opening.tweak_out = out.tweak_out;
    return true;
}

void FinalizePQ2MatoProgram(std::span<const unsigned char, 32> p_prime_btc_xonly,
                            PQ2MatoConstituents& out) noexcept
{
    std::memcpy(out.opening.p_prime_btc.data(), p_prime_btc_xonly.data(), 32);
    out.witness_prog = ComputePQ2MatoWitnessProgram(out.opening);
}

std::array<unsigned char, 32> ComputePQ2MatoP2TRCommit(const PQ2MatoOpening& opening) noexcept
{
    // Commit to every PQ constituent EXCEPT p_prime_btc so Taproot tweak has zero circularity.
    const unsigned char nul = 0x00;
    const auto l0_net = PQ2MatoL0Anchor();
    const auto h_pq_bundle = ComputePQBundle(opening.pk_slh, opening.h_kem);
    static constexpr char TAG[] = "2mato/p2tr-pq-commit/v1";
    std::array<unsigned char, 32> out{};
    CSHA256()
        .Write(reinterpret_cast<const unsigned char*>(TAG), sizeof(TAG) - 1)
        .Write(&nul, 1)
        .Write(l0_net.data(), l0_net.size())
        .Write(opening.p_btc.data(), opening.p_btc.size())
        .Write(h_pq_bundle.data(), h_pq_bundle.size())
        .Write(opening.child_blind.data(), opening.child_blind.size())
        .Write(opening.tweak_out.data(), opening.tweak_out.size())
        .Finalize(out.data());
    return out;
}

std::array<unsigned char, 32> ComputePQ2MatoP2TRSigMessage(
    std::span<const unsigned char, 32> tap_sighash_no_annex,
    std::span<const unsigned char, 32> p_prime_btc,
    const PQ2MatoOpening& opening) noexcept
{
    const auto enc = EncodePQ2MatoOpening(opening);
    std::array<unsigned char, 32> out{};
    TaggedSha256("2mato/pq-sighash-p2tr/v1")
        .Write(tap_sighash_no_annex.data(), tap_sighash_no_annex.size())
        .Write(p_prime_btc.data(), p_prime_btc.size())
        .Write(enc.data(), enc.size())
        .Finalize(out.data());
    return out;
}

bool IsPQ2MatoAnnex(std::span<const unsigned char> annex) noexcept
{
    return annex.size() == PQ2MATO_ANNEX_SIZE &&
           std::memcmp(annex.data(), PQ2MATO_ANNEX_MAGIC.data(), PQ2MATO_ANNEX_MAGIC.size()) == 0;
}

std::vector<unsigned char> EncodePQ2MatoAnnex(
    const PQ2MatoOpening& opening,
    std::span<const unsigned char, SLHDSA128F_SIG_SIZE> sig_slh)
{
    std::vector<unsigned char> out;
    out.resize(PQ2MATO_ANNEX_SIZE);
    unsigned char* p = out.data();
    std::memcpy(p, PQ2MATO_ANNEX_MAGIC.data(), PQ2MATO_ANNEX_MAGIC.size());
    p += PQ2MATO_ANNEX_MAGIC.size();
    const auto enc_opening = EncodePQ2MatoOpening(opening);
    std::memcpy(p, enc_opening.data(), enc_opening.size());
    p += enc_opening.size();
    std::memcpy(p, sig_slh.data(), sig_slh.size());
    return out;
}

bool DecodePQ2MatoAnnex(
    std::span<const unsigned char> annex,
    PQ2MatoOpening& opening_out,
    std::array<unsigned char, SLHDSA128F_SIG_SIZE>& sig_slh_out) noexcept
{
    if (!IsPQ2MatoAnnex(annex)) return false;
    const size_t off_opening = PQ2MATO_ANNEX_MAGIC.size();
    const size_t off_sig = off_opening + PQ2MATO_OPENING_SIZE;
    if (!DecodePQ2MatoOpening(annex.subspan(off_opening, PQ2MATO_OPENING_SIZE), opening_out)) {
        return false;
    }
    std::memcpy(sig_slh_out.data(), annex.data() + off_sig, SLHDSA128F_SIG_SIZE);
    return true;
}

bool VerifyPQ2MatoP2TRAnnexSignature(
    std::span<const unsigned char, 32> tap_sighash_no_annex,
    std::span<const unsigned char, 32> output_xonly_pubkey,
    std::span<const unsigned char> annex,
    PQ2MatoOpening* decoded_opening_out) noexcept
{
    PQ2MatoOpening opening{};
    std::array<unsigned char, SLHDSA128F_SIG_SIZE> sig_slh{};
    if (!DecodePQ2MatoAnnex(annex, opening, sig_slh)) return false;
    if (std::memcmp(opening.p_prime_btc.data(), output_xonly_pubkey.data(), 32) != 0) {
        return false;
    }
    const auto msg_pq = ComputePQ2MatoP2TRSigMessage(tap_sighash_no_annex, output_xonly_pubkey, opening);
    if (!SlhDsa128fVerify(msg_pq, sig_slh, opening.pk_slh)) {
        return false;
    }
    if (decoded_opening_out) {
        *decoded_opening_out = opening;
    }
    return true;
}

bool DerivePQ2MatoStealthTweak(std::span<const unsigned char, 32> ss_ecdh,
                               std::span<const unsigned char, 32> ss_kem,
                               std::span<const unsigned char, 64> child_hash,
                               std::span<const unsigned char, 32> tk_dins,
                               std::span<unsigned char, 32> tweak_out) noexcept
{
    std::array<unsigned char, 64> ikm{};
    std::memcpy(ikm.data(), ss_ecdh.data(), 32);
    std::memcpy(ikm.data() + 32, ss_kem.data(), 32);

    static constexpr char SALT_TAG[] = "2mato/stealth-salt/v1";
    const unsigned char nul = 0x00;
    std::array<unsigned char, 32> salt{};
    CSHA256()
        .Write(reinterpret_cast<const unsigned char*>(SALT_TAG), sizeof(SALT_TAG) - 1)
        .Write(&nul, 1)
        .Write(child_hash.data(), child_hash.size())
        .Write(tk_dins.data(), tk_dins.size())
        .Finalize(salt.data());

    static constexpr char INFO[] = "2mato/L3-stealth-tweak/v1";
    const bool ok = HKDF_SHA256(
        ikm, salt,
        std::span<const unsigned char>(reinterpret_cast<const unsigned char*>(INFO), sizeof(INFO) - 1),
        tweak_out);
    memory_cleanse(ikm.data(), ikm.size());
    return ok;
}

} // namespace pq
