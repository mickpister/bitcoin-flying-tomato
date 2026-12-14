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

#include <addresstype.h>
#include <bip324.h>
#include <chainparams.h>
#include <coins.h>
#include <crypto/hex_base.h>
#include <crypto/pq/curve25519.h>
#include <crypto/pq/hkdf_sha256.h>
#include <crypto/pq/ml_kem_768.h>
#include <crypto/pq/pq2mato.h>
#include <crypto/pq/slh_dsa_sha2_128f.h>
#include <crypto/sha256.h>
#include <dins.h>
#include <key.h>
#include <key_io.h>
#include <net.h>
#include <netaddress.h>
#include <netbase.h>
#include <policy/feerate.h>
#include <policy/policy.h>
#include <primitives/transaction.h>
#include <protocol.h>
#include <pubkey.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/sigcache.h>
#include <script/solver.h>
#include <streams.h>
#include <test/util/setup_common.h>
#include <tomato/crypto_ext.h>
#include <tomato/exit_vpn.h>
#include <tomato/fullnode.h>
#include <uint256.h>
#include <univalue.h>
#include <util/fs.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace {

std::string Sha256Hex(std::span<const unsigned char> data)
{
    unsigned char out[32];
    CSHA256().Write(data.data(), data.size()).Finalize(out);
    return HexStr(out);
}

std::vector<unsigned char> HexBytes(std::string_view hex)
{
    auto parsed = TryParseHex<unsigned char>(hex);
    BOOST_REQUIRE(parsed.has_value());
    return *parsed;
}

template <size_t N>
std::array<unsigned char, N> HexArray(std::string_view hex)
{
    auto v = HexBytes(hex);
    BOOST_REQUIRE_EQUAL(v.size(), N);
    std::array<unsigned char, N> arr{};
    std::copy(v.begin(), v.end(), arr.begin());
    return arr;
}

// Drive two V2Transport endpoints until both complete handshake and deliver one message each way.
void DriveTransportPair(V2Transport& init, V2Transport& resp,
                        TransportProtocolType expected_type)
{
    std::vector<uint8_t> init_to_resp;
    std::vector<uint8_t> resp_to_init;

    CSerializedNetMsg ping_init;
    ping_init.m_type = "ping";
    ping_init.data = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08};

    CSerializedNetMsg ping_resp;
    ping_resp.m_type = "pong";
    ping_resp.data = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x11, 0x22};

    bool init_queued = false;
    bool resp_queued = false;
    bool init_got_pong = false;
    bool resp_got_ping = false;

    for (int round = 0; round < 64 && !(init_got_pong && resp_got_ping); ++round) {
        if (!init_queued && init.SetMessageToSend(ping_init)) {
            init_queued = true;
        }
        if (!resp_queued && resp.SetMessageToSend(ping_resp)) {
            resp_queued = true;
        }

        // Pump init -> resp
        for (int s = 0; s < 16; ++s) {
            const auto [bytes, more, msg_type] = init.GetBytesToSend(!init_queued);
            if (bytes.empty()) break;
            init_to_resp.insert(init_to_resp.end(), bytes.begin(), bytes.end());
            init.MarkBytesSent(bytes.size());
        }
        if (!init_to_resp.empty()) {
            std::span<const uint8_t> sp{init_to_resp};
            BOOST_REQUIRE(resp.ReceivedBytes(sp));
            init_to_resp.assign(sp.begin(), sp.end());
            while (resp.ReceivedMessageComplete()) {
                bool reject = false;
                auto msg = resp.GetReceivedMessage(NodeClock::time_point{}, reject);
                BOOST_REQUIRE(!reject);
                if (msg.m_type == "ping") {
                    resp_got_ping = true;
                }
            }
        }

        // Pump resp -> init
        for (int s = 0; s < 16; ++s) {
            const auto [bytes, more, msg_type] = resp.GetBytesToSend(!resp_queued);
            if (bytes.empty()) break;
            resp_to_init.insert(resp_to_init.end(), bytes.begin(), bytes.end());
            resp.MarkBytesSent(bytes.size());
        }
        if (!resp_to_init.empty()) {
            std::span<const uint8_t> sp{resp_to_init};
            BOOST_REQUIRE(init.ReceivedBytes(sp));
            resp_to_init.assign(sp.begin(), sp.end());
            while (init.ReceivedMessageComplete()) {
                bool reject = false;
                auto msg = init.GetReceivedMessage(NodeClock::time_point{}, reject);
                BOOST_REQUIRE(!reject);
                if (msg.m_type == "pong") {
                    init_got_pong = true;
                }
            }
        }
    }

    BOOST_CHECK(resp_got_ping);
    BOOST_CHECK(init_got_pong);

    const auto init_info = init.GetInfo();
    const auto resp_info = resp.GetInfo();
    BOOST_CHECK(init_info.transport_type == expected_type);
    BOOST_CHECK(resp_info.transport_type == expected_type);
    BOOST_REQUIRE(init_info.session_id.has_value());
    BOOST_REQUIRE(resp_info.session_id.has_value());
    BOOST_CHECK(*init_info.session_id == *resp_info.session_id);
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(pq_flying_tomato_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(phase1_noble_pq_kat_parity)
{
    // 1. ML-KEM-768 (FIPS 203) byte-for-byte KAT vs @noble/post-quantum@0.7.1
    const auto kem_seed = HexArray<64>("0f8eb9c58ff2021141573f0cad91fa284312b91a9f822251f151cbc58e21d166f89736653205d127ae5626195057341154a2ce61cd5a8aaba98664e95462cae0");
    const auto kem_msg = HexArray<32>("5a5b5c5d5e5f606162636465666768696a6b6c6d6e6f70717273747576777879");

    std::array<unsigned char, pq::MLKEM768_EK_SIZE> ek{};
    std::array<unsigned char, pq::MLKEM768_DK_SIZE> dk{};
    pq::MLKem768KeyGen(kem_seed, ek, dk);
    BOOST_CHECK_EQUAL(Sha256Hex(ek), "ef3f8d1f5f87caf192dcbb1475ee0e8fefa5c970f86339702a937a610b63390d");

    std::array<unsigned char, pq::MLKEM768_CT_SIZE> ct{};
    std::array<unsigned char, pq::MLKEM768_SS_SIZE> ss_enc{};
    BOOST_REQUIRE(pq::MLKem768Encaps(ek, kem_msg, ct, ss_enc));
    BOOST_CHECK_EQUAL(Sha256Hex(ct), "98c6fb0c8dc6cf480b7007c9e072aa6fd3cf64a0e07ea6bbd1012c7ab1b33e71");
    BOOST_CHECK_EQUAL(HexStr(ss_enc), "bd80ed6d511fa824208b7af01153ed1aaa061f0c587d901c02889b0258c3d8dc");

    std::array<unsigned char, pq::MLKEM768_SS_SIZE> ss_dec{};
    BOOST_REQUIRE(pq::MLKem768Decaps(ct, dk, ss_dec));
    BOOST_CHECK(ss_enc == ss_dec);

    // Tampered ciphertext implicit rejection KAT
    auto bad_ct = ct;
    bad_ct[0] ^= 0x01;
    std::array<unsigned char, pq::MLKEM768_SS_SIZE> ss_bad{};
    BOOST_REQUIRE(pq::MLKem768Decaps(bad_ct, dk, ss_bad));
    BOOST_CHECK_EQUAL(HexStr(ss_bad), "97d8e330454fefb783b51d591baf451503af93b52fea3b3cb047897a18c973c6");

    // 2. SLH-DSA-SHA2-128f (FIPS 205) byte-for-byte KAT vs @noble/post-quantum@0.7.1
    const auto slh_seed = HexArray<48>("7661606ef425b44cbf316616d1fe70e9b178a44698891fc897bb3c72d97a88f8f2f0613b5e3b054e1729ad92236292d7");
    const auto slh_msg = HexBytes("170161aa1dd41bccbb473a6b6f3b830a0d8f2920f151b7bc28edc4fa637b50c8");
    std::array<unsigned char, pq::SLHDSA128F_PK_SIZE> slh_pk{};
    std::array<unsigned char, pq::SLHDSA128F_SK_SIZE> slh_sk{};
    pq::SlhDsa128fKeyGen(slh_seed, slh_pk, slh_sk);
    BOOST_CHECK_EQUAL(HexStr(slh_pk), "f2f0613b5e3b054e1729ad92236292d7904b2fa87df357ed60d2bddb7819a178");

    std::array<unsigned char, pq::SLHDSA128F_SIG_SIZE> slh_sig{};
    BOOST_REQUIRE(pq::SlhDsa128fSign(slh_msg, slh_sk, slh_sig));
    BOOST_CHECK_EQUAL(Sha256Hex(slh_sig), "071d0187a1691ba1bc012d6bc6fdd28c2428a3257a2ac489d7d04a129018ceac");
    BOOST_CHECK(pq::SlhDsa128fVerify(slh_msg, slh_sig, slh_pk));
    slh_sig[100] ^= 0x80;
    BOOST_CHECK(!pq::SlhDsa128fVerify(slh_msg, slh_sig, slh_pk));

    // 3. Ed25519 + Flying Tomato childOf(edPub) + X25519 KAT parity
    const auto ed_sk = HexArray<32>("1112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f30");
    std::array<unsigned char, 32> ed_pub{};
    pq::Ed25519PublicKey(ed_sk, ed_pub);
    BOOST_CHECK_EQUAL(HexStr(ed_pub), "ed54a59fb1ac3a51239351362941b868e85a60e3d7b2485d828821dc7a69c279");
    const auto child_hash = pq::ChildHashOf(ed_pub);
    BOOST_CHECK_EQUAL(HexStr(child_hash),
        "95a028d20af2594104f5917764abe6d4ebdc1aea1c7938b579212703cefdb8e9093d6a0698154780d9ca6f6839d5cb86ed152e9e422e1e853b747d7e04bae204");

    const auto x_sk_a = HexArray<32>("2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40");
    const auto x_sk_b = HexArray<32>("737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192");
    std::array<unsigned char, 32> x_pk_b{}, x_shared{};
    pq::X25519PublicKey(x_sk_b, x_pk_b);
    BOOST_CHECK_EQUAL(HexStr(x_pk_b), "85b7e19402f1359a3dd3be187fd7a985d677f322e9a503a44cdfca1c9563ba2a");
    BOOST_REQUIRE(pq::X25519SharedSecret(x_sk_a, x_pk_b, x_shared));
    BOOST_CHECK_EQUAL(HexStr(x_shared), "1b823a3da7698ebd1605f2e1bfc01abac43231d2c821e8a23b8bf9f93462ab6e");

    // 4. DINS blinded scrypt lookup token & seal key vs dins-cert.mjs
    dins::BlindedDinsKeys dins_keys;
    BOOST_REQUIRE(dins::DeriveDinsDagKeys("crazymonkey.tomato", dins_keys));
    BOOST_CHECK_EQUAL(dins_keys.address, "crazymonkey.tomato");
    BOOST_CHECK_EQUAL(HexStr(dins_keys.tk), "fa8cc4885950698913ab3c9de854ca872ae710b036dabd97e264922801f734b9");
    BOOST_CHECK_EQUAL(HexStr(dins_keys.seal_key), "087694e16c00d5738f5a093083d8737e5f3f6004e4344461a5ce3de5a86c1f24");
}

BOOST_AUTO_TEST_CASE(phase2_2mato_address_and_consensus_spend)
{
    // Derive a full 5-layer sub-nested 2mato1z... key bundle
    const auto sk_btc_bytes = HexArray<32>("4242424242424242424242424242424242424242424242424242424242424242");
    const auto ed_secret    = HexArray<32>("1112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f30");

    CKey btc_key;
    btc_key.Set(sk_btc_bytes.begin(), sk_btc_bytes.end(), /*fCompressedIn=*/true);
    BOOST_REQUIRE(btc_key.IsValid());
    const XOnlyPubKey internal_xonly{btc_key.GetPubKey()};
    std::array<unsigned char, 32> p_btc_arr{};
    std::copy(internal_xonly.begin(), internal_xonly.end(), p_btc_arr.begin());

    pq::PQ2MatoConstituents c{};
    BOOST_REQUIRE(pq::DerivePQ2MatoConstituents(sk_btc_bytes, p_btc_arr, ed_secret, /*output_index=*/0, {}, c));

    uint256 t_cls_u256;
    std::copy(c.t_cls.begin(), c.t_cls.end(), t_cls_u256.begin());
    const auto tweaked = internal_xonly.CreateRawTweak(t_cls_u256);
    BOOST_REQUIRE(tweaked.has_value());
    std::array<unsigned char, 32> p_prime_arr{};
    std::copy(tweaked->first.begin(), tweaked->first.end(), p_prime_arr.begin());
    pq::FinalizePQ2MatoProgram(p_prime_arr, c);

    uint256 w_u256;
    std::copy(c.witness_prog.begin(), c.witness_prog.end(), w_u256.begin());
    const WitnessV2PQ2Mato dest{w_u256};

    // Mainnet: 2mato1z..., Testnet: t2mato1z..., Regtest: r2mato1z...
    const auto main_params = CreateChainParams(gArgs, ChainType::MAIN);
    const auto test_params = CreateChainParams(gArgs, ChainType::TESTNET4);
    const auto reg_params  = CreateChainParams(gArgs, ChainType::REGTEST);

    const std::string addr_main = EncodeDestination(dest);
    BOOST_CHECK(addr_main.starts_with("2mato1z"));

    // Verify Solver & ExtractDestination
    const CScript spk = GetScriptForDestination(dest);
    BOOST_REQUIRE_EQUAL(spk.size(), 34U);
    BOOST_CHECK_EQUAL(spk[0], OP_2);
    BOOST_CHECK_EQUAL(spk[1], 32);

    std::vector<std::vector<unsigned char>> solutions;
    BOOST_CHECK(Solver(spk, solutions) == TxoutType::WITNESS_V2_PQ2MATO);
    CTxDestination extracted;
    BOOST_REQUIRE(ExtractDestination(spk, extracted));
    BOOST_CHECK(extracted == CTxDestination{dest});

    // DecodeDestination round-trip on Mainnet
    std::string err_str;
    const CTxDestination decoded = DecodeDestination(addr_main, err_str);
    BOOST_CHECK(err_str.empty());
    BOOST_CHECK(decoded == CTxDestination{dest});

    // Check chainparams PQBech32HRP values
    BOOST_CHECK_EQUAL(main_params->PQBech32HRP(), "2mato");
    BOOST_CHECK_EQUAL(test_params->PQBech32HRP(), "t2mato");
    BOOST_CHECK_EQUAL(reg_params->PQBech32HRP(), "r2mato");

    // Check legacy Taproot & SegWit v0 backward compatibility
    const std::string sample_tr = EncodeDestination(WitnessV1Taproot{internal_xonly});
    BOOST_CHECK(sample_tr.starts_with("bc1p"));
    BOOST_CHECK(IsValidDestination(DecodeDestination(sample_tr)));

    // Build a full spending transaction for the 2mato1z... output
    const CAmount input_value = 500000;
    const CTxOut prev_out{input_value, spk};

    CMutableTransaction spend_tx;
    spend_tx.version = 2;
    spend_tx.vin.resize(1);
    spend_tx.vin[0].prevout = COutPoint{Txid::FromUint256(uint256::ONE), 0};
    spend_tx.vin[0].nSequence = CTxIn::SEQUENCE_FINAL;
    spend_tx.vout.resize(1);
    spend_tx.vout[0].nValue = 490000;
    spend_tx.vout[0].scriptPubKey = spk;

    PrecomputedTransactionData txdata;
    txdata.Init(spend_tx, {prev_out}, /*force=*/true);

    ScriptExecutionData execdata;
    execdata.m_annex_init = true;
    execdata.m_annex_present = false;
    uint256 sighash;
    BOOST_REQUIRE(SignatureHashPQ2Mato(sighash, execdata, spend_tx, /*in_pos=*/0, SIGHASH_DEFAULT, c.witness_prog, txdata, MissingDataBehavior::FAIL));

    // Sign Layer 3 (BIP-340 Schnorr under tweaked keypair P'_btc)
    const KeyPair tweaked_kp = btc_key.ComputeRawTweakedKeyPair(t_cls_u256);
    std::vector<unsigned char> sig_btc(64);
    BOOST_REQUIRE(tweaked_kp.SignSchnorr(sighash, sig_btc, uint256::ZERO));

    // Sign Layer 1 (FIPS 205 SLH-DSA-SHA2-128f over domain-separated M_pq)
    std::array<unsigned char, 32> sighash_arr{};
    std::copy(sighash.begin(), sighash.end(), sighash_arr.begin());
    const auto m_pq = pq::ComputePQ2MatoSigMessage(sighash_arr, c.opening.p_prime_btc, c.witness_prog);
    std::array<unsigned char, pq::SLHDSA128F_SIG_SIZE> sig_slh{};
    BOOST_REQUIRE(pq::SlhDsa128fSign(m_pq, c.sk_slh, sig_slh));

    // Encode 224-byte 5-layer witness opening preimage
    const auto opening = pq::EncodePQ2MatoOpening(c.opening);

    const std::vector<unsigned char> sig_slh_vec(sig_slh.begin(), sig_slh.end());
    const std::vector<unsigned char> opening_vec(opening.begin(), opening.end());
    const std::vector<std::vector<unsigned char>> wit_stack{sig_btc, sig_slh_vec, opening_vec};
    const CScriptWitness witness{wit_stack};
    spend_tx.vin[0].scriptWitness = witness;

    const CTransaction final_tx{spend_tx};
    SignatureCache sigcache{1024 * 1024};
    CachingTransactionSignatureChecker checker{&final_tx, /*nInIn=*/0, input_value, /*storeIn=*/true, sigcache, txdata};

    ScriptError serror = SCRIPT_ERR_OK;
    BOOST_CHECK(VerifyScript(CScript{}, spk, &final_tx.vin[0].scriptWitness, STANDARD_SCRIPT_VERIFY_FLAGS, checker, &serror));
    BOOST_CHECK_EQUAL(serror, SCRIPT_ERR_OK);

    // Second pass hits the PQ SignatureCache ('Q' entry)
    BOOST_CHECK(VerifyScript(CScript{}, spk, &final_tx.vin[0].scriptWitness, STANDARD_SCRIPT_VERIFY_FLAGS, checker, &serror));
    BOOST_CHECK_EQUAL(serror, SCRIPT_ERR_OK);

    // Policy checks: WitnessSigOps == 16, IsWitnessStandard, GetDustThreshold
    BOOST_CHECK_EQUAL(CountWitnessSigOps(CScript{}, spk, final_tx.vin[0].scriptWitness, STANDARD_SCRIPT_VERIFY_FLAGS), 16U);
    {
        CCoinsViewCache view{&CoinsViewEmpty::Get()};
        view.AddCoin(final_tx.vin[0].prevout, Coin{prev_out, 1, false}, false);
        BOOST_CHECK(IsWitnessStandard(final_tx, view));
    }
    const CAmount dust = GetDustThreshold(prev_out, CFeeRate{3000});
    BOOST_CHECK_GT(dust, 10000); // Accounts for ~17,385 B witness weight

    // Tamper test 1: flip 1 bit in BIP-340 Schnorr signature -> MUST FAIL
    {
        auto bad_stack = wit_stack;
        bad_stack[0][0] ^= 0x01;
        const CScriptWitness bad_wit{bad_stack};
        ScriptError err = SCRIPT_ERR_OK;
        TransactionSignatureChecker plain_checker{&final_tx, 0, input_value, txdata, MissingDataBehavior::FAIL};
        BOOST_CHECK(!VerifyScript(CScript{}, spk, &bad_wit, STANDARD_SCRIPT_VERIFY_FLAGS, plain_checker, &err));
        BOOST_CHECK_NE(err, SCRIPT_ERR_OK);
    }

    // Tamper test 2: flip 1 bit in FIPS 205 SLH-DSA signature -> MUST FAIL
    {
        auto bad_stack = wit_stack;
        bad_stack[1][500] ^= 0x04;
        const CScriptWitness bad_wit{bad_stack};
        ScriptError err = SCRIPT_ERR_OK;
        TransactionSignatureChecker plain_checker{&final_tx, 0, input_value, txdata, MissingDataBehavior::FAIL};
        BOOST_CHECK(!VerifyScript(CScript{}, spk, &bad_wit, STANDARD_SCRIPT_VERIFY_FLAGS, plain_checker, &err));
        BOOST_CHECK_NE(err, SCRIPT_ERR_OK);
    }

    // Tamper test 3: flip 1 bit in 224-byte opening preimage -> MUST FAIL
    {
        auto bad_stack = wit_stack;
        bad_stack[2][100] ^= 0x10;
        const CScriptWitness bad_wit{bad_stack};
        ScriptError err = SCRIPT_ERR_OK;
        TransactionSignatureChecker plain_checker{&final_tx, 0, input_value, txdata, MissingDataBehavior::FAIL};
        BOOST_CHECK(!VerifyScript(CScript{}, spk, &bad_wit, STANDARD_SCRIPT_VERIFY_FLAGS, plain_checker, &err));
        BOOST_CHECK_NE(err, SCRIPT_ERR_OK);
    }

    // Tamper test 4: wrong stack count (2 items) -> MUST FAIL
    {
        const CScriptWitness bad_wit{std::vector<std::vector<unsigned char>>{sig_btc, opening_vec}};
        ScriptError err = SCRIPT_ERR_OK;
        TransactionSignatureChecker plain_checker{&final_tx, 0, input_value, txdata, MissingDataBehavior::FAIL};
        BOOST_CHECK(!VerifyScript(CScript{}, spk, &bad_wit, STANDARD_SCRIPT_VERIFY_FLAGS, plain_checker, &err));
        BOOST_CHECK_NE(err, SCRIPT_ERR_OK);
    }
}

BOOST_AUTO_TEST_CASE(phase3_bip324_pq_transport_matrix)
{
    const auto make_key = [](uint8_t byte) {
        std::array<unsigned char, 32> raw{};
        raw.fill(byte);
        CKey k;
        k.Set(raw.begin(), raw.end(), true);
        BOOST_REQUIRE(k.IsValid());
        return k;
    };

    const std::vector<std::byte> ent_a(32, std::byte{0x11});
    const std::vector<std::byte> ent_b(32, std::byte{0x22});
    const std::vector<uint8_t> garb_a{0xde, 0xad};
    const std::vector<uint8_t> garb_b{0xbe, 0xef};

    // 1. v2-pq <-> v2-pq => upgrades to TransportProtocolType::V2_PQ ("v2-pq-tomato")
    {
        V2Transport init{1, true, make_key(0x31), ent_a, garb_a, /*enable_pq=*/true};
        V2Transport resp{2, false, make_key(0x32), ent_b, garb_b, /*enable_pq=*/true};
        DriveTransportPair(init, resp, TransportProtocolType::V2_PQ);
        BOOST_CHECK_EQUAL(TransportTypeAsString(init.GetInfo().transport_type), "v2-pq-tomato");
    }

    // 2. v2-pq (init) <-> stock v2 (resp) => 0-extra-RTT graceful downgrade to V2 ("v2")
    {
        V2Transport init{3, true, make_key(0x41), ent_a, garb_a, /*enable_pq=*/true};
        V2Transport resp{4, false, make_key(0x42), ent_b, garb_b, /*enable_pq=*/false};
        DriveTransportPair(init, resp, TransportProtocolType::V2);
        BOOST_CHECK_EQUAL(TransportTypeAsString(init.GetInfo().transport_type), "v2");
    }

    // 3. stock v2 (init) <-> v2-pq (resp) => 0-extra-RTT graceful downgrade to V2 ("v2")
    {
        V2Transport init{5, true, make_key(0x51), ent_a, garb_a, /*enable_pq=*/false};
        V2Transport resp{6, false, make_key(0x52), ent_b, garb_b, /*enable_pq=*/true};
        DriveTransportPair(init, resp, TransportProtocolType::V2);
    }

    // 4. Service flags stringification check
    const auto svc_str = serviceFlagsToStr(NODE_TOMATO_PQ | NODE_DINS | NODE_DINS_SWARM);
    BOOST_REQUIRE_EQUAL(svc_str.size(), 3U);
    BOOST_CHECK_EQUAL(svc_str[0], "TOMATO_PQ");
    BOOST_CHECK_EQUAL(svc_str[1], "DINS");
    BOOST_CHECK_EQUAL(svc_str[2], "DINS_SWARM");
}

BOOST_AUTO_TEST_CASE(phase4_dins_network_swarm_wfq_and_failclosed)
{
    // 1. NET_DINS (BIP-155 0x07, 96 bytes) round-trip + .tomato DNS interception
    BOOST_CHECK_EQUAL(GetNetworkName(NET_DINS), "dins");
    BOOST_CHECK(ParseNetwork("dins") == NET_DINS);

    std::array<uint8_t, ADDR_DINS_SIZE> raw96{};
    for (size_t i = 0; i < raw96.size(); ++i) raw96[i] = static_cast<uint8_t>((i * 29 + 7) & 0xff);

    CNetAddr dins_addr;
    BOOST_REQUIRE(dins_addr.SetDinsRaw(raw96));
    BOOST_CHECK(dins_addr.IsDins());
    BOOST_CHECK(dins_addr.IsPrivacyNet());
    BOOST_CHECK(dins_addr.IsRelayable());
    BOOST_CHECK(!dins_addr.IsAddrV1Compatible());
    BOOST_CHECK(dins_addr.GetNetwork() == NET_DINS);

    const std::string dins_str = dins_addr.ToStringAddr();
    BOOST_CHECK(dins_str.ends_with(".dins.tomato"));

    CNetAddr parsed_dins;
    BOOST_REQUIRE(parsed_dins.SetSpecial(dins_str));
    BOOST_CHECK(parsed_dins == dins_addr);

    // Human-readable *.tomato and dins://*.tomato intercepted before OS DNS
    CNetAddr host_a, host_b;
    BOOST_REQUIRE(host_a.SetSpecial("crazymonkey.tomato"));
    BOOST_REQUIRE(host_b.SetSpecial("dins://CrazyMonkey.tomato/"));
    BOOST_CHECK(host_a.IsDins());
    BOOST_CHECK(host_a == host_b);

    // BIP-155 ADDRv2 wire serialize/unserialize round-trip
    DataStream ds{};
    ds << CNetAddr::V2(dins_addr);
    BOOST_CHECK_EQUAL(static_cast<uint8_t>(ds[0]), static_cast<uint8_t>(CNetAddr::BIP155Network::DINS));
    BOOST_CHECK_EQUAL(static_cast<uint8_t>(ds[1]), ADDR_DINS_SIZE);
    CNetAddr unserialized;
    ds >> CNetAddr::V2(unserialized);
    BOOST_CHECK(unserialized == dins_addr);

    // CSubNet exact match for NET_DINS
    const CSubNet dins_subnet{dins_addr};
    BOOST_CHECK(dins_subnet.IsValid());
    BOOST_CHECK(dins_subnet.Match(dins_addr));
    BOOST_CHECK(!dins_subnet.Match(host_a));

    // 2. Reed-Solomon RS(4,2) 512B Garlic Swarm parity vs flying-tomato-full-node/swarm.mjs
    std::vector<unsigned char> payload(1000);
    for (size_t i = 0; i < payload.size(); ++i) payload[i] = static_cast<unsigned char>((i * 37 + 13) & 0xff);

    std::vector<std::array<unsigned char, dins::SWARM_CELL_SIZE>> cells;
    BOOST_REQUIRE(dins::SwarmStripe(payload, cells));
    BOOST_REQUIRE_EQUAL(cells.size(), 6U);
    BOOST_CHECK_EQUAL(Sha256Hex(cells[0]), "ce00ab4fae8d88ca91bee2b2be60a951305f265b56c977b7bed783b12b36fdb1");
    BOOST_CHECK_EQUAL(Sha256Hex(cells[4]), "4669bd5faa5c255f4a52501bd7a1c991194cb9e441f50465b35f6e06ffcb6c13");
    BOOST_CHECK_EQUAL(Sha256Hex(cells[5]), "7aa42f520870ac9a51df8cd0f702d9afd00762bdfcc6ddfd9402a31523d66e83");

    // Drop 2 data shards (shards 0 & 3) and recover byte-identical payload from remaining 4 cells
    std::vector<std::array<unsigned char, dins::SWARM_CELL_SIZE>> subset{cells[1], cells[2], cells[4], cells[5]};
    std::vector<unsigned char> recovered;
    BOOST_REQUIRE(dins::SwarmRecover(subset, recovered));
    BOOST_CHECK(recovered == payload);

    // 5-of-6 Byzantine self-healing: 1 poisoned shard among 6 is detected & bypassed cleanly!
    auto one_poisoned = cells;
    one_poisoned[4][50] ^= 0xff;
    std::vector<unsigned char> healed;
    BOOST_REQUIRE(dins::SwarmRecover(one_poisoned, healed));
    BOOST_CHECK(healed == payload);

    // Poisoned minimal 4-shard set MUST be rejected by SHA-256 piece integrity check
    std::vector<std::array<unsigned char, dins::SWARM_CELL_SIZE>> poisoned4{cells[1], cells[2], one_poisoned[4], cells[5]};
    std::vector<unsigned char> bad_out;
    BOOST_CHECK(!dins::SwarmRecover(poisoned4, bad_out));

    // 3. 3-tier WFQ Scheduler (0xeadd MINER -> 4x LEDGER) & 514B lane framing
    dins::WfqScheduler sched{dins::Disposition::MINER};
    for (int i = 0; i < 4; ++i) sched.Enqueue(dins::ChannelClass::LEDGER, cells[0]);
    for (int i = 0; i < 2; ++i) sched.Enqueue(dins::ChannelClass::STORAGE, cells[1]);
    int ledger_first_5 = 0;
    for (int i = 0; i < 5; ++i) {
        const auto [cls, cell] = sched.DrainSlot();
        if (cls == dins::ChannelClass::LEDGER) ++ledger_first_5;
    }
    BOOST_CHECK_EQUAL(ledger_first_5, 4);
    (void)sched.DrainSlot(); // remaining STORAGE
    const auto [chaff_cls, chaff_cell] = sched.DrainSlot();
    BOOST_CHECK(chaff_cls == dins::ChannelClass::COVER);
    const auto framed = dins::FrameLaneCell(0xeadd, chaff_cell);
    BOOST_CHECK_EQUAL(framed.size(), dins::WFQ_FRAMED_CELL_SIZE);
    BOOST_CHECK_EQUAL(framed[0], 0xea);
    BOOST_CHECK_EQUAL(framed[1], 0xdd);

    // 4. RFC-6962 05/Dec/2026 Genesis Merkle proof verification & backdate rejection
    std::array<unsigned char, 32> entry_id{};
    entry_id.fill(0x55);
    const auto leaf_hash = [](std::span<const unsigned char, 32> leaf) {
        unsigned char prefix = 0x00;
        std::array<unsigned char, 32> out{};
        CSHA256().Write(&prefix, 1).Write(leaf.data(), 32).Finalize(out.data());
        return out;
    };
    const auto h0 = leaf_hash(pq::MERKLE_GENESIS_ROOT_BYTES);
    const auto h1 = leaf_hash(entry_id);
    std::array<unsigned char, 32> root{};
    {
        unsigned char prefix = 0x01;
        CSHA256().Write(&prefix, 1).Write(h0.data(), 32).Write(h1.data(), 32).Finalize(root.data());
    }
    const std::vector<dins::MerkleProofStep> entry_proof{{h0, /*sibling_is_right=*/false}};
    const std::vector<dins::MerkleProofStep> leaf0_proof{{h1, /*sibling_is_right=*/true}};
    BOOST_CHECK(dins::VerifyDinsGenesisMerkleProof(entry_id, entry_proof, leaf0_proof, root, dins::GENESIS_FLOOR_MS));
    BOOST_CHECK(!dins::VerifyDinsGenesisMerkleProof(entry_id, entry_proof, leaf0_proof, root, dins::GENESIS_FLOOR_MS - 1));

    // 5. -dinsonly=1 fail-closed loopback-only lock refuses clearnet ConnectDirectly
    dins::SetDinsOnlyFailClosed(true);
    const CService clearnet_target = LookupNumeric("1.1.1.1", 8333);
    BOOST_REQUIRE(clearnet_target.IsValid());
    BOOST_CHECK(ConnectDirectly(clearnet_target, /*manual_connection=*/false) == nullptr);
    dins::SetDinsOnlyFailClosed(false);
}

BOOST_AUTO_TEST_CASE(phase5_embedded_tomato_fullnode_exit_vpn_and_mode_b_p2tr)
{
    auto parse_arr = []<size_t N>(std::string_view hex) {
        const auto v = TryParseHex<unsigned char>(hex);
        BOOST_REQUIRE(v.has_value() && v->size() == N);
        std::array<unsigned char, N> out{};
        std::copy(v->begin(), v->end(), out.begin());
        return out;
    };

    // 1. Cross-language byte-identical KATs vs flying-tomato-full-node
    {
        const auto key = parse_arr.template operator()<32>("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        const auto iv  = parse_arr.template operator()<12>("a0a1a2a3a4a5a6a7a8a9aaab");
        const auto aad = *TryParseHex<unsigned char>("666c79696e672d746f6d61746f2f6161642f7631");
        const auto pt  = *TryParseHex<unsigned char>("5468652054696d65732030352f4465632f3230323620512d4461793a2061726520414920616e64207175616e74756d20636f6d707574696e672061626f757420746f20627265616b2074686520696e7465726e65743f");
        std::vector<unsigned char> ct;
        std::array<unsigned char, 16> tag{};
        BOOST_REQUIRE(tomato::Aes256GcmEncrypt(key, iv, aad, pt, ct, tag));
        BOOST_CHECK_EQUAL(HexStr(ct), "b270190d11a26fda1145b7e6283ea5bd5f9e6922a4971341d86f5fbc5fca0764f2370edfce4c371d2ee965a67d0feed924742b3817a47310267e6a3ccb05f190c0d3a50d42c0858bd496977dafa7a2cea879c5c1b1fe");
        BOOST_CHECK_EQUAL(HexStr(tag), "a23b9f0908ab23dbf606152e52031b80");

        std::vector<unsigned char> dec;
        BOOST_REQUIRE(tomato::Aes256GcmDecrypt(key, iv, aad, ct, tag, dec));
        BOOST_CHECK(dec == pt);
        tag[0] ^= 0x01;
        BOOST_CHECK(!tomato::Aes256GcmDecrypt(key, iv, aad, ct, tag, dec));

        // HKDF-SHA512 KAT vs @noble/hashes
        const std::string salt_s = "flying-tomato/salt/v1";
        const std::string info_s = "flying-tomato/info/v1";
        std::array<unsigned char, 64> hkdf_out{};
        BOOST_REQUIRE(tomato::HkdfSha512(
            key,
            {reinterpret_cast<const unsigned char*>(salt_s.data()), salt_s.size()},
            {reinterpret_cast<const unsigned char*>(info_s.data()), info_s.size()},
            hkdf_out));
        BOOST_CHECK_EQUAL(HexStr(hkdf_out),
            "757ac4d68a760fcddfe44809e49256f3c4a6150730a9aed2ea960e5579912d90"
            "fe90d41467f4467d738ccae5ebb983176d20313618c6877661009907b6853013");

        // Ed25519 + nodeChildOf + deriveBridgeKemFromEdSecret KATs
        const auto ed_sec = parse_arr.template operator()<32>("1112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f30");
        std::array<unsigned char, 32> ed_pub{};
        pq::Ed25519PublicKey(ed_sec, ed_pub);
        BOOST_CHECK_EQUAL(HexStr(ed_pub), "ed54a59fb1ac3a51239351362941b868e85a60e3d7b2485d828821dc7a69c279");
        BOOST_CHECK_EQUAL(HexStr(tomato::NodeChildOf(ed_pub)),
            "63deffaae1e3602b1da7a01c7dd8ebb655e0e02a6f2ca2a572df8cdba291aa35"
            "3c83e08e6f7ff8a9ecc91152c4d0556fc7f0f91b7bf4cd13487e81f5e5c97e27");

        std::array<unsigned char, pq::MLKEM768_EK_SIZE> bridge_ek{};
        std::array<unsigned char, pq::MLKEM768_DK_SIZE> bridge_dk{};
        BOOST_REQUIRE(tomato::DeriveBridgeKemFromEdSecret(ed_sec, bridge_ek, bridge_dk));
        BOOST_CHECK_EQUAL(Sha256Hex(bridge_ek), "ef3f8d1f5f87caf192dcbb1475ee0e8fefa5c970f86339702a937a610b63390d");

        // DeriveRoundLaneTags KAT vs distributed.mjs
        std::array<unsigned char, 32> link_key{};
        link_key.fill(0x33);
        const auto tags = tomato::DeriveRoundLaneTags(link_key, 7, 42);
        const std::array<uint16_t, 6> expected_tags{63785, 55225, 59445, 33435, 57678, 40859};
        BOOST_CHECK(tags == expected_tags);

        // CanonJson KAT vs contract.mjs
        UniValue obj(UniValue::VOBJ);
        obj.pushKV("z", 1);
        obj.pushKV("m", UniValue::VNULL);
        UniValue arr(UniValue::VARR);
        arr.push_back(true);
        UniValue inner(UniValue::VOBJ);
        inner.pushKV("d", "x");
        inner.pushKV("b", 2);
        arr.push_back(inner);
        obj.pushKV("a", arr);
        BOOST_CHECK_EQUAL(tomato::CanonJson(obj), "{\"a\":[true,{\"b\":2,\"d\":\"x\"}],\"m\":null,\"z\":1}");

        // SignPublicExitLsa & VerifyPublicExitLsa KAT vs exit-vpn.mjs
        const std::string b32 = std::string(52, 'a') + ".b32.i2p";
        std::array<unsigned char, 32> bx{};
        bx.fill(0x22);
        tomato::PublicExitLsa lsa;
        std::string lsa_err;
        BOOST_REQUIRE(tomato::SignPublicExitLsa(
            ed_sec, ed_pub, b32, HexStr(bx), HexStr(bridge_ek),
            "mullvad", 100000, true, 60000, 1796428800000ULL, lsa, lsa_err));
        BOOST_CHECK_EQUAL(lsa.sig_hex,
            "1a1b1496f1f84c61882a7078c4aa55579710a187197af5b4653658e5c75c1f78"
            "8b94e23d947effe680030f61bc1cadf91a3341853939baa5a1c02e4bf00b5b09");
        BOOST_CHECK(tomato::VerifyPublicExitLsa(lsa, 1796428810000ULL, lsa_err));
    }

    // 2. Exit VPN Sanitizers, 15 Providers, Public Relay Risk Notice & Fail-Closed Egress
    {
        BOOST_CHECK_EQUAL(tomato::GetExitVpnProviders().size(), 15U);

        std::string sanitized, err;
        BOOST_CHECK(!tomato::SanitizeWireGuardConfig("[Interface]\nPrivateKey = abc\nPostUp = rm -rf /\n", sanitized, err));
        BOOST_CHECK(!tomato::SanitizeOvpnConfig("client\nscript-security 2\nup /bin/sh\n", sanitized, err));
        BOOST_CHECK(tomato::SanitizeWireGuardConfig("[Interface]\nAddress = 10.64.0.1/32\n[Peer]\nEndpoint = 1.2.3.4:51820\nAllowedIPs = 0.0.0.0/0\n", sanitized, err));

        tomato::ExitVpnController vpn;
        tomato::ExitVpnConfig pub_no_ack;
        pub_no_ack.enabled = true;
        pub_no_ack.mode = tomato::ExitVpnMode::PUBLIC;
        pub_no_ack.provider_id = "mullvad";
        pub_no_ack.interface_name = "wg0";
        pub_no_ack.public_relay_risk_ack = false;
        BOOST_CHECK(!vpn.Configure(pub_no_ack, "secret-token", "", err));
        BOOST_CHECK(err.find("PUBLIC") != std::string::npos);

        tomato::ExitVpnConfig vpngate_no_ack;
        vpngate_no_ack.enabled = true;
        vpngate_no_ack.mode = tomato::ExitVpnMode::PRIVATE;
        vpngate_no_ack.provider_id = "vpngate";
        vpngate_no_ack.vpngate_log_ack = false;
        BOOST_CHECK(!vpn.Configure(vpngate_no_ack, "", "", err));

        pub_no_ack.public_relay_risk_ack = true;
        BOOST_CHECK(vpn.Configure(pub_no_ack, "secret-token", "", err));

        // Fail-closed clearnet refusal when Exit VPN is required and inactive
        tomato::SetExitVpnRequired(true);
        tomato::SetExitVpnActive(false);
        const CService clearnet_target = LookupNumeric("1.1.1.1", 8333);
        BOOST_REQUIRE(clearnet_target.IsValid());
        BOOST_CHECK(ConnectDirectly(clearnet_target, /*manual_connection=*/false) == nullptr);
        tomato::SetExitVpnRequired(false);
    }

    // 3. Mode B Mainnet-Safe P2TR + 17,318B PQ Annex full BIP-341 consensus + policy + SLH-DSA test
    {
        const auto sk_btc_bytes = parse_arr.template operator()<32>("a1b2c3d4e5f60718293a4b5c6d7e8f90112233445566778899aabbccddeeff01");
        const auto ed_secret    = parse_arr.template operator()<32>("102030405060708090a0b0c0d0e0f00102030405060708090a0b0c0d0e0f1011");

        CKey base_key;
        base_key.Set(sk_btc_bytes.begin(), sk_btc_bytes.end(), /*fCompressedIn=*/true);
        BOOST_REQUIRE(base_key.IsValid());
        const XOnlyPubKey internal_xonly{base_key.GetPubKey()};
        std::array<unsigned char, 32> p_btc_arr{};
        std::copy(internal_xonly.begin(), internal_xonly.end(), p_btc_arr.begin());

        pq::PQ2MatoConstituents c{};
        BOOST_REQUIRE(pq::DerivePQ2MatoConstituents(sk_btc_bytes, p_btc_arr, ed_secret, /*output_index=*/0, {}, c));

        // Mode B Taproot tweak: P'_p2tr = TapTweak(P_btc, H_pq_commit) -> standard bc1p... address!
        const auto p2tr_commit = pq::ComputePQ2MatoP2TRCommit(c.opening);
        uint256 p2tr_commit_u256;
        std::copy(p2tr_commit.begin(), p2tr_commit.end(), p2tr_commit_u256.begin());
        const auto tweaked_opt = internal_xonly.CreateTapTweak(&p2tr_commit_u256);
        BOOST_REQUIRE(tweaked_opt.has_value());
        std::copy(tweaked_opt->first.begin(), tweaked_opt->first.end(), c.opening.p_prime_btc.begin());

        const WitnessV1Taproot p2tr_dest{tweaked_opt->first};
        const CScript p2tr_spk = GetScriptForDestination(p2tr_dest);
        const std::string p2tr_addr = EncodeDestination(p2tr_dest);
        BOOST_CHECK(p2tr_addr.starts_with("bc1p") || p2tr_addr.starts_with("bcrt1p"));

        const CAmount input_value = 250000;
        const CTxOut prev_out{input_value, p2tr_spk};
        CMutableTransaction mtx;
        mtx.version = 2;
        mtx.vin.resize(1);
        mtx.vin[0].prevout = COutPoint{Txid::FromUint256(uint256::ONE), 0};
        mtx.vout.resize(1);
        mtx.vout[0].nValue = input_value - 5000;
        mtx.vout[0].scriptPubKey = p2tr_spk;

        const CTransaction tx_const{mtx};
        const std::vector<CTxOut> spent_outs{prev_out};
        PrecomputedTransactionData txdata;
        txdata.Init(tx_const, std::vector<CTxOut>{spent_outs}, /*force=*/true);

        // Step 3a: Compute tap_sighash_no_annex -> sign M_pq with SLH-DSA-SHA2-128f -> pack 17,318B annex
        ScriptExecutionData exec_no_annex;
        exec_no_annex.m_annex_init = true;
        exec_no_annex.m_annex_present = false;
        uint256 sighash_no_annex;
        BOOST_REQUIRE(SignatureHashSchnorr(sighash_no_annex, exec_no_annex, tx_const, 0, SIGHASH_DEFAULT, SigVersion::TAPROOT, txdata, MissingDataBehavior::FAIL));

        std::array<unsigned char, 32> sh_no_annex_arr{};
        std::copy(sighash_no_annex.begin(), sighash_no_annex.end(), sh_no_annex_arr.begin());
        const auto m_pq = pq::ComputePQ2MatoP2TRSigMessage(sh_no_annex_arr, c.opening.p_prime_btc, c.opening);
        std::array<unsigned char, pq::SLHDSA128F_SIG_SIZE> sig_slh{};
        BOOST_REQUIRE(pq::SlhDsa128fSign(m_pq, c.sk_slh, sig_slh));

        const auto annex = pq::EncodePQ2MatoAnnex(c.opening, sig_slh);
        BOOST_CHECK_EQUAL(annex.size(), pq::PQ2MATO_ANNEX_SIZE);
        BOOST_CHECK(pq::IsPQ2MatoAnnex(annex));
        BOOST_CHECK(pq::VerifyPQ2MatoP2TRAnnexSignature(sh_no_annex_arr, c.opening.p_prime_btc, annex));

        // Step 3b: Compute BIP-341 tap_sighash_with_annex -> sign BIP-340 Schnorr with tweaked key
        ScriptExecutionData exec_with_annex;
        exec_with_annex.m_annex_init = true;
        exec_with_annex.m_annex_present = true;
        exec_with_annex.m_annex_hash = (HashWriter{} << annex).GetSHA256();
        uint256 sighash_with_annex;
        BOOST_REQUIRE(SignatureHashSchnorr(sighash_with_annex, exec_with_annex, tx_const, 0, SIGHASH_DEFAULT, SigVersion::TAPROOT, txdata, MissingDataBehavior::FAIL));

        std::vector<unsigned char> sig_schnorr(64);
        const uint256 aux_rand{};
        BOOST_REQUIRE(base_key.SignSchnorr(sighash_with_annex, sig_schnorr, &p2tr_commit_u256, aux_rand));

        mtx.vin[0].scriptWitness = CScriptWitness{std::vector<std::vector<unsigned char>>{sig_schnorr, annex}};
        const CTransaction final_tx{mtx};

        // Must pass STOCK Bitcoin Taproot consensus (WITHOUT SCRIPT_VERIFY_PQ2MATO!)
        const script_verify_flags stock_mainnet_flags = STANDARD_SCRIPT_VERIFY_FLAGS & ~SCRIPT_VERIFY_PQ2MATO;
        ScriptError serror = SCRIPT_ERR_OK;
        TransactionSignatureChecker checker{&final_tx, 0, input_value, txdata, MissingDataBehavior::FAIL};
        BOOST_CHECK(VerifyScript(CScript{}, p2tr_spk, &final_tx.vin[0].scriptWitness, stock_mainnet_flags, checker, &serror));
        BOOST_CHECK_EQUAL(serror, SCRIPT_ERR_OK);

        // Must pass IsWitnessStandard for Mode B PQ annex and REJECT arbitrary non-PQ annexes
        CCoinsViewCache coins{&CoinsViewEmpty::Get()};
        coins.AddCoin(mtx.vin[0].prevout, Coin{prev_out, 1, false}, false);
        BOOST_CHECK(IsWitnessStandard(final_tx, coins));

        CMutableTransaction bad_annex_mtx = mtx;
        bad_annex_mtx.vin[0].scriptWitness = CScriptWitness{std::vector<std::vector<unsigned char>>{sig_schnorr, {0x50, 'B', 'A', 'D'}}};
        BOOST_CHECK(!IsWitnessStandard(CTransaction{bad_annex_mtx}, coins));

        // Flip 1 bit in SLH-DSA annex -> Mode B PQ verifier MUST reject
        auto tampered_annex = annex;
        tampered_annex[500] ^= 0x08;
        BOOST_CHECK(!pq::VerifyPQ2MatoP2TRAnnexSignature(sh_no_annex_arr, c.opening.p_prime_btc, tampered_annex));
    }

    // 4. EmbeddedTomatoNode hidden 0xeadd mining swarm + StripeAndFrameForPeer/IngestFramedCells round-trip
    {
        const fs::path tmp_dir = fs::temp_directory_path() / "ft_btc_unit_embedded_node";
        fs::remove_all(tmp_dir);
        tomato::EmbeddedTomatoNode node;
        std::string init_err;
        BOOST_REQUIRE(node.Initialize(tmp_dir, /*dins_enabled=*/true, /*dins_only=*/false,
                                      /*swarm_enabled=*/true, dins::Disposition::MINER,
                                      "miner-test.tomato", init_err));
        BOOST_CHECK(node.IsDinsEnabled());
        BOOST_CHECK(node.IsSwarmActive());
        BOOST_CHECK(node.GetHiddenDisposition() == dins::Disposition::MINER);
        BOOST_CHECK(node.GetCanonicalDinsHost().ends_with(".dins.tomato"));
        BOOST_CHECK(node.ResolveTomatoHost("miner-test.tomato").has_value());

        // Verify hidden 0xeadd disposition is NEVER exposed in public JSON
        const UniValue pub_info = node.GetDinsInfoJson(/*include_local_hidden_disposition=*/false);
        BOOST_CHECK_EQUAL(pub_info["wfq"]["publicly_hidden"].get_bool(), true);
        BOOST_CHECK(pub_info.write().find("0xeadd") == std::string::npos);

        // Solo/virtual mining swarm dispatch
        std::vector<unsigned char> fake_cmpct(1200, 0xAB);
        BOOST_REQUIRE(node.DispatchMinedCompactBlock(uint256::ONE, fake_cmpct));
        const auto m = node.GetSwarmMetrics();
        BOOST_CHECK_GE(m.blocks_mined_striped, 1U);
        BOOST_CHECK_GE(m.cells_striped, 6U);

        // Live peer StripeAndFrameForPeer -> drop 2 cells -> IngestFramedCells recovery
        std::array<unsigned char, 32> peer_key{};
        peer_key.fill(0x77);
        uint64_t epoch{0}, round{0};
        std::vector<std::array<unsigned char, dins::WFQ_FRAMED_CELL_SIZE>> framed;
        BOOST_REQUIRE(node.StripeAndFrameForPeer(tomato::SwarmInnerType::CMPCTBLOCK, fake_cmpct, peer_key, epoch, round, framed));
        BOOST_REQUIRE_GE(framed.size(), 6U);

        // Keep only 4 non-chaff cells (drop 2 shards) and verify exact recovery
        std::vector<std::array<unsigned char, dins::WFQ_FRAMED_CELL_SIZE>> partial;
        for (size_t i = 0; i < framed.size(); ++i) {
            if (i == 0 || i == 3) continue; // drop 2 cells
            partial.push_back(framed[i]);
        }
        const auto rec = node.IngestFramedCells(peer_key, epoch, round, partial);
        BOOST_REQUIRE_EQUAL(rec.size(), 1U);
        BOOST_CHECK(rec[0].type == tomato::SwarmInnerType::CMPCTBLOCK);
        BOOST_CHECK(rec[0].payload == fake_cmpct);

        fs::remove_all(tmp_dir);
    }
}

BOOST_AUTO_TEST_CASE(privacy_optin_exitvpn_and_multistripe_chunking)
{
    // 1. Private-by-default miner vs explicit relay & searchability opt-in
    {
        const fs::path tmp_priv = fs::temp_directory_path() / "ft_btc_unit_priv_miner";
        fs::remove_all(tmp_priv);
        tomato::EmbeddedTomatoNode priv_node;
        std::string err;
        // Attempting public_searchable=true without dins_relay=true MUST clamp public_searchable to false!
        BOOST_REQUIRE(priv_node.Initialize(tmp_priv, /*dins_enabled=*/true, /*dins_only=*/false,
                                           /*swarm_enabled=*/true, dins::Disposition::MINER,
                                           "", err, /*dins_relay=*/false, /*public_searchable=*/true));
        BOOST_CHECK(!priv_node.IsDinsRelayOptIn());
        BOOST_CHECK(!priv_node.IsPublicSearchable());
        const UniValue j = priv_node.GetDinsInfoJson(false);
        BOOST_CHECK_EQUAL(j["dins_relay_opt_in"].get_bool(), false);
        BOOST_CHECK_EQUAL(j["public_searchable"].get_bool(), false);

        // Explicit opt-in enables both relay and optional public searchability
        const fs::path tmp_pub = fs::temp_directory_path() / "ft_btc_unit_pub_relay";
        fs::remove_all(tmp_pub);
        tomato::EmbeddedTomatoNode pub_node;
        BOOST_REQUIRE(pub_node.Initialize(tmp_pub, true, false, true, dins::Disposition::MINER,
                                          "relay-optin.tomato", err, /*dins_relay=*/true, /*public_searchable=*/true));
        BOOST_CHECK(pub_node.IsDinsRelayOptIn());
        BOOST_CHECK(pub_node.IsPublicSearchable());

        // 2. Multi-stripe (>60 cells) chunked delivery simulating a 2-input Mode B PQ tx (~36 KB -> 120 cells)
        std::vector<unsigned char> pq_tx_36k(36000);
        for (size_t i = 0; i < pq_tx_36k.size(); ++i) pq_tx_36k[i] = static_cast<unsigned char>((i * 131 + 17) & 0xff);

        std::array<unsigned char, 32> peer_key{};
        peer_key.fill(0x42);
        uint64_t epoch{0}, round{0};
        std::vector<std::array<unsigned char, dins::WFQ_FRAMED_CELL_SIZE>> framed;
        BOOST_REQUIRE(pub_node.StripeAndFrameForPeer(tomato::SwarmInnerType::TX, pq_tx_36k, peer_key, epoch, round, framed));
        BOOST_REQUIRE_GT(framed.size(), 64U); // Exceeds single DINSSWARM message limit (64)

        // Deliver in <= 60-cell chunks exactly as net_processing.cpp does
        std::vector<tomato::RecoveredSwarmMessage> all_rec;
        for (size_t off = 0; off < framed.size(); off += 60) {
            const size_t n = std::min<size_t>(60, framed.size() - off);
            std::vector<std::array<unsigned char, dins::WFQ_FRAMED_CELL_SIZE>> chunk(
                framed.begin() + static_cast<ptrdiff_t>(off),
                framed.begin() + static_cast<ptrdiff_t>(off + n));
            auto part = priv_node.IngestFramedCells(peer_key, epoch, round, chunk);
            all_rec.insert(all_rec.end(), part.begin(), part.end());
        }
        BOOST_REQUIRE_EQUAL(all_rec.size(), 1U);
        BOOST_CHECK(all_rec[0].type == tomato::SwarmInnerType::TX);
        BOOST_CHECK(all_rec[0].payload == pq_tx_36k);

        // 3. Multipath RS(4,2) shard scattering across 3 peers: any 2 of 3 peers recover the full payload
        std::vector<std::array<unsigned char, dins::SWARM_CELL_SIZE>> raw_cells;
        BOOST_REQUIRE(dins::SwarmStripe(pq_tx_36k, raw_cells));
        const auto buckets = tomato::EmbeddedTomatoNode::PartitionCellsMultipath(raw_cells, 3);
        BOOST_REQUIRE_EQUAL(buckets.size(), 3U);
        BOOST_CHECK_EQUAL(buckets[0].size(), raw_cells.size() / 3); // Exactly 2 shards/stripe/peer
        std::vector<std::array<unsigned char, dins::SWARM_CELL_SIZE>> two_peers = buckets[0];
        two_peers.insert(two_peers.end(), buckets[2].begin(), buckets[2].end()); // Drop peer 1 completely!
        std::vector<unsigned char> recovered_mp;
        BOOST_REQUIRE(dins::SwarmRecover(two_peers, recovered_mp));
        BOOST_CHECK(recovered_mp == pq_tx_36k);

        fs::remove_all(tmp_priv);
        fs::remove_all(tmp_pub);
    }

    // 4. Exit VPN interface name validation (via Configure()) & bind-interface guard
    {
        tomato::ExitVpnController ctrl;
        std::string verr;
        tomato::ExitVpnConfig bad_cfg;
        bad_cfg.enabled = true;
        bad_cfg.provider_id = "mullvad";
        bad_cfg.interface_name = "wg0;rm -rf /";
        BOOST_CHECK(!ctrl.Configure(bad_cfg, "", "", verr));
        bad_cfg.interface_name = "this_iface_name_is_too_long_16";
        BOOST_CHECK(!ctrl.Configure(bad_cfg, "", "", verr));
        // Empty interface_name must default safely to "wg0" (never bypassing 2s watchdog)
        tomato::ExitVpnConfig empty_iface_cfg;
        empty_iface_cfg.enabled = true;
        empty_iface_cfg.provider_id = "mullvad";
        empty_iface_cfg.interface_name = "";
        BOOST_CHECK(ctrl.Configure(empty_iface_cfg, "", "", verr));
        BOOST_CHECK_EQUAL(tomato::GetExitVpnBindInterface(), "wg0");
    }
    tomato::SetExitVpnBindInterface("tun_ft0");
    BOOST_CHECK_EQUAL(tomato::GetExitVpnBindInterface(), "tun_ft0");
    tomato::SetExitVpnBindInterface("");
    BOOST_CHECK_EQUAL(tomato::GetExitVpnBindInterface(), "");
}

BOOST_AUTO_TEST_CASE(multichain_30min_epoch_checkpoint_and_eclipse_telemetry)
{
    // 1. Canonical sorted RFC-6962 DAG root MUST be order-independent across peers
    std::array<unsigned char, 32> id_a{}; id_a.fill(0x11);
    std::array<unsigned char, 32> id_b{}; id_b.fill(0x55);
    std::array<unsigned char, 32> id_c{}; id_c.fill(0xaa);
    uint32_t count1 = 0, count2 = 0;
    const auto root1 = dins::ComputeCanonicalDagEpochRoot({id_c, id_a, id_b, id_a}, &count1);
    const auto root2 = dins::ComputeCanonicalDagEpochRoot({id_b, id_c, id_a}, &count2);
    BOOST_CHECK_EQUAL(count1, 4U); // Leaf 0 (MERKLE_GENESIS_ROOT) + 3 unique sorted IDs
    BOOST_CHECK_EQUAL(count2, 4U);
    BOOST_CHECK(root1 == root2);

    // 2. Build a real PoW-valid 11-header Bitcoin UTXO_POW anchor (easy nBits = 0x207fffff)
    const uint64_t epoch30 = 100;
    const uint64_t t_start_ms = dins::Epoch30StartMs(epoch30);
    const uint64_t t_end_ms = dins::Epoch30EndMs(epoch30);
    const uint32_t base_time_sec = static_cast<uint32_t>((t_start_ms / 1000ULL) + 60);

    std::vector<unsigned char> btc_proof;
    btc_proof.push_back(11);
    std::array<unsigned char, 32> prev_hash{};
    prev_hash.fill(0x01);
    for (uint32_t i = 0; i < 11; ++i) {
        std::array<unsigned char, 80> hdr{};
        // version = 0x20000000 LE
        hdr[3] = 0x20;
        std::memcpy(hdr.data() + 4, prev_hash.data(), 32);
        // merkle root deterministic
        hdr[36] = static_cast<unsigned char>(0xA0 + i);
        // timestamp LE
        const uint32_t ts = base_time_sec + i * 120;
        hdr[68] = static_cast<unsigned char>(ts & 0xff);
        hdr[69] = static_cast<unsigned char>((ts >> 8) & 0xff);
        hdr[70] = static_cast<unsigned char>((ts >> 16) & 0xff);
        hdr[71] = static_cast<unsigned char>((ts >> 24) & 0xff);
        // nBits = 0x207fffff LE (regtest difficulty: target = 0x7fffff * 2^(8*29))
        hdr[72] = 0xff; hdr[73] = 0xff; hdr[74] = 0x7f; hdr[75] = 0x20;
        // Mine nonce until SHA256d(hdr)[31] <= 0x7f
        std::array<unsigned char, 32> h1{}, h2{};
        for (uint32_t nonce = 0; nonce < 100000; ++nonce) {
            hdr[76] = static_cast<unsigned char>(nonce & 0xff);
            hdr[77] = static_cast<unsigned char>((nonce >> 8) & 0xff);
            hdr[78] = static_cast<unsigned char>((nonce >> 16) & 0xff);
            hdr[79] = static_cast<unsigned char>((nonce >> 24) & 0xff);
            CSHA256().Write(hdr.data(), 80).Finalize(h1.data());
            CSHA256().Write(h1.data(), 32).Finalize(h2.data());
            if (h2[31] < 0x7f) break;
        }
        prev_hash = h2;
        btc_proof.insert(btc_proof.end(), hdr.begin(), hdr.end());
    }
    const uint64_t expected_mtp = base_time_sec + 5 * 120;

    dins::ChainAnchorV1 btc_anchor;
    btc_anchor.anchor_type = dins::ChainAnchorType::UTXO_POW;
    btc_anchor.chain_tag = {'B', 'T', 'C', 0};
    btc_anchor.tip_height = 950'000;
    btc_anchor.tip_hash = prev_hash;
    btc_anchor.median_time_sec = expected_mtp;
    btc_anchor.proof = btc_proof;

    dins::ChainAnchorV1 eth_anchor;
    eth_anchor.anchor_type = dins::ChainAnchorType::EVM_BEACON_POS;
    eth_anchor.chain_tag = {'E', 'T', 'H', 0};
    eth_anchor.tip_height = 24'100'000;
    eth_anchor.tip_hash.fill(0xE1);
    eth_anchor.median_time_sec = expected_mtp + 12;
    eth_anchor.proof.assign(232, 0x33);

    dins::ChainAnchorV1 sol_anchor;
    sol_anchor.anchor_type = dins::ChainAnchorType::SOLANA_BFT;
    sol_anchor.chain_tag = {'S', 'O', 'L', 0};
    sol_anchor.tip_height = 380'000'000;
    sol_anchor.tip_hash.fill(0x50);
    sol_anchor.median_time_sec = expected_mtp + 24;
    sol_anchor.proof.assign(40, 0x44);

    dins::EpochCheckpointV1 ckpt;
    ckpt.epoch30 = epoch30;
    ckpt.t_start_ms = t_start_ms;
    ckpt.t_end_ms = t_end_ms;
    ckpt.prev_ckpt_hash = pq::MERKLE_GENESIS_ROOT_BYTES;
    ckpt.dag_epoch_root = root1;
    ckpt.dag_entry_count = count1;
    ckpt.dag_chain_acc = dins::ComputeDagChainAccumulator(pq::MERKLE_GENESIS_ROOT_BYTES, epoch30, root1);
    ckpt.chain_anchors = {btc_anchor, eth_anchor, sol_anchor}; // Sorted strictly ascending by (type, tag)

    // Sign with 2 distinct Ed25519 validators
    std::array<unsigned char, 32> sk1{}, sk2{}, pk1{}, pk2{};
    sk1.fill(0x21); sk2.fill(0x22);
    pq::Ed25519PublicKey(sk1, pk1);
    pq::Ed25519PublicKey(sk2, pk2);
    const auto ckpt_hash = dins::ComputeEpochCheckpointHash(ckpt);
    dins::CheckpointAttestationV1 a1{pk1, {}};
    dins::CheckpointAttestationV1 a2{pk2, {}};
    pq::Ed25519Sign(ckpt_hash, sk1, a1.ed_sig);
    pq::Ed25519Sign(ckpt_hash, sk2, a2.ed_sig);
    ckpt.attestations = (pk1 < pk2) ? std::vector{a1, a2} : std::vector{a2, a1};

    // 3. Round-trip wire encode -> decode -> full verification
    const auto wire = dins::EncodeEpochCheckpoint(ckpt);
    BOOST_CHECK_LT(wire.size(), 1880U); // Entire 3-chain BTC+ETH+SOL checkpoint fits in 1 RS(4,2) swarm stripe!
    dins::EpochCheckpointV1 decoded;
    BOOST_REQUIRE(dins::DecodeEpochCheckpoint(wire, decoded));
    std::string verr;
    BOOST_CHECK_MESSAGE(dins::VerifyEpochCheckpoint(decoded, /*verify_pow=*/true, /*min_quorum_sigs=*/2, &verr), verr);

    // Tamper 1 bit in Bitcoin MTP -> MUST fail
    auto bad_mtp = decoded;
    bad_mtp.chain_anchors[0].median_time_sec += 1;
    BOOST_CHECK(!dins::VerifyEpochCheckpoint(bad_mtp, true, 2, &verr));

    // Tamper 1 bit in Ed25519 signature -> MUST fail
    auto bad_sig = decoded;
    bad_sig.attestations[0].ed_sig[10] ^= 0x01;
    BOOST_CHECK(!dins::VerifyEpochCheckpoint(bad_sig, true, 2, &verr));

    // 4. EmbeddedTomatoNode ingestion, non-forking eclipse/clock-skew telemetry, and 2/30m per-peer rate limit
    const fs::path tmp_dir = fs::temp_directory_path() / "ft_btc_unit_ckpt";
    fs::remove_all(tmp_dir);
    tomato::EmbeddedTomatoNode node;
    std::string err;
    BOOST_REQUIRE(node.Initialize(tmp_dir, true, false, true, dins::Disposition::MINER, "", err));

    BOOST_REQUIRE(node.IngestEpochCheckpoint(/*peer_id=*/7, wire, err, true, 2));
    // Local tip lagging 10 blocks behind PoW-verified BTC anchor -> eclipse_suspected == true
    const auto eclipsed = node.CrossValidateTipWithCheckpoint(949'990, expected_mtp);
    BOOST_CHECK(eclipsed.has_checkpoint);
    BOOST_CHECK(eclipsed.eclipse_suspected);
    BOOST_CHECK(!eclipsed.clock_skew_warning);
    BOOST_CHECK_EQUAL(eclipsed.anchored_chain_count, 3U);

    // Local tip synced -> eclipse_suspected == false; clock off by 4000s -> clock_skew_warning == true
    const auto skewed = node.CrossValidateTipWithCheckpoint(950'000, expected_mtp + 4000);
    BOOST_CHECK(!skewed.eclipse_suspected);
    BOOST_CHECK(skewed.clock_skew_warning);

    // Rate limit: 2nd checkpoint in same 30-min window succeeds, 3rd from same peer MUST be rejected!
    BOOST_CHECK(node.IngestEpochCheckpoint(/*peer_id=*/7, wire, err, true, 2));
    BOOST_CHECK(!node.IngestEpochCheckpoint(/*peer_id=*/7, wire, err, true, 2));

    fs::remove_all(tmp_dir);
}

BOOST_AUTO_TEST_SUITE_END()
