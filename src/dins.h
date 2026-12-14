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

#ifndef BITCOIN_DINS_H
#define BITCOIN_DINS_H

#include <crypto/pq/pq2mato.h>

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace dins {

// Exact parity constants with flying-tomato-full-node/swarm.mjs & distributed.mjs
inline constexpr size_t SWARM_CELL_SIZE   = 512;
inline constexpr size_t SWARM_HEADER_SIZE = 42;
inline constexpr size_t SWARM_BODY_SIZE   = SWARM_CELL_SIZE - SWARM_HEADER_SIZE; // 470
inline constexpr uint8_t SWARM_MAGIC      = 0x54; // 'T'
inline constexpr uint8_t SWARM_VERSION    = 1;
inline constexpr size_t SWARM_DATA_SHARDS = 4;
inline constexpr size_t SWARM_PARITY_SHARDS = 2;
inline constexpr size_t SWARM_TOTAL_SHARDS  = SWARM_DATA_SHARDS + SWARM_PARITY_SHARDS; // 6
inline constexpr size_t SWARM_MAX_STRIPES   = 255;
inline constexpr size_t SWARM_MAX_PAYLOAD   = SWARM_MAX_STRIPES * SWARM_DATA_SHARDS * SWARM_BODY_SIZE; // 479,400 B
inline constexpr size_t WFQ_FRAMED_CELL_SIZE = 2 + SWARM_CELL_SIZE; // 514 B

// 05/Dec/2026 UTC Timestamp Floor (GENESIS_FLOOR_MS in dins-cert.mjs)
inline constexpr uint64_t GENESIS_FLOOR_MS = 1796428800000ULL;

// Local-only 3-tier WFQ disposition codes (exact parity with distributed.mjs:278-282)
enum class Disposition : uint16_t {
    PASSIVE = 0x1098, // weights [1, 4, 1, 2, 1] -> 4x STORAGE
    ACTIVE  = 0xe9dc, // weights [1, 1, 4, 2, 2] -> 4x SERVICE
    MINER   = 0xeadd, // weights [4, 1, 1, 2, 2] -> 4x LEDGER (HEADERS/CMPCTBLOCK/TX)
};

enum class ChannelClass : uint8_t {
    LEDGER  = 0,
    STORAGE = 1,
    SERVICE = 2,
    RELAY   = 3,
    COMPUTE = 4,
    COVER   = 5,
};

struct BlindedDinsKeys {
    std::string address;
    std::array<unsigned char, 32> tk{};
    std::array<unsigned char, 32> seal_key{};
};

struct MerkleProofStep {
    std::array<unsigned char, 32> sibling{};
    bool sibling_is_right{true};
};

/** Parse "miner" | "active" | "passive" into Disposition. */
std::optional<Disposition> ParseDisposition(std::string_view name) noexcept;
std::string_view DispositionName(Disposition d) noexcept;

/**
 * Derive blinded scrypt DINS lookup token `tk` and 32B AES-256-GCM seal key
 * bound to the 05/Dec/2026 Genesis Anchor (exact parity with dins-cert.mjs:dinsDagKeys).
 */
bool DeriveDinsDagKeys(std::string_view tomato_host, BlindedDinsKeys& out) noexcept;

/**
 * Verify an RFC-6962 binary Merkle inclusion proof for `entry_id` AND verify that
 * Leaf 0 is permanently pinned to the canonical 05/Dec/2026 MERKLE_GENESIS_ROOT,
 * plus enforce the peer-observation timestamp floor (first_seen_ms >= GENESIS_FLOOR_MS).
 */
bool VerifyDinsGenesisMerkleProof(std::span<const unsigned char, 32> entry_id,
                                  const std::vector<MerkleProofStep>& entry_proof,
                                  const std::vector<MerkleProofStep>& leaf0_proof,
                                  std::span<const unsigned char, 32> expected_root,
                                  uint64_t first_seen_ms) noexcept;

/**
 * Encode `payload` (<= 479,400 bytes, e.g. CMPCTBLOCK or HEADERS) into
 * 6 * stripes 512-byte Reed-Solomon RS(4,2) GF(256) poly 0x11d swarm cells
 * (100% byte-identical to flying-tomato-full-node/swarm.mjs:stripe).
 */
bool SwarmStripe(std::span<const unsigned char> payload,
                 std::vector<std::array<unsigned char, SWARM_CELL_SIZE>>& cells_out) noexcept;

/**
 * Recover original payload from any >= 4 valid cells per stripe (out of 6),
 * performing 5-of-6 parity poisoning checks and final SHA-256 piece ID verification
 * (exact parity with flying-tomato-full-node/swarm.mjs:recover).
 */
bool SwarmRecover(const std::vector<std::array<unsigned char, SWARM_CELL_SIZE>>& cells,
                  std::vector<unsigned char>& payload_out) noexcept;

/** 3-tier Weighted Fair Queuing (WFQ) scheduler with 514-byte PRF-framed lane cells & Class-5 cover chaff. */
class WfqScheduler
{
private:
    Disposition m_disposition;
    std::array<uint32_t, 5> m_weights;
    std::array<uint32_t, 5> m_deficits{};
    std::array<std::deque<std::array<unsigned char, SWARM_CELL_SIZE>>, 5> m_queues;
    size_t m_cursor{0};

public:
    explicit WfqScheduler(Disposition d = Disposition::ACTIVE) noexcept;
    Disposition GetDisposition() const noexcept { return m_disposition; }
    void Enqueue(ChannelClass cls, const std::array<unsigned char, SWARM_CELL_SIZE>& cell);
    size_t QueuedCount() const noexcept;
    /** Drain one 512-byte cell according to WFQ weights, or emit a Class-5 cover cell if all queues are empty. */
    std::pair<ChannelClass, std::array<unsigned char, SWARM_CELL_SIZE>> DrainSlot() noexcept;
};

/** Wrap a 512-byte cell with a 16-bit big-endian rotating PRF lane tag -> 514 bytes. */
std::array<unsigned char, WFQ_FRAMED_CELL_SIZE> FrameLaneCell(
    uint16_t lane_tag,
    const std::array<unsigned char, SWARM_CELL_SIZE>& cell) noexcept;

/** Global fail-closed -dinsonly=1 isolation lock (enforced in netbase.cpp ConnectDirectly & LookupIntern). */
void SetDinsOnlyFailClosed(bool enabled) noexcept;
bool IsDinsOnlyFailClosed() noexcept;

// ---------------------------------------------------------------------------
// 30-Minute Multi-Chain Epoch Checkpoints (FT-LEDGER-CKPT-v1 / magic "FTCK")
// Byte-identical wire format & cryptographic semantics with dins-cert.mjs.
// ---------------------------------------------------------------------------
inline constexpr uint64_t CKPT_EPOCH_MS      = 1'800'000ULL; // 30 minutes = 1,800,000 ms
inline constexpr uint8_t  CKPT_VERSION       = 1;
inline constexpr size_t   CKPT_MAX_ANCHORS   = 16;
inline constexpr size_t   CKPT_MAX_PROOF_LEN = 1024;
inline constexpr size_t   CKPT_MAX_SIGS      = 64;
inline constexpr std::array<unsigned char, 4> CKPT_MAGIC = {'F', 'T', 'C', 'K'};

enum class ChainAnchorType : uint8_t {
    UTXO_POW       = 0x01, // Bitcoin / Litecoin / Dogecoin: 1..11 x 80B headers (PoW + MTP(11))
    EVM_BEACON_POS = 0x02, // Ethereum Beacon + L2 roots: slot(8) || state(32) || l2Root(32) || bits(64) || blsSig(96)
    SOLANA_BFT     = 0x03, // Solana: parent_slot(8) || bank_hash(32)
    GENERIC_LEDGER = 0x04, // Monero / Zcash / pluggable: work_or_round(32)
};

struct ChainAnchorV1 {
    ChainAnchorType anchor_type{ChainAnchorType::UTXO_POW};
    std::array<unsigned char, 4> chain_tag{'B', 'T', 'C', 0};
    uint64_t tip_height{0};
    std::array<unsigned char, 32> tip_hash{};
    uint64_t median_time_sec{0};
    std::vector<unsigned char> proof;
};

struct CheckpointAttestationV1 {
    std::array<unsigned char, 32> signer_ed_pub{};
    std::array<unsigned char, 64> ed_sig{};
};

struct EpochCheckpointV1 {
    uint8_t version{CKPT_VERSION};
    uint64_t epoch30{0};
    uint64_t t_start_ms{GENESIS_FLOOR_MS};
    uint64_t t_end_ms{GENESIS_FLOOR_MS + CKPT_EPOCH_MS};
    std::array<unsigned char, 32> prev_ckpt_hash{};
    std::array<unsigned char, 32> dag_epoch_root{};
    uint32_t dag_entry_count{1};
    std::array<unsigned char, 32> dag_chain_acc{};
    std::vector<ChainAnchorV1> chain_anchors;
    std::vector<CheckpointAttestationV1> attestations;
};

inline constexpr uint64_t Epoch30Of(uint64_t t_ms) noexcept
{
    return t_ms >= GENESIS_FLOOR_MS ? (t_ms - GENESIS_FLOOR_MS) / CKPT_EPOCH_MS : 0;
}

inline constexpr uint64_t Epoch30StartMs(uint64_t epoch30) noexcept
{
    return GENESIS_FLOOR_MS + epoch30 * CKPT_EPOCH_MS;
}

inline constexpr uint64_t Epoch30EndMs(uint64_t epoch30) noexcept
{
    return Epoch30StartMs(epoch30) + CKPT_EPOCH_MS;
}

/**
 * Compute canonical sorted RFC-6962 binary Merkle root over 32-byte DAG entry IDs
 * with Leaf 0 permanently pinned to MERKLE_GENESIS_ROOT (matching dins-cert.mjs & fednet.mjs).
 */
std::array<unsigned char, 32> ComputeCanonicalDagEpochRoot(
    const std::vector<std::array<unsigned char, 32>>& entry_ids,
    uint32_t* leaf_count_out = nullptr) noexcept;

/** Compute chain accumulator SHA-256("flying-tomato/ledger-ckpt-acc/v1" || prev_acc || u64_be(epoch30) || dag_epoch_root). */
std::array<unsigned char, 32> ComputeDagChainAccumulator(
    std::span<const unsigned char, 32> prev_acc,
    uint64_t epoch30,
    std::span<const unsigned char, 32> dag_epoch_root) noexcept;

/** Standalone UTXO PoW + linkage + exact MTP(11) verifier for 0x01 UTXO_POW anchors (zero UTXO set needed). */
bool VerifyUtxoPowAnchor(const ChainAnchorV1& anchor,
                         bool verify_pow = true,
                         std::string* error_out = nullptr) noexcept;

/** Canonical binary encoding of the signed checkpoint body (without trailing attestations). */
std::vector<unsigned char> EncodeEpochCheckpointBody(const EpochCheckpointV1& ckpt);

/** Domain-separated signing hash: SHA-256("flying-tomato/ledger-ckpt/v1" || canonical_body). */
std::array<unsigned char, 32> ComputeEpochCheckpointHash(const EpochCheckpointV1& ckpt);

/** Full wire encoding / decoding of EpochCheckpointV1 (body + sorted Ed25519 attestations). */
std::vector<unsigned char> EncodeEpochCheckpoint(const EpochCheckpointV1& ckpt);
bool DecodeEpochCheckpoint(std::span<const unsigned char> raw, EpochCheckpointV1& out) noexcept;

/**
 * Cryptographically verify an EpochCheckpointV1:
 *  - magic, version, exact 30-minute [t_start_ms, t_end_ms] alignment
 *  - canonical sorted unique chain_anchors[] (1..16)
 *  - standalone UTXO PoW + MTP(11), EVM Beacon structure, Solana & Generic anchor checks
 *  - multi-chain Byzantine median time consistency
 *  - strict RFC-8032 Ed25519 quorum signatures (unique sorted signers, >= min_quorum_sigs)
 */
bool VerifyEpochCheckpoint(const EpochCheckpointV1& ckpt,
                           bool verify_pow = true,
                           size_t min_quorum_sigs = 0,
                           std::string* error_out = nullptr) noexcept;

} // namespace dins

#endif // BITCOIN_DINS_H
