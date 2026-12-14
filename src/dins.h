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

} // namespace dins

#endif // BITCOIN_DINS_H
