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

#ifndef BITCOIN_TOMATO_FULLNODE_H
#define BITCOIN_TOMATO_FULLNODE_H

#include <crypto/pq/ml_kem_768.h>
#include <crypto/pq/slh_dsa_sha2_128f.h>
#include <dins.h>
#include <netaddress.h>
#include <sync.h>
#include <tomato/crypto_ext.h>
#include <tomato/exit_vpn.h>
#include <uint256.h>
#include <univalue.h>
#include <util/fs.h>

#include <array>
#include <atomic>
#include <cstdint>
#include <deque>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace tomato {

/** Inner Bitcoin P2P payload envelope carried inside RS(4,2) 512-byte swarm pieces. */
enum class SwarmInnerType : uint8_t {
    CMPCTBLOCK       = 1,
    HEADERS          = 2,
    TX               = 3,
    BLOCKTXN         = 4,
    EPOCH_CHECKPOINT = 5, // 30-minute multi-chain EpochCheckpointV1 ("FTCK")
};

struct PchClove {
    uint16_t type{0}; // Clove Types 1..7 (Type 7 = DINS_CERT_CLOVE)
    std::vector<unsigned char> body;
};

/** Persistent cryptographic identity for the embedded headless Flying Tomato full node. */
struct NodeIdentity {
    std::array<unsigned char, 32> ed_secret{};
    std::array<unsigned char, 32> ed_pub{};
    std::array<unsigned char, 32> x_secret{};
    std::array<unsigned char, 32> x_pub{};
    std::array<unsigned char, 64> node_child{};
    std::array<unsigned char, pq::MLKEM768_EK_SIZE> bridge_kem_ek{};
    std::array<unsigned char, pq::MLKEM768_DK_SIZE> bridge_kem_dk{};
    std::array<unsigned char, pq::SLHDSA128F_PK_SIZE> slh_pk{};
    std::array<unsigned char, pq::SLHDSA128F_SK_SIZE> slh_sk{};
    std::array<unsigned char, 32> i2p_dest_hash{}; // Real SAM dest hash (or deterministic local key hash pre-SAM)
    std::array<unsigned char, 32> zk_locator{};
    std::array<unsigned char, ADDR_DINS_SIZE> locator96{};
    CNetAddr dins_addr;
    std::string canonical_dins_host; // <154-b32>.dins.tomato
    std::string alias_tomato;        // e.g. btc.alice.tomato or btc-<16b32>.node.tomato
    std::string exit_b32;            // <52-b32>.b32.i2p (never an IP)
    dins::BlindedDinsKeys alias_dag_keys;
    bool public_searchable{false};   // Strictly private/unlisted unless -dinsrelay=1 -dinssearchable=1
    uint64_t epoch_index{0};
    uint64_t created_ms{0};

    ~NodeIdentity();
};

/** DINS DAG record anchored to the 05/Dec/2026 Genesis root (FCFS peer-floored timestamps). */
struct DinsDagRecord {
    std::string alias; // normalized *.tomato
    std::array<unsigned char, 32> tk{};
    std::array<unsigned char, 32> owner_ed_pub{};
    std::array<unsigned char, ADDR_DINS_SIZE> locator96{};
    uint64_t first_seen_ms{dins::GENESIS_FLOOR_MS};
    bool public_searchable{false}; // Private by default — excluded from public directory gossip unless opted in
    std::array<unsigned char, 64> sig{};
};

struct RecoveredSwarmMessage {
    SwarmInnerType type{SwarmInnerType::CMPCTBLOCK};
    std::array<unsigned char, 32> piece_id{};
    std::vector<unsigned char> payload;
};

struct SwarmMetricsSnapshot {
    uint64_t pieces_striped{0};
    uint64_t cells_striped{0};
    uint64_t pieces_recovered{0};
    uint64_t pieces_failed{0};
    uint64_t blocks_mined_striped{0};
    uint64_t compact_blocks_striped{0};
    uint64_t headers_striped{0};
    uint64_t txs_striped{0};
    uint64_t blocktxn_striped{0};
    uint64_t checkpoints_striped{0};
    uint64_t oversized_fallbacks{0};
    uint64_t stored_cells_on_disk{0};
    std::array<uint64_t, 6> wfq_enqueued{};
    std::array<uint64_t, 6> wfq_drained{};
    std::string last_piece_id_hex;
    std::string last_block_hash_hex;
};

/** Pack / unpack a Flying Tomato PCH storm bulb (Cloves 1..7) prefixed by frozen 20B PCH_HEADER_BYTES. */
std::vector<unsigned char> PackPchBulb(const std::vector<PchClove>& cloves);
bool UnpackPchBulb(std::span<const unsigned char> raw, std::vector<PchClove>& cloves_out) noexcept;

/** Internal transport endpoints (kept strictly internal — NEVER exposed under getnetworkinfo.proxy!). */
void SetInternalSamEndpoint(const CService& sam) noexcept;
std::optional<CService> GetInternalSamEndpoint() noexcept;
void SetInternalBridgeEndpoint(const CService& bridge) noexcept;
std::optional<CService> GetInternalBridgeEndpoint() noexcept;

/**
 * Embedded Headless C++20 Linux Flying Tomato Full Node owned by `node::NodeContext`.
 * Runs inside `bitcoind` with zero external Tomato daemon or Node.js dependency.
 */
class EmbeddedTomatoNode
{
private:
    struct WfqEntry {
        std::array<unsigned char, dins::SWARM_CELL_SIZE> cell{};
        double finish{0.0};
    };

    struct ReassemblyBucket {
        std::vector<std::array<unsigned char, dins::SWARM_CELL_SIZE>> cells;
        uint64_t first_seen_ms{0};
        bool completed{false};
    };

    mutable Mutex m_cs;
    bool m_initialized GUARDED_BY(m_cs){false};
    bool m_dins_enabled GUARDED_BY(m_cs){false};
    bool m_dins_only GUARDED_BY(m_cs){false};
    bool m_swarm_enabled GUARDED_BY(m_cs){false};
    bool m_dins_relay GUARDED_BY(m_cs){false};        // Opt-in DINS garlic routing relay (default OFF = private miner)
    bool m_public_searchable GUARDED_BY(m_cs){false}; // Opt-in public .tomato directory searchability (default OFF)
    bool m_sam_bound GUARDED_BY(m_cs){false};
    fs::path m_data_dir GUARDED_BY(m_cs);

    // Hidden local-only disposition (default 0xeadd MINER for Bitcoin — NEVER published!)
    dins::Disposition m_hidden_disposition GUARDED_BY(m_cs){dins::Disposition::MINER};
    std::array<uint32_t, 5> m_wfq_weights GUARDED_BY(m_cs){4, 1, 1, 2, 2};
    double m_wfq_vt GUARDED_BY(m_cs){0.0};
    std::array<double, 5> m_wfq_vf GUARDED_BY(m_cs){};
    std::array<std::deque<WfqEntry>, 5> m_wfq_queues GUARDED_BY(m_cs);
    static constexpr size_t MAX_WFQ_QUEUE_PER_CLASS = 4096;

    NodeIdentity m_identity GUARDED_BY(m_cs);
    std::map<std::string, DinsDagRecord> m_dag_by_tk GUARDED_BY(m_cs);
    std::map<std::string, std::string> m_alias_to_tk GUARDED_BY(m_cs);

    std::map<std::array<unsigned char, 32>, ReassemblyBucket> m_reassembly GUARDED_BY(m_cs);
    std::map<std::string, std::array<unsigned char, dins::SWARM_CELL_SIZE>> m_local_cell_store GUARDED_BY(m_cs);
    static constexpr size_t MAX_LOCAL_CELLS = 4096;
    static constexpr size_t MAX_REASSEMBLY_BUCKETS = 256;

    SwarmMetricsSnapshot m_metrics GUARDED_BY(m_cs);
    uint64_t m_local_round GUARDED_BY(m_cs){1};
    uint256 m_last_mined_block_hash GUARDED_BY(m_cs);

    // Latest verified 30-minute multi-chain epoch checkpoint (non-consensus eclipse & clock-skew telemetry)
    std::optional<dins::EpochCheckpointV1> m_latest_ckpt GUARDED_BY(m_cs);
    std::array<unsigned char, 32> m_latest_ckpt_hash GUARDED_BY(m_cs){};
    uint64_t m_ckpt_received_count GUARDED_BY(m_cs){0};
    std::map<int64_t, std::pair<uint64_t, uint32_t>> m_ckpt_peer_rate GUARDED_BY(m_cs); // peer_id -> (window_epoch30, count)

    ExitVpnController m_exit_vpn;

    void RebuildLocatorLocked() EXCLUSIVE_LOCKS_REQUIRED(m_cs);
    void SetDispositionWeightsLocked(dins::Disposition d) EXCLUSIVE_LOCKS_REQUIRED(m_cs);
    void EnqueueWfqLocked(dins::ChannelClass cls, const std::array<unsigned char, dins::SWARM_CELL_SIZE>& cell) EXCLUSIVE_LOCKS_REQUIRED(m_cs);
    std::pair<dins::ChannelClass, std::array<unsigned char, dins::SWARM_CELL_SIZE>> DrainWfqSlotLocked() EXCLUSIVE_LOCKS_REQUIRED(m_cs);
    bool LoadOrCreateIdentityLocked(const fs::path& tomato_dir, std::string_view alias_opt) EXCLUSIVE_LOCKS_REQUIRED(m_cs);
    void PersistLocalCellLocked(const std::array<unsigned char, dins::SWARM_CELL_SIZE>& cell) EXCLUSIVE_LOCKS_REQUIRED(m_cs);

public:
    struct CheckpointCrossCheckTelemetry {
        bool has_checkpoint{false};
        uint64_t ckpt_epoch30{0};
        uint64_t btc_anchor_height{0};
        uint64_t btc_anchor_mtp_sec{0};
        int64_t height_lag{0};
        int64_t clock_skew_sec{0};
        bool eclipse_suspected{false};
        bool clock_skew_warning{false};
        size_t anchored_chain_count{0};
    };

    EmbeddedTomatoNode() = default;
    ~EmbeddedTomatoNode() = default;

    /** Initialize persistent identity, DAG, swarm store, hidden 0xeadd WFQ, and mandatory Exit VPN gate. */
    bool Initialize(const fs::path& net_data_dir,
                    bool dins_enabled,
                    bool dins_only,
                    bool swarm_enabled,
                    dins::Disposition hidden_disposition,
                    std::string_view optional_dins_alias,
                    std::string& error_out,
                    bool dins_relay = false,
                    bool public_searchable = false) EXCLUSIVE_LOCKS_REQUIRED(!m_cs);

    bool IsDinsEnabled() const EXCLUSIVE_LOCKS_REQUIRED(!m_cs);
    bool IsSwarmActive() const EXCLUSIVE_LOCKS_REQUIRED(!m_cs);
    bool IsDinsRelayOptIn() const EXCLUSIVE_LOCKS_REQUIRED(!m_cs);
    bool IsPublicSearchable() const EXCLUSIVE_LOCKS_REQUIRED(!m_cs);
    uint64_t GetCurrentEpoch7d() const noexcept;
    dins::Disposition GetHiddenDisposition() const EXCLUSIVE_LOCKS_REQUIRED(!m_cs);
    CNetAddr GetLocalDinsAddr() const EXCLUSIVE_LOCKS_REQUIRED(!m_cs);
    std::string GetCanonicalDinsHost() const EXCLUSIVE_LOCKS_REQUIRED(!m_cs);
    std::string GetLocalAlias() const EXCLUSIVE_LOCKS_REQUIRED(!m_cs);

    /** Update the local 96-byte NET_DINS locator when live I2P SAM binds a real 32B destination hash. */
    CNetAddr BindLiveSamDestHash(std::span<const unsigned char, 32> sam_dest_hash) EXCLUSIVE_LOCKS_REQUIRED(!m_cs);

    /** Register or verify-and-insert a DINS record into the embedded DAG (enforces 05/Dec/2026 FCFS). */
    bool RegisterDinsRecord(const DinsDagRecord& rec, std::string& error_out) EXCLUSIVE_LOCKS_REQUIRED(!m_cs);

    /** Resolve a human-readable *.tomato alias against the embedded C++ Flying Tomato DAG. */
    std::optional<CNetAddr> ResolveTomatoHost(std::string_view tomato_host) const EXCLUSIVE_LOCKS_REQUIRED(!m_cs);

    /**
     * Stripe an outbound Bitcoin ledger payload (CMPCTBLOCK / HEADERS / TX / BLOCKTXN / EPOCH_CHECKPOINT) into
     * RS(4,2) 512B cells, schedule via hidden 0xeadd virtual-finish-time WFQ, and frame to 514B
     * using rotating PRF lane tags keyed on `peer_link_key` (never leaking 0xeadd on the wire!).
     */
    bool StripeAndFrameForPeer(SwarmInnerType inner_type,
                               std::span<const unsigned char> payload,
                               std::span<const unsigned char, 32> peer_link_key,
                               uint64_t& epoch_out,
                               uint64_t& round_out,
                               std::vector<std::array<unsigned char, dins::WFQ_FRAMED_CELL_SIZE>>& framed_out) EXCLUSIVE_LOCKS_REQUIRED(!m_cs);

    /**
     * Partition RS(4,2) 512B cells across `peer_count >= 3` multipath swarm peers so each peer
     * carries 2 shards per stripe (cutting per-link bandwidth from 1.64x to 0.55x while keeping
     * any 2 of 3 peers sufficient to recover the piece).
     */
    static std::vector<std::vector<std::array<unsigned char, dins::SWARM_CELL_SIZE>>> PartitionCellsMultipath(
        const std::vector<std::array<unsigned char, dins::SWARM_CELL_SIZE>>& cells,
        size_t peer_count);

    /**
     * Route a freshly mined block (live OR virtual/solo/regtest with 0 peers!) through the
     * hidden 0xeadd MINER disposition WFQ lane and RS(4,2) 512B swarm store.
     */
    bool DispatchMinedCompactBlock(const uint256& block_hash,
                                   std::span<const unsigned char> compact_block_bytes) EXCLUSIVE_LOCKS_REQUIRED(!m_cs);

    /**
     * Ingest a batch of inbound 514B PRF-framed cells from a `NODE_DINS_SWARM` peer,
     * drop Class-5 cover chaff, and recover completed RS(4,2) Bitcoin payloads.
     */
    std::vector<RecoveredSwarmMessage> IngestFramedCells(
        std::span<const unsigned char, 32> peer_link_key,
        uint64_t epoch,
        uint64_t round,
        const std::vector<std::array<unsigned char, dins::WFQ_FRAMED_CELL_SIZE>>& framed_cells) EXCLUSIVE_LOCKS_REQUIRED(!m_cs);

    /**
     * Verify & store an inbound 30-minute multi-chain EpochCheckpointV1 ("FTCK"), enforcing
     * per-peer rate limiting (<= 2 checkpoints per 1800s epoch) and strictly non-forking telemetry.
     */
    bool IngestEpochCheckpoint(int64_t peer_id,
                               std::span<const unsigned char> raw_ckpt,
                               std::string& error_out,
                               bool verify_pow = true,
                               size_t min_quorum_sigs = 0) EXCLUSIVE_LOCKS_REQUIRED(!m_cs);

    /** Non-forking cross-validation of local Bitcoin tip vs latest verified 30-minute multi-chain checkpoint. */
    CheckpointCrossCheckTelemetry CrossValidateTipWithCheckpoint(
        uint64_t local_tip_height,
        uint64_t local_mtp_sec) const EXCLUSIVE_LOCKS_REQUIRED(!m_cs);

    /** Run the 2-second Exit VPN watchdog tick using the node's persistent identity for signed EXIT-REVOKE. */
    void RunExitVpnWatchdogTick() EXCLUSIVE_LOCKS_REQUIRED(!m_cs);

    ExitVpnController& ExitVpn() noexcept { return m_exit_vpn; }
    const ExitVpnController& ExitVpn() const noexcept { return m_exit_vpn; }

    SwarmMetricsSnapshot GetSwarmMetrics() const EXCLUSIVE_LOCKS_REQUIRED(!m_cs);
    UniValue GetDinsInfoJson(bool include_local_hidden_disposition = false) const EXCLUSIVE_LOCKS_REQUIRED(!m_cs);
    UniValue GetMiningDinsJson() const EXCLUSIVE_LOCKS_REQUIRED(!m_cs);
};

} // namespace tomato

#endif // BITCOIN_TOMATO_FULLNODE_H
