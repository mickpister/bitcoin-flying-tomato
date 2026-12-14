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

#include <tomato/fullnode.h>

#include <crypto/common.h>
#include <crypto/hex_base.h>
#include <crypto/pq/curve25519.h>
#include <crypto/pq/hkdf_sha256.h>
#include <crypto/pq/pq2mato.h>
#include <crypto/sha256.h>
#include <random.h>
#include <support/cleanse.h>
#include <util/strencodings.h>
#include <util/string.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <fstream>
#include <limits>

#ifndef WIN32
#include <sys/stat.h>
#endif

namespace tomato {
namespace {

GlobalMutex g_internal_ep_mutex;
std::optional<CService> g_internal_sam_ep GUARDED_BY(g_internal_ep_mutex);
std::optional<CService> g_internal_bridge_ep GUARDED_BY(g_internal_ep_mutex);

uint64_t NowMs() noexcept
{
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count());
}

void GetStrongRand32(unsigned char out[32]) noexcept
{
    GetStrongRandBytes(std::span<unsigned char>{out, 32});
}

std::string CurrentOsKey() noexcept
{
#if defined(_WIN32)
    return "windows";
#elif defined(__APPLE__)
    return "macos";
#elif defined(__ANDROID__)
    return "android";
#else
    return "linux";
#endif
}

std::string RecommendedBrowserUrl() noexcept
{
#if defined(_WIN32)
    return "https://github.com/mickpister/flying-tomato-windows-browser";
#elif defined(__APPLE__)
    return "https://github.com/mickpister/flying-tomato-mac-browser";
#elif defined(__ANDROID__)
    return "https://github.com/mickpister/flying-tomato-android";
#else
    return "https://github.com/mickpister/flying-tomato-linux-browser";
#endif
}

std::array<unsigned char, 32> HashDinsRecord(const DinsDagRecord& rec) noexcept
{
    static constexpr char TAG[] = "flying-tomato/dins-dag-rec/v1|";
    unsigned char ts_be[8];
    WriteBE64(ts_be, rec.first_seen_ms);
    std::array<unsigned char, 32> out{};
    CSHA256()
        .Write(reinterpret_cast<const unsigned char*>(TAG), sizeof(TAG) - 1)
        .Write(rec.tk.data(), rec.tk.size())
        .Write(rec.owner_ed_pub.data(), rec.owner_ed_pub.size())
        .Write(rec.locator96.data(), rec.locator96.size())
        .Write(ts_be, 8)
        .Write(pq::MERKLE_GENESIS_ROOT_BYTES.data(), pq::MERKLE_GENESIS_ROOT_BYTES.size())
        .Finalize(out.data());
    return out;
}

} // namespace

NodeIdentity::~NodeIdentity()
{
    memory_cleanse(ed_secret.data(), ed_secret.size());
    memory_cleanse(x_secret.data(), x_secret.size());
    memory_cleanse(bridge_kem_dk.data(), bridge_kem_dk.size());
    memory_cleanse(slh_sk.data(), slh_sk.size());
    memory_cleanse(alias_dag_keys.seal_key.data(), alias_dag_keys.seal_key.size());
}

std::vector<unsigned char> PackPchBulb(const std::vector<PchClove>& cloves)
{
    std::vector<unsigned char> out;
    out.reserve(pq::PCH_HEADER_BYTES.size() + 2 + cloves.size() * 64);
    out.insert(out.end(), pq::PCH_HEADER_BYTES.begin(), pq::PCH_HEADER_BYTES.end());
    unsigned char cnt_be[2];
    WriteBE16(cnt_be, static_cast<uint16_t>(std::min<size_t>(cloves.size(), 65535)));
    out.insert(out.end(), cnt_be, cnt_be + 2);
    for (const auto& c : cloves) {
        unsigned char hdr[4];
        WriteBE16(hdr, c.type);
        WriteBE16(hdr + 2, static_cast<uint16_t>(std::min<size_t>(c.body.size(), 65535)));
        out.insert(out.end(), hdr, hdr + 4);
        out.insert(out.end(), c.body.begin(), c.body.begin() + std::min<size_t>(c.body.size(), 65535));
    }
    return out;
}

bool UnpackPchBulb(std::span<const unsigned char> raw, std::vector<PchClove>& cloves_out) noexcept
{
    cloves_out.clear();
    if (raw.size() < pq::PCH_HEADER_BYTES.size() + 2) return false;
    if (std::memcmp(raw.data(), pq::PCH_HEADER_BYTES.data(), pq::PCH_HEADER_BYTES.size()) != 0) {
        return false;
    }
    const uint16_t count = ReadBE16(raw.data() + pq::PCH_HEADER_BYTES.size());
    size_t pos = pq::PCH_HEADER_BYTES.size() + 2;
    for (uint16_t i = 0; i < count; ++i) {
        if (pos + 4 > raw.size()) return false;
        const uint16_t type = ReadBE16(raw.data() + pos);
        const uint16_t len = ReadBE16(raw.data() + pos + 2);
        pos += 4;
        if (pos + len > raw.size()) return false;
        PchClove cl;
        cl.type = type;
        cl.body.assign(raw.begin() + pos, raw.begin() + pos + len);
        cloves_out.push_back(std::move(cl));
        pos += len;
    }
    return pos == raw.size();
}

void SetInternalSamEndpoint(const CService& sam) noexcept
{
    LOCK(g_internal_ep_mutex);
    if (sam.IsValid()) g_internal_sam_ep = sam;
    else g_internal_sam_ep.reset();
}

std::optional<CService> GetInternalSamEndpoint() noexcept
{
    LOCK(g_internal_ep_mutex);
    return g_internal_sam_ep;
}

void SetInternalBridgeEndpoint(const CService& bridge) noexcept
{
    LOCK(g_internal_ep_mutex);
    if (bridge.IsValid()) g_internal_bridge_ep = bridge;
    else g_internal_bridge_ep.reset();
}

std::optional<CService> GetInternalBridgeEndpoint() noexcept
{
    LOCK(g_internal_ep_mutex);
    return g_internal_bridge_ep;
}

void EmbeddedTomatoNode::SetDispositionWeightsLocked(dins::Disposition d)
{
    m_hidden_disposition = d;
    switch (d) {
    case dins::Disposition::PASSIVE: m_wfq_weights = {1, 4, 1, 2, 1}; break;
    case dins::Disposition::ACTIVE:  m_wfq_weights = {1, 1, 4, 2, 2}; break;
    case dins::Disposition::MINER:   m_wfq_weights = {4, 1, 1, 2, 2}; break;
    }
}

void EmbeddedTomatoNode::RebuildLocatorLocked()
{
    // zkLocator = SHA-256("flying-tomato/zk-locator/v1|" || nodeChild || PCH_HEADER || MERKLE_GENESIS_ROOT)
    static constexpr char ZK_TAG[] = "flying-tomato/zk-locator/v1|";
    CSHA256()
        .Write(reinterpret_cast<const unsigned char*>(ZK_TAG), sizeof(ZK_TAG) - 1)
        .Write(m_identity.node_child.data(), m_identity.node_child.size())
        .Write(pq::PCH_HEADER_BYTES.data(), pq::PCH_HEADER_BYTES.size())
        .Write(pq::MERKLE_GENESIS_ROOT_BYTES.data(), pq::MERKLE_GENESIS_ROOT_BYTES.size())
        .Finalize(m_identity.zk_locator.data());

    std::array<unsigned char, 32> child_sha256{};
    CSHA256().Write(m_identity.node_child.data(), m_identity.node_child.size()).Finalize(child_sha256.data());

    // Canonical 96-byte BIP-155 0x07 payload: i2p_dest_hash[32] || zkLocator[32] || SHA256(nodeChild)[32]
    std::memcpy(m_identity.locator96.data(), m_identity.i2p_dest_hash.data(), 32);
    std::memcpy(m_identity.locator96.data() + 32, m_identity.zk_locator.data(), 32);
    std::memcpy(m_identity.locator96.data() + 64, child_sha256.data(), 32);

    m_identity.dins_addr.SetDinsRaw(m_identity.locator96);
    m_identity.canonical_dins_host = m_identity.dins_addr.ToStringAddr();
    m_identity.exit_b32 = EncodeBase32(m_identity.i2p_dest_hash, false) + ".b32.i2p";
}

bool EmbeddedTomatoNode::LoadOrCreateIdentityLocked(const fs::path& tomato_dir, std::string_view alias_opt)
{
    std::error_code ec;
    fs::create_directories(tomato_dir, ec);
    fs::create_directories(tomato_dir / "dag", ec);
    fs::create_directories(tomato_dir / "swarm", ec);

    const fs::path id_path = tomato_dir / "node_identity.dat";
    bool loaded = false;
    std::array<unsigned char, 96> seed_blob{}; // ed_secret[32] || x_secret[32] || i2p_dest_seed[32]

    if (fs::exists(id_path)) {
        std::ifstream f(id_path.std_path(), std::ios::binary);
        if (f.is_open()) {
            f.read(reinterpret_cast<char*>(seed_blob.data()), static_cast<std::streamsize>(seed_blob.size()));
            if (f.gcount() == static_cast<std::streamsize>(seed_blob.size())) {
                loaded = true;
            }
        }
    }

    if (!loaded) {
        GetStrongRand32(seed_blob.data());
        GetStrongRand32(seed_blob.data() + 32);
        GetStrongRand32(seed_blob.data() + 64);
        std::ofstream f(id_path.std_path(), std::ios::binary | std::ios::trunc);
        if (f.is_open()) {
            f.write(reinterpret_cast<const char*>(seed_blob.data()), static_cast<std::streamsize>(seed_blob.size()));
            f.flush();
        }
#ifndef WIN32
        ::chmod(fs::PathToString(id_path).c_str(), 0600);
#endif
    }

    std::memcpy(m_identity.ed_secret.data(), seed_blob.data(), 32);
    std::memcpy(m_identity.x_secret.data(), seed_blob.data() + 32, 32);
    CSHA256().Write(seed_blob.data() + 64, 32).Finalize(m_identity.i2p_dest_hash.data());
    memory_cleanse(seed_blob.data(), seed_blob.size());

    pq::Ed25519PublicKey(m_identity.ed_secret, m_identity.ed_pub);
    pq::X25519PublicKey(m_identity.x_secret, m_identity.x_pub);
    m_identity.node_child = NodeChildOf(m_identity.ed_pub);

    if (!DeriveBridgeKemFromEdSecret(m_identity.ed_secret, m_identity.bridge_kem_ek, m_identity.bridge_kem_dk)) {
        return false;
    }

    // Derive deterministic FIPS 205 SLH-DSA-SHA2-128f node keypair from ed_secret
    static constexpr char SLH_SALT[] = "flying-tomato/node-slh128f/salt/v1";
    static constexpr char SLH_INFO[] = "flying-tomato/node-slh128f/seed/v1";
    std::array<unsigned char, pq::SLHDSA128F_SEED_SIZE> slh_seed{};
    if (!pq::HKDF_SHA256(
            m_identity.ed_secret,
            std::span<const unsigned char>(reinterpret_cast<const unsigned char*>(SLH_SALT), sizeof(SLH_SALT) - 1),
            std::span<const unsigned char>(reinterpret_cast<const unsigned char*>(SLH_INFO), sizeof(SLH_INFO) - 1),
            slh_seed)) {
        return false;
    }
    pq::SlhDsa128fKeyGen(slh_seed, m_identity.slh_pk, m_identity.slh_sk);
    memory_cleanse(slh_seed.data(), slh_seed.size());

    m_identity.created_ms = std::max<uint64_t>(NowMs(), dins::GENESIS_FLOOR_MS);
    m_identity.epoch_index = m_identity.created_ms / (7ULL * 24ULL * 3600ULL * 1000ULL);
    m_identity.public_searchable = m_public_searchable;

    RebuildLocatorLocked();

    if (!alias_opt.empty()) {
        m_identity.alias_tomato = ToLower(alias_opt);
    } else {
        const std::string tag16 = EncodeBase32(std::span<const unsigned char>{m_identity.node_child.data(), 10}, false);
        m_identity.alias_tomato = "btc-" + tag16 + ".node.tomato";
    }
    dins::DeriveDinsDagKeys(m_identity.alias_tomato, m_identity.alias_dag_keys);

    // Self-anchor local node's .tomato alias into the local DAG (strictly private unless -dinsrelay=1 -dinssearchable=1)
    DinsDagRecord self_rec;
    self_rec.alias = m_identity.alias_tomato;
    self_rec.tk = m_identity.alias_dag_keys.tk;
    self_rec.owner_ed_pub = m_identity.ed_pub;
    self_rec.locator96 = m_identity.locator96;
    self_rec.first_seen_ms = m_identity.created_ms;
    self_rec.public_searchable = m_public_searchable;
    const auto digest = HashDinsRecord(self_rec);
    pq::Ed25519Sign(digest, m_identity.ed_secret, self_rec.sig);
    const std::string tk_hex = HexStr(self_rec.tk);
    m_dag_by_tk[tk_hex] = self_rec;
    m_alias_to_tk[self_rec.alias] = tk_hex;

    return true;
}

void EmbeddedTomatoNode::EnqueueWfqLocked(dins::ChannelClass cls, const std::array<unsigned char, dins::SWARM_CELL_SIZE>& cell)
{
    const auto idx = static_cast<size_t>(cls);
    if (idx >= 5) return;
    if (m_wfq_queues[idx].size() >= MAX_WFQ_QUEUE_PER_CLASS) {
        m_wfq_queues[idx].pop_front();
    }
    const double start = std::max(m_wfq_vt, m_wfq_vf[idx]);
    const double finish = start + (1.0 / static_cast<double>(m_wfq_weights[idx]));
    m_wfq_vf[idx] = finish;
    m_wfq_queues[idx].push_back(WfqEntry{cell, finish});
    ++m_metrics.wfq_enqueued[idx];
}

std::pair<dins::ChannelClass, std::array<unsigned char, dins::SWARM_CELL_SIZE>> EmbeddedTomatoNode::DrainWfqSlotLocked()
{
    size_t best_idx = 5;
    double best_finish = std::numeric_limits<double>::infinity();
    for (size_t c = 0; c < 5; ++c) {
        if (!m_wfq_queues[c].empty() && m_wfq_queues[c].front().finish < best_finish) {
            best_finish = m_wfq_queues[c].front().finish;
            best_idx = c;
        }
    }
    if (best_idx < 5) {
        const auto entry = m_wfq_queues[best_idx].front();
        m_wfq_queues[best_idx].pop_front();
        m_wfq_vt = entry.finish;
        ++m_metrics.wfq_drained[best_idx];
        return {static_cast<dins::ChannelClass>(best_idx), entry.cell};
    }

    // Constant-rate Class-5 cover cell (512 bytes ChaCha20 CSPRNG chaff)
    std::array<unsigned char, dins::SWARM_CELL_SIZE> cover{};
    FastRandomContext{}.fillrand(MakeWritableByteSpan(cover));
    ++m_metrics.wfq_drained[5];
    return {dins::ChannelClass::COVER, cover};
}

void EmbeddedTomatoNode::PersistLocalCellLocked(const std::array<unsigned char, dins::SWARM_CELL_SIZE>& cell)
{
    // Key = <piece_id_hex>-<stripe>-<shard>
    const std::string key = HexStr(std::span<const unsigned char>{cell.data() + 10, 32}) + "-" +
                            std::to_string(cell[3]) + "-" + std::to_string(cell[2]);
    if (m_local_cell_store.size() >= MAX_LOCAL_CELLS && !m_local_cell_store.contains(key)) {
        m_local_cell_store.erase(m_local_cell_store.begin());
    }
    m_local_cell_store[key] = cell;
    m_metrics.stored_cells_on_disk = m_local_cell_store.size();
}

bool EmbeddedTomatoNode::Initialize(const fs::path& net_data_dir,
                                    bool dins_enabled,
                                    bool dins_only,
                                    bool swarm_enabled,
                                    dins::Disposition hidden_disposition,
                                    std::string_view optional_dins_alias,
                                    std::string& error_out,
                                    bool dins_relay,
                                    bool public_searchable)
{
    LOCK(m_cs);
    m_data_dir = net_data_dir / "tomato";
    m_dins_enabled = dins_enabled;
    m_dins_only = dins_only;
    m_swarm_enabled = swarm_enabled;
    m_dins_relay = dins_enabled && dins_relay;
    // Public directory searchability strictly requires opting into DINS garlic relay mode
    m_public_searchable = m_dins_relay && public_searchable;
    SetDispositionWeightsLocked(hidden_disposition);

    if (!LoadOrCreateIdentityLocked(m_data_dir, optional_dins_alias)) {
        error_out = "Failed to initialize embedded Flying Tomato node cryptographic identity.";
        return false;
    }

    m_initialized = true;
    return true;
}

bool EmbeddedTomatoNode::IsDinsEnabled() const
{
    LOCK(m_cs);
    return m_initialized && m_dins_enabled;
}

bool EmbeddedTomatoNode::IsSwarmActive() const
{
    LOCK(m_cs);
    return m_initialized && (m_swarm_enabled || m_dins_enabled);
}

bool EmbeddedTomatoNode::IsDinsRelayOptIn() const
{
    LOCK(m_cs);
    return m_initialized && m_dins_relay;
}

bool EmbeddedTomatoNode::IsPublicSearchable() const
{
    LOCK(m_cs);
    return m_initialized && m_public_searchable;
}

uint64_t EmbeddedTomatoNode::GetCurrentEpoch7d() const noexcept
{
    return std::max<uint64_t>(NowMs(), dins::GENESIS_FLOOR_MS) / (7ULL * 24ULL * 3600ULL * 1000ULL);
}

dins::Disposition EmbeddedTomatoNode::GetHiddenDisposition() const
{
    LOCK(m_cs);
    return m_hidden_disposition;
}

CNetAddr EmbeddedTomatoNode::GetLocalDinsAddr() const
{
    LOCK(m_cs);
    return m_identity.dins_addr;
}

std::string EmbeddedTomatoNode::GetCanonicalDinsHost() const
{
    LOCK(m_cs);
    return m_identity.canonical_dins_host;
}

std::string EmbeddedTomatoNode::GetLocalAlias() const
{
    LOCK(m_cs);
    return m_identity.alias_tomato;
}

CNetAddr EmbeddedTomatoNode::BindLiveSamDestHash(std::span<const unsigned char, 32> sam_dest_hash)
{
    LOCK(m_cs);
    std::memcpy(m_identity.i2p_dest_hash.data(), sam_dest_hash.data(), 32);
    m_sam_bound = true;
    RebuildLocatorLocked();
    // Refresh self-anchored DAG record with the real bound SAM destination hash
    const std::string tk_hex = HexStr(m_identity.alias_dag_keys.tk);
    if (auto it = m_dag_by_tk.find(tk_hex); it != m_dag_by_tk.end()) {
        it->second.locator96 = m_identity.locator96;
        const auto digest = HashDinsRecord(it->second);
        pq::Ed25519Sign(digest, m_identity.ed_secret, it->second.sig);
    }
    return m_identity.dins_addr;
}

bool EmbeddedTomatoNode::RegisterDinsRecord(const DinsDagRecord& rec, std::string& error_out)
{
    if (rec.first_seen_ms < dins::GENESIS_FLOOR_MS) {
        error_out = "Rejected pre-Genesis backdated DINS record (< 05/Dec/2026 floor).";
        return false;
    }
    const auto digest = HashDinsRecord(rec);
    if (!pq::Ed25519VerifyStrict(digest, rec.sig, rec.owner_ed_pub)) {
        error_out = "DINS DAG record Ed25519 signature verification failed.";
        return false;
    }
    LOCK(m_cs);
    const std::string tk_hex = HexStr(rec.tk);
    // FCFS peer-floored conflict arbitration: earliest valid owner wins!
    if (auto it = m_dag_by_tk.find(tk_hex); it != m_dag_by_tk.end()) {
        if (it->second.owner_ed_pub != rec.owner_ed_pub && it->second.first_seen_ms <= rec.first_seen_ms) {
            error_out = "DINS FCFS conflict: name already owned by an earlier-anchored key.";
            return false;
        }
    }
    m_dag_by_tk[tk_hex] = rec;
    if (!rec.alias.empty()) {
        m_alias_to_tk[ToLower(rec.alias)] = tk_hex;
    }
    return true;
}

std::optional<CNetAddr> EmbeddedTomatoNode::ResolveTomatoHost(std::string_view tomato_host) const
{
    std::string clean = ToLower(tomato_host);
    if (clean.starts_with("dins://")) clean = clean.substr(7);
    while (!clean.empty() && clean.back() == '/') clean.pop_back();

    // Direct 154-char canonical .dins.tomato decodes losslessly without DAG lookup
    CNetAddr direct;
    if (clean.ends_with(".dins.tomato") && direct.SetSpecial(clean) && direct.IsDins()) {
        return direct;
    }

    dins::BlindedDinsKeys keys;
    if (!dins::DeriveDinsDagKeys(clean, keys)) return std::nullopt;
    const std::string tk_hex = HexStr(keys.tk);

    LOCK(m_cs);
    if (auto it = m_dag_by_tk.find(tk_hex); it != m_dag_by_tk.end()) {
        CNetAddr addr;
        if (addr.SetDinsRaw(it->second.locator96)) return addr;
    }
    return std::nullopt;
}

bool EmbeddedTomatoNode::StripeAndFrameForPeer(
    SwarmInnerType inner_type,
    std::span<const unsigned char> payload,
    std::span<const unsigned char, 32> peer_link_key,
    uint64_t& epoch_out,
    uint64_t& round_out,
    std::vector<std::array<unsigned char, dins::WFQ_FRAMED_CELL_SIZE>>& framed_out)
{
    if (1 + payload.size() > dins::SWARM_MAX_PAYLOAD) {
        LOCK(m_cs);
        ++m_metrics.oversized_fallbacks;
        return false;
    }

    std::vector<unsigned char> envelope;
    envelope.reserve(1 + payload.size());
    envelope.push_back(static_cast<unsigned char>(inner_type));
    envelope.insert(envelope.end(), payload.begin(), payload.end());

    std::vector<std::array<unsigned char, dins::SWARM_CELL_SIZE>> cells;
    if (!dins::SwarmStripe(envelope, cells)) {
        return false;
    }

    LOCK(m_cs);
    epoch_out = GetCurrentEpoch7d();
    round_out = m_local_round++;
    const auto tags = DeriveRoundLaneTags(peer_link_key, epoch_out, round_out);

    // Peer-isolated Class-0 LEDGER WFQ accounting: update virtual finish time under the
    // hidden 0xeadd MINER weight without mixing unrelated STORAGE/SERVICE cells into this peer's frame.
    framed_out.clear();
    framed_out.reserve(cells.size());
    for (const auto& cell : cells) {
        PersistLocalCellLocked(cell);
        const double start = std::max(m_wfq_vt, m_wfq_vf[0]);
        const double finish = start + (1.0 / static_cast<double>(m_wfq_weights[0]));
        m_wfq_vf[0] = finish;
        m_wfq_vt = finish;
        ++m_metrics.wfq_enqueued[0];
        ++m_metrics.wfq_drained[0];
        framed_out.push_back(dins::FrameLaneCell(tags[static_cast<size_t>(dins::ChannelClass::LEDGER)], cell));
    }

    ++m_metrics.pieces_striped;
    m_metrics.cells_striped += cells.size();
    if (!cells.empty()) {
        m_metrics.last_piece_id_hex = HexStr(std::span<const unsigned char>{cells[0].data() + 10, 32});
    }
    switch (inner_type) {
    case SwarmInnerType::CMPCTBLOCK:       ++m_metrics.compact_blocks_striped; break;
    case SwarmInnerType::HEADERS:          ++m_metrics.headers_striped; break;
    case SwarmInnerType::TX:               ++m_metrics.txs_striped; break;
    case SwarmInnerType::BLOCKTXN:         ++m_metrics.blocktxn_striped; break;
    case SwarmInnerType::EPOCH_CHECKPOINT: ++m_metrics.checkpoints_striped; break;
    }
    return true;
}

bool EmbeddedTomatoNode::DispatchMinedCompactBlock(const uint256& block_hash,
                                                   std::span<const unsigned char> compact_block_bytes)
{
    if (1 + compact_block_bytes.size() > dins::SWARM_MAX_PAYLOAD) {
        LOCK(m_cs);
        ++m_metrics.oversized_fallbacks;
        return false;
    }

    std::vector<unsigned char> envelope;
    envelope.reserve(1 + compact_block_bytes.size());
    envelope.push_back(static_cast<unsigned char>(SwarmInnerType::CMPCTBLOCK));
    envelope.insert(envelope.end(), compact_block_bytes.begin(), compact_block_bytes.end());

    std::vector<std::array<unsigned char, dins::SWARM_CELL_SIZE>> cells;
    if (!dins::SwarmStripe(envelope, cells)) return false;

    LOCK(m_cs);
    if (m_last_mined_block_hash == block_hash) {
        return true; // Already striped for this block
    }
    m_last_mined_block_hash = block_hash;

    // Derive local session PRF lane tags so even solo/virtual mining exercises full 0xeadd WFQ + 514B framing!
    std::array<unsigned char, 32> local_link_key{};
    CSHA256().Write(m_identity.ed_pub.data(), 32).Write(block_hash.begin(), 32).Finalize(local_link_key.data());
    const uint64_t round = m_local_round++;
    const auto tags = DeriveRoundLaneTags(local_link_key, m_identity.epoch_index, round);

    for (const auto& cell : cells) {
        PersistLocalCellLocked(cell);
        EnqueueWfqLocked(dins::ChannelClass::LEDGER, cell);
    }
    for (size_t i = 0; i < cells.size(); ++i) {
        const auto [cls, cell] = DrainWfqSlotLocked();
        (void)dins::FrameLaneCell(tags[static_cast<size_t>(cls)], cell);
    }

    ++m_metrics.blocks_mined_striped;
    ++m_metrics.compact_blocks_striped;
    ++m_metrics.pieces_striped;
    m_metrics.cells_striped += cells.size();
    m_metrics.last_block_hash_hex = block_hash.GetHex();
    if (!cells.empty()) {
        m_metrics.last_piece_id_hex = HexStr(std::span<const unsigned char>{cells[0].data() + 10, 32});
    }
    return true;
}

std::vector<RecoveredSwarmMessage> EmbeddedTomatoNode::IngestFramedCells(
    std::span<const unsigned char, 32> peer_link_key,
    uint64_t epoch,
    uint64_t round,
    const std::vector<std::array<unsigned char, dins::WFQ_FRAMED_CELL_SIZE>>& framed_cells)
{
    const auto tags = DeriveRoundLaneTags(peer_link_key, epoch, round);
    std::vector<RecoveredSwarmMessage> recovered_msgs;

    LOCK(m_cs);
    const uint64_t now = NowMs();
    for (const auto& frame : framed_cells) {
        const uint16_t lane_tag = ReadBE16(frame.data());
        int cls = -1;
        for (int c = 0; c < 6; ++c) {
            if (tags[c] == lane_tag) {
                cls = c;
                break;
            }
        }
        if (cls < 0 || cls == static_cast<int>(dins::ChannelClass::COVER)) {
            continue; // Silently drop unrecognized or Class-5 cover chaff
        }

        std::array<unsigned char, dins::SWARM_CELL_SIZE> cell{};
        std::memcpy(cell.data(), frame.data() + 2, dins::SWARM_CELL_SIZE);
        if (cell[0] != dins::SWARM_MAGIC || cell[1] != dins::SWARM_VERSION) continue;

        std::array<unsigned char, 32> pid{};
        std::memcpy(pid.data(), cell.data() + 10, 32);

        if (m_reassembly.size() >= MAX_REASSEMBLY_BUCKETS && !m_reassembly.contains(pid)) {
            m_reassembly.erase(m_reassembly.begin());
        }
        auto& bucket = m_reassembly[pid];
        if (bucket.completed) continue;
        if (bucket.first_seen_ms == 0) bucket.first_seen_ms = now;
        bucket.cells.push_back(cell);
        PersistLocalCellLocked(cell);

        const size_t stripes = cell[4];
        if (stripes > 0 && bucket.cells.size() >= stripes * dins::SWARM_DATA_SHARDS) {
            std::vector<unsigned char> env;
            if (dins::SwarmRecover(bucket.cells, env) && env.size() >= 2) {
                bucket.completed = true;
                ++m_metrics.pieces_recovered;
                RecoveredSwarmMessage msg;
                msg.type = static_cast<SwarmInnerType>(env[0]);
                msg.piece_id = pid;
                msg.payload.assign(env.begin() + 1, env.end());
                recovered_msgs.push_back(std::move(msg));
            } else if (bucket.cells.size() >= stripes * dins::SWARM_TOTAL_SHARDS) {
                ++m_metrics.pieces_failed;
            }
        }
    }
    return recovered_msgs;
}

void EmbeddedTomatoNode::RunExitVpnWatchdogTick()
{
    std::array<unsigned char, 32> ed_sk{};
    std::array<unsigned char, 32> ed_pub{};
    std::string exit_b32, x_hex, kem_hex;
    {
        LOCK(m_cs);
        if (!m_initialized) return;
        ed_sk = m_identity.ed_secret;
        ed_pub = m_identity.ed_pub;
        exit_b32 = m_identity.exit_b32;
        x_hex = HexStr(m_identity.x_pub);
        kem_hex = HexStr(m_identity.bridge_kem_ek);
    }
    m_exit_vpn.WatchdogTick(ed_sk, ed_pub, exit_b32, x_hex, kem_hex);
    memory_cleanse(ed_sk.data(), ed_sk.size());
}

std::vector<std::vector<std::array<unsigned char, dins::SWARM_CELL_SIZE>>> EmbeddedTomatoNode::PartitionCellsMultipath(
    const std::vector<std::array<unsigned char, dins::SWARM_CELL_SIZE>>& cells,
    size_t peer_count)
{
    if (peer_count == 0) return {};
    if (peer_count < 3) {
        return std::vector<std::vector<std::array<unsigned char, dins::SWARM_CELL_SIZE>>>(peer_count, cells);
    }
    // Distribute 6 shards per stripe round-robin across `peer_count` peers (2 shards/peer for 3 peers -> 0.55x link load)
    std::vector<std::vector<std::array<unsigned char, dins::SWARM_CELL_SIZE>>> buckets(peer_count);
    for (const auto& cell : cells) {
        const size_t shard_idx = cell[2];
        const size_t stripe_idx = cell[3];
        const size_t target_peer = (stripe_idx * dins::SWARM_TOTAL_SHARDS + shard_idx) % peer_count;
        buckets[target_peer].push_back(cell);
    }
    return buckets;
}

bool EmbeddedTomatoNode::IngestEpochCheckpoint(int64_t peer_id,
                                               std::span<const unsigned char> raw_ckpt,
                                               std::string& error_out,
                                               bool verify_pow,
                                               size_t min_quorum_sigs)
{
    if (raw_ckpt.size() > 8192) {
        error_out = "oversized epoch checkpoint (> 8 KiB)";
        return false;
    }

    const uint64_t current_win = dins::Epoch30Of(NowMs());
    {
        LOCK(m_cs);
        if (m_ckpt_peer_rate.size() > 1024 && !m_ckpt_peer_rate.contains(peer_id)) {
            m_ckpt_peer_rate.erase(m_ckpt_peer_rate.begin());
        }
        auto& rate = m_ckpt_peer_rate[peer_id];
        if (rate.first != current_win) {
            rate.first = current_win;
            rate.second = 0;
        }
        if (rate.second >= 2) {
            error_out = "epoch checkpoint per-peer rate limit exceeded (max 2 / 30 min)";
            return false;
        }
        ++rate.second;
    }

    dins::EpochCheckpointV1 parsed;
    if (!dins::DecodeEpochCheckpoint(raw_ckpt, parsed)) {
        error_out = "malformed EpochCheckpointV1 binary encoding";
        return false;
    }
    if (!dins::VerifyEpochCheckpoint(parsed, verify_pow, min_quorum_sigs, &error_out)) {
        return false;
    }

    const auto ckpt_hash = dins::ComputeEpochCheckpointHash(parsed);
    LOCK(m_cs);
    if (m_latest_ckpt.has_value() && parsed.epoch30 < m_latest_ckpt->epoch30) {
        error_out = "stale checkpoint epoch30";
        return false;
    }
    m_latest_ckpt = std::move(parsed);
    m_latest_ckpt_hash = ckpt_hash;
    ++m_ckpt_received_count;
    return true;
}

EmbeddedTomatoNode::CheckpointCrossCheckTelemetry EmbeddedTomatoNode::CrossValidateTipWithCheckpoint(
    uint64_t local_tip_height,
    uint64_t local_mtp_sec) const
{
    CheckpointCrossCheckTelemetry out;
    LOCK(m_cs);
    if (!m_latest_ckpt.has_value()) return out;

    out.has_checkpoint = true;
    out.ckpt_epoch30 = m_latest_ckpt->epoch30;
    out.anchored_chain_count = m_latest_ckpt->chain_anchors.size();

    static constexpr std::array<unsigned char, 4> BTC_TAG{'B', 'T', 'C', 0};
    for (const auto& a : m_latest_ckpt->chain_anchors) {
        if (a.anchor_type == dins::ChainAnchorType::UTXO_POW && a.chain_tag == BTC_TAG) {
            out.btc_anchor_height = a.tip_height;
            out.btc_anchor_mtp_sec = a.median_time_sec;
            out.height_lag = static_cast<int64_t>(a.tip_height) - static_cast<int64_t>(local_tip_height);
            out.clock_skew_sec = static_cast<int64_t>(local_mtp_sec) - static_cast<int64_t>(a.median_time_sec);
            // Non-forking eclipse / stale-tip warning if local tip lags >= 6 blocks behind PoW-verified checkpoint
            out.eclipse_suspected = (out.height_lag >= 6);
            // Clock-skew warning if local MTP deviates > 3600s from multi-chain checkpoint MTP
            out.clock_skew_warning = (out.clock_skew_sec > 3600 || out.clock_skew_sec < -3600);
            break;
        }
    }
    return out;
}

SwarmMetricsSnapshot EmbeddedTomatoNode::GetSwarmMetrics() const
{
    LOCK(m_cs);
    return m_metrics;
}

UniValue EmbeddedTomatoNode::GetDinsInfoJson(bool include_local_hidden_disposition) const
{
    LOCK(m_cs);
    UniValue obj(UniValue::VOBJ);
    obj.pushKV("embedded_headless_fullnode", true);
    obj.pushKV("dins_enabled", m_dins_enabled);
    obj.pushKV("dins_only_fail_closed", m_dins_only);
    obj.pushKV("swarm_enabled", m_swarm_enabled);
    obj.pushKV("dins_relay_opt_in", m_dins_relay);
    obj.pushKV("public_searchable", m_public_searchable);
    obj.pushKV("bip155_network_id", static_cast<int>(CNetAddr::BIP155Network::DINS));
    obj.pushKV("address", m_identity.canonical_dins_host);
    obj.pushKV("alias", m_identity.alias_tomato);
    obj.pushKV("uri", "dins://" + m_identity.alias_tomato);
    obj.pushKV("genesis_anchor", "05/Dec/2026");
    obj.pushKV("merkle_genesis_root", HexStr(pq::MERKLE_GENESIS_ROOT_BYTES));
    obj.pushKV("node_pub", HexStr(m_identity.ed_pub));
    obj.pushKV("node_child_hash", HexStr(m_identity.node_child));
    obj.pushKV("blinded_dag_token", HexStr(m_identity.alias_dag_keys.tk));
    obj.pushKV("dag_records", static_cast<int64_t>(m_dag_by_tk.size()));
    obj.pushKV("epoch_index", static_cast<int64_t>(GetCurrentEpoch7d()));
    obj.pushKV("sam_bound", m_sam_bound);

    // Note: disposition code (0xeadd) is strictly HIDDEN from public responses; only local admin sees tier info.
    UniValue wfq(UniValue::VOBJ);
    wfq.pushKV("publicly_hidden", true);
    if (include_local_hidden_disposition) {
        wfq.pushKV("local_disposition_tier", std::string(dins::DispositionName(m_hidden_disposition)));
        wfq.pushKV("local_ledger_weight", static_cast<int64_t>(m_wfq_weights[0]));
    }
    wfq.pushKV("ledger_cells_drained", static_cast<int64_t>(m_metrics.wfq_drained[0]));
    wfq.pushKV("cover_cells_emitted", static_cast<int64_t>(m_metrics.wfq_drained[5]));
    obj.pushKV("wfq", std::move(wfq));

    UniValue swarm(UniValue::VOBJ);
    swarm.pushKV("rs_data_shards", static_cast<int64_t>(dins::SWARM_DATA_SHARDS));
    swarm.pushKV("rs_parity_shards", static_cast<int64_t>(dins::SWARM_PARITY_SHARDS));
    swarm.pushKV("cell_bytes", static_cast<int64_t>(dins::SWARM_CELL_SIZE));
    swarm.pushKV("framed_cell_bytes", static_cast<int64_t>(dins::WFQ_FRAMED_CELL_SIZE));
    swarm.pushKV("pieces_striped", static_cast<int64_t>(m_metrics.pieces_striped));
    swarm.pushKV("cells_striped", static_cast<int64_t>(m_metrics.cells_striped));
    swarm.pushKV("pieces_recovered", static_cast<int64_t>(m_metrics.pieces_recovered));
    swarm.pushKV("blocks_mined_striped", static_cast<int64_t>(m_metrics.blocks_mined_striped));
    swarm.pushKV("compact_blocks_striped", static_cast<int64_t>(m_metrics.compact_blocks_striped));
    swarm.pushKV("headers_striped", static_cast<int64_t>(m_metrics.headers_striped));
    swarm.pushKV("txs_striped", static_cast<int64_t>(m_metrics.txs_striped));
    swarm.pushKV("checkpoints_striped", static_cast<int64_t>(m_metrics.checkpoints_striped));
    swarm.pushKV("stored_cells", static_cast<int64_t>(m_metrics.stored_cells_on_disk));
    swarm.pushKV("last_piece_id", m_metrics.last_piece_id_hex);
    swarm.pushKV("last_block_hash", m_metrics.last_block_hash_hex);
    obj.pushKV("swarm", std::move(swarm));

    UniValue ckpt_json(UniValue::VOBJ);
    ckpt_json.pushKV("cadence_sec", static_cast<int64_t>(dins::CKPT_EPOCH_MS / 1000ULL));
    ckpt_json.pushKV("current_epoch30", static_cast<int64_t>(dins::Epoch30Of(NowMs())));
    ckpt_json.pushKV("received_count", static_cast<int64_t>(m_ckpt_received_count));
    if (m_latest_ckpt.has_value()) {
        ckpt_json.pushKV("latest_epoch30", static_cast<int64_t>(m_latest_ckpt->epoch30));
        ckpt_json.pushKV("latest_hash", HexStr(m_latest_ckpt_hash));
        ckpt_json.pushKV("dag_epoch_root", HexStr(m_latest_ckpt->dag_epoch_root));
        ckpt_json.pushKV("anchored_chains", static_cast<int64_t>(m_latest_ckpt->chain_anchors.size()));
        ckpt_json.pushKV("quorum_sigs", static_cast<int64_t>(m_latest_ckpt->attestations.size()));
    }
    obj.pushKV("epoch_checkpoint", std::move(ckpt_json));

    UniValue transport(UniValue::VOBJ);
    transport.pushKV("note", "Internal loopback IPC plumbing only — NOT a public DINS address.");
    if (const auto sam = GetInternalSamEndpoint()) {
        transport.pushKV("sam_loopback", sam->ToStringAddrPort());
    }
    if (const auto br = GetInternalBridgeEndpoint()) {
        transport.pushKV("bridge_loopback", br->ToStringAddrPort());
    }
    obj.pushKV("internal_transport", std::move(transport));

    UniValue browser(UniValue::VOBJ);
    browser.pushKV("note", "Browse .tomato DINS addresses using the OS-compatible Flying Tomato Browser (clearnet browsers cannot resolve .tomato).");
    browser.pushKV("current_os", CurrentOsKey());
    browser.pushKV("recommended", RecommendedBrowserUrl());
    UniValue platforms(UniValue::VOBJ);
    platforms.pushKV("linux", "https://github.com/mickpister/flying-tomato-linux-browser");
    platforms.pushKV("macos", "https://github.com/mickpister/flying-tomato-mac-browser");
    platforms.pushKV("windows", "https://github.com/mickpister/flying-tomato-windows-browser");
    platforms.pushKV("android", "https://github.com/mickpister/flying-tomato-android");
    browser.pushKV("platforms", std::move(platforms));
    obj.pushKV("browser", std::move(browser));

    return obj;
}

UniValue EmbeddedTomatoNode::GetMiningDinsJson() const
{
    LOCK(m_cs);
    UniValue obj(UniValue::VOBJ);
    obj.pushKV("swarm_enabled", m_swarm_enabled || m_dins_enabled);
    obj.pushKV("disposition_hidden_on_wire", true);
    obj.pushKV("ledger_weight", static_cast<int64_t>(m_wfq_weights[0]));
    obj.pushKV("blocks_mined_striped", static_cast<int64_t>(m_metrics.blocks_mined_striped));
    obj.pushKV("compact_blocks_striped", static_cast<int64_t>(m_metrics.compact_blocks_striped));
    obj.pushKV("headers_striped", static_cast<int64_t>(m_metrics.headers_striped));
    obj.pushKV("wfq_ledger_cells_drained", static_cast<int64_t>(m_metrics.wfq_drained[0]));
    obj.pushKV("wfq_cover_cells_emitted", static_cast<int64_t>(m_metrics.wfq_drained[5]));
    obj.pushKV("clearnet_exit_vpn_permitted", IsClearnetEgressPermitted());
    return obj;
}

} // namespace tomato
