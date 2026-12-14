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

#include <dins.h>

#include <crypto/common.h>
#include <crypto/pq/curve25519.h>
#include <crypto/pq/scrypt.h>
#include <crypto/sha256.h>
#include <random.h>
#include <support/cleanse.h>

#include <algorithm>
#include <cctype>
#include <cstring>
#include <map>

namespace dins {
namespace {

std::atomic<bool> g_dins_only_fail_closed{false};

// GF(256) arithmetic with primitive polynomial 0x11d (exact parity with flying-tomato-full-node/swarm.mjs:12-38)
struct Gf256Tables {
    std::array<uint8_t, 512> exp{};
    std::array<uint8_t, 256> log{};

    Gf256Tables() noexcept
    {
        uint16_t x = 1;
        for (size_t i = 0; i < 255; ++i) {
            exp[i] = static_cast<uint8_t>(x);
            log[x] = static_cast<uint8_t>(i);
            x <<= 1;
            if (x & 0x100) x ^= 0x11d;
        }
        for (size_t i = 255; i < 512; ++i) {
            exp[i] = exp[i - 255];
        }
    }

    uint8_t Mul(uint8_t a, uint8_t b) const noexcept
    {
        if (a == 0 || b == 0) return 0;
        return exp[static_cast<size_t>(log[a]) + static_cast<size_t>(log[b])];
    }

    uint8_t Inv(uint8_t a) const noexcept
    {
        if (a == 0) return 0;
        return exp[255 - static_cast<size_t>(log[a])];
    }
};

const Gf256Tables& Gf() noexcept
{
    static const Gf256Tables tables;
    return tables;
}

// Parity rows matching swarm.mjs:40-44:
// Row 4 (parity 0): [1, 1, 1, 1]
// Row 5 (parity 1): [1, 2, 4, 8]
constexpr std::array<std::array<uint8_t, SWARM_DATA_SHARDS>, SWARM_TOTAL_SHARDS> RS_MATRIX = {{
    {1, 0, 0, 0},
    {0, 1, 0, 0},
    {0, 0, 1, 0},
    {0, 0, 0, 1},
    {0x02, 0x04, 0x08, 0x10},
    {0x04, 0x10, 0x40, 0x1d},
}};

bool Invert4x4(std::array<std::array<uint8_t, 4>, 4> a, std::array<std::array<uint8_t, 4>, 4>& inv) noexcept
{
    const auto& gf = Gf();
    inv = {{
        {1, 0, 0, 0},
        {0, 1, 0, 0},
        {0, 0, 1, 0},
        {0, 0, 0, 1},
    }};
    for (size_t col = 0; col < 4; ++col) {
        size_t pivot = col;
        while (pivot < 4 && a[pivot][col] == 0) ++pivot;
        if (pivot == 4) return false;
        if (pivot != col) {
            std::swap(a[pivot], a[col]);
            std::swap(inv[pivot], inv[col]);
        }
        const uint8_t diag_inv = gf.Inv(a[col][col]);
        for (size_t j = 0; j < 4; ++j) {
            a[col][j] = gf.Mul(a[col][j], diag_inv);
            inv[col][j] = gf.Mul(inv[col][j], diag_inv);
        }
        for (size_t row = 0; row < 4; ++row) {
            if (row == col) continue;
            const uint8_t factor = a[row][col];
            if (factor == 0) continue;
            for (size_t j = 0; j < 4; ++j) {
                a[row][j] ^= gf.Mul(factor, a[col][j]);
                inv[row][j] ^= gf.Mul(factor, inv[col][j]);
            }
        }
    }
    return true;
}

std::array<unsigned char, 32> MerkleLeaf(std::span<const unsigned char, 32> entry_id) noexcept
{
    const unsigned char prefix = 0x00;
    std::array<unsigned char, 32> out{};
    CSHA256().Write(&prefix, 1).Write(entry_id.data(), 32).Finalize(out.data());
    return out;
}

std::array<unsigned char, 32> MerkleBranch(const std::array<unsigned char, 32>& left,
                                           const std::array<unsigned char, 32>& right) noexcept
{
    const unsigned char prefix = 0x01;
    std::array<unsigned char, 32> out{};
    CSHA256().Write(&prefix, 1).Write(left.data(), 32).Write(right.data(), 32).Finalize(out.data());
    return out;
}

bool VerifyPathToRoot(std::span<const unsigned char, 32> leaf_id,
                      const std::vector<MerkleProofStep>& steps,
                      std::span<const unsigned char, 32> expected_root,
                      bool require_all_right) noexcept
{
    auto cur = MerkleLeaf(leaf_id);
    for (const auto& step : steps) {
        if (require_all_right && !step.sibling_is_right) return false;
        cur = step.sibling_is_right ? MerkleBranch(cur, step.sibling) : MerkleBranch(step.sibling, cur);
    }
    unsigned char diff = 0;
    for (size_t i = 0; i < 32; ++i) diff |= static_cast<unsigned char>(cur[i] ^ expected_root[i]);
    return diff == 0;
}

std::string BytesToLowerHex(std::span<const unsigned char> data)
{
    static constexpr char HEX[] = "0123456789abcdef";
    std::string out;
    out.reserve(data.size() * 2);
    for (unsigned char b : data) {
        out.push_back(HEX[b >> 4]);
        out.push_back(HEX[b & 0x0F]);
    }
    return out;
}

std::string NormalizeTomatoHost(std::string_view raw)
{
    std::string s;
    for (char c : raw) {
        if (!std::isspace(static_cast<unsigned char>(c))) {
            s.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
        }
    }
    if (s.starts_with("dins://")) s.erase(0, 7);
    const auto slash = s.find('/');
    if (slash != std::string::npos) s.erase(slash);
    while (!s.empty() && s.back() == '.') s.pop_back();
    return s;
}

} // namespace

std::optional<Disposition> ParseDisposition(std::string_view name) noexcept
{
    if (name == "miner") return Disposition::MINER;
    if (name == "active") return Disposition::ACTIVE;
    if (name == "passive") return Disposition::PASSIVE;
    return std::nullopt;
}

std::string_view DispositionName(Disposition d) noexcept
{
    switch (d) {
    case Disposition::MINER: return "miner";
    case Disposition::ACTIVE: return "active";
    case Disposition::PASSIVE: return "passive";
    }
    return "active";
}

bool DeriveDinsDagKeys(std::string_view tomato_host, BlindedDinsKeys& out) noexcept
{
    const std::string host = NormalizeTomatoHost(tomato_host);
    if (host.size() < 8 || !host.ends_with(".tomato")) return false;

    const std::string anchor_hex = BytesToLowerHex(pq::GENESIS_ANCHOR_BYTES);
    const std::string pass = "flying-tomato-dins-v1|" + host + "|" + anchor_hex;
    static constexpr char SALT[] = "flying-tomato-dins-salt-v1";

    std::array<unsigned char, 32> master{};
    if (!pq::Scrypt(
            std::span<const unsigned char>(reinterpret_cast<const unsigned char*>(pass.data()), pass.size()),
            std::span<const unsigned char>(reinterpret_cast<const unsigned char*>(SALT), sizeof(SALT) - 1),
            16384, 8, 1, master)) {
        return false;
    }

    static constexpr char TOK_PFX[] = "dins-tok|";
    static constexpr char SEAL_PFX[] = "dins-seal|";
    CSHA256().Write(reinterpret_cast<const unsigned char*>(TOK_PFX), sizeof(TOK_PFX) - 1).Write(master.data(), 32).Finalize(out.tk.data());
    CSHA256().Write(reinterpret_cast<const unsigned char*>(SEAL_PFX), sizeof(SEAL_PFX) - 1).Write(master.data(), 32).Finalize(out.seal_key.data());
    out.address = host;

    memory_cleanse(master.data(), master.size());
    return true;
}

bool VerifyDinsGenesisMerkleProof(std::span<const unsigned char, 32> entry_id,
                                  const std::vector<MerkleProofStep>& entry_proof,
                                  const std::vector<MerkleProofStep>& leaf0_proof,
                                  std::span<const unsigned char, 32> expected_root,
                                  uint64_t first_seen_ms) noexcept
{
    if (first_seen_ms < GENESIS_FLOOR_MS) return false;
    // Leaf 0 MUST be pinned to MERKLE_GENESIS_ROOT on the extreme left (all siblings on the right)
    if (!VerifyPathToRoot(pq::MERKLE_GENESIS_ROOT_BYTES, leaf0_proof, expected_root, /*require_all_right=*/true)) {
        return false;
    }
    return VerifyPathToRoot(entry_id, entry_proof, expected_root, /*require_all_right=*/false);
}

bool SwarmStripe(std::span<const unsigned char> payload,
                 std::vector<std::array<unsigned char, SWARM_CELL_SIZE>>& cells_out) noexcept
{
    if (payload.empty() || payload.size() > SWARM_MAX_PAYLOAD) return false;

    const size_t stripe_bytes = SWARM_DATA_SHARDS * SWARM_BODY_SIZE; // 1880
    const size_t num_stripes = (payload.size() + stripe_bytes - 1) / stripe_bytes;
    if (num_stripes == 0 || num_stripes > SWARM_MAX_STRIPES) return false;

    std::array<unsigned char, 32> piece_id{};
    CSHA256().Write(payload.data(), payload.size()).Finalize(piece_id.data());

    const auto& gf = Gf();
    cells_out.clear();
    cells_out.reserve(num_stripes * SWARM_TOTAL_SHARDS);

    for (size_t s = 0; s < num_stripes; ++s) {
        std::array<std::array<unsigned char, SWARM_BODY_SIZE>, SWARM_DATA_SHARDS> data_shards{};
        for (size_t d = 0; d < SWARM_DATA_SHARDS; ++d) {
            const size_t start = s * stripe_bytes + d * SWARM_BODY_SIZE;
            if (start < payload.size()) {
                const size_t take = std::min(SWARM_BODY_SIZE, payload.size() - start);
                std::memcpy(data_shards[d].data(), payload.data() + start, take);
            }
        }

        for (size_t shard = 0; shard < SWARM_TOTAL_SHARDS; ++shard) {
            std::array<unsigned char, SWARM_CELL_SIZE> cell{};
            cell[0] = SWARM_MAGIC;
            cell[1] = SWARM_VERSION;
            cell[2] = static_cast<unsigned char>(shard);
            cell[3] = static_cast<unsigned char>(s);
            cell[4] = static_cast<unsigned char>(num_stripes);
            cell[5] = static_cast<unsigned char>(SWARM_DATA_SHARDS);
            WriteBE32(cell.data() + 6, static_cast<uint32_t>(payload.size()));
            std::memcpy(cell.data() + 10, piece_id.data(), 32);

            unsigned char* body = cell.data() + SWARM_HEADER_SIZE;
            if (shard < SWARM_DATA_SHARDS) {
                std::memcpy(body, data_shards[shard].data(), SWARM_BODY_SIZE);
            } else {
                const auto& coeffs = RS_MATRIX[shard];
                for (size_t b = 0; b < SWARM_BODY_SIZE; ++b) {
                    uint8_t acc = 0;
                    for (size_t d = 0; d < SWARM_DATA_SHARDS; ++d) {
                        acc ^= gf.Mul(coeffs[d], data_shards[d][b]);
                    }
                    body[b] = acc;
                }
            }
            cells_out.push_back(cell);
        }
    }
    return true;
}

bool SwarmRecover(const std::vector<std::array<unsigned char, SWARM_CELL_SIZE>>& cells,
                  std::vector<unsigned char>& payload_out) noexcept
{
    if (cells.empty()) return false;

    // Extract piece metadata from first valid cell
    bool have_meta = false;
    uint8_t num_stripes = 0;
    uint32_t payload_len = 0;
    std::array<unsigned char, 32> expected_id{};

    std::map<uint8_t, std::map<uint8_t, const std::array<unsigned char, SWARM_CELL_SIZE>*>> by_stripe;
    for (const auto& c : cells) {
        if (c[0] != SWARM_MAGIC || c[1] != SWARM_VERSION) continue;
        if (c[2] >= SWARM_TOTAL_SHARDS || c[5] != SWARM_DATA_SHARDS) continue;
        if (c[4] == 0 || c[3] >= c[4]) continue;
        const uint32_t len = ReadBE32(c.data() + 6);
        if (len == 0 || len > SWARM_MAX_PAYLOAD) continue;

        if (!have_meta) {
            have_meta = true;
            num_stripes = c[4];
            payload_len = len;
            std::memcpy(expected_id.data(), c.data() + 10, 32);
        } else {
            if (c[4] != num_stripes || len != payload_len) continue;
            if (std::memcmp(c.data() + 10, expected_id.data(), 32) != 0) continue;
        }
        by_stripe[c[3]].emplace(c[2], &c);
    }

    if (!have_meta || by_stripe.size() != num_stripes) return false;

    const auto& gf = Gf();
    const size_t stripe_bytes = SWARM_DATA_SHARDS * SWARM_BODY_SIZE;
    std::vector<unsigned char> rebuilt(static_cast<size_t>(num_stripes) * stripe_bytes, 0);

    for (uint8_t s = 0; s < num_stripes; ++s) {
        const auto it = by_stripe.find(s);
        if (it == by_stripe.end() || it->second.size() < SWARM_DATA_SHARDS) return false;

        std::vector<std::pair<uint8_t, const unsigned char*>> avail;
        avail.reserve(it->second.size());
        for (const auto& [idx, ptr] : it->second) {
            avail.emplace_back(idx, ptr->data() + SWARM_HEADER_SIZE);
        }

        // Try 4-shard combinations; if >= 5 shards present, require a 5th shard to agree (rejects single-shard poisoning!)
        bool stripe_ok = false;
        std::array<std::array<unsigned char, SWARM_BODY_SIZE>, SWARM_DATA_SHARDS> dec{};

        auto try_combo = [&](const std::array<size_t, 4>& pick) -> bool {
            std::array<std::array<uint8_t, 4>, 4> mat{};
            for (size_t r = 0; r < 4; ++r) {
                mat[r] = RS_MATRIX[avail[pick[r]].first];
            }
            std::array<std::array<uint8_t, 4>, 4> inv{};
            if (!Invert4x4(mat, inv)) return false;

            for (size_t d = 0; d < 4; ++d) {
                for (size_t b = 0; b < SWARM_BODY_SIZE; ++b) {
                    uint8_t acc = 0;
                    for (size_t r = 0; r < 4; ++r) {
                        acc ^= gf.Mul(inv[d][r], avail[pick[r]].second[b]);
                    }
                    dec[d][b] = acc;
                }
            }

            if (avail.size() <= 4) return true;
            // Verify against at least one extra shard not in `pick`
            for (size_t extra = 0; extra < avail.size(); ++extra) {
                if (extra == pick[0] || extra == pick[1] || extra == pick[2] || extra == pick[3]) continue;
                const auto& coeffs = RS_MATRIX[avail[extra].first];
                bool matches = true;
                for (size_t b = 0; b < SWARM_BODY_SIZE; ++b) {
                    uint8_t expected = 0;
                    for (size_t d = 0; d < 4; ++d) expected ^= gf.Mul(coeffs[d], dec[d][b]);
                    if (expected != avail[extra].second[b]) {
                        matches = false;
                        break;
                    }
                }
                if (matches) return true;
            }
            return false;
        };

        const size_t n = avail.size();
        for (size_t i = 0; i < n && !stripe_ok; ++i) {
            for (size_t j = i + 1; j < n && !stripe_ok; ++j) {
                for (size_t k = j + 1; k < n && !stripe_ok; ++k) {
                    for (size_t l = k + 1; l < n && !stripe_ok; ++l) {
                        if (try_combo({i, j, k, l})) {
                            stripe_ok = true;
                        }
                    }
                }
            }
        }
        if (!stripe_ok) return false;

        for (size_t d = 0; d < SWARM_DATA_SHARDS; ++d) {
            std::memcpy(rebuilt.data() + static_cast<size_t>(s) * stripe_bytes + d * SWARM_BODY_SIZE,
                        dec[d].data(), SWARM_BODY_SIZE);
        }
    }

    rebuilt.resize(payload_len);
    std::array<unsigned char, 32> actual_id{};
    CSHA256().Write(rebuilt.data(), rebuilt.size()).Finalize(actual_id.data());
    if (std::memcmp(actual_id.data(), expected_id.data(), 32) != 0) return false;

    payload_out = std::move(rebuilt);
    return true;
}

WfqScheduler::WfqScheduler(Disposition d) noexcept : m_disposition(d)
{
    switch (d) {
    case Disposition::PASSIVE: m_weights = {1, 4, 1, 2, 1}; break;
    case Disposition::ACTIVE:  m_weights = {1, 1, 4, 2, 2}; break;
    case Disposition::MINER:   m_weights = {4, 1, 1, 2, 2}; break;
    }
}

void WfqScheduler::Enqueue(ChannelClass cls, const std::array<unsigned char, SWARM_CELL_SIZE>& cell)
{
    const auto idx = static_cast<size_t>(cls);
    if (idx < 5) {
        m_queues[idx].push_back(cell);
    }
}

size_t WfqScheduler::QueuedCount() const noexcept
{
    size_t total = 0;
    for (const auto& q : m_queues) total += q.size();
    return total;
}

std::pair<ChannelClass, std::array<unsigned char, SWARM_CELL_SIZE>> WfqScheduler::DrainSlot() noexcept
{
    if (QueuedCount() > 0) {
        for (size_t attempt = 0; attempt < 5; ++attempt) {
            const size_t i = (m_cursor + attempt) % 5;
            if (m_queues[i].empty()) {
                m_deficits[i] = 0;
                continue;
            }
            if (m_deficits[i] == 0) {
                m_deficits[i] = m_weights[i];
            }
            --m_deficits[i];
            auto cell = m_queues[i].front();
            m_queues[i].pop_front();
            if (m_deficits[i] == 0 || m_queues[i].empty()) {
                m_deficits[i] = 0;
                m_cursor = (i + 1) % 5;
            } else {
                m_cursor = i;
            }
            return {static_cast<ChannelClass>(i), cell};
        }
    }
    // Constant-rate Class-5 cover cell (512 bytes of ChaCha20 CSPRNG chaff)
    std::array<unsigned char, SWARM_CELL_SIZE> cover{};
    FastRandomContext{}.fillrand(MakeWritableByteSpan(cover));
    return {ChannelClass::COVER, cover};
}

std::array<unsigned char, WFQ_FRAMED_CELL_SIZE> FrameLaneCell(
    uint16_t lane_tag,
    const std::array<unsigned char, SWARM_CELL_SIZE>& cell) noexcept
{
    std::array<unsigned char, WFQ_FRAMED_CELL_SIZE> framed{};
    WriteBE16(framed.data(), lane_tag);
    std::memcpy(framed.data() + 2, cell.data(), SWARM_CELL_SIZE);
    return framed;
}

void SetDinsOnlyFailClosed(bool enabled) noexcept
{
    g_dins_only_fail_closed.store(enabled, std::memory_order_release);
}

bool IsDinsOnlyFailClosed() noexcept
{
    return g_dins_only_fail_closed.load(std::memory_order_acquire);
}

// ---------------------------------------------------------------------------
// 30-Minute Multi-Chain Epoch Checkpoints (FT-LEDGER-CKPT-v1 / magic "FTCK")
// ---------------------------------------------------------------------------
namespace {

inline void AppendBE16(std::vector<unsigned char>& out, uint16_t v)
{
    unsigned char buf[2];
    WriteBE16(buf, v);
    out.insert(out.end(), buf, buf + 2);
}

inline void AppendBE32(std::vector<unsigned char>& out, uint32_t v)
{
    unsigned char buf[4];
    WriteBE32(buf, v);
    out.insert(out.end(), buf, buf + 4);
}

inline void AppendBE64(std::vector<unsigned char>& out, uint64_t v)
{
    unsigned char buf[8];
    WriteBE64(buf, v);
    out.insert(out.end(), buf, buf + 8);
}

std::array<unsigned char, 32> DoubleSha256(std::span<const unsigned char> data) noexcept
{
    std::array<unsigned char, 32> h1{};
    std::array<unsigned char, 32> h2{};
    CSHA256().Write(data.data(), data.size()).Finalize(h1.data());
    CSHA256().Write(h1.data(), h1.size()).Finalize(h2.data());
    return h2;
}

// Decode Bitcoin compact nBits target into a 32-byte big-endian unsigned integer.
// Returns false if negative, zero, or overflowing 256 bits.
bool DecodeCompactTargetBE(uint32_t nbits, std::array<unsigned char, 32>& target_be) noexcept
{
    target_be.fill(0);
    const uint32_t exponent = nbits >> 24;
    const uint32_t mantissa = nbits & 0x007fffffU;
    if ((nbits & 0x00800000U) != 0 && mantissa != 0) return false; // negative
    if (mantissa == 0) return false;
    if (exponent > 34) return false;

    // target = mantissa * 256^(exponent - 3)
    if (exponent <= 3) {
        const uint32_t shifted = mantissa >> (8 * (3 - exponent));
        if (shifted == 0) return false;
        target_be[29] = static_cast<unsigned char>((shifted >> 16) & 0xff);
        target_be[30] = static_cast<unsigned char>((shifted >> 8) & 0xff);
        target_be[31] = static_cast<unsigned char>(shifted & 0xff);
        return true;
    }

    const size_t shift_bytes = exponent - 3;
    // Check overflow above byte 0 (most significant byte of 32-byte BE array)
    for (int b = 0; b < 3; ++b) {
        const unsigned char byte_val = static_cast<unsigned char>((mantissa >> (8 * b)) & 0xff);
        if (byte_val == 0) continue;
        const size_t pos_from_lsb = shift_bytes + static_cast<size_t>(b);
        if (pos_from_lsb >= 32) return false; // overflow
        target_be[31 - pos_from_lsb] = byte_val;
    }
    return true;
}

bool AnchorOrderLess(const ChainAnchorV1& a, const ChainAnchorV1& b) noexcept
{
    if (a.anchor_type != b.anchor_type) {
        return static_cast<uint8_t>(a.anchor_type) < static_cast<uint8_t>(b.anchor_type);
    }
    return a.chain_tag < b.chain_tag;
}

bool AnchorKeyEqual(const ChainAnchorV1& a, const ChainAnchorV1& b) noexcept
{
    return a.anchor_type == b.anchor_type && a.chain_tag == b.chain_tag;
}

} // namespace

std::array<unsigned char, 32> ComputeCanonicalDagEpochRoot(
    const std::vector<std::array<unsigned char, 32>>& entry_ids,
    uint32_t* leaf_count_out) noexcept
{
    // Canonical ascending sort + deduplication (excludes MERKLE_GENESIS_ROOT which is pinned to Leaf 0)
    std::vector<std::array<unsigned char, 32>> sorted;
    sorted.reserve(entry_ids.size());
    for (const auto& id : entry_ids) {
        if (id == pq::MERKLE_GENESIS_ROOT_BYTES) continue;
        sorted.push_back(id);
    }
    std::sort(sorted.begin(), sorted.end());
    sorted.erase(std::unique(sorted.begin(), sorted.end()), sorted.end());

    std::vector<std::array<unsigned char, 32>> level;
    level.reserve(1 + sorted.size());
    level.push_back(MerkleLeaf(pq::MERKLE_GENESIS_ROOT_BYTES));
    for (const auto& id : sorted) {
        level.push_back(MerkleLeaf(id));
    }
    if (leaf_count_out) {
        *leaf_count_out = static_cast<uint32_t>(level.size());
    }

    // RFC-6962 odd-node promotion (exact parity with dins-cert.mjs:buildLevels)
    while (level.size() > 1) {
        std::vector<std::array<unsigned char, 32>> next;
        next.reserve((level.size() + 1) / 2);
        for (size_t i = 0; i < level.size(); i += 2) {
            if (i + 1 < level.size()) {
                next.push_back(MerkleBranch(level[i], level[i + 1]));
            } else {
                next.push_back(level[i]);
            }
        }
        level = std::move(next);
    }
    return level[0];
}

std::array<unsigned char, 32> ComputeDagChainAccumulator(
    std::span<const unsigned char, 32> prev_acc,
    uint64_t epoch30,
    std::span<const unsigned char, 32> dag_epoch_root) noexcept
{
    static constexpr char DOMAIN_TAG[] = "flying-tomato/ledger-ckpt-acc/v1";
    unsigned char ep_be[8];
    WriteBE64(ep_be, epoch30);
    std::array<unsigned char, 32> out{};
    CSHA256()
        .Write(reinterpret_cast<const unsigned char*>(DOMAIN_TAG), sizeof(DOMAIN_TAG) - 1)
        .Write(prev_acc.data(), 32)
        .Write(ep_be, 8)
        .Write(dag_epoch_root.data(), 32)
        .Finalize(out.data());
    return out;
}

bool VerifyUtxoPowAnchor(const ChainAnchorV1& anchor,
                         bool verify_pow,
                         std::string* error_out) noexcept
{
    auto fail = [&](const char* msg) {
        if (error_out) *error_out = msg;
        return false;
    };
    if (anchor.anchor_type != ChainAnchorType::UTXO_POW) return fail("anchor is not UTXO_POW");
    if (anchor.proof.empty()) return fail("empty UTXO_POW proof");

    const uint8_t header_count = anchor.proof[0];
    if (header_count == 0 || header_count > 11) return fail("UTXO_POW header_count must be 1..11");
    if (anchor.proof.size() != 1 + static_cast<size_t>(header_count) * 80) {
        return fail("UTXO_POW proof byte length mismatch");
    }

    std::vector<uint32_t> timestamps;
    timestamps.reserve(header_count);
    std::array<unsigned char, 32> prev_hash{};

    for (size_t i = 0; i < header_count; ++i) {
        const unsigned char* hdr = anchor.proof.data() + 1 + i * 80;
        const std::span<const unsigned char> hdr_span{hdr, 80};
        const auto cur_hash = DoubleSha256(hdr_span);

        if (i > 0) {
            if (std::memcmp(hdr + 4, prev_hash.data(), 32) != 0) {
                return fail("UTXO_POW broken prevBlockHash linkage");
            }
        }
        if (verify_pow) {
            const uint32_t nbits = ReadLE32(hdr + 72);
            std::array<unsigned char, 32> target_be{};
            if (!DecodeCompactTargetBE(nbits, target_be)) {
                return fail("UTXO_POW invalid compact nBits target");
            }
            std::array<unsigned char, 32> hash_be{};
            for (size_t b = 0; b < 32; ++b) hash_be[b] = cur_hash[31 - b];
            if (hash_be > target_be) {
                return fail("UTXO_POW header hash exceeds PoW target");
            }
        }
        timestamps.push_back(ReadLE32(hdr + 68));
        prev_hash = cur_hash;
    }

    if (prev_hash != anchor.tip_hash) {
        return fail("UTXO_POW tip_hash does not match final header SHA256d");
    }

    std::sort(timestamps.begin(), timestamps.end());
    const uint64_t computed_mtp = timestamps[timestamps.size() / 2];
    if (computed_mtp != anchor.median_time_sec) {
        return fail("UTXO_POW median_time_sec does not match computed MTP");
    }
    return true;
}

std::vector<unsigned char> EncodeEpochCheckpointBody(const EpochCheckpointV1& ckpt)
{
    std::vector<unsigned char> out;
    out.reserve(256 + ckpt.chain_anchors.size() * 128);
    out.insert(out.end(), CKPT_MAGIC.begin(), CKPT_MAGIC.end());
    out.push_back(ckpt.version);
    AppendBE64(out, ckpt.epoch30);
    AppendBE64(out, ckpt.t_start_ms);
    AppendBE64(out, ckpt.t_end_ms);
    out.insert(out.end(), ckpt.prev_ckpt_hash.begin(), ckpt.prev_ckpt_hash.end());
    out.insert(out.end(), ckpt.dag_epoch_root.begin(), ckpt.dag_epoch_root.end());
    AppendBE32(out, ckpt.dag_entry_count);
    out.insert(out.end(), ckpt.dag_chain_acc.begin(), ckpt.dag_chain_acc.end());
    out.push_back(static_cast<unsigned char>(ckpt.chain_anchors.size()));

    for (const auto& a : ckpt.chain_anchors) {
        out.push_back(static_cast<unsigned char>(a.anchor_type));
        out.insert(out.end(), a.chain_tag.begin(), a.chain_tag.end());
        AppendBE64(out, a.tip_height);
        out.insert(out.end(), a.tip_hash.begin(), a.tip_hash.end());
        AppendBE64(out, a.median_time_sec);
        AppendBE16(out, static_cast<uint16_t>(a.proof.size()));
        out.insert(out.end(), a.proof.begin(), a.proof.end());
    }
    return out;
}

std::array<unsigned char, 32> ComputeEpochCheckpointHash(const EpochCheckpointV1& ckpt)
{
    static constexpr char SIGN_DOMAIN[] = "flying-tomato/ledger-ckpt/v1";
    const auto body = EncodeEpochCheckpointBody(ckpt);
    std::array<unsigned char, 32> digest{};
    CSHA256()
        .Write(reinterpret_cast<const unsigned char*>(SIGN_DOMAIN), sizeof(SIGN_DOMAIN) - 1)
        .Write(body.data(), body.size())
        .Finalize(digest.data());
    return digest;
}

std::vector<unsigned char> EncodeEpochCheckpoint(const EpochCheckpointV1& ckpt)
{
    auto out = EncodeEpochCheckpointBody(ckpt);
    out.push_back(static_cast<unsigned char>(ckpt.attestations.size()));
    for (const auto& att : ckpt.attestations) {
        out.insert(out.end(), att.signer_ed_pub.begin(), att.signer_ed_pub.end());
        out.insert(out.end(), att.ed_sig.begin(), att.ed_sig.end());
    }
    return out;
}

bool DecodeEpochCheckpoint(std::span<const unsigned char> raw, EpochCheckpointV1& out) noexcept
{
    size_t pos = 0;
    auto need = [&](size_t n) -> bool { return pos <= raw.size() && n <= raw.size() - pos; };
    if (!need(4 + 1 + 8 + 8 + 8 + 32 + 32 + 4 + 32 + 1)) return false;

    if (std::memcmp(raw.data(), CKPT_MAGIC.data(), 4) != 0) return false;
    pos += 4;

    EpochCheckpointV1 parsed;
    parsed.version = raw[pos++];
    if (parsed.version != CKPT_VERSION) return false;

    parsed.epoch30 = ReadBE64(raw.data() + pos); pos += 8;
    parsed.t_start_ms = ReadBE64(raw.data() + pos); pos += 8;
    parsed.t_end_ms = ReadBE64(raw.data() + pos); pos += 8;
    std::memcpy(parsed.prev_ckpt_hash.data(), raw.data() + pos, 32); pos += 32;
    std::memcpy(parsed.dag_epoch_root.data(), raw.data() + pos, 32); pos += 32;
    parsed.dag_entry_count = ReadBE32(raw.data() + pos); pos += 4;
    std::memcpy(parsed.dag_chain_acc.data(), raw.data() + pos, 32); pos += 32;

    const uint8_t anchor_count = raw[pos++];
    if (anchor_count == 0 || anchor_count > CKPT_MAX_ANCHORS) return false;
    parsed.chain_anchors.reserve(anchor_count);

    for (uint8_t i = 0; i < anchor_count; ++i) {
        if (!need(1 + 4 + 8 + 32 + 8 + 2)) return false;
        ChainAnchorV1 a;
        a.anchor_type = static_cast<ChainAnchorType>(raw[pos++]);
        std::memcpy(a.chain_tag.data(), raw.data() + pos, 4); pos += 4;
        a.tip_height = ReadBE64(raw.data() + pos); pos += 8;
        std::memcpy(a.tip_hash.data(), raw.data() + pos, 32); pos += 32;
        a.median_time_sec = ReadBE64(raw.data() + pos); pos += 8;
        const uint16_t proof_len = ReadBE16(raw.data() + pos); pos += 2;
        if (proof_len > CKPT_MAX_PROOF_LEN || !need(proof_len)) return false;
        a.proof.assign(raw.begin() + static_cast<ptrdiff_t>(pos), raw.begin() + static_cast<ptrdiff_t>(pos + proof_len));
        pos += proof_len;
        parsed.chain_anchors.push_back(std::move(a));
    }

    if (!need(1)) return false;
    const uint8_t sig_count = raw[pos++];
    if (sig_count > CKPT_MAX_SIGS || !need(static_cast<size_t>(sig_count) * 96)) return false;
    parsed.attestations.reserve(sig_count);
    for (uint8_t i = 0; i < sig_count; ++i) {
        CheckpointAttestationV1 att;
        std::memcpy(att.signer_ed_pub.data(), raw.data() + pos, 32); pos += 32;
        std::memcpy(att.ed_sig.data(), raw.data() + pos, 64); pos += 64;
        parsed.attestations.push_back(att);
    }

    if (pos != raw.size()) return false; // reject trailing garbage bytes
    out = std::move(parsed);
    return true;
}

bool VerifyEpochCheckpoint(const EpochCheckpointV1& ckpt,
                           bool verify_pow,
                           size_t min_quorum_sigs,
                           std::string* error_out) noexcept
{
    auto fail = [&](const char* msg) {
        if (error_out) *error_out = msg;
        return false;
    };
    if (ckpt.version != CKPT_VERSION) return fail("unsupported checkpoint version");
    if (ckpt.t_start_ms != Epoch30StartMs(ckpt.epoch30) || ckpt.t_end_ms != Epoch30EndMs(ckpt.epoch30)) {
        return fail("checkpoint timestamps do not match 30-minute epoch30 window");
    }
    if (ckpt.dag_entry_count == 0) return fail("dag_entry_count must be >= 1 (Leaf 0 genesis anchor)");
    if (ckpt.chain_anchors.empty() || ckpt.chain_anchors.size() > CKPT_MAX_ANCHORS) {
        return fail("chain_anchors count must be 1..16");
    }

    std::vector<uint64_t> anchor_times_sec;
    anchor_times_sec.reserve(ckpt.chain_anchors.size());

    for (size_t i = 0; i < ckpt.chain_anchors.size(); ++i) {
        const auto& a = ckpt.chain_anchors[i];
        if (i > 0) {
            if (!AnchorOrderLess(ckpt.chain_anchors[i - 1], a) || AnchorKeyEqual(ckpt.chain_anchors[i - 1], a)) {
                return fail("chain_anchors must be strictly sorted ascending and unique");
            }
        }
        if (a.proof.size() > CKPT_MAX_PROOF_LEN) return fail("chain anchor proof exceeds 1024 B");

        switch (a.anchor_type) {
        case ChainAnchorType::UTXO_POW: {
            std::string sub_err;
            if (!VerifyUtxoPowAnchor(a, verify_pow, &sub_err)) {
                if (error_out) *error_out = sub_err;
                return false;
            }
            break;
        }
        case ChainAnchorType::EVM_BEACON_POS:
            // slot(8) || state_root(32) || l2_batch_root(32) || sync_committee_bits(64) || bls_agg_sig(96) = 232 B
            if (a.proof.size() != 232) return fail("EVM_BEACON_POS proof must be exactly 232 bytes");
            break;
        case ChainAnchorType::SOLANA_BFT:
            // parent_slot(8) || bank_hash(32) = 40 B
            if (a.proof.size() != 40) return fail("SOLANA_BFT proof must be exactly 40 bytes");
            break;
        case ChainAnchorType::GENERIC_LEDGER:
            // work_or_round(32) = 32 B
            if (a.proof.size() != 32) return fail("GENERIC_LEDGER proof must be exactly 32 bytes");
            break;
        default:
            return fail("unknown chain anchor type");
        }
        if (a.median_time_sec > 0) anchor_times_sec.push_back(a.median_time_sec);
    }

    // Multi-chain median time window check: tolerate up to +/- 7200s (2h, matching Bitcoin MAX_FUTURE_BLOCK_TIME)
    if (!anchor_times_sec.empty()) {
        std::sort(anchor_times_sec.begin(), anchor_times_sec.end());
        const uint64_t median_chain_sec = anchor_times_sec[anchor_times_sec.size() / 2];
        const uint64_t t_start_sec = ckpt.t_start_ms / 1000ULL;
        const uint64_t t_end_sec = ckpt.t_end_ms / 1000ULL;
        static constexpr uint64_t MAX_CLOCK_DRIFT_SEC = 7200ULL;
        if (median_chain_sec + MAX_CLOCK_DRIFT_SEC < t_start_sec || median_chain_sec > t_end_sec + MAX_CLOCK_DRIFT_SEC) {
            return fail("multi-chain median time outside +/- 7200s epoch window");
        }
    }

    if (ckpt.attestations.size() < min_quorum_sigs) {
        return fail("insufficient checkpoint quorum signatures");
    }
    if (ckpt.attestations.size() > CKPT_MAX_SIGS) {
        return fail("too many checkpoint attestations");
    }

    const auto ckpt_hash = ComputeEpochCheckpointHash(ckpt);
    for (size_t i = 0; i < ckpt.attestations.size(); ++i) {
        const auto& att = ckpt.attestations[i];
        if (i > 0 && !(ckpt.attestations[i - 1].signer_ed_pub < att.signer_ed_pub)) {
            return fail("attestations must be strictly sorted ascending by unique signer_ed_pub");
        }
        if (!pq::Ed25519VerifyStrict(ckpt_hash, att.ed_sig, att.signer_ed_pub)) {
            return fail("invalid Ed25519 checkpoint attestation signature");
        }
    }
    return true;
}

} // namespace dins
