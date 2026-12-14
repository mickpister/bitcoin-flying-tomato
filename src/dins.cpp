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

} // namespace dins
