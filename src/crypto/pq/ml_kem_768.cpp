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

#include <crypto/pq/ml_kem_768.h>

#include <crypto/pq/sha3_xof.h>
#include <support/cleanse.h>

#include <array>
#include <cstring>

namespace pq {
namespace {

constexpr int K = 3;
constexpr int N = 256;
constexpr int Q = 3329;
constexpr int DU = 10;
constexpr int DV = 4;
constexpr size_t POLY_BYTES = 384; // 256 * 12 / 8
constexpr size_t POLYVEC_BYTES = K * POLY_BYTES; // 1152
constexpr size_t POLYVEC_COMPRESSED_BYTES = K * 320; // 960 (du=10)

using Poly = std::array<int16_t, N>;
using PolyVec = std::array<Poly, K>;

// FIPS 203 Appendix A: zetas[i] = 17^(BitRev7(i)) mod 3329 for i=0..127 (standard domain)
constexpr std::array<int16_t, 128> ZETAS = {
       1, 1729, 2580, 3289, 2642,  630, 1897,  848,
    1062, 1919,  193,  797, 2786, 3260,  569, 1746,
     296, 2447, 1339, 1476, 3046,   56, 2240, 1333,
    1426, 2094,  535, 2882, 2393, 2879, 1974,  821,
     289,  331, 3253, 1756, 1197, 2304, 2277, 2055,
     650, 1977, 2513,  632, 2865,   33, 1320, 1915,
    2319, 1435,  807,  452, 1438, 2868, 1534, 2402,
    2647, 2617, 1481,  648, 2474, 3110, 1227,  910,
      17, 2761,  583, 2649, 1637,  723, 2288, 1100,
    1409, 2662, 3281,  233,  756, 2156, 3015, 3050,
    1703, 1651, 2789, 1789, 1847,  952, 1461, 2687,
     939, 2308, 2437, 2388,  733, 2337,  268,  641,
    1584, 2298, 2037, 3220,  375, 2549, 2090, 1645,
    1063,  319, 2773,  757, 2099,  561, 2466, 2594,
    2804, 1092,  403, 1026, 1143, 2150, 2775,  886,
    1722, 1212, 1874, 1029, 2110, 2935,  885, 2154
};

// gammas[i] = 17^(2*BitRev7(i) + 1) mod 3329 for i=0..127 (BaseCaseMultiply)
constexpr std::array<int16_t, 128> GAMMAS = {
      17, 3312, 2761,  568,  583, 2746, 2649,  680,
    1637, 1692,  723, 2606, 2288, 1041, 1100, 2229,
    1409, 1920, 2662,  667, 3281,   48,  233, 3096,
     756, 2573, 2156, 1173, 3015,  314, 3050,  279,
    1703, 1626, 1651, 1678, 2789,  540, 1789, 1540,
    1847, 1482,  952, 2377, 1461, 1868, 2687,  642,
     939, 2390, 2308, 1021, 2437,  892, 2388,  941,
     733, 2596, 2337,  992,  268, 3061,  641, 2688,
    1584, 1745, 2298, 1031, 2037, 1292, 3220,  109,
     375, 2954, 2549,  780, 2090, 1239, 1645, 1684,
    1063, 2266,  319, 3010, 2773,  556,  757, 2572,
    2099, 1230,  561, 2768, 2466,  863, 2594,  735,
    2804,  525, 1092, 2237,  403, 2926, 1026, 2303,
    1143, 2186, 2150, 1179, 2775,  554,  886, 2443,
    1722, 1607, 1212, 2117, 1874, 1455, 1029, 2300,
    2110, 1219, 2935,  394,  885, 2444, 2154, 1175
};

// Constant-time reduction to [0, Q-1] for signed int32_t in [-2^28, 2^28]
inline int16_t ModQ(int32_t x) noexcept
{
    // Barrett reduction: floor(2^26 / 3329) = 20159
    int32_t t = static_cast<int32_t>((static_cast<int64_t>(x) * 20159LL) >> 26);
    int32_t r = x - t * Q;
    // Correct into [0, Q-1] in constant time
    r -= Q;
    r += Q & (r >> 31);
    r += Q & (r >> 31);
    r -= Q;
    r += Q & (r >> 31);
    return static_cast<int16_t>(r);
}

// FIPS 203 Algorithm 9: NTT(f)
void Ntt(Poly& f) noexcept
{
    int i = 1;
    for (int len = 128; len >= 2; len >>= 1) {
        for (int start = 0; start < N; start += 2 * len) {
            const int32_t zeta = ZETAS[i++];
            for (int j = start; j < start + len; ++j) {
                const int32_t t = ModQ(zeta * f[j + len]);
                f[j + len] = ModQ(static_cast<int32_t>(f[j]) - t);
                f[j] = ModQ(static_cast<int32_t>(f[j]) + t);
            }
        }
    }
}

// FIPS 203 Algorithm 10: NTT^-1(f)
void InvNtt(Poly& f) noexcept
{
    int i = 127;
    for (int len = 2; len <= 128; len <<= 1) {
        for (int start = 0; start < N; start += 2 * len) {
            const int32_t zeta = ZETAS[i--];
            for (int j = start; j < start + len; ++j) {
                const int32_t t = f[j];
                f[j] = ModQ(t + f[j + len]);
                f[j + len] = ModQ(zeta * (static_cast<int32_t>(f[j + len]) - t));
            }
        }
    }
    // 128^-1 mod 3329 = 3303
    for (int j = 0; j < N; ++j) {
        f[j] = ModQ(static_cast<int32_t>(f[j]) * 3303);
    }
}

// FIPS 203 Algorithm 11 & 12: MultiplyNTTs(f, g)
Poly MultiplyNtts(const Poly& f, const Poly& g) noexcept
{
    Poly h{};
    for (int i = 0; i < 128; ++i) {
        const int32_t a0 = f[2 * i];
        const int32_t a1 = f[2 * i + 1];
        const int32_t b0 = g[2 * i];
        const int32_t b1 = g[2 * i + 1];
        const int32_t gamma = GAMMAS[i];
        h[2 * i] = ModQ(a0 * b0 + ModQ(a1 * b1) * gamma);
        h[2 * i + 1] = ModQ(a0 * b1 + a1 * b0);
    }
    return h;
}

Poly PolyAdd(const Poly& a, const Poly& b) noexcept
{
    Poly c{};
    for (int i = 0; i < N; ++i) c[i] = ModQ(static_cast<int32_t>(a[i]) + b[i]);
    return c;
}

Poly PolySub(const Poly& a, const Poly& b) noexcept
{
    Poly c{};
    for (int i = 0; i < N; ++i) c[i] = ModQ(static_cast<int32_t>(a[i]) - b[i]);
    return c;
}

// FIPS 203 Algorithm 7: SampleNTT(rho || j || i)
Poly SampleNtt(std::span<const unsigned char, 32> rho, unsigned char j_idx, unsigned char i_idx) noexcept
{
    SHAKE128 xof;
    unsigned char hdr[34];
    std::memcpy(hdr, rho.data(), 32);
    hdr[32] = j_idx;
    hdr[33] = i_idx;
    xof.Absorb(hdr);

    Poly a{};
    int count = 0;
    unsigned char buf[3];
    while (count < N) {
        xof.Squeeze(buf);
        const uint16_t d1 = static_cast<uint16_t>(buf[0]) | (static_cast<uint16_t>(buf[1] & 0x0F) << 8);
        const uint16_t d2 = static_cast<uint16_t>(buf[1] >> 4) | (static_cast<uint16_t>(buf[2]) << 4);
        if (d1 < Q) {
            a[count++] = static_cast<int16_t>(d1);
        }
        if (d2 < Q && count < N) {
            a[count++] = static_cast<int16_t>(d2);
        }
    }
    return a;
}

// FIPS 203 Algorithm 8: SamplePolyCBD_eta(B) for eta = 2 (ML-KEM-768 uses eta1=2, eta2=2)
Poly SamplePolyCbd2(std::span<const unsigned char, 32> sigma, unsigned char nonce) noexcept
{
    unsigned char seed[33];
    std::memcpy(seed, sigma.data(), 32);
    seed[32] = nonce;
    std::array<unsigned char, 128> B{}; // 64 * eta = 128
    Shake256(seed, B);

    Poly f{};
    for (int i = 0; i < N; ++i) {
        const int bit_base = 4 * i;
        auto get_bit = [&](int bit) -> int32_t {
            return (B[bit >> 3] >> (bit & 7)) & 1;
        };
        const int32_t x = get_bit(bit_base) + get_bit(bit_base + 1);
        const int32_t y = get_bit(bit_base + 2) + get_bit(bit_base + 3);
        f[i] = ModQ(x - y);
    }
    memory_cleanse(seed, sizeof(seed));
    memory_cleanse(B.data(), B.size());
    return f;
}

// FIPS 203 Section 4.2.1: Compress_d(x) = round((2^d / q) * x) mod 2^d
inline uint16_t Compress(int16_t x, int d) noexcept
{
    const uint64_t num = (static_cast<uint64_t>(static_cast<uint16_t>(x)) << d) + (Q / 2);
    // Exact division by Q = 3329 via 64-bit Barrett-like constant or integer div:
    // For constant-time execution (no variable-latency hardware div):
    // ceil(2^36 / 3329) = 20642679 -> accurate for num < 2^23 (max num here is 3329*1024+1664 = 3.41e6 < 2^22).
    const uint64_t quot = (num * 20642679ULL) >> 36;
    return static_cast<uint16_t>(quot & ((1ULL << d) - 1));
}

// FIPS 203 Section 4.2.1: Decompress_d(y) = round((q / 2^d) * y)
inline int16_t Decompress(uint16_t y, int d) noexcept
{
    return static_cast<int16_t>((static_cast<uint32_t>(y) * Q + (1U << (d - 1))) >> d);
}

// ByteEncode_12 / ByteDecode_12
void ByteEncode12(const Poly& f, unsigned char out[384]) noexcept
{
    for (int i = 0; i < 128; ++i) {
        const uint16_t a = static_cast<uint16_t>(ModQ(f[2 * i]));
        const uint16_t b = static_cast<uint16_t>(ModQ(f[2 * i + 1]));
        out[3 * i + 0] = static_cast<unsigned char>(a & 0xFF);
        out[3 * i + 1] = static_cast<unsigned char>((a >> 8) | ((b & 0x0F) << 4));
        out[3 * i + 2] = static_cast<unsigned char>(b >> 4);
    }
}

bool ByteDecode12(const unsigned char in[384], Poly& f, bool check_mod_q) noexcept
{
    bool ok = true;
    for (int i = 0; i < 128; ++i) {
        const uint16_t a = static_cast<uint16_t>(in[3 * i + 0]) | (static_cast<uint16_t>(in[3 * i + 1] & 0x0F) << 8);
        const uint16_t b = static_cast<uint16_t>(in[3 * i + 1] >> 4) | (static_cast<uint16_t>(in[3 * i + 2]) << 4);
        if (check_mod_q && (a >= Q || b >= Q)) ok = false;
        f[2 * i] = static_cast<int16_t>(a);
        f[2 * i + 1] = static_cast<int16_t>(b);
    }
    return ok;
}

// Compress & ByteEncode_10 (320 bytes per poly)
void PolyCompress10(const Poly& f, unsigned char out[320]) noexcept
{
    for (int i = 0; i < 64; ++i) {
        const uint16_t t0 = Compress(f[4 * i + 0], DU);
        const uint16_t t1 = Compress(f[4 * i + 1], DU);
        const uint16_t t2 = Compress(f[4 * i + 2], DU);
        const uint16_t t3 = Compress(f[4 * i + 3], DU);
        out[5 * i + 0] = static_cast<unsigned char>(t0 & 0xFF);
        out[5 * i + 1] = static_cast<unsigned char>((t0 >> 8) | ((t1 & 0x3F) << 2));
        out[5 * i + 2] = static_cast<unsigned char>((t1 >> 6) | ((t2 & 0x0F) << 4));
        out[5 * i + 3] = static_cast<unsigned char>((t2 >> 4) | ((t3 & 0x03) << 6));
        out[5 * i + 4] = static_cast<unsigned char>(t3 >> 2);
    }
}

void PolyDecompress10(const unsigned char in[320], Poly& f) noexcept
{
    for (int i = 0; i < 64; ++i) {
        const uint16_t t0 = (static_cast<uint16_t>(in[5 * i + 0]) | (static_cast<uint16_t>(in[5 * i + 1]) << 8)) & 0x3FF;
        const uint16_t t1 = ((static_cast<uint16_t>(in[5 * i + 1]) >> 2) | (static_cast<uint16_t>(in[5 * i + 2]) << 6)) & 0x3FF;
        const uint16_t t2 = ((static_cast<uint16_t>(in[5 * i + 2]) >> 4) | (static_cast<uint16_t>(in[5 * i + 3]) << 4)) & 0x3FF;
        const uint16_t t3 = ((static_cast<uint16_t>(in[5 * i + 3]) >> 6) | (static_cast<uint16_t>(in[5 * i + 4]) << 2)) & 0x3FF;
        f[4 * i + 0] = Decompress(t0, DU);
        f[4 * i + 1] = Decompress(t1, DU);
        f[4 * i + 2] = Decompress(t2, DU);
        f[4 * i + 3] = Decompress(t3, DU);
    }
}

// Compress & ByteEncode_4 (128 bytes per poly)
void PolyCompress4(const Poly& f, unsigned char out[128]) noexcept
{
    for (int i = 0; i < 128; ++i) {
        const uint16_t a = Compress(f[2 * i + 0], DV);
        const uint16_t b = Compress(f[2 * i + 1], DV);
        out[i] = static_cast<unsigned char>((a & 0x0F) | ((b & 0x0F) << 4));
    }
}

void PolyDecompress4(const unsigned char in[128], Poly& f) noexcept
{
    for (int i = 0; i < 128; ++i) {
        f[2 * i + 0] = Decompress(in[i] & 0x0F, DV);
        f[2 * i + 1] = Decompress((in[i] >> 4) & 0x0F, DV);
    }
}

// FIPS 203 Algorithm 13: K-PKE.KeyGen(d)
void KPkeKeyGen(std::span<const unsigned char, 32> d,
                unsigned char ek_pke[MLKEM768_EK_SIZE],
                unsigned char dk_pke[POLYVEC_BYTES]) noexcept
{
    // (rho, sigma) = G(d || k) where k = 3
    unsigned char g_in[33];
    std::memcpy(g_in, d.data(), 32);
    g_in[32] = static_cast<unsigned char>(K);
    std::array<unsigned char, 64> g_out{};
    Sha3_512(g_in, g_out);

    std::span<const unsigned char, 32> rho(g_out.data(), 32);
    std::span<const unsigned char, 32> sigma(g_out.data() + 32, 32);

    std::array<PolyVec, K> A{};
    for (int i = 0; i < K; ++i) {
        for (int j = 0; j < K; ++j) {
            A[i][j] = SampleNtt(rho, static_cast<unsigned char>(j), static_cast<unsigned char>(i));
        }
    }

    PolyVec s{}, e{};
    unsigned char nonce = 0;
    for (int i = 0; i < K; ++i) s[i] = SamplePolyCbd2(sigma, nonce++);
    for (int i = 0; i < K; ++i) e[i] = SamplePolyCbd2(sigma, nonce++);

    for (int i = 0; i < K; ++i) {
        Ntt(s[i]);
        Ntt(e[i]);
    }

    // t_hat = A * s_hat + e_hat
    PolyVec t_hat{};
    for (int i = 0; i < K; ++i) {
        Poly acc{};
        for (int j = 0; j < K; ++j) {
            acc = PolyAdd(acc, MultiplyNtts(A[i][j], s[j]));
        }
        t_hat[i] = PolyAdd(acc, e[i]);
    }

    for (int i = 0; i < K; ++i) {
        ByteEncode12(t_hat[i], ek_pke + i * POLY_BYTES);
        ByteEncode12(s[i], dk_pke + i * POLY_BYTES);
    }
    std::memcpy(ek_pke + POLYVEC_BYTES, rho.data(), 32);

    memory_cleanse(g_in, sizeof(g_in));
    memory_cleanse(g_out.data(), g_out.size());
    memory_cleanse(s.data(), sizeof(s));
    memory_cleanse(e.data(), sizeof(e));
}

// FIPS 203 Algorithm 14: K-PKE.Encrypt(ek_pke, m, r)
void KPkeEncrypt(const unsigned char ek_pke[MLKEM768_EK_SIZE],
                 const unsigned char m[32],
                 std::span<const unsigned char, 32> r,
                 unsigned char ct[MLKEM768_CT_SIZE]) noexcept
{
    PolyVec t_hat{};
    for (int i = 0; i < K; ++i) {
        ByteDecode12(ek_pke + i * POLY_BYTES, t_hat[i], false);
    }
    std::span<const unsigned char, 32> rho(ek_pke + POLYVEC_BYTES, 32);

    std::array<PolyVec, K> A_T{};
    for (int i = 0; i < K; ++i) {
        for (int j = 0; j < K; ++j) {
            // A^T[i][j] = A[j][i] = SampleNTT(rho, i, j)
            A_T[i][j] = SampleNtt(rho, static_cast<unsigned char>(i), static_cast<unsigned char>(j));
        }
    }

    PolyVec y{}, e1{};
    unsigned char nonce = 0;
    for (int i = 0; i < K; ++i) y[i] = SamplePolyCbd2(r, nonce++);
    for (int i = 0; i < K; ++i) e1[i] = SamplePolyCbd2(r, nonce++);
    Poly e2 = SamplePolyCbd2(r, nonce++);

    for (int i = 0; i < K; ++i) Ntt(y[i]);

    // u = InvNTT(A^T * y_hat) + e1
    for (int i = 0; i < K; ++i) {
        Poly acc{};
        for (int j = 0; j < K; ++j) {
            acc = PolyAdd(acc, MultiplyNtts(A_T[i][j], y[j]));
        }
        InvNtt(acc);
        Poly u_i = PolyAdd(acc, e1[i]);
        PolyCompress10(u_i, ct + i * 320);
    }

    // mu = Decompress_1(ByteDecode_1(m))
    Poly mu{};
    for (int i = 0; i < N; ++i) {
        const uint16_t bit = (m[i >> 3] >> (i & 7)) & 1;
        mu[i] = Decompress(bit, 1);
    }

    // v = InvNTT(t_hat^T * y_hat) + e2 + mu
    Poly v{};
    for (int i = 0; i < K; ++i) {
        v = PolyAdd(v, MultiplyNtts(t_hat[i], y[i]));
    }
    InvNtt(v);
    v = PolyAdd(PolyAdd(v, e2), mu);
    PolyCompress4(v, ct + POLYVEC_COMPRESSED_BYTES);

    memory_cleanse(y.data(), sizeof(y));
    memory_cleanse(e1.data(), sizeof(e1));
    memory_cleanse(e2.data(), sizeof(e2));
    memory_cleanse(mu.data(), sizeof(mu));
}

// FIPS 203 Algorithm 15: K-PKE.Decrypt(dk_pke, ct)
void KPkeDecrypt(const unsigned char dk_pke[POLYVEC_BYTES],
                 const unsigned char ct[MLKEM768_CT_SIZE],
                 unsigned char m_out[32]) noexcept
{
    PolyVec u{}, s_hat{};
    for (int i = 0; i < K; ++i) {
        PolyDecompress10(ct + i * 320, u[i]);
        Ntt(u[i]);
        ByteDecode12(dk_pke + i * POLY_BYTES, s_hat[i], false);
    }
    Poly v{};
    PolyDecompress4(ct + POLYVEC_COMPRESSED_BYTES, v);

    Poly s_dot_u{};
    for (int i = 0; i < K; ++i) {
        s_dot_u = PolyAdd(s_dot_u, MultiplyNtts(s_hat[i], u[i]));
    }
    InvNtt(s_dot_u);
    Poly w = PolySub(v, s_dot_u);

    std::memset(m_out, 0, 32);
    for (int i = 0; i < N; ++i) {
        const uint16_t bit = Compress(w[i], 1);
        m_out[i >> 3] |= static_cast<unsigned char>(bit << (i & 7));
    }

    memory_cleanse(s_hat.data(), sizeof(s_hat));
    memory_cleanse(w.data(), sizeof(w));
}

} // namespace

bool MLKem768ValidateEK(std::span<const unsigned char, MLKEM768_EK_SIZE> ek) noexcept
{
    Poly tmp{};
    for (int i = 0; i < K; ++i) {
        if (!ByteDecode12(ek.data() + i * POLY_BYTES, tmp, true)) {
            return false;
        }
    }
    return true;
}

void MLKem768KeyGen(std::span<const unsigned char, MLKEM768_SEED_SIZE> seed,
                    std::span<unsigned char, MLKEM768_EK_SIZE> ek,
                    std::span<unsigned char, MLKEM768_DK_SIZE> dk) noexcept
{
    std::span<const unsigned char, 32> d(seed.data(), 32);
    std::span<const unsigned char, 32> z(seed.data() + 32, 32);

    KPkeKeyGen(d, ek.data(), dk.data());
    // dk = dk_pke (1152) || ek (1184) || H(ek) (32) || z (32) = 2400 bytes
    std::memcpy(dk.data() + POLYVEC_BYTES, ek.data(), MLKEM768_EK_SIZE);
    std::array<unsigned char, 32> h_ek{};
    Sha3_256(ek, h_ek);
    std::memcpy(dk.data() + POLYVEC_BYTES + MLKEM768_EK_SIZE, h_ek.data(), 32);
    std::memcpy(dk.data() + POLYVEC_BYTES + MLKEM768_EK_SIZE + 32, z.data(), 32);
}

bool MLKem768Encaps(std::span<const unsigned char, MLKEM768_EK_SIZE> ek,
                    std::span<const unsigned char, MLKEM768_MSG_SIZE> m,
                    std::span<unsigned char, MLKEM768_CT_SIZE> ct,
                    std::span<unsigned char, MLKEM768_SS_SIZE> ss) noexcept
{
    if (!MLKem768ValidateEK(ek)) return false;

    std::array<unsigned char, 32> h_ek{};
    Sha3_256(ek, h_ek);

    // (K, r) = G(m || H(ek))
    unsigned char g_in[64];
    std::memcpy(g_in, m.data(), 32);
    std::memcpy(g_in + 32, h_ek.data(), 32);
    std::array<unsigned char, 64> g_out{};
    Sha3_512(g_in, g_out);

    std::memcpy(ss.data(), g_out.data(), 32);
    KPkeEncrypt(ek.data(), m.data(), std::span<const unsigned char, 32>(g_out.data() + 32, 32), ct.data());

    memory_cleanse(g_in, sizeof(g_in));
    memory_cleanse(g_out.data(), g_out.size());
    return true;
}

bool MLKem768Decaps(std::span<const unsigned char, MLKEM768_CT_SIZE> ct,
                    std::span<const unsigned char, MLKEM768_DK_SIZE> dk,
                    std::span<unsigned char, MLKEM768_SS_SIZE> ss) noexcept
{
    const unsigned char* dk_pke = dk.data();
    const unsigned char* ek_pke = dk.data() + POLYVEC_BYTES;
    const unsigned char* h_stored = dk.data() + POLYVEC_BYTES + MLKEM768_EK_SIZE;
    const unsigned char* z = dk.data() + POLYVEC_BYTES + MLKEM768_EK_SIZE + 32;

    // FIPS 203 Section 7.3 decapsulation key hash check
    std::array<unsigned char, 32> h_check{};
    Sha3_256(std::span<const unsigned char, MLKEM768_EK_SIZE>(ek_pke, MLKEM768_EK_SIZE), h_check);
    unsigned char h_diff = 0;
    for (size_t i = 0; i < 32; ++i) h_diff |= static_cast<unsigned char>(h_check[i] ^ h_stored[i]);
    if (h_diff != 0) return false;

    unsigned char m_prime[32];
    KPkeDecrypt(dk_pke, ct.data(), m_prime);

    // (K', r') = G(m' || h)
    unsigned char g_in[64];
    std::memcpy(g_in, m_prime, 32);
    std::memcpy(g_in + 32, h_stored, 32);
    std::array<unsigned char, 64> g_out{};
    Sha3_512(g_in, g_out);

    // K_bar = J(z || ct) = SHAKE256(z || ct, 32)
    std::array<unsigned char, 32> k_bar{};
    {
        SHAKE256 j;
        j.Absorb(std::span<const unsigned char>(z, 32));
        j.Absorb(ct);
        j.Squeeze(k_bar);
    }

    // Re-encrypt and compare in constant time
    std::array<unsigned char, MLKEM768_CT_SIZE> ct_prime{};
    KPkeEncrypt(ek_pke, m_prime, std::span<const unsigned char, 32>(g_out.data() + 32, 32), ct_prime.data());

    unsigned char diff = 0;
    for (size_t i = 0; i < MLKEM768_CT_SIZE; ++i) {
        diff |= static_cast<unsigned char>(ct[i] ^ ct_prime[i]);
    }
    // mask = 0xFF if diff != 0 (use k_bar), 0x00 if diff == 0 (use K')
    const unsigned char mask = static_cast<unsigned char>(-static_cast<int8_t>((diff | static_cast<unsigned char>(-static_cast<int8_t>(diff))) >> 7));
    for (size_t i = 0; i < 32; ++i) {
        ss[i] = static_cast<unsigned char>((g_out[i] & ~mask) | (k_bar[i] & mask));
    }

    memory_cleanse(m_prime, sizeof(m_prime));
    memory_cleanse(g_in, sizeof(g_in));
    memory_cleanse(g_out.data(), g_out.size());
    memory_cleanse(k_bar.data(), k_bar.size());
    memory_cleanse(ct_prime.data(), ct_prime.size());
    return true;
}

} // namespace pq
