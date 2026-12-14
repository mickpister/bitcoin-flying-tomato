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

#include <crypto/pq/curve25519.h>

#include <crypto/common.h>
#include <crypto/sha512.h>
#include <support/cleanse.h>

#include <array>
#include <cstring>

namespace pq {
namespace {

// Field element mod p = 2^255 - 19 in 16 signed 16-bit-base limbs (TweetNaCl / Ref10 style).
// Using int64_t limbs (16 limbs, each base 2^16) is rock-solid, overflow-proof,
// constant-time, and has zero 128-bit portability issues.
using Fe = std::array<int64_t, 16>;

constexpr Fe FE_ZERO = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
constexpr Fe FE_ONE  = {1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
constexpr Fe FE_121665 = {0xdb41, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};

// d = -121665 / 121666 mod (2^255 - 19)
constexpr Fe FE_D = {
    0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070,
    0xe898, 0x7779, 0x4079, 0x8cc7, 0xfe73, 0x2b6f, 0x6cee, 0x5203
};
// 2 * d mod p
constexpr Fe FE_D2 = {
    0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0,
    0xd130, 0xeef3, 0x80f2, 0x198e, 0xfce7, 0x56df, 0xd9dc, 0x2406
};
// sqrt(-1) = 2^((p-1)/4) mod p
constexpr Fe FE_I = {
    0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43,
    0xd7a7, 0x3dfb, 0x0099, 0x2b4d, 0xdf0b, 0x4fc1, 0x2480, 0x2b83
};
// Basepoint B = (Bx, By)
constexpr Fe FE_BX = {
    0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c,
    0xdc5c, 0xfdd6, 0xe231, 0xc0a4, 0x53fe, 0xcd6e, 0x36d3, 0x2169
};
constexpr Fe FE_BY = {
    0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
    0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666
};

inline void FeCarry(Fe& o) noexcept
{
    for (int i = 0; i < 16; ++i) {
        o[i] += (int64_t{1} << 16);
        const int64_t c = o[i] >> 16;
        if (i < 15) {
            o[i + 1] += c - 1;
        } else {
            o[0] += (c - 1) * 38;
        }
        o[i] -= c << 16;
    }
}

inline void FeCSwap(Fe& p, Fe& q, int64_t b) noexcept
{
    const int64_t mask = ~(b - 1);
    for (int i = 0; i < 16; ++i) {
        const int64_t t = mask & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

inline Fe FeAdd(const Fe& a, const Fe& b) noexcept
{
    Fe o{};
    for (int i = 0; i < 16; ++i) o[i] = a[i] + b[i];
    return o;
}

inline Fe FeSub(const Fe& a, const Fe& b) noexcept
{
    Fe o{};
    for (int i = 0; i < 16; ++i) o[i] = a[i] - b[i];
    return o;
}

inline Fe FeMul(const Fe& a, const Fe& b) noexcept
{
    int64_t t[31]{};
    for (int i = 0; i < 16; ++i) {
        for (int j = 0; j < 16; ++j) {
            t[i + j] += a[i] * b[j];
        }
    }
    for (int i = 0; i < 15; ++i) {
        t[i] += 38 * t[i + 16];
    }
    Fe o{};
    for (int i = 0; i < 16; ++i) o[i] = t[i];
    FeCarry(o);
    FeCarry(o);
    return o;
}

inline Fe FeSq(const Fe& a) noexcept { return FeMul(a, a); }

inline Fe FeFromBytes(const unsigned char s[32]) noexcept
{
    Fe o{};
    for (int i = 0; i < 16; ++i) {
        o[i] = static_cast<int64_t>(s[2 * i]) | (static_cast<int64_t>(s[2 * i + 1]) << 8);
    }
    o[15] &= 0x7fff;
    return o;
}

inline void FeToBytes(unsigned char o[32], const Fe& n) noexcept
{
    Fe t = n;
    FeCarry(t);
    FeCarry(t);
    FeCarry(t);
    Fe m{};
    for (int j = 0; j < 2; ++j) {
        m[0] = t[0] - 0xffed;
        for (int i = 1; i < 15; ++i) {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        const int64_t b = (m[15] >> 16) & 1;
        m[14] &= 0xffff;
        FeCSwap(t, m, 1 - b);
    }
    for (int i = 0; i < 16; ++i) {
        o[2 * i] = static_cast<unsigned char>(t[i] & 0xff);
        o[2 * i + 1] = static_cast<unsigned char>((t[i] >> 8) & 0xff);
    }
}

// a^(p-2) mod p (Fermat inversion)
Fe FeInv(const Fe& i) noexcept
{
    Fe c = i;
    for (int a = 253; a >= 0; --a) {
        c = FeSq(c);
        if (a != 2 && a != 4) {
            c = FeMul(c, i);
        }
    }
    return c;
}

// a^((p-5)/8) mod p
Fe FePow2523(const Fe& i) noexcept
{
    Fe c = i;
    for (int a = 250; a >= 0; --a) {
        c = FeSq(c);
        if (a != 1) {
            c = FeMul(c, i);
        }
    }
    return c;
}

inline bool FeIsZero(const Fe& a) noexcept
{
    unsigned char b[32];
    FeToBytes(b, a);
    unsigned char acc = 0;
    for (unsigned char c : b) acc |= c;
    return acc == 0;
}

inline bool FeNeq(const Fe& a, const Fe& b) noexcept
{
    unsigned char xa[32], xb[32];
    FeToBytes(xa, a);
    FeToBytes(xb, b);
    unsigned char diff = 0;
    for (int i = 0; i < 32; ++i) diff |= static_cast<unsigned char>(xa[i] ^ xb[i]);
    return diff != 0;
}

inline int FeParity(const Fe& a) noexcept
{
    unsigned char b[32];
    FeToBytes(b, a);
    return b[0] & 1;
}

// Check canonical y < 2^255 - 19 (ignoring sign bit at bit 255)
bool IsCanonicalY(const unsigned char s[32]) noexcept
{
    // p = 2^255 - 19 = ff..ff ed (LE: s[0]=0xed, s[1..30]=0xff, s[31]&0x7f=0x7f)
    static constexpr unsigned char P[32] = {
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f
    };
    unsigned char y[32];
    std::memcpy(y, s, 32);
    y[31] &= 0x7f;
    for (int i = 31; i >= 0; --i) {
        if (y[i] < P[i]) return true;
        if (y[i] > P[i]) return false;
    }
    return false; // y == p is non-canonical
}

// RFC 7748 Montgomery ladder
void X25519ScalarMult(unsigned char out[32], const unsigned char scalar[32], const unsigned char u_bytes[32]) noexcept
{
    unsigned char z[32];
    std::memcpy(z, scalar, 32);
    z[0] &= 248;
    z[31] = static_cast<unsigned char>((z[31] & 127) | 64);

    Fe x = FeFromBytes(u_bytes);
    Fe a = FE_ONE;
    Fe b = x;
    Fe c = FE_ZERO;
    Fe d = FE_ONE;

    for (int i = 254; i >= 0; --i) {
        const int64_t r = (z[i >> 3] >> (i & 7)) & 1;
        FeCSwap(a, b, r);
        FeCSwap(c, d, r);
        const Fe e = FeAdd(a, c);
        a = FeSub(a, c);
        c = FeAdd(b, d);
        b = FeSub(b, d);
        d = FeSq(e);
        const Fe f = FeSq(a);
        a = FeMul(c, a);
        c = FeMul(b, e);
        const Fe e2 = FeAdd(a, c);
        a = FeSub(a, c);
        b = FeSq(a);
        c = FeSub(d, f);
        a = FeMul(c, FE_121665);
        a = FeAdd(a, d);
        c = FeMul(c, a);
        a = FeMul(d, f);
        d = FeMul(b, x);
        b = FeSq(e2);
        FeCSwap(a, b, r);
        FeCSwap(c, d, r);
    }

    c = FeInv(c);
    a = FeMul(a, c);
    FeToBytes(out, a);

    memory_cleanse(z, sizeof(z));
}

// Extended twisted Edwards point (X:Y:Z:T), x=X/Z, y=Y/Z, xy=T/Z
struct GePoint {
    Fe X;
    Fe Y;
    Fe Z;
    Fe T;
};

GePoint GeIdentity() noexcept
{
    return {FE_ZERO, FE_ONE, FE_ONE, FE_ZERO};
}

GePoint GeBasepoint() noexcept
{
    return {FE_BX, FE_BY, FE_ONE, FeMul(FE_BX, FE_BY)};
}

void GeCSwap(GePoint& p, GePoint& q, int64_t b) noexcept
{
    FeCSwap(p.X, q.X, b);
    FeCSwap(p.Y, q.Y, b);
    FeCSwap(p.Z, q.Z, b);
    FeCSwap(p.T, q.T, b);
}

// Complete unified extended point addition (Hisil-Wong-Carter-Dawson 2008)
GePoint GeAdd(const GePoint& p, const GePoint& q) noexcept
{
    const Fe a = FeMul(FeSub(p.Y, p.X), FeSub(q.Y, q.X));
    const Fe b = FeMul(FeAdd(p.Y, p.X), FeAdd(q.Y, q.X));
    const Fe c = FeMul(FeMul(p.T, q.T), FE_D2);
    const Fe d = FeMul(FeAdd(p.Z, p.Z), q.Z);
    const Fe e = FeSub(b, a);
    const Fe f = FeSub(d, c);
    const Fe g = FeAdd(d, c);
    const Fe h = FeAdd(b, a);
    return {FeMul(e, f), FeMul(g, h), FeMul(f, g), FeMul(e, h)};
}

GePoint GeScalarMult(const GePoint& q, const unsigned char s[32]) noexcept
{
    GePoint p = GeIdentity();
    GePoint cur = q;
    for (int i = 255; i >= 0; --i) {
        const int64_t bit = (s[i >> 3] >> (i & 7)) & 1;
        GeCSwap(p, cur, bit);
        cur = GeAdd(cur, p);
        p = GeAdd(p, p);
        GeCSwap(p, cur, bit);
    }
    return p;
}

void GePack(unsigned char out[32], const GePoint& p) noexcept
{
    const Fe zi = FeInv(p.Z);
    const Fe tx = FeMul(p.X, zi);
    const Fe ty = FeMul(p.Y, zi);
    FeToBytes(out, ty);
    out[31] ^= static_cast<unsigned char>(FeParity(tx) << 7);
}

// Strict RFC 8032 point decompression: canonical y < p, rejects -0 encoding (x==0 && sign==1)
bool GeUnpackStrict(GePoint& r, const unsigned char s[32]) noexcept
{
    if (!IsCanonicalY(s)) return false;
    const int sign = (s[31] >> 7) & 1;
    const Fe y = FeFromBytes(s);
    const Fe y2 = FeSq(y);
    const Fe num = FeSub(y2, FE_ONE);              // u = y^2 - 1
    const Fe den = FeAdd(FeMul(y2, FE_D), FE_ONE); // v = d*y^2 + 1
    const Fe v2 = FeSq(den);
    const Fe v4 = FeSq(v2);
    const Fe den_inv = FeInv(den);
    const Fe u_div_v = FeMul(num, den_inv);
    // x = (u * v^3) * (u * v^7)^((p-5)/8)
    const Fe uv3 = FeMul(num, FeMul(v2, den));
    const Fe uv7 = FeMul(uv3, v4);
    Fe x = FeMul(uv3, FePow2523(uv7));

    const Fe chk = FeMul(FeSq(x), den);
    if (FeNeq(chk, num)) {
        x = FeMul(x, FE_I);
        if (FeNeq(FeMul(FeSq(x), den), num)) {
            return false;
        }
    }
    // Check x^2 == u/v as well
    (void)u_div_v;
    if (FeIsZero(x)) {
        if (sign == 1) return false; // RFC 8032 strict: reject non-canonical negative zero
    } else if (FeParity(x) != sign) {
        x = FeSub(FE_ZERO, x);
    }
    r = {x, y, FE_ONE, FeMul(x, y)};
    return true;
}

// Check if point is the identity (X == 0 && Y == Z)
bool GeIsIdentity(const GePoint& p) noexcept
{
    return FeIsZero(p.X) && !FeNeq(p.Y, p.Z);
}

// Check if point has small order (8 * P == Identity)
bool GeIsSmallOrder(const GePoint& p) noexcept
{
    const GePoint p2 = GeAdd(p, p);
    const GePoint p4 = GeAdd(p2, p2);
    const GePoint p8 = GeAdd(p4, p4);
    return GeIsIdentity(p8);
}

// Group order L = 2^252 + 27742317777372353535851937790883648493 (LE bytes)
constexpr unsigned char ED_L[32] = {
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
    0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10
};

bool ScalarIsCanonical(const unsigned char s[32]) noexcept
{
    for (int i = 31; i >= 0; --i) {
        if (s[i] < ED_L[i]) return true;
        if (s[i] > ED_L[i]) return false;
    }
    return false;
}

// Check if point is torsion-free (L * P == Identity)
bool GeIsTorsionFree(const GePoint& p) noexcept
{
    return GeIsIdentity(GeScalarMult(p, ED_L));
}

// Reduce 64-byte LE integer mod L (TweetNaCl Barrett/schoolbook mod L)
void ModL(unsigned char r[32], int64_t x[64]) noexcept
{
    for (int i = 63; i >= 32; --i) {
        int64_t carry = 0;
        for (int j = i - 32; j < i - 12; ++j) {
            x[j] += carry - 16 * x[i] * static_cast<int64_t>(ED_L[j - (i - 32)]);
            carry = (x[j] + 128) >> 8;
            x[j] -= carry << 8;
        }
        x[i - 12] += carry;
        x[i] = 0;
    }
    int64_t carry = 0;
    for (int j = 0; j < 32; ++j) {
        x[j] += carry - (x[31] >> 4) * static_cast<int64_t>(ED_L[j]);
        carry = x[j] >> 8;
        x[j] &= 255;
    }
    for (int j = 0; j < 32; ++j) {
        x[j] -= carry * static_cast<int64_t>(ED_L[j]);
    }
    for (int i = 0; i < 32; ++i) {
        x[i + 1] += x[i] >> 8;
        r[i] = static_cast<unsigned char>(x[i] & 255);
    }
}

void Reduce64ModL(unsigned char out[32], const unsigned char in[64]) noexcept
{
    int64_t x[64];
    for (int i = 0; i < 64; ++i) x[i] = in[i];
    ModL(out, x);
    memory_cleanse(x, sizeof(x));
}

} // namespace

void X25519PublicKey(std::span<const unsigned char, 32> sk,
                     std::span<unsigned char, 32> pk) noexcept
{
    static constexpr unsigned char BASE[32] = {9};
    X25519ScalarMult(pk.data(), sk.data(), BASE);
}

bool X25519SharedSecret(std::span<const unsigned char, 32> sk,
                        std::span<const unsigned char, 32> peer_pk,
                        std::span<unsigned char, 32> shared) noexcept
{
    X25519ScalarMult(shared.data(), sk.data(), peer_pk.data());
    unsigned char acc = 0;
    for (unsigned char b : shared) acc |= b;
    if (acc == 0) {
        memory_cleanse(shared.data(), shared.size());
        return false;
    }
    return true;
}

void Ed25519PublicKey(std::span<const unsigned char, 32> seed,
                      std::span<unsigned char, 32> pk) noexcept
{
    unsigned char h[64];
    CSHA512().Write(seed.data(), 32).Finalize(h);
    h[0] &= 248;
    h[31] = static_cast<unsigned char>((h[31] & 127) | 64);

    const GePoint A = GeScalarMult(GeBasepoint(), h);
    GePack(pk.data(), A);
    memory_cleanse(h, sizeof(h));
}

bool Ed25519IsValidPublicKey(std::span<const unsigned char, 32> pk) noexcept
{
    GePoint A;
    if (!GeUnpackStrict(A, pk.data())) return false;
    if (GeIsSmallOrder(A)) return false;
    return GeIsTorsionFree(A);
}

void Ed25519Sign(std::span<const unsigned char> msg,
                 std::span<const unsigned char, 32> seed,
                 std::span<unsigned char, 64> sig) noexcept
{
    unsigned char az[64];
    CSHA512().Write(seed.data(), 32).Finalize(az);
    az[0] &= 248;
    az[31] = static_cast<unsigned char>((az[31] & 127) | 64);

    unsigned char pk[32];
    GePack(pk, GeScalarMult(GeBasepoint(), az));

    // r = SHA-512(az[32..63] || msg) mod L
    unsigned char r_hash[64];
    CSHA512().Write(az + 32, 32).Write(msg.data(), msg.size()).Finalize(r_hash);
    unsigned char r[32];
    Reduce64ModL(r, r_hash);

    // R = r * B
    unsigned char R_bytes[32];
    GePack(R_bytes, GeScalarMult(GeBasepoint(), r));
    std::memcpy(sig.data(), R_bytes, 32);

    // k = SHA-512(R || pk || msg) mod L
    unsigned char k_hash[64];
    CSHA512().Write(R_bytes, 32).Write(pk, 32).Write(msg.data(), msg.size()).Finalize(k_hash);
    unsigned char k[32];
    Reduce64ModL(k, k_hash);

    // S = (r + k * a) mod L
    int64_t x[64]{};
    for (int i = 0; i < 32; ++i) x[i] = r[i];
    for (int i = 0; i < 32; ++i) {
        for (int j = 0; j < 32; ++j) {
            x[i + j] += static_cast<int64_t>(k[i]) * static_cast<int64_t>(az[j]);
        }
    }
    ModL(sig.data() + 32, x);

    memory_cleanse(az, sizeof(az));
    memory_cleanse(r_hash, sizeof(r_hash));
    memory_cleanse(r, sizeof(r));
    memory_cleanse(k_hash, sizeof(k_hash));
    memory_cleanse(k, sizeof(k));
    memory_cleanse(x, sizeof(x));
}

bool Ed25519VerifyStrict(std::span<const unsigned char> msg,
                         std::span<const unsigned char, 64> sig,
                         std::span<const unsigned char, 32> pk) noexcept
{
    if (!ScalarIsCanonical(sig.data() + 32)) return false;

    GePoint A;
    if (!GeUnpackStrict(A, pk.data())) return false;
    if (GeIsSmallOrder(A) || !GeIsTorsionFree(A)) return false;

    GePoint R;
    if (!GeUnpackStrict(R, sig.data())) return false;
    if (GeIsSmallOrder(R)) return false;

    unsigned char k_hash[64];
    CSHA512().Write(sig.data(), 32).Write(pk.data(), 32).Write(msg.data(), msg.size()).Finalize(k_hash);
    unsigned char k[32];
    Reduce64ModL(k, k_hash);

    // Strict non-cofactored check (ZIP-215 disabled): [S]B == R + [k]A
    const GePoint SB = GeScalarMult(GeBasepoint(), sig.data() + 32);
    const GePoint R_plus_kA = GeAdd(R, GeScalarMult(A, k));

    unsigned char lhs[32], rhs[32];
    GePack(lhs, SB);
    GePack(rhs, R_plus_kA);

    unsigned char diff = 0;
    for (int i = 0; i < 32; ++i) diff |= static_cast<unsigned char>(lhs[i] ^ rhs[i]);
    return diff == 0;
}

} // namespace pq
