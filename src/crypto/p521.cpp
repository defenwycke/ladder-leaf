// Copyright (c) 2026 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/p521.h>

#include <crypto/sha512.h>

#include <array>
#include <cstdint>
#include <cstring>

namespace p521 {
namespace {

// A 521-bit number in nine 64-bit limbs, least significant first. Field elements are kept fully
// reduced below p = 2^521 - 1.
using Num = std::array<uint64_t, 9>;
using u128 = unsigned __int128;
constexpr uint64_t TOP_MASK{0x1FF}; // the 9 bits of limb 8 below 2^521

constexpr Num P_{~0ULL, ~0ULL, ~0ULL, ~0ULL, ~0ULL, ~0ULL, ~0ULL, ~0ULL, TOP_MASK};
constexpr Num N_{0xBB6FB71E91386409ULL, 0x3BB5C9B8899C47AEULL, 0x7FCC0148F709A5D0ULL, 0x51868783BF2F966BULL,
                 0xFFFFFFFFFFFFFFFAULL, ~0ULL, ~0ULL, ~0ULL, TOP_MASK};
constexpr Num B_{0xEF451FD46B503F00ULL, 0x3573DF883D2C34F1ULL, 0x1652C0BD3BB1BF07ULL, 0x56193951EC7E937BULL,
                 0xB8B489918EF109E1ULL, 0xA2DA725B99B315F3ULL, 0x929A21A0B68540EEULL, 0x953EB9618E1C9A1FULL, 0x051};
constexpr Num GX{0xF97E7E31C2E5BD66ULL, 0x3348B3C1856A429BULL, 0xFE1DC127A2FFA8DEULL, 0xA14B5E77EFE75928ULL,
                 0xF828AF606B4D3DBAULL, 0x9C648139053FB521ULL, 0x9E3ECB662395B442ULL, 0x858E06B70404E9CDULL, 0x0C6};
constexpr Num GY{0x88BE94769FD16650ULL, 0x353C7086A272C240ULL, 0xC550B9013FAD0761ULL, 0x97EE72995EF42640ULL,
                 0x17AFBD17273E662CULL, 0x98F54449579B4468ULL, 0x5C8A5FB42C7D1BD9ULL, 0x39296A789A3BC004ULL, 0x118};

int Cmp(const Num& a, const Num& b)
{
    for (int i = 8; i >= 0; --i) {
        if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
    }
    return 0;
}

//! a - b for a >= b (plain integers).
Num Sub(const Num& a, const Num& b)
{
    Num r;
    uint64_t borrow{0};
    for (int i = 0; i < 9; ++i) {
        const u128 d{u128{a[i]} - b[i] - borrow};
        r[i] = uint64_t(d);
        borrow = uint64_t(d >> 64) ? 1 : 0;
    }
    return r;
}

// Field elements: nine limbs of 58 bits (the top one 57), 2^521 - 1 = p, so a carry out of the
// top wraps to the bottom with weight 1 and 2^522 = 2 (mod p). After Carry() every limb is in
// range and the value is at most p (p itself standing for zero).
struct Fe {
    std::array<uint64_t, 9> v;
};
constexpr uint64_t M58{(uint64_t{1} << 58) - 1}, M57{(uint64_t{1} << 57) - 1};

void Carry(Fe& a)
{
    for (int round = 0; round < 3; ++round) {
        uint64_t c{0};
        for (int i = 0; i < 8; ++i) {
            a.v[i] += c;
            c = a.v[i] >> 58;
            a.v[i] &= M58;
        }
        a.v[8] += c;
        c = a.v[8] >> 57;
        a.v[8] &= M57;
        if (c == 0) break;
        a.v[0] += c;
    }
}

Fe FeFromNum(const Num& n)
{
    Fe r{};
    for (int i = 0; i < 9; ++i) {
        const int bit{58 * i};
        uint64_t x{n[bit / 64] >> (bit % 64)};
        if (bit % 64 > 6 && bit / 64 < 8) x |= n[bit / 64 + 1] << (64 - bit % 64);
        r.v[i] = x & (i == 8 ? M57 : M58);
    }
    return r;
}

//! The canonical value (p reads as 0) as a plain number.
Num FeToNum(Fe a)
{
    Carry(a);
    bool is_p{a.v[8] == M57};
    for (int i = 0; i < 8; ++i) is_p = is_p && a.v[i] == M58;
    Num r{};
    if (is_p) return r;
    for (int i = 0; i < 9; ++i) {
        const int bit{58 * i};
        r[bit / 64] |= a.v[i] << (bit % 64);
        if (bit % 64 > 6 && bit / 64 < 8) r[bit / 64 + 1] |= a.v[i] >> (64 - bit % 64);
    }
    return r;
}

//! After Carry() the value is at most p, so zero is all limbs 0 or all limbs at their maximum (p).
bool IsZero(const Fe& a)
{
    uint64_t zero{0}, full{a.v[8] ^ M57};
    for (int i = 0; i < 8; ++i) {
        zero |= a.v[i];
        full |= a.v[i] ^ M58;
    }
    return (zero | a.v[8]) == 0 || full == 0;
}

Fe Add(const Fe& a, const Fe& b)
{
    Fe r;
    for (int i = 0; i < 9; ++i) r.v[i] = a.v[i] + b.v[i];
    Carry(r);
    return r;
}

//! a - b: add 2p (every limb at its maximum, doubled) so no limb goes negative.
Fe FSub(const Fe& a, const Fe& b)
{
    Fe r;
    for (int i = 0; i < 8; ++i) r.v[i] = a.v[i] + 2 * M58 - b.v[i];
    r.v[8] = a.v[8] + 2 * M57 - b.v[8];
    Carry(r);
    return r;
}

Fe Neg(const Fe& b) { return FSub(Fe{}, b); }

//! Reduce a 17-limb product (limbs of weight 2^(58k)) modulo p = 2^521 - 1.
Fe Reduce(std::array<u128, 17>& c)
{
    // Limb k >= 9 has weight 2^(58k) = 2^(58(k-9)) * 2^522 = 2 * 2^(58(k-9)) (mod p).
    for (int k = 0; k < 8; ++k) c[k] += 2 * c[k + 9];
    Fe r;
    u128 carry{0};
    for (int k = 0; k < 8; ++k) {
        const u128 t{c[k] + carry};
        r.v[k] = uint64_t(t) & M58;
        carry = t >> 58;
    }
    const u128 t{c[8] + carry};
    r.v[8] = uint64_t(t) & M57;
    u128 top{t >> 57}; // weight 2^521 = 1
    for (int k = 0; k < 9 && top; ++k) {
        const u128 s{u128{r.v[k]} + top};
        r.v[k] = uint64_t(s) & (k == 8 ? M57 : M58);
        top = s >> (k == 8 ? 57 : 58);
    }
    if (top) r.v[0] += uint64_t(top);
    Carry(r);
    return r;
}

Fe Mul(const Fe& a, const Fe& b)
{
    std::array<u128, 17> c{};
    for (int i = 0; i < 9; ++i) {
        for (int j = 0; j < 9; ++j) c[i + j] += u128{a.v[i]} * b.v[j];
    }
    return Reduce(c);
}

//! a^2 with 45 limb products instead of 81: each cross product once, doubled.
Fe Sqr(const Fe& a)
{
    std::array<u128, 17> c{};
    for (int i = 0; i < 9; ++i) {
        c[2 * i] += u128{a.v[i]} * a.v[i];
        const uint64_t a2{2 * a.v[i]};
        for (int j = i + 1; j < 9; ++j) c[i + j] += u128{a2} * a.v[j];
    }
    return Reduce(c);
}

Num Small(uint64_t v) { return Num{v, 0, 0, 0, 0, 0, 0, 0, 0}; }
Fe FeSmall(uint64_t v) { return FeFromNum(Small(v)); }

//! a^e for an exponent given as a plain number.
Fe Pow(const Fe& a, const Num& e)
{
    Fe r{FeSmall(1)};
    for (int bit = 520; bit >= 0; --bit) {
        r = Sqr(r);
        if ((e[bit / 64] >> (bit % 64)) & 1) r = Mul(r, a);
    }
    return r;
}

Fe Inv(const Fe& a) { return Pow(a, Sub(P_, Small(2))); }

//! A point in Jacobian coordinates (x = X/Z^2, y = Y/Z^3); Z = 0 is the point at infinity.
struct Point {
    Fe x, y, z;
};
const Point INF{Fe{}, FeSmall(1), Fe{}};

Point Double(const Point& p)
{
    if (IsZero(p.z) || IsZero(p.y)) return INF;
    // dbl-2001-b, a = -3
    const Fe delta{Sqr(p.z)}, gamma{Sqr(p.y)}, beta{Mul(p.x, gamma)};
    const Fe t{Mul(FSub(p.x, delta), Add(p.x, delta))};
    const Fe alpha{Add(Add(t, t), t)};
    const Fe beta4{Add(Add(beta, beta), Add(beta, beta))};
    const Fe x3{FSub(Sqr(alpha), Add(beta4, beta4))};
    const Fe z3{FSub(FSub(Sqr(Add(p.y, p.z)), gamma), delta)};
    const Fe g2{Sqr(gamma)};
    const Fe g4{Add(Add(g2, g2), Add(g2, g2))};
    return {x3, FSub(Mul(alpha, FSub(beta4, x3)), Add(g4, g4)), z3};
}

Point AddPoints(const Point& p, const Point& q)
{
    if (IsZero(p.z)) return q;
    if (IsZero(q.z)) return p;
    // add-2007-bl
    const Fe z1z1{Sqr(p.z)}, z2z2{Sqr(q.z)};
    const Fe u1{Mul(p.x, z2z2)}, u2{Mul(q.x, z1z1)};
    const Fe s1{Mul(Mul(p.y, q.z), z2z2)}, s2{Mul(Mul(q.y, p.z), z1z1)};
    const Fe h{FSub(u2, u1)}, rr{FSub(s2, s1)};
    if (IsZero(h)) return IsZero(rr) ? Double(p) : INF;
    const Fe i{Sqr(Add(h, h))}, j{Mul(h, i)};
    const Fe r{Add(rr, rr)}, v{Mul(u1, i)};
    const Fe x3{FSub(FSub(Sqr(r), j), Add(v, v))};
    const Fe s1j{Mul(s1, j)};
    const Fe y3{FSub(Mul(r, FSub(v, x3)), Add(s1j, s1j))};
    const Fe z3{Mul(FSub(FSub(Sqr(Add(p.z, q.z)), z1z1), z2z2), h)};
    return {x3, y3, z3};
}

//! 0..15 times p.
std::array<Point, 16> Table(const Point& p)
{
    std::array<Point, 16> t;
    t[0] = INF;
    t[1] = p;
    t[2] = Double(p);
    for (int i = 3; i < 16; ++i) t[i] = AddPoints(t[i - 1], p);
    return t;
}

//! Bits bit..bit+3 of a scalar below 2^521 (limbs above 8 read as zero).
unsigned Nibble(const Num& n, int bit)
{
    const int limb{bit / 64}, off{bit % 64};
    uint64_t v{limb < 9 ? n[limb] >> off : 0};
    if (off > 60 && limb + 1 < 9) v |= n[limb + 1] << (64 - off);
    return unsigned(v & 0xF);
}

Num FromBytes(std::span<const unsigned char> b) // 66 bytes, big-endian
{
    Num r{};
    for (size_t i = 0; i < 66; ++i) {
        const size_t bit{(65 - i) * 8};
        r[bit / 64] |= uint64_t{b[i]} << (bit % 64);
        if (bit % 64 > 56 && bit / 64 < 8) r[bit / 64 + 1] |= uint64_t{b[i]} >> (64 - bit % 64);
    }
    return r;
}

//! Whether 66 big-endian bytes are a number below 2^521 (the top 7 bits are zero).
bool Fits(std::span<const unsigned char> b) { return (b[0] & 0xFE) == 0; }

} // namespace

bool VerifySchnorr(std::span<const unsigned char> pubkey, std::span<const unsigned char> msg,
                   std::span<const unsigned char> sig)
{
    if (pubkey.size() != PUBKEY_SIZE || sig.size() != SIGNATURE_SIZE) return false;
    const auto r_bytes{sig.first(66)}, s_bytes{sig.subspan(66)};
    if (!Fits(pubkey) || !Fits(r_bytes) || !Fits(s_bytes)) return false;
    const Num xn{FromBytes(pubkey)}, r{FromBytes(r_bytes)}, s{FromBytes(s_bytes)};
    if (Cmp(xn, P_) >= 0 || Cmp(r, P_) >= 0 || Cmp(s, N_) >= 0) return false;

    // Lift x to the point with even Y: y = rhs^((p+1)/4) = rhs^(2^519), as p = 3 mod 4.
    const Fe x{FeFromNum(xn)};
    const Fe rhs{Add(FSub(Mul(Sqr(x), x), Add(Add(x, x), x)), FeFromNum(B_))};
    Fe y{rhs};
    for (int i = 0; i < 519; ++i) y = Sqr(y);
    if (Cmp(FeToNum(Sqr(y)), FeToNum(rhs)) != 0) return false;
    if (FeToNum(y)[0] & 1) y = Neg(y);

    // e = SHA512(tag || tag || R.x || pubkey || msg); the order is above 2^512, so e < n.
    unsigned char tag[CSHA512::OUTPUT_SIZE], digest[CSHA512::OUTPUT_SIZE];
    static constexpr char TAG[]{"P521Schnorr/challenge"};
    CSHA512().Write(reinterpret_cast<const unsigned char*>(TAG), sizeof(TAG) - 1).Finalize(tag);
    CSHA512().Write(tag, sizeof(tag)).Write(tag, sizeof(tag)).Write(r_bytes.data(), 66).Write(pubkey.data(), 66)
        .Write(msg.data(), msg.size()).Finalize(digest);
    Num e{};
    for (size_t i = 0; i < 64; ++i) e[(63 - i) / 8] |= uint64_t{digest[i]} << (((63 - i) % 8) * 8);
    const Num ne{Sub(N_, e)};

    // R = s*G + (n - e)*P, both scalars in one pass with 4-bit windows (Straus): tables of
    // 0..15 times each point; G's table is built once.
    static const std::array<Point, 16> g_table{Table({FeFromNum(GX), FeFromNum(GY), FeSmall(1)})};
    const std::array<Point, 16> p_table{Table({x, y, FeSmall(1)})};
    Point acc{INF};
    for (int w = 130; w >= 0; --w) { // 131 windows of 4 bits cover bits 0..523
        for (int d = 0; d < 4; ++d) acc = Double(acc);
        const int bit{4 * w};
        const unsigned sw{Nibble(s, bit)}, ew{Nibble(ne, bit)};
        if (sw) acc = AddPoints(acc, g_table[sw]);
        if (ew) acc = AddPoints(acc, p_table[ew]);
    }
    if (IsZero(acc.z)) return false;
    const Fe zi{Inv(acc.z)}, zi2{Sqr(zi)};
    const Num ax{FeToNum(Mul(acc.x, zi2))}, ay{FeToNum(Mul(acc.y, Mul(zi2, zi)))};
    return (ay[0] & 1) == 0 && Cmp(ax, r) == 0;
}

} // namespace p521
