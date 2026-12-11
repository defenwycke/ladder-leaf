// Copyright (c) 2026 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <crypto/shrincs.h>

#include <crypto/sha256.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <optional>
#include <vector>

namespace shrincs {
namespace {

using Node = std::array<unsigned char, 16>;
using Digest = std::array<unsigned char, 32>;
using Adrs = std::array<unsigned char, 22>;

// Address types (BIP SHRINCS).
constexpr uint8_t SL_WOTS_TW_HASH = 0;
constexpr uint8_t SL_WOTS_TW_PK = 1;
constexpr uint8_t SL_XMSS_TREE = 2;
constexpr uint8_t SL_FORS_TREE = 3;
constexpr uint8_t SL_FORS_ROOTS = 4;
constexpr uint8_t SF_WOTS_C_HASH = 16;
constexpr uint8_t SF_WOTS_C_PK = 17;
constexpr uint8_t SF_FXMSS_TREE = 18;
constexpr uint8_t SF_WOTS_C_GRIND = 22;

constexpr uint32_t W = 16;

// Stateful (WOTS+C / FXMSS).
constexpr size_t SF_CHAINS = 32;
constexpr size_t SF_CHAINS_SIZE = SF_CHAINS * 16;
constexpr uint32_t SF_CONST_SUM = 240;
constexpr uint8_t FXMSS_HEIGHT = 255;
constexpr uint32_t INDEX_BITS = 64;

// Stateless (SLH-DSA, SHRINCS parameters).
constexpr size_t SL_C1 = 32;
constexpr size_t SL_C2 = 3;
constexpr size_t SL_CC = SL_C1 + SL_C2;
constexpr uint32_t SL_CHSUM_MAX = SL_C1 * (W - 1);
constexpr size_t SL_XH = 9;
constexpr size_t SL_LAYERS = 5;
constexpr size_t SL_A = 13;
constexpr size_t SL_K = 10;
constexpr size_t SL_FORS_DIGEST = 17;
constexpr size_t SL_TREE_IDX_SIZE = 5;
constexpr size_t SL_PREFIX = 24;
constexpr uint32_t SL_TREE_IDX_BITS = SL_XH * (SL_LAYERS - 1);
constexpr size_t SL_CHAINS_SIZE = SL_CC * 16;
constexpr size_t SL_XMSS_SIG = SL_CHAINS_SIZE + 16 * SL_XH;
constexpr size_t SL_HT_SIG = SL_LAYERS * SL_XMSS_SIG;
constexpr size_t SL_FORS_SIG = 16 * SL_K * (SL_A + 1);
constexpr size_t SL_SPHX_SIG = 16 + SL_FORS_SIG + SL_HT_SIG;
static_assert(1 + SL_SPHX_SIG == STATELESS_SIZE);

Adrs MakeAdrs(uint8_t height, uint64_t index, uint8_t type, uint32_t w1, uint32_t w2, uint32_t w3)
{
    Adrs a{};
    a[0] = height;
    for (int i = 0; i < 8; ++i) a[1 + i] = uint8_t(index >> (56 - 8 * i));
    a[9] = type;
    auto put32 = [&](size_t off, uint32_t v) {
        for (int i = 0; i < 4; ++i) a[off + i] = uint8_t(v >> (24 - 8 * i));
    };
    put32(10, w1);
    put32(14, w2);
    put32(18, w3);
    return a;
}

/** Tweakable hashes share the 64-byte first block pk_seed || zeros(48); its midstate is computed once. */
class Hasher
{
    CSHA256 m_mid;

public:
    explicit Hasher(std::span<const unsigned char> pk_seed)
    {
        static const unsigned char zeros[48]{};
        m_mid.Write(pk_seed.data(), 16).Write(zeros, 48);
    }

    //! sha256(pk_seed || zeros(48) || adrs || m)[:16]
    Node Th(const Adrs& adrs, std::span<const unsigned char> m) const
    {
        CSHA256 h = m_mid;
        Digest d;
        h.Write(adrs.data(), adrs.size()).Write(m.data(), m.size()).Finalize(d.data());
        Node out;
        std::memcpy(out.data(), d.data(), 16);
        return out;
    }

    //! sha256(pk_seed || zeros(48) || adrs[:10] || digest || zeros(8) || counter(2, BE))[:16]
    Node Grind(uint8_t height, uint64_t index, std::span<const unsigned char> digest, uint16_t counter) const
    {
        const Adrs a = MakeAdrs(height, index, SF_WOTS_C_GRIND, 0, 0, 0);
        static const unsigned char zeros8[8]{};
        const unsigned char ctr[2] = {uint8_t(counter >> 8), uint8_t(counter)};
        CSHA256 h = m_mid;
        Digest d;
        h.Write(a.data(), 10).Write(digest.data(), digest.size()).Write(zeros8, 8).Write(ctr, 2).Finalize(d.data());
        Node out;
        std::memcpy(out.data(), d.data(), 16);
        return out;
    }
};

//! 0x00 || len(ctx) || ctx || root || msg (the bound message both paths sign).
std::vector<unsigned char> BoundMessage(std::span<const unsigned char> ctx, std::span<const unsigned char> root, std::span<const unsigned char> msg)
{
    std::vector<unsigned char> m;
    m.reserve(2 + ctx.size() + root.size() + msg.size());
    m.push_back(0);
    m.push_back(uint8_t(ctx.size()));
    m.insert(m.end(), ctx.begin(), ctx.end());
    m.insert(m.end(), root.begin(), root.end());
    m.insert(m.end(), msg.begin(), msg.end());
    return m;
}

uint64_t ReadBE(std::span<const unsigned char> b)
{
    uint64_t v = 0;
    for (unsigned char x : b) v = (v << 8) | x;
    return v;
}

// ---------------------------------------------------------------- stateful

Digest HMsgSf(std::span<const unsigned char> r, std::span<const unsigned char> pk_seed, std::span<const unsigned char> sf_root,
              uint8_t lh, uint64_t li, std::span<const unsigned char> m)
{
    unsigned char leaf[9];
    leaf[0] = lh;
    for (int i = 0; i < 8; ++i) leaf[1 + i] = uint8_t(li >> (56 - 8 * i));
    Digest inner, out;
    CSHA256().Write(r.data(), 16).Write(pk_seed.data(), 16).Write(sf_root.data(), 16).Write(leaf, 9).Write(m.data(), m.size()).Finalize(inner.data());
    CSHA256().Write(r.data(), 16).Write(pk_seed.data(), 16).Write(inner.data(), 32).Write(leaf, 9).Finalize(out.data());
    return out;
}

std::optional<Node> WotsCPubkeyFromSig(const Hasher& hs, std::span<const unsigned char> ws, const Digest& digest, uint8_t lh, uint64_t li)
{
    const uint16_t counter = uint16_t((ws[0] << 8) | ws[1]);
    const Node hashed = hs.Grind(lh, li, digest, counter);
    std::array<uint8_t, SF_CHAINS> idx;
    uint32_t sum = 0;
    for (size_t k = 0; k < 16; ++k) {
        idx[2 * k] = hashed[k] >> 4;
        idx[2 * k + 1] = hashed[k] & 0xf;
        sum += idx[2 * k] + idx[2 * k + 1];
    }
    if (sum != SF_CONST_SUM) return std::nullopt;

    std::array<unsigned char, SF_CHAINS_SIZE> tips;
    for (size_t i = 0; i < SF_CHAINS; ++i) {
        Node node;
        std::memcpy(node.data(), ws.data() + 2 + i * 16, 16);
        for (uint32_t j = idx[i]; j < W - 1; ++j) {
            node = hs.Th(MakeAdrs(lh, li, SF_WOTS_C_HASH, 0, uint32_t(i), j), node);
        }
        std::memcpy(tips.data() + i * 16, node.data(), 16);
    }
    return hs.Th(MakeAdrs(lh, li, SF_WOTS_C_PK, 0, 0, 0), tips);
}

} // namespace

bool VerifyStateful(std::span<const unsigned char> pubkey, std::span<const unsigned char> msg,
                    std::span<const unsigned char> ctx, std::span<const unsigned char> sig)
{
    if (ctx.size() > 255 || pubkey.size() != PUBKEY_SIZE || sig.empty()) return false;
    const auto pk_seed = pubkey.subspan(0, 16);
    const auto sl_root = pubkey.subspan(16, 16);
    const auto sf_root = pubkey.subspan(32, 16);

    const uint8_t lh = sig[0];
    if (lh == STATELESS_INDICATOR) return false;
    if (sig.size() < STATEFUL_MIN_SIZE || sig.size() > STATEFUL_MAX_SIZE) return false;
    const auto r = sig.subspan(1, 16);
    const uint32_t leaf_depth = FXMSS_HEIGHT - lh;
    const size_t lis = (std::min(leaf_depth, INDEX_BITS) + 7) / 8;
    if (17 + lis > sig.size()) return false;
    const uint64_t li = ReadBE(sig.subspan(17, lis));
    if (leaf_depth < INDEX_BITS && li >= (uint64_t{1} << leaf_depth)) return false;
    const auto fx = sig.subspan(17 + lis);
    if (fx.size() != 2 + SF_CHAINS_SIZE + size_t{leaf_depth} * 16) return false;

    const Digest digest = HMsgSf(r, pk_seed, sf_root, lh, li, BoundMessage(ctx, sl_root, msg));
    const Hasher hs(pk_seed);
    auto node = WotsCPubkeyFromSig(hs, fx.subspan(0, 2 + SF_CHAINS_SIZE), digest, lh, li);
    if (!node) return false;
    const auto auth = fx.subspan(2 + SF_CHAINS_SIZE);
    for (uint32_t level = 0; level < leaf_depth; ++level) {
        // "x >> n is zero for n >= 64": leaf depth can exceed 64 in unbalanced trees.
        const uint64_t ancestor = level < 64 ? li >> level : 0;
        const uint8_t ph = uint8_t((uint32_t{lh} + level + 1) & 0xff);
        std::array<unsigned char, 32> m;
        if ((ancestor & 1) == 0) {
            std::memcpy(m.data(), node->data(), 16);
            std::memcpy(m.data() + 16, auth.data() + level * 16, 16);
        } else {
            std::memcpy(m.data(), auth.data() + level * 16, 16);
            std::memcpy(m.data() + 16, node->data(), 16);
        }
        node = hs.Th(MakeAdrs(ph, ancestor >> 1, SF_FXMSS_TREE, 0, 0, 0), m);
    }
    return std::equal(node->begin(), node->end(), sf_root.begin());
}

namespace {

// ---------------------------------------------------------------- stateless

//! `out.size()` groups of `b` bits from `x`, most significant first (FIPS 205 base_2b).
void Base2b(std::span<const unsigned char> x, uint32_t b, std::span<uint32_t> out)
{
    size_t j = 0;
    uint32_t bits = 0;
    uint64_t total = 0;
    for (size_t o = 0; o < out.size(); ++o) {
        while (bits < b) {
            total = (total << 8) + (j < x.size() ? x[j] : 0);
            ++j;
            bits += 8;
        }
        bits -= b;
        out[o] = uint32_t(total >> bits);
        total &= bits > 0 ? (uint64_t{1} << bits) - 1 : 0;
    }
}

Digest HMsgSl(std::span<const unsigned char> r, std::span<const unsigned char> pk_seed, std::span<const unsigned char> sl_root, std::span<const unsigned char> m)
{
    static const unsigned char zeros4[4]{};
    Digest inner, out;
    CSHA256().Write(r.data(), 16).Write(pk_seed.data(), 16).Write(sl_root.data(), 16).Write(m.data(), m.size()).Finalize(inner.data());
    CSHA256().Write(r.data(), 16).Write(pk_seed.data(), 16).Write(inner.data(), 32).Write(zeros4, 4).Finalize(out.data());
    return out;
}

Node WotsTwPkFromSig(const Hasher& hs, std::span<const unsigned char> sig, const Node& msg, uint8_t layer, uint64_t ta, uint32_t kp)
{
    std::array<uint32_t, SL_CC> idx{};
    Base2b(msg, 4, std::span{idx}.first(SL_C1));
    uint32_t sum = 0;
    for (size_t i = 0; i < SL_C1; ++i) sum += idx[i];
    const uint32_t checksum = SL_CHSUM_MAX - sum;
    for (size_t i = 0; i < SL_C2; ++i) idx[SL_CC - 1 - i] = (checksum >> (4 * i)) % W;

    std::array<unsigned char, SL_CHAINS_SIZE> tips;
    for (size_t i = 0; i < SL_CC; ++i) {
        Node node;
        std::memcpy(node.data(), sig.data() + i * 16, 16);
        for (uint32_t j = idx[i]; j < W - 1; ++j) {
            node = hs.Th(MakeAdrs(layer, ta, SL_WOTS_TW_HASH, kp, uint32_t(i), j), node);
        }
        std::memcpy(tips.data() + i * 16, node.data(), 16);
    }
    return hs.Th(MakeAdrs(layer, ta, SL_WOTS_TW_PK, kp, 0, 0), tips);
}

Node Combine(const Hasher& hs, const Adrs& parent, const Node& node, std::span<const unsigned char> sib, bool node_is_right)
{
    std::array<unsigned char, 32> m;
    if (node_is_right) {
        std::memcpy(m.data(), sib.data(), 16);
        std::memcpy(m.data() + 16, node.data(), 16);
    } else {
        std::memcpy(m.data(), node.data(), 16);
        std::memcpy(m.data() + 16, sib.data(), 16);
    }
    return hs.Th(parent, m);
}

Node XmssPkFromSig(const Hasher& hs, uint32_t kp, std::span<const unsigned char> sig, const Node& msg, uint8_t layer, uint64_t ta)
{
    Node node = WotsTwPkFromSig(hs, sig.subspan(0, SL_CHAINS_SIZE), msg, layer, ta, kp);
    const auto auth = sig.subspan(SL_CHAINS_SIZE, 16 * SL_XH);
    for (size_t k = 0; k < SL_XH; ++k) {
        const Adrs parent = MakeAdrs(layer, ta, SL_XMSS_TREE, 0, uint32_t(k + 1), kp >> (k + 1));
        node = Combine(hs, parent, node, auth.subspan(k * 16, 16), ((kp >> k) & 1) == 1);
    }
    return node;
}

Node ForsPkFromSig(const Hasher& hs, std::span<const unsigned char> sig, std::span<const unsigned char> md, uint64_t ta, uint32_t kp)
{
    std::array<uint32_t, SL_K> idxset{};
    Base2b(md, SL_A, idxset);
    std::array<unsigned char, SL_K * 16> roots;
    const size_t seg = 16 * (SL_A + 1);
    for (size_t i = 0; i < SL_K; ++i) {
        const size_t off = i * seg;
        const uint32_t node_idx = uint32_t(i) * (uint32_t{1} << SL_A) + idxset[i];
        Node node = hs.Th(MakeAdrs(0, ta, SL_FORS_TREE, kp, 0, node_idx), sig.subspan(off, 16));
        for (size_t j = 0; j < SL_A; ++j) {
            const Adrs parent = MakeAdrs(0, ta, SL_FORS_TREE, kp, uint32_t(j + 1), node_idx >> (j + 1));
            node = Combine(hs, parent, node, sig.subspan(off + 16 * (j + 1), 16), ((node_idx >> j) & 1) == 1);
        }
        std::memcpy(roots.data() + i * 16, node.data(), 16);
    }
    return hs.Th(MakeAdrs(0, ta, SL_FORS_ROOTS, kp, 0, 0), roots);
}

} // namespace

bool VerifyStateless(std::span<const unsigned char> pubkey, std::span<const unsigned char> msg,
                     std::span<const unsigned char> ctx, std::span<const unsigned char> signature)
{
    if (ctx.size() > 255 || pubkey.size() != PUBKEY_SIZE || signature.empty()) return false;
    if (signature[0] != STATELESS_INDICATOR) return false;
    const auto sig = signature.subspan(1);
    if (sig.size() != SL_SPHX_SIG) return false;
    const auto pk_seed = pubkey.subspan(0, 16);
    const auto sl_root = pubkey.subspan(16, 16);
    const auto sf_root = pubkey.subspan(32, 16);

    const Digest digest = HMsgSl(sig.subspan(0, 16), pk_seed, sl_root, BoundMessage(ctx, sf_root, msg));
    const auto md = std::span{digest}.subspan(0, SL_FORS_DIGEST);
    uint64_t tree_index = ReadBE(std::span{digest}.subspan(SL_FORS_DIGEST, SL_TREE_IDX_SIZE)) & ((uint64_t{1} << SL_TREE_IDX_BITS) - 1);
    uint32_t leaf_index = uint32_t(ReadBE(std::span{digest}.subspan(SL_FORS_DIGEST + SL_TREE_IDX_SIZE, SL_PREFIX - SL_FORS_DIGEST - SL_TREE_IDX_SIZE)) & ((uint64_t{1} << SL_XH) - 1));

    const Hasher hs(pk_seed);
    Node node = ForsPkFromSig(hs, sig.subspan(16, SL_FORS_SIG), md, tree_index, leaf_index);
    const auto ht = sig.subspan(16 + SL_FORS_SIG, SL_HT_SIG);
    for (size_t j = 0; j < SL_LAYERS; ++j) {
        node = XmssPkFromSig(hs, leaf_index, ht.subspan(j * SL_XMSS_SIG, SL_XMSS_SIG), node, uint8_t(j), tree_index);
        leaf_index = uint32_t(tree_index % (uint64_t{1} << SL_XH));
        tree_index >>= SL_XH;
    }
    return std::equal(node.begin(), node.end(), sl_root.begin());
}

bool Verify(std::span<const unsigned char> pubkey, std::span<const unsigned char> msg,
            std::span<const unsigned char> ctx, std::span<const unsigned char> sig)
{
    if (sig.empty()) return false;
    return sig[0] == STATELESS_INDICATOR ? VerifyStateless(pubkey, msg, ctx, sig) : VerifyStateful(pubkey, msg, ctx, sig);
}

} // namespace shrincs
