// Copyright (c) 2026 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#ifndef BITCOIN_CRYPTO_SHRINCS_H
#define BITCOIN_CRYPTO_SHRINCS_H

#include <cstddef>
#include <cstdint>
#include <array>
#include <optional>
#include <span>
#include <vector>

/** SHRINCS signature verification (bips#2407, head 7bfbd444), verify only.
 *
 *  Public key: 48 bytes = pk_seed(16) || sl_root(16) || sf_root(16).
 *  Signature, first byte = indicator:
 *    0..254  stateful: WOTS+C leaf in a variable-depth FXMSS tree, 548..4,619 bytes.
 *    255     stateless: SLH-DSA with SHRINCS parameters (n=16, h=45, d=5, a=13, k=10), 5,777 bytes.
 *
 *  Ported from the Hazync verifier (hazync `quantum` branch, sphincs-guest/src/shrincs*.rs), which
 *  agrees with the BIP reference on all 574 generated vectors. */
namespace shrincs {

inline constexpr size_t PUBKEY_SIZE = 48;
inline constexpr size_t STATEFUL_MIN_SIZE = 548;
inline constexpr size_t STATEFUL_MAX_SIZE = 4619;
inline constexpr size_t STATELESS_SIZE = 5777;
inline constexpr uint8_t STATELESS_INDICATOR = 255;

/** The length a signature must have, given its first (indicator) byte. */
constexpr size_t SignatureSize(uint8_t indicator)
{
    if (indicator == STATELESS_INDICATOR) return STATELESS_SIZE;
    const size_t depth{size_t{255} - indicator};                     // FXMSS leaf depth, 1..255
    const size_t index_bytes{((depth < 64 ? depth : 64) + 7) / 8};   // leaf index width
    return 1 + 16 + index_bytes + 2 + 32 * 16 + 16 * depth;          // indicator, R, index, WOTS+C, auth path
}
static_assert(SignatureSize(254) == STATEFUL_MIN_SIZE && SignatureSize(0) == STATEFUL_MAX_SIZE);

/** Verify a SHRINCS signature over `msg` with context string `ctx` (at most 255 bytes).
 *  Dispatches on the indicator byte. Returns false on any size or encoding error. */
bool Verify(std::span<const unsigned char> pubkey, std::span<const unsigned char> msg,
            std::span<const unsigned char> ctx, std::span<const unsigned char> sig);

bool VerifyStateful(std::span<const unsigned char> pubkey, std::span<const unsigned char> msg,
                    std::span<const unsigned char> ctx, std::span<const unsigned char> sig);

bool VerifyStateless(std::span<const unsigned char> pubkey, std::span<const unsigned char> msg,
                     std::span<const unsigned char> ctx, std::span<const unsigned char> sig);

// ------------------------------------------------------------------ signing (not consensus)
//
// Used by tests and benchmarks. Byte-identical to the BIP reference (`shrincs_keygen`, `shrincs_sign`)
// on src/test/data/shrincs_sign_vectors.json. Not constant-time; not for production keys.

inline constexpr size_t SECKEY_SIZE = 82; // sk_seed || sk_prf || pk_seed || sl_root || shape || depth || sf_root
inline constexpr uint8_t SHAPE_UNBALANCED = 0;
inline constexpr uint8_t SHAPE_BALANCED = 1;
using SecKey = std::array<unsigned char, SECKEY_SIZE>;
using PubKey = std::array<unsigned char, PUBKEY_SIZE>;

/** Key generation from a 48-byte seed (sk_seed || sk_prf || pk_seed) and the stateful tree's shape
 *  and depth (balanced: 2^depth stateful signatures, depth 1..64; unbalanced: depth+1, depth 1..255). */
std::optional<std::pair<SecKey, PubKey>> KeyGen(std::span<const unsigned char> seed, uint8_t shape, uint8_t depth);

/** Stateless signature (5,777 bytes). `opt_rand` empty = deterministic (uses pk_seed). */
std::vector<unsigned char> SignStateless(const SecKey& sk, std::span<const unsigned char> msg,
                                         std::span<const unsigned char> ctx, std::span<const unsigned char> opt_rand = {});

/** Stateful signer. A balanced tree up to depth 22 is built once and kept (2^(depth+1) x 16 bytes),
 *  so each signature costs one WOTS+C signature; deeper trees are recomputed per signature.
 *  The caller owns the counter: never sign two different messages with the same `state_ctr`. */
class StatefulSigner
{
    SecKey m_sk;
    std::vector<std::vector<std::array<unsigned char, 16>>> m_levels; // balanced cache, [level][index]

public:
    explicit StatefulSigner(const SecKey& sk);
    /** Signs with leaf `state_ctr`; falls back to a stateless signature once the stateful leaves
     *  are used up, as the reference does. Empty on an invalid key or context over 255 bytes. */
    std::vector<unsigned char> Sign(std::optional<uint64_t> state_ctr, std::span<const unsigned char> msg,
                                    std::span<const unsigned char> ctx) const;
};

} // namespace shrincs

#endif // BITCOIN_CRYPTO_SHRINCS_H
