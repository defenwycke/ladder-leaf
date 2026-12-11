// Copyright (c) 2026 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#ifndef BITCOIN_CRYPTO_SHRINCS_H
#define BITCOIN_CRYPTO_SHRINCS_H

#include <cstddef>
#include <cstdint>
#include <span>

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

} // namespace shrincs

#endif // BITCOIN_CRYPTO_SHRINCS_H
