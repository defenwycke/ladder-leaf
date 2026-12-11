// Copyright (c) 2026 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CRYPTO_P521_H
#define BITCOIN_CRYPTO_P521_H

#include <cstddef>
#include <span>

/** BIP-340 Schnorr signatures over P-521 (secp521r1), as SHRINCSnet defines them: a 66-byte
 *  x-only public key (the point with even Y), a 132-byte signature R.x || s, and tagged hashes
 *  with SHA-512 ("P521Schnorr/challenge"). Verification only: it handles public data, so it is
 *  not constant time. */
namespace p521 {

inline constexpr size_t PUBKEY_SIZE{66};
inline constexpr size_t SIGNATURE_SIZE{132};

bool VerifySchnorr(std::span<const unsigned char> pubkey, std::span<const unsigned char> msg,
                   std::span<const unsigned char> sig);

} // namespace p521

#endif // BITCOIN_CRYPTO_P521_H
