// Copyright (c) 2026 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#ifndef BITCOIN_SCRIPT_PQSIG_H
#define BITCOIN_SCRIPT_PQSIG_H

#include <uint256.h>

#include <cstddef>
#include <optional>
#include <span>
#include <vector>

/** PLACEHOLDER: post-quantum signatures (stands in for the scheme Bitcoin adopts).
 *
 *  PROVISIONAL. The scheme Bitcoin adopts is not decided; this prototype uses
 *  SLH-DSA-SHA2-128s (FIPS 205, "pure" interface, empty context string) as a
 *  placeholder for whatever post-quantum checksig is eventually proposed. The
 *  message signed is always a 32-byte signature hash. */
namespace pqsig {

inline constexpr size_t SLHDSA_128S_PUBKEY_SIZE = 32;
inline constexpr size_t SLHDSA_128S_SECKEY_SIZE = 64;
inline constexpr size_t SLHDSA_128S_SIG_SIZE = 7856;

/** Verify an SLH-DSA-SHA2-128s signature over a 32-byte message.
 *  Returns false for wrong sizes, never throws. */
bool VerifySLHDSA128s(std::span<const unsigned char> pubkey, std::span<const unsigned char> sig, const uint256& msg);

/** FIPS 205 slh_verify with an arbitrary message and context string, for known-answer tests. */
bool VerifySLHDSA128sRaw(std::span<const unsigned char> pubkey, std::span<const unsigned char> sig, std::span<const unsigned char> msg, std::span<const unsigned char> ctx);

/** Deterministic key generation from a 48-byte seed (sk_seed || sk_prf || pk_seed),
 *  for tests. Returns {seckey, pubkey}. */
std::pair<std::vector<unsigned char>, std::vector<unsigned char>> KeygenSLHDSA128s(std::span<const unsigned char, 48> seed);

/** Deterministic signing (no additional randomness), for tests. Slow: ~1 s. */
std::vector<unsigned char> SignSLHDSA128s(std::span<const unsigned char> seckey, const uint256& msg);

} // namespace pqsig

#endif // BITCOIN_SCRIPT_PQSIG_H
