// Copyright (c) 2026 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#ifndef BITCOIN_SCRIPT_LADDER_LEAF_H
#define BITCOIN_SCRIPT_LADDER_LEAF_H

#include <script/interpreter.h>
#include <script/script_error.h>
#include <script/verify_flags.h>

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

/** Ladder Leaf: a P2MR leaf version whose leaf is a rung of typed conditions (PROTOTYPE).
 *
 *  leaf      = n (1 byte, 1..MAX_CONDITIONS) || condition * n
 *  condition = type (1 byte) || len (CompactSize) || payload
 *  witness   = exactly one item per condition, in order (then the leaf, the control block and an
 *              optional annex, as for any P2MR script-path spend).
 *
 *  Every condition must hold. Alternatives are other leaves of the tree. Byte values are
 *  placeholders. */
namespace ladder {

inline constexpr uint8_t LEAF_VERSION = 0xc6;
inline constexpr size_t MAX_CONDITIONS = 16;
//! The largest leaf, in bytes (the pre-Taproot script size limit). Bounds how much data a leaf can carry.
inline constexpr size_t MAX_LEAF_SIZE = 10'000;

enum Type : uint8_t {
    SIG = 0x01,         //!< scheme (1) || public key            witness: signature [|| hashtype]
    BATCH = 0x02,       //!< scheme (1) || SHA256(K) (32)        witness: 0x01, or K || signature || bitmap
    OLDER = 0x03,       //!< n (4, LE), relative timelock         witness: empty
    AFTER = 0x04,       //!< t (4, LE), absolute timelock         witness: empty
    SHA256 = 0x05,      //!< h (32)                               witness: 32-byte preimage
    SCHEME_VOID = 0x06, //!< scheme (1): void once a soft fork flags it   witness: empty
    MULTI = 0x07,       //!< k (1) || (scheme (1) || key) * n, 1 <= k <= n <= MAX_MULTI_KEYS
                        //!< witness: one slot per key, CompactSize length || signature (0 = no
                        //!< signature); exactly k signatures, all valid
};

//! Condition types RESERVED_FIRST..RESERVED_LAST are slots for later soft forks, including new
//! signature schemes. They mean nothing yet: only their size limits are fixed now, large enough for
//! an ML-DSA-87 key (2,592 bytes) and an SLH-DSA-128s signature (7,856 bytes). A rung using one holds
//! until a soft fork defines it, and policy refuses to relay it until then.
inline constexpr uint8_t RESERVED_FIRST = 0x10, RESERVED_LAST = 0x1f;
inline constexpr size_t RESERVED_MAX_PAYLOAD = 2592, RESERVED_MAX_WITNESS_ITEM = 8000;
inline constexpr bool IsReservedType(uint8_t type) { return type >= RESERVED_FIRST && type <= RESERVED_LAST; }
inline constexpr size_t MAX_MULTI_KEYS = 20;

enum Scheme : uint8_t {
    SECP256K1 = 0x01,   //!< BIP340 Schnorr, 32-byte x-only key, 64/65-byte signature
    SHRINCS = 0x02,     //!< bips#2407, 48-byte key, 548..4,619 or 5,777-byte signature (+ hashtype)
    // Reserved schemes: key size frozen now, maximum signature size bounds the witness.
    SLH_DSA_128S = 0x03,
    ML_DSA_44 = 0x04,
    FALCON_512 = 0x05,
    P521 = 0x06,        //!< BIP-340 Schnorr over P-521 as SHRINCSnet defines it: 66-byte x-only key, 132-byte signature (+ hashtype)
};

/** Key and signature sizes of a known scheme (active or reserved). */
struct SchemeInfo {
    size_t key_size;
    size_t max_sig_size; //!< including an optional hashtype byte
    bool reserved;
};
std::optional<SchemeInfo> GetScheme(uint8_t scheme);

struct Condition {
    uint8_t type;
    std::span<const unsigned char> payload;
};

/** Parse a leaf. Returns nullopt if it is malformed (fail-closed: unknown types, wrong payload
 *  layouts and trailing bytes all fail). */
std::optional<std::vector<Condition>> ParseLeaf(std::span<const unsigned char> leaf);

/** Execute a Ladder Leaf. `stack` holds the witness items (annex, leaf and control block removed).
 *  execdata must have the tapleaf hash and annex initialised; the validation weight budget is set
 *  here, as BIP342 does. */
bool ExecuteLeaf(std::span<const std::vector<unsigned char>> stack, std::span<const unsigned char> leaf,
                 script_verify_flags flags, const BaseSignatureChecker& checker, ScriptExecutionData& execdata,
                 int64_t witness_size, ScriptError* serror);

//! Validation weight per verified signature, scaled from BIP342's 50 per Schnorr check by measured
//! verify time on the portable SHA256 code (no SHA-NI), the worst case a node may run on
//! (bench/shrincs.cpp, AMD Ryzen 7 7730U, 11.12.2026): Schnorr 31.6 us; SHRINCS stateful 56.2 us
//! (x1.8 -> 89, rounded up to 100); stateless 429.2 us (x13.6 -> 680, rounded up to 700).
//! With SHA-NI the same checks take 14.6 us and 99.3 us.
inline constexpr int64_t WEIGHT_SCHNORR = 50;
inline constexpr int64_t WEIGHT_SHRINCS_STATEFUL = VALIDATION_WEIGHT_PER_SHRINCS_STATEFUL;
//! P-521 Schnorr: PROVISIONAL. Measured (same laptop): this verifier 1,323 us, OpenSSL's tuned
//! P-521 427 us, i.e. ~13.5 Schnorr checks (a weight of ~676). That does not fit a budget of witness
//! bytes + 50 (a P-521 leaf has ~250), so 200 is a placeholder that fits; how to price P-521 is open.
inline constexpr int64_t WEIGHT_P521 = 200;
inline constexpr int64_t WEIGHT_SHRINCS_STATELESS = VALIDATION_WEIGHT_PER_SHRINCS_STATELESS;
//! The weight for a SHRINCS signature, from its indicator byte.
inline int64_t ShrincsWeight(uint8_t indicator) { return indicator == 255 ? WEIGHT_SHRINCS_STATELESS : WEIGHT_SHRINCS_STATEFUL; }

} // namespace ladder

#endif // BITCOIN_SCRIPT_LADDER_LEAF_H
