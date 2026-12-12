// Copyright (c) 2026 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#ifndef BITCOIN_SCRIPT_LADDER_POLICY_H
#define BITCOIN_SCRIPT_LADDER_POLICY_H

#include <script/script.h>
#include <uint256.h>

#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

/** Ladder Leaf policy language (PROTOTYPE).
 *
 *  The miniscript policy vocabulary, compiled to rungs instead of Script. A policy is put in
 *  disjunctive normal form: every alternative becomes one rung, and every rung one P2MR leaf.
 *
 *    policy = or(P, P, ...) | and(P, P, ...) | thresh(k, P, P, ...) | condition
 *    condition:
 *      pk(KEY)              signature; the scheme follows from the key size (32: secp256k1, 48: shrincs, 66: p521)
 *      pk(KEY, scheme)      explicit scheme (needed for reserved ones)
 *      batch(KEY)           one SHRINCS signature covers every input with this key (KEY: 48-byte key,
 *                           or the 32-byte SHA256 of it)
 *      older(n) | after(n)  relative / absolute timelock, 1 <= n < 2^31
 *      sha256(H)            32-byte hash; the witness reveals the preimage
 *      void(scheme)         the rung is void once a soft fork flags the scheme
 *      multi(k, KEY, ...)   k of up to 20 keys sign (schemes follow from key sizes, may be mixed)
 *    KEY = hex | @alias     (aliases map to key bytes)
 *    scheme = secp256k1 | shrincs | slh_dsa_128s | ml_dsa_44 | falcon_512 | p521
 *
 *  Leaves are ordered as the alternatives appear, and the tree is split at the midpoint
 *  recursively (left = first half), as taproot_construct in the test framework does. */
namespace ladder {

inline constexpr size_t MAX_POLICY_RUNGS = 1000;

struct CompiledPolicy {
    std::vector<std::vector<unsigned char>> leaves;   //!< one Ladder Leaf per rung
    std::vector<std::vector<unsigned char>> controls; //!< P2MR control block for each leaf
    uint256 root;                                     //!< the P2MR Merkle root
    CScript script_pubkey;                            //!< OP_2 <root>
    std::vector<std::string> warnings;                //!< risks the compiler allows but the owner should see
};

/** Compile a policy. Fails closed: unknown names, wrong key sizes, a key of a scheme the condition
 *  cannot use, a rung over MAX_CONDITIONS, more than MAX_POLICY_RUNGS rungs, and anything
 *  ParseLeaf would reject all return nullopt with `error` set.
 *
 *  If any rung has a void contact, at least one rung must be an exit: no void contact and at least
 *  one signature by an active scheme. Otherwise flags could switch off every way to spend. Nodes
 *  cannot enforce this (unspent leaves stay hidden), so wallets must. If no exit rung needs a
 *  SHRINCS signature, the output compiles with a warning.
 *
 *  Reserved items (a pk() with a reserved scheme) are refused unless allow_reserved:
 *  until a soft fork activates them, a rung holding one can be spent by anyone. */
std::optional<CompiledPolicy> CompilePolicy(std::string_view policy,
                                            const std::map<std::string, std::vector<unsigned char>>& aliases,
                                            std::string& error, bool allow_reserved = false);

/** The canonical policy for a list of leaves: or(...) of rungs, and(...) of conditions, keys and
 *  hashes in hex (or @alias where `aliases_by_hex` names the key). Empty if a leaf is malformed.
 *  CompilePolicy(Decompile(leaves)) gives the same leaves. */
std::string Decompile(std::span<const std::vector<unsigned char>> leaves,
                      const std::map<std::string, std::string>& aliases_by_hex = {});

} // namespace ladder

#endif // BITCOIN_SCRIPT_LADDER_POLICY_H
