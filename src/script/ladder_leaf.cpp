// Copyright (c) 2026 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <script/ladder_leaf.h>

#include <crypto/sha256.h>
#include <crypto/p521.h>
#include <crypto/shrincs.h>
#include <primitives/transaction.h>
#include <script/script.h>

#include <algorithm>
#include <array>

namespace ladder {
namespace {

bool Fail(ScriptError* serror, ScriptError_t err)
{
    if (serror) *serror = err;
    return false;
}

//! CompactSize, minimally encoded, at most 0xffff (payloads are small).
std::optional<size_t> ReadLength(std::span<const unsigned char>& in)
{
    if (in.empty()) return std::nullopt;
    const uint8_t b{in[0]};
    if (b < 0xfd) {
        in = in.subspan(1);
        return b;
    }
    if (b != 0xfd || in.size() < 3) return std::nullopt;
    const size_t v{size_t{in[1]} | (size_t{in[2]} << 8)};
    if (v < 0xfd) return std::nullopt; // not minimal
    in = in.subspan(3);
    return v;
}

uint32_t ReadLE32(std::span<const unsigned char> b)
{
    return uint32_t{b[0]} | (uint32_t{b[1]} << 8) | (uint32_t{b[2]} << 16) | (uint32_t{b[3]} << 24);
}

//! A MULTI payload's threshold and keys, or nullopt if its layout is wrong.
struct MultiKey {
    uint8_t scheme;
    std::span<const unsigned char> key;
};
std::optional<std::pair<size_t, std::vector<MultiKey>>> MultiKeys(std::span<const unsigned char> p)
{
    if (p.empty()) return std::nullopt;
    const size_t k{p[0]};
    p = p.subspan(1);
    std::vector<MultiKey> keys;
    while (!p.empty()) {
        const auto s{GetScheme(p[0])};
        if (!s || s->reserved || p.size() < 1 + s->key_size || keys.size() == MAX_MULTI_KEYS) return std::nullopt;
        keys.push_back({p[0], p.subspan(1, s->key_size)});
        p = p.subspan(1 + s->key_size);
    }
    if (k < 1 || k > keys.size()) return std::nullopt;
    return std::make_pair(k, std::move(keys));
}

//! Whether a condition's payload has its frozen layout.
bool PayloadOK(uint8_t type, std::span<const unsigned char> p)
{
    switch (type) {
    case SIG: {
        if (p.empty()) return false;
        const auto s{GetScheme(p[0])};
        // A reserved scheme is not a key yet: using one would be anyone-can-spend until activation,
        // and a key that looks ordinary must never be that. A new scheme arrives as a reserved
        // condition type instead (below), which a wallet cannot mistake for a key.
        return s && !s->reserved && p.size() == 1 + s->key_size;
    }
    case BATCH: {
        if (p.size() != 33) return false;
        const auto s{GetScheme(p[0])};
        // Batching is defined for SHRINCS only: the batch key, its id and the signature check
        // are SHRINCS's. Any other scheme byte is malformed rather than silently unspendable.
        return s && p[0] == SHRINCS;
    }
    case OLDER:
        // A typed timelock has no "disabled" form: a leaf with one could never be spent.
        return p.size() == 4 && !(ReadLE32(p) & CTxIn::SEQUENCE_LOCKTIME_DISABLE_FLAG);
    case AFTER:
        return p.size() == 4;
    case SHA256:
        return p.size() == 32;
    case SCHEME_VOID:
        return p.size() == 1 && GetScheme(p[0]).has_value();
    case MULTI:
        return MultiKeys(p).has_value();
    default:
        return IsReservedType(type) && p.size() <= RESERVED_MAX_PAYLOAD;
    }
}

//! Whether a condition is a reserved one that is not active under these flags.
bool Inactive(const Condition& c, script_verify_flags flags)
{
    if (IsReservedType(c.type)) return true; // no reserved type is defined yet
    // Reserved schemes cannot appear in SIG, BATCH or MULTI (PayloadOK), so nothing else is a slot.
    // SCHEME_VOID is a restriction, never a slot: on a scheme with no flag yet it simply holds.
    (void)flags;
    return false;
}

//! Size bound on a witness item, checked for every condition, active or not.
bool WitnessItemSizeOK(const Condition& c, size_t size)
{
    switch (c.type) {
    case SIG:
        return size >= 1 && size <= GetScheme(c.payload[0])->max_sig_size;
    case BATCH: {
        const auto s{GetScheme(c.payload[0])};
        // A claim (1 byte), or K || signature || bitmap (at most 3,072 bytes, as for batching).
        return size == 1 || size <= s->key_size + s->max_sig_size + 3072;
    }
    case SHA256:
        return size == 32;
    case OLDER:
    case AFTER:
    case SCHEME_VOID:
        return size == 0;
    case MULTI: {
        // One length-prefixed slot per key, each at most its scheme's largest signature.
        size_t max{0};
        // Hold the parsed keys in a local: looping over a member of the temporary would read a
        // destroyed vector (C++20 does not extend its lifetime into the loop).
        const auto keys{MultiKeys(c.payload)};
        for (const auto& m : keys->second) max += 3 + GetScheme(m.scheme)->max_sig_size;
        return size <= max;
    }
    default:
        return IsReservedType(c.type) && size <= RESERVED_MAX_WITNESS_ITEM;
    }
}

bool SchemeFlagged(uint8_t scheme, script_verify_flags flags)
{
    switch (scheme) {
    case SECP256K1: return bool(flags & SCRIPT_VERIFY_LADDER_VOID_SECP256K1);
    case SHRINCS: return bool(flags & SCRIPT_VERIFY_LADDER_VOID_SHRINCS);
    case P521: return bool(flags & SCRIPT_VERIFY_LADDER_VOID_P521);
    default: return false;
    }
}

bool Charge(ScriptExecutionData& execdata, int64_t weight, ScriptError* serror)
{
    execdata.m_validation_weight_left -= weight;
    if (execdata.m_validation_weight_left < 0) return Fail(serror, SCRIPT_ERR_TAPSCRIPT_VALIDATION_WEIGHT);
    return true;
}

//! Check one signature of an active scheme, charging its validation weight.
bool CheckSig(uint8_t scheme, std::span<const unsigned char> key, std::span<const unsigned char> sig,
              const BaseSignatureChecker& checker, ScriptExecutionData& execdata, ScriptError* serror)
{
    switch (scheme) {
    case SECP256K1:
        if (!Charge(execdata, WEIGHT_SCHNORR, serror)) return false;
        return checker.CheckSchnorrSignature(sig, key, SigVersion::TAPSCRIPT, execdata, serror);
    case P521:
        if (!Charge(execdata, WEIGHT_P521, serror)) return false;
        return checker.CheckLadderP521Signature(sig, key, execdata, serror);
    case SHRINCS:
        if (sig.empty() || !Charge(execdata, ShrincsWeight(sig[0]), serror)) return false;
        return checker.CheckLadderPQSignature(sig, key, execdata, serror);
    default:
        return Fail(serror, SCRIPT_ERR_LADDER_MALFORMED); // unreachable: reserved schemes are inactive
    }
}

} // namespace

std::optional<SchemeInfo> GetScheme(uint8_t scheme)
{
    switch (scheme) {
    case SECP256K1: return SchemeInfo{32, 65, false};
    case SHRINCS: return SchemeInfo{shrincs::PUBKEY_SIZE, shrincs::STATELESS_SIZE + 1 + 3 + 32 * LADDER_TREE_MAX_DEPTH, false};
    case SLH_DSA_128S: return SchemeInfo{32, 7856 + 1, true};
    case ML_DSA_44: return SchemeInfo{1312, 2420 + 1, true};
    case FALCON_512: return SchemeInfo{897, 752 + 1, true};
    case P521: return SchemeInfo{p521::PUBKEY_SIZE, p521::SIGNATURE_SIZE + 1, false};
    default: return std::nullopt;
    }
}

std::optional<std::vector<Condition>> ParseLeaf(std::span<const unsigned char> leaf)
{
    if (leaf.empty() || leaf.size() > MAX_LEAF_SIZE) return std::nullopt;
    const size_t n{leaf[0]};
    if (n == 0 || n > MAX_CONDITIONS) return std::nullopt;
    leaf = leaf.subspan(1);
    std::vector<Condition> out;
    out.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        if (leaf.empty()) return std::nullopt;
        const uint8_t type_byte{leaf[0]};
        leaf = leaf.subspan(1);
        const auto len{ReadLength(leaf)};
        if (!len || *len > leaf.size()) return std::nullopt;
        Condition c{type_byte, leaf.first(*len)};
        leaf = leaf.subspan(*len);
        if (!PayloadOK(c.type, c.payload)) return std::nullopt;
        out.push_back(c);
    }
    if (!leaf.empty()) return std::nullopt;
    return out;
}

bool ExecuteLeaf(std::span<const std::vector<unsigned char>> stack, std::span<const unsigned char> leaf,
                 script_verify_flags flags, const BaseSignatureChecker& checker, ScriptExecutionData& execdata,
                 int64_t witness_size, ScriptError* serror)
{
    const auto conditions{ParseLeaf(leaf)};
    if (!conditions) return Fail(serror, SCRIPT_ERR_LADDER_MALFORMED);
    // No annex: nothing in a rung reads one, and it would be data no condition limits.
    if (!execdata.m_annex_init || execdata.m_annex_present) return Fail(serror, SCRIPT_ERR_LADDER_ANNEX);
    if (stack.size() != conditions->size()) return Fail(serror, SCRIPT_ERR_LADDER_WITNESS_COUNT);
    for (size_t i = 0; i < stack.size(); ++i) {
        if (!WitnessItemSizeOK((*conditions)[i], stack[i].size())) return Fail(serror, SCRIPT_ERR_LADDER_WITNESS_ITEM);
    }

    // A reserved condition or scheme that is not active yet makes the whole rung hold, whatever
    // the other conditions and any inversion say. Activation can then only add requirements, so
    // it is a soft fork. Policy refuses to relay such spends until then.
    if (std::any_of(conditions->begin(), conditions->end(), [&](const Condition& c) { return Inactive(c, flags); })) {
        if (flags & SCRIPT_VERIFY_DISCOURAGE_LADDER_RESERVED) return Fail(serror, SCRIPT_ERR_DISCOURAGE_LADDER_RESERVED);
        if (serror) *serror = SCRIPT_ERR_OK;
        return true;
    }

    execdata.m_codeseparator_pos = 0xFFFFFFFFUL;
    execdata.m_codeseparator_pos_init = true;
    execdata.m_validation_weight_left = witness_size + VALIDATION_WEIGHT_OFFSET;
    execdata.m_validation_weight_left_init = true;
    execdata.m_batch_context = BATCH_CONTEXT_P2MR_LADDER;

    for (size_t i = 0; i < conditions->size(); ++i) {
        const Condition& c{(*conditions)[i]};
        const std::span<const unsigned char> item{stack[i]};
        switch (c.type) {
        case SIG: {
            if (!CheckSig(c.payload[0], c.payload.subspan(1), item, checker, execdata, serror)) return false;
            break;
        }
        case MULTI: {
            // One slot per key: a CompactSize length, then that many bytes of signature. Exactly
            // k slots are filled, so a third party cannot add or drop a signature.
            const auto keys{MultiKeys(c.payload)};
            std::span<const unsigned char> rest{item};
            size_t filled{0};
            for (const auto& m : keys->second) {
                const auto len{ReadLength(rest)};
                if (!len || *len > rest.size()) return Fail(serror, SCRIPT_ERR_LADDER_WITNESS_ITEM);
                const auto sig{rest.first(*len)};
                rest = rest.subspan(*len);
                if (sig.empty()) continue;
                if (++filled > keys->first) return Fail(serror, SCRIPT_ERR_LADDER_UNSATISFIED);
                if (!CheckSig(m.scheme, m.key, sig, checker, execdata, serror)) return false;
            }
            if (!rest.empty()) return Fail(serror, SCRIPT_ERR_LADDER_WITNESS_ITEM);
            if (filled != keys->first) return Fail(serror, SCRIPT_ERR_LADDER_UNSATISFIED);
            break;
        }
        case BATCH: {
            // The batch rule, bound to the Ladder context. A full signature is charged like SIG.
            if (item.size() > shrincs::PUBKEY_SIZE && !Charge(execdata, ShrincsWeight(item[shrincs::PUBKEY_SIZE]), serror)) return false;
            std::array<unsigned char, BATCH_KEY_SIZE> batch_key;
            batch_key[0] = BATCH_KEY_TYPE; // only active batch scheme
            std::copy(c.payload.begin() + 1, c.payload.end(), batch_key.begin() + 1);
            if (!checker.CheckBatchSignature(item, batch_key, execdata, serror)) return false;
            break;
        }
        case OLDER: {
            const uint32_t n{ReadLE32(c.payload)}; // disable bit refused at parse (PayloadOK)
            if (!checker.CheckSequence(CScriptNum{int64_t{n}})) return Fail(serror, SCRIPT_ERR_UNSATISFIED_LOCKTIME);
            break;
        }
        case AFTER: {
            if (!checker.CheckLockTime(CScriptNum{int64_t{ReadLE32(c.payload)}})) return Fail(serror, SCRIPT_ERR_UNSATISFIED_LOCKTIME);
            break;
        }
        case SHA256: {
            unsigned char h[CSHA256::OUTPUT_SIZE];
            CSHA256().Write(item.data(), item.size()).Finalize(h);
            if (!std::equal(c.payload.begin(), c.payload.end(), h)) return Fail(serror, SCRIPT_ERR_LADDER_UNSATISFIED);
            break;
        }
        case SCHEME_VOID: {
            // The rung is void once a soft fork has flagged the scheme. Flagging can only void
            // rungs, never open one, so every flag is a soft fork and can be added when needed.
            if (SchemeFlagged(c.payload[0], flags)) return Fail(serror, SCRIPT_ERR_LADDER_VOID);
            break;
        }
        default:
            return Fail(serror, SCRIPT_ERR_LADDER_MALFORMED); // unreachable: ParseLeaf rejects
        }
    }
    if (serror) *serror = SCRIPT_ERR_OK;
    return true;
}

} // namespace ladder
