// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Ladder Leaf (PROTOTYPE) fuzz targets.
//
// ladder_leaf: ParseLeaf and ExecuteLeaf on arbitrary leaves and witnesses, with a checker whose
//   answers depend only on its inputs. Checks: a parsed leaf has exactly one encoding; the result
//   and the error agree; the discourage flag only refuses more; flagging any set of schemes only
//   tightens. Leaves include multi(k) and the reserved slots (0x10..0x1f).
// ladder_policy: CompilePolicy on arbitrary and on grammar-generated strings. Checks: every leaf
//   parses; compile(decompile(x)) gives the same leaves; decompile is idempotent; every control
//   block proves its leaf against the root; the size limits hold.

#include <crypto/sha256.h>
#include <script/interpreter.h>
#include <script/ladder_leaf.h>
#include <script/ladder_policy.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>
#include <util/strencodings.h>

#include <algorithm>
#include <cassert>
#include <map>
#include <string>
#include <vector>

namespace {

//! Answers a check by one bit of SHA256(seed || method || data): the same question always gets the
//! same answer, whatever order the evaluator asks in.
class DeterministicChecker : public BaseSignatureChecker
{
    unsigned char m_seed[8];

    bool Answer(uint8_t method, std::span<const unsigned char> a, std::span<const unsigned char> b = {}) const
    {
        unsigned char h[CSHA256::OUTPUT_SIZE];
        CSHA256().Write(m_seed, sizeof(m_seed)).Write(&method, 1).Write(a.data(), a.size()).Write(b.data(), b.size()).Finalize(h);
        return h[0] & 1;
    }

public:
    explicit DeterministicChecker(uint64_t seed)
    {
        for (int i = 0; i < 8; ++i) m_seed[i] = uint8_t(seed >> (8 * i));
    }
    bool CheckSchnorrSignature(std::span<const unsigned char> sig, std::span<const unsigned char> pubkey, SigVersion, ScriptExecutionData&, ScriptError* serror) const override
    {
        if (Answer(1, sig, pubkey)) return true;
        if (serror) *serror = SCRIPT_ERR_SCHNORR_SIG;
        return false;
    }
    bool CheckLadderPQSignature(std::span<const unsigned char> sig, std::span<const unsigned char> pubkey, ScriptExecutionData&, ScriptError* serror) const override
    {
        if (Answer(2, sig, pubkey)) return true;
        if (serror) *serror = SCRIPT_ERR_PQ_SIG;
        return false;
    }
    bool CheckLadderP521Signature(std::span<const unsigned char> sig, std::span<const unsigned char> pubkey, ScriptExecutionData&, ScriptError* serror) const override
    {
        if (Answer(7, sig, pubkey)) return true;
        if (serror) *serror = SCRIPT_ERR_SCHNORR_SIG;
        return false;
    }
    bool CheckBatchSignature(std::span<const unsigned char> sig, std::span<const unsigned char> batch_key, ScriptExecutionData&, ScriptError* serror) const override
    {
        if (Answer(3, sig, batch_key)) return true;
        if (serror) *serror = SCRIPT_ERR_PQ_SIG;
        return false;
    }
    bool CheckLockTime(const CScriptNum& n) const override
    {
        const auto v{n.getvch()};
        return Answer(5, v);
    }
    bool CheckSequence(const CScriptNum& n) const override
    {
        const auto v{n.getvch()};
        return Answer(6, v);
    }
};

void PushCompactSize(std::vector<unsigned char>& out, size_t n)
{
    if (n < 0xfd) {
        out.push_back(uint8_t(n));
    } else {
        out.push_back(0xfd);
        out.push_back(uint8_t(n));
        out.push_back(uint8_t(n >> 8));
    }
}

//! A leaf built from fuzz data, mostly well-formed so evaluation is reached often.
std::vector<unsigned char> FuzzLeaf(FuzzedDataProvider& fdp)
{
    if (fdp.ConsumeBool()) return fdp.ConsumeBytes<unsigned char>(fdp.ConsumeIntegralInRange<size_t>(0, 400));
    const size_t n{fdp.ConsumeIntegralInRange<size_t>(0, ladder::MAX_CONDITIONS + 1)};
    std::vector<unsigned char> leaf{uint8_t(n)};
    for (size_t i = 0; i < n && fdp.remaining_bytes(); ++i) {
        static constexpr uint8_t TYPES[]{ladder::SIG, ladder::BATCH, ladder::OLDER, ladder::AFTER, ladder::SHA256, ladder::SCHEME_VOID,
                                         ladder::MULTI, ladder::RESERVED_FIRST, ladder::RESERVED_LAST, 0x08, 0x20, 0x81, 0x86};
        uint8_t type{fdp.PickValueInArray(TYPES)};
        std::vector<unsigned char> payload;
        const uint8_t scheme{fdp.ConsumeIntegralInRange<uint8_t>(0, 7)};
        switch (type) {
        case ladder::SIG: {
            payload.push_back(scheme);
            const auto info{ladder::GetScheme(scheme)};
            payload.resize(1 + (info && fdp.ConsumeBool() ? info->key_size : fdp.ConsumeIntegralInRange<size_t>(0, 70)), fdp.ConsumeIntegral<uint8_t>());
            break;
        }
        case ladder::BATCH: payload.push_back(scheme); payload.resize(fdp.ConsumeBool() ? 33 : fdp.ConsumeIntegralInRange<size_t>(1, 40)); break;
        case ladder::OLDER:
        case ladder::AFTER: payload = fdp.ConsumeBytes<unsigned char>(fdp.ConsumeBool() ? 4 : fdp.ConsumeIntegralInRange<size_t>(0, 6)); break;
        case ladder::SHA256: payload = fdp.ConsumeBytes<unsigned char>(fdp.ConsumeBool() ? 32 : fdp.ConsumeIntegralInRange<size_t>(0, 40)); break;
        case ladder::MULTI: {
            // k, then keys of mostly valid schemes and sizes.
            const size_t keys{fdp.ConsumeIntegralInRange<size_t>(0, 22)};
            payload.push_back(fdp.ConsumeIntegralInRange<uint8_t>(0, 23));
            for (size_t k = 0; k < keys; ++k) {
                const uint8_t ks{fdp.ConsumeBool() ? uint8_t{ladder::SECP256K1} : fdp.ConsumeIntegralInRange<uint8_t>(0, 7)};
                const auto info{ladder::GetScheme(ks)};
                payload.push_back(ks);
                payload.resize(payload.size() + (info && fdp.ConsumeBool() ? info->key_size : fdp.ConsumeIntegralInRange<size_t>(0, 70)), uint8_t(k));
            }
            break;
        }
        case ladder::RESERVED_FIRST:
        case ladder::RESERVED_LAST: payload = fdp.ConsumeBytes<unsigned char>(fdp.ConsumeIntegralInRange<size_t>(0, ladder::RESERVED_MAX_PAYLOAD + 2)); break;
        case ladder::SCHEME_VOID: payload.push_back(scheme); break;
        default: payload = fdp.ConsumeBytes<unsigned char>(fdp.ConsumeIntegralInRange<size_t>(0, 8));
        }
        leaf.push_back(type);
        PushCompactSize(leaf, payload.size());
        leaf.insert(leaf.end(), payload.begin(), payload.end());
    }
    if (fdp.ConsumeBool()) leaf.push_back(fdp.ConsumeIntegral<uint8_t>()); // sometimes trailing junk
    return leaf;
}

struct Run {
    bool ok;
    ScriptError err;
};

Run Execute(const std::vector<std::vector<unsigned char>>& stack, const std::vector<unsigned char>& leaf, script_verify_flags flags,
            const DeterministicChecker& checker, int64_t witness_size)
{
    ScriptExecutionData execdata;
    execdata.m_annex_init = true;
    execdata.m_annex_present = false;
    execdata.m_tapleaf_hash_init = true;
    execdata.m_tapleaf_hash = ComputeTapleafHash(ladder::LEAF_VERSION, leaf);
    ScriptError err{SCRIPT_ERR_UNKNOWN_ERROR};
    const bool ok{ladder::ExecuteLeaf(stack, leaf, flags, checker, execdata, witness_size, &err)};
    assert(ok == (err == SCRIPT_ERR_OK));
    return {ok, err};
}

} // namespace

FUZZ_TARGET(ladder_leaf)
{
    FuzzedDataProvider fdp{buffer.data(), buffer.size()};
    const std::vector<unsigned char> leaf{FuzzLeaf(fdp)};

    const auto conds{ladder::ParseLeaf(leaf)};
    if (conds) {
        // One encoding per rung: re-encoding the parsed conditions gives back the input.
        assert(!conds->empty() && conds->size() <= ladder::MAX_CONDITIONS);
        std::vector<unsigned char> again{uint8_t(conds->size())};
        for (const auto& c : *conds) {
            again.push_back(c.type);
            PushCompactSize(again, c.payload.size());
            again.insert(again.end(), c.payload.begin(), c.payload.end());
        }
        assert(again == leaf);
    }

    std::vector<std::vector<unsigned char>> stack;
    const size_t items{conds && fdp.ConsumeBool() ? conds->size() : fdp.ConsumeIntegralInRange<size_t>(0, 18)};
    for (size_t i = 0; i < items; ++i) {
        if (conds && i < conds->size() && (*conds)[i].type == ladder::MULTI && fdp.ConsumeBool()) {
            // Slots for a multi condition: length-prefixed signatures, some empty.
            std::vector<unsigned char> item;
            const size_t slots{fdp.ConsumeIntegralInRange<size_t>(0, 22)};
            for (size_t k = 0; k < slots; ++k) {
                const size_t len{fdp.ConsumeBool() ? 0 : fdp.PickValueInArray({size_t{64}, size_t{65}, size_t{132}, size_t{548}, size_t{3}})};
                PushCompactSize(item, len);
                item.resize(item.size() + len, fdp.ConsumeIntegral<uint8_t>());
            }
            if (fdp.ConsumeBool()) item.push_back(0);
            stack.push_back(std::move(item));
            continue;
        }
        const size_t size{fdp.ConsumeBool() ? fdp.ConsumeIntegralInRange<size_t>(0, 70) : fdp.PickValueInArray({size_t{0}, size_t{1}, size_t{32}, size_t{64}, size_t{65}, size_t{548}, size_t{5777}, size_t{5778}})};
        stack.emplace_back(size, fdp.ConsumeIntegral<uint8_t>());
        if (!stack.back().empty() && fdp.ConsumeBool()) stack.back()[0] = fdp.PickValueInArray({uint8_t{0x01}, uint8_t{0xfe}, uint8_t{0xff}});
    }
    const DeterministicChecker checker{fdp.ConsumeIntegral<uint64_t>()};
    const int64_t witness_size{fdp.ConsumeIntegralInRange<int64_t>(0, 400'000)};

    const script_verify_flags base{SCRIPT_VERIFY_LADDER_LEAF};
    const Run r{Execute(stack, leaf, base, checker, witness_size)};
    if (!conds) assert(!r.ok && r.err == SCRIPT_ERR_LADDER_MALFORMED);

    // Policy's discourage flag only refuses more.
    const Run d{Execute(stack, leaf, base | SCRIPT_VERIFY_DISCOURAGE_LADDER_RESERVED, checker, witness_size)};
    if (d.ok) assert(r.ok);
    // Flagging any set of schemes is a soft fork: it only ever voids rungs.
    static constexpr script_verify_flag_name VOIDS[]{SCRIPT_VERIFY_LADDER_VOID_SECP256K1, SCRIPT_VERIFY_LADDER_VOID_SHRINCS,
        SCRIPT_VERIFY_LADDER_VOID_P521};
    script_verify_flags voids{};
    for (const auto f : VOIDS) {
        if (fdp.ConsumeBool()) voids |= f;
    }
    const Run x{Execute(stack, leaf, base | voids, checker, witness_size)};
    if (x.ok) assert(r.ok);
}

namespace {

const std::map<std::string, std::vector<unsigned char>> POLICY_ALIASES{
    {"a", std::vector<unsigned char>(32, 0xaa)}, {"b", std::vector<unsigned char>(32, 0xbb)}, {"q", std::vector<unsigned char>(48, 0x11)},
};

//! A policy string from the grammar (sometimes slightly off), so deep compilation is reached.
std::string FuzzPolicy(FuzzedDataProvider& fdp, int depth)
{
    static constexpr const char* LEAVES[]{"pk(@a)", "pk(@b)", "pk(@q)", "batch(@q)", "older(144)", "after(500000)",
                                          "sha256(" "0000000000000000000000000000000000000000000000000000000000000000" ")",
                                          "void(secp256k1)", "!void(secp256k1)", "void(shrincs)",
                                          "multi(1,@a,@q)", "multi(2,@a,@b,@q)", "multi(3,@a)", "multi(0,@a)",
                                          "pk(@a,shrincs)", "!pk(@a)", "older(0)", "pk(@zz)", ""};
    if (depth > 4 || fdp.ConsumeIntegralInRange<int>(0, 3) == 0) return fdp.PickValueInArray(LEAVES);
    static constexpr const char* OPS[]{"or", "and", "thresh"};
    const std::string op{fdp.PickValueInArray(OPS)};
    const int n{fdp.ConsumeIntegralInRange<int>(0, 5)};
    std::string s{op + "("};
    if (op == "thresh") s += std::to_string(fdp.ConsumeIntegralInRange<int>(0, 6)) + (n ? "," : "");
    for (int i = 0; i < n; ++i) s += (i ? "," : "") + FuzzPolicy(fdp, depth + 1);
    return s + ")";
}

} // namespace

FUZZ_TARGET(ladder_policy)
{
    FuzzedDataProvider fdp{buffer.data(), buffer.size()};
    const std::string policy{fdp.ConsumeBool() ? FuzzPolicy(fdp, 0) : fdp.ConsumeRandomLengthString(400)};
    std::string error;
    const bool allow_reserved{fdp.ConsumeBool()};
    const auto c{ladder::CompilePolicy(policy, POLICY_ALIASES, error, allow_reserved)};
    if (!c) {
        assert(!error.empty());
        return;
    }
    assert(!c->leaves.empty() && c->leaves.size() <= ladder::MAX_POLICY_RUNGS);
    assert(c->controls.size() == c->leaves.size());
    for (size_t i = 0; i < c->leaves.size(); ++i) {
        const auto conds{ladder::ParseLeaf(c->leaves[i])};
        assert(conds && conds->size() <= ladder::MAX_CONDITIONS);
        assert(ComputeP2MRMerkleRoot(c->controls[i], ComputeTapleafHash(ladder::LEAF_VERSION, c->leaves[i])) == c->root);
    }
    // Decompile, compile again: same leaves (keys come back as hex), and decompile is idempotent.
    const std::string canonical{ladder::Decompile(c->leaves)};
    assert(!canonical.empty());
    const auto again{ladder::CompilePolicy(canonical, {}, error, allow_reserved)};
    assert(again && again->leaves == c->leaves && again->root == c->root);
    assert(ladder::Decompile(again->leaves) == canonical);
}
