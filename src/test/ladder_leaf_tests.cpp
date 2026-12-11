// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Ladder Leaf (PROTOTYPE): parsing, each condition, multi(k), the void(scheme) contact under the
// scheme's flag, reserved slots. SHRINCS and batch spends are covered by
// the functional test (feature_ladder_leaf.py), which signs with the BIP SHRINCS reference.

#include <crypto/sha256.h>
#include <hash.h>
#include <key.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/interpreter.h>
#include <script/ladder_leaf.h>
#include <crypto/shrincs.h>
#include <script/script.h>
#include <script/script_error.h>
#include <test/util/setup_common.h>
#include <uint256.h>

#include <boost/test/unit_test.hpp>

#include <vector>

BOOST_FIXTURE_TEST_SUITE(ladder_leaf_tests, BasicTestingSetup)

namespace {

using valtype = std::vector<unsigned char>;
constexpr CAmount AMOUNT{100'000};
constexpr script_verify_flags BASE{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT |
                                   SCRIPT_VERIFY_P2MR | SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY |
                                   SCRIPT_VERIFY_CHECKSEQUENCEVERIFY | SCRIPT_VERIFY_LADDER_LEAF};

valtype Cond(uint8_t type, const valtype& payload)
{
    valtype c{type};
    const size_t n{payload.size()}; // CompactSize length
    if (n < 253) c.push_back(uint8_t(n));
    else c.insert(c.end(), {0xfd, uint8_t(n & 0xff), uint8_t(n >> 8)});
    c.insert(c.end(), payload.begin(), payload.end());
    return c;
}

valtype Leaf(const std::vector<valtype>& conds)
{
    valtype leaf{uint8_t(conds.size())};
    for (const auto& c : conds) leaf.insert(leaf.end(), c.begin(), c.end());
    return leaf;
}

valtype WithScheme(uint8_t scheme, const valtype& rest)
{
    valtype p{scheme};
    p.insert(p.end(), rest.begin(), rest.end());
    return p;
}

valtype LE32(uint32_t v) { return {uint8_t(v), uint8_t(v >> 8), uint8_t(v >> 16), uint8_t(v >> 24)}; }

struct Spend {
    CMutableTransaction tx;
    std::vector<CTxOut> spent;
    valtype leaf, control;
    uint256 leaf_hash;

    explicit Spend(const valtype& leaf_in, uint32_t sequence = CTxIn::SEQUENCE_FINAL, uint32_t locktime = 0) : leaf{leaf_in}
    {
        leaf_hash = ComputeTapleafHash(ladder::LEAF_VERSION, leaf);
        const uint256 other{ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, CScript() << OP_FALSE)};
        tx.version = 2;
        tx.nLockTime = locktime;
        tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
        tx.vin[0].nSequence = sequence;
        tx.vout.emplace_back(AMOUNT - 1000, CScript() << OP_TRUE);
        control = {uint8_t(ladder::LEAF_VERSION | 1)};
        control.insert(control.end(), other.begin(), other.end());
        spent = {CTxOut{AMOUNT, CScript() << OP_2 << ToByteVector(ComputeTapbranchHash(leaf_hash, other))}};
    }

    //! BIP341/342 signature message for this leaf (SIGHASH_DEFAULT).
    uint256 Sighash() const
    {
        PrecomputedTransactionData txdata;
        txdata.Init(tx, std::vector<CTxOut>{spent}, /*force=*/true); // no witness yet
        ScriptExecutionData ed;
        ed.m_annex_init = true;
        ed.m_annex_present = false;
        ed.m_tapleaf_hash_init = true;
        ed.m_tapleaf_hash = leaf_hash;
        ed.m_codeseparator_pos_init = true;
        ed.m_codeseparator_pos = 0xFFFFFFFF;
        uint256 h;
        BOOST_REQUIRE(SignatureHashSchnorr(h, ed, tx, 0, SIGHASH_DEFAULT, SigVersion::TAPSCRIPT, txdata, MissingDataBehavior::ASSERT_FAIL));
        return h;
    }

    ScriptError Run(std::vector<valtype> items, script_verify_flags flags = BASE)
    {
        items.push_back(leaf);
        items.push_back(control);
        tx.vin[0].scriptWitness.stack = items;
        PrecomputedTransactionData txdata;
        txdata.Init(tx, std::vector<CTxOut>{spent});
        ScriptError err{SCRIPT_ERR_UNKNOWN_ERROR};
        MutableTransactionSignatureChecker checker(&tx, 0, AMOUNT, txdata, MissingDataBehavior::ASSERT_FAIL);
        return VerifyScript(tx.vin[0].scriptSig, spent[0].scriptPubKey, &tx.vin[0].scriptWitness, flags, checker, &err) ? SCRIPT_ERR_OK : err;
    }
};

#define CHECK_ERR(expr, want) BOOST_CHECK_EQUAL(ScriptErrorString(expr), ScriptErrorString(want))

} // namespace

BOOST_AUTO_TEST_CASE(parse_is_fail_closed)
{
    const valtype h(32, 7);
    BOOST_CHECK(ladder::ParseLeaf(Leaf({Cond(ladder::SHA256, h)})));
    BOOST_CHECK(!ladder::ParseLeaf(valtype{}));
    BOOST_CHECK(!ladder::ParseLeaf(valtype{0}));                                                   // no conditions
    BOOST_CHECK(!ladder::ParseLeaf(Leaf(std::vector<valtype>(17, Cond(ladder::SHA256, h)))));       // too many
    BOOST_CHECK(!ladder::ParseLeaf(Leaf({Cond(ladder::SHA256, valtype(31, 7))})));                 // wrong layout
    BOOST_CHECK(!ladder::ParseLeaf(Leaf({Cond(0x7f, h)})));                                        // unknown type
    BOOST_CHECK(!ladder::ParseLeaf(Leaf({Cond(ladder::SHA256 | 0x80, h)})));                       // no inverted forms
    BOOST_CHECK(!ladder::ParseLeaf(Leaf({Cond(ladder::SCHEME_VOID | 0x80, {ladder::SECP256K1})})));
    BOOST_CHECK(!ladder::ParseLeaf(Leaf({Cond(ladder::SCHEME_VOID, {0x7f})})));                    // unknown scheme
    BOOST_CHECK(!ladder::ParseLeaf(Leaf({Cond(ladder::SIG, WithScheme(ladder::SHRINCS, valtype(32)))}))); // key size
    BOOST_CHECK(!ladder::ParseLeaf(Leaf({Cond(ladder::BATCH, WithScheme(ladder::SECP256K1, valtype(32)))}))); // no secp batch
    BOOST_CHECK(!ladder::ParseLeaf(Leaf({Cond(ladder::BATCH, WithScheme(ladder::P521, valtype(32)))})));      // batch is SHRINCS only
    BOOST_CHECK(ladder::ParseLeaf(Leaf({Cond(ladder::BATCH, WithScheme(ladder::SHRINCS, valtype(32)))})));
    BOOST_CHECK(!ladder::ParseLeaf(Leaf({Cond(ladder::OLDER, {0x01, 0x00, 0x00, 0x80})})));                // disabled timelock
    BOOST_CHECK(ladder::ParseLeaf(Leaf({Cond(ladder::OLDER, {0x01, 0x00, 0x00, 0x00})})));
    auto trailing{Leaf({Cond(ladder::SHA256, h)})};
    trailing.push_back(0);
    BOOST_CHECK(!ladder::ParseLeaf(trailing));
    // At most MAX_LEAF_SIZE bytes in all: here reserved slots of 80 bytes, 16 of them fit (1 + 16 * 82
    // bytes), and a leaf one byte over the cap fails however it is made up.
    const valtype fits{Leaf(std::vector<valtype>(16, Cond(ladder::RESERVED_FIRST, valtype(80))))};
    BOOST_CHECK(ladder::ParseLeaf(fits));
    valtype over{1, ladder::SHA256, 0xfd, 0x10, 0x27}; // a 10,000-byte payload
    over.resize(over.size() + 10'000);
    BOOST_CHECK(!ladder::ParseLeaf(over));
}

BOOST_AUTO_TEST_CASE(no_annex)
{
    // A spend that would pass fails once an annex is appended.
    const valtype preimage(32, 0x42);
    valtype h(32);
    CSHA256().Write(preimage.data(), preimage.size()).Finalize(h.data());
    Spend s{Leaf({Cond(ladder::SHA256, h)})};
    CHECK_ERR(s.Run({preimage}), SCRIPT_ERR_OK);
    s.tx.vin[0].scriptWitness.stack = {preimage, s.leaf, s.control, valtype{ANNEX_TAG, 0x00}};
    PrecomputedTransactionData txdata;
    txdata.Init(s.tx, std::vector<CTxOut>{s.spent});
    ScriptError err{SCRIPT_ERR_UNKNOWN_ERROR};
    MutableTransactionSignatureChecker checker(&s.tx, 0, AMOUNT, txdata, MissingDataBehavior::ASSERT_FAIL);
    BOOST_CHECK(!VerifyScript(s.tx.vin[0].scriptSig, s.spent[0].scriptPubKey, &s.tx.vin[0].scriptWitness, BASE, checker, &err));
    CHECK_ERR(err, SCRIPT_ERR_LADDER_ANNEX);
}

BOOST_AUTO_TEST_CASE(schnorr_sig_hash_and_timelocks)
{
    CKey key;
    key.MakeNewKey(true);
    const XOnlyPubKey xpk{key.GetPubKey()};
    const valtype pk(xpk.begin(), xpk.end());
    const valtype preimage(32, 0x42);
    valtype h(32);
    CSHA256().Write(preimage.data(), preimage.size()).Finalize(h.data());

    Spend s{Leaf({Cond(ladder::SHA256, h), Cond(ladder::SIG, WithScheme(ladder::SECP256K1, pk)), Cond(ladder::OLDER, LE32(5)), Cond(ladder::AFTER, LE32(100))}),
            /*sequence=*/5, /*locktime=*/100};
    valtype sig(64);
    BOOST_REQUIRE(key.SignSchnorr(s.Sighash(), sig, nullptr, uint256::ONE));
    CHECK_ERR(s.Run({preimage, sig, {}, {}}), SCRIPT_ERR_OK);
    CHECK_ERR(s.Run({valtype(32, 0x43), sig, {}, {}}), SCRIPT_ERR_LADDER_UNSATISFIED);
    CHECK_ERR(s.Run({preimage, sig, {}}), SCRIPT_ERR_LADDER_WITNESS_COUNT);
    CHECK_ERR(s.Run({preimage, sig, {}, {1}}), SCRIPT_ERR_LADDER_WITNESS_ITEM);
    auto bad{sig};
    bad[0] ^= 1;
    CHECK_ERR(s.Run({preimage, bad, {}, {}}), SCRIPT_ERR_SCHNORR_SIG);

    // Validly signed, but the sequence is below OLDER(5) / the locktime below AFTER(100).
    Spend early{s.leaf, /*sequence=*/4, /*locktime=*/100};
    valtype sig_early(64);
    BOOST_REQUIRE(key.SignSchnorr(early.Sighash(), sig_early, nullptr, uint256::ONE));
    CHECK_ERR(early.Run({preimage, sig_early, {}, {}}), SCRIPT_ERR_UNSATISFIED_LOCKTIME);
    Spend before{s.leaf, /*sequence=*/5, /*locktime=*/99};
    valtype sig_before(64);
    BOOST_REQUIRE(key.SignSchnorr(before.Sighash(), sig_before, nullptr, uint256::ONE));
    CHECK_ERR(before.Run({preimage, sig_before, {}, {}}), SCRIPT_ERR_UNSATISFIED_LOCKTIME);
}

BOOST_AUTO_TEST_CASE(void_contact)
{
    const valtype rung{Leaf({Cond(ladder::SCHEME_VOID, {ladder::SECP256K1})})};
    const auto flagged{BASE | SCRIPT_VERIFY_LADDER_VOID_SECP256K1};
    // Holds until secp256k1 is flagged, then the rung is void.
    CHECK_ERR(Spend{rung}.Run({{}}), SCRIPT_ERR_OK);
    CHECK_ERR(Spend{rung}.Run({{}}, flagged), SCRIPT_ERR_LADDER_VOID);
    // Every scheme has its own flag, and a flag voids only its own scheme's contact.
    const std::pair<uint8_t, script_verify_flags> flags[]{
        {ladder::SECP256K1, SCRIPT_VERIFY_LADDER_VOID_SECP256K1}, {ladder::SHRINCS, SCRIPT_VERIFY_LADDER_VOID_SHRINCS},
        {ladder::P521, SCRIPT_VERIFY_LADDER_VOID_P521},
    };
    for (const auto& [scheme, flag] : flags) {
        const valtype contact{Leaf({Cond(ladder::SCHEME_VOID, {scheme})})};
        CHECK_ERR(Spend{contact}.Run({{}}), SCRIPT_ERR_OK);
        CHECK_ERR(Spend{contact}.Run({{}}, BASE | flag), SCRIPT_ERR_LADDER_VOID);
        for (const auto& [other, other_flag] : flags) {
            if (other != scheme) CHECK_ERR(Spend{contact}.Run({{}}, BASE | other_flag), SCRIPT_ERR_OK);
        }
    }
    // A scheme with no flag yet (reserved ones) holds: a later soft fork can add its flag.
    CHECK_ERR(Spend{Leaf({Cond(ladder::SCHEME_VOID, {ladder::FALCON_512})})}.Run({{}}, flagged), SCRIPT_ERR_OK);
}

BOOST_AUTO_TEST_CASE(reserved_conditions_are_soft_fork_slots)
{
    // Types 0x10..0x1f are reserved slots with fixed size limits and no meaning yet. A rung using
    // one holds, whatever else it says (here a SHA256 that would fail), but policy refuses it.
    Spend s{Leaf({Cond(ladder::RESERVED_FIRST, valtype(40, 9)), Cond(ladder::SHA256, valtype(32, 1))})};
    CHECK_ERR(s.Run({valtype(10, 1), valtype(32, 0)}), SCRIPT_ERR_OK);
    CHECK_ERR(s.Run({valtype(10, 1), valtype(32, 0)}, BASE | SCRIPT_VERIFY_DISCOURAGE_LADDER_RESERVED), SCRIPT_ERR_DISCOURAGE_LADDER_RESERVED);
    // Their size limits are enforced now, so they cannot carry more data before they mean anything.
    CHECK_ERR(s.Run({valtype(ladder::RESERVED_MAX_WITNESS_ITEM + 1, 1), valtype(32, 0)}), SCRIPT_ERR_LADDER_WITNESS_ITEM);
    BOOST_CHECK(ladder::ParseLeaf(Leaf({Cond(ladder::RESERVED_LAST, valtype(ladder::RESERVED_MAX_PAYLOAD))})));
    BOOST_CHECK(!ladder::ParseLeaf(Leaf({Cond(ladder::RESERVED_LAST, valtype(ladder::RESERVED_MAX_PAYLOAD + 1))})));
    BOOST_CHECK(!ladder::ParseLeaf(Leaf({Cond(ladder::RESERVED_LAST + 1, valtype(32))}))); // beyond the slots: unknown

    // A reserved signature scheme is not a key: a leaf naming one in SIG, BATCH or MULTI is malformed,
    // so a key that looks ordinary can never be anyone-can-spend. New schemes arrive as reserved types.
    BOOST_CHECK(!ladder::ParseLeaf(Leaf({Cond(ladder::SIG, WithScheme(ladder::SLH_DSA_128S, valtype(32, 3)))})));
    BOOST_CHECK(!ladder::ParseLeaf(Leaf({Cond(ladder::BATCH, WithScheme(ladder::ML_DSA_44, valtype(32, 3)))})));
    CHECK_ERR(Spend{Leaf({Cond(ladder::SIG, WithScheme(ladder::SLH_DSA_128S, valtype(32, 3)))})}.Run({valtype(100, 1)}), SCRIPT_ERR_LADDER_MALFORMED);
}

//! One MULTI witness slot: CompactSize length (signatures here are under 253 bytes) then the bytes.
valtype Slots(const std::vector<valtype>& sigs)
{
    valtype out;
    for (const auto& sig : sigs) {
        out.push_back(uint8_t(sig.size()));
        out.insert(out.end(), sig.begin(), sig.end());
    }
    return out;
}

BOOST_AUTO_TEST_CASE(multi_two_stateless_shrincs_fits)
{
    // A Lightning funding output: 2-of-2 SHRINCS keys, both signing stateless. The item is
    // within the size rule, so it reaches signature checking (and fails there: dummy bytes).
    valtype payload{2};
    for (int i = 0; i < 2; ++i) { payload.push_back(ladder::SHRINCS); payload.insert(payload.end(), shrincs::PUBKEY_SIZE, uint8_t(i + 1)); }
    Spend s{Leaf({Cond(ladder::MULTI, payload)})};
    valtype item;
    for (int i = 0; i < 2; ++i) { item.insert(item.end(), {0xfd, uint8_t(5777 & 0xff), uint8_t(5777 >> 8)}); item.insert(item.end(), 5777, 0xff); }
    CHECK_ERR(s.Run({item}), SCRIPT_ERR_PQ_SIG);
}

BOOST_AUTO_TEST_CASE(multi_k_of_n)
{
    std::vector<CKey> keys(3);
    valtype payload{2}; // 2 of 3
    for (auto& k : keys) {
        k.MakeNewKey(true);
        const XOnlyPubKey x{k.GetPubKey()};
        payload.push_back(ladder::SECP256K1);
        payload.insert(payload.end(), x.begin(), x.end());
    }
    Spend s{Leaf({Cond(ladder::MULTI, payload)})};
    std::vector<valtype> sig(3, valtype(64));
    for (int i = 0; i < 3; ++i) BOOST_REQUIRE(keys[i].SignSchnorr(s.Sighash(), sig[i], nullptr, uint256::ONE));

    CHECK_ERR(s.Run({Slots({sig[0], {}, sig[2]})}), SCRIPT_ERR_OK);
    CHECK_ERR(s.Run({Slots({{}, sig[1], sig[2]})}), SCRIPT_ERR_OK);
    // Exactly k signatures: one is too few, and three are refused too (no padding the witness).
    CHECK_ERR(s.Run({Slots({sig[0], {}, {}})}), SCRIPT_ERR_LADDER_UNSATISFIED);
    CHECK_ERR(s.Run({Slots({sig[0], sig[1], sig[2]})}), SCRIPT_ERR_LADDER_UNSATISFIED);
    // A signature in the wrong slot, a bad one, a missing slot or trailing bytes all fail.
    CHECK_ERR(s.Run({Slots({sig[1], {}, sig[2]})}), SCRIPT_ERR_SCHNORR_SIG);
    auto bad{sig[0]};
    bad[5] ^= 1;
    CHECK_ERR(s.Run({Slots({bad, {}, sig[2]})}), SCRIPT_ERR_SCHNORR_SIG);
    CHECK_ERR(s.Run({Slots({sig[0], {}})}), SCRIPT_ERR_LADDER_WITNESS_ITEM);
    auto trailing{Slots({sig[0], {}, sig[2]})};
    trailing.push_back(0);
    CHECK_ERR(s.Run({trailing}), SCRIPT_ERR_LADDER_WITNESS_ITEM);

    // Layout: 1 <= k <= n <= 20, known schemes, whole keys.
    auto k0{payload};
    k0[0] = 0;
    BOOST_CHECK(!ladder::ParseLeaf(Leaf({Cond(ladder::MULTI, k0)})));
    auto k4{payload};
    k4[0] = 4;
    BOOST_CHECK(!ladder::ParseLeaf(Leaf({Cond(ladder::MULTI, k4)})));
    auto cut{payload};
    cut.pop_back();
    BOOST_CHECK(!ladder::ParseLeaf(Leaf({Cond(ladder::MULTI, cut)})));
    valtype many{1};
    for (int i = 0; i < 21; ++i) {
        many.push_back(ladder::SECP256K1);
        many.insert(many.end(), 32, uint8_t(i));
    }
    valtype many_leaf{1, ladder::MULTI, 0xfd, uint8_t(many.size()), uint8_t(many.size() >> 8)};
    many_leaf.insert(many_leaf.end(), many.begin(), many.end());
    BOOST_CHECK(!ladder::ParseLeaf(many_leaf));
    many.resize(1 + 20 * 33);
    valtype twenty_leaf{1, ladder::MULTI, 0xfd, uint8_t(many.size()), uint8_t(many.size() >> 8)};
    twenty_leaf.insert(twenty_leaf.end(), many.begin(), many.end());
    BOOST_CHECK(ladder::ParseLeaf(twenty_leaf));
}

BOOST_AUTO_TEST_CASE(old_nodes_treat_the_leaf_as_unknown)
{
    // Without SCRIPT_VERIFY_LADDER_LEAF the leaf version is unknown: anything passes. That is
    // what makes the leaf itself a soft fork.
    Spend s{Leaf({Cond(ladder::SHA256, valtype(32, 1))})};
    CHECK_ERR(s.Run({valtype(32, 0)}, BASE & ~SCRIPT_VERIFY_LADDER_LEAF), SCRIPT_ERR_OK);
    CHECK_ERR(s.Run({valtype(32, 0)}), SCRIPT_ERR_LADDER_UNSATISFIED);
}

BOOST_AUTO_TEST_SUITE_END()
