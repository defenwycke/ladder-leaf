// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// PLACEHOLDER post-quantum checksig tests: OP_CHECKSIG_PQ behaving like BIP342's OP_CHECKSIG in
// P2MR leaves, with SHRINCS (48-byte) keys. SHRINCS itself is tested in shrincs_tests.

#include <hash.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <crypto/shrincs.h>
#include <script/script.h>
#include <script/script_error.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <univalue.h>

#include <array>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(pqsig_tests, BasicTestingSetup)

namespace {

using valtype = std::vector<unsigned char>;

uint256 Key(uint8_t b)
{
    uint256 k;
    std::fill(k.begin(), k.end(), b);
    return k;
}

constexpr CAmount AMOUNT{100'000};
constexpr script_verify_flags FLAGS{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT | SCRIPT_VERIFY_P2MR | SCRIPT_VERIFY_PQSIG};

//! Spends a one-input P2MR output through `leaf` (sibling OP_FALSE) with the given stack items.
ScriptError SpendLeaf(const CScript& leaf, std::vector<valtype> items, script_verify_flags flags = FLAGS)
{
    const uint256 leaf_hash = ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, leaf);
    const uint256 other = ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, CScript() << OP_FALSE);
    CMutableTransaction tx;
    tx.version = 2;
    tx.vin.emplace_back(COutPoint{Txid::FromUint256(Key(12)), 0});
    tx.vout.emplace_back(AMOUNT - 1000, CScript() << OP_TRUE);
    valtype control{static_cast<unsigned char>(TAPROOT_LEAF_TAPSCRIPT | 1)};
    control.insert(control.end(), other.begin(), other.end());
    items.emplace_back(leaf.begin(), leaf.end());
    items.push_back(control);
    tx.vin[0].scriptWitness.stack = items;
    const std::vector<CTxOut> spent{CTxOut{AMOUNT, CScript() << OP_2 << ToByteVector(ComputeTapbranchHash(leaf_hash, other))}};
    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::vector<CTxOut>{spent});
    ScriptError err{SCRIPT_ERR_UNKNOWN_ERROR};
    MutableTransactionSignatureChecker checker(&tx, 0, AMOUNT, txdata, MissingDataBehavior::ASSERT_FAIL);
    return VerifyScript(tx.vin[0].scriptSig, spent[0].scriptPubKey, &tx.vin[0].scriptWitness, flags, checker, &err) ? SCRIPT_ERR_OK : err;
}

} // namespace

BOOST_AUTO_TEST_CASE(placeholder_checksig_is_bip342_like)
{
    // Unknown key types succeed with a non-empty signature, as in BIP342.
    const CScript pk20 = CScript() << valtype(20, 2) << OP_CHECKSIG_PQ;
    BOOST_CHECK_EQUAL(ScriptErrorString(SpendLeaf(pk20, {valtype(64, 1)})), ScriptErrorString(SCRIPT_ERR_OK));
    BOOST_CHECK_EQUAL(ScriptErrorString(SpendLeaf(pk20, {valtype{}})), ScriptErrorString(SCRIPT_ERR_EVAL_FALSE));
    BOOST_CHECK_EQUAL(ScriptErrorString(SpendLeaf(CScript() << valtype{} << OP_CHECKSIG_PQ, {valtype(1, 1)})), ScriptErrorString(SCRIPT_ERR_PQ_PUBKEY_SIZE));
    // A 32-byte key is now an unknown key type too (SLH-DSA was removed; SHRINCS is the scheme).
    BOOST_CHECK_EQUAL(ScriptErrorString(SpendLeaf(CScript() << valtype(32, 8) << OP_CHECKSIG_PQ, {valtype(64, 1)})), ScriptErrorString(SCRIPT_ERR_OK));
    // A 48-byte SHRINCS key: wrong-size and invalid signatures fail.
    const auto keys{shrincs::KeyGen(valtype(48, 0x08), shrincs::SHAPE_BALANCED, 2)};
    BOOST_REQUIRE(keys);
    const CScript pk48 = CScript() << valtype(keys->second.begin(), keys->second.end()) << OP_CHECKSIG_PQ;
    BOOST_CHECK_EQUAL(ScriptErrorString(SpendLeaf(pk48, {valtype(64, 1)})), ScriptErrorString(SCRIPT_ERR_PQ_SIG_SIZE));
    // The indicator byte fixes the exact length: 0xfe means a 548-byte signature.
    BOOST_CHECK_EQUAL(ScriptErrorString(SpendLeaf(pk48, {valtype(shrincs::STATEFUL_MIN_SIZE + 48, 0xfe)})), ScriptErrorString(SCRIPT_ERR_PQ_SIG_SIZE));
    BOOST_CHECK_EQUAL(ScriptErrorString(SpendLeaf(pk48, {valtype(shrincs::STATEFUL_MIN_SIZE, 0xfe)})), ScriptErrorString(SCRIPT_ERR_PQ_SIG));
    BOOST_CHECK_EQUAL(ScriptErrorString(SpendLeaf(pk48, {valtype(shrincs::STATELESS_SIZE, 0xff)})), ScriptErrorString(SCRIPT_ERR_PQ_SIG));
    // The stateless weight (700) is charged: a short witness cannot afford it.
    BOOST_CHECK_EQUAL(ScriptErrorString(SpendLeaf(pk48, {valtype(100, 0xff)})), ScriptErrorString(SCRIPT_ERR_TAPSCRIPT_VALIDATION_WEIGHT));
}

BOOST_AUTO_TEST_CASE(placeholder_large_elements_only_in_template)
{
    // Only the single element of a <pubkey> OP_CHECKSIG_PQ leaf may exceed 520 bytes (no hashing DoS).
    const CScript hasher = CScript() << OP_SHA256 << OP_DROP << OP_0 << OP_IF << OP_CHECKSIG_PQ << OP_ENDIF << OP_TRUE;
    BOOST_CHECK_EQUAL(ScriptErrorString(SpendLeaf(hasher, {valtype(600, 1)})), ScriptErrorString(SCRIPT_ERR_PUSH_SIZE));
    const CScript leaf = CScript() << valtype(33, 3) << OP_CHECKSIG_PQ;
    BOOST_CHECK_EQUAL(ScriptErrorString(SpendLeaf(leaf, {valtype(5800, 1)})), ScriptErrorString(SCRIPT_ERR_OK)); // any key type
    BOOST_CHECK_EQUAL(ScriptErrorString(SpendLeaf(leaf, {valtype(1, 1), valtype(600, 1)})), ScriptErrorString(SCRIPT_ERR_PUSH_SIZE));
}

BOOST_AUTO_TEST_SUITE_END()
