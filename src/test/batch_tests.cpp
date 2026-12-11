// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// batching tests: the transaction-level rule, and full script execution of OP_CHECKSIG_PQ
// (PLACEHOLDER checksig) with batch keys in P2MR spends.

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


#include <array>
#include <optional>
#include <memory>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(batch_tests, BasicTestingSetup)

namespace {

using valtype = std::vector<unsigned char>;

uint256 Key(uint8_t b)
{
    uint256 k;
    std::fill(k.begin(), k.end(), b);
    return k;
}

//! A record; each signature authorises every input (bitmap all ones) unless `authorised` is given.
BatchRecord Rec(std::vector<uint256> claims, std::vector<uint256> provides, valtype authorised = valtype(4, 0xff))
{
    BatchRecord r{std::move(claims), {}};
    for (const auto& k : provides) r.provides.push_back({k, authorised});
    return r;
}

valtype Bitmap(size_t n_inputs, std::initializer_list<size_t> set)
{
    valtype b((n_inputs + 7) / 8, 0);
    for (size_t i : set) b[i / 8] |= 1 << (i % 8);
    return b;
}

//! A deterministic SHRINCS key pair K (balanced depth-6 tree: 64 stateful signatures, then the
//! signer falls back to stateless ones).
struct PQKey {
    shrincs::SecKey sk;
    valtype pk;
    std::unique_ptr<shrincs::StatefulSigner> signer;
    mutable uint64_t ctr{0};
    explicit PQKey(uint8_t seed_byte)
    {
        const auto keys{shrincs::KeyGen(valtype(48, seed_byte), shrincs::SHAPE_BALANCED, 6)};
        assert(keys);
        sk = keys->first;
        pk.assign(keys->second.begin(), keys->second.end());
        signer = std::make_unique<shrincs::StatefulSigner>(sk);
    }
    valtype Sign(const uint256& msg) const { return signer->Sign(ctr++, msg, {}); }
    //! The batch key, BATCH_KEY_TYPE || SHA256(K).
    valtype BatchKey() const
    {
        const uint256 id{BatchKeyId(pk)};
        valtype bk{BATCH_KEY_TYPE};
        bk.insert(bk.end(), id.begin(), id.end());
        return bk;
    }
};

//! A P2MR output with the leaf <batch key> OP_CHECKSIG_PQ and a per-address blinding sibling
//! (BIP 360 v0.12.0 made depth-zero trees anyone-can-spend; v0.13.0 runs them).
struct Output {
    CScript leaf;
    uint256 leaf_hash, blind;
    CScript spk;
    Output(const PQKey& key, uint8_t nonce) : leaf{CScript() << key.BatchKey() << OP_CHECKSIG_PQ}, blind{Key(nonce)}
    {
        leaf_hash = ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, leaf);
        spk = CScript() << OP_2 << ToByteVector(ComputeTapbranchHash(leaf_hash, blind));
    }
    valtype Control() const
    {
        valtype c{static_cast<unsigned char>(TAPROOT_LEAF_TAPSCRIPT | 1)};
        c.insert(c.end(), blind.begin(), blind.end());
        return c;
    }
};

constexpr CAmount AMOUNT{100'000};

//! A transaction spending `outputs` (one input each) to a single output.
struct Spend {
    CMutableTransaction tx;
    std::vector<const Output*> outs;
    std::vector<CTxOut> spent;
    explicit Spend(const std::vector<const Output*>& outputs, uint8_t txid_byte = 1) : outs{outputs}
    {
        tx.version = 2;
        for (size_t i = 0; i < outputs.size(); ++i) {
            tx.vin.emplace_back(COutPoint{Txid::FromUint256(Key(txid_byte)), static_cast<uint32_t>(i)});
            spent.emplace_back(AMOUNT, outputs[i]->spk);
        }
        tx.vout.emplace_back(AMOUNT * outputs.size() - 1000, CScript() << OP_TRUE);
    }
    //! K's whole-transaction signature for input `in`, authorising `authorised` (default: all inputs).
    valtype Sign(const PQKey& key, uint32_t in = 0, std::optional<valtype> authorised = {}) const
    {
        valtype bitmap{authorised.value_or(valtype((tx.vin.size() + 7) / 8, 0))};
        if (!authorised) for (size_t i = 0; i < tx.vin.size(); ++i) bitmap[i / 8] |= 1 << (i % 8);
        // The signature commits to the leaves the covered inputs reveal: sign over a copy whose
        // witnesses already end in each input's leaf and control block.
        CMutableTransaction shaped{tx};
        for (size_t i = 0; i < shaped.vin.size(); ++i) {
            shaped.vin[i].scriptWitness.stack = {valtype{BATCH_CLAIM}, valtype(outs[i]->leaf.begin(), outs[i]->leaf.end()), outs[i]->Control()};
        }
        PrecomputedTransactionData d;
        d.Init(shaped, std::vector<CTxOut>{spent}, /*force=*/true);
        valtype sig{key.pk};
        const valtype s{key.Sign(SignatureHashAllTx(shaped, d, in, bitmap))};
        sig.insert(sig.end(), s.begin(), s.end());
        sig.insert(sig.end(), bitmap.begin(), bitmap.end());
        return sig;
    }
    void Witness(unsigned int in, const valtype& sig)
    {
        tx.vin[in].scriptWitness.stack = {sig, valtype(outs[in]->leaf.begin(), outs[in]->leaf.end()), outs[in]->Control()};
    }
    void Batched(unsigned int in) { Witness(in, valtype{BATCH_CLAIM}); }
};

constexpr script_verify_flags FLAGS{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT | SCRIPT_VERIFY_P2MR | SCRIPT_VERIFY_PQSIG | SCRIPT_VERIFY_BATCH};

struct Outcome {
    std::vector<ScriptError> input_errors; //!< SCRIPT_ERR_OK for inputs that passed
    std::optional<BatchResult> batch_result;          //!< set only if every input passed
};

//! What CheckInputScripts does: run every input's script, then the transaction-level rule.
Outcome Verify(const CMutableTransaction& tx, const std::vector<CTxOut>& spent, script_verify_flags flags = FLAGS)
{
    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::vector<CTxOut>{spent});
    txdata.m_batch_records.assign(tx.vin.size(), BatchRecord{});
    Outcome out;
    bool all_ok{true};
    for (unsigned int i = 0; i < tx.vin.size(); ++i) {
        ScriptError err{SCRIPT_ERR_UNKNOWN_ERROR};
        MutableTransactionSignatureChecker checker(&tx, i, spent[i].nValue, txdata, MissingDataBehavior::ASSERT_FAIL);
        const bool ok = VerifyScript(tx.vin[i].scriptSig, spent[i].scriptPubKey, &tx.vin[i].scriptWitness, flags, checker, &err);
        out.input_errors.push_back(ok ? SCRIPT_ERR_OK : err);
        all_ok &= ok;
    }
    if (all_ok) out.batch_result = CheckBatchTransaction(txdata.m_batch_records);
    return out;
}

void CheckValid(const Outcome& o)
{
    for (ScriptError e : o.input_errors) BOOST_CHECK_EQUAL(ScriptErrorString(e), ScriptErrorString(SCRIPT_ERR_OK));
    BOOST_REQUIRE(o.batch_result.has_value());
    BOOST_CHECK_EQUAL(BatchResultString(*o.batch_result), BatchResultString(BatchResult::OK));
}
void CheckRule(const Outcome& o, BatchResult want)
{
    BOOST_REQUIRE(o.batch_result.has_value());
    BOOST_CHECK_EQUAL(BatchResultString(*o.batch_result), BatchResultString(want));
}
void CheckError(const Outcome& o, unsigned int in, ScriptError want)
{
    BOOST_CHECK_EQUAL(ScriptErrorString(o.input_errors.at(in)), ScriptErrorString(want));
}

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
    return Verify(tx, spent, flags).input_errors[0];
}

} // namespace

BOOST_AUTO_TEST_CASE(batch_transaction_rule)
{
    const uint256 a{Key(0xaa)}, b{Key(0xbb)};
    using R = BatchResult;
    auto check = [](std::vector<BatchRecord> recs, R want) {
        BOOST_CHECK_EQUAL(BatchResultString(CheckBatchTransaction(recs)), BatchResultString(want));
    };
    check({}, R::OK);
    check({Rec({}, {a})}, R::OK);                              // plain ALL_TX signature, no claims
    check({Rec({}, {a}), Rec({a}, {}), Rec({a}, {})}, R::OK);  // one signature, two batched inputs
    check({Rec({a}, {}), Rec({}, {a})}, R::OK);                // signature need not be first (its index is signed)
    check({Rec({a}, {})}, R::MISSING_SIGNATURE);
    check({Rec({}, {b}), Rec({a}, {})}, R::MISSING_SIGNATURE); // signature by another key
    check({Rec({}, {a}), Rec({}, {a})}, R::DUPLICATE_SIGNATURE); // two signatures by one key, even unclaimed
    check({Rec({}, {a}), Rec({a}, {}), Rec({}, {a})}, R::DUPLICATE_SIGNATURE);
    check({Rec({}, {a, a})}, R::DUPLICATE_SIGNATURE);          // twice in one input
    check({Rec({a}, {a})}, R::OK);                             // one input both signs and claims
    check({Rec({}, {a}), Rec({}, {b}), Rec({a, b}, {})}, R::OK); // two keys (two windows)
    // Authorisation: the signature lists the inputs it covers.
    check({Rec({}, {a}, Bitmap(3, {0, 1})), Rec({a}, {}), Rec({a}, {})}, R::NOT_AUTHORISED);
    check({Rec({}, {a}, Bitmap(3, {0, 2})), Rec({}, {}), Rec({a}, {})}, R::OK);
    check({Rec({}, {a}, valtype{}), Rec({a}, {})}, R::NOT_AUTHORISED); // short bitmap: bit absent
}

BOOST_AUTO_TEST_CASE(batch_batched_spend)
{
    const PQKey key{0x01};
    const Output o0{key, 0x10}, o1{key, 0x11}, o2{key, 0x12};
    Spend s{{&o0, &o1, &o2}};
    const valtype sig{s.Sign(key)};
    s.Witness(0, sig);
    s.Batched(1);
    s.Batched(2);
    CheckValid(Verify(s.tx, s.spent));
    BOOST_CHECK_LT(GetSerializeSize(s.tx.vin[1].scriptWitness.stack), 80U); // 1-byte signature + leaf + control

    // The signature may sit in any input, signed for that index.
    Spend later{s};
    later.Batched(0);
    later.Witness(2, s.Sign(key, 2));
    CheckValid(Verify(later.tx, later.spent));

    // Moved by a third party: its index is signed.
    Spend moved{s};
    moved.Batched(0);
    moved.Witness(1, sig);
    CheckError(Verify(moved.tx, moved.spent), 1, SCRIPT_ERR_PQ_SIG);

    // Copied into a batched input (inflating the transaction): wrong index.
    Spend copied{s};
    copied.Witness(1, sig);
    CheckError(Verify(copied.tx, copied.spent), 1, SCRIPT_ERR_PQ_SIG);

    // Even K signing twice: one signature per key per transaction.
    Spend twice{s};
    twice.Witness(1, s.Sign(key, 1));
    CheckRule(Verify(twice.tx, twice.spent), BatchResult::DUPLICATE_SIGNATURE);

    // No full signature anywhere.
    Spend none{s};
    none.Batched(0);
    CheckRule(Verify(none.tx, none.spent), BatchResult::MISSING_SIGNATURE);
}

BOOST_AUTO_TEST_CASE(batch_signature_binds_the_whole_transaction)
{
    const PQKey key{0x02};
    const Output o0{key, 0x20}, o1{key, 0x21}, o2{key, 0x22};
    Spend s{{&o0, &o1}};
    s.Witness(0, s.Sign(key));
    s.Batched(1);
    CheckValid(Verify(s.tx, s.spent));

    Spend out_changed{s};
    out_changed.tx.vout[0].nValue -= 1;
    CheckError(Verify(out_changed.tx, out_changed.spent), 0, SCRIPT_ERR_PQ_SIG);

    // An annex on a batched input (which has no signature of its own), or on the signing input,
    // is refused: inputs using the batch rule carry no annex.
    Spend annexed{s};
    annexed.tx.vin[1].scriptWitness.stack.push_back(valtype{ANNEX_TAG, 0x01});
    CheckError(Verify(annexed.tx, annexed.spent), 1, SCRIPT_ERR_BATCH_ANNEX);
    Spend annexed0{s};
    annexed0.tx.vin[0].scriptWitness.stack.push_back(valtype{ANNEX_TAG, 0x01});
    CheckError(Verify(annexed0.tx, annexed0.spent), 0, SCRIPT_ERR_BATCH_ANNEX);

    // Replay in another transaction.
    Spend other{{&o0, &o1}, /*txid_byte=*/2};
    other.Witness(0, s.tx.vin[0].scriptWitness.stack[0]);
    other.Batched(1);
    CheckError(Verify(other.tx, other.spent), 0, SCRIPT_ERR_PQ_SIG);

    // Coinjoin/payjoin theft: a counterparty adds another of K's coins; K authorised inputs 0 and 1 only.
    Spend theft{{&o0, &o1, &o2}};
    theft.Witness(0, theft.Sign(key, 0, Bitmap(3, {0, 1})));
    theft.Batched(1);
    theft.Batched(2);
    CheckRule(Verify(theft.tx, theft.spent), BatchResult::NOT_AUTHORISED);

    // Another key's signature does not cover K's batched input.
    const PQKey other_key{0x03};
    const Output foreign{other_key, 0x30};
    Spend mixed{{&foreign, &o1}};
    mixed.Witness(0, mixed.Sign(other_key));
    mixed.Batched(1);
    CheckRule(Verify(mixed.tx, mixed.spent), BatchResult::MISSING_SIGNATURE);
}

BOOST_AUTO_TEST_CASE(batch_signature_encoding)
{
    const PQKey key{0x04}, other{0x05};
    const Output o0{key, 0x40}, o1{key, 0x41};
    Spend s{{&o0, &o1}};
    s.Batched(1);

    // K that does not hash to the batch key.
    s.Witness(0, s.Sign(other));
    CheckError(Verify(s.tx, s.spent), 0, SCRIPT_ERR_PQ_SIG);
    // Wrong length (bitmap missing) and a 1-byte signature other than BATCH_CLAIM.
    valtype short_sig{s.Sign(key)};
    short_sig.pop_back();
    s.Witness(0, short_sig);
    CheckError(Verify(s.tx, s.spent), 0, SCRIPT_ERR_PQ_SIG_SIZE);
    s.Witness(0, valtype{0x02});
    CheckError(Verify(s.tx, s.spent), 0, SCRIPT_ERR_PQ_SIG_SIZE);
    // Bitmap: unused bits set, own bit missing.
    for (const valtype& bitmap : {valtype{0x07}, valtype{0x02}}) {
        valtype sig{s.Sign(key)};
        sig.back() = bitmap[0];
        s.Witness(0, sig);
        CheckError(Verify(s.tx, s.spent), 0, SCRIPT_ERR_BATCH_BITMAP);
    }
    // Empty signature: false, as in BIP342.
    s.Witness(0, valtype{});
    CheckError(Verify(s.tx, s.spent), 0, SCRIPT_ERR_EVAL_FALSE);
}

BOOST_AUTO_TEST_CASE(batch_soft_fork_properties)
{
    const PQKey key{0x06};
    const Output o0{key, 0x60};
    Spend s{{&o0}};
    s.Batched(0); // a claim with no signature anywhere

    CheckRule(Verify(s.tx, s.spent), BatchResult::MISSING_SIGNATURE);
    // Nodes with only the post-quantum checksig: an unknown key type, which succeeds (BIP342 hook).
    const script_verify_flags pq_only{FLAGS & ~script_verify_flags{SCRIPT_VERIFY_BATCH}};
    CheckValid(Verify(s.tx, s.spent, pq_only));
    CheckError(Verify(s.tx, s.spent, pq_only | SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PUBKEYTYPE), 0, SCRIPT_ERR_DISCOURAGE_UPGRADABLE_PUBKEYTYPE);
    // ... and K's full signature (a large element) is accepted by those nodes too.
    s.Witness(0, s.Sign(key));
    CheckValid(Verify(s.tx, s.spent, pq_only));
}

BOOST_AUTO_TEST_CASE(batch_batch_key_only_in_template)
{
    const PQKey key{0x07};
    // A batch key in any other leaf fails (a future opcode there could otherwise change what old and
    // new nodes record).
    const CScript extended = CScript() << key.BatchKey() << OP_CHECKSIG_PQ << OP_NOP;
    BOOST_CHECK_EQUAL(ScriptErrorString(SpendLeaf(extended, {valtype{BATCH_CLAIM}})), ScriptErrorString(SCRIPT_ERR_BATCH_TEMPLATE));
    // Large elements only as the single element of a <pubkey> OP_CHECKSIG_PQ leaf (hashing DoS).
    const CScript hasher = CScript() << OP_SHA256 << OP_DROP << OP_0 << OP_IF << OP_CHECKSIG_PQ << OP_ENDIF << OP_TRUE;
    BOOST_CHECK_EQUAL(ScriptErrorString(SpendLeaf(hasher, {valtype(600, 1)})), ScriptErrorString(SCRIPT_ERR_PUSH_SIZE));
    const CScript leaf = CScript() << key.BatchKey() << OP_CHECKSIG_PQ;
    BOOST_CHECK_EQUAL(ScriptErrorString(SpendLeaf(leaf, {valtype(1, 1), valtype(600, 1)})), ScriptErrorString(SCRIPT_ERR_PUSH_SIZE));
}

BOOST_AUTO_TEST_SUITE_END()
