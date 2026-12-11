// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

// batching benchmarks: BIP340 verification (the baseline the SHRINCS weights in bench/shrincs.cpp are
// scaled from), full script verification of a P2MR anchor input and of a batched input, and the
// transaction-level rule.

#include <bench/bench.h>
#include <key.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/interpreter.h>
#include <crypto/shrincs.h>
#include <script/script.h>
#include <script/sigcache.h>
#include <uint256.h>

#include <array>
#include <cassert>
#include <vector>

namespace {

using valtype = std::vector<unsigned char>;

//! A SHRINCS key K (balanced depth-6 tree, stateful signatures).
struct PQFixture {
    shrincs::SecKey sk;
    valtype pk;
    PQFixture()
    {
        const auto keys{shrincs::KeyGen(valtype(48, 0x5a), shrincs::SHAPE_BALANCED, 6)};
        assert(keys);
        sk = keys->first;
        pk.assign(keys->second.begin(), keys->second.end());
    }
    valtype Sign(const uint256& msg) const { return shrincs::StatefulSigner{sk}.Sign(0, msg, {}); }
};

//! A P2MR spend of `n` coins with the leaf <batch key> OP_CHECKSIG_PQ (plus a blinding sibling)
//! under one key; input 0 carries K's whole-transaction signature, the others are batched.
struct BatchSpend {
    CMutableTransaction tx;
    std::vector<CTxOut> spent;
    CScript leaf;
    explicit BatchSpend(const PQFixture& key, size_t n)
    {
        const uint256 id{BatchKeyId(key.pk)};
        valtype bk{BATCH_KEY_TYPE};
        bk.insert(bk.end(), id.begin(), id.end());
        leaf = CScript() << bk << OP_CHECKSIG_PQ;
        const uint256 hl = ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, leaf);
        const uint256 blind{uint256::ONE};
        const CScript spk = CScript() << OP_2 << ToByteVector(ComputeTapbranchHash(hl, blind));
        tx.version = 2;
        for (size_t i = 0; i < n; ++i) {
            tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), static_cast<uint32_t>(i)});
            spent.emplace_back(100'000, spk);
        }
        tx.vout.emplace_back(100'000 * n - 1000, CScript() << OP_TRUE);
        valtype control{static_cast<unsigned char>(TAPROOT_LEAF_TAPSCRIPT | 1)};
        control.insert(control.end(), blind.begin(), blind.end());
        // The signature commits to the revealed leaves: set them first, then sign.
        for (size_t i = 0; i < n; ++i) {
            tx.vin[i].scriptWitness.stack = {valtype{BATCH_CLAIM}, valtype(leaf.begin(), leaf.end()), control};
        }
        PrecomputedTransactionData d;
        d.Init(tx, std::vector<CTxOut>{spent}, /*force=*/true);
        valtype bitmap((n + 7) / 8, 0);
        for (size_t i = 0; i < n; ++i) bitmap[i / 8] |= 1 << (i % 8);
        valtype sig{key.pk};
        const valtype s{key.Sign(SignatureHashAllTx(tx, d, 0, bitmap))};
        sig.insert(sig.end(), s.begin(), s.end());
        sig.insert(sig.end(), bitmap.begin(), bitmap.end());
        tx.vin[0].scriptWitness.stack[0] = sig;
    }
};

constexpr script_verify_flags FLAGS{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT | SCRIPT_VERIFY_P2MR | SCRIPT_VERIFY_PQSIG | SCRIPT_VERIFY_BATCH};

//! Verify one input's script of a BatchSpend, as a script check thread would.
bool VerifyInput(const BatchSpend& s, PrecomputedTransactionData& txdata, unsigned int in)
{
    MutableTransactionSignatureChecker checker(&s.tx, in, s.spent[in].nValue, txdata, MissingDataBehavior::ASSERT_FAIL);
    return VerifyScript(s.tx.vin[in].scriptSig, s.spent[in].scriptPubKey, &s.tx.vin[in].scriptWitness, FLAGS, checker, nullptr);
}

} // namespace

static void SchnorrVerifyBIP340(benchmark::Bench& bench)
{
    ECC_Context ecc_context{};
    CKey key;
    key.MakeNewKey(/*fCompressed=*/true);
    const XOnlyPubKey pk{key.GetPubKey()};
    const uint256 msg{uint256::ONE};
    std::array<unsigned char, 64> sig;
    assert(key.SignSchnorr(msg, sig, /*merkle_root=*/nullptr, uint256::ZERO));
    bench.run([&] { assert(pk.VerifySchnorr(msg, sig)); });
}

static void VerifyScriptP2MR_BatchAnchor(benchmark::Bench& bench)
{
    const PQFixture key;
    const BatchSpend s{key, 2};
    PrecomputedTransactionData txdata;
    txdata.Init(s.tx, std::vector<CTxOut>{s.spent});
    txdata.m_batch_records.assign(s.tx.vin.size(), BatchRecord{});
    bench.run([&] {
        txdata.m_batch_records[0] = BatchRecord{};
        assert(VerifyInput(s, txdata, 0));
    });
}

static void VerifyScriptP2MR_BatchAnchorCached(benchmark::Bench& bench)
{
    // The anchor input again, through the signature cache, after the first check stored it
    // (what mempool acceptance's second, consensus-flags pass and block validation see).
    const PQFixture key;
    const BatchSpend s{key, 2};
    PrecomputedTransactionData txdata;
    txdata.Init(s.tx, std::vector<CTxOut>{s.spent});
    txdata.m_batch_records.assign(s.tx.vin.size(), BatchRecord{});
    SignatureCache cache{DEFAULT_SIGNATURE_CACHE_BYTES};
    const CTransaction tx{s.tx};
    auto check = [&](bool store) {
        txdata.m_batch_records[0] = BatchRecord{};
        CachingTransactionSignatureChecker checker(&tx, 0, s.spent[0].nValue, store, cache, txdata);
        return VerifyScript(tx.vin[0].scriptSig, s.spent[0].scriptPubKey, &tx.vin[0].scriptWitness, FLAGS, checker, nullptr);
    };
    assert(check(/*store=*/true));
    bench.run([&] { assert(check(/*store=*/true)); });
}

static void VerifyScriptP2MR_BatchBatched(benchmark::Bench& bench)
{
    const PQFixture key;
    const BatchSpend s{key, 2};
    PrecomputedTransactionData txdata;
    txdata.Init(s.tx, std::vector<CTxOut>{s.spent});
    txdata.m_batch_records.assign(s.tx.vin.size(), BatchRecord{});
    bench.run([&] {
        txdata.m_batch_records[1] = BatchRecord{};
        assert(VerifyInput(s, txdata, 1));
    });
}

static void CheckBatchTransaction1000Inputs(benchmark::Bench& bench)
{
    // 1000 inputs, ten keys, each signed once and claimed by 99 inputs it authorises.
    std::vector<BatchRecord> records(1000);
    const std::vector<unsigned char> all(125, 0xff);
    for (size_t i = 0; i < records.size(); ++i) {
        uint256 k;
        std::fill(k.begin(), k.end(), static_cast<unsigned char>(i / 100));
        if (i % 100 == 0) records[i].provides.push_back({k, all}); else records[i].claims.push_back(k);
    }
    bench.run([&] { assert(CheckBatchTransaction(records) == BatchResult::OK); });
}

static void CheckBatchTransactionManyClaims(benchmark::Bench& bench)
{
    // Rule cost with many records: 250 signed keys, 100,000 claims spread over them (far more than
    // validation weight allows in practice).
    std::vector<BatchRecord> records(251);
    const std::vector<unsigned char> all(32, 0xff);
    for (size_t i = 0; i < 250; ++i) {
        uint256 k;
        k.data()[0] = i & 0xff;
        k.data()[1] = i >> 8;
        records[i].provides.push_back({k, all});
        for (size_t j = 0; j < 400; ++j) records[250].claims.push_back(k);
    }
    bench.run([&] { assert(CheckBatchTransaction(records) == BatchResult::OK); });
}

BENCHMARK(SchnorrVerifyBIP340);
BENCHMARK(VerifyScriptP2MR_BatchAnchor);
BENCHMARK(VerifyScriptP2MR_BatchAnchorCached);
BENCHMARK(VerifyScriptP2MR_BatchBatched);
BENCHMARK(CheckBatchTransaction1000Inputs);
BENCHMARK(CheckBatchTransactionManyClaims);
