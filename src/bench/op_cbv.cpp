// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

// OP_CBV benchmarks: raw SLH-DSA-SHA2-128s and BIP340 verification on the same
// machine (the basis for VALIDATION_WEIGHT_PER_PQ_SIGOP), full script verification of a P2MR
// anchor input and of a batched input, and the transaction-level rule.

#include <bench/bench.h>
#include <key.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/interpreter.h>
#include <script/pqsig.h>
#include <script/script.h>
#include <script/sigcache.h>
#include <uint256.h>

#include <array>
#include <cassert>
#include <vector>

namespace {

using valtype = std::vector<unsigned char>;

struct PQFixture {
    valtype sk, pk;
    PQFixture()
    {
        std::array<unsigned char, 48> seed;
        seed.fill(0x5a);
        std::tie(sk, pk) = pqsig::KeygenSLHDSA128s(seed);
    }
};

//! A P2MR spend of `n` coins with the leaf <batch key> OP_CHECKSIG_PQ (plus a blinding sibling)
//! under one key; input 0 carries K's whole-transaction signature, the others are batched.
struct CBVSpend {
    CMutableTransaction tx;
    std::vector<CTxOut> spent;
    CScript leaf;
    explicit CBVSpend(const PQFixture& key, size_t n)
    {
        const uint256 id{CBVKeyId(key.pk)};
        valtype bk{CBV_BATCH_KEY_TYPE};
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
        PrecomputedTransactionData d;
        d.Init(tx, std::vector<CTxOut>{spent}, /*force=*/true);
        valtype bitmap((n + 7) / 8, 0);
        for (size_t i = 0; i < n; ++i) bitmap[i / 8] |= 1 << (i % 8);
        valtype sig{key.pk};
        const valtype s{pqsig::SignSLHDSA128s(key.sk, SignatureHashAllTx(tx, d, 0, bitmap))};
        sig.insert(sig.end(), s.begin(), s.end());
        sig.insert(sig.end(), bitmap.begin(), bitmap.end());
        valtype control{static_cast<unsigned char>(TAPROOT_LEAF_TAPSCRIPT | 1)};
        control.insert(control.end(), blind.begin(), blind.end());
        for (size_t i = 0; i < n; ++i) {
            tx.vin[i].scriptWitness.stack = {i == 0 ? sig : valtype{CBV_BATCHED}, valtype(leaf.begin(), leaf.end()), control};
        }
    }
};

constexpr script_verify_flags FLAGS{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT | SCRIPT_VERIFY_P2MR | SCRIPT_VERIFY_PQSIG | SCRIPT_VERIFY_CBV};

//! Verify one input's script of a CBVSpend, as a script check thread would.
bool VerifyInput(const CBVSpend& s, PrecomputedTransactionData& txdata, unsigned int in)
{
    MutableTransactionSignatureChecker checker(&s.tx, in, s.spent[in].nValue, txdata, MissingDataBehavior::ASSERT_FAIL);
    return VerifyScript(s.tx.vin[in].scriptSig, s.spent[in].scriptPubKey, &s.tx.vin[in].scriptWitness, FLAGS, checker, nullptr);
}

} // namespace

static void PQVerifySLHDSA128s(benchmark::Bench& bench)
{
    const PQFixture key;
    const uint256 msg{uint256::ONE};
    const valtype sig{pqsig::SignSLHDSA128s(key.sk, msg)};
    bench.run([&] { assert(pqsig::VerifySLHDSA128s(key.pk, sig, msg)); });
}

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

static void VerifyScriptP2MR_CBVAnchor(benchmark::Bench& bench)
{
    const PQFixture key;
    const CBVSpend s{key, 2};
    PrecomputedTransactionData txdata;
    txdata.Init(s.tx, std::vector<CTxOut>{s.spent});
    txdata.m_cbv_records.assign(s.tx.vin.size(), CBVRecord{});
    bench.run([&] {
        txdata.m_cbv_records[0] = CBVRecord{};
        assert(VerifyInput(s, txdata, 0));
    });
}

static void VerifyScriptP2MR_CBVAnchorCached(benchmark::Bench& bench)
{
    // The anchor input again, through the signature cache, after the first check stored it
    // (what mempool acceptance's second, consensus-flags pass and block validation see).
    const PQFixture key;
    const CBVSpend s{key, 2};
    PrecomputedTransactionData txdata;
    txdata.Init(s.tx, std::vector<CTxOut>{s.spent});
    txdata.m_cbv_records.assign(s.tx.vin.size(), CBVRecord{});
    SignatureCache cache{DEFAULT_SIGNATURE_CACHE_BYTES};
    const CTransaction tx{s.tx};
    auto check = [&](bool store) {
        txdata.m_cbv_records[0] = CBVRecord{};
        CachingTransactionSignatureChecker checker(&tx, 0, s.spent[0].nValue, store, cache, txdata);
        return VerifyScript(tx.vin[0].scriptSig, s.spent[0].scriptPubKey, &tx.vin[0].scriptWitness, FLAGS, checker, nullptr);
    };
    assert(check(/*store=*/true));
    bench.run([&] { assert(check(/*store=*/true)); });
}

static void VerifyScriptP2MR_CBVBatched(benchmark::Bench& bench)
{
    const PQFixture key;
    const CBVSpend s{key, 2};
    PrecomputedTransactionData txdata;
    txdata.Init(s.tx, std::vector<CTxOut>{s.spent});
    txdata.m_cbv_records.assign(s.tx.vin.size(), CBVRecord{});
    bench.run([&] {
        txdata.m_cbv_records[1] = CBVRecord{};
        assert(VerifyInput(s, txdata, 1));
    });
}

static void CheckCBVTransaction1000Inputs(benchmark::Bench& bench)
{
    // 1000 inputs, ten keys, each signed once and claimed by 99 inputs it authorises.
    std::vector<CBVRecord> records(1000);
    const std::vector<unsigned char> all(125, 0xff);
    for (size_t i = 0; i < records.size(); ++i) {
        uint256 k;
        std::fill(k.begin(), k.end(), static_cast<unsigned char>(i / 100));
        if (i % 100 == 0) records[i].provides.push_back({k, all}); else records[i].claims.push_back(k);
    }
    bench.run([&] { assert(CheckCBVTransaction(records) == CBVResult::OK); });
}

static void CheckCBVTransactionManyClaims(benchmark::Bench& bench)
{
    // Rule cost with many records: 250 signed keys, 100,000 claims spread over them (far more than
    // validation weight allows in practice).
    std::vector<CBVRecord> records(251);
    const std::vector<unsigned char> all(32, 0xff);
    for (size_t i = 0; i < 250; ++i) {
        uint256 k;
        k.data()[0] = i & 0xff;
        k.data()[1] = i >> 8;
        records[i].provides.push_back({k, all});
        for (size_t j = 0; j < 400; ++j) records[250].claims.push_back(k);
    }
    bench.run([&] { assert(CheckCBVTransaction(records) == CBVResult::OK); });
}

BENCHMARK(PQVerifySLHDSA128s);
BENCHMARK(SchnorrVerifyBIP340);
BENCHMARK(VerifyScriptP2MR_CBVAnchor);
BENCHMARK(VerifyScriptP2MR_CBVAnchorCached);
BENCHMARK(VerifyScriptP2MR_CBVBatched);
BENCHMARK(CheckCBVTransaction1000Inputs);
BENCHMARK(CheckCBVTransactionManyClaims);
