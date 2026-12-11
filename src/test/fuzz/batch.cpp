// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// batching fuzz targets.
//
// batch_rule: CheckBatchTransaction against an independently written reference model.
// batch_script: P2MR leaves built from keys, batch keys, OP_CHECKSIG_PQ and stack opcodes, with
//   fuzzed witness data. Checks no crash; deterministic results and records; nothing recorded
//   without SCRIPT_VERIFY_BATCH; anything valid with it is valid without it (soft fork); no
//   signature record from random bytes; only a <pubkey> OP_CHECKSIG_PQ leaf's single element may
//   exceed 520 bytes.

#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>
#include <uint256.h>

#include <algorithm>
#include <cassert>
#include <map>
#include <set>
#include <vector>

namespace {

uint256 SmallKey(FuzzedDataProvider& fdp)
{
    uint256 k;
    std::fill(k.begin(), k.end(), fdp.ConsumeIntegralInRange<uint8_t>(0, 3));
    return k;
}

//! Reference model, written from the rule's statement rather than from CheckBatchTransaction:
//! (1) a key id signed more than once anywhere is a duplicate; (2) walking inputs in order, each
//! claim needs a signature by that key whose bitmap has the claiming input's bit.
BatchResult Reference(const std::vector<BatchRecord>& records)
{
    std::map<uint256, std::vector<const BatchRecord::Provide*>> sigs;
    for (const auto& r : records) {
        for (const auto& p : r.provides) sigs[p.key_id].push_back(&p);
    }
    for (const auto& [key, list] : sigs) {
        if (list.size() > 1) return BatchResult::DUPLICATE_SIGNATURE;
    }
    for (size_t i = 0; i < records.size(); ++i) {
        for (const uint256& k : records[i].claims) {
            const auto it = sigs.find(k);
            if (it == sigs.end()) return BatchResult::MISSING_SIGNATURE;
            const auto& bm = it->second.front()->authorised;
            const bool bit = i / 8 < bm.size() && ((bm[i / 8] >> (i % 8)) & 1);
            if (!bit) return BatchResult::NOT_AUTHORISED;
        }
    }
    return BatchResult::OK;
}

} // namespace

FUZZ_TARGET(batch_rule)
{
    FuzzedDataProvider fdp{buffer.data(), buffer.size()};
    std::vector<BatchRecord> records(fdp.ConsumeIntegralInRange<size_t>(0, 12));
    for (auto& r : records) {
        const size_t nc = fdp.ConsumeIntegralInRange<size_t>(0, 3), np = fdp.ConsumeIntegralInRange<size_t>(0, 2);
        for (size_t i = 0; i < nc; ++i) r.claims.push_back(SmallKey(fdp));
        for (size_t i = 0; i < np; ++i) {
            BatchRecord::Provide p{SmallKey(fdp), fdp.ConsumeBytes<unsigned char>(fdp.ConsumeIntegralInRange<size_t>(0, 2))};
            r.provides.push_back(std::move(p));
        }
    }
    const BatchResult got = CheckBatchTransaction(records);
    assert(got == Reference(records));
    // Whether the transaction passes does not depend on the order inside each record.
    for (auto& r : records) {
        std::reverse(r.claims.begin(), r.claims.end());
        std::reverse(r.provides.begin(), r.provides.end());
    }
    assert((CheckBatchTransaction(records) == BatchResult::OK) == (got == BatchResult::OK));
    // Monotonicity (soft-fork safety): adding a claim never turns a failing transaction valid.
    if (got != BatchResult::OK && !records.empty()) {
        records[fdp.ConsumeIntegralInRange<size_t>(0, records.size() - 1)].claims.push_back(SmallKey(fdp));
        assert(CheckBatchTransaction(records) != BatchResult::OK);
    }
}

FUZZ_TARGET(batch_script)
{
    FuzzedDataProvider fdp{buffer.data(), buffer.size()};

    // Build a leaf from a small alphabet: pushes of 32-byte keys and batch keys, OP_CHECKSIG_PQ,
    // and some stack/flow opcodes.
    CScript leaf;
    const size_t n_ops = fdp.ConsumeIntegralInRange<size_t>(1, 12);
    for (size_t i = 0; i < n_ops; ++i) {
        switch (fdp.ConsumeIntegralInRange<int>(0, 9)) {
        case 0: leaf << std::vector<unsigned char>(32, fdp.ConsumeIntegralInRange<uint8_t>(0, 2)); break;
        case 1: { std::vector<unsigned char> bk(BATCH_KEY_SIZE, fdp.ConsumeIntegralInRange<uint8_t>(0, 2)); bk[0] = BATCH_KEY_TYPE; leaf << bk; break; }
        case 2: leaf << OP_CHECKSIG_PQ; break;
        case 3: leaf << OP_DROP; break;
        case 4: leaf << OP_DUP; break;
        case 5: leaf << OP_IF; break;
        case 6: leaf << OP_ENDIF; break;
        case 7: leaf << OP_TRUE; break;
        case 8: leaf << OP_SWAP; break;
        case 9: leaf << fdp.ConsumeBytes<unsigned char>(fdp.ConsumeIntegralInRange<size_t>(0, 33)); break;
        }
    }
    const uint256 leaf_hash = ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, leaf);

    // Witness: fuzzed elements (including PQ-signature-sized ones), the leaf, and a control block
    // with one sibling (BIP 360 v0.12.0 skipped depth-zero leaves; kept for coverage of the path).
    std::vector<std::vector<unsigned char>> stack;
    const size_t n_wit = fdp.ConsumeIntegralInRange<size_t>(0, 4);
    for (size_t i = 0; i < n_wit; ++i) {
        const size_t size = fdp.PickValueInArray<size_t>({0, 1, 32, 600, 7856, 7888, 7889});
        std::vector<unsigned char> e(size, fdp.ConsumeIntegral<uint8_t>());
        if (size == 1 && fdp.ConsumeBool()) e[0] = BATCH_CLAIM;
        if (size == 7889 && fdp.ConsumeBool()) e[7888] = 0x01; // the only valid 1-input bitmap
        stack.push_back(std::move(e));
    }
    const uint256 sibling{uint256::ONE};
    const uint256 root = ComputeTapbranchHash(leaf_hash, sibling);
    std::vector<unsigned char> control{static_cast<unsigned char>(TAPROOT_LEAF_TAPSCRIPT | 1)};
    control.insert(control.end(), sibling.begin(), sibling.end());
    stack.emplace_back(leaf.begin(), leaf.end());
    stack.push_back(control);
    const CScript p2mr = CScript() << OP_2 << ToByteVector(root);

    CMutableTransaction tx;
    tx.version = 2;
    tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
    tx.vin[0].scriptWitness.stack = stack;
    tx.vout.emplace_back(1000, CScript() << OP_TRUE);
    const std::vector<CTxOut> spent{CTxOut{2000, p2mr}};

    const bool with_batch = fdp.ConsumeBool();
    script_verify_flags flags{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT | SCRIPT_VERIFY_P2MR};
    flags |= SCRIPT_VERIFY_PQSIG;
    if (with_batch) flags |= SCRIPT_VERIFY_BATCH;

    auto run = [&](std::vector<BatchRecord>& records_out, ScriptError& err) {
        PrecomputedTransactionData txdata;
        txdata.Init(tx, std::vector<CTxOut>{spent});
        txdata.m_batch_records.assign(1, BatchRecord{});
        MutableTransactionSignatureChecker checker(&tx, 0, spent[0].nValue, txdata, MissingDataBehavior::ASSERT_FAIL);
        const bool ok = VerifyScript(tx.vin[0].scriptSig, spent[0].scriptPubKey, &tx.vin[0].scriptWitness, flags, checker, &err);
        records_out = txdata.m_batch_records;
        return ok;
    };
    std::vector<BatchRecord> r1, r2;
    ScriptError e1, e2;
    const bool ok1 = run(r1, e1);
    const bool ok2 = run(r2, e2);
    assert(ok1 == ok2 && e1 == e2);
    assert(r1[0].claims == r2[0].claims && r1[0].provides.size() == r2[0].provides.size());
    if (!with_batch) {
        // Without batching, batch keys are an unknown key type: nothing is ever recorded.
        assert(r1[0].claims.empty() && r1[0].provides.empty());
    }
    // Soft fork: whatever is valid with batching is valid without it.
    if (with_batch && ok1) {
        flags &= ~script_verify_flags{SCRIPT_VERIFY_BATCH};
        std::vector<BatchRecord> r3;
        ScriptError e3;
        assert(run(r3, e3));
    }
    // Only the single element of a <pubkey> OP_CHECKSIG_PQ leaf may exceed 520 bytes.
    const bool is_template{leaf.size() >= 3 && leaf[0] >= 1 && leaf[0] <= 75 && leaf.size() == size_t{leaf[0]} + 2 && leaf.back() == OP_CHECKSIG_PQ};
    const bool big_element{std::any_of(stack.begin(), stack.end() - 2, [](const auto& e) { return e.size() > MAX_SCRIPT_ELEMENT_SIZE; })};
    if (big_element && !(is_template && n_wit == 1)) assert(!ok1);
    // A provide needs a verified signature; random bytes never verify.
    assert(r1[0].provides.empty());
}
