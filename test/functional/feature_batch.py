#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test batching (one post-quantum signature for several inputs) on regtest.

Each coin has one leaf: <batch key> OP_CHECKSIG_PQ, batch key = 0xb1 || SHA256(K), where
OP_CHECKSIG_PQ is a placeholder for the post-quantum checksig Bitcoin adopts. One input carries
K || signature || bitmap (K signs the whole transaction, its own index and the inputs it
authorises); the other authorised inputs carry the 1-byte signature 0x01. K is a SHRINCS key
(bips#2407); signatures are made with the BIP's Python reference (stateful leaves of a small
balanced tree, then stateless), and the message is computed independently of the node.

Node 0 runs with parallel script checks, node 1 with -par=1 (inline checks), so every block is
validated through both code paths.
"""

import hashlib
import hmac
import struct
import time

from test_framework.blocktools import (
    add_witness_commitment,
    create_block,
    create_coinbase,
)
from test_framework.messages import (
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
)
from test_framework.script import (
    CScript,
    CScriptOp,
    LEAF_VERSION_TAPSCRIPT,
    OP_2,
    OP_DROP,
    TaggedHash,
    TaprootSignatureHash,
    taproot_construct,
    ser_string,
)
from test_framework.key import compute_xonly_pubkey
from test_framework import shrincs as SH
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_greater_than
from test_framework.wallet import MiniWallet

# Provisional opcodes and hash type, see src/script/script.h and interpreter.h.
OP_CHECKSIG_PQ = CScriptOp(0xd0)
BATCH_KEY_TYPE = 0xb1
BATCH_CLAIM = b'\x01'
CONTROL_BYTE = LEAF_VERSION_TAPSCRIPT | 1
SHRINCS_TREE = bytes([SH.FXMSS_SHAPE_BALANCED, 6])  # 64 stateful signatures per key, then stateless


def tapleaf_hash(script):
    return TaggedHash("TapLeaf", bytes([LEAF_VERSION_TAPSCRIPT]) + ser_string(script))


def tapbranch_hash(a, b):
    return TaggedHash("TapBranch", b''.join(sorted([a, b])))


def sha256(b):
    return hashlib.sha256(b).digest()


def all_tx_sighash(tx, spent_outputs, anchor_index, bitmap, leaf_hashes):
    """The ALL_TX message: the BIP341 single-SHA256 components, the index of the input carrying the
    signature, SHA256 of the authorised-input bitmap, the annexes, and the tapleaf hashes of the
    authorised inputs (leaf_hashes: one 32-byte hash per input)."""
    msg = struct.pack("<I", tx.version) + struct.pack("<I", tx.nLockTime)
    msg += sha256(b''.join(i.prevout.serialize() for i in tx.vin))
    msg += sha256(b''.join(struct.pack("<q", o.nValue) for o in spent_outputs))
    msg += sha256(b''.join(ser_string(o.scriptPubKey) for o in spent_outputs))
    msg += sha256(b''.join(struct.pack("<I", i.nSequence) for i in tx.vin))
    msg += sha256(b''.join(o.serialize() for o in tx.vout))
    msg += struct.pack("<I", anchor_index) + sha256(bitmap)
    msg += sha256(b'\x00' * len(tx.vin))  # per-input annex commitment: none of our inputs has one
    msg += sha256(b''.join(h for i, h in enumerate(leaf_hashes) if bitmap[i // 8] >> (i % 8) & 1))
    return TaggedHash("Batch/AllTx", msg)


def bitmap_for(n_inputs, indices):
    b = bytearray((n_inputs + 7) // 8)
    for i in indices:
        b[i // 8] |= 1 << (i % 8)
    return bytes(b)


# Wallet secret for per-address blinding and internal keys. It must be secret: derived from a public
# counter, anyone who learns K could find every unspent address of the wallet (v1 review finding).
WALLET_SECRET = hashlib.sha256(b"feature_batch test wallet seed").digest()


def wallet_derive(tag, nonce):
    return hmac.new(WALLET_SECRET, tag + nonce.to_bytes(8, 'big'), hashlib.sha256).digest()


class PQKey:
    def __init__(self, seed_byte):
        self.sk, self.pk = SH.shrincs_keygen(bytes([seed_byte]) * 16 + bytes([seed_byte + 1]) * 16 + bytes([seed_byte + 2]) * 16, SHRINCS_TREE)
        self.ctr = 0
        self.id = sha256(self.pk)  # key id named by batch leaves

    def sign(self, msg32):
        sig = SH.shrincs_sign(msg32, b'', self.sk, self.ctr, None)
        self.ctr += 1
        return sig

    @staticmethod
    def derived(j):
        """Window key j from the wallet secret (in a real wallet: derived from the seed)."""
        k = PQKey.__new__(PQKey)
        seed = wallet_derive(b"Batch/window-key", j)
        k.sk, k.pk = SH.shrincs_keygen(seed + hashlib.sha256(seed).digest()[:16], SHRINCS_TREE)
        k.ctr = 0
        k.id = sha256(k.pk)
        return k


class Coin:
    """An output with one post-quantum leaf for key K: <batch key> OP_CHECKSIG_PQ, where batch key =
    0xb1 || SHA256(K) (or, with individual=True, the plain leaf <K> OP_CHECKSIG_PQ, for comparison).
      p2mr (default): P2MR, root = branch(leaf, R) with a per-address sibling R from the wallet
        secret (a depth-zero P2MR tree would be anyone-can-spend).
      p2trv2: stand-in for P2TRv2 (node needs -test=pqtaproot): a Taproot output with a per-address
        internal key (its key path is the pre-Q-day Schnorr spend, unused here) and the single leaf.
    """
    FORM = "p2mr"

    def __init__(self, key, nonce, individual=False):
        self.leaf = CScript([key.pk if individual else bytes([BATCH_KEY_TYPE]) + key.id, OP_CHECKSIG_PQ])
        if Coin.FORM == "p2trv2":
            internal = compute_xonly_pubkey(wallet_derive(b"Batch/internal", nonce))[0]
            info = taproot_construct(internal, [("leaf", self.leaf)])
            self.control = bytes([info.leaves["leaf"].version + info.negflag]) + info.internal_pubkey
            self.spk = info.scriptPubKey
        else:
            blind = wallet_derive(b"Batch/blind", nonce)
            self.control = bytes([CONTROL_BYTE]) + blind
            self.spk = CScript([OP_2, tapbranch_hash(tapleaf_hash(self.leaf), blind)])
        self.outpoint = None
        self.txout = None


class WindowCoin:
    """Boris Nagaev's sliding windows: address i commits to the batch keys K_i .. K_{i+w-1} (one
    leaf each, balanced tree), so any run of up to w consecutive addresses shares a key, and the
    wallet uses each key in only one transaction: a key then links only coins spent together.
    P2MR adds a per-address blinding sibling; P2TRv2 relies on the per-address internal key."""

    def __init__(self, keys, index, w):
        self.index = index
        self.window = {index + j: keys[index + j] for j in range(w)}
        self.leaves = {k: CScript([bytes([BATCH_KEY_TYPE]) + key.id, OP_CHECKSIG_PQ]) for k, key in self.window.items()}
        scripts = [(str(k), leaf) for k, leaf in self.leaves.items()]
        if Coin.FORM == "p2trv2":
            internal = compute_xonly_pubkey(wallet_derive(b"Batch/internal", 50_000 + index))[0]
            info = taproot_construct(internal, scripts)
            self.spk = info.scriptPubKey
            self.controls = {k: bytes([info.leaves[str(k)].version + info.negflag]) + info.internal_pubkey + info.leaves[str(k)].merklebranch for k in self.leaves}
        else:
            blind = wallet_derive(b"Batch/blind", 50_000 + index)
            info = taproot_construct(compute_xonly_pubkey(b"\x01" * 32)[0], [scripts, lambda h: blind] if len(scripts) > 1 else [scripts[0], lambda h: blind])
            self.spk = CScript([OP_2, info.merkle_root])
            self.controls = {k: bytes([CONTROL_BYTE]) + info.leaves[str(k)].merklebranch for k in self.leaves}
        self.outpoint = None
        self.txout = None


class BatchTest(BitcoinTestFramework):
    def add_options(self, parser):
        parser.add_argument("--leaf-form", dest="leaf_form", choices=["p2mr", "p2trv2"], default="p2mr",
                            help="P2MR output (default) or a Taproot stand-in for P2TRv2")
        parser.add_argument("--measure-max", dest="measure_max", action="store_true",
                            help="only build the largest batched spends that fit a standard transaction and a block")
        parser.add_argument("--measure-windows", dest="measure_windows", default=None,
                            help="window sizes w:batch sizes N, e.g. 1,4,8,16:5,8,16,50 (Nagaev windows sweep)")
        parser.add_argument("--measure-sizes", dest="measure_sizes", default=None,
                            help="comma-separated input counts: only run the size sweep (e.g. 1,2,5,10,50)")

    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [["-txindex"], ["-txindex", "-par=1"]]
        if self.options.leaf_form == "p2trv2":
            self.extra_args = [args + ["-test=pqtaproot"] for args in self.extra_args]

    def fund(self, coins, amount_sat=100_000):
        for i, coin in enumerate(coins):
            sent = self.wallet.send_to(from_node=self.nodes[0], scriptPubKey=coin.spk, amount=amount_sat)
            coin.outpoint = COutPoint(sent['tx'].txid_int, sent['sent_vout'])
            coin.txout = sent['tx'].vout[sent['sent_vout']]
            if i % 20 == 19:  # keep unconfirmed chains short
                self.generate(self.nodes[0], 1)
        self.generate(self.nodes[0], 1)

    def spend(self, coins, fee_sat=20_000):
        tx = CTransaction()
        tx.version = 2
        tx.vin = [CTxIn(c.outpoint, nSequence=0xfffffffd) for c in coins]
        tx.vout = [CTxOut(sum(c.txout.nValue for c in coins) - fee_sat, self.wallet.get_output_script())]
        tx.wit.vtxinwit = [CTxInWitness() for _ in coins]
        return tx

    def witness_batched(self, tx, coins, key, anchor_index=0, authorised=None, signed_index=None):
        """One ALL_TX signature in input anchor_index, authorising `authorised` (default: all inputs).
        signed_index lets a test sign for one index and place the signature at another."""
        spent = [c.txout for c in coins]
        bitmap = bitmap_for(len(coins), range(len(coins)) if authorised is None else authorised)
        index = anchor_index if signed_index is None else signed_index
        sig = key.pk + key.sign(all_tx_sighash(tx, spent, index, bitmap, [tapleaf_hash(c.leaf) for c in coins])) + bitmap
        for i, c in enumerate(coins):
            if i == anchor_index:
                tx.wit.vtxinwit[i].scriptWitness.stack = [sig, c.leaf, c.control]
            else:
                tx.wit.vtxinwit[i].scriptWitness.stack = [BATCH_CLAIM, c.leaf, c.control]
        return tx

    def witness_individual(self, tx, coins, key):
        spent = [c.txout for c in coins]
        for i, c in enumerate(coins):
            sighash = TaprootSignatureHash(tx, spent, hash_type=0, input_index=i, scriptpath=True,
                                           leaf_script=c.leaf, codeseparator_pos=0xFFFFFFFF)
            tx.wit.vtxinwit[i].scriptWitness.stack = [key.sign(sighash), c.leaf, c.control]
        return tx

    def mempool_result(self, tx):
        return self.nodes[0].testmempoolaccept([tx.serialize().hex()])[0]

    def assert_rejected(self, tx, reason):
        res = self.mempool_result(tx)
        assert not res['allowed'], f"expected rejection ({reason}), got {res}"
        assert reason in res['reject-reason'], f"expected {reason!r} in {res['reject-reason']!r}"

    def submit_block_with(self, txs, accept, reason=None):
        """Mine a hand-built block (consensus, not policy) on both nodes."""
        node = self.nodes[0]
        tip = int(node.getbestblockhash(), 16)
        height = node.getblockcount() + 1
        block = create_block(tip, create_coinbase(height), ntime=node.getblock(node.getbestblockhash())['time'] + 1)
        block.vtx.extend(txs)
        add_witness_commitment(block)
        block.solve()
        for n in self.nodes:
            response = n.submitblock(block.serialize().hex())
            if accept:
                assert response in (None, "duplicate"), response  # "duplicate": already relayed from the other node
                assert_equal(n.getbestblockhash(), block.hash_hex)
            else:
                assert response is not None, f"node {n.index} accepted a block it should reject"
                if reason is not None:
                    assert reason in response, f"node {n.index}: expected {reason!r} in {response!r}"
        return block

    def run_test(self):
        Coin.FORM = self.options.leaf_form
        self.log.info(f"Leaf form: {Coin.FORM}")
        node = self.nodes[0]
        self.wallet = MiniWallet(node)
        self.generate(self.wallet, 110)
        key = PQKey(0x10)
        if self.options.measure_max:
            self.measure_max(key)
            return
        if self.options.measure_windows:
            ws, ns = self.options.measure_windows.split(":")
            self.measure_windows([int(w) for w in ws.split(",")], [int(n) for n in ns.split(",")])
            return
        if self.options.measure_sizes:
            self.measure_sizes(key, [int(n) for n in self.options.measure_sizes.split(",")])
            return
        self.test_batched_vs_individual(key, n=5)
        self.test_mempool_rejections(key)
        self.test_block_rejections(key)
        self.test_two_windows()
        if Coin.FORM == "p2trv2":
            self.test_cross_context(key)
        self.test_reorg(key)
        self.test_rbf(key)
        self.sync_all()
        assert_equal(self.nodes[0].getbestblockhash(), self.nodes[1].getbestblockhash())

    def test_batched_vs_individual(self, key, n):
        self.log.info(f"Spend {n} coins: one batched signature vs one signature per input")
        coins = [Coin(key, 0x40 + i) for i in range(n)]
        plain = [Coin(key, 0x40 + i, individual=True) for i in range(n)]
        self.fund(coins + plain)

        t = time.time()
        batched = self.witness_batched(self.spend(coins), coins, key)
        sign_batched = time.time() - t
        t = time.time()
        individual = self.witness_individual(self.spend(plain), plain, key)
        sign_individual = time.time() - t

        rb, ri = self.mempool_result(batched), self.mempool_result(individual)
        assert rb['allowed'], rb
        assert ri['allowed'], ri
        self.log.info(f"  batched:    vsize {rb['vsize']} vB, weight {batched.get_weight()}, python signing {sign_batched:.1f} s")
        self.log.info(f"  individual: vsize {ri['vsize']} vB, weight {individual.get_weight()}, python signing {sign_individual:.1f} s")
        self.log.info(f"  batched / individual vsize = {rb['vsize'] / ri['vsize']:.3f}")
        assert_greater_than(ri['vsize'], rb['vsize'])

        node = self.nodes[0]
        node.sendrawtransaction(batched.serialize().hex())
        self.generate(node, 1)
        assert_equal(node.getrawtransaction(batched.txid_hex, True)['confirmations'], 1)

    def fund_many(self, coins, per_tx=1000):
        """Fund many coins with few transactions: MiniWallet's anyone-can-spend inputs need no
        signature, so a multi-output self-transfer can have its outputs pointed at our coins."""
        node = self.nodes[0]
        for start in range(0, len(coins), per_tx):
            chunk = coins[start:start + per_tx]
            res = self.wallet.create_self_transfer_multi(num_outputs=len(chunk))  # splits one mature coinbase
            tx = res['tx']
            for i, c in enumerate(chunk):
                tx.vout[i].scriptPubKey = c.spk
            self.wallet.sendrawtransaction(from_node=node, tx_hex=tx.serialize().hex())
            for i, c in enumerate(chunk):
                c.outpoint = COutPoint(tx.txid_int, i)
                c.txout = tx.vout[i]
            if (start // per_tx) % 10 == 9:
                self.generate(node, 1)
        self.generate(node, 1)

    def largest_batched(self, key, coins, max_weight):
        """Drop inputs until the batched spend fits max_weight (size is independent of the signature bytes)."""
        n = len(coins)
        while True:
            tx = self.spend(coins[:n], fee_sat=n * 100)
            for i, c in enumerate(coins[:n]):
                tx.wit.vtxinwit[i].scriptWitness.stack = ([b'\x00' * (48 + 1 + 16 + 1 + 2 + SH.WOTS_C_CHAINS_SIZE + 16 * SHRINCS_TREE[1] + (n + 7) // 8), c.leaf, c.control] if i == 0
                                                          else [BATCH_CLAIM, c.leaf, c.control])
            if tx.get_weight() <= max_weight:
                return self.witness_batched(self.spend(coins[:n], fee_sat=n * 100), coins[:n], key)
            n -= 1

    def measure_max(self, key):
        node = self.nodes[0]
        self.generate(self.wallet, 30)  # enough mature coinbases to split into ~18 funding transactions
        self.log.info("Largest batched spend in one standard transaction (400,000 weight)")
        coins = [Coin(key, i) for i in range(1750)]
        self.fund_many(coins)
        tx = self.largest_batched(key, coins, 400_000)
        res = self.mempool_result(tx)
        assert res['allowed'], res
        self.log.info(f"  {len(tx.vin)} inputs, weight {tx.get_weight()}, vsize {res['vsize']} vB: mempool accepts it")
        node.sendrawtransaction(tx.serialize().hex())
        self.generate(node, 1)
        assert_equal(node.getrawtransaction(tx.txid_hex, True)['confirmations'], 1)

        self.log.info("Largest batched spend in one block (4,000,000 weight, mined directly)")
        coins = [Coin(key, 10_000 + i) for i in range(17_500)]
        self.fund_many(coins)
        self.sync_all()
        tx = self.largest_batched(key, coins, 3_996_000)
        assert not self.mempool_result(tx)['allowed']  # over the standard size, as expected
        self.disconnect_nodes(0, 1)
        tip = int(node.getbestblockhash(), 16)
        height = node.getblockcount() + 1
        block = create_block(tip, create_coinbase(height), ntime=node.getblock(node.getbestblockhash())['time'] + 1)
        block.vtx.append(tx)
        add_witness_commitment(block)
        block.solve()
        for n, label in ((self.nodes[0], "parallel script checks"), (self.nodes[1], "-par=1")):
            t = time.time()
            assert_equal(n.submitblock(block.serialize().hex()), None)
            elapsed = time.time() - t
            assert_equal(n.getbestblockhash(), block.hash_hex)
            info = n.getblock(block.hash_hex)
            self.log.info(f"  node {n.index} ({label}): accepted block weight {info['weight']} with one tx of {len(tx.vin)} inputs; submitblock took {elapsed:.2f} s")
        self.connect_nodes(0, 1)
        self.sync_all()

    def spend_windows(self, coins, keys, w):
        """Batch consecutive window coins: groups of up to w addresses, one key (and signature) per
        group, each key the newest one shared by the whole group."""
        tx = self.spend(coins)
        spent = [c.txout for c in coins]
        groups = [list(range(g, min(g + w, len(coins)))) for g in range(0, len(coins), w)]
        for group in groups:
            k = coins[group[-1]].index  # in every group member's window
            key = keys[k]
            bitmap = bitmap_for(len(coins), group)
            leaf_hashes = [bytes(32)] * len(coins)
            for i in group:
                leaf_hashes[i] = tapleaf_hash(coins[i].leaves[k])
            sig = key.pk + key.sign(all_tx_sighash(tx, spent, group[0], bitmap, leaf_hashes)) + bitmap
            for i in group:
                c = coins[i]
                tx.wit.vtxinwit[i].scriptWitness.stack = [sig if i == group[0] else BATCH_CLAIM, c.leaves[k], c.controls[k]]
        return tx, len(groups)

    def measure_windows(self, ws, ns):
        self.log.info(f"Nagaev window sweep: w = {ws}, N = {ns}")
        max_index = len(ws) * sum(ns) + sum(ws) + max(ws)
        t = time.time()
        keys = [PQKey.derived(j) for j in range(max_index)]
        self.log.info(f"  derived {len(keys)} keys in {time.time() - t:.0f} s")
        rows = []
        base = 0
        for w in ws:
            for n in ns:
                coins = [WindowCoin(keys, base + i, w) for i in range(n)]
                self.fund(coins)
                tx, nsig = self.spend_windows(coins, keys, w)
                res = self.mempool_result(tx)
                if not res['allowed']:
                    assert res['reject-reason'] == 'tx-size', res
                    self.submit_block_with([tx], accept=True)
                rows.append((w, n, nsig, tx.get_weight(), "mempool ok" if res['allowed'] else "block ok (non-standard size)"))
                base += n
            base += w
        self.log.info("   w |  N | signatures | weight | vB | vB per input | node check")
        for w, n, nsig, wt, chk in rows:
            vb = (wt + 3) // 4
            self.log.info(f"  {w:>2} | {n:>2} | {nsig:>10} | {wt:>6} | {vb:>6} | {vb / n:>12.1f} | {chk}")

    def measure_sizes(self, key, counts):
        """Size sweep. Weight is measured on the serialized transaction; validity is confirmed by the
        node's testmempoolaccept wherever policy allows (the one-signature-per-input version exceeds
        the 400,000 standard weight limit at large N, and is then checked in a mined block)."""
        self.log.info(f"Size sweep for N = {counts}")
        rows = []
        nonce = 0
        for n in counts:
            coins = [Coin(key, (nonce + i) % 256) for i in range(n)]
            plain = [Coin(key, (nonce + i) % 256, individual=True) for i in range(n)]
            nonce += n
            self.fund(coins + plain)
            batched = self.witness_batched(self.spend(coins), coins, key)
            individual = self.witness_individual(self.spend(plain), plain, key)
            checked = []
            for name, tx in (("batched", batched), ("individual", individual)):
                res = self.mempool_result(tx)
                if res['allowed']:
                    checked.append(f"{name}: mempool ok")
                else:
                    assert res['reject-reason'] == 'tx-size', res
                    checked.append(f"{name}: {res['reject-reason']}")
            # Both must be valid by consensus: mine both in a block.
            wb, wi = batched.get_weight(), individual.get_weight()
            rows.append((n, wb, (wb + 3) // 4, wi, (wi + 3) // 4, ", ".join(checked)))
            self.submit_block_with([batched, individual], accept=True)
        self.log.info("  N | batched weight | batched vB | individual weight | individual vB | batched/individual | node check")
        for n, wb, vb, wi, vi, chk in rows:
            self.log.info(f"  {n:>2} | {wb:>14} | {vb:>10} | {wi:>17} | {vi:>13} | {vb / vi:>18.3f} | {chk}")

    def test_mempool_rejections(self, key):
        self.log.info("Mempool rejects: no anchor, moved or copied signature, foreign coin, changed output, foreign key, big element")
        coins = [Coin(key, 0x50 + i) for i in range(3)]
        self.fund(coins)

        tx = self.witness_batched(self.spend(coins), coins, key)
        assert self.mempool_result(tx)['allowed']
        # The signature may sit in any input, as long as it was signed for that index.
        assert self.mempool_result(self.witness_batched(self.spend(coins), coins, key, anchor_index=2))['allowed']

        no_anchor = self.spend(coins)
        for i, c in enumerate(coins):
            no_anchor.wit.vtxinwit[i].scriptWitness.stack = [BATCH_CLAIM, c.leaf, c.control]
        self.assert_rejected(no_anchor, "batch-missing-signature")

        # Third party moves the signature to another input: its signed index no longer matches.
        moved = self.witness_batched(self.spend(coins), coins, key, anchor_index=1, signed_index=0)
        self.assert_rejected(moved, "Invalid post-quantum signature")

        # v1 review: inflate by switching batched inputs to the anchor leaf with copies of the signature.
        inflated = self.witness_batched(self.spend(coins), coins, key)
        for i in (1, 2):
            inflated.wit.vtxinwit[i].scriptWitness.stack = [inflated.wit.vtxinwit[0].scriptWitness.stack[0], coins[i].leaf, coins[i].control]
        self.assert_rejected(inflated, "Invalid post-quantum signature")

        # v1 review theft case: the owner's signature authorises inputs 0 and 1 only; a counterparty
        # added the owner's third coin.
        theft = self.witness_batched(self.spend(coins), coins, key, authorised=[0, 1])
        self.assert_rejected(theft, "batch-not-authorised")

        changed = self.witness_batched(self.spend(coins), coins, key)
        changed.vout[0].nValue -= 1
        self.assert_rejected(changed, "Invalid post-quantum signature")

        other_key = PQKey(0x20)
        foreign = Coin(other_key, 0x60)
        self.fund([foreign])
        mixed = self.spend([foreign] + coins[:1])
        spent = [foreign.txout, coins[0].txout]
        bitmap = bitmap_for(2, [0, 1])
        sig = other_key.pk + other_key.sign(all_tx_sighash(mixed, spent, 0, bitmap, [tapleaf_hash(foreign.leaf), tapleaf_hash(coins[0].leaf)])) + bitmap
        mixed.wit.vtxinwit[0].scriptWitness.stack = [sig, foreign.leaf, foreign.control]
        mixed.wit.vtxinwit[1].scriptWitness.stack = [BATCH_CLAIM, coins[0].leaf, coins[0].control]
        self.assert_rejected(mixed, "batch-missing-signature")
        self.unspent_coins = coins

    def test_two_windows(self):
        self.log.info("Coins from two key windows in one transaction: one signature per window")
        k1, k2 = PQKey(0x30), PQKey(0x40)
        coins = [Coin(k1, 0x90), Coin(k1, 0x91), Coin(k2, 0x92), Coin(k2, 0x93)]
        self.fund(coins)
        tx = self.spend(coins)
        spent = [c.txout for c in coins]
        for key, anchor, group in ((k1, 0, [0, 1]), (k2, 2, [2, 3])):
            bitmap = bitmap_for(len(coins), group)
            sig = key.pk + key.sign(all_tx_sighash(tx, spent, anchor, bitmap, [tapleaf_hash(c.leaf) for c in coins])) + bitmap
            for i in group:
                c = coins[i]
                tx.wit.vtxinwit[i].scriptWitness.stack = [sig, c.leaf, c.control] if i == anchor else [BATCH_CLAIM, c.leaf, c.control]
        res = self.mempool_result(tx)
        assert res['allowed'], res
        self.log.info(f"  4 inputs, 2 windows: {res['vsize']} vB")
        self.nodes[0].sendrawtransaction(tx.serialize().hex())
        self.generate(self.nodes[0], 1)

    def test_cross_context(self, key):
        self.log.info("v2 review: a Taproot-leaf signature cannot satisfy a P2MR batch claim (context-bound ids)")
        Coin.FORM = "p2trv2"
        tr = Coin(key, 0xa0)
        Coin.FORM = "p2mr"
        mr = Coin(key, 0xa1)
        Coin.FORM = "p2trv2"
        self.fund([tr, mr])
        tx = self.witness_batched(self.spend([tr, mr]), [tr, mr], key)
        self.assert_rejected(tx, "batch-missing-signature")
        self.disconnect_nodes(0, 1)
        self.submit_block_with([tx], accept=False, reason="batch-missing-signature")
        self.connect_nodes(0, 1)

    def test_block_rejections(self, key):
        self.log.info("Blocks breaking the rule are rejected by both nodes (parallel and inline checks)")
        coins = self.unspent_coins
        # Disconnected, so each node validates every block itself instead of learning it by relay.
        self.disconnect_nodes(0, 1)
        no_anchor = self.spend(coins)
        for i, c in enumerate(coins):
            no_anchor.wit.vtxinwit[i].scriptWitness.stack = [BATCH_CLAIM, c.leaf, c.control]
        self.submit_block_with([no_anchor], accept=False, reason="batch-missing-signature")
        theft = self.witness_batched(self.spend(coins), coins, key, authorised=[0, 2])
        self.submit_block_with([theft], accept=False, reason="batch-not-authorised")
        moved = self.witness_batched(self.spend(coins), coins, key, anchor_index=2, signed_index=0)
        self.submit_block_with([moved], accept=False)
        good = self.witness_batched(self.spend(coins), coins, key)
        self.submit_block_with([good], accept=True)
        self.connect_nodes(0, 1)
        self.sync_all()

    def test_reorg(self, key):
        self.log.info("A batched spend survives a reorg: back to the mempool, then mined again")
        node = self.nodes[0]
        coins = [Coin(key, 0x70 + i) for i in range(3)]
        self.fund(coins)
        tx = self.witness_batched(self.spend(coins), coins, key)
        node.sendrawtransaction(tx.serialize().hex())
        block = self.generate(node, 1)[0]
        for n in self.nodes:
            n.invalidateblock(block)
            assert tx.txid_hex in n.getrawmempool()
        for n in self.nodes:
            n.reconsiderblock(block)
        self.sync_all()
        assert_equal(node.getrawtransaction(tx.txid_hex, True)['confirmations'], 1)

    def test_rbf(self, key):
        self.log.info("A batched spend can be replaced by a re-signed one with a higher fee")
        node = self.nodes[0]
        coins = [Coin(key, 0x80 + i) for i in range(3)]
        self.fund(coins)
        first = self.witness_batched(self.spend(coins, fee_sat=20_000), coins, key)
        node.sendrawtransaction(first.serialize().hex())
        second = self.witness_batched(self.spend(coins, fee_sat=60_000), coins, key)
        node.sendrawtransaction(second.serialize().hex())
        mempool = node.getrawmempool()
        assert second.txid_hex in mempool and first.txid_hex not in mempool
        self.generate(node, 1)
        assert_equal(node.getrawtransaction(second.txid_hex, True)['confirmations'], 1)


if __name__ == '__main__':
    BatchTest(__file__).main()
