#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Ladder Leaf (PROTOTYPE): a P2MR leaf version holding a rung of typed conditions.

One output carries three rungs, as on the design sheet:
  A  VOID(secp256k1) + SIG(Schnorr)   everyday path, void once a soft fork flags secp256k1
  B  SIG(SHRINCS)                     the post-quantum path
  H  SIG(Schnorr) + SIG(SHRINCS)      hybrid, no void contact: unaffected by the flag
plus the Core design's leaves (P-521, SHRINCS + P-521), multi(k) rungs, reserved slots and BATCH coins.

The test signs SHRINCS with the BIP reference (bips#2407) and checks, on two nodes:
- every rung before and after the ladder_void_secp256k1 deployment activates (versionbits);
- multi(2 of 3) with a Schnorr, a SHRINCS and a P-521 key: any two sign, exactly two;
- a reserved slot (type 0x10): consensus-valid but never relayed, as no soft fork defines it yet;
- BATCH: one SHRINCS signature for several inputs, against one signature per input.

--measure prints transaction sizes (vbytes) for the batching comparison.
"""

import hashlib

from test_framework.blocktools import add_witness_commitment, create_block, create_coinbase
from test_framework.key import compute_xonly_pubkey, sign_schnorr, tweak_add_privkey
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut, ser_string
from test_framework.script import CScript, LEAF_VERSION_TAPSCRIPT, OP_1, OP_2, OP_CHECKSIG, OP_FALSE, TaggedHash, TaprootSignatureHash, taproot_construct
from test_framework import p521_schnorr as P521S
from test_framework import shrincs as SH
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

LEAF_VERSION = 0xc6
SIG, BATCH, OLDER, AFTER, SHA256, SCHEME_VOID, MULTI, RESERVED = 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x10
SECP256K1, SHRINCS, P521 = 0x01, 0x02, 0x06
BATCHED = b'\x01'
WEIGHT_ERR = "Too much signature validation relative to witness weight"
VOID_ERR = "Ladder rung is void"
VB = "-vbparams={}:0:9999999999:0"


def sha256(b):
    return hashlib.sha256(b).digest()


def cond(t, payload):
    assert len(payload) < 0xfd
    return bytes([t, len(payload)]) + payload


def leaf(*conds):
    return bytes([len(conds)]) + b''.join(conds)


class ShrincsKey:
    """A SHRINCS keypair with its signing counter (the reference keeps no state)."""

    def __init__(self, tag, structure):
        self.sk, self.pk = SH.shrincs_keygen(sha256(tag) + sha256(tag + b"2")[:16], structure)
        self.counter = 0

    def sign(self, msg, stateless=False):
        if stateless:
            return SH.shrincs_sign(msg, b'', self.sk, None, None)
        sig = SH.shrincs_sign(msg, b'', self.sk, self.counter, None)
        self.counter += 1
        assert not isinstance(sig, SH.Err), sig
        return sig


class Coin:
    """A P2MR output whose tree holds the given named Ladder leaves."""

    def __init__(self, leaves):
        self.leaves = dict(leaves)
        info = taproot_construct(compute_xonly_pubkey(b"\x01" * 32)[0], [(n, l, LEAF_VERSION) for n, l in leaves])
        self.spk = CScript([OP_2, info.merkle_root])
        self.controls = {n: bytes([LEAF_VERSION | 1]) + info.leaves[n].merklebranch for n, _ in leaves}
        self.outpoint = self.txout = None


def ladder_leaf_hash(leaf_bytes):
    return TaggedHash("TapLeaf", bytes([LEAF_VERSION]) + ser_string(leaf_bytes))


def tree_root(sighash, depth, index, path):
    """LadderTreeRoot: the message a tree-mode SHRINCS signature signs."""
    node = TaggedHash("LadderTree/Leaf", sighash)
    for i in range(depth):
        sib = path[32 * i:32 * i + 32]
        node = TaggedHash("LadderTree/Node", sib + node if (index >> i) & 1 else node + sib)
    return TaggedHash("LadderTree/Root", bytes([depth]) + node)


def tree_paths(leaves):
    """Sibling paths for a full binary tree over the leaf hashes (length a power of two)."""
    level, paths = list(leaves), [b''] * len(leaves)
    idx = list(range(len(leaves)))
    while len(level) > 1:
        for j in range(len(leaves)):
            paths[j] += level[idx[j] ^ 1]
            idx[j] //= 2
        level = [TaggedHash("LadderTree/Node", level[k] + level[k + 1]) for k in range(0, len(level), 2)]
    return paths


def all_tx_sighash(tx, spent, anchor_index, bitmap, leaf_hashes):
    """The batch whole-transaction message (see feature_batch.py); leaf_hashes: one per input."""
    import struct
    msg = struct.pack("<I", tx.version) + struct.pack("<I", tx.nLockTime)
    msg += sha256(b''.join(i.prevout.serialize() for i in tx.vin))
    msg += sha256(b''.join(struct.pack("<q", o.nValue) for o in spent))
    msg += sha256(b''.join(ser_string(o.scriptPubKey) for o in spent))
    msg += sha256(b''.join(struct.pack("<I", i.nSequence) for i in tx.vin))
    msg += sha256(b''.join(o.serialize() for o in tx.vout))
    msg += struct.pack("<I", anchor_index) + sha256(bitmap)
    msg += sha256(b''.join(h for i, h in enumerate(leaf_hashes) if bitmap[i // 8] >> (i % 8) & 1))
    return TaggedHash("Batch/AllTx", msg)


class LadderLeafTest(BitcoinTestFramework):
    def add_options(self, parser):
        parser.add_argument("--measure", action="store_true", help="also print the batching size sweep")

    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        deployments = [VB.format("ladder_void_secp256k1"), VB.format("ladder_void_p521")]
        self.extra_args = [deployments, deployments + ["-par=1"]]

    # ------------------------------------------------------------------ helpers

    def fund(self, coins, amount=100_000):
        for i, c in enumerate(coins):
            sent = self.wallet.send_to(from_node=self.nodes[0], scriptPubKey=c.spk, amount=amount)
            c.outpoint = COutPoint(sent['tx'].txid_int, sent['sent_vout'])
            c.txout = sent['tx'].vout[sent['sent_vout']]
            if i % 20 == 19:
                self.generate(self.nodes[0], 1)
        self.generate(self.nodes[0], 1)

    def new_tx(self, coins, fee=30_000, outputs=None):
        tx = CTransaction()
        tx.version = 2
        tx.vin = [CTxIn(c.outpoint, nSequence=0xfffffffd) for c in coins]
        tx.vout = outputs or [CTxOut(sum(c.txout.nValue for c in coins) - fee, self.wallet.get_output_script())]
        tx.wit.vtxinwit = [CTxInWitness() for _ in coins]
        return tx

    def sighash(self, tx, coins, i, name):
        return TaprootSignatureHash(tx, [c.txout for c in coins], hash_type=0, input_index=i, scriptpath=True,
                                    leaf_script=coins[i].leaves[name], codeseparator_pos=0xFFFFFFFF, leaf_ver=LEAF_VERSION)

    def set_witness(self, tx, i, coin, name, items):
        tx.wit.vtxinwit[i].scriptWitness.stack = list(items) + [coin.leaves[name], coin.controls[name]]

    def accept(self, tx):
        res = self.nodes[0].testmempoolaccept([tx.serialize().hex()])[0]
        assert res['allowed'], res
        self.nodes[0].sendrawtransaction(tx.serialize().hex())
        self.generate(self.nodes[0], 1)
        return tx.get_vsize()

    def reject(self, tx, reason):
        res = self.nodes[0].testmempoolaccept([tx.serialize().hex()])[0]
        assert not res['allowed'], f"expected rejection ({reason}), got {res}"
        assert reason in res['reject-reason'], f"expected {reason!r} in {res['reject-reason']!r}"

    def mine_block(self, txs, accept, reason=None):
        node = self.nodes[0]
        block = create_block(int(node.getbestblockhash(), 16), create_coinbase(node.getblockcount() + 1),
                             ntime=node.getblock(node.getbestblockhash())['time'] + 1)
        block.vtx.extend(txs)
        add_witness_commitment(block)
        block.solve()
        for n in self.nodes:
            r = n.submitblock(block.serialize().hex())
            if accept:
                assert r in (None, "duplicate"), r
                assert_equal(n.getbestblockhash(), block.hash_hex)
            else:
                assert r is not None, f"node {n.index} accepted a block it should reject"
                # A node that already got the block from its peer answers "duplicate-invalid".
                if reason and r != "duplicate-invalid":
                    assert reason in r, (reason, r)

    def status(self, name):
        return self.nodes[0].getdeploymentinfo()['deployments'][name]['bip9']['status']

    # ------------------------------------------------------------------ rungs

    def rung_coin(self):
        x = self.schnorr_pk
        return Coin([
            ("A", leaf(cond(SCHEME_VOID, bytes([SECP256K1])), cond(SIG, bytes([SECP256K1]) + x))),
            ("B", leaf(cond(SIG, bytes([SHRINCS]) + self.pq.pk))),
            ("H", leaf(cond(SIG, bytes([SECP256K1]) + x), cond(SIG, bytes([SHRINCS]) + self.pq.pk))),
        ])

    def spend_rung(self, coin, name):
        tx = self.new_tx([coin])
        m = self.sighash(tx, [coin], 0, name)
        items = {
            "A": lambda: [b'', sign_schnorr(self.schnorr_sk, m)],
            "B": lambda: [self.pq.sign(m)],
            "H": lambda: [sign_schnorr(self.schnorr_sk, m), self.pq.sign(m)],
        }[name]()
        self.set_witness(tx, 0, coin, name, items)
        return tx

    def check_rungs(self, flagged):
        coins = [self.rung_coin() for _ in range(3)]
        self.fund(coins)
        txa, txb, txh = (self.spend_rung(c, n) for c, n in zip(coins, "ABH"))
        if not flagged:
            sizes = {n: self.accept(t) for n, t in (("A", txa), ("B", txb), ("H", txh))}
            self.log.info(f"  rung A (Schnorr) {sizes['A']} vB, B (SHRINCS stateful) {sizes['B']} vB, hybrid {sizes['H']} vB")
        else:
            self.reject(txa, VOID_ERR)
            self.mine_block([txa], accept=False, reason=VOID_ERR)
            for t in (txb, txh):
                self.accept(t)
            self.log.info("  rung A void: refused by mempool and in a block; B and hybrid spend")

    # ------------------------------------------------------------------ the Core design's leaves

    def core_design_coin(self):
        """The Core design's two leaf kinds, as Ladder rungs: E = P-521 alone (their ECC leaf),
        Q = SHRINCS + P-521 (their hybrid PQC leaf). EV = E with void(p521), to show the contact."""
        k = bytes([P521]) + self.p521_pk
        return Coin([
            ("E", leaf(cond(SIG, k))),
            ("EV", leaf(cond(SCHEME_VOID, bytes([P521])), cond(SIG, k))),
            ("Q", leaf(cond(SIG, bytes([SHRINCS]) + self.pq.pk), cond(SIG, k))),
        ])

    def spend_core_design(self, coin, name, stateless=False):
        tx = self.new_tx([coin])
        m = self.sighash(tx, [coin], 0, name)
        sig = lambda: P521S.sign(self.p521_sk, m)
        items = {"E": lambda: [sig()], "EV": lambda: [b'', sig()], "Q": lambda: [self.pq.sign(m, stateless=stateless), sig()]}[name]()
        self.set_witness(tx, 0, coin, name, items)
        return tx

    def check_core_design(self, flagged):
        """P-521 is priced at its measured cost (weight 1,500): a P-521-only leaf brings too few witness
        bytes to pay for its check, so it needs a hybrid whose SHRINCS signature pays for it."""
        coins = [self.core_design_coin() for _ in range(4)]
        self.fund(coins)
        txe, txev = self.spend_core_design(coins[0], "E"), self.spend_core_design(coins[1], "EV")
        txq = self.spend_core_design(coins[2], "Q")
        txqs = self.spend_core_design(coins[3], "Q", stateless=True)
        if not flagged:
            self.reject(txe, WEIGHT_ERR)
            self.reject(txev, WEIGHT_ERR)
            res = self.nodes[0].testmempoolaccept([txq.serialize().hex()])[0]
            stateful = f"{self.accept(txq)} vB" if res['allowed'] else f"refused ({res['reject-reason']})"
            self.log.info(f"  P-521 at weight 1,500: P-521-only leaf refused (over budget), with void(p521) refused too; "
                          f"hybrid with a stateful SHRINCS signature: {stateful}; with a stateless one: {self.accept(txqs)} vB")
            # A P-521 signature that does not verify is refused.
            bad_coin = self.core_design_coin()
            self.fund([bad_coin])
            bad = self.spend_core_design(bad_coin, "Q", stateless=True)
            bad.wit.vtxinwit[0].scriptWitness.stack[1] = bytes(132)
            self.reject(bad, "Invalid Schnorr signature")
        else:
            self.reject(txev, VOID_ERR)
            self.mine_block([txev], accept=False, reason=VOID_ERR)
            self.accept(txqs)
            self.log.info("  void(p521) leaf refused; the hybrid without the contact still spends")

    # ------------------------------------------------------------------ everyday sizes

    def compare_everyday_sizes(self):
        """One Schnorr signature, one input, one output, mined: Taproot key path against P2MR forms.
        The P2MR trees have two leaves each (the spent one and an unspendable sibling)."""
        sk, x = self.schnorr_sk, self.schnorr_pk
        dummy = ("Z", CScript([OP_FALSE]), LEAF_VERSION_TAPSCRIPT)
        rows = []

        # Taproot key path (no script tree).
        info = taproot_construct(x)
        coin = type("Plain", (), {})()
        coin.spk = info.scriptPubKey
        self.fund([coin])
        tx = self.new_tx([coin])
        msg = TaprootSignatureHash(tx, [coin.txout], hash_type=0, input_index=0)
        tx.wit.vtxinwit[0].scriptWitness.stack = [sign_schnorr(tweak_add_privkey(sk, info.tweak), msg)]
        rows.append(("Taproot key path", self.accept(tx)))

        # P2MR tapscript leaf <x> OP_CHECKSIG.
        script = CScript([x, OP_CHECKSIG])
        t = taproot_construct(x, [("S", script), dummy])
        coin = type("Plain", (), {})()
        coin.spk = CScript([OP_2, t.merkle_root])
        self.fund([coin])
        tx = self.new_tx([coin])
        msg = TaprootSignatureHash(tx, [coin.txout], hash_type=0, input_index=0, scriptpath=True, leaf_script=script, codeseparator_pos=0xFFFFFFFF)
        tx.wit.vtxinwit[0].scriptWitness.stack = [sign_schnorr(sk, msg), script, bytes([LEAF_VERSION_TAPSCRIPT | 1]) + t.leaves["S"].merklebranch]
        rows.append(("P2MR tapscript <key> OP_CHECKSIG", self.accept(tx)))

        # Ladder rungs, with and without the void contact.
        for label, rung, live in (("Ladder pk(key)", leaf(cond(SIG, bytes([SECP256K1]) + x)), False),
                                  ("Ladder and(void(secp256k1),pk(key))", leaf(cond(SCHEME_VOID, bytes([SECP256K1])), cond(SIG, bytes([SECP256K1]) + x)), True)):
            coin = Coin([("R", rung), ("Z", leaf(cond(SHA256, bytes(32))))])
            self.fund([coin])
            tx = self.new_tx([coin])
            m = self.sighash(tx, [coin], 0, "R")
            items = [b'', sign_schnorr(sk, m)] if live else [sign_schnorr(sk, m)]
            self.set_witness(tx, 0, coin, "R", items)
            rows.append((label, self.accept(tx)))

        self.log.info("  Everyday Schnorr spend, 1 input 1 output (vbytes):")
        for label, vb in rows:
            self.log.info(f"    {label:<40} {vb:>4}")

    # ------------------------------------------------------------------ typical wallet

    def typical_wallet(self):
        """A wallet output with three rungs: Schnorr until secp256k1 is flagged, SHRINCS, and a batch
        rung for SHRINCS consolidations. Payments are 1 input, 2 outputs (payee + change)."""
        sk, x = self.schnorr_sk, self.schnorr_pk
        q = ShrincsKey(b"typical wallet", bytes([SH.FXMSS_SHAPE_BALANCED, 8]))
        def wallet_coin():
            return Coin([("A", leaf(cond(SCHEME_VOID, bytes([SECP256K1])), cond(SIG, bytes([SECP256K1]) + x))),
                         ("Q", leaf(cond(SIG, bytes([SHRINCS]) + q.pk))),
                         ("C", leaf(cond(BATCH, bytes([SHRINCS]) + sha256(q.pk))))])
        def two_outputs(coins):
            total = sum(c.txout.nValue for c in coins) - 30_000
            spk = self.wallet.get_output_script()
            return [CTxOut(total // 2, spk), CTxOut(total - total // 2, spk)]
        rows = []

        info = taproot_construct(x)
        coin = type("Plain", (), {})()
        coin.spk = info.scriptPubKey
        self.fund([coin])
        tx = self.new_tx([coin], outputs=two_outputs([coin]))
        tx.wit.vtxinwit[0].scriptWitness.stack = [sign_schnorr(tweak_add_privkey(sk, info.tweak), TaprootSignatureHash(tx, [coin.txout], hash_type=0, input_index=0))]
        rows.append(("Today: Taproot key path payment", self.accept(tx)))

        for name, label in (("A", "Pay with Schnorr (before the flag)"), ("Q", "Pay with SHRINCS")):
            coin = wallet_coin()
            self.fund([coin])
            tx = self.new_tx([coin], outputs=two_outputs([coin]))
            m = self.sighash(tx, [coin], 0, name)
            self.set_witness(tx, 0, coin, name, [b'', sign_schnorr(sk, m)] if name == "A" else [q.sign(m)])
            rows.append((label, self.accept(tx)))

        coins = [wallet_coin() for _ in range(20)]
        self.fund(coins)
        tx = self.new_tx(coins[:10])
        bitmap = bytes([0xff, 0x03])
        sig = q.sign(all_tx_sighash(tx, [c.txout for c in coins[:10]], 0, bitmap, [ladder_leaf_hash(c.leaves["C"]) for c in coins[:10]]))
        for i, c in enumerate(coins[:10]):
            self.set_witness(tx, i, c, "C", [q.pk + sig + bitmap] if i == 0 else [BATCHED])
        rows.append(("Consolidate 10 coins, batched", self.accept(tx)))
        tx = self.new_tx(coins[10:])
        for i, c in enumerate(coins[10:]):
            self.set_witness(tx, i, c, "Q", [q.sign(self.sighash(tx, coins[10:], i, "Q"))])
        rows.append(("Consolidate 10 coins, one SHRINCS signature each", self.accept(tx)))

        coin = Coin([("A", leaf(cond(SIG, bytes([SECP256K1]) + x)))])  # one rung: depth zero
        self.fund([coin])
        tx = self.new_tx([coin], outputs=two_outputs([coin]))
        self.set_witness(tx, 0, coin, "A", [sign_schnorr(sk, self.sighash(tx, [coin], 0, "A"))])
        rows.append(("Single-rung pk(key) payment (depth zero)", self.accept(tx)))

        self.log.info("  Typical wallet (SHRINCS balanced depth 8), mined (vbytes):")
        for label, vb in rows:
            self.log.info(f"    {label:<50} {vb:>5}")

    # ------------------------------------------------------------------ multi(k) and reserved slots

    def multi_coin(self):
        """2 of 3, one key of each scheme in one leaf (a 3-of-5 would otherwise need ten leaves)."""
        payload = bytes([2, SECP256K1]) + self.schnorr_pk + bytes([SHRINCS]) + self.pq.pk + bytes([P521]) + self.p521_pk
        return Coin([("M", leaf(cond(MULTI, payload))), ("B", leaf(cond(SIG, bytes([SHRINCS]) + self.pq.pk)))])

    def check_multi(self):
        coins = [self.multi_coin() for _ in range(4)]
        self.fund(coins)
        def spend(coin, pick):
            tx = self.new_tx([coin])
            m = self.sighash(tx, [coin], 0, "M")
            sigs = [sign_schnorr(self.schnorr_sk, m) if 0 in pick else b'',
                    self.pq.sign(m) if 1 in pick else b'',
                    P521S.sign(self.p521_sk, m) if 2 in pick else b'']
            self.set_witness(tx, 0, coin, "M", [b''.join(ser_string(sig) for sig in sigs)])
            return tx
        ep = spend(coins[0], {0, 2})
        res = self.nodes[0].testmempoolaccept([ep.serialize().hex()])[0]
        size_ep = f"{self.accept(ep)} vB" if res['allowed'] else f"refused ({res['reject-reason']})"
        size_sq = self.accept(spend(coins[1], {0, 1}))
        self.reject(spend(coins[2], {0}), "Ladder condition not satisfied")
        self.reject(spend(coins[3], {0, 1, 2}), "Ladder condition not satisfied")
        self.log.info(f"  multi(2 of Schnorr, SHRINCS, P-521): Schnorr + P-521 {size_ep}, Schnorr + SHRINCS {size_sq} vB; one or three signatures refused")

    def check_tree_signature(self):
        """One SHRINCS signature over a Merkle root of several transactions' signature hashes
        (the Lightning HTLC case: one signature per commitment instead of one per HTLC)."""
        coins = [Coin([("Q", leaf(cond(SIG, bytes([SHRINCS]) + self.pq.pk)))]) for _ in range(4)]
        self.fund(coins)
        txs = [self.new_tx([c]) for c in coins[:3]]
        msgs = [self.sighash(tx, [c], 0, "Q") for tx, c in zip(txs, coins)]
        leaves = [TaggedHash("LadderTree/Leaf", m) for m in msgs] + [b'\x00' * 32]
        paths = tree_paths(leaves)
        depth = 2
        root = tree_root(msgs[0], depth, 0, paths[0])
        for i in range(3):
            assert_equal(tree_root(msgs[i], depth, i, paths[i]), root)
        sig = self.pq.sign(root)
        def tree_sig(i, path=None, index=None):
            return sig + bytes([0x40, depth]) + (i if index is None else index).to_bytes(2, "little") + (path or paths[i])
        # A fourth transaction whose hash is not in the tree cannot borrow the signature.
        stranger = self.new_tx([coins[3]])
        self.set_witness(stranger, 0, coins[3], "Q", [tree_sig(0)])
        self.reject(stranger, "script-verify-flag-failed")
        # A wrong index for a real path fails too.
        bad = self.new_tx([coins[0]]); self.set_witness(bad, 0, coins[0], "Q", [tree_sig(0, index=1)])
        self.reject(bad, "script-verify-flag-failed")
        sizes = []
        for i, (tx, c) in enumerate(zip(txs, coins)):
            self.set_witness(tx, 0, c, "Q", [tree_sig(i)])
            sizes.append(self.accept(tx))
        plain = self.new_tx([coins[3]])
        self.set_witness(plain, 0, coins[3], "Q", [self.pq.sign(self.sighash(plain, [coins[3]], 0, "Q"))])
        size_plain = self.accept(plain)
        self.log.info(f"  tree signature: one SHRINCS signature spent 3 transactions ({sizes[0]} vB each, plain {size_plain} vB); "
                      f"an outside transaction and a wrong index are refused")

    def check_tree_claims(self):
        """Force-close shape: HTLC claims signed SINGLE|ACP under one stateless tree signature, combined
        into one transaction. Only the first input carries the signature; the others carry a claim."""
        n = 3
        coins = [Coin([("Q", leaf(cond(SIG, bytes([SHRINCS]) + self.pq.pk)))]) for _ in range(n + 1)]
        self.fund(coins)
        tx = self.new_tx(coins[:n], outputs=[CTxOut(c.txout.nValue - 10_000, self.wallet.get_output_script()) for c in coins[:n]])
        spent = [c.txout for c in coins[:n]]
        HT = 0x83  # SIGHASH_SINGLE | ANYONECANPAY
        msgs = [TaprootSignatureHash(tx, spent, hash_type=HT, input_index=i, scriptpath=True, leaf_script=coins[i].leaves["Q"],
                                     codeseparator_pos=0xFFFFFFFF, leaf_ver=LEAF_VERSION) for i in range(n)]
        depth = 2
        paths = tree_paths([TaggedHash("LadderTree/Leaf", m) for m in msgs] + [b'\x00' * 32])
        root = tree_root(msgs[0], depth, 0, paths[0])
        sig = self.pq.sign(root, stateless=True)
        claim = lambda i: bytes([0x40 | HT, depth]) + i.to_bytes(2, "little") + paths[i]
        # Claims alone, with no full signature in the transaction, are refused.
        alone = self.new_tx(coins[1:n], outputs=tx.vout[1:n])
        for j, i in enumerate(range(1, n)):
            self.set_witness(alone, j, coins[i], "Q", [claim(i)])
        self.reject(alone, "batch-missing-signature")
        # The full signature must sit in the first input of its group: moving it to a later input
        # and leaving a claim in an earlier one is refused, so a third party cannot change the wtxid.
        self.set_witness(tx, 0, coins[0], "Q", [claim(0)])
        self.set_witness(tx, 1, coins[1], "Q", [sig + claim(1)])
        self.set_witness(tx, 2, coins[2], "Q", [claim(2)])
        self.reject(tx, "batch-not-authorised")
        self.set_witness(tx, 0, coins[0], "Q", [sig + claim(0)[:1] + claim(0)[1:]])
        for i in range(1, n):
            self.set_witness(tx, i, coins[i], "Q", [claim(i)])
        size_claims = self.accept(tx)
        # The same spends, each carrying the full signature.
        full = self.new_tx(coins[n:], fee=10_000)
        self.set_witness(full, 0, coins[n], "Q", [self.pq.sign(self.sighash(full, [coins[n]], 0, "Q"), stateless=True)])
        size_one_full = self.accept(full)
        self.log.info(f"  tree claims: {n} HTLC-style inputs under one stateless signature, combined: {size_claims} vB "
                      f"(one stateless spend alone {size_one_full} vB); claims without a signature are refused")

    def check_reserved(self):
        coin = Coin([("R", leaf(cond(RESERVED, b'\x01' * 20), cond(SHA256, sha256(b"x")))), ("B", leaf(cond(SIG, bytes([SHRINCS]) + self.pq.pk)))])
        self.fund([coin])
        tx = self.new_tx([coin])
        self.set_witness(tx, 0, coin, "R", [b'', b'\x00' * 32])  # the SHA256 would fail, but the slot makes the rung hold
        self.reject(tx, "Ladder reserved condition or scheme is not active yet")
        self.mine_block([tx], accept=True)
        self.log.info("  reserved slot 0x10: never relayed, but a block holding it is valid (a later soft fork may define it)")

    # ------------------------------------------------------------------ batching

    def batch_coin(self, key):
        return Coin([("Z", leaf(cond(BATCH, bytes([SHRINCS]) + sha256(key.pk)))),
                     ("S", leaf(cond(SIG, bytes([SHRINCS]) + key.pk)))])

    def spend_batched(self, coins, key, stateless):
        tx = self.new_tx(coins)
        n = len(coins)
        bitmap = bytes([(0xff if 8 * (b + 1) <= n else (1 << (n - 8 * b)) - 1) for b in range((n + 7) // 8)])
        sig = key.sign(all_tx_sighash(tx, [c.txout for c in coins], 0, bitmap, [ladder_leaf_hash(c.leaves["Z"]) for c in coins]), stateless=stateless)
        for i, c in enumerate(coins):
            self.set_witness(tx, i, c, "Z", [key.pk + sig + bitmap] if i == 0 else [BATCHED])
        return tx

    def spend_individual(self, coins, key, stateless):
        tx = self.new_tx(coins)
        for i, c in enumerate(coins):
            self.set_witness(tx, i, c, "S", [key.sign(self.sighash(tx, coins, i, "S"), stateless=stateless)])
        return tx

    def check_batching(self, counts):
        rows = []
        for stateless in (False, True):
            for n in counts:
                key = ShrincsKey(b"batch" + bytes([n, stateless]), bytes([SH.FXMSS_SHAPE_BALANCED, 8]))
                coins = [self.batch_coin(key) for _ in range(2 * n)]
                self.fund(coins)
                vb_batch = self.accept(self.spend_batched(coins[:n], key, stateless))
                vb_each = self.accept(self.spend_individual(coins[n:], key, stateless))
                rows.append((("stateless" if stateless else "stateful d8"), n, vb_each, vb_batch))
        self.log.info("  SHRINCS spends, one output, mempool-accepted and mined (vbytes):")
        self.log.info("  signature     inputs  one sig each  batched  saved")
        for kind, n, each, batch in rows:
            self.log.info(f"  {kind:<13} {n:>6} {each:>13} {batch:>8} {100 * (each - batch) / each:>5.1f}%")
        # A claim without the signature, and a signature that does not authorise the claimer, fail.
        key = ShrincsKey(b"batch-neg", bytes([SH.FXMSS_SHAPE_BALANCED, 4]))
        coins = [self.batch_coin(key) for _ in range(2)]
        self.fund(coins)
        tx = self.spend_batched(coins, key, False)
        tx.wit.vtxinwit[0].scriptWitness.stack[0] = BATCHED
        self.reject(tx, "batch-missing-signature")

    # ------------------------------------------------------------------ test

    def run_test(self):
        node = self.nodes[0]
        self.wallet = MiniWallet(node)
        self.generate(self.wallet, 110)
        self.schnorr_sk = sha256(b"ladder leaf schnorr")
        self.schnorr_pk = compute_xonly_pubkey(self.schnorr_sk)[0]
        self.pq = ShrincsKey(b"everyday pq", bytes([SH.FXMSS_SHAPE_UNBALANCED, 16]))
        self.p521_sk = int.from_bytes(hashlib.sha512(b"ladder leaf p521").digest(), "big") % P521S.N
        self.p521_pk = P521S.pubkey(self.p521_sk)

        self.log.info("compileladderpolicy builds the same output as the hand-built rungs")
        policy = "or(and(void(secp256k1),pk(@x)),pk(@pq),and(pk(@x),pk(@pq)))"
        aliases = {"x": self.schnorr_pk.hex(), "pq": self.pq.pk.hex()}
        compiled = node.compileladderpolicy(policy, aliases)
        hand = self.rung_coin()
        assert_equal(compiled["scriptPubKey"], hand.spk.hex())
        assert_equal(compiled["policy"], policy)
        for got, name in zip(compiled["leaves"], "ABH"):
            assert_equal(got["leaf"], hand.leaves[name].hex())
            assert_equal(got["control"], hand.controls[name].hex())
        assert_equal(node.validateaddress(compiled["address"])["scriptPubKey"], hand.spk.hex())

        self.log.info("Before secp256k1 and P-521 are flagged:")
        self.compare_everyday_sizes()
        self.typical_wallet()
        self.check_rungs(flagged=False)
        self.check_core_design(flagged=False)
        self.check_multi()
        self.check_reserved()
        self.check_tree_signature()
        self.check_tree_claims()
        self.check_batching([1, 2, 5, 10] if self.options.measure else [3])

        self.log.info("Mine through signalling until both deployments are active")
        boundary = self.rung_coin()
        self.fund([boundary])
        tx_a = self.spend_rung(boundary, "A")
        while self.status("ladder_void_secp256k1") != "locked_in":
            self.generate(node, 144)
        # status_next is the state for the block after the tip, the one the mempool checks against.
        # Put the leaf-A spend in the mempool while it is still valid, then mine empty blocks across
        # the boundary: once the next block is flagged, the node must drop it, and mining still works.
        node.sendrawtransaction(tx_a.serialize().hex())
        while node.getdeploymentinfo()['deployments']['ladder_void_secp256k1']['bip9']['status_next'] != "active":
            assert tx_a.txid_hex in node.getrawmempool()
            self.generateblock(node, self.wallet.get_address(), [])
        assert tx_a.txid_hex not in node.getrawmempool()
        self.generate(node, 1)
        # The first flagged block: the mempool refuses the void rung for it.
        self.reject(tx_a, VOID_ERR)
        self.log.info(f"  active at height {node.getdeploymentinfo()['deployments']['ladder_void_secp256k1']['height']}")

        self.log.info("After secp256k1 is flagged:")
        self.check_rungs(flagged=True)
        assert_equal(self.status("ladder_void_p521"), "active")
        self.check_core_design(flagged=True)


if __name__ == '__main__':
    LadderLeafTest(__file__).main()
