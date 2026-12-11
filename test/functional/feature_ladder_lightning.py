#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A Lightning channel built from Ladder Leaf conditions, measured on regtest.

Every BOLT 3 output is written as Ladder leaves (the templates in the paper's Section 6). Channel
keys are SHRINCS and sign stateless. The test funds a channel, broadcasts a commitment, closes a
second channel cooperatively, combines three HTLC second-stage spends into one transaction (one
tree signature per party, the other inputs carry tree claims), and spends the revocation,
preimage, delayed and anchor paths. It logs the size of every transaction.
"""

from test_framework.messages import CTxOut, ser_string
from test_framework.script import TaggedHash, TaprootSignatureHash

from feature_ladder_leaf import (AFTER, LEAF_VERSION, MULTI, OLDER, SHA256, SHRINCS, SIG, Coin,
                                 LadderLeafTest, ShrincsKey, cond, leaf, sha256, tree_paths)
from test_framework import shrincs as SH

SINGLE_ACP = 0x83
TREE = 0x40
DELAY = 6


def le32(n):
    return n.to_bytes(4, "little")


def pk(key):
    return cond(SIG, bytes([SHRINCS]) + key.pk)


def multi2(a, b):
    return cond(MULTI, bytes([2, SHRINCS]) + a.pk + bytes([SHRINCS]) + b.pk)


class LadderLightningTest(LadderLeafTest):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [[]]

    def key(self, name):
        return ShrincsKey(b"ln " + name.encode(), bytes([SH.FXMSS_SHAPE_UNBALANCED, 16]))

    def msg(self, tx, coins, i, name, hash_type=0):
        return TaprootSignatureHash(tx, [c.txout for c in coins], hash_type=hash_type, input_index=i, scriptpath=True,
                                    leaf_script=coins[i].leaves[name], codeseparator_pos=0xFFFFFFFF, leaf_ver=LEAF_VERSION)

    def output_coin(self, tx, n, coin):
        from test_framework.messages import COutPoint
        coin.outpoint = COutPoint(tx.txid_int, n)
        coin.txout = tx.vout[n]
        return coin

    def run_test(self):
        from test_framework.wallet import MiniWallet
        node = self.nodes[0]
        self.wallet = MiniWallet(node)
        self.generate(self.wallet, 110)
        k = {n: self.key(n) for n in ("L_fund", "R_fund", "L_htlc", "R_htlc", "R_rev", "L_delayed", "R_pay")}
        s = sha256(b"per-commitment secret")          # revealed when the commitment is revoked
        rev = cond(SHA256, sha256(s))
        preimages = [sha256(b"payment %d" % i) for i in range(4)]
        H = [sha256(p) for p in preimages]
        sizes = {}

        def funding():
            return Coin([("F", leaf(multi2(k["L_fund"], k["R_fund"])))])

        def to_local():
            return Coin([("rev", leaf(rev, pk(k["R_rev"]))), ("del", leaf(cond(OLDER, le32(DELAY)), pk(k["L_delayed"])))])

        def to_remote():
            return Coin([("pay", leaf(cond(OLDER, le32(1)), pk(k["R_pay"])))])

        def offered(h):
            return Coin([("rev", leaf(rev, pk(k["R_rev"]))), ("pre", leaf(cond(SHA256, h), pk(k["R_htlc"]))),
                         ("tmo", leaf(multi2(k["L_htlc"], k["R_htlc"])))])

        def received(h, expiry):
            return Coin([("rev", leaf(rev, pk(k["R_rev"]))), ("tmo", leaf(cond(AFTER, le32(expiry)), pk(k["R_htlc"]))),
                         ("suc", leaf(cond(SHA256, h), multi2(k["L_htlc"], k["R_htlc"])))])

        def anchor():
            return Coin([("key", leaf(pk(k["L_fund"]))), ("any", leaf(cond(OLDER, le32(16))))])

        def slots(*sigs):
            return b''.join(ser_string(x) for x in sigs)

        self.log.info("Open two channels (funding output: multi(2, L, R) of SHRINCS keys)")
        chan, chan2 = funding(), funding()
        self.fund([chan, chan2], amount=2_000_000)

        self.log.info("Commitment transaction: to_local, to_remote, 3 offered HTLCs, 1 received HTLC, 2 anchors")
        expiry = node.getblockcount() + 5
        outs = [to_local(), to_remote(), offered(H[0]), offered(H[1]), offered(H[2]), received(H[3], expiry), anchor(), anchor()]
        values = [600_000, 600_000, 150_000, 150_000, 150_000, 150_000, 330, 330]
        commit = self.new_tx([chan], outputs=[CTxOut(v, c.spk) for v, c in zip(values, outs)])
        m = self.msg(commit, [chan], 0, "F")
        self.set_witness(commit, 0, chan, "F", [slots(k["L_fund"].sign(m, stateless=True), k["R_fund"].sign(m, stateless=True))])
        sizes["commitment (8 outputs, funding 2-of-2 spend)"] = self.accept(commit)
        for n, c in enumerate(outs):
            self.output_coin(commit, n, c)
        to_l, to_r, off0, off1, off2, recv, anc0, anc1 = outs

        self.log.info("Cooperative close of the second channel")
        close = self.new_tx([chan2], outputs=[CTxOut(990_000, self.wallet.get_output_script()), CTxOut(990_000, self.wallet.get_output_script())])
        m = self.msg(close, [chan2], 0, "F")
        self.set_witness(close, 0, chan2, "F", [slots(k["L_fund"].sign(m, stateless=True), k["R_fund"].sign(m, stateless=True))])
        sizes["cooperative close (2 outputs)"] = self.accept(close)

        self.log.info("Force-close HTLCs: two timeouts and one success combined, one tree signature per party")
        self.generate(node, max(0, expiry - node.getblockcount()))
        coins = [off0, off1, recv]
        names = ["tmo", "tmo", "suc"]
        second = [to_local() for _ in coins]
        tx = self.new_tx(coins, outputs=[CTxOut(c.txout.nValue - 2_000, o.spk) for c, o in zip(coins, second)])
        tx.nLockTime = expiry
        depth = 2

        def tree(hash_type):
            msgs = [self.msg(tx, coins, i, names[i], hash_type) for i in range(3)]
            paths = tree_paths([TaggedHash("LadderTree/Leaf", x) for x in msgs] + [b'\x00' * 32])
            from feature_ladder_leaf import tree_root
            return tree_root(msgs[0], depth, 0, paths[0]), paths

        r_root, r_paths = tree(SINGLE_ACP)   # remote presigns at commitment time
        l_root, l_paths = tree(0)            # local signs at broadcast
        r_sig, l_sig = k["R_htlc"].sign(r_root, stateless=True), k["L_htlc"].sign(l_root, stateless=True)

        def tail(ht, i, paths):
            return bytes([TREE | ht, depth]) + i.to_bytes(2, "little") + paths[i]

        for i in range(3):
            lslot = (l_sig if i == 0 else b'') + tail(0, i, l_paths)
            rslot = (r_sig if i == 0 else b'') + tail(SINGLE_ACP, i, r_paths)
            items = [slots(lslot, rslot)] if names[i] == "tmo" else [preimages[3], slots(lslot, rslot)]
            self.set_witness(tx, i, coins[i], names[i], items)
        sizes["3 HTLC second stages combined (tree signatures + claims)"] = self.accept(tx)

        self.log.info("Penalty, preimage, delayed and anchor paths")
        # The remote party revokes-and-punishes the old to_local with the revealed secret.
        p = self.new_tx([to_l])
        self.set_witness(p, 0, to_l, "rev", [s, k["R_rev"].sign(self.msg(p, [to_l], 0, "rev"), stateless=True)])
        sizes["revocation (penalty) spend of to_local"] = self.accept(p)
        # The remote party claims an offered HTLC with the payment preimage.
        p = self.new_tx([off2])
        self.set_witness(p, 0, off2, "pre", [preimages[2], k["R_htlc"].sign(self.msg(p, [off2], 0, "pre"), stateless=True)])
        sizes["offered HTLC claimed with the preimage"] = self.accept(p)
        # to_remote after its 1-block delay.
        p = self.new_tx([to_r])
        p.vin[0].nSequence = 1
        self.set_witness(p, 0, to_r, "pay", [b'', k["R_pay"].sign(self.msg(p, [to_r], 0, "pay"), stateless=True)])
        sizes["to_remote (1-block delay)"] = self.accept(p)
        # A second-stage output spent on its delayed path.
        so = self.output_coin(tx, 0, second[0])
        self.generate(node, DELAY)
        p = self.new_tx([so])
        p.vin[0].nSequence = DELAY
        self.set_witness(p, 0, so, "del", [b'', k["L_delayed"].sign(self.msg(p, [so], 0, "del"), stateless=True)])
        sizes["second-stage output, delayed path"] = self.accept(p)
        # Anchors: by key now, by anyone after 16 blocks.
        self.generate(node, 16)
        p = self.new_tx([anc0, anc1], fee=0, outputs=[CTxOut(0, b'\x6a')])
        p.vin[1].nSequence = 16
        self.set_witness(p, 0, anc0, "key", [k["L_fund"].sign(self.msg(p, [anc0, anc1], 0, "key"), stateless=True)])
        self.set_witness(p, 1, anc1, "any", [b''])
        self.mine_block([p], accept=True)  # 660 sats cannot pay a relay fee; a block accepts it
        sizes["two anchors (key, and anyone after 16 blocks), mined"] = p.get_vsize()

        for name, v in sizes.items():
            self.log.info(f"  {name}: {v} vB")


if __name__ == '__main__':
    LadderLightningTest(__file__).main()
