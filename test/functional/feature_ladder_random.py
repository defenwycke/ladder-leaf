#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Ladder Leaf (PROTOTYPE): randomised spends, in the spirit of feature_taproot.py.

Each iteration draws a random policy (pk with Schnorr or SHRINCS keys, batch, sha256, older, after,
void, and/or/thresh), compiles it with compileladderpolicy, funds the output, and picks a rung.
It builds that rung's witness from the leaf bytes alone, then:
  - applies random mutations (drop, add or swap a witness item, corrupt a signature or preimage,
    weaken a timelock, corrupt the control block, use another rung's leaf, change the leaf version)
    and requires each to be refused by the mempool and, in a block, by both nodes (node 0 checks
    scripts in parallel, node 1 inline);
  - spends the correct witness, which must be accepted and mined.
The first half of the cases is spent before secp256k1 is flagged, the rest after: then a rung with
void(secp256k1) must be refused the same way, and every other rung must still spend (the flag only
voids, it never opens or changes anything else).

--iterations and --randomseed (the framework's) make runs reproducible.
"""

import copy
import random

from test_framework.key import compute_xonly_pubkey, sign_schnorr
from test_framework.messages import CTxOut
from test_framework.script import CScript, TaprootSignatureHash
from test_framework.authproxy import JSONRPCException
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet
from test_framework import shrincs as SH

from feature_ladder_leaf import LEAF_VERSION, LadderLeafTest, ShrincsKey, all_tx_sighash, ladder_leaf_hash, sha256

SIG, BATCH, OLDER, AFTER, SHA256, SCHEME_VOID = 0x01, 0x02, 0x03, 0x04, 0x05, 0x06
SECP256K1, SHRINCS = 0x01, 0x02
MAX_OLDER = 4


def parse_leaf(leaf):
    """[(type, payload)] of a Ladder Leaf (lengths below 0xfd, as all of ours are)."""
    n, pos, out = leaf[0], 1, []
    for _ in range(n):
        t, ln = leaf[pos], leaf[pos + 1]
        out.append((t, leaf[pos + 2:pos + 2 + ln]))
        pos += 2 + ln
    assert pos == len(leaf)
    return out


class Spendable:
    def __init__(self, compiled):
        self.spk = CScript(bytes.fromhex(compiled["scriptPubKey"]))
        self.leaves = [bytes.fromhex(l["leaf"]) for l in compiled["leaves"]]
        self.controls = [bytes.fromhex(l["control"]) for l in compiled["leaves"]]
        self.policy = compiled["policy"]
        self.outpoint = self.txout = None


class LadderRandomTest(LadderLeafTest):
    def add_options(self, parser):
        parser.add_argument("--iterations", type=int, default=40, help="random policies to spend")

    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        flag = "-vbparams=ladder_void_secp256k1:0:9999999999:0"
        self.extra_args = [[flag], [flag, "-par=1"]]

    # ---------------------------------------------------------------- random policies

    def random_condition(self, rng):
        kind = rng.choices(["pks", "pkq", "batch", "sha", "older", "after", "void"], [5, 3, 1, 2, 2, 2, 3])[0]
        if kind == "pks":
            return f"pk(@s{rng.randrange(len(self.schnorr))})"
        if kind == "pkq":
            return f"pk(@q{rng.randrange(len(self.pq))})"
        if kind == "batch":
            return f"batch(@q{rng.randrange(len(self.pq))})"
        if kind == "sha":
            return f"sha256({sha256(self.preimages[rng.randrange(len(self.preimages))]).hex()})"
        if kind == "older":
            return f"older({rng.randint(1, MAX_OLDER)})"
        if kind == "after":
            return f"after({rng.randint(1, self.after_max)})"
        return rng.choice(["void(secp256k1)", "void(secp256k1)", "void(shrincs)"])

    def random_policy(self, rng, depth=0):
        if depth >= 3 or rng.random() < 0.35:
            return self.random_condition(rng)
        op = rng.choice(["or", "and", "and", "thresh"])
        n = rng.randint(2, 3)
        args = [self.random_policy(rng, depth + 1) for _ in range(n)]
        if op == "thresh":
            return f"thresh({rng.randint(1, n)},{','.join(args)})"
        return f"{op}({','.join(args)})"

    def aliases(self):
        a = {f"s{i}": compute_xonly_pubkey(k)[0].hex() for i, k in enumerate(self.schnorr)}
        a.update({f"q{i}": k.pk.hex() for i, k in enumerate(self.pq)})
        return a

    # ---------------------------------------------------------------- witnesses

    def build_spend(self, coin, r, locktime=None, sequence=None):
        conds = parse_leaf(coin.leaves[r])
        older = max([int.from_bytes(p, 'little') for t, p in conds if t == OLDER], default=0)
        after = max([int.from_bytes(p, 'little') for t, p in conds if t == AFTER], default=0)
        tx = self.new_tx([coin])
        tx.vin[0].nSequence = sequence if sequence is not None else (older if older else 0xfffffffd)
        tx.nLockTime = locktime if locktime is not None else after
        msg = TaprootSignatureHash(tx, [coin.txout], hash_type=0, input_index=0, scriptpath=True, leaf_script=coin.leaves[r],
                                   codeseparator_pos=0xFFFFFFFF, leaf_ver=LEAF_VERSION)
        items = []
        for t, p in conds:
            if t == SIG and p[0] == SECP256K1:
                items.append(sign_schnorr(self.schnorr_by_pk[p[1:]], msg))
            elif t == SIG:
                items.append(self.pq_by_pk[p[1:]].sign(msg))
            elif t == BATCH:
                key = self.pq_by_id[p[1:]]
                items.append(key.pk + key.sign(all_tx_sighash(tx, [coin.txout], 0, b'\x01', [ladder_leaf_hash(coin.leaves[r])])) + b'\x01')
            elif t == SHA256:
                items.append(self.preimage_by_hash[p])
            else:
                items.append(b'')
        tx.wit.vtxinwit[0].scriptWitness.stack = items + [coin.leaves[r], coin.controls[r]]
        return tx, conds

    def mutations(self, rng, coin, r, conds):
        """(label, tx) pairs that must all be invalid."""
        out = []
        good = self.build_spend(coin, r)[0]
        def base():
            return copy.deepcopy(good)
        stack_len = len(conds)
        tx = base(); tx.wit.vtxinwit[0].scriptWitness.stack.pop(rng.randrange(stack_len)); out.append(("drop item", tx))
        tx = base(); tx.wit.vtxinwit[0].scriptWitness.stack.insert(rng.randrange(stack_len + 1), b''); out.append(("extra item", tx))
        sigs = [i for i, (t, _) in enumerate(conds) if t in (SIG, BATCH)]
        if sigs:
            i = rng.choice(sigs)
            tx = base()
            item = bytearray(tx.wit.vtxinwit[0].scriptWitness.stack[i])
            j = rng.randrange(48 if conds[i][0] == BATCH else 0, len(item) - (1 if conds[i][0] == BATCH else 0))
            item[j] ^= 1 << rng.randrange(8)
            tx.wit.vtxinwit[0].scriptWitness.stack[i] = bytes(item)
            out.append(("corrupt signature", tx))
        hashes = [i for i, (t, _) in enumerate(conds) if t == SHA256]
        if hashes:
            tx = base(); tx.wit.vtxinwit[0].scriptWitness.stack[rng.choice(hashes)] = b'wrong preimage'; out.append(("wrong preimage", tx))
        olders = [int.from_bytes(p, 'little') for t, p in conds if t == OLDER]
        if olders:
            out.append(("sequence below older", self.build_spend(coin, r, sequence=max(olders) - 1)[0]))
        afters = [int.from_bytes(p, 'little') for t, p in conds if t == AFTER]
        if afters:
            out.append(("locktime below after", self.build_spend(coin, r, locktime=max(afters) - 1)[0]))
        tx = base(); c = bytearray(tx.wit.vtxinwit[0].scriptWitness.stack[-1])
        if len(c) > 1:
            c[rng.randrange(1, len(c))] ^= 1
            tx.wit.vtxinwit[0].scriptWitness.stack[-1] = bytes(c); out.append(("corrupt control path", tx))
        tx = base(); c = bytearray(tx.wit.vtxinwit[0].scriptWitness.stack[-1]); c[0] = 0xc1
        tx.wit.vtxinwit[0].scriptWitness.stack[-1] = bytes(c); out.append(("tapscript leaf version", tx))
        others = [k for k in range(len(coin.leaves)) if coin.leaves[k] != coin.leaves[r]]
        if others:
            k = rng.choice(others)
            tx = base(); tx.wit.vtxinwit[0].scriptWitness.stack[-2] = coin.leaves[k]; out.append(("another rung's leaf", tx))
        distinct = [(a, b) for a in range(stack_len) for b in range(a + 1, stack_len)
                    if tx.wit.vtxinwit[0].scriptWitness.stack[a] != tx.wit.vtxinwit[0].scriptWitness.stack[b]]
        if distinct:
            a, b = rng.choice(distinct)
            tx = base(); s = tx.wit.vtxinwit[0].scriptWitness.stack; s[a], s[b] = s[b], s[a]; out.append(("swap items", tx))
        return out

    def flag_secp256k1(self):
        node = self.nodes[0]
        while node.getdeploymentinfo()['deployments']['ladder_void_secp256k1']['bip9']['status_next'] != "active":
            self.generate(node, 1)
        self.log.info(f"  secp256k1 flagged from height {node.getblockcount() + 1}")

    def must_fail(self, label, tx):
        res = self.nodes[0].testmempoolaccept([tx.serialize().hex()])[0]
        assert not res['allowed'], f"{label}: mempool accepted {res}\n policy {self.cur.policy}\n witness {[i.hex() for i in tx.wit.vtxinwit[0].scriptWitness.stack]}"
        self.mine_block([tx], accept=False)

    # ---------------------------------------------------------------- test

    def run_test(self):
        node = self.nodes[0]
        rng = random.Random(random.getrandbits(64))  # the framework seeds random from --randomseed
        self.wallet = MiniWallet(node)
        self.generate(self.wallet, 120)
        self.after_max = node.getblockcount()
        self.schnorr = [sha256(b"random schnorr %d" % i) for i in range(3)]
        self.schnorr_by_pk = {compute_xonly_pubkey(k)[0]: k for k in self.schnorr}
        # Balanced depth-8 trees: 256 stateful signatures per key before the stateless fallback.
        self.pq = [ShrincsKey(b"random pq %d" % i, bytes([SH.FXMSS_SHAPE_BALANCED, 8])) for i in range(2)]
        self.pq_by_pk = {k.pk: k for k in self.pq}
        self.pq_by_id = {sha256(k.pk): k for k in self.pq}
        self.preimages = [sha256(b"preimage one"), sha256(b"preimage two")]  # 32 bytes, as required
        self.preimage_by_hash = {sha256(p): p for p in self.preimages}
        aliases = self.aliases()

        cases = []
        while len(cases) < self.options.iterations:
            policy = self.random_policy(rng)
            try:
                compiled = node.compileladderpolicy(policy, aliases)
            except JSONRPCException as e:
                # The compiler refuses outputs with a void contact but no exit rung (no void, needs a signature).
                assert "keep at least one rung" in e.error["message"], e.error
                continue
            if len(compiled["leaves"]) > 8 or any(len(parse_leaf(bytes.fromhex(l["leaf"]))) > 8 for l in compiled["leaves"]):
                continue
            # The canonical form round-trips through the RPC.
            assert_equal(node.compileladderpolicy(compiled["policy"], aliases)["scriptPubKey"], compiled["scriptPubKey"])
            cases.append(Spendable(compiled))
        self.fund(cases)
        self.generate(node, MAX_OLDER)  # every older() can now be met

        stats = {"valid": 0, "void refused": 0, "mutations refused": 0}
        half = len(cases) // 2
        for n, coin in enumerate(cases):
            if n == half:
                self.flag_secp256k1()
            self.cur = coin
            r = rng.randrange(len(coin.leaves))
            self.log.debug(f"case {n}: {coin.policy}, rung {r}")
            tx, conds = self.build_spend(coin, r)
            for label, bad in self.mutations(rng, coin, r, conds):  # signs once more, plus timelock variants
                self.must_fail(label, bad)
                stats["mutations refused"] += 1
            if n >= half and any(t == SCHEME_VOID and p == bytes([SECP256K1]) for t, p in conds):
                self.must_fail("void rung after the flag", tx)
                stats["void refused"] += 1
            else:
                self.accept(tx)
                stats["valid"] += 1
            if n % 10 == 9:
                self.log.info(f"  {n + 1} policies: {stats}")
        self.log.info(f"Done: {stats}")
        self.sync_all()
        assert_equal(self.nodes[0].getbestblockhash(), self.nodes[1].getbestblockhash())


if __name__ == '__main__':
    LadderRandomTest(__file__).main()
