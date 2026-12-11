# Ladder Leaf: scope and goals (draft 1, 11.12.2026)

> For us to go through together. Supersedes the open parts of `RUNG_TX_PROPOSAL.md` (09.12.2026),
> which stays as the record. Nothing here is posted. Byte values are placeholders. Numbers marked 📏
> are measured; anything else is design or arithmetic and must be measured before it goes public.

## Decisions (11.12.2026)

| | Decision |
|---|---|
| A | **A rung is a leaf version inside their output** (the 07.12 Core design / BIP 360 P2MR). No container of our own; RUNG_TX v4 stays dead (value-only outputs are a hard fork). |
| B | **One consensus flag per signature scheme** (at least secp256k1). Owners put a `SCHEME_LIVE` contact on any rung they choose. Replaces their Tripwire. |
| C | **SHRINCS state is handled by batching plus OP_CBV key windows.** A wallet unsure of its state signs stateless, once per transaction. |
| D | **Batching uses the OP_CBV v4 form** (full signature + bitmap + claims, lowest-index placement). |
| E | **Lightning must be able to migrate** on fork 1. It gets its own section below. |

## The pieces and what each achieves

### 1. Rung leaf version
A leaf holds a rung: a flat list of typed conditions that must all hold (AND). Alternatives are
separate leaves (OR), as the tree already works. No opcodes, no stack, no interpreter.
- **Goal:** the smallest consensus surface any PQ leaf language can have, for a migration every
  wallet must get right under a short timeline.
- **Goal:** near-zero switching cost: their output, their tree, their schemes; only the leaf differs.
- **Goal:** cannot be refused, only delayed. A new leaf version on an existing output type is its own
  soft fork, so it can follow their fork if it does not ride with it.

### 2. Typed signature schemes
Every signature condition names its scheme in a field consensus reads. Fork 1: **secp256k1
Schnorr, SHRINCS**. Reserved: SLH-DSA, ML-DSA, FALCON, P-521.
- **Goal:** consensus and wallets can see which rungs depend on which scheme. Pieces 4 and 5 rely on
  this; a programmable leaf (Tapscript-like or Register Script) cannot offer it.
- **Goal:** no P-521 in fork 1. It is a hedge against a *classical* break of secp256k1 and does not
  stand against Shor. Add it from its reserved ID if that classical break ever shows up.

### 3. Fork-1 conditions
`PQ_SIG` (with hashtype), `PQ_BATCH`, `OLDER`, `AFTER`, `SHA256`, `SCHEME_LIVE`.
Multisig is one rung per k-subset (no threshold condition, as in `RUNG_LEAF_SPEC.md`).
- **Goal:** covers payments, multisig, timelocked vaults and Lightning (see below), nothing more.

### 4. `void(scheme)`: the contact (replaced `SCHEME_LIVE` / `!live` on 11.12.2026)
- A leaf carrying `void(scheme)` stops working once a soft fork flags that scheme. No inverted form:
  a flag can only void leaves, never open one, so every flag is a plain soft fork and flags for
  SHRINCS or later schemes can be added when needed (no need to define them all in fork 1).
- Takes no witness data. On a scheme with no flag yet (reserved or not) it simply holds.
- **Goal:** owners consent at creation, so voiding is not confiscation. Coins that never move into
  such an output (old, lost, Satoshi's) are untouched: the legacy-freeze question stays separate.
- **Goal:** migrate once, early: keep spending with Schnorr; if the flag comes the coin is already
  protected, with no second move in a crisis. What it protects against precisely: Schnorr public keys
  that leaked anyway (xpubs, reuse, earlier spends). At rest, P2MR already hides keys.
- Hybrid leaves (Schnorr AND SHRINCS) carry no contact and stay valid. (The current Core design also
  keeps hybrids; an earlier note here said it banned them, which is no longer true.)
- Against the Core tripwire: same consent model; the difference is the trigger. A tripwire needs
  someone to prove a break publicly (a thief never will) and covers only its curve; a flag is a soft
  fork, slower, but needs no attacker cooperation, and nobody opposes a flag that only touches
  coins whose owners asked for it.

### 5. The flag
One flag per signature scheme, each its own versionbits deployment, all defined in fork 1 and never
active until a later soft fork turns one on (user decision 11.12.2026: a void for every scheme):
`ladder_void_secp256k1` (bit 3), `ladder_void_shrincs` (5), `ladder_void_slh_dsa_128s` (6),
`ladder_void_ml_dsa_44` (7), `ladder_void_falcon_512` (8), `ladder_void_p521` (9); `ladder_template`
is bit 4. A flag voids only its own scheme's contact. The on-chain trip proof was built and shelved (branch `shelf/trip-proof`): an attacker who
can break the curve steals quietly and never trips it.
- **Goal:** a trigger nobody can fake, that only touches leaves whose owners opted in.

### 6. Batching (`batch(K)`; was OP_CBV v4, renamed 11.12.2026)
One whole-transaction signature per key per transaction; other inputs claim it with an empty item
and a bitmap bit.
- **Goal:** migration fits in block space. A hash-based scheme cannot aggregate; this removes the
  repeat signature per input, the piece missing from the Core design and from Register Script.
- **Goal:** makes the SHRINCS stateless fallback (5,777 B) affordable, because it is paid once per
  transaction (decision C).
- 📏 against SLH-DSA-128s: marginal batched input 59.3 vB vs ~2,000 vB. **Must be re-measured on
  SHRINCS**, stateful and stateless, before any number is published.

### 7. Reserved conditions for later forks
IDs and field layouts are frozen in fork 1. Until activated:
- the parser checks layout and size caps as for any condition;
- a reserved condition makes **its whole rung hold**, ignoring inversion and the other conditions
  (otherwise an inverted reserved condition turns an invalid spend valid at activation = hard fork);
- policy refuses to relay or mine any spend that touches one.

Each group activates through its own versionbits deployment. IDs that are neither active nor
reserved are rejected.
- **Goal:** every later feature is a clean soft fork.
- **Goal:** unlike OP_SUCCESS, parse-time anti-spam caps cover inactive conditions too.
- **Cost:** a reserved condition's layout is fixed, so later-fork specs must be finished first.

### 8. Wallet rule
Every output carries at least one PQ rung without a `SCHEME_LIVE` contact. Standardness and wallets,
not consensus (hidden leaves cannot be checked at spend time, same as their design).
- **Goal:** funds stay spendable after any flag.

## Lightning (decision E)

The fork-1 conditions express an HTLC channel:

| Output | Rungs |
|---|---|
| Funding 2-of-2 | `PQ_SIG(A) AND PQ_SIG(B)` |
| to_local | `SHA256(rev) AND PQ_SIG(remote)` · `OLDER(delay) AND PQ_SIG(local)` |
| Offered / received HTLC | revocation rung · `SHA256(payment_hash) AND PQ_SIG(remote)` · timeout via pre-signed second stage (`AFTER`) |

Work that falls on the Lightning protocol (BOLTs), not on the leaf:
1. **Revocation without EC arithmetic.** Per-commitment points and revocation keys add EC points.
   Replace with a revocation *secret* checked by `SHA256`.
2. **No MuSig.** Cooperative close is two PQ signatures.
3. **No adaptor signatures**, so no PTLCs. HTLCs stay.
4. **Signature volume.** Every update signs the commitment and each HTLC transaction. That collides
   with SHRINCS stateful limits; off-chain signatures probably use the stateless path (bandwidth,
   not block space). To check.
5. **Sighash flags.** `PQ_SIG` needs `SINGLE|ANYONECANPAY` for pre-signed HTLC transactions.
6. **No `SCHEME_LIVE` on penalty or claim rungs.** A flag firing mid-channel would let a cheater
   escape. Lightning rungs are PQ or hybrid.

## The other leaf languages

| | Core design (07.12) | Register Script (Rubin) | Rung leaf |
|---|---|---|---|
| Placement | new P2MR-style output, two leaf versions | P2MR leaf version (`0xe8`, provisional) | P2MR leaf version (`0xc6`, placeholder; `0xc2`/`0xc4` are SHRINCSnet's) |
| Leaf model | Tapscript-like | register VM: 15 registers, bounded loops, work budget | typed AND-list, no interpreter |
| Schemes | SHRINCS, P-521, secp256k1 hybrids | written as programs (SLH-DSA, WOTS, SHRINCS, Schnorr, P-521, custom curves) | typed field read by consensus |
| Hybrid | AND within a leaf; hybrids cannot be switched off apart | OR between two leaves | AND within a rung, contact optional |
| Retiring a scheme | Tripwire, whole ECC leaf type | none (spend the other leaf) | per-scheme flag, per-rung opt-in |
| Batching | none | none (digest caching only) | `PQ_BATCH` |
| Future features | not specified | OP_SUCCESS markers | reserved IDs, frozen layouts |
| Anti-spam | Script limits | work budget funded by witness bytes | typed fields, structural caps |
| Tooling | institutional backing | C11 interpreter, Python demo, Lean proofs, playground | Ladder code base (Core v30 fork), OP_CBV prototype |

What this means for us:
- Register Script **validates option A**: a new leaf language under P2MR is a recognised route.
- It is the opposite philosophy: wallets *program* signature schemes; Rung *names* them. That gives
  us the two things it cannot do, **per-scheme retirement** and **native batching**, and costs us
  flexibility. Lead with those two.
- Its work budget (witness bytes fund verification work) is a well-built cost model. Check whether
  Rung needs one: typed conditions have fixed costs, but SHRINCS verify time per byte should be
  measured against Schnorr.
- It is ahead on rigour (Lean proofs, interpreter). Our answer has to be measurements and a small
  spec, not breadth.
- Not verified: the 3.3-7.7x speed claim in press coverage was not on the pages read.

## Open items

1. **Flag details:** NUMS derivation per scheme, the delay length, whether a trip can ever be undone
   (proposal: never).
2. **Rescue rung:** what an inverted `SCHEME_LIVE` rung actually checks (seed-knowledge proof needs
   its own condition, so it is a later fork; say so).
3. **Re-measure on SHRINCS:** batched vs unbatched, stateful vs stateless, with key windows.
4. **Lightning:** go through points 1-6 with someone who knows the BOLTs; signature volume first.
5. **Positioning: DECIDED 11.12.2026, offer both.**
   - **Track 1, `PQ_BATCH` on its own.** Works in any leaf language: in the Core design's
     Tapscript-like leaf as the OP_CBV v4 batch key type (`0xB0 || SHA256(K)` through the
     unknown-key-type hook), in Register Script as an op, in a rung as a condition. The ask is small
     and nobody else owns it.
   - **Track 2, the rung leaf.** The full proposal, with `PQ_BATCH` as a built-in condition and
     `SCHEME_LIVE` as the thing other leaf languages cannot express.
   - The two must not depend on each other. If the rung leaf is declined, batching still stands;
     if batching lands in their leaf first, the rung leaf reuses the same rule. One transaction-level
     batch rule, shared by every leaf type (context-bound, as in v4).
   - Still to decide: one Delving post that presents both, or two posts (batching first).

## Sources
- Core design, 07.12.2026: https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338
- Register Script: https://jeremyrubin.github.io/regscript/index.html ·
  spec https://jeremyrubin.github.io/regscript/guide/text/register-script.html ·
  hybrids https://jeremyrubin.github.io/regscript/guide/text/p2mr-hybrid-signatures.html
- Forklog on the Core design: https://forklog.com/en/bitcoin-developers-outline-post-quantum-upgrade-with-shrincs-p-521/

## Build log

- 11.12.2026: name **Ladder Leaf**; leaf version moved to **`0xc6`** (SHRINCSnet uses `0xc2` for its PQ
  Tapscript leaf and `0xc4` for P-521; Register Script `0xe8`).
- 11.12.2026: SHRINCS verifier ported to C++ (`core/src/crypto/shrincs.{h,cpp}`, branch `ladder-leaf` of
  private `defenwycke/op-cbv`): 574/574 BIP vectors, 41/41 SHRINCSnet vectors. Key type for the
  placeholder PQ checksig and OP_CBV batch key `0xb1`.
- 11.12.2026: Ladder Leaf consensus code, versionbits deployments `ladder_retire_secp256k1` (bit 3) and
  `ladder_template` (bit 4). Unit tests and `feature_ladder_leaf.py` (2 nodes, real blocks) pass:
  rungs before/after retirement, TEMPLATE inactive (non-standard, consensus-valid) then enforced, batching.
- 11.12.2026 measured (AMD Ryzen 7 7730U, `bench_bitcoin`): verify Schnorr 31.6 us; SHRINCS stateful
  14.6 us (SHA-NI) / 56.2 us (portable SHA256); stateless 99.3 / 429.2 us. Validation weights set from
  the portable figures: Schnorr 50, SHRINCS stateful 100, stateless 700.
- 11.12.2026 measured sizes (regtest, mined, one output): single spends Schnorr 138 vB, SHRINCS
  stateful 263 vB, hybrid 292 vB. Batching (vB, one sig each -> batched): stateful 660 B sig
  283->291 (1 input), 511->350 (2), 1198->529 (5), 2341->827 (10, -64.7%); stateless 1562->1570,
  3070->1630, 7594->1808, 15134->2106 (10, -86.1%). Each extra batched input: 59.6 vB.
- Design sheet (A4): `ladder_leaf_a4.html`, published as an artifact.
- 11.12.2026 **decided: no on-chain trip proof.** Built and tested on branch `shelf/trip-proof`
  (a key-path spend of a P2TR canary under a NUMS key retires secp256k1 100 blocks later). Dropped
  because a party able to break secp256k1 gains more by quietly taking outputs whose keys are already
  on chain, so the canary only fires for an honest breaker. Retirement is by soft fork (versionbits).
  Coins are safe without any retirement if they hold a PQ or hybrid rung.
- 11.12.2026 **design rule found by testing: retirement is not a pure tightening.** It closes the
  inverted `SCHEME_LIVE` contact, so rescue rungs become spendable. Two consequences:
  1. Every retirement trigger must be defined in fork 1 (a reserved versionbits deployment per
     scheme). A trigger added by a later soft fork would be a hard fork for inverted contacts.
  2. Mempool checks must use the next block's Ladder rules, not the tip's (fixed; the functional test
     now spends a rescue rung in the exact activation block).
  Open: transactions accepted under retired rules stay in the mempool if a reorg un-retires (and the
  reverse); a full design needs a mempool re-check when the Ladder flags change.

## Lightning signature volume (11.12.2026)

**Counted** (SHA256 compressions in the BIP reference, `doc/ladder-leaf/tools/`), **calibrated** by
the measured stateless verify (3,373 compressions in 99.3 us with SHA-NI, 429.2 us without, so
29.4 / 127 ns per compression). Times below are count x calibration: estimates, not a C signer.

| Operation | Compressions | SHA-NI | Generic |
|---|---|---|---|
| Stateless sign | 3,391,983 | ~100 ms | ~430 ms |
| Keygen, balanced tree depth 8 (256 leaves) | 845,308 | ~25 ms | ~107 ms |
| Keygen, balanced depth 16 (65,536 leaves) | 68,475,388 | ~2.0 s | ~8.7 s |
| Stateful verify | 504 | 14.6 us measured | 56.2 us measured |

**Measured with the C++ signer** (`src/crypto/shrincs.cpp`, byte-identical to the BIP reference on 12
vectors; `bench_bitcoin`, SHA-NI, AMD Ryzen 7 7730U, 11.12.2026): stateless sign **100.5 ms**;
keygen balanced depth 16 **1.98 s**; stateful sign with a cached depth-20 tree **20.8 us**. The
estimates above held to within 1%. Keygen for depth 20 is ~32 s by the same scaling (16x depth 16),
not measured.

(The reference's stateful *sign* rebuilds the whole tree because it keeps no state; a real signer
caches the tree, so a stateful signature is one WOTS+C signature plus a cached path.)

**The load.** Every commitment update needs a signature from each side's funding key, and one per
HTLC on the second-stage transactions. A forwarded payment costs each node about four commitment
signatures (two rounds on each of two channels).

**Finding 1: the commitment number is the stateful counter.** Lightning already numbers commitments
monotonically, both peers agree on the number, and BOLT 2 requires retransmitting an identical
`commitment_signed` after reconnecting. So the funding key's leaf index = the commitment number: no
new state, and a resend signs the same message with the same leaf, which is safe. Depth 20 gives
about a million updates per channel (keygen ~32 s SHA-NI, once per channel, in the background);
past that, splice to a new funding key or use the stateless path. Signing is then cheap.

**Finding 2: stateless for every update is too slow for routing nodes.** ~100 ms per signature means
~400 ms CPU per forwarded payment per node with SHA-NI (~1.7 s without), against tens of
microseconds today. Fine for a wallet, not for a busy router.

**Finding 3: HTLC signatures need per-commitment keys.** Up to 483 HTLCs per commitment. A
per-commitment HTLC key as a balanced depth-9 tree (512 leaves, keygen ~50 ms SHA-NI by the depth-8
count x 2) covers one commitment, generated only when the commitment carries HTLCs.

**Finding 4: the danger is the same one Lightning already has.** Restoring an old database and
signing a *different* commitment at a used number reuses a one-time leaf; the peer can then forge
the funding key and, holding its own key, take the channel. Today the same mistake broadcasts a
revoked state and loses the channel to the penalty. The rule is unchanged: never run from an old
backup; static channel backups only ask the peer to force-close.

**Bandwidth:** a depth-20 stateful signature is 854 B against 64 B today; a stateless one 5,777 B.

## Why users would migrate (measured 11.12.2026, regtest, mined, one output)

Devs want migration pulled by benefits, not pushed by deadlines. What Ladder Leaf offers a user:

| Spend | Today / without Ladder | Ladder Leaf |
|---|---|---|
| Everyday Schnorr, 1 input | Taproot key path 111 vB; P2MR tapscript leaf 129 vB | `pk(key)` 129 vB; with `live(secp256k1)` 130 vB |
| SHRINCS, 2 inputs | 511 vB (one signature each) | 350 vB batched (-31.5%) |
| SHRINCS, 10 inputs | 2,341 vB | 827 vB batched (-64.7%), about 83 vB per input |
| Stateless SHRINCS, 10 inputs | 15,134 vB | 2,106 vB (-86.1%) |

- A Ladder rung costs the same as a plain P2MR tapscript leaf; the opt-in retirement contact costs
  1 vB. The 18 vB over a Taproot key path is P2MR's cost (no key path), the same in the Core design.
- Unused rungs cost nothing: keep spending with Schnorr, hold a PQ rung as insurance, pay for PQ
  only when it is needed.
- Batching brings a multi-input post-quantum spend close to today's per-input Schnorr cost. This is
  the incentive no other design has.
- `SCHEME_LIVE` is opt-in, chosen by whoever creates the output and fixed in its Merkle root.
  Retirement never touches a rung without it: nothing is confiscated, and nobody is forced.
