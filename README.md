# Ladder Leaf: typed spending conditions for P2MR

Defenwycke

Draft, 11 December 2026

**Read the paper:** [online](https://defenwycke.github.io/ladder-leaf/) · [PDF](https://defenwycke.github.io/ladder-leaf/ladder_leaf.pdf) · code, build and test: [doc/ladder-leaf/README.md](doc/ladder-leaf/README.md)

*This README is generated from the paper by `doc/ladder-leaf/tools/paper_to_readme.py`. Regtest prototype on a Bitcoin Core v32.1 fork; not for real funds. Bitcoin Core's own README is at [doc/README-bitcoin-core.md](doc/README-bitcoin-core.md).*

> **Abstract.** Ladder Leaf is a leaf version for P2MR outputs [1]. A leaf is a short list of typed conditions, read like a rung of a ladder diagram: conditions in series, leaves in parallel. Two features are new. A *void contact* is an optional condition, one per signature scheme, that an owner may add to a leaf so the leaf stops working if the network later flags that scheme; leaves without it, including plain secp256k1 leaves, are never affected. A *batch* condition lets one SHRINCS signature [2] cover many inputs. The void contact is offered as an optional add-on to the proposal: the rest of Ladder Leaf stands without it. P-521, the Core design's second curve, is supported but measured too expensive to verify for ordinary use. The design is built on a Bitcoin Core v32.1 fork, published at github.com/defenwycke/ladder-leaf, and every size below is measured on regtest.

**In plain terms.**

- **Your existing coins** are untouched. Nothing here changes how they work or forces you to move them; they also stay as exposed to a quantum computer as they are today. To use the new protection you move a coin once, to a new address, like any payment.
- **A new address can hold several ways to spend.** For example a cheap everyday key and a quantum-safe key. Only the one you use appears on the chain.
- **The off switch is optional.** You can mark your cheap everyday path so it can be switched off if its signature type is ever broken. If you don't, it keeps working as today, at your own risk. The switch is not automatic: it acts only once a soft fork activates, which takes months, so it does nothing against a break kept secret or in the time before activation. Until then, move to your quantum-safe path as soon as a break is suspected.
- **Who flips the switch:** nobody alone. It takes a soft fork, the same way Taproot was activated, and it only affects paths whose owners chose the switch.
- **Fees:** an everyday payment (one input, two outputs) costs about 12% more than Taproot today; quantum-safe spends about twice as much, much less when many coins are spent together. Paths using P-521 are too expensive for everyday use: about 1,620 vB per spend.
- **Backups:** keep your seed and your wallet's description of the address (as with any multi-path wallet today). Wallets must handle the quantum-safe key's signing counter for you; after a restore they sign in the larger stateless mode, which costs fees rather than coins. Never run two live copies of the same quantum-safe key, for example the same seed on two signing devices: they cannot see each other's counter, and reusing a position can leak the key. Hardware and multi-device wallets should sign stateless by default.

> **Separable parts.** The proposal is built from three parts that stand on their own. Each can be taken into another design without the others.
>
> 1. **The Ladder leaf**: a P2MR leaf version holding typed conditions (Section 1, Appendix A). It needs neither batching nor the void contact.
> 2. **Batching**: one SHRINCS signature covering several inputs (the `batch` condition). It can be offered as a key type or opcode in any leaf language, including Tapscript-style leaves and Register Script.
> 3. **The void contact**: an opt-in, per-scheme switch a soft fork can turn off (Section 3). Any leaf language that can name a signature scheme can carry it, as an alternative to a proof-of-break tripwire.

## 1 How it works

**Why.** Bitcoin is moving to outputs that a quantum computer cannot attack at rest. The community's container for that is P2MR [1]: an output that stores only a Merkle root of spending paths, with no public key on chain. What goes *inside* each path is still open. Ladder Leaf is one answer: a small, fixed set of typed conditions that a wallet combines like the contacts of a ladder diagram. This section walks through the parts in the order a coin uses them, then shows how they work together.

**The output and its leaves (Figure 1).** A Ladder Leaf output is an ordinary P2MR output: `OP_2` followed by a 32-byte root. The root is built from a tree of leaves, and each leaf is one complete way to spend the coin. To spend, the owner picks one leaf, satisfies it, and reveals it together with the sibling hashes that rebuild the root. Every other leaf stays a hash and never appears on chain, so unused spending paths reveal nothing and cost only one 32-byte hash per tree level on the path that is spent.

![A P2MR output: a 32-byte root over a tree of four leaves. Leaf A, everyday, holds an optional void switch and a secp256k1 key and is the one spent; leaves B and C are doubles and leaf D is a triple, all hidden. The witness carries an empty item for the void contact, the secp256k1 signature, leaf A and two sibling hashes.](doc/ladder-leaf/social_d.png)

<sub>**Figure 1.** Anatomy of a spend. The output carries only a Merkle root. Spending reveals one leaf, one witness item per condition, and the hashes needed to rebuild the root; the other leaves never appear on chain. (The drawing leaves out the void contact's empty witness item and the control byte.) Figure 4 shows the same output after the secp256k1 void flag activates.</sub>

**Inside a leaf: rungs and conditions (Figure 2).** A leaf is a list of conditions, at most sixteen. Read the leaf as a rung of a ladder diagram: its conditions are contacts in series, so every one must hold, and the leaves of an output are rungs in parallel, so any one of them spends. There are seven kinds of condition: a signature (`pk`), a k-of-n signature set (`multi`), a batch claim (`batch`), a relative or absolute timelock (`older`, `after`), a hash preimage (`sha256`), and the void contact (`void`). Each condition has a fixed layout and takes exactly one witness item, so a node can check a leaf's size and shape before running anything.

**Three signature schemes.** Each signature condition names its scheme. secp256k1 Schnorr (magenta) is today's key: small and cheap. P-521 Schnorr (yellow) is the larger elliptic curve the Core design adds as a hedge against a classical attack on secp256k1. **Priced at its real verification cost, P-521 is too expensive for ordinary use:** one check costs about 30 Schnorr checks, so at the sizes measured a leaf using P-521 is refused unless a large stateless SHRINCS signature sits beside it to pay for the check (Section 5). SHRINCS (cyan) is hash-based and quantum-safe, but its signatures are large. Schemes can be mixed in one leaf; such a leaf can only be forged if every scheme in it is broken. Two schemes that fail to the same attack count as one: a quantum computer breaks secp256k1 and P-521 together, and all of them sign the same SHA-256 hash.

![Figure 2: a ladder diagram with four rungs between two rails. Rung A: a normally closed void contact for secp256k1 in series with a Schnorr key contact. Rung B: a SHRINCS key contact. Rung C: a 2-of-3 multi contact. Rung D: a batch contact. Each rung ends in a spend coil.](doc/ladder-leaf/fig/fig1.png)

<sub>**Figure 2.** One output as a ladder diagram. Each rung is a leaf; the output is spendable if any rung conducts. Contacts on a rung are in series: every condition must hold. A signature condition is a normally open contact (closes when a valid signature is given). The void contact on rung A is normally closed (struck through): it conducts until secp256k1 is flagged. Magenta marks a secp256k1 key, yellow a P-521 key, cyan a SHRINCS (hash-based) key.</sub>

**The void switch (Figures 3–5).** Elliptic-curve keys may one day be breakable. The void contact lets an owner decide, in advance, what should happen then. It is an optional condition, one per scheme: `void(secp256k1)`, `void(p521)`, `void(shrincs)`. Until the network flags that scheme it does nothing. If a soft fork later flags the scheme, every leaf carrying the matching contact stops working, for the owner and for any thief alike. Leaves without the contact are never touched, and coins that never opted in keep working at their owner's risk. The network therefore never takes or freezes anything: it only enforces a choice each owner made. The one way the switch itself can lose coins is an output with no way out: every leaf the owner can sign carries a void contact, so flags could switch them all off. Nodes cannot prevent this, because the leaves a coin never spends stay hidden, so wallets must: an output with a void contact must keep an *exit*, a leaf with no void contact that needs a signature, and the wallet makes sure that signature is the owner's. The policy compiler refuses an output without an exit; a leaf of only hash locks or timelocks does not count. If every exit can be signed with elliptic-curve keys alone, it still builds the output but warns: once those curves break, a thief could spend through the exit, so the switch would protect nothing. A SHRINCS key in the exit removes the warning. A flag cannot be undone without a hard fork. The natural use is a cheap single-key leaf for daily spending, protected by the switch, next to a hybrid leaf that survives a break.

**An optional add-on to the proposal.** The void contact is separable. Ladder Leaf works without it, and it is offered as something the community may choose to include, not a requirement of the design. It costs one condition type, one deployment per scheme, and about 1 vB in a leaf that uses it. If it is left out, it can still be added later through a reserved condition slot (Section 3), but only coins created after that soft fork could carry it; including it in the first fork lets every migrated coin opt in from the start.

![Figure 3: two panels. Before the flag the void contact is closed and rung A conducts. After secp256k1 is flagged the contact is open and rung A is dead, while rung B still conducts.](doc/ladder-leaf/fig/fig2.png)

<sub>**Figure 3.** The void contact, here for secp256k1 (each scheme has its own). Heavy lines conduct. A soft fork that flags secp256k1 opens every `void(secp256k1)` contact, so rung A stops working even for someone who can forge Schnorr signatures; rung B is untouched. Rungs without the contact, and coins that never moved, are not affected.</sub>

![The output of Figure 1 after the secp256k1 void flag activates. Leaf A is off and refused by every node. The owner spends leaf B, a double of SHRINCS and secp256k1 with no switch. Leaves C and D stay hidden.](doc/ladder-leaf/social_e.png)

<sub>**Figure 4.** The output of Figure 1 after the secp256k1 void flag activates. Only leaf A carried the void switch, so only leaf A turns off. The owner spends leaf B instead; its SHRINCS signature still protects it from anyone who can forge secp256k1.</sub>

![The void switch is optional. Today a Schnorr path with the switch and a SHRINCS path both spend. If secp256k1 is broken, the switched Schnorr path turns off and the SHRINCS path still spends. A path without the switch keeps working as today.](doc/ladder-leaf/social_a.png)

<sub>**Figure 5.** The void switch is an add-on the owner chooses, one per signature type. A path without it keeps working exactly as today.</sub>

**Batching (Figures 6–7).** A SHRINCS signature is hundreds to thousands of bytes, so a wallet spending many coins would pay for many of them. The `batch` condition lets one signature cover several inputs in the same transaction when they share a key. One input carries the key, the signature and a bitmap of the inputs it covers; every other covered input carries a one-byte claim. The signature commits to the whole transaction and to each covered input's leaf, so no claim can be lifted into another transaction. **A transaction-level rule.** A batched input is valid only together with the input that carries the signature, so batching adds one check that runs after every input: each claim must be covered by a signature in the same transaction. Bitcoin Core applies it in the mempool and in blocks; a library or hardware signer that checks inputs one at a time must check the whole transaction instead. This is the same shape as cross-input signature aggregation proposals.

![Figure 6: a transaction with ten inputs under one SHRINCS key. Input 1 carries the key, one signature and a bitmap of the inputs it covers; inputs 2 to 10 carry a one-byte claim. Ten coins cost 2,421 vB with one signature each and 907 vB batched.](doc/ladder-leaf/fig/fig3.png)

<sub>**Figure 6.** Batching. Input 1 carries the key K, one signature and a bitmap of the inputs it covers; each other input under K carries the one-byte claim `01`. Bars: consolidating ten coins, measured. On a two-leaf output, ten coins save 64.7% with a stateful signature (2,341 → 827 vB) and 86.1% with the 5,777-byte stateless one (15,134 → 2,106 vB).</sub>

![Ten coins spent with one SHRINCS signature: 907 vB instead of 2,421 vB, 63 percent smaller.](doc/ladder-leaf/social_b.png)

<sub>**Figure 7.** Batching in one picture: ten coins under one key, spent with a single SHRINCS signature. Measured on regtest.</sub>

**Putting it together (Figures 8–9).** Because conditions combine freely, the same few parts express the Core design's leaf kinds and everyday wallets alike. A *single* leaf holds SHRINCS alone; a *double* adds one elliptic-curve key (P-521 in the Core design, or secp256k1); a *triple* adds both. An everyday wallet pairs a cheap secp256k1 leaf carrying `void(secp256k1)` with a double leaf that keeps working whichever scheme is flagged; cold storage can be one triple leaf, spent rarely. Each output is written as a short policy, such as `or(and(void(secp256k1),pk(A)), and(pk(Q),pk(B)))`, which the prototype compiles to an address.

![A P2MR output picks its leaves: single (SHRINCS), double (SHRINCS and P-521), triple (SHRINCS, P-521 and secp256k1), or everyday (secp256k1 with the optional void switch). Signature types: secp256k1 Schnorr 64 bytes, P-521 Schnorr 132 bytes, SHRINCS from 548 bytes.](doc/ladder-leaf/social_c.png)

<sub>**Figure 8.** The leaves an output can hold, and the three signature types. The void switch is an optional add-on to any leaf.</sub>

![Figure 9: the single, double and triple leaf kinds and an everyday wallet, as ladder diagrams.](doc/ladder-leaf/fig/fig4.png)

<sub>**Figure 9.** Outputs built from the same conditions. (a)–(c) The single, double and triple leaves of the Core design [5]: SHRINCS alone, with P-521, or with P-521 and secp256k1. At the P-521 price used here and the sizes measured, (b) and (c) need a stateless SHRINCS signature to pay for the P-521 check (Section 5). A leaf with several schemes can only be forged if every one of them is broken, so it needs no void contact. Two limits apply: every scheme signs the same SHA-256 hash, so a break of SHA-256 defeats them all at once; and a quantum computer breaks secp256k1 and P-521 together, so against quantum the triple is as strong as SHRINCS alone. Used alone, (c) is a cold-storage output: spent rarely, so its size hardly matters. (d) An everyday wallet: Schnorr alone for cheap daily spends, with the void contact the owner chose to add (struck through), and a double leaf that keeps working whichever scheme is flagged. The double uses a different Schnorr key, B, so spending it never reveals the everyday key A: if it did, anyone able to forge A could race that spend through the everyday leaf before a flag fires. The text under each diagram is the policy the prototype compiles to an address.</sub>

## 2 Design rationale

**Why typed conditions, not Tapscript.** P2MR can carry Tapscript leaves, and Miniscript already covers keys, thresholds, timelocks and hash locks there. Ladder Leaf gives up general scripting for six properties that a post-quantum migration needs:

1. **Consensus can read which scheme each key uses.** Every key carries a scheme byte, so a rule can name a scheme: the void contact, per-scheme pricing, and retiring a scheme later all depend on this. In Tapscript a key is just bytes on the stack, so each such rule needs new opcodes.
2. **Size is known before anything runs.** Every condition has a fixed payload layout and exactly one witness item with a fixed bound, checked before evaluation. The cost of a spend is bounded by parsing alone.
3. **Very little room for data.** There is no `OP_FALSE OP_IF` envelope or push-and-drop: every byte of a leaf is a key, a number, a hash or a scheme byte, and every witness byte is a signature, a 32-byte preimage or a path. The one exception is the reserved slots, which relay policy refuses until a soft fork defines them, as with Tapscript's OP_SUCCESS today.
4. **No witness malleability.** One item per condition, exactly k signatures in a `multi`, an explicit default hashtype refused, no annex, and a tree signature fixed to the first input of its group. A third party cannot change a valid witness.
5. **Wallet analysis is trivial.** A leaf is a flat list of conditions, so policy and leaf map one to one in both directions (the compiler decompiles any leaf of defined conditions). There is no type system or satisfaction analysis to get wrong, which matters for hardware signers that must show what they sign.
6. **Upgrades are typed too.** Reserved condition numbers have fixed size bounds from the first fork, so a later soft fork adds a condition without weakening the size checks. Tapscript's OP_SUCCESS skips them.

The cost is expressiveness: anything not in the menu needs a soft fork. That is deliberate. The parts that need no new language (the void contact and batching) can also be offered to Tapscript leaves as opcodes or key types.

**Why this scope.** Each part answers one migration problem, and each can be dropped without the others:

| Part | Problem it answers | Needed in the first fork? |
|---|---|---|
| Ladder leaf with `pk`, `multi`, `older`, `after`, `sha256` | quantum-safe outputs that wallets, multisig and Lightning can use | yes: the core |
| SHRINCS and secp256k1 | a quantum-safe key, and a cheap everyday key | yes |
| P-521 | the Core design's hedge against a classical break of secp256k1; included so its leaves can be written | optional |
| `batch` | block space: migrating millions of coins with large signatures | optional, high value |
| Tree mode and tree claims | Lightning: one signature per channel update and per force-close | optional, needed for Lightning |
| `void` | opt-in protection that switches a broken scheme off without touching anyone else's coins | optional |
| Reserved slots | later conditions and schemes without a hard fork | recommended |

The smallest useful first fork is the core rows: P2MR, the Ladder leaf with five conditions, SHRINCS and secp256k1. Everything else can follow as its own soft fork.

## 3 Void flags and later soft forks

*This section describes the optional void add-on.* There is one contact and one flag per signature scheme: `void(secp256k1)`, `void(shrincs)` and `void(p521)`. The contact is opt-in and per leaf. An owner adds it to the leaves they want switched off if that scheme fails, and leaves it out elsewhere; a leaf with `pk(Schnorr)` and no contact spends with secp256k1 for as long as the owner likes. A flag affects only the contact for its own scheme.

**Combining switches.** A void contact exists for every signature scheme, and leaves are alternatives, so an owner can cover breaks one at a time: a cheap single-scheme leaf per scheme, each carrying its own scheme's switch, plus one leaf combining every scheme with no switch as the floor. Whichever scheme falls first, its leaf is switched off once that flag activates, and the others carry on; if a second falls later, its leaf goes too. Until a flag activates, the broken scheme's cheap leaf stays open. A quantum computer takes out the secp256k1 and P-521 leaves together, leaving the floor resting on SHRINCS. No arrangement survives every scheme breaking at once, for example a break of SHA-256, which all of them rely on.

**Table 3.** Which leaves a flag affects.

| Leaf | secp256k1 flagged | SHRINCS flagged | P-521 flagged |
|---|---|---|---|
| pk(Schnorr) | spends | spends | spends |
| void(secp256k1), pk(Schnorr) | **void** | spends | spends |
| void(shrincs), pk(SHRINCS) | spends | **void** | spends |
| void(p521), pk(P-521) | spends | spends | **void** |
| pk(Schnorr), pk(SHRINCS) | spends | spends | spends |

Each flag is a deployment defined in the first fork and never active by default (Table 2). Activating a flag can only make spends invalid, so each flag is an ordinary soft fork; it affects only leaves whose owners included that contact. The reserved condition numbers work the same way: a later soft fork can give one a meaning, which only adds a requirement. The first fork contains no covenant.

## 4 Measurements

![Figure 10: spend sizes in virtual bytes. Taproot key path 154, Ladder Schnorr leaf 173, Ladder SHRINCS leaf 334.](doc/ladder-leaf/fig/fig5.png)

<sub>**Figure 10.** Spend sizes. The Schnorr leaf costs 19 vB more than a Taproot key-path spend: P2MR has no key path, in any P2MR design. The void contact adds 1 vB; each tree level adds 8 vB. With P-521 priced at its measured cost (weight 1,500), the Core design's P-521 leaves [5] are refused as over budget unless a stateless SHRINCS signature pays for the check: SHRINCS (stateless) + P-521 spends at 1,620 vB. The SHRINCS key allows 256 signatures; a key for 2<sup>20</sup> signatures signs with 194 more bytes, and stateful signatures can reach 4,619 bytes.</sub>

For scale, Taproot (BIP 340–342) added about 1,624 lines on its consensus side: 774 in Bitcoin Core's merge #19953 plus 850 in libsecp256k1's schnorrsig and extrakeys modules, counted from the repositories' history. Ladder Leaf's consensus side is about 2,031 lines (Appendix B), including P2MR itself, a post-quantum signature scheme and P-521. The comparison is for scale only, not like for like. The multi condition measured: a 2-of-3 spend with Schnorr and SHRINCS signatures is 309 vB; with Schnorr and P-521 it is refused as over budget at weight 1,500.

## 5 Open problems and proposed answers

1. **Pricing P-521.** Each check is charged against the leaf's budget, which grows with witness bytes as in BIP 342. The prototype's verifier takes 1,002 µs per check against 31.6 µs for Schnorr (one laptop), so it is charged a weight of 1,500 (Schnorr: 50). Measured at that price: a P-521-only leaf, a SHRINCS + P-521 leaf with a stateful SHRINCS signature, and a Schnorr + P-521 `multi` are all refused as over budget; SHRINCS (stateless, 5,777 B) + P-521 spends at 1,620 vB. A verifier at OpenSSL's speed (427 µs) would justify about 675, which should let the stateful hybrid through (not yet measured). Pricing P-521 fairly makes it expensive in any design that uses a per-byte budget; a per-block limit on P-521 checks is the alternative.
2. **Lightning.** Channel keys must sign stateless (5,777 B), so 483 HTLC signatures would come to about 2.8 MB per update, far above the 65 KB message limit. Two prototyped pieces answer this: one tree signature per update covers every HTLC transaction, and at force-close HTLC transactions with the same locktime are combined into one transaction in which only the first input carries the signature and the later ones carry short tree claims. The channel templates below need no other new consensus feature. See Section 6.
3. **SHRINCS state.** A stateful key must never sign twice at one position; restoring an old backup could do that. Proposed wallet rule: after any restore, or whenever the counter is in doubt, sign with the stateless path until state is re-established from the signer or the chain. A restore then costs fees rather than the key, provided only one live copy of the key signs. In Lightning the commitment number cannot be the counter: splices, RBF and re-sends can sign different messages at one number. Channels should sign stateless, which the tree mode makes affordable.
4. **Tree mode is prototyped.** A SHRINCS signature with hashtype bit 0x40 signs a tagged Merkle root of signature hashes; the input carries its depth (1–16), index and sibling path. Measured: one signature spent three transactions at 284 vB each, against 271 vB for a plain spend; a transaction outside the tree and a wrong index are refused. Tree claims carry it to force-close (Section 6).

## 6 Lightning channels

Each BOLT 3 output can be written with the conditions of the first fork. Keys are SHRINCS (stateless for channel keys) or hybrids with secp256k1; *L* and *R* are the local and remote parties, *s* a per-commitment secret, *H* a payment hash.

| Output | Ladder policy |
|---|---|
| Funding | multi(2, @L_fund, @R_fund) |
| to_local | or(and(sha256(SHA256(s)), pk(@R_rev)), and(older(delay), pk(@L_delayed))) |
| to_remote | and(older(1), pk(@R_pay)) |
| Offered HTLC | or(and(sha256(SHA256(s)), pk(@R_rev)), and(sha256(H), pk(@R_htlc)), multi(2, @L_htlc, @R_htlc)) |
| Received HTLC | or(and(sha256(SHA256(s)), pk(@R_rev)), and(after(expiry), pk(@R_htlc)), and(sha256(H), multi(2, @L_htlc, @R_htlc))) |
| Anchor | or(pk(@L_fund), older(16)) |
| HTLC second stage | as to_local |

**Revocation without key arithmetic.** Today a revocation key is built by adding elliptic-curve points, which hash-based keys cannot do. Here revocation is a hash lock: the commitment's owner reveals the per-commitment secret *s* when revoking, and the counterparty spends with *s* and its own static key. Shachain already produces these secrets. The cost is privacy toward watchtowers, which see a static key instead of a blinded one.

**Hash locks are simpler.** `sha256(H)` checks the preimage directly against the payment hash, with no HASH160 step.

**Per update.** The counterparty signs the commitment and one tree root over every HTLC transaction (SINGLE|ACP base hashtype), so commitment_signed carries two stateless signatures instead of 1 + n. Leaves follow BOLT 3 output order, padded with zero hashes to a power of two; a single HTLC uses depth 1.

**Force-close.** HTLC transactions with the same locktime are combined into one transaction (signatures commit to the locktime, so an HTLC-success at locktime 0 and timeouts at different expiries cannot share one); the first input carries the tree signature and each later input a claim of 4 + 32·d bytes. Measured on regtest with three HTLC-style inputs (SINGLE|ACP, depth 2): the combined transaction is 1,801 vB, against 1,554 vB for one stateless spend alone, so each further input costs about 124 vB instead of about 1,554. Each extra tree level adds 32 bytes, 8 vB, per claim. A claim with no signature in its transaction is refused. A single tree signature over three separate transactions (stateful key) cost 284 vB each against 271 vB plain.

**A whole channel, measured.** The prototype's Lightning test (`feature_ladder_lightning.py`) builds every output in the table above by hand, with SHRINCS channel keys (no hybrids),, signing stateless, and mines or relays every transaction. Table 5 lists the sizes. Every SHRINCS signature here is a 5,777-byte stateless one, which is why each single-signature spend is about 1,560 vB; Section 5 explains why channels cannot use the stateful form. The combined second stages show the tree saving: three HTLC spends signed by both parties cost 3,401 vB, close to the cost of one.

**Table 5.** A Ladder Lightning channel on regtest, SHRINCS keys signing stateless.

| Transaction | vB |
|---|---|
| Commitment: funding 2-of-2 spend, 8 outputs (to_local, to_remote, 3 offered and 1 received HTLC, 2 anchors) | 3,313 |
| Cooperative close, 2 outputs | 3,055 |
| Three HTLC second stages combined, all at one locktime (two timeouts, one success; one tree signature per party, claims on the rest) | 3,401 |
| Revocation (penalty) spend of to_local | 1,579 |
| Offered HTLC claimed with the preimage | 1,587 |
| to_remote after its 1-block delay | 1,556 |
| Second-stage output on its delayed path | 1,564 |
| Two anchors, one by key and one by anyone after 16 blocks (mined) | 1,581 |

These are large next to today's channels: a post-quantum channel pays for its signatures on every on-chain step. A cooperative close costs two stateless signatures (3,055 vB); force-closes are where the tree signature helps most.

**Not covered by the first fork:** a key path or MuSig2-style shared key (a cooperative close spends the 2-of-2 with two signatures), adaptor signatures (so no PTLCs) and APO-style rebinding (so no LN-Symmetry). Gossip signatures grow with SHRINCS; that is a BOLT 7 matter.

## Appendix A. Specification

### A.1 Encoding

```
leaf      = n  condition^n                      1 ≤ n ≤ 16, at most 10,000 bytes
condition = type  len  payload                  len: CompactSize; layout fixed per type
witness   = item^n  leaf  control                one item per condition; no annex
```

Leaf version `0xc6` inside a P2MR output. A leaf that does not parse exactly, including trailing bytes, is invalid. Byte values are placeholders.

**Table 1.** Conditions.

| Type | Condition | Payload | Witness item |
|---|---|---|---|
| 01 | pk | scheme, key | signature |
| 02 | batch | SHRINCS, SHA256(K) | claim, or K ‖ sig ‖ bitmap |
| 03 | older | relative lock, 4 B | empty |
| 04 | after | absolute lock, 4 B | empty |
| 05 | sha256 | hash, 32 B | preimage, 32 B |
| 06 | void | scheme | empty |
| 07 | multi | k, then (scheme, key) × n, n ≤ 20 | n slots, exactly k signed |
| 10–1f | reserved (later conditions and new signature schemes) | ≤ 2,592 B | ≤ 8,000 B |

**Table 2.** Signature schemes. Verify times on one laptop (Ryzen 7 7730U).

| Scheme | Key | Signature | Verify | Weight | Flag |
|---|---|---|---|---|---|
| secp256k1, BIP 340 [3] | 32 | 64 | 31.6 µs | 50 | ladder_void_secp256k1 |
| SHRINCS stateful [2] | 48 | 548–4,619 | 56.2 µs (14.6) | 100 | ladder_void_shrincs |
| SHRINCS stateless [2] | 48 | 5,777 | 429 µs (99.3) | 700 |
| P-521 Schnorr [4] | 66 | 132 | 1,002 µs* | 1,500 | ladder_void_p521 |

Sizes in bytes. Weights are charged against the BIP 342 budget (witness bytes + 50). SHRINCS times are without the CPU's SHA extensions, which the weights are set from; with them (in brackets) SHRINCS verifies faster than Schnorr. *The prototype's P-521 verifier; OpenSSL's tuned code takes 427 µs, which would justify a weight of about 675. SLH-DSA, ML-DSA and FALCON hold scheme numbers without a verifier. P-521 signs the same 32-byte SHA-256 hash, so it adds no security beyond about 128 bits, and it falls to the same quantum attack as secp256k1; a lattice scheme (ML-DSA or FALCON) would be the more independent hedge. A reserved scheme is not a key: a leaf naming one in a signature condition is invalid, so an ordinary-looking key can never be anyone-can-spend. A new scheme arrives as a reserved condition type, whose size limits already fit ML-DSA keys and SLH-DSA-128s signatures (not the larger SLH-DSA parameter sets).

### A.2 Validation

1. Parse the leaf and check every payload layout; refuse an annex; check the witness has one item per condition and every item's size, reserved or not.
2. If any condition is reserved and not yet defined, the rung holds; policy does not relay it.
3. Otherwise evaluate every condition in order; any failure fails the spend. Signature checks draw on a budget of witness bytes, as in BIP 342.
4. After all inputs have run, every batch claim must be covered by a signature in the same transaction, and every tree claim by a full tree signature in an earlier input. This rule is part of validity: an input that passes on its own can still make its transaction invalid.

### A.3 Signature messages

**Leaf signatures.** Every signature in a leaf (`pk` and each `multi` slot) signs the BIP 342 signature message [3] for the input, with *tapleaf_hash* = TaggedHash("TapLeaf", 0xc6 ‖ CompactSize(len) ‖ leaf), *key_version* = 0 and *codesep_pos* = 0xffffffff. A signature may end with a hashtype byte as in BIP 341; an explicit 0x00 is invalid. All schemes in a leaf sign the same 32-byte message:

- secp256k1: BIP 340 [3].
- P-521, as on SHRINCSnet [4]: BIP 340 style over P-521 with 66-byte x-only keys and even y. Signature R.x ‖ s (132 bytes). Challenge e = SHA512(t ‖ t ‖ R.x ‖ P.x ‖ m), t = SHA512("P521Schnorr/challenge"); valid if R = s·G − e·P has even y and matching x.
- SHRINCS: the BIP draft's verification [2] with an empty context. The first byte fixes the signature's length.

**Tree mode (SHRINCS).** Hashtype byte h with bit 0x40 set, followed by depth d (1–16), index i (2 bytes, little-endian, i < 2<sup>d</sup>) and d sibling hashes. With m the BIP 342 message for base hashtype h & ~0x40:

```
node_0 = TaggedHash("LadderTree/Leaf", m)
node_k = TaggedHash("LadderTree/Node", bit k−1 of i ? sib_k ‖ node_k−1 : node_k−1 ‖ sib_k)
signed = TaggedHash("LadderTree/Root", d ‖ node_d)
```

**Tree claim.** A witness item under 548 bytes for a SHRINCS key: h (bit 0x40 set) ‖ d ‖ i ‖ path, with no signature. It computes its root as above and records the id TaggedHash("LadderTree/Key", key ‖ root). The transaction is valid only if an *earlier* input carries a full tree signature by the same key over the same root: a full tree signature covers claims in later inputs only, so it sits in the first input of its group and no third party can move it.

**Batch.** The `batch` payload is 0x02 (SHRINCS; no other scheme is valid) ‖ SHA256(K). An input either claims with the single byte 0x01, or carries K ‖ signature ‖ bitmap, where bit j of the bitmap (⌈n/8⌉ bytes, unused bits zero) marks input j as covered and the carrying input's own bit is set. The signature signs:

```
TaggedHash("Batch/AllTx", version ‖ locktime ‖ sha_prevouts ‖ sha_amounts
          ‖ sha_scriptpubkeys ‖ sha_sequences ‖ sha_outputs ‖ index (4 bytes LE)
          ‖ SHA256(bitmap) ‖ SHA256(leaf hashes of the covered inputs, in order))
```

The sha_* fields are those of BIP 341. **Transaction rule:** after every input has run, each claim (batch or tree) must match exactly one signature for its key id in the same transaction, a batch claim's own bit must be set in that signature's bitmap, and no key id may be signed twice. Batch inputs and Ladder spends carry no annex.

**Deployments.** The prototype defines one versionbits deployment per void flag (secp256k1, SHRINCS, P-521), never active by default. P2MR and the leaf version have no deployment: they are enforced on regtest only, and on every other network their spends are non-standard. Mainnet parameters are left open.

**Test vectors.** The prototype repository (github.com/defenwycke/ladder-leaf) holds 41 SHRINCS verification vectors from SHRINCSnet and 12 signing vectors from the BIP reference, 34 P-521 vectors from a Python reference that agrees with SHRINCSnet's 64, the unit tests, four fuzz targets, a randomised functional test over compiled policies and a Lightning channel test.

## Appendix B. Size of the change

**Table 4.** Lines added to Bitcoin Core v32.1, measured from the prototype's history.

| Part | Lines |
|---|---|
| Consensus: P2MR, leaf rules, batching, tree mode, void flags, P-521 verifier | 1,629 |
| Consensus: SHRINCS verifier | 402 |
| Relay policy, P2MR addresses and RPCs | 452 |
| Wallet tooling: policy language, RPC, SHRINCS signer | 1,033 |
| Unit tests, fuzz targets and benchmarks | 2,576 |
| Functional tests | 4,739 |
| Core lines changed or removed | 33 |

## Appendix C. Wallet integration (proposed, not built)

The prototype compiles policies to addresses and signs in its tests, but has no wallet. This appendix sets out what a wallet needs, so the design can be checked against it. Nothing here is implemented yet.

**Addresses.** A Ladder output is a P2MR output: witness version 2 with a 32-byte Merkle root, encoded with bech32m as BIP 360 specifies (mainnet addresses start `bc1z`). Nothing about the address reveals that its leaves are Ladder leaves.

**Key derivation.** secp256k1 keys come from BIP 32 as today. SHRINCS and P-521 keys have no BIP 32 equivalent, so each is derived from a hardened BIP 32 child private key at a path set aside per scheme: the child key is hashed with a scheme tag into the 48-byte SHRINCS key-generation seed, or reduced to a P-521 scalar. A single seed backup then restores every key. The path layout and tags still need to be fixed in a BIP.

**No public derivation for SHRINCS.** A hash-based public key cannot be computed from a parent public key, so there is no SHRINCS *xpub*. A watch-only wallet, or a coordinator building multisig addresses, needs the signer to export a list of public keys ahead of time, the way some hardware wallets already export key pools. This is the largest change for wallet software.

**Descriptor.** A descriptor `mr(policy)` would carry the policy language used in Figure 9 and Section 6 (the prototype compiles it with the `compileladderpolicy` RPC), with keys written as BIP 32 paths for secp256k1 and as exported public keys, tagged with their scheme, for SHRINCS and P-521. Leaf weights for placing the everyday leaf shallow would be written miniscript-style, `or(9@a, 1@b)`.

**PSBT.** Per input: each leaf with its control block (as BIP 371 does for Taproot), signatures keyed by scheme, public key and leaf hash, the tree depth, index and path for tree mode, and the bitmap for batching. Per output: the leaves of any change output, so a signer can check it is paying itself.

**Signers.** A hardware signer shows each leaf's conditions before signing; a void contact is shown as "this path turns off if the network flags secp256k1". A wallet or signer that creates an address with a void contact checks it has an exit (Section 1) and refuses it otherwise, as the policy compiler does; nodes cannot check this for it. The signer keeps the SHRINCS stateful counter on the device, never in a backup, and signs stateless after any restore (Section 5). In tree mode it must be shown every transaction in the tree and compute the root itself, never sign a root handed to it. A signer that checks inputs one at a time must check batched inputs and tree claims against the whole transaction (Appendix A.2).

**Fees.** Because every condition has a fixed layout, a wallet knows the largest possible witness of each leaf before it signs and can price a spend exactly.

## References

1. BIP 360, Pay to Merkle Root, version 0.13.0.
2. SHRINCS, bitcoin/bips pull request 2407.
3. BIP 340, 341, 342: Schnorr signatures, Taproot, Tapscript.
4. SHRINCSnet signet, P-521 Schnorr as defined by its node and test vectors.
5. Design for a Bitcoin cryptography upgrade, Delving Bitcoin, 7 December 2026.
