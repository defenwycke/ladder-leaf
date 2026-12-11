# rung_tx: a typed post-quantum output for Bitcoin (working draft, 09.12.2026)

> For us to go through together. This positions a typed output directly against the 07.12.2026
> Core design ("Design for a Bitcoin cryptography upgrade", delvingbitcoin.org/t/3338, Poinsot /
> Wuille / Corallo / Ford et al.). Nothing here is posted. Numbers marked 📏 are measured on the
> OP_CBV prototype against SLH-DSA-SHA2-128s (7,856 B) and must be re-measured for SHRINCS before
> any claim; all byte/version values are placeholders.

## The situation

The Core design is now the thing to beat: a new segwit version committing to a **Merkle tree of
Tapscript-like scripts**, two leaf versions — a PQC leaf (SHRINCS, SHRINCS+P-521, +secp256k1) and
an ECC leaf (P-521 ±secp256k1) — a Tripwire that disables the ECC leaf, a soft fork, a compressed
timeline, and institutional backing. SHRINCS (Shrunken SPHINCS, SHA256-only) is 548 B stateful,
5,777 B stateless.

To propose they not use that and use this instead, we need two things and nothing less: the
**switching cost has to be near-zero**, and we need **at least one advantage they cannot cheaply
copy into their own design.** Everything below is built around those two constraints.

## The proposal in one paragraph

Keep the Core design's output exactly — same new segwit version, same commitment to the root of a
Merkle tree, same SHRINCS and P-521 hybrid schemes, same soft fork, same Tripwire if they want it.
Change only what sits in a leaf. Instead of a free-form Tapscript-like script, a leaf holds a
**rung**: a short, flat list of *typed* spending conditions, all of which must hold (AND); multiple
alternatives are multiple leaves (OR), exactly as the tree already works. No opcodes, no Script
interpreter, no stack. The signature schemes and sizes are theirs; the leaf *language* is a typed
record instead of a program.

## Why typed rungs instead of scripts — the three honest cards

**1. Native cross-input batching — the thing hash-based signatures cannot do, and their design does
not address.** A hash-based scheme has no signature aggregation (their own thread: "SHRINCS is a
no-go for multisig", concatenated per-key sigs only), and nothing in the design de-duplicates one
signer's signature across inputs. In a mass-migration event — which is exactly the scenario this
soft fork exists for, 7M+ exposed coins moving at once — every wallet re-pays for the same owner's
multi-kilobyte signature on every input. A `PQ_BATCH` condition lets one SHRINCS signature
authorise all of that owner's inputs in a transaction. Because a rung has no opcodes, batching
*composes* with timelocks and hashlocks for free; in a Script leaf it would need a new opcode and
all the future-softfork hazards that come with one. This is built and measured today (OP_CBV v4).

**2. A small, auditable consensus surface under a compressed timeline.** Every wallet on earth has
to migrate, fast, correctly. A typed AND-of-conditions evaluated by a deserializer is a few hundred
lines with no stack, no opcode interactions, no malleability search space. A new Script leaf
version is the opposite: it inherits Script's evaluation model and every subtle interaction a new
opcode has with the rest of it. Under a short timeline, "less to get wrong" is a safety argument,
not an aesthetic one.

**3. Typed fields bound the data-embedding surface (secondary, stated honestly).** In a rung every
field has an enumerated type and a fixed or bounded size, checked at parse time *before* any crypto
runs — there are no untyped byte arrays to fill. This does not eliminate data embedding (a
signature field is attacker-chosen within what must verify, and witnesses still carry bytes), but
it removes the free-form push surface that a Tapscript leaf keeps, and it makes every byte in a
leaf accountable to a declared purpose. Worth raising as a property; not worth overclaiming.

## Structure

```
output        = segwit vN  ‖  32-byte Merkle root           (identical to the Core design)
leaf          = leaf_version (rung = placeholder 0xc2)  ‖  rung
rung          = n_conditions (1 byte, 1..32)  ‖  condition*
condition     = type (1 byte)  ‖  payload_len (compact)  ‖  payload
```

**Witness:** exactly one stack item per condition, in order; then the leaf and control block, plus
an optional annex. Any other item count fails, so no third party can add or drop items. A spend
reveals one leaf and its Merkle path, exactly as the Core design's script leaves do.

## The minimal condition set (v1)

Everything else is a later soft fork (see below). v1 ships only what a migration needs:

| Type | Name | Payload | Witness item | Holds when |
|---|---|---|---|---|
| 0x01 | `PQ_SIG` | scheme (1) ‖ pubkey/commitment | signature [‖ hashtype] | valid signature over the rung message |
| 0x02 | `PQ_BATCH` | scheme (1) ‖ SHA256(K) | empty (claim), or K‖sig‖bitmap | whole-tx signature deduped across inputs (below) |
| 0x03 | `OLDER` | n (4, LE) | empty | BIP68/112 relative timelock |
| 0x04 | `AFTER` | t (4, LE) | empty | BIP65 absolute timelock |
| 0x05 | `SHA256` | h (32) | preimage (≤32) | SHA256(preimage) = h |

**Schemes** are theirs, as typed bytes: `SHRINCS`, `SHRINCS+P-521`, `SHRINCS+P-521+secp256k1`,
`P-521`, `P-521+secp256k1`. A hybrid condition carries the concatenated keys and verifies all
component signatures — the same hybrid semantics the Core design already defines, just as a typed
field instead of a script template. The Tripwire, if adopted, disables the ECC-only schemes exactly
as in their design; a rung output can carry a SHRINCS rung and an ECC rung as two leaves, so the
fallback requirement is met unchanged.

**Multisig** needs no condition: a rung is an AND, so k-of-n is one leaf per k-subset (the tree is
the OR), which also matches that hash-based multisig is just concatenated per-key signatures.

## Batching (`PQ_BATCH`) — carried from OP_CBV v4 unchanged

- **Full item `K ‖ sig ‖ bitmap`:** SHA256(K) must match; bitmap is ceil(n_inputs/8) bytes, unused
  bits zero, own bit set; sig covers the whole transaction (version, locktime, every outpoint,
  amount, scriptPubKey, sequence, every output, own index, SHA256(bitmap), annexes hashed once).
- **Empty item:** a claim. **Transaction rule:** at most one full signature per key and context;
  every claim needs that signature with its bit set. O(n log n).
- **Context binding:** context = output type and leaf version, so enabling batching elsewhere later
  stays a soft fork.
- Known, inherent costs: batched inputs are **not per-input checkable** (breaks the kernel's
  per-input API — same category as cross-input aggregation); and batching links coins spent
  together, with an address-reuse pull that sipa/murch called a non-starter for OP_CC. The answer
  is wallet-side **Nagaev key windows** (measured in DESIGN.md), which keep linkage at today's
  common-input level. Both must be on the table in the first sentence, not buried.

## Deferred to later soft forks (your point: the rich library comes later)

An unknown condition type **holds and its witness item is not examined** (policy makes it
non-standard, as with OP_SUCCESS), so old and new nodes always agree on recorded batch signatures,
and new conditions are a clean soft fork. The Ghost rung library already has the vocabulary —
`ADAPTOR_SIG`, `COMPARE`/`AMOUNT_LOCK`, `ANCHOR*`, CTV-style templates, `RECURSE_*` covenants — all
Phase 2+ and explicitly **not** in this proposal. v1 is five conditions. That restraint is the
pitch: small enough to read, extensible without another output type.

## Honest costs and the objections we will hit in the first hour

- **Batching win is scheme-dependent.** 📏 Against 7,856 B SLH-DSA the batched marginal input is
  59.3 vB vs ~2,000 vB unbatched. Against **548 B stateful SHRINCS** (~290 vB/input) the saving is
  ~230 vB/input — real but far less dramatic; against the **5,777 B stateless** path it is large
  (~1,540 vB/input). The strong, honest framing is the stateless mass-migration case. Re-measure on
  SHRINCS before any number goes public.
- **"We deliberately chose Script."** They did, and rejected OP_CAT and folding SHRINCS into 0xc0.
  A typed leaf is a real departure; the Simplicity-leaf-version precedent is the only cover. This is
  the political core of the ask and we should not pretend it away.
- **"A typed leaf can't express X."** True for anything outside the five conditions until a later
  soft fork. We answer by showing migration needs only the five.
- **Who are we.** Pseudonymous, no standing in that thread, dropping a replacement pitch into a
  busy, contentious topic on a short clock. This is the biggest practical headwind and it argues
  for a tight, numbers-first, single-ask note — not a sprawling counter-design.

## The one ask

Not "adopt our output type." The ask is narrower and testable: **in the leaf language you are
about to specify, evaluate a typed condition record against a free-form script — on consensus
surface, on native cross-input batching for SHRINCS, and on bounded fields — before the language is
frozen.** We bring the batching construction, code, and measurements as evidence.

## What we would build to back it

1. Re-point the OP_CBV v4 prototype's leaf from `<batch key> OP_CHECKSIG_PQ` to a `rung` leaf
   version; keep the transaction-level batch rule as-is.
2. Swap the placeholder PQ checksig for a SHRINCS stand-in (548 B / 5,777 B) and re-measure the
   whole size table — batched vs unbatched, stateful vs stateless, with Nagaev windows.
3. One-leaf and multi-leaf (SHRINCS + ECC) spends; soft-fork test vs old nodes; fuzz the rule.
4. Then, and only then, a Delving note — in your voice, your explicit go.
