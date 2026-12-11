# Rung leaf: typed spending conditions with post-quantum signatures (one-page spec, DRAFT 1, 05.12.2026)

> Superseded where it differs from the code: the built leaf version is `0xc6`, conditions are in `src/script/ladder_leaf.h`.

> For us to go through together. Design only: nothing here is built or measured yet.
> All byte values are placeholders.

## What it is

A new **tapleaf version** (placeholder `0xc2`) for script-tree outputs (P2TRv2 or P2MR). The leaf
holds a **rung**: a short list of typed conditions that must all hold. It contains no Script and
no opcodes. Spending conditions with several alternatives are several rungs, i.e. several leaves
of the tree, exactly as today.

Soft fork: BIP341 treats unknown leaf versions as always valid, so old nodes accept these spends.
The precedent is Liquid's Simplicity, which uses its own leaf version.

## Encoding

```
rung      = n_conditions (1 byte, 1..32) || condition*
condition = type (1 byte) || payload_len (compact size) || payload
```

**Witness:** exactly one stack item per condition, in order. Then the leaf and the control block,
plus an optional annex. Any other item count fails, so a third party cannot add or remove items.

## Conditions

| Type | Name | Payload | Witness item | Holds when |
|---|---|---|---|---|
| 0x01 | `PQ_SIG` | scheme (1) ‖ pubkey | signature [‖ hash type] | valid signature over the rung message (below) |
| 0x02 | `PQ_BATCH` | scheme (1) ‖ SHA256(K) | empty, or K ‖ signature ‖ bitmap | empty: a claim; full: a whole-transaction signature (see Batching) |
| 0x03 | `OLDER` | n (4, LE) | must be empty | BIP68/112 relative timelock n |
| 0x04 | `AFTER` | t (4, LE) | must be empty | BIP65 absolute timelock t |
| 0x05 | `SHA256` | h (32) | preimage (32) | SHA256(preimage) = h |

**Multisig** needs no condition of its own: a rung is an AND, so 2-of-2 is two `PQ_SIG`s, and
k-of-n is one rung per combination of k keys (the tree is the OR). A threshold condition was in
the first draft and was dropped: n SLH-DSA signatures in one item break the item size limit.

**Rung message** for `PQ_SIG`: the BIP341/342 signature message, with the tapleaf
hash covering leaf version 0xc2, and the condition's index in place of the codeseparator position.
An optional trailing hash-type byte allows all BIP341 hash types (ALL, NONE, SINGLE, ANYONECANPAY).
Empty signature = condition fails. Invalid non-empty signature = the spend fails (as BIP342).

**Upgrade hooks.** An unknown condition type holds, and its witness item is not examined. An
unknown scheme byte holds for `PQ_SIG`, and records nothing for `PQ_BATCH` (claim or full).
Policy makes both non-standard, as with OP_SUCCESS, so nobody can relay a spend whose unexamined
items a third party could change. The
other conditions in the rung are still checked, so old and new nodes always record the same batch
signatures. Spec rule for future upgrades: only `PQ_BATCH` may ever create batch records.

**Limits.** Rung size ≤ 10,000 bytes. Witness item ≤ 16,000 bytes, and no condition hashes or
copies an item except `SHA256`, whose item is exactly 32 bytes. Validation weight follows BIP342
(budget = witness size + 50), charging a placeholder cost per signature verification.

## Batching (`PQ_BATCH`)

The same rules as OP_CBV v4, which carry over unchanged:
- **Full item `K ‖ sig ‖ bitmap`:** SHA256(K) must match. The bitmap is ceil(n_inputs/8) bytes,
  unused bits zero, own bit set. The signature covers the whole-transaction message: version,
  locktime, every input's outpoint, amount, scriptPubKey and sequence, every output, its own input
  index, SHA256(bitmap), and the annexes (hashed once per transaction).
- **Empty item:** a claim.
- **Transaction rule:** at most one full signature per key and context; every claim needs that
  signature with its bit set.
- **Context binding:** context = output type and leaf version.

Because a rung has no opcodes, `PQ_BATCH` composes with any other condition. Examples:
`PQ_BATCH(K) + OLDER(144)`, `PQ_BATCH(K) + SHA256(h)`.

## What it removes compared with OP_CBV v4

- The bare-leaf restriction and the future-opcode hazard behind it.
- The large-element exception and its hashing-DoS guard.
- Any dependency on two properties of the base checksig.
- Smuggling batching in as an "unknown key type".
- It also brings back timelocks and multisig alongside batching, and the full set of hash types
  for ordinary signatures.

## What stays (inherent to batching across inputs, in any design)

- The bitmap, the signed index, one signature per key, the annex commitment.
- The transaction-level check.
- Inputs that use batching can't be checked on their own.
- Privacy: wallets use Nagaev windows, as measured.

## Wallets

- Descriptor sketch: `tr(K_schnorr, {rung(pq_batch(K),older(144)), rung(pq_sig(K2))})`, or the
  same under `mr(...)`.
- A rung is a flat AND of typed conditions, so analysing it is simple compared with Miniscript.
  The one malleability rule: set exactly the bits you batch.

## Open questions

1. **Scheme bytes:** do they live in the payload as above, or does the base proposal define key
   types we reuse?
2. **Validation weight** cost per signature verification (measure).
3. Is one rung per k-of-n combination acceptable, or does multisig need a condition (with one
   witness item per key)?
4. **Do OR-within-a-rung semantics** (vs separate leaves) matter? I'd say no: the tree is the OR.
5. **Expected code size:** 300–450 lines (estimate), against OP_CBV v4's 266. Each line is simpler.
6. **The political question:** a non-Script leaf. Is the Simplicity precedent enough?
