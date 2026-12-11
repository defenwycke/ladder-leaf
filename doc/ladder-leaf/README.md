# Ladder Leaf

A P2MR (BIP-360) leaf version, `0xc6`, whose leaf is a rung of typed conditions instead of a script.
This is a prototype on a Bitcoin Core fork, regtest only.

- **Conditions in fork 1:** `SIG` (secp256k1 Schnorr or SHRINCS), `BATCH` (one SHRINCS signature for
  every input under the same key), `OLDER`, `AFTER`, `SHA256`, `SCHEME_LIVE`.
- **`SCHEME_LIVE`:** a contact that holds while a signature scheme is live; inverted, it holds only
  after the scheme is retired. Retirement is per scheme and only touches rungs that carry the contact.
- **Reserved conditions** (`TEMPLATE`, more signature schemes) have frozen layouts. Until a soft fork
  activates one, a rung that uses it holds and is non-standard; activation only tightens.
- I offer building blocks, not wallet templates: people design the rungs they want.

## Where things are

| | |
|---|---|
| Leaf parsing and evaluation | `src/script/ladder_leaf.{h,cpp}` |
| SHRINCS verifier (bips#2407) | `src/crypto/shrincs.{h,cpp}` |
| Unit tests | `src/test/ladder_leaf_tests.cpp`, `src/test/shrincs_tests.cpp` |
| Functional test, size sweep | `test/functional/feature_ladder_leaf.py` (`--measure`) |
| Benchmarks | `src/bench/shrincs.cpp` |
| Scope, goals, measured results | `doc/ladder-leaf/SCOPE.md` |
| One-page design sheet | `doc/ladder-leaf/design_sheet_a4.html` |

## Build and test

```
cmake -B build && cmake --build build -j3
build/bin/test_bitcoin --run_test=ladder_leaf_tests,shrincs_tests
build/test/functional/feature_ladder_leaf.py --measure
build/bin/bench_bitcoin -filter='Shrincs.*|SchnorrVerifyBIP340'
```
