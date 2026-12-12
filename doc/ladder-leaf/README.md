# Ladder Leaf

A P2MR (BIP 360) leaf version, `0xc6`, whose leaf is a short list of typed conditions instead of a
script. This is a prototype on a Bitcoin Core v32.1 fork, regtest only. The paper is
`design_sheet_a4.html` in this folder, also as `ladder_leaf.pdf` and
[online](https://defenwycke.github.io/ladder-leaf/).

- **Conditions:** `pk` (secp256k1, SHRINCS or P-521), `multi(k, keys)`, `older`, `after`, `sha256`,
  `batch` (one SHRINCS signature covering several inputs) and `void(scheme)`.
- **`void(scheme)`:** an optional contact. A later soft fork can flag a signature scheme; leaves that
  carry the contact for it then stop working. Leaves without it are never affected.
- **Tree mode:** one SHRINCS signature over a Merkle root of signature hashes, with tree claims so a
  combined transaction carries the signature once (Lightning).
- **Reserved condition types** `0x10`-`0x1f` have fixed size limits; a later soft fork can define them.
- The leaf, batching and the void contact are separable: each can be used in another design.

## Where things are

| | |
|---|---|
| Leaf parsing and evaluation | `src/script/ladder_leaf.{h,cpp}` |
| Signature messages, batch and tree checks | `src/script/interpreter.{h,cpp}` |
| Policy compiler (`compileladderpolicy` RPC) | `src/script/ladder_policy.{h,cpp}` |
| SHRINCS (bitcoin/bips#2407) | `src/crypto/shrincs.{h,cpp}` |
| P-521 Schnorr verifier | `src/crypto/p521.{h,cpp}` |
| Unit tests | `src/test/ladder_leaf_tests.cpp`, `ladder_policy_tests.cpp`, `batch_tests.cpp`, `shrincs_tests.cpp`, `p521_tests.cpp` |
| Functional tests | `test/functional/feature_ladder_leaf.py`, `feature_ladder_lightning.py`, `feature_ladder_random.py`, `feature_batch.py` |
| Fuzz targets | `src/test/fuzz/ladder_leaf.cpp` (`ladder_leaf`, `ladder_policy`), `src/test/fuzz/batch.cpp` (`batch_rule`, `batch_script`) |
| Benchmarks | `src/bench/shrincs.cpp`, `src/bench/p521.cpp`, `src/bench/batch.cpp` |

## Build and test

```
cmake -B build && cmake --build build -j3
build/bin/test_bitcoin --run_test=ladder_leaf_tests,ladder_policy_tests,batch_tests,shrincs_tests,p521_tests
build/test/functional/feature_ladder_leaf.py
build/test/functional/feature_ladder_lightning.py
build/test/functional/feature_ladder_random.py --randomseed=1
```

P2MR itself comes from jeanpablo's BIP 360 implementation, which this fork builds on.
