# Vendored SLH-DSA (FIPS 205)

Source: https://github.com/pq-code-package/slhdsa-c at commit
`dbfe42e6b0268ba31d568166550ee5bffa3be67d` (29.11.2026). License: Apache-2.0 OR ISC OR MIT (see LICENSE).

Only the SHA2 parameter sets are compiled (no SHAKE/SHA3 files). The files are unmodified.

OP_CBV prototype use: verification of SLH-DSA-SHA2-128s signatures by the provisional
`OP_CHECKSIG_PQ` opcode, through `src/script/pqsig.{h,cpp}`. Checked against the NIST ACVP
SigVer vectors for SLH-DSA-SHA2-128s (pure interface): 14/14 match.
