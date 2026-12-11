# Counts SHA256 compressions in the BIP SHRINCS reference. Run: python3 -I <this> test/functional/test_framework
import sys, hashlib
sys.path.insert(0, sys.argv[1])
import shrincs as SH
orig = SH.sha256; st = {"c": 0, "b": 0}
def counted(m):
    st["c"] += 1; st["b"] += (len(m) + 9 + 63) // 64; return orig(m)
seed = hashlib.sha256(b"x").digest() + hashlib.sha256(b"y").digest()[:16]
sk, pk = SH.shrincs_keygen(seed, bytes([SH.FXMSS_SHAPE_BALANCED, 4]))
msg = hashlib.sha256(b"commitment").digest()
for label, ctr in (("stateful", 0), ("stateless", None)):
    sig = SH.shrincs_sign(msg, b"", sk, ctr, None)
    SH.sha256 = counted; st.update(c=0, b=0)
    ok = SH.shrincs_verify(msg, sig, b"", pk)
    SH.sha256 = orig
    print(f"{label} verify ({len(sig)} B): ok={ok} {st['c']:,} calls, {st['b']:,} compressions")
