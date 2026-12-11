# Counts SHA256 compressions in the BIP SHRINCS reference. Run: python3 -I <this> test/functional/test_framework
import sys, hashlib, time
sys.path.insert(0, sys.argv[1])
import shrincs as SH
orig = SH.sha256
stats = {"calls": 0, "blocks": 0}
def counted(m):
    stats["calls"] += 1; stats["blocks"] += (len(m) + 9 + 63) // 64
    return orig(m)
SH.sha256 = counted
seed = hashlib.sha256(b"x").digest() + hashlib.sha256(b"y").digest()[:16]
for shape, depth in ((SH.FXMSS_SHAPE_BALANCED, 8), (SH.FXMSS_SHAPE_BALANCED, 16)):
    stats.update(calls=0, blocks=0); t=time.time()
    sk, pk = SH.shrincs_keygen(seed, bytes([shape, depth]))
    print(f"keygen balanced d{depth}: {stats['calls']:,} hash calls, {stats['blocks']:,} compressions, {time.time()-t:.1f}s python")
    if depth == 16: break
msg = hashlib.sha256(b"commitment").digest()
for label, ctr in (("stateful sign", 0), ("stateless sign", None)):
    stats.update(calls=0, blocks=0)
    sig = SH.shrincs_sign(msg, b"", sk, ctr, None)
    print(f"{label}: {stats['calls']:,} hash calls, {stats['blocks']:,} compressions, sig {len(sig)} B")
stats.update(calls=0, blocks=0)
assert SH.shrincs_verify(msg, sig, b"", pk)
print(f"stateless verify: {stats['calls']:,} hash calls, {stats['blocks']:,} compressions")
