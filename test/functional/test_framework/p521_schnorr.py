"""BIP-340 Schnorr signatures over P-521 (secp521r1), as SHRINCSnet defines them.

Test-only reference (not constant time): x-only 66-byte public keys (the point with even Y),
132-byte signatures R.x || s, tagged hashes with SHA-512.
"""
import hashlib

P = 2**521 - 1
N = int("01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409", 16)
B = int("0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00", 16)
GX = int("00C6858E06B70404E9CD9E3ECB662395B4429C648139053FB521F828AF606B4D3DBAA14B5E77EFE75928FE1DC127A2FFA8DE3348B3C1856A429BF97E7E31C2E5BD66", 16)
GY = int("011839296A789A3BC0045C8A5FB42C7D1BD998F54449579B446817AFBD17273E662C97EE72995EF42640C550B9013FAD0761353C7086A272C24088BE94769FD16650", 16)
G = (GX, GY)
FIELD = 66


def _add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    if p1[0] == p2[0] and (p1[1] + p2[1]) % P == 0:
        return None
    if p1 == p2:
        lam = (3 * p1[0] * p1[0] - 3) * pow(2 * p1[1], P - 2, P) % P
    else:
        lam = (p2[1] - p1[1]) * pow(p2[0] - p1[0], P - 2, P) % P
    x = (lam * lam - p1[0] - p2[0]) % P
    return (x, (lam * (p1[0] - x) - p1[1]) % P)


def _mul(k, pt):
    r = None
    for i in reversed(range(k.bit_length())):
        r = _add(r, r)
        if (k >> i) & 1:
            r = _add(r, pt)
    return r


def _tagged(tag, data):
    t = hashlib.sha512(tag.encode()).digest()
    return hashlib.sha512(t + t + data).digest()


def _b(x):
    return x.to_bytes(FIELD, "big")


def _lift_x(x):
    if x >= P:
        return None
    rhs = (pow(x, 3, P) - 3 * x + B) % P
    y = pow(rhs, (P + 1) // 4, P)
    if y * y % P != rhs:
        return None
    return (x, y if y % 2 == 0 else P - y)


def pubkey(seckey):
    return _b(_mul(seckey, G)[0])


def sign(seckey, msg, aux=bytes(64)):
    assert 0 < seckey < N
    pt = _mul(seckey, G)
    d = seckey if pt[1] % 2 == 0 else N - seckey
    t = (d ^ int.from_bytes(_tagged("P521Schnorr/aux", aux), "big")).to_bytes(FIELD, "big")
    k0 = int.from_bytes(_tagged("P521Schnorr/nonce", t + _b(pt[0]) + msg), "big") % N
    assert k0 != 0
    r = _mul(k0, G)
    k = k0 if r[1] % 2 == 0 else N - k0
    e = int.from_bytes(_tagged("P521Schnorr/challenge", _b(r[0]) + _b(pt[0]) + msg), "big")
    return _b(r[0]) + _b((k + e * d) % N)


def verify(pk, msg, sig):
    if len(pk) != FIELD or len(sig) != 2 * FIELD:
        return False
    pt = _lift_x(int.from_bytes(pk, "big"))
    r = int.from_bytes(sig[:FIELD], "big")
    s = int.from_bytes(sig[FIELD:], "big")
    if pt is None or r >= P or s >= N:
        return False
    e = int.from_bytes(_tagged("P521Schnorr/challenge", sig[:FIELD] + pk + msg), "big")
    rr = _add(_mul(s, G), _mul(N - e, pt))
    return rr is not None and rr[1] % 2 == 0 and rr[0] == r
