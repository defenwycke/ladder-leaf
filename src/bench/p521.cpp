// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bench/bench.h>
#include <crypto/p521.h>
#include <util/strencodings.h>

#include <cassert>

//! One P-521 Schnorr verification (a vector from src/test/data/p521_schnorr_vectors.json).
static void P521SchnorrVerify(benchmark::Bench& bench)
{
    const auto pk{ParseHex("00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66")};
    const auto msg{ParseHex("bf442af5abdef0c1fca9a5a382c5e2c1bca6ee66388e04a52016894e9facf751")};
    const auto sig{ParseHex("01e38c075da2929faf56d1ab324f43bc38207f27286a2d1b9a228ed3fbfff9747ed9e3ec84019104f91c783ed5eb533b097daa889662c302fd8f2d6aafaef110122c0000af8d18fe15d0448ce3d44b874b98bfc391600c446c02676dc29a7d8cea46e008665573476241cc5022ae572246137835bdd22dcbc13034ce4504d58b959b52cb")};
    assert(p521::VerifySchnorr(pk, msg, sig));
    bench.run([&] {
        const bool ok{p521::VerifySchnorr(pk, msg, sig)};
        assert(ok);
    });
}

BENCHMARK(P521SchnorrVerify);
