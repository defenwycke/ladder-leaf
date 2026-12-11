// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

// SHRINCS verification cost (bips#2407), next to the BIP340 baseline in op_cbv.cpp
// (SchnorrVerifyBIP340): the basis for the Ladder Leaf validation weights.

#include <bench/bench.h>
#include <bench/shrincs_bench_vectors.h>
#include <crypto/sha256.h>
#include <crypto/shrincs.h>

#include <cassert>
#include <string_view>

namespace {
const ShrincsBenchVector& Vec(std::string_view name)
{
    for (const auto& v : SHRINCS_BENCH_VECTORS) {
        if (name == v.name) return v;
    }
    assert(false);
}
void Run(benchmark::Bench& bench, std::string_view name)
{
    const auto& v{Vec(name)};
    assert(shrincs::Verify(v.pk, SHRINCS_BENCH_MSG, {}, v.sig));
    bench.run([&] { assert(shrincs::Verify(v.pk, SHRINCS_BENCH_MSG, {}, v.sig)); });
}
} // namespace

//! The same on the portable SHA256 code (no SHA-NI/AVX2): the worst case a node may run on.
static void RunGeneric(benchmark::Bench& bench, std::string_view name)
{
    SHA256AutoDetect(sha256_implementation::STANDARD);
    Run(bench, name);
    SHA256AutoDetect();
}

static void ShrincsVerifyStateful548(benchmark::Bench& bench) { Run(bench, "stateful_d1"); }
static void ShrincsVerifyStatefulDepth8(benchmark::Bench& bench) { Run(bench, "stateful_d8"); }
static void ShrincsVerifyStatefulBalanced10(benchmark::Bench& bench) { Run(bench, "stateful_bal10"); }
static void ShrincsVerifyStateless(benchmark::Bench& bench) { Run(bench, "stateless"); }

static void ShrincsVerifyStateful548GenericSHA256(benchmark::Bench& bench) { RunGeneric(bench, "stateful_d1"); }
static void ShrincsVerifyStatelessGenericSHA256(benchmark::Bench& bench) { RunGeneric(bench, "stateless"); }

BENCHMARK(ShrincsVerifyStateful548);
BENCHMARK(ShrincsVerifyStateful548GenericSHA256);
BENCHMARK(ShrincsVerifyStatelessGenericSHA256);
BENCHMARK(ShrincsVerifyStatefulDepth8);
BENCHMARK(ShrincsVerifyStatefulBalanced10);
BENCHMARK(ShrincsVerifyStateless);
