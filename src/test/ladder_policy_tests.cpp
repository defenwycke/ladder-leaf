// Copyright (c) 2026 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <script/interpreter.h>
#include <script/ladder_leaf.h>
#include <script/ladder_policy.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>

#include <map>
#include <string>
#include <vector>

namespace {

using Aliases = std::map<std::string, std::vector<unsigned char>>;

std::vector<unsigned char> Key(unsigned char fill, size_t size) { return std::vector<unsigned char>(size, fill); }

const Aliases ALIASES{
    {"a", Key(0xaa, 32)}, {"b", Key(0xbb, 32)}, {"c", Key(0xcc, 32)}, {"pq", Key(0x11, 48)}, {"heir", Key(0x22, 48)},
};

ladder::CompiledPolicy Compile(const std::string& policy, const Aliases& aliases = ALIASES, bool allow_reserved = false)
{
    std::string error;
    auto c{ladder::CompilePolicy(policy, aliases, error, allow_reserved)};
    BOOST_REQUIRE_MESSAGE(c, policy + ": " + error);
    return *c;
}

std::string Fails(const std::string& policy)
{
    std::string error;
    BOOST_CHECK_MESSAGE(!ladder::CompilePolicy(policy, ALIASES, error), "should fail: " + policy);
    return error;
}

std::map<std::string, std::string> ByHex()
{
    std::map<std::string, std::string> m;
    for (const auto& [name, key] : ALIASES) m[HexStr(key)] = name;
    return m;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(ladder_policy_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(void_needs_an_exit)
{
    const std::string H(64, 'e');
    // An exit must need a signature: a hash lock or a timelock alone is no way out for the owner.
    BOOST_CHECK(Fails("or(and(void(secp256k1),pk(@a)),sha256(" + H + "))").find("no exit rung") != std::string::npos);
    BOOST_CHECK(Fails("or(and(void(secp256k1),pk(@a)),after(500000))").find("no exit rung") != std::string::npos);
    BOOST_CHECK(Fails("or(and(void(secp256k1),pk(@a)),and(older(144),sha256(" + H + ")))").find("no exit rung") != std::string::npos);
    BOOST_CHECK(Fails("or(and(void(secp256k1),pk(@a)),and(void(p521),pk(@pq)))").find("no exit rung") != std::string::npos);
    // A rung with no condition other than void() is not an exit either.
    BOOST_CHECK(Fails("or(and(void(secp256k1),pk(@a)),and(void(shrincs),multi(1,@pq,@heir)))").find("no exit rung") != std::string::npos);

    // Exits that need a SHRINCS signature: no warning.
    for (const std::string& ok : std::vector<std::string>{"or(and(void(secp256k1),pk(@a)),pk(@pq))",
                                  "or(and(void(secp256k1),pk(@a)),and(pk(@b),pk(@pq)))",
                                  "or(and(void(secp256k1),pk(@a)),and(older(144),pk(@pq)))",
                                  "or(and(void(secp256k1),pk(@a)),batch(@pq))",
                                  "or(and(void(secp256k1),pk(@a)),multi(2,@b,@pq,@heir))",
                                  "or(and(void(secp256k1),pk(@a)),pk(@b),pk(@pq))"}) {
        BOOST_CHECK_MESSAGE(Compile(ok).warnings.empty(), ok);
    }
    // Exits that elliptic-curve keys alone can sign: compiles, with a warning.
    const std::string p521_key{HexStr(Key(0x52, 66))};
    for (const std::string& warn : std::vector<std::string>{"or(and(void(secp256k1),pk(@a)),pk(@b))",
                                    "or(and(void(secp256k1),pk(@a)),and(pk(@b),pk(" + p521_key + ")))",
                                    "or(and(void(secp256k1),pk(@a)),multi(1,@b,@pq))",
                                    "or(and(void(secp256k1),pk(@a)),multi(2,@a,@b,@pq))",
                                    "or(and(void(shrincs),pk(@pq)),and(pk(@a),sha256(" + H + ")))"}) {
        const auto c{Compile(warn)};
        BOOST_CHECK_MESSAGE(c.warnings.size() == 1 && c.warnings[0].find("elliptic-curve keys alone") != std::string::npos, warn);
    }
    // No void contact anywhere: the owner made no switch choice, so no exit rule and no warning.
    BOOST_CHECK(Compile("pk(@a)").warnings.empty());
    BOOST_CHECK(Compile("or(pk(@a),sha256(" + H + "))").warnings.empty());
}

BOOST_AUTO_TEST_CASE(rungs_and_round_trip)
{
    // Everyday Schnorr until secp256k1 is flagged, two PQ keys and a hybrid.
    const std::string policy{"or(and(void(secp256k1),pk(@a)),pk(@pq),pk(@heir),and(pk(@a),pk(@pq)))"};
    const auto c{Compile(policy)};
    BOOST_REQUIRE_EQUAL(c.leaves.size(), 4U);
    BOOST_CHECK_EQUAL(ladder::Decompile(c.leaves, ByHex()), policy);
    // Every control block proves its leaf against the root, and the output is OP_2 <root>.
    for (size_t i = 0; i < c.leaves.size(); ++i) {
        BOOST_CHECK(ladder::ParseLeaf(c.leaves[i]));
        BOOST_CHECK_EQUAL(c.controls[i][0], ladder::LEAF_VERSION | 1);
        BOOST_CHECK(ComputeP2MRMerkleRoot(c.controls[i], ComputeTapleafHash(ladder::LEAF_VERSION, c.leaves[i])) == c.root);
    }
    BOOST_CHECK_EQUAL(c.script_pubkey.size(), 34U);
    BOOST_CHECK_EQUAL(c.script_pubkey[0], OP_2);
    // Without aliases the canonical form is in hex, and compiling it again gives the same leaves.
    const std::string hex_form{ladder::Decompile(c.leaves)};
    BOOST_CHECK(Compile(hex_form, {}).leaves == c.leaves);
    // One rung: the root is the leaf hash and the control block has no path.
    const auto one{Compile("pk(@pq)")};
    BOOST_CHECK(one.root == ComputeTapleafHash(ladder::LEAF_VERSION, one.leaves[0]));
    BOOST_CHECK_EQUAL(one.controls[0].size(), 1U);
}

BOOST_AUTO_TEST_CASE(normal_form)
{
    // and() distributes over or().
    BOOST_CHECK_EQUAL(ladder::Decompile(Compile("and(pk(@a),or(older(144),sha256(" + std::string(64, '0') + ")))").leaves, ByHex()),
                      "or(and(pk(@a),older(144)),and(pk(@a),sha256(" + std::string(64, '0') + ")))");
    // thresh(k, ...) becomes every k-subset, in order.
    BOOST_CHECK_EQUAL(ladder::Decompile(Compile("thresh(2,pk(@a),pk(@b),pk(@c))").leaves, ByHex()),
                      "or(and(pk(@a),pk(@b)),and(pk(@a),pk(@c)),and(pk(@b),pk(@c)))");
    BOOST_CHECK_EQUAL(Compile("thresh(1,pk(@a),pk(@b))").leaves.size(), 2U);
    BOOST_CHECK_EQUAL(Compile("thresh(3,pk(@a),pk(@b),pk(@c))").leaves.size(), 1U);
    // An exact repeat inside a rung is dropped.
    BOOST_CHECK_EQUAL(ladder::Decompile(Compile("and(pk(@a),pk(@a))").leaves, ByHex()), "pk(@a)");
    // batch() commits SHA256 of the key; given the hash instead, it compiles to the same leaf.
    const auto by_key{Compile("batch(@pq)")};
    const std::string hashed{ladder::Decompile(by_key.leaves)};
    BOOST_CHECK(Compile(hashed, {}).leaves == by_key.leaves);
    // A reserved scheme is not a key: pk() refuses it outright. void() of a reserved scheme is a plain restriction.
    BOOST_CHECK(Fails("pk(" + HexStr(Key(0x33, 32)) + ",slh_dsa_128s)").find("reserved") != std::string::npos);
    // An exit is required: an output where every rung carries void could be locked for good.
    BOOST_CHECK(Fails("and(void(secp256k1),pk(@a))").find("no exit rung") != std::string::npos);
    BOOST_CHECK(Fails("or(and(void(secp256k1),pk(@a)),and(void(shrincs),pk(@pq)))").find("no exit rung") != std::string::npos);
    BOOST_CHECK_EQUAL(Compile("or(and(void(secp256k1),pk(@a)),and(pk(@a),pk(@pq)))").leaves.size(), 2U);
    // multi(k, keys): one leaf instead of one per combination; mixed schemes; round trip.
    const auto m{Compile("multi(2,@a,@pq," + HexStr(Key(0x52, 66)) + ")")};
    BOOST_CHECK_EQUAL(m.leaves.size(), 1U);
    BOOST_CHECK_EQUAL(ladder::Decompile(m.leaves, ByHex()), "multi(2,@a,@pq," + HexStr(Key(0x52, 66)) + ")");
    BOOST_CHECK(Fails("multi(0,@a)").size() > 0);
    BOOST_CHECK(Fails("multi(3,@a,@b)").find("needs between") != std::string::npos);
    BOOST_CHECK(Fails("multi(1," + HexStr(Key(1, 33)) + ")").find("33-byte") != std::string::npos);
    BOOST_CHECK(Fails("template(" + std::string(64, '1') + ")").find("unknown fragment") != std::string::npos);
    // Not even when reserved items are allowed: a reserved scheme is never a key.
    {
        std::string err;
        BOOST_CHECK(!ladder::CompilePolicy("pk(" + HexStr(Key(0x33, 32)) + ",slh_dsa_128s)", ALIASES, err, /*allow_reserved=*/true));
    }
    Compile("or(and(void(slh_dsa_128s),pk(@a)),pk(@pq))");
    // P-521 is active: a 66-byte key implies it, and it round-trips without the scheme name.
    const std::string p521_key{HexStr(Key(0x52, 66))};
    const auto p521{Compile("or(pk(" + p521_key + "),and(void(p521),pk(" + p521_key + ")),and(pk(@pq),pk(" + p521_key + ")))")};
    BOOST_CHECK_EQUAL(p521.leaves.size(), 3U);
    // A one-condition leaf is n=1, SIG, length 67, then the scheme byte.
    BOOST_CHECK(std::ranges::any_of(p521.leaves, [](const auto& l) { return l.size() == 70 && l[1] == ladder::SIG && l[3] == ladder::P521; }));
    BOOST_CHECK(Compile(ladder::Decompile(p521.leaves), {}).leaves == p521.leaves);
    // Whitespace is allowed.
    Compile("or( pk(@a) ,\n pk(@pq) )");
}

BOOST_AUTO_TEST_CASE(fails_closed)
{
    Fails("!pk(@a)");                            // no inverted forms
    Fails("!void(secp256k1)");
    Fails("live(secp256k1)");                    // old name
    Fails("template(" + std::string(64, '0') + ")"); // removed: unknown fragment
    Fails("pk(@nobody)");                        // unknown alias
    Fails("pk(" + std::string(40, 'a') + ")");   // 20-byte key fits no scheme
    Fails("pk(@a,shrincs)");                     // 32-byte key is not a SHRINCS key
    Fails("batch(@a,secp256k1)");                // batching is SHRINCS only
    Fails("batch(" + std::string(20, 'a') + ")");
    Fails("older(0)");
    Fails("after(2147483648)");
    Fails("sha256(00)");
    Fails("void(rsa)");
    Fails("or(pk(@a))");                         // or/and need two arguments
    Fails("thresh(4,pk(@a),pk(@b),pk(@c))");
    Fails("pk(@a))");                            // trailing characters
    Fails("pk(@a");
    // A rung over MAX_CONDITIONS (16).
    std::string big{"and("};
    for (int i = 0; i < 17; ++i) big += strprintf("%solder(%d)", i ? "," : "", i + 1);
    Fails(big + ")");
    // More than MAX_POLICY_RUNGS alternatives: 13 choose 6 = 1,716.
    std::string wide{"thresh(6"};
    for (int i = 0; i < 13; ++i) wide += strprintf(",older(%d)", i + 1);
    BOOST_CHECK_NE(Fails(wide + ")").find("more than"), std::string::npos);
}

BOOST_AUTO_TEST_SUITE_END()
