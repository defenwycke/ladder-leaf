// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// SHRINCS verification against the SHRINCSnet known-answer vectors (shrincsnet/bitcoin-dev @
// d8b78453, src/test/data/shrincs_vectors.json, unmodified). The same verifier agrees with the BIP
// reference (bips#2407 @ 7bfbd444) on 574/574 generated vectors (hazync quantum branch,
// engine/quantum/testdata/bip2407_vectors.json); that set is 3.2 MB and is not vendored here.

#include <crypto/shrincs.h>
#include <test/data/shrincs_sign_vectors.json.h>
#include <test/data/shrincs_vectors.json.h>
#include <test/util/json.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <univalue.h>

BOOST_FIXTURE_TEST_SUITE(shrincs_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(shrincs_known_answers)
{
    const UniValue tests{read_json(json_tests::shrincs_vectors)};
    BOOST_REQUIRE(tests.size() == 41);
    size_t valid{0}, stateless{0};
    for (const auto& t : tests.getValues()) {
        const auto pk{ParseHex(t["pubkey"].get_str())};
        const auto msg{ParseHex(t["msg"].get_str())};
        const auto ctx{ParseHex(t["ctx"].get_str())};
        const auto sig{ParseHex(t["sig"].get_str())};
        const bool expect{t["valid"].get_bool()};
        BOOST_CHECK_MESSAGE(shrincs::Verify(pk, msg, ctx, sig) == expect, t["comment"].get_str());
        valid += expect;
        stateless += !sig.empty() && sig[0] == shrincs::STATELESS_INDICATOR;
        if (expect) {
            // Any single bit flip in a valid signature must fail.
            for (size_t pos : {size_t{0}, size_t{1}, size_t{17}, sig.size() / 2, sig.size() - 1}) {
                auto bad{sig};
                bad[pos] ^= 1;
                BOOST_CHECK(!shrincs::Verify(pk, msg, ctx, bad));
            }
        }
    }
    BOOST_CHECK_EQUAL(valid, 29U);
    BOOST_CHECK(stateless > 0);
}

// The C++ signer against the BIP reference: keys and signatures must match byte for byte.
// Vectors: shrincs_keygen / shrincs_sign of bips#2407 (7bfbd444), deterministic mode, covering
// balanced and unbalanced trees, the last stateful leaf, the stateless fallback once leaves run out,
// a non-empty context and an unbalanced tree deeper than 64 (8-byte leaf index).
BOOST_AUTO_TEST_CASE(shrincs_signer_matches_reference)
{
    const UniValue tests{read_json(json_tests::shrincs_sign_vectors)};
    BOOST_REQUIRE_EQUAL(tests.size(), 12U);
    for (size_t i = 0; i < tests.size(); ++i) {
        const UniValue& t{tests[i]};
        const auto seed{ParseHex(t["seed"].get_str())};
        const auto msg{ParseHex(t["msg"].get_str())};
        const auto ctx{ParseHex(t["ctx"].get_str())};
        const auto keys{shrincs::KeyGen(seed, uint8_t(t["shape"].getInt<int>()), uint8_t(t["depth"].getInt<int>()))};
        BOOST_REQUIRE(keys);
        BOOST_CHECK_EQUAL(HexStr(keys->first), t["seckey"].get_str());
        BOOST_CHECK_EQUAL(HexStr(keys->second), t["pubkey"].get_str());
        const std::optional<uint64_t> ctr{t["ctr"].isNull() ? std::nullopt : std::optional<uint64_t>{t["ctr"].getInt<uint64_t>()}};
        const auto sig{ctr ? shrincs::StatefulSigner{keys->first}.Sign(ctr, msg, ctx) : shrincs::SignStateless(keys->first, msg, ctx)};
        BOOST_CHECK_MESSAGE(HexStr(sig) == t["sig"].get_str(), "signature differs from the reference, vector " << i);
        BOOST_CHECK(shrincs::Verify(keys->second, msg, ctx, sig));
    }
}

BOOST_AUTO_TEST_CASE(shrincs_size_errors)
{
    const std::vector<unsigned char> pk(48), msg(32), ctx;
    BOOST_CHECK(!shrincs::Verify(pk, msg, ctx, {}));
    BOOST_CHECK(!shrincs::Verify(std::vector<unsigned char>(47), msg, ctx, std::vector<unsigned char>(shrincs::STATELESS_SIZE, 0xff)));
    BOOST_CHECK(!shrincs::Verify(pk, msg, std::vector<unsigned char>(256), std::vector<unsigned char>(shrincs::STATELESS_SIZE, 0xff)));
    BOOST_CHECK(!shrincs::VerifyStateful(pk, msg, ctx, std::vector<unsigned char>(shrincs::STATEFUL_MIN_SIZE - 1)));
    BOOST_CHECK(!shrincs::VerifyStateful(pk, msg, ctx, std::vector<unsigned char>(shrincs::STATEFUL_MAX_SIZE + 1)));
    BOOST_CHECK(!shrincs::VerifyStateless(pk, msg, ctx, std::vector<unsigned char>(shrincs::STATELESS_SIZE - 1, 0xff)));
}

BOOST_AUTO_TEST_SUITE_END()
