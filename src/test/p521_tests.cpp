// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// P-521 Schnorr verification against vectors made by the Python reference
// (test/functional/test_framework/p521_schnorr.py). That reference agrees with SHRINCSnet's
// vectors (kdmukAI-bot/seedsigner-p2mr-prototype, tests/data/p521_schnorr_vectors.json) on 64/64.

#include <crypto/p521.h>
#include <test/data/p521_schnorr_vectors.json.h>
#include <test/util/json.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <univalue.h>

BOOST_FIXTURE_TEST_SUITE(p521_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(p521_known_answers)
{
    const UniValue tests{read_json(json_tests::p521_schnorr_vectors)};
    BOOST_REQUIRE(tests.size() > 0);
    for (size_t i = 0; i < tests.size(); ++i) {
        const UniValue& t{tests[i]};
        const auto pk{ParseHex(t["pubkey"].get_str())};
        const auto msg{ParseHex(t["msg"].get_str())};
        const auto sig{ParseHex(t["sig"].get_str())};
        BOOST_CHECK_MESSAGE(p521::VerifySchnorr(pk, msg, sig) == t["valid"].get_bool(), t["comment"].get_str());
    }
}

BOOST_AUTO_TEST_CASE(p521_sizes)
{
    const UniValue tests{read_json(json_tests::p521_schnorr_vectors)};
    const auto pk{ParseHex(tests[0]["pubkey"].get_str())};
    const auto msg{ParseHex(tests[0]["msg"].get_str())};
    auto sig{ParseHex(tests[0]["sig"].get_str())};
    BOOST_REQUIRE(p521::VerifySchnorr(pk, msg, sig));
    sig.push_back(0);
    BOOST_CHECK(!p521::VerifySchnorr(pk, msg, sig));
    sig.resize(131);
    BOOST_CHECK(!p521::VerifySchnorr(pk, msg, sig));
    BOOST_CHECK(!p521::VerifySchnorr(std::span{pk}.first(65), msg, std::span{sig}.first(131)));
}

BOOST_AUTO_TEST_SUITE_END()
