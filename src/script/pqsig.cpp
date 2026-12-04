// Copyright (c) 2026 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <script/pqsig.h>

#include <slh_dsa.h>

#include <cassert>

namespace pqsig {

bool VerifySLHDSA128s(std::span<const unsigned char> pubkey, std::span<const unsigned char> sig, const uint256& msg)
{
    if (pubkey.size() != SLHDSA_128S_PUBKEY_SIZE || sig.size() != SLHDSA_128S_SIG_SIZE) return false;
    return slh_verify(msg.data(), msg.size(), sig.data(), sig.size(), /*ctx=*/nullptr, /*ctx_sz=*/0,
                      pubkey.data(), &slh_dsa_sha2_128s) == 1;
}

bool VerifySLHDSA128sRaw(std::span<const unsigned char> pubkey, std::span<const unsigned char> sig, std::span<const unsigned char> msg, std::span<const unsigned char> ctx)
{
    if (pubkey.size() != SLHDSA_128S_PUBKEY_SIZE || ctx.size() > 255) return false;
    return slh_verify(msg.data(), msg.size(), sig.data(), sig.size(), ctx.data(), ctx.size(),
                      pubkey.data(), &slh_dsa_sha2_128s) == 1;
}

std::pair<std::vector<unsigned char>, std::vector<unsigned char>> KeygenSLHDSA128s(std::span<const unsigned char, 48> seed)
{
    std::vector<unsigned char> sk(SLHDSA_128S_SECKEY_SIZE), pk(SLHDSA_128S_PUBKEY_SIZE);
    const int ret = slh_keygen_internal(sk.data(), pk.data(), seed.data(), seed.data() + 16, seed.data() + 32, &slh_dsa_sha2_128s);
    assert(ret == 0);
    return {std::move(sk), std::move(pk)};
}

std::vector<unsigned char> SignSLHDSA128s(std::span<const unsigned char> seckey, const uint256& msg)
{
    assert(seckey.size() == SLHDSA_128S_SECKEY_SIZE);
    std::vector<unsigned char> sig(SLHDSA_128S_SIG_SIZE);
    const size_t len = slh_sign(sig.data(), msg.data(), msg.size(), /*ctx=*/nullptr, /*ctx_sz=*/0,
                                seckey.data(), /*addrnd=*/nullptr, &slh_dsa_sha2_128s);
    assert(len == SLHDSA_128S_SIG_SIZE);
    return sig;
}

} // namespace pqsig
