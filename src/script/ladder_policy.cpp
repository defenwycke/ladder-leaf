// Copyright (c) 2026 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <script/ladder_policy.h>

#include <crypto/sha256.h>
#include <script/interpreter.h>
#include <script/ladder_leaf.h>
#include <tinyformat.h>
#include <util/strencodings.h>
#include <util/string.h>

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <memory>
#include <utility>

namespace ladder {
namespace {

using Bytes = std::vector<unsigned char>;
using Rung = std::vector<Bytes>; // encoded conditions
using Dnf = std::vector<Rung>;

constexpr std::pair<std::string_view, uint8_t> SCHEME_NAMES[]{
    {"secp256k1", SECP256K1}, {"shrincs", SHRINCS}, {"slh_dsa_128s", SLH_DSA_128S},
    {"ml_dsa_44", ML_DSA_44}, {"falcon_512", FALCON_512}, {"p521", P521},
};

std::optional<uint8_t> SchemeByName(std::string_view name)
{
    for (const auto& [n, s] : SCHEME_NAMES) {
        if (n == name) return s;
    }
    return std::nullopt;
}

std::string_view SchemeName(uint8_t scheme)
{
    for (const auto& [n, s] : SCHEME_NAMES) {
        if (s == scheme) return n;
    }
    return "?";
}

void PushCompactSize(Bytes& out, uint64_t n)
{
    if (n < 253) {
        out.push_back(uint8_t(n));
    } else if (n <= 0xffff) {
        out.push_back(253);
        out.push_back(uint8_t(n));
        out.push_back(uint8_t(n >> 8));
    } else {
        out.push_back(254);
        for (int i = 0; i < 4; ++i) out.push_back(uint8_t(n >> (8 * i)));
    }
}

Bytes Encode(uint8_t type, const Bytes& payload)
{
    Bytes c{type};
    PushCompactSize(c, payload.size());
    c.insert(c.end(), payload.begin(), payload.end());
    return c;
}

/** Strip a condition's type byte and CompactSize length; empty on a malformed condition. */
std::span<const unsigned char> Payload(const Bytes& c)
{
    if (c.size() < 2) return {};
    size_t hdr{2};
    if (c[1] == 0xfd) hdr = 4;
    else if (c[1] > 0xfd) return {};
    if (c.size() < hdr) return {};
    return std::span{c}.subspan(hdr);
}

bool RungHasVoid(const std::vector<Bytes>& rung)
{
    return std::any_of(rung.begin(), rung.end(), [](const auto& c) { return !c.empty() && c[0] == SCHEME_VOID; });
}

/** True if the rung needs at least one signature by a scheme that verifies today (not reserved). */
bool RungNeedsSignature(const std::vector<Bytes>& rung)
{
    return std::any_of(rung.begin(), rung.end(), [](const auto& c) {
        if (c.empty()) return false;
        const auto p{Payload(c)};
        if (p.empty()) return false;
        if (c[0] == SIG || c[0] == BATCH) {
            const auto info{GetScheme(p[0])};
            return info && !info->reserved;
        }
        return c[0] == MULTI;
    });
}

/** True if every way to satisfy the rung needs a SHRINCS signature, so elliptic-curve keys alone
 *  cannot spend it. */
bool RungNeedsShrincs(const std::vector<Bytes>& rung)
{
    return std::any_of(rung.begin(), rung.end(), [](const auto& c) {
        if (c.empty()) return false;
        const auto p{Payload(c)};
        if (p.empty()) return false;
        if (c[0] == SIG || c[0] == BATCH) return p[0] == SHRINCS;
        if (c[0] != MULTI) return false;
        // multi(k, ...): needs a SHRINCS key when fewer than k keys are elliptic-curve keys.
        const size_t k{p[0]};
        size_t ec{0};
        for (size_t i = 1; i < p.size();) {
            const auto info{GetScheme(p[i])};
            if (!info) return false;
            if (p[i] != SHRINCS) ++ec;
            i += 1 + info->key_size;
        }
        return ec < k;
    });
}

/** A recursive-descent parser that produces the policy's disjunctive normal form directly. */
class Parser
{
    std::string_view m_s;
    size_t m_pos{0};
    const std::map<std::string, Bytes>& m_aliases;

public:
    std::string error;

    bool allow_reserved{false};

    Parser(std::string_view s, const std::map<std::string, Bytes>& aliases) : m_s{s}, m_aliases{aliases} {}

    bool ReservedOK(const std::string& what)
    {
        if (allow_reserved) return true;
        error = what + " is reserved: until a soft fork activates it, an output using it can be spent by anyone";
        return false;
    }

    void SkipSpace()
    {
        while (m_pos < m_s.size() && (m_s[m_pos] == ' ' || m_s[m_pos] == '\n' || m_s[m_pos] == '\t')) ++m_pos;
    }
    bool Eat(char c)
    {
        SkipSpace();
        if (m_pos < m_s.size() && m_s[m_pos] == c) {
            ++m_pos;
            return true;
        }
        return false;
    }
    bool Expect(char c)
    {
        if (Eat(c)) return true;
        error = strprintf("expected '%c' at position %u", c, m_pos);
        return false;
    }
    bool AtEnd()
    {
        SkipSpace();
        return m_pos == m_s.size();
    }
    std::string Word()
    {
        SkipSpace();
        const size_t start{m_pos};
        while (m_pos < m_s.size() && (std::isalnum(static_cast<unsigned char>(m_s[m_pos])) || m_s[m_pos] == '_' || m_s[m_pos] == '@')) ++m_pos;
        return std::string{m_s.substr(start, m_pos - start)};
    }

    std::optional<Bytes> Key(const std::string& w)
    {
        if (!w.empty() && w[0] == '@') {
            const auto it{m_aliases.find(w.substr(1))};
            if (it == m_aliases.end()) {
                error = "unknown alias " + w;
                return std::nullopt;
            }
            return it->second;
        }
        if (auto b{TryParseHex<unsigned char>(w)}; b && !b->empty()) return *b;
        error = "expected a hex key or @alias, got '" + w + "'";
        return std::nullopt;
    }

    std::optional<uint32_t> Number(const std::string& w, uint32_t min, uint32_t max)
    {
        const auto n{ToIntegral<uint32_t>(w)};
        if (!n || *n < min || *n > max) {
            error = strprintf("expected a number in %u..%u, got '%s'", min, max, w);
            return std::nullopt;
        }
        return n;
    }

    std::optional<Bytes> Hash32(const std::string& w)
    {
        auto b{TryParseHex<unsigned char>(w)};
        if (!b || b->size() != 32) {
            error = "expected 32 bytes of hex, got '" + w + "'";
            return std::nullopt;
        }
        return b;
    }

    /** One condition, as a single-rung DNF. */
    std::optional<Dnf> Condition(const std::string& name)
    {
        Bytes payload;
        uint8_t type;
        if (name == "pk" || name == "batch") {
            auto key{Key(Word())};
            if (!key) return std::nullopt;
            std::optional<uint8_t> scheme;
            if (Eat(',')) {
                const std::string sname{Word()};
                scheme = SchemeByName(sname);
                if (!scheme) {
                    error = "unknown scheme '" + sname + "'";
                    return std::nullopt;
                }
            }
            if (name == "pk") {
                if (!scheme) {
                    if (key->size() == 32) scheme = SECP256K1;
                    else if (key->size() == 48) scheme = SHRINCS;
                    else if (key->size() == 66) scheme = P521;
                }
                const auto info{scheme ? GetScheme(*scheme) : std::nullopt};
                if (!info || info->key_size != key->size()) {
                    error = strprintf("pk(): a %u-byte key does not fit scheme %s", key->size(), scheme ? SchemeName(*scheme) : "(none)");
                    return std::nullopt;
                }
                if (info->reserved) {
                    error = strprintf("scheme %s is reserved: it is not a key yet, and arrives by a later soft fork", SchemeName(*scheme));
                    return std::nullopt;
                }
                type = SIG;
                payload.push_back(*scheme);
                payload.insert(payload.end(), key->begin(), key->end());
            } else {
                if (scheme.value_or(SHRINCS) != SHRINCS) {
                    error = "batch() takes a SHRINCS key";
                    return std::nullopt;
                }
                if (key->size() == 48) {
                    Bytes h(32);
                    CSHA256().Write(key->data(), key->size()).Finalize(h.data());
                    key = h;
                } else if (key->size() != 32) {
                    error = "batch(): expected a 48-byte SHRINCS key or its 32-byte SHA256";
                    return std::nullopt;
                }
                type = BATCH;
                payload.push_back(SHRINCS);
                payload.insert(payload.end(), key->begin(), key->end());
            }
        } else if (name == "older" || name == "after") {
            const auto n{Number(Word(), 1, 0x7fffffff)};
            if (!n) return std::nullopt;
            type = name == "older" ? OLDER : AFTER;
            for (int i = 0; i < 4; ++i) payload.push_back(uint8_t(*n >> (8 * i)));
        } else if (name == "sha256") {
            auto h{Hash32(Word())};
            if (!h) return std::nullopt;
            type = SHA256;
            payload = *h;
        } else if (name == "multi") {
            const auto k{Number(Word(), 1, MAX_MULTI_KEYS)};
            if (!k) return std::nullopt;
            type = MULTI;
            payload.push_back(uint8_t(*k));
            size_t n{0};
            while (Eat(',')) {
                const auto key{Key(Word())};
                if (!key) return std::nullopt;
                const uint8_t scheme{key->size() == 32 ? SECP256K1 : key->size() == 48 ? SHRINCS : key->size() == 66 ? P521 : uint8_t{0}};
                if (scheme == 0) {
                    error = strprintf("multi(): a %u-byte key is not 32 (secp256k1), 48 (shrincs) or 66 (p521) bytes", key->size());
                    return std::nullopt;
                }
                payload.push_back(scheme);
                payload.insert(payload.end(), key->begin(), key->end());
                ++n;
            }
            if (n < size_t(*k) || n > MAX_MULTI_KEYS) {
                error = strprintf("multi(): needs between k (%u) and %u keys, got %u", *k, MAX_MULTI_KEYS, n);
                return std::nullopt;
            }
        } else if (name == "void") {
            const std::string sname{Word()};
            const auto scheme{SchemeByName(sname)};
            if (!scheme) {
                error = "unknown scheme '" + sname + "'";
                return std::nullopt;
            }
            type = SCHEME_VOID;
            payload.push_back(*scheme);
        } else {
            error = "unknown fragment '" + name + "'";
            return std::nullopt;
        }
        if (!Expect(')')) return std::nullopt;
        return Dnf{Rung{Encode(type, payload)}};
    }

    std::optional<Dnf> Policy()
    {
        const std::string name{Word()};
        if (name.empty()) {
            error = strprintf("expected a fragment at position %u", m_pos);
            return std::nullopt;
        }
        if (!Expect('(')) return std::nullopt;
        if (name == "or" || name == "and" || name == "thresh") {
            std::optional<uint32_t> k;
            if (name == "thresh") {
                k = Number(Word(), 1, 0xffff);
                if (!k || !Expect(',')) return std::nullopt;
            }
            std::vector<Dnf> subs;
            do {
                auto sub{Policy()};
                if (!sub) return std::nullopt;
                subs.push_back(std::move(*sub));
            } while (Eat(','));
            if (!Expect(')')) return std::nullopt;
            if (name != "thresh" && subs.size() < 2) {
                error = name + "() needs at least two arguments";
                return std::nullopt;
            }
            if (name == "or") return Or(subs);
            if (name == "and") return And(subs);
            if (*k > subs.size()) {
                error = "thresh(): k exceeds the number of arguments";
                return std::nullopt;
            }
            return Thresh(*k, subs);
        }
        return Condition(name);
    }

    std::optional<Dnf> Or(std::vector<Dnf>& subs)
    {
        Dnf out;
        for (auto& s : subs) {
            for (auto& r : s) {
                if (out.size() >= MAX_POLICY_RUNGS) return TooMany();
                out.push_back(std::move(r));
            }
        }
        return out;
    }

    std::optional<Dnf> And(const std::vector<Dnf>& subs)
    {
        Dnf acc{Rung{}};
        for (const auto& s : subs) {
            if (acc.size() * s.size() > MAX_POLICY_RUNGS) return TooMany();
            Dnf next;
            for (const auto& a : acc) {
                for (const auto& b : s) {
                    Rung r{a};
                    for (const auto& c : b) {
                        if (std::find(r.begin(), r.end(), c) == r.end()) r.push_back(c); // drop exact repeats
                    }
                    next.push_back(std::move(r));
                }
            }
            acc = std::move(next);
        }
        return acc;
    }

    //! Every k-subset of the arguments, ANDed, then ORed: subsets in lexicographic order.
    std::optional<Dnf> Thresh(uint32_t k, const std::vector<Dnf>& subs)
    {
        Dnf out;
        std::vector<size_t> pick(k);
        for (size_t i = 0; i < k; ++i) pick[i] = i;
        while (true) {
            std::vector<Dnf> chosen;
            for (size_t i : pick) chosen.push_back(subs[i]);
            auto part{k == 1 ? std::optional<Dnf>{chosen[0]} : And(chosen)};
            if (!part) return std::nullopt;
            for (auto& r : *part) {
                if (out.size() >= MAX_POLICY_RUNGS) return TooMany();
                out.push_back(std::move(r));
            }
            // next combination
            size_t i{k};
            while (i > 0 && pick[i - 1] == subs.size() - k + i - 1) --i;
            if (i == 0) break;
            ++pick[i - 1];
            for (size_t j = i; j < k; ++j) pick[j] = pick[j - 1] + 1;
        }
        return out;
    }

    std::optional<Dnf> TooMany()
    {
        error = strprintf("the policy expands to more than %u rungs", MAX_POLICY_RUNGS);
        return std::nullopt;
    }
};

//! Build the tree over leaf hashes [begin, end): returns the root and appends each leaf's path.
uint256 BuildTree(std::span<const uint256> hashes, std::span<Bytes> paths)
{
    if (hashes.size() == 1) return hashes[0];
    const size_t mid{hashes.size() / 2};
    const uint256 left{BuildTree(hashes.first(mid), paths.first(mid))};
    const uint256 right{BuildTree(hashes.subspan(mid), paths.subspan(mid))};
    for (auto& p : paths.first(mid)) p.insert(p.end(), right.begin(), right.end());
    for (auto& p : paths.subspan(mid)) p.insert(p.end(), left.begin(), left.end());
    return ComputeTapbranchHash(left, right);
}

std::string Hex(std::span<const unsigned char> b, const std::map<std::string, std::string>& aliases)
{
    const std::string h{HexStr(b)};
    const auto it{aliases.find(h)};
    return it == aliases.end() ? h : "@" + it->second;
}

} // namespace

std::optional<CompiledPolicy> CompilePolicy(std::string_view policy, const std::map<std::string, std::vector<unsigned char>>& aliases,
                                            std::string& error, bool allow_reserved)
{
    Parser p{policy, aliases};
    p.allow_reserved = allow_reserved;
    auto dnf{p.Policy()};
    if (dnf && !p.AtEnd()) {
        p.error = "trailing characters after the policy";
        dnf.reset();
    }
    if (!dnf) {
        error = p.error;
        return std::nullopt;
    }
    std::vector<std::string> warnings;
    // Keep an exit: if every rung carried a void contact, flags could switch off every way to spend
    // and the coins would be lost for good. Nodes cannot check this (unspent leaves stay hidden), so
    // the compiler does. An exit is a rung with no void contact that needs a signature: a rung of only
    // hash locks or timelocks is not a way out for the owner.
    const bool has_void{std::any_of(dnf->begin(), dnf->end(), [](const auto& rung) { return RungHasVoid(rung); })};
    if (has_void) {
        bool exit{false}, pq_exit{false};
        for (const auto& rung : *dnf) {
            if (RungHasVoid(rung) || !RungNeedsSignature(rung)) continue;
            exit = true;
            pq_exit |= RungNeedsShrincs(rung);
        }
        if (!exit) {
            error = "no exit rung: every rung that needs a signature has a void contact, so flags could lock the coins for good; "
                    "keep at least one rung with a signature and no void contact";
            return std::nullopt;
        }
        if (!pq_exit) {
            warnings.emplace_back("every exit rung (no void contact) can be signed with elliptic-curve keys alone; "
                                  "if those curves break, a thief can spend through it. Add a SHRINCS key to an exit rung");
        }
    }
    CompiledPolicy out;
    out.warnings = std::move(warnings);
    std::vector<uint256> hashes;
    for (const auto& rung : *dnf) {
        if (rung.size() > MAX_CONDITIONS) {
            error = strprintf("a rung has %u conditions; the maximum is %u", rung.size(), MAX_CONDITIONS);
            return std::nullopt;
        }
        Bytes leaf{uint8_t(rung.size())};
        for (const auto& c : rung) leaf.insert(leaf.end(), c.begin(), c.end());
        if (!ParseLeaf(leaf)) {
            error = "a rung does not form a valid Ladder Leaf";
            return std::nullopt;
        }
        hashes.push_back(ComputeTapleafHash(LEAF_VERSION, leaf));
        out.leaves.push_back(std::move(leaf));
    }
    std::vector<Bytes> paths(hashes.size());
    out.root = BuildTree(hashes, paths);
    for (const auto& path : paths) {
        Bytes control{uint8_t(LEAF_VERSION | 1)};
        control.insert(control.end(), path.begin(), path.end());
        out.controls.push_back(std::move(control));
    }
    out.script_pubkey = CScript{} << OP_2 << std::vector<unsigned char>(out.root.begin(), out.root.end());
    return out;
}

std::string Decompile(std::span<const std::vector<unsigned char>> leaves, const std::map<std::string, std::string>& aliases_by_hex)
{
    std::vector<std::string> rungs;
    for (const auto& leaf : leaves) {
        const auto conds{ParseLeaf(leaf)};
        if (!conds) return {};
        std::vector<std::string> parts;
        for (const auto& c : *conds) {
            const auto& pl{c.payload};
            switch (c.type) {
            case SIG: {
                const bool implied{(pl[0] == SECP256K1 && pl.size() == 33) || (pl[0] == SHRINCS && pl.size() == 49) || (pl[0] == P521 && pl.size() == 67)};
                parts.push_back("pk(" + Hex(pl.subspan(1), aliases_by_hex) + (implied ? "" : "," + std::string{SchemeName(pl[0])}) + ")");
                break;
            }
            case BATCH:
                parts.push_back("batch(" + HexStr(pl.subspan(1)) + ")");
                break;
            case OLDER:
            case AFTER: {
                uint32_t n{0};
                for (int i = 3; i >= 0; --i) n = (n << 8) | pl[i];
                parts.push_back(strprintf("%s(%u)", c.type == OLDER ? "older" : "after", n));
                break;
            }
            case SHA256: parts.push_back("sha256(" + HexStr(pl) + ")"); break;
            case MULTI: {
                std::string s{strprintf("multi(%u", pl[0])};
                for (size_t at{1}; at < pl.size();) {
                    const size_t len{GetScheme(pl[at])->key_size};
                    s += "," + Hex(pl.subspan(at + 1, len), aliases_by_hex);
                    at += 1 + len;
                }
                parts.push_back(s + ")");
                break;
            }
            case SCHEME_VOID: parts.push_back("void(" + std::string{SchemeName(pl[0])} + ")"); break;
            default: return {};
            }
        }
        rungs.push_back(parts.size() == 1 ? parts[0] : "and(" + util::Join(parts, ",") + ")");
    }
    if (rungs.empty()) return {};
    return rungs.size() == 1 ? rungs[0] : "or(" + util::Join(rungs, ",") + ")";
}

} // namespace ladder
