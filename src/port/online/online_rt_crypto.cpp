// PORT-ONLY (checkpoint 134on5): see online_rt_crypto.hpp (research/ONLINE.md §8.7).
#include "online_rt_crypto.hpp"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cstdio>
#include <regex>
#include <stdexcept>

namespace omega::online::rtcrypto {

// ---- SHA-1 (FIPS 180-4) -----------------------------------------------------------------------------------------

namespace {
inline std::uint32_t rol(std::uint32_t v, int s) { return (v << s) | (v >> (32 - s)); }
}  // namespace

Sha1Digest sha1(std::span<const std::uint8_t> data) {
    std::uint32_t h[5] = {0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u};
    std::vector<std::uint8_t> m(data.begin(), data.end());
    const std::uint64_t bits = static_cast<std::uint64_t>(data.size()) * 8;
    m.push_back(0x80);
    while (m.size() % 64 != 56) m.push_back(0);
    for (int i = 7; i >= 0; --i) m.push_back(static_cast<std::uint8_t>(bits >> (i * 8)));
    for (std::size_t off = 0; off < m.size(); off += 64) {
        std::uint32_t w[80];
        for (int i = 0; i < 16; ++i)
            w[i] = static_cast<std::uint32_t>(m[off + 4 * i]) << 24 | static_cast<std::uint32_t>(m[off + 4 * i + 1]) << 16 |
                   static_cast<std::uint32_t>(m[off + 4 * i + 2]) << 8 | m[off + 4 * i + 3];
        for (int i = 16; i < 80; ++i) w[i] = rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
        std::uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
        for (int i = 0; i < 80; ++i) {
            std::uint32_t f, k;
            if (i < 20) f = (b & c) | (~b & d), k = 0x5A827999u;
            else if (i < 40) f = b ^ c ^ d, k = 0x6ED9EBA1u;
            else if (i < 60) f = (b & c) | (b & d) | (c & d), k = 0x8F1BBCDCu;
            else f = b ^ c ^ d, k = 0xCA62C1D6u;
            const std::uint32_t t = rol(a, 5) + f + e + k + w[i];
            e = d, d = c, c = rol(b, 30), b = a, a = t;
        }
        h[0] += a, h[1] += b, h[2] += c, h[3] += d, h[4] += e;
    }
    Sha1Digest out{};
    for (int i = 0; i < 5; ++i)
        for (int j = 0; j < 4; ++j) out[4 * i + j] = static_cast<std::uint8_t>(h[i] >> (24 - 8 * j));
    return out;
}

Md5Digest md5(std::span<const std::uint8_t> data) {
    static constexpr std::uint32_t kS[64] = {
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    };
    static constexpr std::uint32_t kK[64] = {
        0xd76aa478u, 0xe8c7b756u, 0x242070dbu, 0xc1bdceeeu, 0xf57c0fafu, 0x4787c62au, 0xa8304613u, 0xfd469501u,
        0x698098d8u, 0x8b44f7afu, 0xffff5bb1u, 0x895cd7beu, 0x6b901122u, 0xfd987193u, 0xa679438eu, 0x49b40821u,
        0xf61e2562u, 0xc040b340u, 0x265e5a51u, 0xe9b6c7aau, 0xd62f105du, 0x02441453u, 0xd8a1e681u, 0xe7d3fbc8u,
        0x21e1cde6u, 0xc33707d6u, 0xf4d50d87u, 0x455a14edu, 0xa9e3e905u, 0xfcefa3f8u, 0x676f02d9u, 0x8d2a4c8au,
        0xfffa3942u, 0x8771f681u, 0x6d9d6122u, 0xfde5380cu, 0xa4beea44u, 0x4bdecfa9u, 0xf6bb4b60u, 0xbebfbc70u,
        0x289b7ec6u, 0xeaa127fau, 0xd4ef3085u, 0x04881d05u, 0xd9d4d039u, 0xe6db99e5u, 0x1fa27cf8u, 0xc4ac5665u,
        0xf4292244u, 0x432aff97u, 0xab9423a7u, 0xfc93a039u, 0x655b59c3u, 0x8f0ccc92u, 0xffeff47du, 0x85845dd1u,
        0x6fa87e4fu, 0xfe2ce6e0u, 0xa3014314u, 0x4e0811a1u, 0xf7537e82u, 0xbd3af235u, 0x2ad7d2bbu, 0xeb86d391u,
    };
    std::uint32_t a0 = 0x67452301u, b0 = 0xefcdab89u, c0 = 0x98badcfeu, d0 = 0x10325476u;
    std::vector<std::uint8_t> msg(data.begin(), data.end());
    const std::uint64_t bit_len = static_cast<std::uint64_t>(msg.size()) * 8u;
    msg.push_back(0x80);
    while (msg.size() % 64 != 56) msg.push_back(0);
    for (int i = 0; i < 8; ++i) msg.push_back(static_cast<std::uint8_t>(bit_len >> (8 * i)));
    for (std::size_t off = 0; off < msg.size(); off += 64) {
        std::uint32_t m[16];
        for (int i = 0; i < 16; ++i) {
            m[i] = static_cast<std::uint32_t>(msg[off + 4 * i]) |
                   (static_cast<std::uint32_t>(msg[off + 4 * i + 1]) << 8) |
                   (static_cast<std::uint32_t>(msg[off + 4 * i + 2]) << 16) |
                   (static_cast<std::uint32_t>(msg[off + 4 * i + 3]) << 24);
        }
        std::uint32_t a = a0, b = b0, c = c0, d = d0;
        for (int i = 0; i < 64; ++i) {
            std::uint32_t f = 0, g = 0;
            if (i < 16) {
                f = (b & c) | (~b & d);
                g = static_cast<std::uint32_t>(i);
            } else if (i < 32) {
                f = (d & b) | (~d & c);
                g = static_cast<std::uint32_t>((5 * i + 1) % 16);
            } else if (i < 48) {
                f = b ^ c ^ d;
                g = static_cast<std::uint32_t>((3 * i + 5) % 16);
            } else {
                f = c ^ (b | ~d);
                g = static_cast<std::uint32_t>((7 * i) % 16);
            }
            const std::uint32_t tmp = d;
            d = c;
            c = b;
            b = b + rol(a + f + kK[i] + m[g], static_cast<int>(kS[i]));
            a = tmp;
        }
        a0 += a;
        b0 += b;
        c0 += c;
        d0 += d;
    }
    Md5Digest out{};
    const std::uint32_t words[4] = {a0, b0, c0, d0};
    for (int i = 0; i < 4; ++i)
        for (int j = 0; j < 4; ++j) out[4 * i + j] = static_cast<std::uint8_t>(words[i] >> (8 * j));
    return out;
}

std::uint32_t rt_hash(std::span<const std::uint8_t> plain, std::uint8_t context) {
    const auto d = sha1(plain);
    const std::uint32_t v = d[0] | static_cast<std::uint32_t>(d[1]) << 8 | static_cast<std::uint32_t>(d[2]) << 16 |
                            static_cast<std::uint32_t>(d[3]) << 24;
    return (v & 0x1FFFFFFFu) | static_cast<std::uint32_t>(context & 7) << 29;
}

// ---- the RC cipher (RCSaltyInitialize / RCEncrypt / RCDecrypt) -------------------------------------------------

namespace {
struct RcState {
    std::uint8_t s[256];
    std::uint8_t i = 0, j = 0;
};

void rc_salty_init(RcState& st, const Block& key, std::uint32_t salt) {
    std::uint8_t* S = st.s;
    std::uint8_t i = 0;
    do {
        S[i] = static_cast<std::uint8_t>(~i);
        ++i;
    } while (i != 0);
    const std::uint8_t k4[4] = {static_cast<std::uint8_t>(salt), static_cast<std::uint8_t>(salt >> 8),
                                static_cast<std::uint8_t>(salt >> 16), static_cast<std::uint8_t>(salt >> 24)};
    std::uint8_t j = 0, n = 0;
    do {
        j = static_cast<std::uint8_t>(j + k4[n] + S[i]);
        n = (n + 1) & 3;
        std::swap(S[i], S[j]);
        i = static_cast<std::uint8_t>(i + 5);
    } while (i != 0);
    j = 0, n = 0;
    do {
        j = static_cast<std::uint8_t>(j + key[n] + S[i]);
        n = (n + 1) & 0x3F;
        std::swap(S[i], S[j]);
        i = static_cast<std::uint8_t>(i + 3);
    } while (i != 0);
    st.i = 0, st.j = 0;
}
}  // namespace

void rc_encrypt(const Block& key, std::uint32_t salt, std::span<std::uint8_t> data) {
    RcState st;
    rc_salty_init(st, key, salt);
    std::uint8_t i = st.i, j = st.j;
    for (auto& byte : data) {
        i = static_cast<std::uint8_t>(i + 5);
        j = static_cast<std::uint8_t>(j + st.s[i]);
        const std::uint8_t t = st.s[i];
        st.s[i] = st.s[j];
        st.s[j] = t;
        const std::uint8_t d = byte;
        const std::uint8_t x = st.s[static_cast<std::uint8_t>(st.s[i] + t)];
        j = static_cast<std::uint8_t>(j + st.s[d]);
        byte = d ^ x;
    }
}

void rc_decrypt(const Block& key, std::uint32_t salt, std::span<std::uint8_t> data) {
    RcState st;
    rc_salty_init(st, key, salt);
    std::uint8_t i = st.i, j = st.j;
    for (auto& byte : data) {
        i = static_cast<std::uint8_t>(i + 5);
        j = static_cast<std::uint8_t>(j + st.s[i]);
        const std::uint8_t t = st.s[i];
        st.s[i] = st.s[j];
        st.s[j] = t;
        byte ^= st.s[static_cast<std::uint8_t>(st.s[i] + t)];
        j = static_cast<std::uint8_t>(j + st.s[byte]);
    }
}

// ---- 512-bit arithmetic (Montgomery, 16 x 32-bit limbs) --------------------------------------------------------

namespace {
constexpr int L = 16;
using Limbs = std::array<std::uint32_t, L + 1>;  // one spare limb for the shift-subtract reduction

Limbs to_limbs(const Block& b) {
    Limbs r{};
    for (int i = 0; i < L; ++i)
        r[i] = b[4 * i] | static_cast<std::uint32_t>(b[4 * i + 1]) << 8 | static_cast<std::uint32_t>(b[4 * i + 2]) << 16 |
               static_cast<std::uint32_t>(b[4 * i + 3]) << 24;
    return r;
}
Block to_block(const Limbs& r) {
    Block b{};
    for (int i = 0; i < L; ++i)
        for (int k = 0; k < 4; ++k) b[4 * i + k] = static_cast<std::uint8_t>(r[i] >> (8 * k));
    return b;
}
bool geq(const Limbs& a, const Limbs& b) {
    for (int i = L; i >= 0; --i)
        if (a[i] != b[i]) return a[i] > b[i];
    return true;
}
void sub_in(Limbs& a, const Limbs& b) {
    std::uint64_t borrow = 0;
    for (int i = 0; i <= L; ++i) {
        const std::uint64_t d = static_cast<std::uint64_t>(a[i]) - b[i] - borrow;
        a[i] = static_cast<std::uint32_t>(d);
        borrow = (d >> 32) & 1;
    }
}
void shl1_in(Limbs& a, std::uint32_t bit) {
    for (int i = L; i > 0; --i) a[i] = (a[i] << 1) | (a[i - 1] >> 31);
    a[0] = (a[0] << 1) | bit;
}
bool is_zero(const Limbs& a) {
    return std::all_of(a.begin(), a.end(), [](std::uint32_t v) { return v == 0; });
}

struct Mont {
    Limbs n{};
    std::uint32_t n0inv = 0;  // -n^-1 mod 2^32
    Limbs r2{};               // 2^1024 mod n

    explicit Mont(const Limbs& modulus) : n(modulus) {
        std::uint32_t inv = 1;  // Newton: inv = n0^-1 mod 2^32
        for (int k = 0; k < 5; ++k) inv *= 2u - n[0] * inv;
        n0inv = 0u - inv;
        Limbs r{};
        r[0] = 1;
        for (int k = 0; k < 2 * 32 * L; ++k) {
            shl1_in(r, 0);
            if (geq(r, n)) sub_in(r, n);
        }
        r2 = r;
    }
    Limbs reduce(const Limbs& x) const {  // x mod n, bit-serial
        Limbs r{};
        for (int bit = 32 * L - 1; bit >= 0; --bit) {
            shl1_in(r, (x[bit / 32] >> (bit % 32)) & 1);
            if (geq(r, n)) sub_in(r, n);
        }
        return r;
    }
    Limbs mul(const Limbs& a, const Limbs& b) const {  // a*b/R mod n (CIOS), a, b < n
        std::uint32_t t[L + 2] = {};
        for (int i = 0; i < L; ++i) {
            std::uint64_t c = 0;
            for (int j = 0; j < L; ++j) {
                const std::uint64_t v = static_cast<std::uint64_t>(a[j]) * b[i] + t[j] + c;
                t[j] = static_cast<std::uint32_t>(v);
                c = v >> 32;
            }
            std::uint64_t v = static_cast<std::uint64_t>(t[L]) + c;
            t[L] = static_cast<std::uint32_t>(v);
            t[L + 1] = static_cast<std::uint32_t>(v >> 32);
            const std::uint32_t m = t[0] * n0inv;
            v = static_cast<std::uint64_t>(m) * n[0] + t[0];
            c = v >> 32;
            for (int j = 1; j < L; ++j) {
                v = static_cast<std::uint64_t>(m) * n[j] + t[j] + c;
                t[j - 1] = static_cast<std::uint32_t>(v);
                c = v >> 32;
            }
            v = static_cast<std::uint64_t>(t[L]) + c;
            t[L - 1] = static_cast<std::uint32_t>(v);
            t[L] = t[L + 1] + static_cast<std::uint32_t>(v >> 32);
        }
        Limbs r{};
        for (int k = 0; k <= L; ++k) r[k] = t[k];
        if (geq(r, n)) sub_in(r, n);
        return r;
    }
};
}  // namespace

Block modexp(const Block& x, std::span<const std::uint8_t> e, const Block& n) {
    const Limbs nl = to_limbs(n);
    if (!(nl[0] & 1)) throw std::runtime_error("RSA modulus is even");
    const Mont m(nl);
    const Limbs xm = m.mul(m.reduce(to_limbs(x)), m.r2);
    Limbs one{};
    one[0] = 1;
    Limbs acc = m.mul(one, m.r2);  // R mod n
    int top = static_cast<int>(e.size()) * 8 - 1;
    while (top >= 0 && !((e[static_cast<std::size_t>(top / 8)] >> (top % 8)) & 1)) --top;
    for (int bit = top; bit >= 0; --bit) {
        acc = m.mul(acc, acc);
        if ((e[static_cast<std::size_t>(bit / 8)] >> (bit % 8)) & 1) acc = m.mul(acc, xm);
    }
    return to_block(m.mul(acc, one));
}

Block add_mod_2_512(const Block& a, const Block& b) {
    Block r{};
    unsigned carry = 0;
    for (std::size_t i = 0; i < kBlock; ++i) {
        const unsigned v = static_cast<unsigned>(a[i]) + b[i] + carry;
        r[i] = static_cast<std::uint8_t>(v);
        carry = v >> 8;
    }
    return r;
}

bool less_than(const Block& a, const Block& b) {
    for (std::size_t i = kBlock; i-- > 0;)
        if (a[i] != b[i]) return a[i] < b[i];
    return false;
}

bool RsaKey::has_private() const {
    return std::any_of(d.begin(), d.end(), [](std::uint8_t v) { return v != 0; });
}

void rsa_encrypt17(const Block& n, std::span<std::uint8_t> data) {
    const std::uint8_t e[1] = {17};
    for (std::size_t off = 0; off + kBlock <= data.size(); off += kBlock) {
        Block x;
        std::copy_n(data.begin() + static_cast<std::ptrdiff_t>(off), kBlock, x.begin());
        const Block y = modexp(x, e, n);
        std::copy(y.begin(), y.end(), data.begin() + static_cast<std::ptrdiff_t>(off));
    }
}

void rsa_decrypt(const RsaKey& key, std::span<std::uint8_t> data) {
    for (std::size_t off = 0; off + kBlock <= data.size(); off += kBlock) {
        Block x;
        std::copy_n(data.begin() + static_cast<std::ptrdiff_t>(off), kBlock, x.begin());
        const Block y = modexp(x, key.d, key.n);
        std::copy(y.begin(), y.end(), data.begin() + static_cast<std::ptrdiff_t>(off));
    }
}

Block parse_big(std::string_view text) {
    Limbs r{};
    auto mul_add = [&](std::uint32_t mul, std::uint32_t add) {
        std::uint64_t c = add;
        for (int i = 0; i <= L; ++i) {
            const std::uint64_t v = static_cast<std::uint64_t>(r[i]) * mul + c;
            r[i] = static_cast<std::uint32_t>(v);
            c = v >> 32;
        }
        if (c || r[L]) throw std::runtime_error("number larger than 512 bits");
    };
    bool hex = text.size() > 2 && text[0] == '0' && (text[1] == 'x' || text[1] == 'X');
    if (hex) text.remove_prefix(2);
    if (text.empty()) throw std::runtime_error("empty number");
    for (char ch : text) {
        const unsigned char c = static_cast<unsigned char>(ch);
        if (hex && std::isxdigit(c)) mul_add(16, std::isdigit(c) ? c - '0' : (std::tolower(c) - 'a' + 10));
        else if (!hex && std::isdigit(c)) mul_add(10, c - '0');
        else throw std::runtime_error(std::string("bad digit '") + ch + "'");
    }
    return to_block(r);
}

std::string to_hex_be(const Block& b) {
    std::string s;
    char buf[3];
    for (std::size_t i = kBlock; i-- > 0;) {
        std::snprintf(buf, sizeof buf, "%02x", b[i]);
        s += buf;
    }
    return s;
}

RsaKey parse_rsa_key(std::string_view text) {
    static const std::regex field("\"?\\b([nde])\"?\\s*[:=]\\s*\"?(0[xX][0-9a-fA-F]+|[0-9]+)\"?");
    RsaKey key;
    bool have_n = false, have_d = false;
    const std::string s(text);
    for (auto it = std::sregex_iterator(s.begin(), s.end(), field); it != std::sregex_iterator(); ++it) {
        const std::string name = (*it)[1], value = (*it)[2];
        const Block v = parse_big(value);
        if (name == "n") key.n = v, have_n = true;
        else if (name == "d") key.d = v, have_d = true;
        else {
            Block seventeen{};
            seventeen[0] = 17;
            if (v != seventeen) throw std::runtime_error("e is " + value + "; the disc's RSA uses e = 17");
        }
    }
    if (!have_n) throw std::runtime_error("no n= (the modulus) in the key file");
    if (!have_d) throw std::runtime_error("no d= (the private exponent) in the key file");
    if (!(key.n[0] & 1)) throw std::runtime_error("n is even");
    return key;
}

bool rsa_pair_consistent(const RsaKey& key) {
    if (!(key.n[0] & 1) || !key.has_private()) return false;
    const std::uint8_t e[1] = {17};
    for (const unsigned seed : {2u, 3u, 0x5au}) {
        Block m{};
        for (std::size_t i = 0; i + 1 < kBlock; ++i) m[i] = static_cast<std::uint8_t>(seed * (i + 7) + i * i);
        m[kBlock - 1] = 0;  // below any 512-bit modulus
        if (modexp(modexp(m, e, key.n), key.d, key.n) != m) return false;
    }
    return true;
}

std::optional<Block> read_disc_public_key(std::span<const std::uint8_t> elf) {
    auto u16 = [&](std::size_t o) { return static_cast<std::uint32_t>(elf[o] | elf[o + 1] << 8); };
    auto u32 = [&](std::size_t o) {
        return elf[o] | static_cast<std::uint32_t>(elf[o + 1]) << 8 | static_cast<std::uint32_t>(elf[o + 2]) << 16 |
               static_cast<std::uint32_t>(elf[o + 3]) << 24;
    };
    if (elf.size() < 0x34 || elf[0] != 0x7f || elf[1] != 'E' || elf[2] != 'L' || elf[3] != 'F' || elf[4] != 1 || elf[5] != 1)
        return std::nullopt;
    const std::uint32_t phoff = u32(0x1c), phentsize = u16(0x2a), phnum = u16(0x2c);
    for (std::uint32_t k = 0; k < phnum; ++k) {
        const std::size_t ph = static_cast<std::size_t>(phoff) + static_cast<std::size_t>(k) * phentsize;
        if (phentsize < 0x20 || ph + 0x20 > elf.size()) return std::nullopt;
        if (u32(ph) != 1) continue;  // PT_LOAD
        const std::uint32_t offset = u32(ph + 4), vaddr = u32(ph + 8), filesz = u32(ph + 16);
        if (kMediusPublicKeyAddress < vaddr || kMediusPublicKeyAddress + kBlock > static_cast<std::uint64_t>(vaddr) + filesz)
            continue;
        const std::size_t at = static_cast<std::size_t>(offset) + (kMediusPublicKeyAddress - vaddr);
        if (at + kBlock > elf.size()) return std::nullopt;
        Block b;
        std::copy_n(elf.begin() + static_cast<std::ptrdiff_t>(at), kBlock, b.begin());
        return b;
    }
    return std::nullopt;
}

namespace {

bool der_exp_is_17(std::span<const std::uint8_t> tail) {
    if (tail.size() < 3 || tail[0] != 0x02) return false;
    const std::size_t len = tail[1];
    if (len == 0 || len > 4 || 2 + len > tail.size()) return false;
    std::uint32_t val = 0;
    for (std::size_t i = 0; i < len; ++i) val = (val << 8) | tail[2 + i];
    return val == 17;
}

Block block_from_be(std::span<const std::uint8_t> be) {
    Block out{};
    for (std::size_t i = 0; i < kBlock; ++i) out[i] = be[kBlock - 1 - i];
    return out;
}

}  // namespace

std::optional<Block> extract_der_rsa512_modulus(std::span<const std::uint8_t> der) {
    std::optional<Block> fallback;
    for (std::size_t i = 0; i + 2 + kBlock <= der.size(); ++i) {
        if (der[i] != 0x02) continue;
        std::size_t mod_off = 0;
        if (der[i + 1] == 0x41 && i + 3 + kBlock <= der.size() && der[i + 2] == 0x00) {
            mod_off = i + 3;
        } else if (der[i + 1] == 0x40 && (der[i + 2] & 0x80) == 0) {
            mod_off = i + 2;
        } else {
            continue;
        }
        const auto be = der.subspan(mod_off, kBlock);
        if ((be[kBlock - 1] & 1) == 0) continue;
        const Block candidate = block_from_be(be);
        if (der_exp_is_17(der.subspan(mod_off + kBlock))) return candidate;
        if (!fallback) fallback = candidate;
    }
    return fallback;
}

std::vector<SfcoCertKey> read_sfco_elf_keys(std::span<const std::uint8_t> elf) {
    auto u16 = [&](std::size_t o) { return static_cast<std::uint32_t>(elf[o] | (elf[o + 1] << 8)); };
    auto u32 = [&](std::size_t o) {
        return elf[o] | (static_cast<std::uint32_t>(elf[o + 1]) << 8) |
               (static_cast<std::uint32_t>(elf[o + 2]) << 16) | (static_cast<std::uint32_t>(elf[o + 3]) << 24);
    };
    if (elf.size() < 0x34 || elf[0] != 0x7f || elf[1] != 'E' || elf[2] != 'L' || elf[3] != 'F' ||
        elf[4] != 1 || elf[5] != 1) {
        return {};
    }
    const std::uint32_t phoff = u32(0x1c), phentsize = u16(0x2a), phnum = u16(0x2c);
    if (phentsize < 0x20) return {};
    std::vector<std::span<const std::uint8_t>> segments;
    for (std::uint32_t k = 0; k < phnum; ++k) {
        const std::size_t ph = static_cast<std::size_t>(phoff) + static_cast<std::size_t>(k) * phentsize;
        if (ph + 0x20 > elf.size()) return {};
        if (u32(ph) != 1) continue;  // PT_LOAD
        const std::uint32_t offset = u32(ph + 4), filesz = u32(ph + 16);
        if (static_cast<std::uint64_t>(offset) + filesz > elf.size()) return {};
        if (filesz > 0) segments.push_back(elf.subspan(offset, filesz));
    }
    std::vector<SfcoCertKey> found;
    auto already_have = [&](const Block& n) {
        return std::any_of(found.begin(), found.end(), [&](const SfcoCertKey& item) { return item.key.n == n; });
    };
    auto find_private_pair = [&](const Block& n) -> std::optional<RsaKey> {
        for (const auto& seg : segments) {
            if (seg.size() < 2 * kBlock) continue;
            auto it = seg.begin();
            while (true) {
                it = std::search(it, seg.end(), n.begin(), n.end());
                if (it == seg.end()) break;
                const std::size_t pos = static_cast<std::size_t>(it - seg.begin());
                if (pos + 2 * kBlock <= seg.size()) {
                    RsaKey candidate;
                    candidate.n = n;
                    std::copy_n(seg.begin() + static_cast<std::ptrdiff_t>(pos + kBlock), kBlock, candidate.d.begin());
                    if (rsa_pair_consistent(candidate)) return candidate;
                }
                ++it;
            }
        }
        return std::nullopt;
    };
    for (const auto& seg : segments) {
        for (std::size_t i = 0; i + 3 + kBlock <= seg.size(); ++i) {
            if (seg[i] != 0x02) continue;
            std::size_t mod_off = 0;
            if (seg[i + 1] == 0x41 && seg[i + 2] == 0x00) mod_off = i + 3;
            else if (seg[i + 1] == 0x40 && i + 2 + kBlock <= seg.size() && (seg[i + 2] & 0x80) == 0) mod_off = i + 2;
            else continue;
            if (mod_off + kBlock > seg.size()) continue;
            const auto be = seg.subspan(mod_off, kBlock);
            if ((be[kBlock - 1] & 1) == 0) continue;
            const Block n = block_from_be(be);
            if (already_have(n)) continue;
            const auto pair = find_private_pair(n);
            if (!pair) continue;
            SfcoCertKey entry;
            entry.key = *pair;
            for (std::size_t back = 4; back <= 1536 && back <= i; ++back) {
                const std::size_t s = i - back;
                if (s + 8 <= seg.size() && seg[s] == 0x30 && seg[s + 1] == 0x82 &&
                    seg[s + 4] == 0x30 && seg[s + 5] == 0x82) {
                    const std::size_t total = 4 + ((static_cast<std::size_t>(seg[s + 2]) << 8) | seg[s + 3]);
                    if (total <= 2048 && s + total <= seg.size() && s + total >= mod_off + kBlock) {
                        entry.cert.assign(seg.begin() + static_cast<std::ptrdiff_t>(s),
                                          seg.begin() + static_cast<std::ptrdiff_t>(s + total));
                        const std::string_view view(reinterpret_cast<const char*>(entry.cert.data()), entry.cert.size());
                        if (view.find("21064") != std::string_view::npos) entry.app_id = 21064;
                        else if (view.find("21074") != std::string_view::npos) entry.app_id = 21074;
                        else if (view.find("21514") != std::string_view::npos) entry.app_id = 21514;
                        else if (view.find("21513") != std::string_view::npos) entry.app_id = 21513;
                        else if (view.find("21060") != std::string_view::npos) entry.app_id = 21060;
                        break;
                    }
                }
            }
            found.push_back(std::move(entry));
        }
    }
    return found;
}

SfcoCertKey parse_sfco_cert_key(std::string_view text) {
    std::string clean;
    clean.reserve(text.size());
    std::size_t line_pos = 0;
    while (line_pos < text.size()) {
        const std::size_t nl = text.find('\n', line_pos);
        const std::string_view line =
            text.substr(line_pos, nl == std::string_view::npos ? std::string_view::npos : nl - line_pos);
        std::size_t sp = 0;
        while (sp < line.size() && (line[sp] == ' ' || line[sp] == '\t' || line[sp] == '\r')) ++sp;
        if (sp >= line.size() || line[sp] != '#') {
            clean.append(line);
        }
        clean.push_back('\n');
        if (nl == std::string_view::npos) break;
        line_pos = nl + 1;
    }

    SfcoCertKey out;
    out.key = parse_rsa_key(clean);
    if (!rsa_pair_consistent(out.key)) {
        throw std::runtime_error("d does not invert e = 17 for this n");
    }

    auto find_field = [](std::string_view s, std::string_view key_name) -> std::optional<std::string_view> {
        std::size_t pos = 0;
        while (pos < s.size()) {
            const std::size_t idx = s.find(key_name, pos);
            if (idx == std::string_view::npos) return std::nullopt;
            pos = idx + key_name.size();
            if (idx > 0) {
                const unsigned char prev = static_cast<unsigned char>(s[idx - 1]);
                if (std::isalnum(prev) || prev == '_') continue;
            }
            std::size_t cur = pos;
            if (cur < s.size() && s[cur] == '"') ++cur;
            while (cur < s.size() && (s[cur] == ' ' || s[cur] == '\t')) ++cur;
            if (cur >= s.size() || (s[cur] != '=' && s[cur] != ':')) continue;
            ++cur;
            while (cur < s.size() && (s[cur] == ' ' || s[cur] == '\t')) ++cur;
            const bool quoted = (cur < s.size() && s[cur] == '"');
            if (quoted) ++cur;
            const std::size_t val_start = cur;
            while (cur < s.size()) {
                const char ch = s[cur];
                if (quoted ? (ch == '"' || ch == '\r' || ch == '\n')
                           : (ch == '"' || ch == ',' || ch == '}' || ch == ' ' || ch == '\t' || ch == '\r' ||
                              ch == '\n')) {
                    break;
                }
                ++cur;
            }
            return s.substr(val_start, cur - val_start);
        }
        return std::nullopt;
    };

    if (const auto cert_tok = find_field(clean, "cert")) {
        std::string_view hex = *cert_tok;
        if (hex.size() >= 2 && hex[0] == '0' && (hex[1] == 'x' || hex[1] == 'X')) hex.remove_prefix(2);
        if (hex.empty() || (hex.size() % 2) != 0 || hex.size() > 8192) {
            throw std::runtime_error("cert= must be non-empty even-length hex");
        }
        out.cert.reserve(hex.size() / 2);
        auto nib = [](char ch) -> int {
            const unsigned char u = static_cast<unsigned char>(ch);
            if (u >= '0' && u <= '9') return u - '0';
            if (u >= 'a' && u <= 'f') return u - 'a' + 10;
            if (u >= 'A' && u <= 'F') return u - 'A' + 10;
            return -1;
        };
        for (std::size_t i = 0; i < hex.size(); i += 2) {
            const int hi = nib(hex[i]), lo = nib(hex[i + 1]);
            if (hi < 0 || lo < 0) throw std::runtime_error("bad hex digit in cert=");
            out.cert.push_back(static_cast<std::uint8_t>((hi << 4) | lo));
        }
        if (out.cert.size() < 8 || out.cert[0] != 0x30 || out.cert[1] != 0x82 ||
            4u + ((static_cast<std::size_t>(out.cert[2]) << 8) | out.cert[3]) != out.cert.size() ||
            out.cert[4] != 0x30 || out.cert[5] != 0x82) {
            throw std::runtime_error(
                "cert= must be a complete DER X.509 Certificate (30 82 .. .. 30 82 ..), not a truncated TBSCertificate");
        }
        const auto cert_mod = extract_der_rsa512_modulus(out.cert);
        if (!cert_mod) throw std::runtime_error("cert= does not contain a 512-bit RSA public key");
        if (*cert_mod != out.key.n) throw std::runtime_error("cert= modulus does not match n=");
    }

    if (const auto app_tok = find_field(clean, "app_id")) {
        std::int32_t parsed_app = 0;
        const auto [end, ec] = std::from_chars(app_tok->data(), app_tok->data() + app_tok->size(), parsed_app);
        if (ec != std::errc{} || end != app_tok->data() + app_tok->size() || parsed_app < 0) {
            throw std::runtime_error("bad app_id=");
        }
        out.app_id = parsed_app;
    } else if (!out.cert.empty()) {
        const std::string_view view(reinterpret_cast<const char*>(out.cert.data()), out.cert.size());
        if (view.find("21064") != std::string_view::npos) out.app_id = 21064;
        else if (view.find("21074") != std::string_view::npos) out.app_id = 21074;
        else if (view.find("21514") != std::string_view::npos) out.app_id = 21514;
        else if (view.find("21513") != std::string_view::npos) out.app_id = 21513;
        else if (view.find("21060") != std::string_view::npos) out.app_id = 21060;
    }
    return out;
}

}  // namespace omega::online::rtcrypto
