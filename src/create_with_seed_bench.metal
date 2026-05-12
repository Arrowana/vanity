#include <metal_stdlib>
using namespace metal;

struct Params {
    uint w0_fixed[16];
    uint w1_expanded[64];
    uint state_after_round_7[8];
    uint start_nonce_lo;
    uint start_nonce_hi;
    uint iterations_per_thread;
    uint prefix_len;
    uint max_matches;
    uint prefix_chars[2];
    uint _padding;
};

struct Match {
    uint seed[4];
    uint digest[8];
};

struct OutputHeader {
    atomic_uint checksum_0;
    atomic_uint checksum_1;
    atomic_uint checksum_2;
    atomic_uint checksum_3;
    atomic_uint checksum_4;
    atomic_uint checksum_5;
    atomic_uint checksum_6;
    atomic_uint checksum_7;
    atomic_uint attempts;
    atomic_uint match_count;
};

constant uint SHA256_K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

constant uint ENC_TABLE[8][8] = {
    {513735u, 77223048u, 437087610u, 300156666u, 605448490u, 214625350u, 141436834u, 379377856u},
    {0u, 78508u, 646269101u, 118408823u, 91512303u, 209184527u, 413102373u, 153715680u},
    {0u, 0u, 11997u, 486083817u, 3737691u, 294005210u, 247894721u, 289024608u},
    {0u, 0u, 0u, 1833u, 324463681u, 385795061u, 551597588u, 21339008u},
    {0u, 0u, 0u, 0u, 280u, 127692781u, 389432875u, 357132832u},
    {0u, 0u, 0u, 0u, 0u, 42u, 537767569u, 410450016u},
    {0u, 0u, 0u, 0u, 0u, 0u, 6u, 356826688u},
    {0u, 0u, 0u, 0u, 0u, 0u, 0u, 1u},
};

inline uint rotr(uint x, uint n) { return (x >> n) | (x << (32u - n)); }
inline uint ch(uint x, uint y, uint z) { return (x & y) ^ ((~x) & z); }
inline uint maj(uint x, uint y, uint z) { return (x & y) ^ (x & z) ^ (y & z); }
inline uint ep0(uint x) { return rotr(x, 2u) ^ rotr(x, 13u) ^ rotr(x, 22u); }
inline uint ep1(uint x) { return rotr(x, 6u) ^ rotr(x, 11u) ^ rotr(x, 25u); }
inline uint sig0(uint x) { return rotr(x, 7u) ^ rotr(x, 18u) ^ (x >> 3u); }
inline uint sig1(uint x) { return rotr(x, 17u) ^ rotr(x, 19u) ^ (x >> 10u); }

#define SHA_R(K, M) do { \
    uint t1 = h + ep1(e) + ch(e, f, g) + (K) + (M); \
    uint t2 = ep0(a) + maj(a, b, c); \
    h = g; g = f; f = e; \
    e = d + t1; \
    d = c; c = b; b = a; \
    a = t1 + t2; \
} while (false)

#define SHA_R_IDX(I, W) SHA_R(SHA256_K[(I)], (W)[(I)])

#define SHA_ROUNDS_0_63(W) \
    SHA_R_IDX( 0, W); SHA_R_IDX( 1, W); SHA_R_IDX( 2, W); SHA_R_IDX( 3, W); \
    SHA_R_IDX( 4, W); SHA_R_IDX( 5, W); SHA_R_IDX( 6, W); SHA_R_IDX( 7, W); \
    SHA_R_IDX( 8, W); SHA_R_IDX( 9, W); SHA_R_IDX(10, W); SHA_R_IDX(11, W); \
    SHA_R_IDX(12, W); SHA_R_IDX(13, W); SHA_R_IDX(14, W); SHA_R_IDX(15, W); \
    SHA_R_IDX(16, W); SHA_R_IDX(17, W); SHA_R_IDX(18, W); SHA_R_IDX(19, W); \
    SHA_R_IDX(20, W); SHA_R_IDX(21, W); SHA_R_IDX(22, W); SHA_R_IDX(23, W); \
    SHA_R_IDX(24, W); SHA_R_IDX(25, W); SHA_R_IDX(26, W); SHA_R_IDX(27, W); \
    SHA_R_IDX(28, W); SHA_R_IDX(29, W); SHA_R_IDX(30, W); SHA_R_IDX(31, W); \
    SHA_R_IDX(32, W); SHA_R_IDX(33, W); SHA_R_IDX(34, W); SHA_R_IDX(35, W); \
    SHA_R_IDX(36, W); SHA_R_IDX(37, W); SHA_R_IDX(38, W); SHA_R_IDX(39, W); \
    SHA_R_IDX(40, W); SHA_R_IDX(41, W); SHA_R_IDX(42, W); SHA_R_IDX(43, W); \
    SHA_R_IDX(44, W); SHA_R_IDX(45, W); SHA_R_IDX(46, W); SHA_R_IDX(47, W); \
    SHA_R_IDX(48, W); SHA_R_IDX(49, W); SHA_R_IDX(50, W); SHA_R_IDX(51, W); \
    SHA_R_IDX(52, W); SHA_R_IDX(53, W); SHA_R_IDX(54, W); SHA_R_IDX(55, W); \
    SHA_R_IDX(56, W); SHA_R_IDX(57, W); SHA_R_IDX(58, W); SHA_R_IDX(59, W); \
    SHA_R_IDX(60, W); SHA_R_IDX(61, W); SHA_R_IDX(62, W); SHA_R_IDX(63, W)

#define SHA_ROUNDS_8_63(W) \
    SHA_R_IDX( 8, W); SHA_R_IDX( 9, W); SHA_R_IDX(10, W); SHA_R_IDX(11, W); \
    SHA_R_IDX(12, W); SHA_R_IDX(13, W); SHA_R_IDX(14, W); SHA_R_IDX(15, W); \
    SHA_R_IDX(16, W); SHA_R_IDX(17, W); SHA_R_IDX(18, W); SHA_R_IDX(19, W); \
    SHA_R_IDX(20, W); SHA_R_IDX(21, W); SHA_R_IDX(22, W); SHA_R_IDX(23, W); \
    SHA_R_IDX(24, W); SHA_R_IDX(25, W); SHA_R_IDX(26, W); SHA_R_IDX(27, W); \
    SHA_R_IDX(28, W); SHA_R_IDX(29, W); SHA_R_IDX(30, W); SHA_R_IDX(31, W); \
    SHA_R_IDX(32, W); SHA_R_IDX(33, W); SHA_R_IDX(34, W); SHA_R_IDX(35, W); \
    SHA_R_IDX(36, W); SHA_R_IDX(37, W); SHA_R_IDX(38, W); SHA_R_IDX(39, W); \
    SHA_R_IDX(40, W); SHA_R_IDX(41, W); SHA_R_IDX(42, W); SHA_R_IDX(43, W); \
    SHA_R_IDX(44, W); SHA_R_IDX(45, W); SHA_R_IDX(46, W); SHA_R_IDX(47, W); \
    SHA_R_IDX(48, W); SHA_R_IDX(49, W); SHA_R_IDX(50, W); SHA_R_IDX(51, W); \
    SHA_R_IDX(52, W); SHA_R_IDX(53, W); SHA_R_IDX(54, W); SHA_R_IDX(55, W); \
    SHA_R_IDX(56, W); SHA_R_IDX(57, W); SHA_R_IDX(58, W); SHA_R_IDX(59, W); \
    SHA_R_IDX(60, W); SHA_R_IDX(61, W); SHA_R_IDX(62, W); SHA_R_IDX(63, W)

inline uint hex_char(uint nibble) {
    if (nibble < 10u) return 48u + nibble;
    return 97u + (nibble - 10u);
}

inline uint seed_word(ulong nonce, uint word) {
    uint out = 0u;
    for (uint byte = 0u; byte < 4u; byte++) {
        uint char_pos = word * 4u + byte;
        uint shift = (15u - char_pos) * 4u;
        uint nibble = uint((nonce >> shift) & 0xful);
        out |= hex_char(nibble) << (24u - byte * 8u);
    }
    return out;
}

inline void create_seed_words(ulong nonce, thread uint seed_words[4]) {
    seed_words[0] = seed_word(nonce, 0u);
    seed_words[1] = seed_word(nonce, 1u);
    seed_words[2] = seed_word(nonce, 2u);
    seed_words[3] = seed_word(nonce, 3u);
}

inline void create_with_seed_sha256(const device Params& params, thread uint seed_words[4], thread uint digest[8]) {
    thread uint w[64];
    for (uint i = 0u; i < 16u; i++) w[i] = params.w0_fixed[i];
    w[8] = seed_words[0];
    w[9] = seed_words[1];
    w[10] = seed_words[2];
    w[11] = seed_words[3];
    for (uint i = 16u; i < 64u; i++) {
        w[i] = sig1(w[i - 2u]) + w[i - 7u] + sig0(w[i - 15u]) + w[i - 16u];
    }

    uint a = params.state_after_round_7[0];
    uint b = params.state_after_round_7[1];
    uint c = params.state_after_round_7[2];
    uint d = params.state_after_round_7[3];
    uint e = params.state_after_round_7[4];
    uint f = params.state_after_round_7[5];
    uint g = params.state_after_round_7[6];
    uint h = params.state_after_round_7[7];

    SHA_ROUNDS_8_63(w);

    digest[0] = 0x6a09e667u + a;
    digest[1] = 0xbb67ae85u + b;
    digest[2] = 0x3c6ef372u + c;
    digest[3] = 0xa54ff53au + d;
    digest[4] = 0x510e527fu + e;
    digest[5] = 0x9b05688cu + f;
    digest[6] = 0x1f83d9abu + g;
    digest[7] = 0x5be0cd19u + h;

    a = digest[0];
    b = digest[1];
    c = digest[2];
    d = digest[3];
    e = digest[4];
    f = digest[5];
    g = digest[6];
    h = digest[7];

    SHA_ROUNDS_0_63(params.w1_expanded);

    digest[0] += a;
    digest[1] += b;
    digest[2] += c;
    digest[3] += d;
    digest[4] += e;
    digest[5] += f;
    digest[6] += g;
    digest[7] += h;
}

inline uint prefix_char(const device Params& params, uint idx) {
    uint word = params.prefix_chars[idx / 4u];
    uint shift = (idx % 4u) * 8u;
    return (word >> shift) & 0xffu;
}

inline uint base58_char(uint idx) {
    if (idx < 9u) return 49u + idx;
    if (idx < 17u) return 65u + (idx - 9u);
    if (idx < 22u) return 74u + (idx - 17u);
    if (idx < 33u) return 80u + (idx - 22u);
    if (idx < 43u) return 97u + (idx - 33u);
    if (idx == 43u) return 107u;
    return 109u + (idx - 44u);
}

inline uint leading_zero_bytes_word(uint word) {
    if (word == 0u) return 4u;
    if ((word & 0xff000000u) != 0u) return 0u;
    if ((word & 0x00ff0000u) != 0u) return 1u;
    if ((word & 0x0000ff00u) != 0u) return 2u;
    return 3u;
}

inline uint raw_base58_digit(thread ulong intermediate[9], uint raw_idx) {
    uint limb = raw_idx / 5u;
    uint pos = raw_idx % 5u;
    uint v = uint(intermediate[limb]);
    if (pos == 0u) return v / 11316496u;
    if (pos == 1u) return (v / 195112u) % 58u;
    if (pos == 2u) return (v / 3364u) % 58u;
    if (pos == 3u) return (v / 58u) % 58u;
    return v % 58u;
}

inline void emit_base58_limb(uint v, thread uint raw[10], uint offset) {
    raw[offset + 0u] = v / 11316496u;
    raw[offset + 1u] = (v / 195112u) % 58u;
    raw[offset + 2u] = (v / 3364u) % 58u;
    raw[offset + 3u] = (v / 58u) % 58u;
    raw[offset + 4u] = v % 58u;
}

inline uint raw_base58_digit_cached(thread ulong intermediate[9], thread uint raw[10], uint raw_idx) {
    if (raw_idx < 10u) return raw[raw_idx];
    return raw_base58_digit(intermediate, raw_idx);
}

inline bool base58_prefix_matches(const device Params& params, thread uint digest[8]) {
    uint in_leading_zeroes = 0u;
    for (uint i = 0u; i < 8u; i++) {
        uint lz = leading_zero_bytes_word(digest[i]);
        in_leading_zeroes += lz;
        if (lz != 4u) break;
    }

    thread ulong intermediate[9];
    for (uint i = 0u; i < 9u; i++) intermediate[i] = 0ul;
    for (uint i = 0u; i < 8u; i++) {
        for (uint j = 0u; j < 8u; j++) {
            intermediate[j + 1u] += ulong(digest[i]) * ulong(ENC_TABLE[i][j]);
        }
    }
    for (uint pos = 8u; pos > 0u; pos--) {
        intermediate[pos - 1u] += intermediate[pos] / 656356768ul;
        intermediate[pos] %= 656356768ul;
    }

    thread uint raw_base58_head[10];
    emit_base58_limb(uint(intermediate[0]), raw_base58_head, 0u);
    emit_base58_limb(uint(intermediate[1]), raw_base58_head, 5u);

    uint raw_leading_zeroes = 0u;
    while (raw_leading_zeroes < 45u) {
        if (raw_base58_digit_cached(intermediate, raw_base58_head, raw_leading_zeroes) != 0u) break;
        raw_leading_zeroes++;
    }

    uint skip = raw_leading_zeroes - in_leading_zeroes;
    for (uint i = 0u; i < params.prefix_len; i++) {
        uint raw = raw_base58_digit_cached(intermediate, raw_base58_head, skip + i);
        if (base58_char(raw) != prefix_char(params, i)) return false;
    }
    return true;
}

kernel void bench(
    const device Params& params [[buffer(0)]],
    device OutputHeader& output [[buffer(1)]],
    device Match* matches [[buffer(2)]],
    uint gid [[thread_position_in_grid]]
) {
    thread uint checksum[8] = {0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u};
    ulong start_nonce = (ulong(params.start_nonce_hi) << 32u) | ulong(params.start_nonce_lo);
    ulong base_nonce = start_nonce + ulong(gid) * ulong(params.iterations_per_thread);

    for (uint i = 0u; i < params.iterations_per_thread; i++) {
        thread uint seed_words[4];
        thread uint digest[8];
        create_seed_words(base_nonce + i, seed_words);
        create_with_seed_sha256(params, seed_words, digest);
        for (uint word = 0u; word < 8u; word++) checksum[word] += digest[word];

        if (base58_prefix_matches(params, digest)) {
            uint slot = atomic_fetch_add_explicit(&output.match_count, 1u, memory_order_relaxed);
            if (slot < params.max_matches) {
                for (uint word = 0u; word < 4u; word++) matches[slot].seed[word] = seed_words[word];
                for (uint word = 0u; word < 8u; word++) matches[slot].digest[word] = digest[word];
            }
        }
    }

    atomic_fetch_add_explicit(&output.checksum_0, checksum[0], memory_order_relaxed);
    atomic_fetch_add_explicit(&output.checksum_1, checksum[1], memory_order_relaxed);
    atomic_fetch_add_explicit(&output.checksum_2, checksum[2], memory_order_relaxed);
    atomic_fetch_add_explicit(&output.checksum_3, checksum[3], memory_order_relaxed);
    atomic_fetch_add_explicit(&output.checksum_4, checksum[4], memory_order_relaxed);
    atomic_fetch_add_explicit(&output.checksum_5, checksum[5], memory_order_relaxed);
    atomic_fetch_add_explicit(&output.checksum_6, checksum[6], memory_order_relaxed);
    atomic_fetch_add_explicit(&output.checksum_7, checksum[7], memory_order_relaxed);
    atomic_fetch_add_explicit(&output.attempts, params.iterations_per_thread, memory_order_relaxed);
}
