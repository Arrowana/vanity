const WORKGROUP_SIZE: u32 = 256u;

struct Params {
    w0_fixed: array<u32, 16>,
    w1_expanded: array<u32, 64>,
    state_after_round_7: array<u32, 8>,
    start_nonce_lo: u32,
    start_nonce_hi: u32,
    iterations_per_thread: u32,
    prefix_len: u32,
    max_matches: u32,
    prefix_chars: array<u32, 2>,
    _padding: u32,
};

struct Match {
    seed: array<u32, 4>,
    digest: array<u32, 8>,
};

struct Output {
    checksum_0: atomic<u32>,
    checksum_1: atomic<u32>,
    checksum_2: atomic<u32>,
    checksum_3: atomic<u32>,
    checksum_4: atomic<u32>,
    checksum_5: atomic<u32>,
    checksum_6: atomic<u32>,
    checksum_7: atomic<u32>,
    attempts: atomic<u32>,
    match_count: atomic<u32>,
    matches: array<Match>,
};

@group(0) @binding(0)
var<storage, read> params: Params;

@group(0) @binding(1)
var<storage, read_write> output: Output;

fn rotr(x: u32, n: u32) -> u32 {
    return (x >> n) | (x << (32u - n));
}

fn ch(x: u32, y: u32, z: u32) -> u32 {
    return (x & y) ^ ((~x) & z);
}

fn maj(x: u32, y: u32, z: u32) -> u32 {
    return (x & y) ^ (x & z) ^ (y & z);
}

fn ep0(x: u32) -> u32 {
    return rotr(x, 2u) ^ rotr(x, 13u) ^ rotr(x, 22u);
}

fn ep1(x: u32) -> u32 {
    return rotr(x, 6u) ^ rotr(x, 11u) ^ rotr(x, 25u);
}

fn sig0(x: u32) -> u32 {
    return rotr(x, 7u) ^ rotr(x, 18u) ^ (x >> 3u);
}

fn sig1(x: u32) -> u32 {
    return rotr(x, 17u) ^ rotr(x, 19u) ^ (x >> 10u);
}

fn k(i: u32) -> u32 {
    let table = array<u32, 64>(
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
    );
    return table[i];
}

fn enc_table(i: u32, j: u32) -> u32 {
    let table = array<array<u32, 8>, 8>(
        array<u32, 8>(513735u, 77223048u, 437087610u, 300156666u, 605448490u, 214625350u, 141436834u, 379377856u),
        array<u32, 8>(0u, 78508u, 646269101u, 118408823u, 91512303u, 209184527u, 413102373u, 153715680u),
        array<u32, 8>(0u, 0u, 11997u, 486083817u, 3737691u, 294005210u, 247894721u, 289024608u),
        array<u32, 8>(0u, 0u, 0u, 1833u, 324463681u, 385795061u, 551597588u, 21339008u),
        array<u32, 8>(0u, 0u, 0u, 0u, 280u, 127692781u, 389432875u, 357132832u),
        array<u32, 8>(0u, 0u, 0u, 0u, 0u, 42u, 537767569u, 410450016u),
        array<u32, 8>(0u, 0u, 0u, 0u, 0u, 0u, 6u, 356826688u),
        array<u32, 8>(0u, 0u, 0u, 0u, 0u, 0u, 0u, 1u),
    );
    return table[i][j];
}

fn sha256_transform(state_in: array<u32, 8>, block16: array<u32, 16>) -> array<u32, 8> {
    var w: array<u32, 64>;
    for (var i = 0u; i < 16u; i = i + 1u) {
        w[i] = block16[i];
    }
    for (var i = 16u; i < 64u; i = i + 1u) {
        w[i] = sig1(w[i - 2u]) + w[i - 7u] + sig0(w[i - 15u]) + w[i - 16u];
    }

    var a = state_in[0];
    var b = state_in[1];
    var c = state_in[2];
    var d = state_in[3];
    var e = state_in[4];
    var f = state_in[5];
    var g = state_in[6];
    var h = state_in[7];

    for (var i = 0u; i < 64u; i = i + 1u) {
        let t1 = h + ep1(e) + ch(e, f, g) + k(i) + w[i];
        let t2 = ep0(a) + maj(a, b, c);
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }

    return array<u32, 8>(
        state_in[0] + a,
        state_in[1] + b,
        state_in[2] + c,
        state_in[3] + d,
        state_in[4] + e,
        state_in[5] + f,
        state_in[6] + g,
        state_in[7] + h,
    );
}

fn sha256_transform_expanded(state_in: array<u32, 8>) -> array<u32, 8> {
    var a = state_in[0];
    var b = state_in[1];
    var c = state_in[2];
    var d = state_in[3];
    var e = state_in[4];
    var f = state_in[5];
    var g = state_in[6];
    var h = state_in[7];

    for (var i = 0u; i < 64u; i = i + 1u) {
        let t1 = h + ep1(e) + ch(e, f, g) + k(i) + params.w1_expanded[i];
        let t2 = ep0(a) + maj(a, b, c);
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }

    return array<u32, 8>(
        state_in[0] + a,
        state_in[1] + b,
        state_in[2] + c,
        state_in[3] + d,
        state_in[4] + e,
        state_in[5] + f,
        state_in[6] + g,
        state_in[7] + h,
    );
}

fn sha256_block0_skip8(seed_words: array<u32, 4>) -> array<u32, 8> {
    var w: array<u32, 64>;
    for (var i = 0u; i < 16u; i = i + 1u) {
        w[i] = params.w0_fixed[i];
    }
    w[8] = seed_words[0];
    w[9] = seed_words[1];
    w[10] = seed_words[2];
    w[11] = seed_words[3];
    for (var i = 16u; i < 64u; i = i + 1u) {
        w[i] = sig1(w[i - 2u]) + w[i - 7u] + sig0(w[i - 15u]) + w[i - 16u];
    }

    var a = params.state_after_round_7[0];
    var b = params.state_after_round_7[1];
    var c = params.state_after_round_7[2];
    var d = params.state_after_round_7[3];
    var e = params.state_after_round_7[4];
    var f = params.state_after_round_7[5];
    var g = params.state_after_round_7[6];
    var h = params.state_after_round_7[7];

    for (var i = 8u; i < 64u; i = i + 1u) {
        let t1 = h + ep1(e) + ch(e, f, g) + k(i) + w[i];
        let t2 = ep0(a) + maj(a, b, c);
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }

    return array<u32, 8>(
        0x6a09e667u + a,
        0xbb67ae85u + b,
        0x3c6ef372u + c,
        0xa54ff53au + d,
        0x510e527fu + e,
        0x9b05688cu + f,
        0x1f83d9abu + g,
        0x5be0cd19u + h,
    );
}

fn hex_char(nibble: u32) -> u32 {
    if (nibble < 10u) {
        return 48u + nibble;
    }
    return 97u + (nibble - 10u);
}

fn u64_nibble(value: vec2<u32>, char_pos: u32) -> u32 {
    let bit = (15u - char_pos) * 4u;
    if (bit < 32u) {
        return (value.x >> bit) & 0xfu;
    }
    return (value.y >> (bit - 32u)) & 0xfu;
}

fn seed_word(nonce: vec2<u32>, word: u32) -> u32 {
    var out = 0u;
    for (var byte = 0u; byte < 4u; byte = byte + 1u) {
        let glyph = hex_char(u64_nibble(nonce, word * 4u + byte));
        out = out | (glyph << (24u - byte * 8u));
    }
    return out;
}

fn create_seed_words(nonce: vec2<u32>) -> array<u32, 4> {
    return array<u32, 4>(
        seed_word(nonce, 0u),
        seed_word(nonce, 1u),
        seed_word(nonce, 2u),
        seed_word(nonce, 3u),
    );
}

fn create_with_seed_sha256(seed_words: array<u32, 4>) -> array<u32, 8> {
    let mid = sha256_block0_skip8(seed_words);
    return sha256_transform_expanded(mid);
}

fn prefix_char(idx: u32) -> u32 {
    let word = params.prefix_chars[idx / 4u];
    let shift = (idx % 4u) * 8u;
    return (word >> shift) & 0xffu;
}

fn base58_char(idx: u32) -> u32 {
    if (idx < 9u) {
        return 49u + idx;
    }
    if (idx < 17u) {
        return 65u + (idx - 9u);
    }
    if (idx < 22u) {
        return 74u + (idx - 17u);
    }
    if (idx < 33u) {
        return 80u + (idx - 22u);
    }
    if (idx < 43u) {
        return 97u + (idx - 33u);
    }
    if (idx == 43u) {
        return 107u;
    }
    return 109u + (idx - 44u);
}

fn u64_add(a: vec2<u32>, b: vec2<u32>) -> vec2<u32> {
    let lo = a.x + b.x;
    let carry = select(0u, 1u, lo < a.x);
    return vec2<u32>(lo, a.y + b.y + carry);
}

fn u64_mul_u32(a: u32, b: u32) -> vec2<u32> {
    let a0 = a & 0xffffu;
    let a1 = a >> 16u;
    let b0 = b & 0xffffu;
    let b1 = b >> 16u;
    let p0 = a0 * b0;
    let p1 = a0 * b1;
    let p2 = a1 * b0;
    let p3 = a1 * b1;
    let mid = (p0 >> 16u) + (p1 & 0xffffu) + (p2 & 0xffffu);
    let lo = (p0 & 0xffffu) | ((mid & 0xffffu) << 16u);
    let hi = p3 + (p1 >> 16u) + (p2 >> 16u) + (mid >> 16u);
    return vec2<u32>(lo, hi);
}

fn u64_bit(value: vec2<u32>, bit: u32) -> u32 {
    if (bit < 32u) {
        return (value.x >> bit) & 1u;
    }
    return (value.y >> (bit - 32u)) & 1u;
}

fn u64_set_bit(value: vec2<u32>, bit: u32) -> vec2<u32> {
    if (bit < 32u) {
        return vec2<u32>(value.x | (1u << bit), value.y);
    }
    return vec2<u32>(value.x, value.y | (1u << (bit - 32u)));
}

fn u64_divmod_u32(value: vec2<u32>, divisor: u32) -> array<vec2<u32>, 2> {
    var quotient = vec2<u32>(0u, 0u);
    var remainder = 0u;
    for (var pos = 64u; pos > 0u; pos = pos - 1u) {
        let bit = pos - 1u;
        remainder = remainder * 2u + u64_bit(value, bit);
        if (remainder >= divisor) {
            remainder = remainder - divisor;
            quotient = u64_set_bit(quotient, bit);
        }
    }
    return array<vec2<u32>, 2>(quotient, vec2<u32>(remainder, 0u));
}

fn leading_zero_bytes_word(word: u32) -> u32 {
    if (word == 0u) {
        return 4u;
    }
    if ((word & 0xff000000u) != 0u) {
        return 0u;
    }
    if ((word & 0x00ff0000u) != 0u) {
        return 1u;
    }
    if ((word & 0x0000ff00u) != 0u) {
        return 2u;
    }
    return 3u;
}

fn raw_base58_digit(intermediate: array<vec2<u32>, 9>, raw_idx: u32) -> u32 {
    let limb = raw_idx / 5u;
    let pos = raw_idx % 5u;
    let v = intermediate[limb].x;
    if (pos == 0u) {
        return v / 11316496u;
    }
    if (pos == 1u) {
        return (v / 195112u) % 58u;
    }
    if (pos == 2u) {
        return (v / 3364u) % 58u;
    }
    if (pos == 3u) {
        return (v / 58u) % 58u;
    }
    return v % 58u;
}

fn base58_prefix_matches(digest: array<u32, 8>) -> bool {
    var in_leading_zeroes = 0u;
    for (var i = 0u; i < 8u; i = i + 1u) {
        let lz = leading_zero_bytes_word(digest[i]);
        in_leading_zeroes = in_leading_zeroes + lz;
        if (lz != 4u) {
            break;
        }
    }

    var intermediate: array<vec2<u32>, 9>;
    for (var i = 0u; i < 9u; i = i + 1u) {
        intermediate[i] = vec2<u32>(0u, 0u);
    }
    for (var i = 0u; i < 8u; i = i + 1u) {
        for (var j = 0u; j < 8u; j = j + 1u) {
            intermediate[j + 1u] = u64_add(
                intermediate[j + 1u],
                u64_mul_u32(digest[i], enc_table(i, j)),
            );
        }
    }

    for (var pos = 8u; pos > 0u; pos = pos - 1u) {
        let divmod = u64_divmod_u32(intermediate[pos], 656356768u);
        intermediate[pos - 1u] = u64_add(intermediate[pos - 1u], divmod[0]);
        intermediate[pos] = divmod[1];
    }

    var raw_leading_zeroes = 0u;
    loop {
        if (raw_leading_zeroes >= 45u) {
            break;
        }
        if (raw_base58_digit(intermediate, raw_leading_zeroes) != 0u) {
            break;
        }
        raw_leading_zeroes = raw_leading_zeroes + 1u;
    }

    let skip = raw_leading_zeroes - in_leading_zeroes;
    for (var i = 0u; i < params.prefix_len; i = i + 1u) {
        let raw = raw_base58_digit(intermediate, skip + i);
        if (base58_char(raw) != prefix_char(i)) {
            return false;
        }
    }

    return true;
}

@compute @workgroup_size(WORKGROUP_SIZE)
fn bench(@builtin(global_invocation_id) global_id: vec3<u32>) {
    var checksum = array<u32, 8>(0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u);
    let start_nonce = vec2<u32>(params.start_nonce_lo, params.start_nonce_hi);
    let base_nonce = u64_add(
        start_nonce,
        u64_mul_u32(global_id.x, params.iterations_per_thread),
    );

    for (var i = 0u; i < params.iterations_per_thread; i = i + 1u) {
        let seed_words = create_seed_words(u64_add(base_nonce, vec2<u32>(i, 0u)));
        let digest = create_with_seed_sha256(seed_words);
        checksum[0] = checksum[0] + digest[0];
        checksum[1] = checksum[1] + digest[1];
        checksum[2] = checksum[2] + digest[2];
        checksum[3] = checksum[3] + digest[3];
        checksum[4] = checksum[4] + digest[4];
        checksum[5] = checksum[5] + digest[5];
        checksum[6] = checksum[6] + digest[6];
        checksum[7] = checksum[7] + digest[7];

        if (base58_prefix_matches(digest)) {
            let slot = atomicAdd(&output.match_count, 1u);
            if (slot < params.max_matches) {
                output.matches[slot].seed = seed_words;
                output.matches[slot].digest = digest;
            }
        }
    }

    atomicAdd(&output.checksum_0, checksum[0]);
    atomicAdd(&output.checksum_1, checksum[1]);
    atomicAdd(&output.checksum_2, checksum[2]);
    atomicAdd(&output.checksum_3, checksum[3]);
    atomicAdd(&output.checksum_4, checksum[4]);
    atomicAdd(&output.checksum_5, checksum[5]);
    atomicAdd(&output.checksum_6, checksum[6]);
    atomicAdd(&output.checksum_7, checksum[7]);
    atomicAdd(&output.attempts, params.iterations_per_thread);
}
