use js_sys::{Array, Math, Object, Promise, Reflect, Uint8Array};
use sha2::Digest;
use solana_pubkey::Pubkey;
use std::str::FromStr;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;
use wgpu::util::DeviceExt;

const DEFAULT_WORKGROUPS: u32 = 256;
const DEFAULT_ITERATIONS_PER_THREAD: u32 = 512;
const DEFAULT_DURATION_MS: u32 = 10_000;
const DEFAULT_PREFIX_LEN: usize = 4;
const MAX_PREFIX_LEN: usize = 8;
const MAX_MATCHES_PER_BATCH: u32 = 65_536;
const PARAM_WORDS: usize = 96;
const OUTPUT_HEADER_WORDS: usize = 10;
const MATCH_WORDS: usize = 12;
const CPU_POLL_INTERVAL: u32 = 4096;
const WORKGROUP_SIZE: u64 = 256;

#[wasm_bindgen]
pub async fn bench_create_with_seed_wgpu(
    base: Uint8Array,
    owner: Uint8Array,
    prefix: Option<String>,
    workgroups: Option<u32>,
    iterations_per_thread: Option<u32>,
    duration_ms: Option<u32>,
    start_nonce: Option<u32>,
) -> Result<JsValue, JsValue> {
    console_error_panic_hook::set_once();

    let base = read_pubkey("base", base)?;
    let owner = read_pubkey("owner", owner)?;
    let prefix = validated_prefix(prefix)?;
    let workgroups = workgroups.unwrap_or(DEFAULT_WORKGROUPS).max(1);
    let iterations_per_thread = iterations_per_thread
        .unwrap_or(DEFAULT_ITERATIONS_PER_THREAD)
        .max(1);
    let duration_ms = duration_ms.unwrap_or(DEFAULT_DURATION_MS).max(1);

    let result = run_benchmark(
        &base,
        &owner,
        &prefix,
        workgroups,
        iterations_per_thread,
        duration_ms,
        start_nonce.unwrap_or_else(random_u32),
    )
    .await?;
    result_to_js(result)
}

#[wasm_bindgen]
pub fn parse_pubkey_bytes(value: &str) -> Result<Uint8Array, JsValue> {
    let pubkey = Pubkey::from_str(value)
        .map_err(|err| JsValue::from_str(&format!("invalid pubkey: {err}")))?;
    Ok(Uint8Array::from(pubkey.to_bytes().as_slice()))
}

#[wasm_bindgen]
pub fn bench_create_with_seed_cpu_worker(
    base: Uint8Array,
    owner: Uint8Array,
    prefix: String,
    start_nonce: u32,
    worker_index: u32,
    worker_count: u32,
    duration_ms: u32,
) -> Result<JsValue, JsValue> {
    console_error_panic_hook::set_once();

    let base = read_pubkey("base", base)?;
    let owner = read_pubkey("owner", owner)?;
    let prefix = validated_prefix(Some(prefix))?;
    let worker_count = worker_count.max(1);
    let duration_ms = duration_ms.max(1);
    let result = run_cpu_worker_benchmark(
        &base,
        &owner,
        &prefix,
        start_nonce,
        worker_index,
        worker_count,
        duration_ms,
    )?;
    result_to_js(result)
}

struct BenchResult {
    attempts: u64,
    batches: u32,
    total_matches: u64,
    elapsed_ms: f64,
    attempts_per_second: f64,
    checksum_hex: String,
    adapter_name: String,
    prefix: String,
    initial_start_nonce: u32,
    matches: Vec<CapturedMatch>,
}

struct CapturedMatch {
    seed: String,
    pubkey: String,
    verified: bool,
}

async fn run_benchmark(
    base: &[u8; 32],
    owner: &[u8; 32],
    prefix: &str,
    workgroups: u32,
    iterations_per_thread: u32,
    duration_ms: u32,
    initial_start_nonce: u32,
) -> Result<BenchResult, JsValue> {
    let instance = wgpu::Instance::new(wgpu::InstanceDescriptor {
        backends: wgpu::Backends::BROWSER_WEBGPU,
        ..wgpu::InstanceDescriptor::new_without_display_handle()
    });
    let adapter = instance
        .request_adapter(&wgpu::RequestAdapterOptions {
            power_preference: wgpu::PowerPreference::HighPerformance,
            force_fallback_adapter: false,
            compatible_surface: None,
        })
        .await
        .map_err(|err| JsValue::from_str(&format!("request_adapter failed: {err}")))?;
    let adapter_name = adapter.get_info().name;
    let (device, queue) = adapter
        .request_device(&wgpu::DeviceDescriptor {
            label: Some("create_with_seed benchmark device"),
            required_features: wgpu::Features::empty(),
            required_limits: wgpu::Limits::default(),
            experimental_features: wgpu::ExperimentalFeatures::disabled(),
            memory_hints: wgpu::MemoryHints::Performance,
            trace: wgpu::Trace::Off,
        })
        .await
        .map_err(|err| JsValue::from_str(&format!("request_device failed: {err}")))?;

    let mut params = [0u32; PARAM_WORDS];
    let precomputed = precomputed_shader_params(base, owner);
    params[..16].copy_from_slice(&precomputed.w0_fixed);
    params[16..80].copy_from_slice(&precomputed.w1_expanded);
    params[80..88].copy_from_slice(&precomputed.state_after_round_7);
    params[88] = initial_start_nonce;
    params[89] = 0;
    params[90] = iterations_per_thread;
    params[91] = prefix.len() as u32;
    params[92] = MAX_MATCHES_PER_BATCH;
    params[93..95].copy_from_slice(&packed_prefix(prefix));

    let params_buffer = device.create_buffer_init(&wgpu::util::BufferInitDescriptor {
        label: Some("create_with_seed params"),
        contents: bytemuck::cast_slice(&params),
        usage: wgpu::BufferUsages::STORAGE | wgpu::BufferUsages::COPY_DST,
    });

    let output_words = OUTPUT_HEADER_WORDS + MAX_MATCHES_PER_BATCH as usize * MATCH_WORDS;
    let zero_output = vec![0u32; output_words];
    let output_buffer = device.create_buffer_init(&wgpu::util::BufferInitDescriptor {
        label: Some("create_with_seed output"),
        contents: bytemuck::cast_slice(&zero_output),
        usage: wgpu::BufferUsages::STORAGE
            | wgpu::BufferUsages::COPY_SRC
            | wgpu::BufferUsages::COPY_DST,
    });
    let readback_buffer = device.create_buffer(&wgpu::BufferDescriptor {
        label: Some("create_with_seed readback"),
        size: (output_words * size_of::<u32>()) as u64,
        usage: wgpu::BufferUsages::COPY_DST | wgpu::BufferUsages::MAP_READ,
        mapped_at_creation: false,
    });

    let shader = device.create_shader_module(wgpu::ShaderModuleDescriptor {
        label: Some("create_with_seed benchmark shader"),
        source: wgpu::ShaderSource::Wgsl(include_str!("create_with_seed_bench.wgsl").into()),
    });
    let bind_group_layout = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
        label: Some("create_with_seed bind group layout"),
        entries: &[
            wgpu::BindGroupLayoutEntry {
                binding: 0,
                visibility: wgpu::ShaderStages::COMPUTE,
                ty: wgpu::BindingType::Buffer {
                    ty: wgpu::BufferBindingType::Storage { read_only: true },
                    has_dynamic_offset: false,
                    min_binding_size: None,
                },
                count: None,
            },
            wgpu::BindGroupLayoutEntry {
                binding: 1,
                visibility: wgpu::ShaderStages::COMPUTE,
                ty: wgpu::BindingType::Buffer {
                    ty: wgpu::BufferBindingType::Storage { read_only: false },
                    has_dynamic_offset: false,
                    min_binding_size: None,
                },
                count: None,
            },
        ],
    });
    let pipeline_layout = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
        label: Some("create_with_seed pipeline layout"),
        bind_group_layouts: &[Some(&bind_group_layout)],
        immediate_size: 0,
    });
    let pipeline = device.create_compute_pipeline(&wgpu::ComputePipelineDescriptor {
        label: Some("create_with_seed benchmark pipeline"),
        layout: Some(&pipeline_layout),
        module: &shader,
        entry_point: Some("bench"),
        compilation_options: wgpu::PipelineCompilationOptions::default(),
        cache: None,
    });
    let bind_group = device.create_bind_group(&wgpu::BindGroupDescriptor {
        label: Some("create_with_seed bind group"),
        layout: &bind_group_layout,
        entries: &[
            wgpu::BindGroupEntry {
                binding: 0,
                resource: params_buffer.as_entire_binding(),
            },
            wgpu::BindGroupEntry {
                binding: 1,
                resource: output_buffer.as_entire_binding(),
            },
        ],
    });

    let start_ms = now_ms()?;
    let target_end_ms = start_ms + duration_ms as f64;
    let mut batches = 0u32;
    let mut attempts = 0u64;
    let mut total_matches = 0u64;
    let mut matches = Vec::new();
    let mut checksum = [0u32; 8];
    let mut start_nonce = initial_start_nonce as u64;
    let batch_attempts = workgroups as u64 * WORKGROUP_SIZE * iterations_per_thread as u64;

    loop {
        params[88] = start_nonce as u32;
        params[89] = (start_nonce >> 32) as u32;
        queue.write_buffer(&params_buffer, 0, bytemuck::cast_slice(&params));
        queue.write_buffer(&output_buffer, 0, bytemuck::cast_slice(&zero_output));

        let mut encoder = device.create_command_encoder(&wgpu::CommandEncoderDescriptor {
            label: Some("create_with_seed encoder"),
        });
        {
            let mut pass = encoder.begin_compute_pass(&wgpu::ComputePassDescriptor {
                label: Some("create_with_seed pass"),
                timestamp_writes: None,
            });
            pass.set_pipeline(&pipeline);
            pass.set_bind_group(0, &bind_group, &[]);
            pass.dispatch_workgroups(workgroups, 1, 1);
        }
        encoder.copy_buffer_to_buffer(
            &output_buffer,
            0,
            &readback_buffer,
            0,
            readback_buffer.size(),
        );
        queue.submit([encoder.finish()]);
        map_read(&readback_buffer).await?;

        let mapped = readback_buffer.get_mapped_range(..);
        let words: Vec<u32> = bytemuck::cast_slice(&mapped).to_vec();
        drop(mapped);
        readback_buffer.unmap();

        for idx in 0..checksum.len() {
            checksum[idx] = checksum[idx].wrapping_add(words[idx]);
        }
        attempts += batch_attempts;
        let batch_matches = words[9];
        total_matches += batch_matches as u64;
        let captured = batch_matches.min(MAX_MATCHES_PER_BATCH) as usize;
        for match_idx in 0..captured {
            let offset = OUTPUT_HEADER_WORDS + match_idx * MATCH_WORDS;
            matches.push(captured_match(
                base,
                owner,
                prefix,
                &words[offset..offset + MATCH_WORDS],
            )?);
        }
        batches += 1;
        start_nonce = start_nonce.wrapping_add(batch_attempts);

        if now_ms()? >= target_end_ms {
            break;
        }
    }

    let elapsed_ms = (now_ms()? - start_ms).max(0.001);
    let attempts_per_second = attempts as f64 * 1000.0 / elapsed_ms;
    let checksum_hex = checksum
        .iter()
        .map(|word| format!("{word:08x}"))
        .collect::<String>();

    Ok(BenchResult {
        attempts,
        batches,
        total_matches,
        elapsed_ms,
        attempts_per_second,
        checksum_hex,
        adapter_name,
        prefix: prefix.to_string(),
        initial_start_nonce,
        matches,
    })
}

fn run_cpu_worker_benchmark(
    base: &[u8; 32],
    owner: &[u8; 32],
    prefix: &str,
    start_nonce: u32,
    worker_index: u32,
    worker_count: u32,
    duration_ms: u32,
) -> Result<BenchResult, JsValue> {
    let precomputed = precomputed_shader_params(base, owner);
    let start_ms = js_sys::Date::now();
    let target_end_ms = start_ms + duration_ms as f64;
    let mut attempts = 0u64;
    let mut batches = 0u32;
    let mut total_matches = 0u64;
    let mut matches = Vec::new();
    let mut checksum = [0u32; 8];
    let mut nonce = start_nonce as u64 + worker_index as u64;

    loop {
        for _ in 0..CPU_POLL_INTERVAL {
            let seed_words = create_seed_words(nonce);
            let digest_words = create_with_seed_digest_words(&precomputed, seed_words);
            for idx in 0..checksum.len() {
                checksum[idx] = checksum[idx].wrapping_add(digest_words[idx]);
            }
            attempts += 1;

            let pubkey = fd_bs58::encode_32(digest_words_to_bytes(digest_words));
            if pubkey.starts_with(prefix) {
                total_matches += 1;
                if matches.len() < MAX_MATCHES_PER_BATCH as usize {
                    matches.push(cpu_captured_match(seed_words, pubkey));
                }
            }

            nonce = nonce.wrapping_add(worker_count as u64);
        }

        batches += 1;
        if js_sys::Date::now() >= target_end_ms {
            break;
        }
    }

    let elapsed_ms = (js_sys::Date::now() - start_ms).max(0.001);
    let attempts_per_second = attempts as f64 * 1000.0 / elapsed_ms;
    let checksum_hex = checksum
        .iter()
        .map(|word| format!("{word:08x}"))
        .collect::<String>();

    Ok(BenchResult {
        attempts,
        batches,
        total_matches,
        elapsed_ms,
        attempts_per_second,
        checksum_hex,
        adapter_name: "WASM worker".to_string(),
        prefix: prefix.to_string(),
        initial_start_nonce: start_nonce,
        matches,
    })
}

fn validated_prefix(prefix: Option<String>) -> Result<String, JsValue> {
    let prefix = prefix
        .filter(|prefix| !prefix.is_empty())
        .unwrap_or_else(|| random_prefix(DEFAULT_PREFIX_LEN));
    if prefix.len() > MAX_PREFIX_LEN {
        return Err(JsValue::from_str(
            "prefix must be 8 base58 characters or fewer",
        ));
    }
    if prefix.is_empty() {
        return Err(JsValue::from_str("prefix must not be empty"));
    }
    if !prefix.bytes().all(|byte| BS58_ALPHABET.contains(&byte)) {
        return Err(JsValue::from_str("prefix contains non-base58 characters"));
    }
    Ok(prefix)
}

fn random_prefix(len: usize) -> String {
    (0..len)
        .map(|_| {
            let idx = (Math::random() * BS58_ALPHABET.len() as f64) as usize;
            BS58_ALPHABET[idx.min(BS58_ALPHABET.len() - 1)] as char
        })
        .collect()
}

fn random_u32() -> u32 {
    (Math::random() * 4_294_967_296.0) as u32
}

const BS58_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

struct PrecomputedShaderParams {
    w0_fixed: [u32; 16],
    w1_expanded: [u32; 64],
    state_after_round_7: [u32; 8],
}

fn precomputed_shader_params(base: &[u8; 32], owner: &[u8; 32]) -> PrecomputedShaderParams {
    let base_words = pubkey_words(base);
    let owner_words = pubkey_words(owner);

    let mut w0_fixed = [0u32; 16];
    w0_fixed[..8].copy_from_slice(&base_words);
    w0_fixed[12..16].copy_from_slice(&owner_words[..4]);

    let mut w1_expanded = [0u32; 64];
    w1_expanded[..4].copy_from_slice(&owner_words[4..8]);
    w1_expanded[4] = 0x8000_0000;
    w1_expanded[15] = 640;
    expand_sha256_schedule(&mut w1_expanded);

    let mut state_after_round_7 = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];
    for round in 0..8 {
        sha256_round(&mut state_after_round_7, SHA256_K[round], base_words[round]);
    }

    PrecomputedShaderParams {
        w0_fixed,
        w1_expanded,
        state_after_round_7,
    }
}

fn expand_sha256_schedule(schedule: &mut [u32; 64]) {
    for i in 16..64 {
        schedule[i] = sha_sig1(schedule[i - 2])
            .wrapping_add(schedule[i - 7])
            .wrapping_add(sha_sig0(schedule[i - 15]))
            .wrapping_add(schedule[i - 16]);
    }
}

fn create_with_seed_digest_words(
    precomputed: &PrecomputedShaderParams,
    seed_words: [u32; 4],
) -> [u32; 8] {
    let mid = sha256_block0_skip8(precomputed, seed_words);
    sha256_transform_expanded(mid, &precomputed.w1_expanded)
}

fn sha256_block0_skip8(precomputed: &PrecomputedShaderParams, seed_words: [u32; 4]) -> [u32; 8] {
    let mut schedule = precomputed.w0_fixed;
    schedule[8..12].copy_from_slice(&seed_words);
    let mut expanded = [0u32; 64];
    expanded[..16].copy_from_slice(&schedule);
    expand_sha256_schedule(&mut expanded);

    let mut state = precomputed.state_after_round_7;
    for round in 8..64 {
        sha256_round(&mut state, SHA256_K[round], expanded[round]);
    }

    [
        0x6a09_e667u32.wrapping_add(state[0]),
        0xbb67_ae85u32.wrapping_add(state[1]),
        0x3c6e_f372u32.wrapping_add(state[2]),
        0xa54f_f53au32.wrapping_add(state[3]),
        0x510e_527fu32.wrapping_add(state[4]),
        0x9b05_688cu32.wrapping_add(state[5]),
        0x1f83_d9abu32.wrapping_add(state[6]),
        0x5be0_cd19u32.wrapping_add(state[7]),
    ]
}

fn sha256_transform_expanded(mut state: [u32; 8], schedule: &[u32; 64]) -> [u32; 8] {
    let initial_state = state;
    for round in 0..64 {
        sha256_round(&mut state, SHA256_K[round], schedule[round]);
    }
    [
        initial_state[0].wrapping_add(state[0]),
        initial_state[1].wrapping_add(state[1]),
        initial_state[2].wrapping_add(state[2]),
        initial_state[3].wrapping_add(state[3]),
        initial_state[4].wrapping_add(state[4]),
        initial_state[5].wrapping_add(state[5]),
        initial_state[6].wrapping_add(state[6]),
        initial_state[7].wrapping_add(state[7]),
    ]
}

fn sha256_round(state: &mut [u32; 8], k: u32, w: u32) {
    let t1 = state[7]
        .wrapping_add(sha_ep1(state[4]))
        .wrapping_add((state[4] & state[5]) ^ ((!state[4]) & state[6]))
        .wrapping_add(k)
        .wrapping_add(w);
    let t2 = sha_ep0(state[0])
        .wrapping_add((state[0] & state[1]) ^ (state[0] & state[2]) ^ (state[1] & state[2]));
    state[7] = state[6];
    state[6] = state[5];
    state[5] = state[4];
    state[4] = state[3].wrapping_add(t1);
    state[3] = state[2];
    state[2] = state[1];
    state[1] = state[0];
    state[0] = t1.wrapping_add(t2);
}

fn sha_ep0(x: u32) -> u32 {
    x.rotate_right(2) ^ x.rotate_right(13) ^ x.rotate_right(22)
}

fn sha_ep1(x: u32) -> u32 {
    x.rotate_right(6) ^ x.rotate_right(11) ^ x.rotate_right(25)
}

fn sha_sig0(x: u32) -> u32 {
    x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3)
}

fn sha_sig1(x: u32) -> u32 {
    x.rotate_right(17) ^ x.rotate_right(19) ^ (x >> 10)
}

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

fn packed_prefix(prefix: &str) -> [u32; 2] {
    let mut words = [0u32; 2];
    for (idx, byte) in prefix.bytes().enumerate() {
        words[idx / 4] |= (byte as u32) << ((idx % 4) * 8);
    }
    words
}

fn create_seed_words(nonce: u64) -> [u32; 4] {
    [
        seed_word(nonce, 0),
        seed_word(nonce, 1),
        seed_word(nonce, 2),
        seed_word(nonce, 3),
    ]
}

fn seed_word(nonce: u64, word: u32) -> u32 {
    let mut out = 0u32;
    for byte in 0..4 {
        let char_pos = word * 4 + byte;
        let shift = (15 - char_pos) * 4;
        let glyph = hex_char(((nonce >> shift) & 0xf) as u8);
        out |= (glyph as u32) << (24 - byte * 8);
    }
    out
}

fn hex_char(nibble: u8) -> u8 {
    if nibble < 10 {
        return b'0' + nibble;
    }
    b'a' + (nibble - 10)
}

fn digest_words_to_bytes(digest_words: [u32; 8]) -> [u8; 32] {
    let mut digest = [0u8; 32];
    for (idx, word) in digest_words.into_iter().enumerate() {
        digest[idx * 4..idx * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    digest
}

fn cpu_captured_match(seed_words: [u32; 4], pubkey: String) -> CapturedMatch {
    let mut seed = [0u8; 16];
    for (idx, word) in seed_words.into_iter().enumerate() {
        seed[idx * 4..idx * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    CapturedMatch {
        seed: String::from_utf8_lossy(&seed).into_owned(),
        pubkey,
        verified: true,
    }
}

fn captured_match(
    base: &[u8; 32],
    owner: &[u8; 32],
    prefix: &str,
    words: &[u32],
) -> Result<CapturedMatch, JsValue> {
    let mut seed = [0u8; 16];
    let mut digest = [0u8; 32];
    for idx in 0..4 {
        seed[idx * 4..idx * 4 + 4].copy_from_slice(&words[idx].to_be_bytes());
    }
    for idx in 0..8 {
        digest[idx * 4..idx * 4 + 4].copy_from_slice(&words[4 + idx].to_be_bytes());
    }
    let seed = String::from_utf8(seed.to_vec())
        .map_err(|_| JsValue::from_str("shader returned a non-utf8 seed"))?;
    let pubkey = fd_bs58::encode_32(digest);
    let cpu_digest: [u8; 32] = sha2::Sha256::new()
        .chain_update(base)
        .chain_update(seed.as_bytes())
        .chain_update(owner)
        .finalize()
        .into();
    let cpu_pubkey = fd_bs58::encode_32(cpu_digest);
    Ok(CapturedMatch {
        seed,
        verified: pubkey == cpu_pubkey && pubkey.starts_with(prefix),
        pubkey,
    })
}

fn read_pubkey(label: &str, value: Uint8Array) -> Result<[u8; 32], JsValue> {
    if value.length() != 32 {
        return Err(JsValue::from_str(&format!(
            "{label} must be exactly 32 bytes"
        )));
    }
    let mut out = [0u8; 32];
    value.copy_to(&mut out);
    Ok(out)
}

fn pubkey_words(pubkey: &[u8; 32]) -> [u32; 8] {
    let mut out = [0u32; 8];
    for (idx, chunk) in pubkey.chunks_exact(4).enumerate() {
        out[idx] = u32::from_be_bytes(chunk.try_into().expect("chunk size"));
    }
    out
}

async fn map_read(buffer: &wgpu::Buffer) -> Result<(), JsValue> {
    let promise = Promise::new(&mut |resolve, reject| {
        buffer.map_async(wgpu::MapMode::Read, .., move |result| match result {
            Ok(()) => {
                let _ = resolve.call0(&JsValue::NULL);
            }
            Err(err) => {
                let _ = reject.call1(&JsValue::NULL, &JsValue::from_str(&err.to_string()));
            }
        });
    });
    JsFuture::from(promise).await.map(|_| ())
}

fn now_ms() -> Result<f64, JsValue> {
    web_sys::window()
        .and_then(|window| window.performance())
        .map(|performance| performance.now())
        .ok_or_else(|| JsValue::from_str("performance.now is unavailable"))
}

fn result_to_js(result: BenchResult) -> Result<JsValue, JsValue> {
    let object = Object::new();
    Reflect::set(
        &object,
        &JsValue::from_str("attempts"),
        &JsValue::from_f64(result.attempts as f64),
    )?;
    Reflect::set(
        &object,
        &JsValue::from_str("batches"),
        &JsValue::from_f64(result.batches as f64),
    )?;
    Reflect::set(
        &object,
        &JsValue::from_str("totalMatches"),
        &JsValue::from_f64(result.total_matches as f64),
    )?;
    Reflect::set(
        &object,
        &JsValue::from_str("capturedMatches"),
        &JsValue::from_f64(result.matches.len() as f64),
    )?;
    Reflect::set(
        &object,
        &JsValue::from_str("elapsedMs"),
        &JsValue::from_f64(result.elapsed_ms),
    )?;
    Reflect::set(
        &object,
        &JsValue::from_str("attemptsPerSecond"),
        &JsValue::from_f64(result.attempts_per_second),
    )?;
    Reflect::set(
        &object,
        &JsValue::from_str("checksumHex"),
        &JsValue::from_str(&result.checksum_hex),
    )?;
    Reflect::set(
        &object,
        &JsValue::from_str("adapterName"),
        &JsValue::from_str(&result.adapter_name),
    )?;
    Reflect::set(
        &object,
        &JsValue::from_str("prefix"),
        &JsValue::from_str(&result.prefix),
    )?;
    Reflect::set(
        &object,
        &JsValue::from_str("initialStartNonce"),
        &JsValue::from_f64(result.initial_start_nonce as f64),
    )?;
    let matches = Array::new();
    for captured in result.matches {
        let match_object = Object::new();
        Reflect::set(
            &match_object,
            &JsValue::from_str("seed"),
            &JsValue::from_str(&captured.seed),
        )?;
        Reflect::set(
            &match_object,
            &JsValue::from_str("pubkey"),
            &JsValue::from_str(&captured.pubkey),
        )?;
        Reflect::set(
            &match_object,
            &JsValue::from_str("verified"),
            &JsValue::from_bool(captured.verified),
        )?;
        matches.push(&match_object);
    }
    Reflect::set(&object, &JsValue::from_str("matches"), &matches)?;
    Ok(object.into())
}
