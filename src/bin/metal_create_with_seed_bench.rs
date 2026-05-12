use clap::Parser;
use rand::Rng;
use sha2::Digest;
use solana_pubkey::Pubkey;
use std::{
    sync::mpsc,
    time::{Duration, Instant},
};
use wgpu::util::DeviceExt;

const DEFAULT_WORKGROUPS: u32 = 256;
const DEFAULT_ITERATIONS_PER_THREAD: u32 = 512;
const DEFAULT_DURATION_SECONDS: f64 = 10.0;
const MAX_MATCHES_PER_BATCH: u32 = 65_536;
const PARAM_WORDS: usize = 96;
const OUTPUT_HEADER_WORDS: usize = 10;
const MATCH_WORDS: usize = 12;
const WORKGROUP_SIZE: u64 = 256;
const BS58_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

#[derive(Parser)]
struct Args {
    #[arg(long, default_value = "11111111111111111111111111111112")]
    base: Pubkey,
    #[arg(long, default_value = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA")]
    owner: Pubkey,
    #[arg(long)]
    prefix: Option<String>,
    #[arg(long, default_value_t = DEFAULT_WORKGROUPS)]
    workgroups: u32,
    #[arg(long, default_value_t = DEFAULT_ITERATIONS_PER_THREAD)]
    iterations_per_thread: u32,
    #[arg(long, default_value_t = DEFAULT_DURATION_SECONDS)]
    seconds: f64,
}

fn main() {
    let mut args = Args::parse();
    let prefix = args.prefix.take().unwrap_or_else(|| random_prefix(4));
    if !prefix.bytes().all(|byte| BS58_ALPHABET.contains(&byte)) {
        panic!("prefix contains non-base58 characters");
    }
    if prefix.len() > 8 {
        panic!("prefix must be 8 base58 characters or fewer");
    }

    let result = pollster::block_on(run(args, prefix)).expect("metal benchmark failed");
    println!("adapter: {}", result.adapter);
    println!("prefix: {}", result.prefix);
    println!("start_nonce: {}", result.start_nonce);
    println!("batches: {}", result.batches);
    println!("attempts: {}", result.attempts);
    println!("elapsed_ms: {:.2}", result.elapsed.as_secs_f64() * 1000.0);
    println!("rate: {:.0} attempts/sec", result.attempts_per_second());
    println!(
        "matches: {} verified, {} captured / {} total",
        result.verified_matches, result.captured_matches, result.total_matches
    );
    println!("bad_matches: {}", result.bad_matches);
    println!("checksum: {}", checksum_hex(&result.checksum));
}

struct BenchResult {
    adapter: String,
    prefix: String,
    start_nonce: u64,
    batches: u32,
    attempts: u64,
    total_matches: u64,
    captured_matches: u64,
    verified_matches: u64,
    bad_matches: u64,
    elapsed: Duration,
    checksum: [u32; 8],
}

impl BenchResult {
    fn attempts_per_second(&self) -> f64 {
        self.attempts as f64 / self.elapsed.as_secs_f64().max(0.001)
    }
}

async fn run(args: Args, prefix: String) -> Result<BenchResult, String> {
    let instance = wgpu::Instance::new(wgpu::InstanceDescriptor {
        backends: wgpu::Backends::METAL,
        ..wgpu::InstanceDescriptor::new_without_display_handle()
    });
    let adapter = instance
        .request_adapter(&wgpu::RequestAdapterOptions {
            power_preference: wgpu::PowerPreference::HighPerformance,
            force_fallback_adapter: false,
            compatible_surface: None,
        })
        .await
        .map_err(|err| format!("request_adapter failed: {err}"))?;
    let adapter_name = adapter.get_info().name;
    let (device, queue) = adapter
        .request_device(&wgpu::DeviceDescriptor {
            label: Some("native metal create_with_seed device"),
            required_features: wgpu::Features::empty(),
            required_limits: wgpu::Limits::default(),
            experimental_features: wgpu::ExperimentalFeatures::disabled(),
            memory_hints: wgpu::MemoryHints::Performance,
            trace: wgpu::Trace::Off,
        })
        .await
        .map_err(|err| format!("request_device failed: {err}"))?;

    let base = args.base.to_bytes();
    let owner = args.owner.to_bytes();
    let mut params = [0u32; PARAM_WORDS];
    let precomputed = precomputed_shader_params(&base, &owner);
    params[..16].copy_from_slice(&precomputed.w0_fixed);
    params[16..80].copy_from_slice(&precomputed.w1_expanded);
    params[80..88].copy_from_slice(&precomputed.state_after_round_7);
    let start_nonce = rand::random::<u64>();
    params[88] = start_nonce as u32;
    params[89] = (start_nonce >> 32) as u32;
    params[90] = args.iterations_per_thread.max(1);
    params[91] = prefix.len() as u32;
    params[92] = MAX_MATCHES_PER_BATCH;
    params[93..95].copy_from_slice(&packed_prefix(&prefix));

    let params_buffer = device.create_buffer_init(&wgpu::util::BufferInitDescriptor {
        label: Some("native metal create_with_seed params"),
        contents: bytemuck::cast_slice(&params),
        usage: wgpu::BufferUsages::STORAGE | wgpu::BufferUsages::COPY_DST,
    });
    let output_words = OUTPUT_HEADER_WORDS + MAX_MATCHES_PER_BATCH as usize * MATCH_WORDS;
    let zero_output = vec![0u32; output_words];
    let output_buffer = device.create_buffer_init(&wgpu::util::BufferInitDescriptor {
        label: Some("native metal create_with_seed output"),
        contents: bytemuck::cast_slice(&zero_output),
        usage: wgpu::BufferUsages::STORAGE
            | wgpu::BufferUsages::COPY_SRC
            | wgpu::BufferUsages::COPY_DST,
    });
    let readback_buffer = device.create_buffer(&wgpu::BufferDescriptor {
        label: Some("native metal create_with_seed readback"),
        size: (output_words * size_of::<u32>()) as u64,
        usage: wgpu::BufferUsages::COPY_DST | wgpu::BufferUsages::MAP_READ,
        mapped_at_creation: false,
    });

    let shader = device.create_shader_module(wgpu::ShaderModuleDescriptor {
        label: Some("native metal create_with_seed shader"),
        source: wgpu::ShaderSource::Wgsl(include_str!("../create_with_seed_bench.wgsl").into()),
    });
    let bind_group_layout = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
        label: Some("native metal create_with_seed bgl"),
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
        label: Some("native metal create_with_seed pipeline layout"),
        bind_group_layouts: &[Some(&bind_group_layout)],
        immediate_size: 0,
    });
    let pipeline = device.create_compute_pipeline(&wgpu::ComputePipelineDescriptor {
        label: Some("native metal create_with_seed pipeline"),
        layout: Some(&pipeline_layout),
        module: &shader,
        entry_point: Some("bench"),
        compilation_options: wgpu::PipelineCompilationOptions::default(),
        cache: None,
    });
    let bind_group = device.create_bind_group(&wgpu::BindGroupDescriptor {
        label: Some("native metal create_with_seed bind group"),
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

    let deadline = Instant::now() + Duration::from_secs_f64(args.seconds.max(0.001));
    let start = Instant::now();
    let mut batches = 0u32;
    let mut attempts = 0u64;
    let mut total_matches = 0u64;
    let mut captured_matches = 0u64;
    let mut verified_matches = 0u64;
    let mut bad_matches = 0u64;
    let mut checksum = [0u32; 8];
    let mut next_nonce = start_nonce;
    let batch_attempts =
        args.workgroups.max(1) as u64 * WORKGROUP_SIZE * args.iterations_per_thread.max(1) as u64;

    while Instant::now() < deadline {
        params[88] = next_nonce as u32;
        params[89] = (next_nonce >> 32) as u32;
        queue.write_buffer(&params_buffer, 0, bytemuck::cast_slice(&params));
        queue.write_buffer(&output_buffer, 0, bytemuck::cast_slice(&zero_output));

        let mut encoder = device.create_command_encoder(&wgpu::CommandEncoderDescriptor {
            label: Some("native metal create_with_seed encoder"),
        });
        {
            let mut pass = encoder.begin_compute_pass(&wgpu::ComputePassDescriptor {
                label: Some("native metal create_with_seed pass"),
                timestamp_writes: None,
            });
            pass.set_pipeline(&pipeline);
            pass.set_bind_group(0, &bind_group, &[]);
            pass.dispatch_workgroups(args.workgroups.max(1), 1, 1);
        }
        encoder.copy_buffer_to_buffer(
            &output_buffer,
            0,
            &readback_buffer,
            0,
            readback_buffer.size(),
        );
        let submission = queue.submit([encoder.finish()]);
        let words = read_words(&device, &readback_buffer, submission)?;

        for idx in 0..checksum.len() {
            checksum[idx] = checksum[idx].wrapping_add(words[idx]);
        }
        attempts += batch_attempts;
        let batch_matches = words[9];
        total_matches += batch_matches as u64;
        let captured = batch_matches.min(MAX_MATCHES_PER_BATCH) as usize;
        captured_matches += captured as u64;
        for match_idx in 0..captured {
            let offset = OUTPUT_HEADER_WORDS + match_idx * MATCH_WORDS;
            let checked = check_match(&base, &owner, &prefix, &words[offset..offset + MATCH_WORDS]);
            if checked.verified {
                verified_matches += 1;
                println!("found seed={} pubkey={}", checked.seed, checked.pubkey);
            } else {
                bad_matches += 1;
                println!("bad seed={} pubkey={}", checked.seed, checked.pubkey);
            }
        }
        batches += 1;
        next_nonce = next_nonce.wrapping_add(batch_attempts);
    }

    Ok(BenchResult {
        adapter: adapter_name,
        prefix,
        start_nonce,
        batches,
        attempts,
        total_matches,
        captured_matches,
        verified_matches,
        bad_matches,
        elapsed: start.elapsed(),
        checksum,
    })
}

fn read_words(
    device: &wgpu::Device,
    buffer: &wgpu::Buffer,
    submission: wgpu::SubmissionIndex,
) -> Result<Vec<u32>, String> {
    let (tx, rx) = mpsc::channel();
    buffer
        .slice(..)
        .map_async(wgpu::MapMode::Read, move |result| {
            let _ = tx.send(result.map_err(|err| err.to_string()));
        });
    device
        .poll(wgpu::PollType::Wait {
            submission_index: Some(submission),
            timeout: None,
        })
        .map_err(|err| err.to_string())?;
    rx.recv()
        .map_err(|err| err.to_string())?
        .map_err(|err| err.to_string())?;
    let mapped = buffer.get_mapped_range(..);
    let words = bytemuck::cast_slice(&mapped).to_vec();
    drop(mapped);
    buffer.unmap();
    Ok(words)
}

struct CheckedMatch {
    seed: String,
    pubkey: String,
    verified: bool,
}

fn check_match(base: &[u8; 32], owner: &[u8; 32], prefix: &str, words: &[u32]) -> CheckedMatch {
    let mut seed = [0u8; 16];
    let mut digest = [0u8; 32];
    for idx in 0..4 {
        seed[idx * 4..idx * 4 + 4].copy_from_slice(&words[idx].to_be_bytes());
    }
    for idx in 0..8 {
        digest[idx * 4..idx * 4 + 4].copy_from_slice(&words[4 + idx].to_be_bytes());
    }
    let pubkey = fd_bs58::encode_32(digest);
    let cpu_digest: [u8; 32] = sha2::Sha256::new()
        .chain_update(base)
        .chain_update(seed)
        .chain_update(owner)
        .finalize()
        .into();
    let verified = pubkey == fd_bs58::encode_32(cpu_digest) && pubkey.starts_with(prefix);
    CheckedMatch {
        seed: String::from_utf8_lossy(&seed).into_owned(),
        pubkey,
        verified,
    }
}

fn random_prefix(len: usize) -> String {
    let mut rng = rand::thread_rng();
    (0..len)
        .map(|_| {
            let idx = rng.gen_range(0..BS58_ALPHABET.len());
            BS58_ALPHABET[idx] as char
        })
        .collect()
}

fn checksum_hex(checksum: &[u32; 8]) -> String {
    checksum.iter().map(|word| format!("{word:08x}")).collect()
}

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

fn pubkey_words(pubkey: &[u8; 32]) -> [u32; 8] {
    let mut out = [0u32; 8];
    for (idx, chunk) in pubkey.chunks_exact(4).enumerate() {
        out[idx] = u32::from_be_bytes(chunk.try_into().expect("chunk size"));
    }
    out
}

fn expand_sha256_schedule(schedule: &mut [u32; 64]) {
    for i in 16..64 {
        schedule[i] = sha_sig1(schedule[i - 2])
            .wrapping_add(schedule[i - 7])
            .wrapping_add(sha_sig0(schedule[i - 15]))
            .wrapping_add(schedule[i - 16]);
    }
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

fn packed_prefix(prefix: &str) -> [u32; 2] {
    let mut words = [0u32; 2];
    for (idx, byte) in prefix.bytes().enumerate() {
        words[idx / 4] |= (byte as u32) << ((idx % 4) * 8);
    }
    words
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
