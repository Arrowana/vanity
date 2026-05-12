#[cfg(all(feature = "webgpu", target_arch = "wasm32"))]
mod webgpu_create_with_seed;

#[cfg(all(feature = "webgpu", target_arch = "wasm32"))]
pub use webgpu_create_with_seed::{
    bench_create_with_seed_cpu_worker, bench_create_with_seed_wgpu, parse_pubkey_bytes,
};
