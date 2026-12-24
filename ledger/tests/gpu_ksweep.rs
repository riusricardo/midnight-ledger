// This file is part of midnight-ledger.
// Copyright (C) Midnight Foundation
// SPDX-License-Identifier: Apache-2.0

//! A sweep of proving times over the circuit's size, on each midnight-proofs
//! line the ledger links, through the prover entry its pipelines call
//! (`line_circuit`): where the GPU overtakes the CPU, and how both scale beyond
//! the real circuits' sizes.
//!
//! The device mode is the process's (`MIDNIGHT_DEVICE` = `cpu`, `gpu`, or Auto).
//! Unless it is `cpu`, a sweep needs the `gpu` feature and a usable GPU: it runs
//! the start-up check first, as the proof server does, and a GPU operation that
//! fails fails its proof, so a GPU table never holds CPU numbers.
//!
//! Each size proves once untimed first: the first proof on new parameters also
//! uploads their bases, a cost the CPU does not have. Every proof, that one
//! included, must pass BLST's pairing check, which no GPU operation reaches.
//!
//! `KSWEEP_KS` (default 14 to 19) lists the sizes, `KSWEEP_REPEAT` (default 3)
//! the timed proofs of each, of which the median is reported. One sweep per
//! invocation:
//!
//!   MIDNIGHT_DEVICE=gpu ICICLE_BACKEND_INSTALL_DIR=<install> \
//!     cargo test --release -p midnight-ledger-v10 --features proving,test-utilities,gpu \
//!     --test gpu_ksweep -- --ignored --nocapture --exact proofs_0_9
#![cfg(feature = "test-utilities")]

mod line_circuit;

use line_circuit::{Line, Proofs07, Proofs08, Proofs09};
use rand::SeedableRng;
use rand_chacha::ChaCha8Rng;
use std::sync::{Mutex, PoisonError};
use std::time::Instant;

/// Held by each sweep: the harness runs the selected tests on parallel threads,
/// and two sweeps at once would skew both tables.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

fn list(name: &str, default: &[u32]) -> Vec<u32> {
    match std::env::var(name) {
        Ok(value) => value
            .split(',')
            .map(|item| {
                item.trim()
                    .parse()
                    .unwrap_or_else(|_| panic!("{name}={value}"))
            })
            .collect(),
        Err(_) => default.to_vec(),
    }
}

/// The start-up check of a mode that uses the GPU.
fn start(device: &str) {
    if matches!(device.to_lowercase().as_str(), "cpu" | "blst") {
        return;
    }
    #[cfg(not(feature = "gpu"))]
    panic!("MIDNIGHT_DEVICE={device} needs --features gpu (or MIDNIGHT_DEVICE=cpu)");
    #[cfg(feature = "gpu")]
    {
        use midnight_ledger_v10::gpu;
        let calibration = gpu::init_gpu_backend()
            .unwrap_or_else(|failure| panic!("MIDNIGHT_DEVICE={device}: {failure}"));
        if let Some(calibration) = calibration {
            eprintln!("   calibration: {calibration}");
        }
        eprintln!("   {}", gpu::gpu_backend_info());
    }
}

fn sweep<L: Line>() {
    let _serial = ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);
    let device = std::env::var("MIDNIGHT_DEVICE").unwrap_or_else(|_| "auto".into());
    let repeat = list("KSWEEP_REPEAT", &[3])[0].max(1);
    eprintln!("== {} :: device={device} repeat={repeat} ==", L::NAME);
    start(&device);
    eprintln!("   k  keygen_ms  prove_ms(median)  verify_ms  bytes");
    for k in list("KSWEEP_KS", &[14, 15, 16, 17, 18, 19]) {
        let mut rng = ChaCha8Rng::seed_from_u64(42 + u64::from(k));
        let params = L::params(k, &mut rng);
        let timed = |start: Instant| start.elapsed().as_secs_f64() * 1e3;

        let start = Instant::now();
        let key = L::keygen(&params, k);
        let keygen = timed(start);

        let warm_up = L::prove(&params, &key, k, &mut rng);
        assert!(L::accepted_by_blst(&params, &key, &warm_up), "k={k}");
        let mut times = Vec::new();
        for _ in 0..repeat {
            let start = Instant::now();
            let proof = L::prove(&params, &key, k, &mut rng);
            times.push(timed(start));
            assert!(L::accepted_by_blst(&params, &key, &proof), "k={k}");
        }
        times.sort_by(f64::total_cmp);

        let start = Instant::now();
        assert!(L::verifies(&params, &key, &warm_up), "k={k}");
        eprintln!(
            "  {k:>2} {keygen:>10.1} {:>17.1} {:>10.1} {:>6}",
            times[times.len() / 2],
            timed(start),
            warm_up.len()
        );
    }
}

#[test]
#[ignore = "a benchmark: --ignored --nocapture --exact proofs_0_9"]
fn proofs_0_9() {
    sweep::<Proofs09>();
}

#[test]
#[ignore = "a benchmark: --ignored --nocapture --exact proofs_0_8"]
fn proofs_0_8() {
    sweep::<Proofs08>();
}

#[test]
#[ignore = "a benchmark: --ignored --nocapture --exact proofs_0_7"]
fn proofs_0_7() {
    sweep::<Proofs07>();
}
