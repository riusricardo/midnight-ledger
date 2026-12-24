// This file is part of midnight-ledger.
// Copyright (C) Midnight Foundation
// SPDX-License-Identifier: Apache-2.0

//! The three midnight-proofs lines on one CUDA backend, in one process.
//!
//! The ledger links midnight-proofs 0.7.x, 0.8.x and 0.9.x, each patched to its
//! GPU fork, and every fork links the one backend crate
//! (midnight-bls12-381-cuda) through the line of its own midnight-curves
//! version. A second backend instance in the graph would load the libraries,
//! build the NTT tables and measure the calibration twice, and count its
//! memory apart. This test shows there is one: the backend's types are the same
//! type whichever fork they are reached through; the counters of one line's
//! work are read through the others' paths; and after every line has proved,
//! alone and at the same time as the others, there was one backend load, one
//! NTT domain initialization and at most one calibration.
//!
//! Each line's commitments equal BLST's, and every proof is checked with BLST's
//! pairing and with the library verifier.
//!
//! Needs a GPU and the ledger's `gpu` feature, in forced GPU mode, so that every
//! MSM and NTT is a GPU launch (what the counters count):
//!
//!   MIDNIGHT_DEVICE=gpu ICICLE_BACKEND_INSTALL_DIR=<install> \
//!     cargo test --release -p midnight-ledger-v10 --features proving,test-utilities,gpu \
//!     --test gpu_lines -- --test-threads=1 --nocapture
#![cfg(feature = "gpu")]

mod line_circuit;

use line_circuit::{Line, Proofs07, Proofs08, Proofs09};
use midnight_ledger_v10::gpu;
use midnight_proofs::gpu_accel::backend as via_0_9;
use midnight_proofs_v1::gpu_accel::backend as via_0_7;
use midnight_proofs_v2::gpu_accel::backend as via_0_8;
use rand::SeedableRng;
use rand_chacha::ChaCha8Rng;
use std::any::TypeId;
use via_0_9::diag::OpKind;

/// Proof sizes: around the built-in circuits' k.
const KS: [u32; 3] = [12, 13, 14];
/// Size of the commitment check.
const COMMIT_K: u32 = 14;

/// Every process-wide counter the backend exposes, as read through one fork's
/// path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Counters {
    backend_loads: u64,
    ntt_domain_inits: u64,
    calibration_runs: u64,
    /// GPU MSMs and NTTs launched, by line id.
    ops: [[u64; 2]; 3],
}

/// The counters through the path of each fork, by line id. (`gpu_op_count`
/// taking one `OpKind` on every path is itself a compile-time check that the
/// type is one.)
fn read() -> [Counters; 3] {
    macro_rules! through {
        ($backend:ident) => {
            Counters {
                backend_loads: $backend::diag::backend_load_count(),
                ntt_domain_inits: $backend::diag::ntt_domain_init_count(),
                calibration_runs: $backend::diag::calibration_run_count(),
                ops: [0, 1, 2].map(|line| {
                    [OpKind::Msm, OpKind::Ntt].map(|kind| $backend::diag::gpu_op_count(line, kind))
                }),
            }
        };
    }
    [through!(via_0_7), through!(via_0_8), through!(via_0_9)]
}

/// The counters, which must be the same through every path (nothing may be
/// running on the GPU meanwhile).
fn counters(when: &str) -> Counters {
    let [a, b, c] = read();
    assert!(
        a == b && b == c,
        "{when}: the counters differ by path: more than one backend instance? {a:?} {b:?} {c:?}"
    );
    a
}

/// Proves the circuit at `k` on line `L` and checks the proof; its size.
fn prove_and_check<L: Line>(k: u32, seed: u64) -> usize {
    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    let params = L::params(k, &mut rng);
    let key = L::keygen(&params, k);
    let proof = L::prove(&params, &key, k, &mut rng);
    assert!(
        L::accepted_by_blst(&params, &key, &proof),
        "{}: BLST's pairing rejects the proof at k={k}",
        L::NAME
    );
    assert!(
        L::verifies(&params, &key, &proof),
        "{}: the verifier rejects the proof at k={k}",
        L::NAME
    );
    proof.len()
}

fn commitments_equal_blst<L: Line>() {
    let ([from_values, from_coefficients], blst) =
        L::commitments(COMMIT_K, &mut ChaCha8Rng::seed_from_u64(7));
    assert!(from_values == blst, "{}: from the values", L::NAME);
    assert!(
        from_coefficients == blst,
        "{}: from the coefficients",
        L::NAME
    );
}

/// Line `L` proves alone: its counters move, through every fork's path, and no
/// other line's do.
fn proves_alone<L: Line>(seed: u64) {
    let before = counters(L::NAME);
    let bytes = prove_and_check::<L>(KS[0], seed);
    let after = counters(L::NAME);
    for line in 0..3 {
        let [msm, ntt] = [0, 1].map(|kind| after.ops[line][kind] - before.ops[line][kind]);
        if line == L::ID {
            eprintln!(
                "   {}: {bytes} bytes, {msm} GPU MSMs, {ntt} GPU NTTs",
                L::NAME
            );
            assert!(msm > 0 && ntt > 0, "{} did no GPU work", L::NAME);
        } else {
            assert_eq!(
                (msm, ntt),
                (0, 0),
                "{} moved line {line}'s counters",
                L::NAME
            );
        }
    }
}

#[test]
fn the_backends_types_are_one_through_every_fork() {
    macro_rules! same {
        ($($ty:tt)+) => {{
            let of = [
                TypeId::of::<via_0_7::$($ty)+>(),
                TypeId::of::<via_0_8::$($ty)+>(),
                TypeId::of::<via_0_9::$($ty)+>(),
            ];
            assert!(of[0] == of[1] && of[1] == of[2], stringify!($($ty)+));
        }};
    }
    same!(diag::OpKind);
    same!(PrecomputedBases);
    same!(GpuError);
    same!(GpuFailure);
    // Each fork is wired to the backend line of its own curves.
    assert_eq!(
        [via_0_7::line_id(), via_0_8::line_id(), via_0_9::line_id()],
        [Proofs07::ID, Proofs08::ID, Proofs09::ID]
    );
    assert!(via_0_7::is_fq::<midnight_curves_v1::Fq>());
    assert!(via_0_8::is_fq::<midnight_curves_v2::Fq>());
    assert!(via_0_9::is_fq::<midnight_curves::Fq>());
}

#[test]
fn every_line_proves_on_one_backend_instance() {
    let device = std::env::var("MIDNIGHT_DEVICE").unwrap_or_else(|_| "auto".into());
    assert!(
        matches!(device.to_lowercase().as_str(), "gpu" | "cuda"),
        "MIDNIGHT_DEVICE={device}: this test needs MIDNIGHT_DEVICE=gpu"
    );

    assert_eq!(counters("before the start-up check").backend_loads, 0);
    let calibration = gpu::init_gpu_backend()
        .unwrap_or_else(|failure| panic!("{failure}"))
        .expect("a calibration in GPU mode");
    eprintln!("   calibration: {calibration}");
    assert_eq!(counters("after the start-up check").backend_loads, 1);

    commitments_equal_blst::<Proofs07>();
    commitments_equal_blst::<Proofs08>();
    commitments_equal_blst::<Proofs09>();

    proves_alone::<Proofs07>(101);
    proves_alone::<Proofs08>(102);
    proves_alone::<Proofs09>(103);

    // Every line and size at the same time.
    let before = counters("before the parallel run");
    std::thread::scope(|scope| {
        for (i, k) in KS.into_iter().enumerate() {
            let seed = 1000 + i as u64;
            scope.spawn(move || prove_and_check::<Proofs07>(k, seed));
            scope.spawn(move || prove_and_check::<Proofs08>(k, seed));
            scope.spawn(move || prove_and_check::<Proofs09>(k, seed));
        }
    });
    let end = counters("after the parallel run");
    eprintln!(
        "   final: backend_loads={} ntt_domain_inits={} calibration_runs={} ops={:?}",
        end.backend_loads, end.ntt_domain_inits, end.calibration_runs, end.ops
    );
    for line in 0..3 {
        for kind in 0..2 {
            assert!(end.ops[line][kind] > before.ops[line][kind], "line {line}");
        }
    }
    assert_eq!(end.backend_loads, 1);
    assert_eq!(end.ntt_domain_inits, 1);
    assert!(end.calibration_runs <= 1);
}
