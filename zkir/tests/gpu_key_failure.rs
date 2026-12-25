// This file is part of midnight-ledger.
// Copyright (C) Midnight Foundation
// SPDX-License-Identifier: Apache-2.0
// Licensed under the Apache License, Version 2.0 (the "License");
// You may not use this file except in compliance with the License.
// You may obtain a copy of the License at
// http://www.apache.org/licenses/LICENSE-2.0
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! GPU builds: reading a prover key transforms its columns on the GPU, and a
//! failure there is a GPU failure to whoever asked for the proof
//! ([`gpu_failure`]), on both pipelines, and no "bad key" or "bad input".
//!
//! The device mode and the device are fixed for a process, so the test runs
//! itself twice more: in CPU mode to make the keys, and on a device that does
//! not exist to prove with them. It needs no GPU.
#![cfg(feature = "gpu")]

use midnight_zkir::{GpuFailureKind, IrSource, LocalProvingProvider, gpu_failure};
use rand::SeedableRng;
use rand::rngs::StdRng;
use std::borrow::Cow;
use std::fs::File;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::process::Command;
use transient_crypto::proofs::{KeyLocation, ProofPreimage, ProvingKeyMaterial, ProvingProvider};

const PARAMS: &str = env!("MIDNIGHT_PP");
const TEST: &str = "a_key_the_gpu_fails_to_read_is_a_gpu_failure";
/// The step a process of this test runs, and the directory of the keys.
const STEP: &str = "GPU_KEY_FAILURE_STEP";
const KEYS: &str = "GPU_KEY_FAILURE_KEYS";
/// IR 2.0 proves on the 0.7.x line, IR 2.2 on the 0.8.x line.
const MINORS: [u8; 2] = [0, 2];

struct Params;

impl transient_crypto_old::proofs::ParamsProverProvider for Params {
    async fn get_params(
        &self,
        k: u8,
    ) -> std::io::Result<transient_crypto_old::proofs::ParamsProver> {
        let file = File::open(format!("{PARAMS}/bls_midnight_2p{k}"))?;
        transient_crypto_old::proofs::ParamsProver::read(BufReader::new(file))
    }
}

impl transient_crypto::proofs::ParamsProverProvider for Params {
    async fn get_params(&self, k: u8) -> std::io::Result<transient_crypto::proofs::ParamsProver> {
        let file = File::open(format!("{PARAMS}/bls_midnight_2p{k}"))?;
        transient_crypto::proofs::ParamsProver::read(BufReader::new(file))
    }
}

/// Serves one circuit's key material for every key location.
struct Keys(ProvingKeyMaterial);

impl transient_crypto::proofs::Resolver for Keys {
    async fn resolve_key(&self, _: KeyLocation) -> std::io::Result<Option<ProvingKeyMaterial>> {
        Ok(Some(self.0.clone()))
    }
}

/// The files of a circuit's prover key, verifier key and IR.
fn files(minor: u8) -> [PathBuf; 3] {
    let dir = PathBuf::from(std::env::var_os(KEYS).expect("the keys' directory"));
    ["prover", "verifier", "ir"].map(|kind| dir.join(format!("{minor}.{kind}")))
}

/// Writes the key material of a circuit of IR 2.`minor` that asserts its input.
async fn make(minor: u8) {
    let ir = IrSource::load(
        format!(
            r#"{{
                "version": {{ "major": 2, "minor": {minor} }},
                "num_inputs": 1,
                "do_communications_commitment": false,
                "instructions": [ {{ "op": "assert", "cond": 0 }} ]
            }}"#
        )
        .as_bytes(),
    )
    .unwrap();
    let [prover, verifier, source] = files(minor).map(|path| File::create(path).unwrap());
    if minor == 0 {
        let (pk, vk) = transient_crypto_old::proofs::Zkir::keygen(&ir, &Params)
            .await
            .unwrap();
        IrSource::serialize_stdlib_v1_prover_key_to_tagged(ir.version, &pk, prover).unwrap();
        serialize::tagged_serialize(&vk, verifier).unwrap();
    } else {
        let (pk, vk) = ir.v2_keygen(&Params).await.unwrap();
        serialize::tagged_serialize(&pk, prover).unwrap();
        serialize::tagged_serialize(&vk, verifier).unwrap();
    }
    ir.serialize_to_tagged(source).unwrap();
}

/// Proves with the key material on a device that does not exist.
async fn fail(minor: u8) {
    let [prover_key, verifier_key, ir_source] =
        files(minor).map(|path| std::fs::read(path).unwrap());
    let keys = Keys(ProvingKeyMaterial {
        prover_key,
        verifier_key,
        ir_source,
    });
    let preimage = ProofPreimage {
        binding_input: 42.into(),
        communications_commitment: None,
        inputs: vec![1.into()],
        private_transcript: vec![],
        public_transcript_inputs: vec![],
        public_transcript_outputs: vec![],
        key_location: KeyLocation(Cow::Borrowed("builtin")),
    };
    let error = LocalProvingProvider {
        rng: StdRng::seed_from_u64(42),
        resolver: &keys,
        params: &Params,
    }
    .prove(&preimage, None)
    .await
    .expect_err("there is no device to prove on");
    // The key is what the proof failed on, not a later operation.
    assert!(
        error.to_string().starts_with("Could not init pk"),
        "IR 2.{minor}: {error:?}"
    );
    let failure =
        gpu_failure(&error).unwrap_or_else(|| panic!("IR 2.{minor}: no GPU failure in {error:?}"));
    assert_eq!(
        failure.kind,
        GpuFailureKind::DeviceUnavailable,
        "IR 2.{minor}: {failure}"
    );
}

/// Runs this test in a process of its own, as `step`.
fn again(step: &str, keys: &Path, device: [(&str, &str); 2]) {
    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", TEST, "--nocapture"])
        .env(STEP, step)
        .env(KEYS, keys)
        .envs(device)
        .status()
        .unwrap();
    assert!(status.success(), "step `{step}`: {status}");
}

#[actix_rt::test]
async fn a_key_the_gpu_fails_to_read_is_a_gpu_failure() {
    match std::env::var(STEP).as_deref() {
        Ok("make") => {
            for minor in MINORS {
                make(minor).await;
            }
        }
        Ok("fail") => {
            for minor in MINORS {
                fail(minor).await;
            }
        }
        _ => {
            let keys = Path::new(env!("CARGO_TARGET_TMPDIR")).join(TEST);
            std::fs::create_dir_all(&keys).unwrap();
            again(
                "make",
                &keys,
                [("MIDNIGHT_DEVICE", "cpu"), ("MIDNIGHT_GPU_DEVICE", "0")],
            );
            again(
                "fail",
                &keys,
                [("MIDNIGHT_DEVICE", "gpu"), ("MIDNIGHT_GPU_DEVICE", "1000")],
            );
        }
    }
}
