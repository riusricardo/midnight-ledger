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

//! Contracts that compute on other curves: secp256k1, P-256 (zkir's
//! `Secp256r1`), Curve25519 and Jubjub.
//!
//! Every proof is made over BLS12-381, the one curve the GPU computes on. The
//! arithmetic of the others is part of the circuit, as constraints over
//! BLS12-381's scalar field, and brings columns, gates and lookups that no
//! built-in circuit has. Each test proves two contracts on one of the curves,
//! through zkir as the proof server does: P + Q with a product of scalars, and
//! (s t) P + t G, what verifying a signature takes. The scalars are as wide as the
//! curve's order.
//!
//! The verifying key must accept each proof, in every device mode, and its bytes
//! must equal the CPU's, pinned below as blake2b fingerprints taken from a build
//! without `gpu` (the ledger's test builds make the bytes reproducible for a seeded
//! rng). The exception is the multiplication on secp256k1 and P-256: midnight-circuits
//! starts it from a point that it draws from the system's randomness, so no two
//! proofs are the same. In a `gpu` build a proof must also have run where the
//! device mode says: GPU MSMs and NTTs on the line in forced GPU mode, and in
//! Auto mode when the circuit is above the crossovers, and a backend never loaded
//! in CPU mode.
//!
//!   MIDNIGHT_PP=<dir of bls_midnight_2p<k>> [MIDNIGHT_DEVICE=gpu|auto|cpu] \
//!     cargo test --release -p midnight-ledger-v10 --features proving,test-utilities[,gpu] \
//!     --test gpu_curves -- --nocapture
#![cfg(any(feature = "gpu", feature = "test-utilities"))]

/// The tests of one zkir version, on the midnight-proofs line it proves with:
/// for each curve its name in zkir, its group, the variants of `IrValue` that hold
/// its points and scalars, and blake2b-256 of the proofs a build without `gpu` makes
/// of the addition and of the multiplication. The bytes of a proof are the field
/// `$bytes`; `$more` is a list of the preimage these programs leave empty.
macro_rules! curves {
    (
        $line:ident, zkir $major:literal, $zkir:ident, $crypto:ident, $curves:ident, $proofs:ident,
        proof.$bytes:tt $(, $more:ident)?;
        $($test:ident: $name:literal, $group:ty, $point:ident, $scalar:ident, $added:expr, $multiplied:expr;)*
    ) => {
        mod $line {
            use $crypto::curve::Fr;
            use $crypto::proofs::{
                KeyLocation, PARAMS_VERIFIER, ParamsProver, ParamsProverProvider, ProofPreimage, Zkir,
            };
            use $curves::pairing::group::{Group, ff::Field};
            use $zkir::{IrSource, ir_instructions::encode::encode_offcircuit, ir_types::IrValue};
            use rand::SeedableRng;
            use rand_chacha::ChaCha20Rng;
            use std::{borrow::Cow, fs::File, io::BufReader};

            struct Params;

            impl ParamsProverProvider for Params {
                async fn get_params(&self, k: u8) -> std::io::Result<ParamsProver> {
                    let dir = std::env::var("MIDNIGHT_PP").expect("MIDNIGHT_PP: the directory of bls_midnight_2p<k>");
                    ParamsProver::read(BufReader::new(File::open(format!("{dir}/bls_midnight_2p{k}"))?))
                }
            }

            /// Reads P, s and t and the witness Q, and requires P + Q and s t to be what the
            /// witness gives.
            const ADDITION: &str = r#"
                { "op": "private_input", "type": "Point<CURVE>", "guard": null, "output": "%q" },
                { "op": "add", "a": "%p", "b": "%q", "output": "%sum" },
                { "op": "private_input", "type": "Point<CURVE>", "guard": null, "output": "%expected" },
                { "op": "constrain_eq", "a": "%sum", "b": "%expected" },
                { "op": "mul", "a": "%s", "b": "%t", "output": "%st" },
                { "op": "private_input", "type": "Scalar<CURVE>", "guard": null, "output": "%product" },
                { "op": "test_eq", "a": "%st", "b": "%product", "output": "%same" },
                { "op": "assert", "cond": "%same" }"#;

            /// Reads P, s and t, and requires (s t) P + t G to be the point the witness gives.
            const MULTIPLICATION: &str = r#"
                { "op": "mul", "a": "%s", "b": "%t", "output": "%st" },
                { "op": "ec_mul", "a": "%p", "scalar": "%st", "output": "%stp" },
                { "op": "ec_mul_generator", "scalar": "%t", "output": "%tg" },
                { "op": "add", "a": "%stp", "b": "%tg", "output": "%sum" },
                { "op": "private_input", "type": "Point<CURVE>", "guard": null, "output": "%expected" },
                { "op": "constrain_eq", "a": "%sum", "b": "%expected" }"#;

            fn program(curve: &str, instructions: &str) -> IrSource {
                let source = r#"{
                    "version": { "major": MAJOR, "minor": 0 },
                    "inputs": [
                        { "name": "%p", "type": "Point<CURVE>" },
                        { "name": "%s", "type": "Scalar<CURVE>" },
                        { "name": "%t", "type": "Scalar<CURVE>" }
                    ],
                    "outputs": [],
                    "do_communications_commitment": false,
                    "instructions": [INSTRUCTIONS]
                }"#;
                let source = source.replace("MAJOR", stringify!($major)).replace("INSTRUCTIONS", instructions);
                IrSource::load(source.replace("CURVE", curve).as_bytes()).expect("the IR loads")
            }

            /// P, Q, s and t. The scalars are as wide as the group's order.
            fn values<G: Group>() -> (G, G, G::Scalar, G::Scalar) {
                let point = |n: u64| G::generator() * G::Scalar::from(n).invert().unwrap();
                (point(7), point(13), -G::Scalar::from(5), G::Scalar::from(11).invert().unwrap())
            }

            fn encode(values: &[IrValue]) -> Vec<Fr> {
                let elements = values.iter().flat_map(encode_offcircuit);
                elements.map(|x| x.try_into().expect("a field element")).collect()
            }

            /// GPU MSMs and NTTs of this line so far.
            #[cfg(feature = "gpu")]
            fn line_work() -> [u64; 2] {
                use $proofs::gpu_accel::backend::{diag::{OpKind, gpu_op_count}, line_id};
                [OpKind::Msm, OpKind::Ntt].map(|kind| gpu_op_count(line_id(), kind))
            }

            /// Requires the proof made since `before` to have run where the device mode says.
            #[cfg(feature = "gpu")]
            fn check_device(before: [u64; 2], k: u8) {
                use $proofs::gpu_accel::backend::{
                    config::{DeviceType, device_type, min_gpu_size, min_ntt_gpu_size},
                    diag::backend_load_count,
                };
                let after = line_work();
                let [msm, ntt] = [0, 1].map(|i| after[i] - before[i]);
                match device_type() {
                    DeviceType::Cpu => assert_eq!(backend_load_count(), 0, "CPU mode loaded the GPU backend"),
                    device if device == DeviceType::Gpu || 1usize << k >= min_gpu_size().max(min_ntt_gpu_size()) => {
                        assert!(msm > 0 && ntt > 0, "{msm} GPU MSMs and {ntt} GPU NTTs")
                    }
                    _ => eprintln!("k={k} is below this machine's crossovers: Auto proves it on the CPU"),
                }
            }

            /// Proves the program and checks the proof: against `digest`, where its bytes are a
            /// function of the inputs.
            async fn prove(name: &str, ir: IrSource, inputs: &[Fr], private_transcript: Vec<Fr>, digest: Option<&str>) {
                #[cfg(feature = "gpu")]
                midnight_ledger_v10::gpu::init_gpu_backend().expect("this device mode needs a usable GPU");
                let (pk, vk) = ir.keygen(&Params).await.expect("keygen");
                let preimage = ProofPreimage {
                    binding_input: 42.into(),
                    communications_commitment: None,
                    inputs: inputs.to_vec(),
                    private_transcript,
                    $($more: vec![],)?
                    public_transcript_inputs: vec![],
                    public_transcript_outputs: vec![],
                    key_location: KeyLocation(Cow::Borrowed("builtin")),
                };
                #[cfg(feature = "gpu")]
                let before = line_work();
                let (proof, pis, _skips) =
                    ir.prove(ChaCha20Rng::from_seed([42; 32]), &Params, pk, &preimage).await.expect("prove");
                #[cfg(feature = "gpu")]
                check_device(before, ir.k());

                vk.verify(&PARAMS_VERIFIER, &proof, pis.into_iter()).expect("the verifying key accepts the proof");
                let found = blake2b_simd::Params::new().hash_length(32).hash(&proof.$bytes).to_hex();
                eprintln!("[{}] {name}: k={}, {} bytes, {}", stringify!($line), ir.k(), proof.$bytes.len(), found.as_str());
                if let Some(digest) = digest {
                    assert_eq!(found.as_str(), digest, "{name}: the proof bytes differ from the CPU's");
                }
            }

            $(
                #[tokio::test]
                async fn $test() {
                    let (p, q, s, t) = values::<$group>();
                    let g = <$group>::generator();
                    let inputs = encode(&[IrValue::$point(p), IrValue::$scalar(s), IrValue::$scalar(t)]);
                    let added = encode(&[IrValue::$point(q), IrValue::$point(p + q), IrValue::$scalar(s * t)]);
                    prove(concat!($name, ", addition"), program($name, ADDITION), &inputs, added, $added).await;
                    let multiplied = encode(&[IrValue::$point(p * (s * t) + g * t)]);
                    let ir = program($name, MULTIPLICATION);
                    prove(concat!($name, ", multiplication"), ir, &inputs, multiplied, $multiplied).await;
                }
            )*
        }
    };
}

curves! {
    zkir_3, zkir 3, zkir_v3, transient_crypto_3, midnight_curves_v2, midnight_proofs_v2, proof.0;
    secp256k1: "Secp256k1", midnight_curves_v2::k256::K256, Secp256k1Point, Secp256k1Scalar, Some("6003426d98ad1999fc4a734464141c607c1adbd4f426bfc7ae600f63fd7812c5"), None;
    p256: "Secp256r1", midnight_curves_v2::p256::P256, Secp256r1Point, Secp256r1Scalar, Some("7e5c20203aecfc34db1c970b6ffd1386091964cfc0bca383b2b60418a4e08430"), None;
    curve25519: "Curve25519", midnight_curves_v2::curve25519::Curve25519Subgroup, Curve25519Point, Curve25519Scalar, Some("c8ffa6c71a7a0f455c665deea96f2ed32713545302ac368aa76db77f9eb94f5c"), Some("2f1f45f33e289d88ee4dfe8cefeb5eed48dedf079068a14f77ed7ee151598c95");
    jubjub: "Jubjub", midnight_curves_v2::JubjubSubgroup, JubjubPoint, JubjubScalar, Some("3fbb2018ee775ee9b2de9bd71e08de0303a76eb91c2d2acb68274321b2668c30"), Some("762e5b07e00c32eb8d12149664081702261a0102d47812d4433531e5fd4440c9");
}

curves! {
    zkir_4, zkir 4, zkir_v4, transient_crypto, midnight_curves, midnight_proofs, proof.bytes, inner_proofs;
    secp256k1: "Secp256k1", midnight_curves::k256::K256, Secp256k1Point, Secp256k1Scalar, Some("9366c70d7097a6324ce920abc50b9b0a9201d411a2129863a01d217ae5f7f097"), None;
    p256: "Secp256r1", midnight_curves::p256::P256, Secp256r1Point, Secp256r1Scalar, Some("510e35e202fcb7faa96d2a1be14861a08c22573639de2c1beb30007a43932063"), None;
    curve25519: "Curve25519", midnight_curves::curve25519::Curve25519Subgroup, Curve25519Point, Curve25519Scalar, Some("d725896937d4c1aed1796c1cae05cfbc632d3c66a1a67616b24d4fdaceb6f00e"), Some("06ae230685e0e910b6ef12d8981b4209013a8e8a65e4918f5fd5a079cb3a1d93");
    jubjub: "Jubjub", midnight_curves::JubjubSubgroup, JubjubPoint, JubjubScalar, Some("99a6efaf5d089b3019d006be5d8792ab2d2044513d34d46d8e27da854edd0e02"), Some("1ded073b13b3bcc87899e477893771b362d0f4c4d2d0bf871a2489a98193326f");
}
