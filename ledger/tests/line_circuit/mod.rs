// This file is part of midnight-ledger.
// Copyright (C) Midnight Foundation
// SPDX-License-Identifier: Apache-2.0

//! One circuit proved on each of the three midnight-proofs lines the ledger
//! links, with the prover entry the ledger's pipelines call
//! (`midnight_proofs::plonk::create_proof` over KZG), and its proofs checked with
//! BLST alone. Shared by `gpu_lines` and `gpu_ksweep` (`mod line_circuit;`).
#![allow(dead_code)] // each test binary uses part of it

use rand_chacha::ChaCha8Rng;

/// A midnight-proofs line. The circuit fills half of a domain of 2^k rows in
/// eight advice columns, so the polynomials have the domain's size. Its gates
/// are not identically zero (a2 = a0 * a1, and a3 on the next row = a3 + a0)
/// and a copy constraint ties a4 to a0, so the quotient, the extended-domain
/// NTTs and the quotient's evaluation must be right for a proof to verify.
pub trait Line {
    const NAME: &'static str;
    /// The line's id in the CUDA backend.
    const ID: usize;
    type Params: Sync;
    type Key: Sync;

    fn params(k: u32, rng: &mut ChaCha8Rng) -> Self::Params;
    fn keygen(params: &Self::Params, k: u32) -> Self::Key;
    fn prove(params: &Self::Params, key: &Self::Key, k: u32, rng: &mut ChaCha8Rng) -> Vec<u8>;
    /// The verifier's pairing equation with both of its MSMs evaluated by BLST:
    /// independent of the GPU, where the library verifier's MSMs may run.
    fn accepted_by_blst(params: &Self::Params, key: &Self::Key, proof: &[u8]) -> bool;
    /// The library verifier.
    fn verifies(params: &Self::Params, key: &Self::Key, proof: &[u8]) -> bool;
    /// The line's KZG commitments to a random polynomial, from its values and
    /// from its coefficients (through the domain's inverse NTT), and BLST's, as
    /// compressed points.
    fn commitments(k: u32, rng: &mut ChaCha8Rng) -> ([Vec<u8>; 2], Vec<u8>);
}

/// `Line` for the crates `$proofs` / `$curves`, whose interfaces differ in the
/// functions the expansion site defines: `create_proof_kzg`, `prepare_kzg`,
/// `split_guard` and `commit_both_forms`.
macro_rules! impl_line {
    ($line:ident, $name:literal, $id:literal) => {
        use super::Line;
        use blake2b_simd::State as Blake2bState;
        use curves::pairing::group::ff::Field as _;
        use curves::pairing::group::{Curve as _, Group as _, GroupEncoding as _};
        use curves::pairing::{MillerLoopResult as _, MultiMillerLoop as _};
        use curves::{Bls12, Fq, G1Projective, G2Prepared};
        use proofs::{
            circuit::{Layouter, SimpleFloorPlanner, Value},
            plonk::{
                Advice, Circuit, Column, ConstraintSystem, Constraints, Error, ProvingKey,
                Selector, keygen_pk, keygen_vk,
            },
            poly::{
                EvaluationDomain, Rotation,
                commitment::Guard as _,
                kzg::{KZGCommitmentScheme, msm::DualMSM, params::ParamsKZG},
            },
            transcript::{CircuitTranscript, Transcript as _},
        };
        use rand_chacha::ChaCha8Rng;

        type Kzg = KZGCommitmentScheme<Bls12>;

        /// The witness of column `col` at `row`; a3 is the sum of a0 over the rows
        /// before.
        fn witness(col: usize, row: usize) -> Fq {
            let (a0, a1) = (Fq::from(row as u64 + 1), Fq::from(row as u64 + 2));
            match col {
                0 | 4 => a0,
                1 => a1,
                2 => a0 * a1,
                3 => Fq::from((row * (row + 1) / 2) as u64),
                _ => Fq::from((row + col + 1) as u64),
            }
        }

        #[derive(Clone)]
        struct DomainFillingCircuit {
            k: u32,
        }

        #[derive(Clone, Debug)]
        struct DomainFillingConfig {
            advice: Vec<Column<Advice>>,
            selector: Selector,
        }

        impl Circuit<Fq> for DomainFillingCircuit {
            type Config = DomainFillingConfig;
            type FloorPlanner = SimpleFloorPlanner;
            // `circuit-params` is on in every ledger build (midnight-circuits and
            // midnight-zk-stdlib enable it on every line).
            type Params = ();

            fn without_witnesses(&self) -> Self {
                self.clone()
            }

            fn configure(meta: &mut ConstraintSystem<Fq>) -> Self::Config {
                let advice: Vec<_> = (0..8).map(|_| meta.advice_column()).collect();
                let selector = meta.selector();
                meta.enable_equality(advice[0]);
                meta.enable_equality(advice[4]);
                meta.create_gate("domain_fill", |vc| {
                    let [a0, a1, a2, a3] =
                        [0, 1, 2, 3].map(|i| vc.query_advice(advice[i], Rotation::cur()));
                    let a3_next = vc.query_advice(advice[3], Rotation::next());
                    Constraints::with_selector(
                        selector,
                        vec![a2 - a0.clone() * a1, a3_next - a3 - a0],
                    )
                });
                DomainFillingConfig { advice, selector }
            }

            fn synthesize(
                &self,
                config: Self::Config,
                mut layouter: impl Layouter<Fq>,
            ) -> Result<(), Error> {
                layouter.assign_region(
                    || "domain_fill",
                    |mut region| {
                        let rows = 1usize << (self.k - 1);
                        for row in 0..rows {
                            config.selector.enable(&mut region, row)?;
                            let mut cells = Vec::with_capacity(config.advice.len());
                            for (col, column) in config.advice.iter().enumerate() {
                                cells.push(region.assign_advice(
                                    || format!("a[{col}][{row}]"),
                                    *column,
                                    row,
                                    || Value::known(witness(col, row)),
                                )?);
                            }
                            if row == 0 {
                                region.constrain_equal(cells[0].cell(), cells[4].cell())?;
                            }
                        }
                        // The rotation reads a3 one row past the last constrained row.
                        region.assign_advice(
                            || "a[3] after the last row",
                            config.advice[3],
                            rows,
                            || Value::known(witness(3, rows)),
                        )?;
                        Ok(())
                    },
                )
            }
        }

        pub struct $line;

        impl Line for $line {
            const NAME: &'static str = $name;
            const ID: usize = $id;
            type Params = ParamsKZG<Bls12>;
            type Key = ProvingKey<Fq, Kzg>;

            fn params(k: u32, rng: &mut ChaCha8Rng) -> Self::Params {
                ParamsKZG::unsafe_setup(k, rng)
            }

            fn keygen(params: &Self::Params, k: u32) -> Self::Key {
                let circuit = DomainFillingCircuit { k };
                let vk = keygen_vk::<_, Kzg, _>(params, &circuit).expect("keygen_vk");
                keygen_pk(vk, &circuit).expect("keygen_pk")
            }

            fn prove(
                params: &Self::Params,
                key: &Self::Key,
                k: u32,
                rng: &mut ChaCha8Rng,
            ) -> Vec<u8> {
                let mut transcript = CircuitTranscript::<Blake2bState>::init();
                create_proof_kzg(
                    params,
                    key,
                    DomainFillingCircuit { k },
                    rng,
                    &mut transcript,
                )
                .expect("create_proof");
                transcript.finalize()
            }

            fn accepted_by_blst(params: &Self::Params, key: &Self::Key, proof: &[u8]) -> bool {
                let guard = prepare_kzg(key, proof);
                let [left, right] = split_guard(&guard)
                    .map(|(scalars, bases)| G1Projective::multi_exp(&bases, &scalars).to_affine());
                let s_g2 = G2Prepared::from(params.s_g2().to_affine());
                let n_g2 = G2Prepared::from((-params.g2()).to_affine());
                bool::from(
                    Bls12::multi_miller_loop(&[(&left, &s_g2), (&right, &n_g2)])
                        .final_exponentiation()
                        .is_identity(),
                )
            }

            fn verifies(params: &Self::Params, key: &Self::Key, proof: &[u8]) -> bool {
                prepare_kzg(key, proof)
                    .verify(&params.verifier_params())
                    .is_ok()
            }

            fn commitments(k: u32, rng: &mut ChaCha8Rng) -> ([Vec<u8>; 2], Vec<u8>) {
                let params = Self::params(k, rng);
                let domain = EvaluationDomain::<Fq>::new(1, k);
                let mut values = domain.empty_lagrange();
                values.iter_mut().for_each(|v| *v = Fq::random(&mut *rng));
                let scalars: Vec<Fq> = values.iter().copied().collect();
                // Affine points on 0.9.x, projective ones on the lines before.
                let bases = params.g_lagrange().iter().map(|&b| b.into());
                let blst = G1Projective::multi_exp(&bases.collect::<Vec<_>>(), &scalars);
                let bytes = |p: G1Projective| p.to_affine().to_bytes().as_ref().to_vec();
                (
                    commit_both_forms(&params, &domain, values).map(bytes),
                    bytes(blst),
                )
            }
        }
    };
}

/// midnight-proofs 0.9.x (IR v4: every built-in circuit), backend line v04.
mod v0_9 {
    use midnight_curves as curves;
    use midnight_proofs as proofs;
    use midnight_proofs::poly::{
        FftDomain, LagrangeCoeff, Polynomial, PolynomialLabel,
        commitment::PolynomialCommitmentScheme, kzg::commitment::KZGMultiCommitment,
    };

    impl_line!(Proofs09, "midnight-proofs 0.9.x", 2);

    // One circuit, without instances: no slice per circuit.
    fn create_proof_kzg(
        params: &ParamsKZG<Bls12>,
        key: &ProvingKey<Fq, Kzg>,
        circuit: DomainFillingCircuit,
        rng: &mut ChaCha8Rng,
        transcript: &mut CircuitTranscript<Blake2bState>,
    ) -> Result<(), Error> {
        proofs::plonk::create_proof::<_, Kzg, _, _>(params, key, &circuit, 0, &[], transcript, rng)
    }

    fn prepare_kzg(key: &ProvingKey<Fq, Kzg>, proof: &[u8]) -> DualMSM<Bls12> {
        let mut transcript = CircuitTranscript::<Blake2bState>::init_from_bytes(proof);
        proofs::plonk::prepare::<_, Kzg, _>(key.get_vk(), &[], &[], &mut transcript)
            .expect("prepare")
    }

    // (label, scalar, base) terms.
    fn split_guard(guard: &DualMSM<Bls12>) -> [(Vec<Fq>, Vec<G1Projective>); 2] {
        let (left, right) = guard.split();
        [left, right].map(|terms| terms.into_iter().map(|(_, s, b)| (*s, *b)).unzip())
    }

    fn commit_both_forms(
        params: &ParamsKZG<Bls12>,
        domain: &EvaluationDomain<Fq>,
        values: Polynomial<Fq, LagrangeCoeff>,
    ) -> [G1Projective; 2] {
        let label = || PolynomialLabel::Advice(0);
        let point = |c: KZGMultiCommitment<Bls12>| *c.0[0].as_point();
        let from_values = point(Kzg::commit(params, &values, label()));
        let coefficients = FftDomain::new(domain).lagrange_to_coeff(values);
        [
            from_values,
            point(Kzg::commit(params, &coefficients, label())),
        ]
    }
}

/// `commit_both_forms` and `prepare_kzg` of the lines before 0.9.
macro_rules! before_0_9 {
    () => {
        fn prepare_kzg(key: &ProvingKey<Fq, Kzg>, proof: &[u8]) -> DualMSM<Bls12> {
            let mut transcript = CircuitTranscript::<Blake2bState>::init_from_bytes(proof);
            proofs::plonk::prepare::<_, Kzg, _>(key.get_vk(), &[&[]], &[&[]], &mut transcript)
                .expect("prepare")
        }

        fn commit_both_forms(
            params: &ParamsKZG<Bls12>,
            domain: &EvaluationDomain<Fq>,
            values: proofs::poly::Polynomial<Fq, proofs::poly::LagrangeCoeff>,
        ) -> [G1Projective; 2] {
            use proofs::poly::commitment::PolynomialCommitmentScheme as _;
            let from_values = Kzg::commit_lagrange(params, &values);
            let coefficients = domain.lagrange_to_coeff(values);
            [from_values, Kzg::commit(params, &coefficients)]
        }
    };
}

/// midnight-proofs 0.8.x (IR v2.2 and v3), backend line v03.
mod v0_8 {
    use midnight_curves_v2 as curves;
    use midnight_proofs_v2 as proofs;

    impl_line!(Proofs08, "midnight-proofs 0.8.x", 1);
    before_0_9!();

    // One circuit, whose instances are one empty slice.
    fn create_proof_kzg(
        params: &ParamsKZG<Bls12>,
        key: &ProvingKey<Fq, Kzg>,
        circuit: DomainFillingCircuit,
        rng: &mut ChaCha8Rng,
        transcript: &mut CircuitTranscript<Blake2bState>,
    ) -> Result<(), Error> {
        proofs::plonk::create_proof::<_, Kzg, _, _>(
            params,
            key,
            &[circuit],
            0,
            &[&[]],
            transcript,
            rng,
        )
    }

    // (label, scalar, base) terms.
    fn split_guard(guard: &DualMSM<Bls12>) -> [(Vec<Fq>, Vec<G1Projective>); 2] {
        let (left, right) = guard.split();
        [left, right].map(|terms| terms.into_iter().map(|(_, s, b)| (*s, *b)).unzip())
    }
}

/// midnight-proofs 0.7.x (IR v2.0 and v2.1), backend line v02.
mod v0_7 {
    use midnight_curves_v1 as curves;
    use midnight_proofs_v1 as proofs;

    impl_line!(Proofs07, "midnight-proofs 0.7.x", 0);
    before_0_9!();

    // As 0.8.x, with the rng before the transcript.
    fn create_proof_kzg(
        params: &ParamsKZG<Bls12>,
        key: &ProvingKey<Fq, Kzg>,
        circuit: DomainFillingCircuit,
        rng: &mut ChaCha8Rng,
        transcript: &mut CircuitTranscript<Blake2bState>,
    ) -> Result<(), Error> {
        proofs::plonk::create_proof::<_, Kzg, _, _>(
            params,
            key,
            &[circuit],
            0,
            &[&[]],
            rng,
            transcript,
        )
    }

    // (scalar, base) terms.
    fn split_guard(guard: &DualMSM<Bls12>) -> [(Vec<Fq>, Vec<G1Projective>); 2] {
        let (left, right) = guard.split();
        [left, right].map(|terms| terms.into_iter().map(|(s, b)| (*s, *b)).unzip())
    }
}

pub use v0_7::Proofs07;
pub use v0_8::Proofs08;
pub use v0_9::Proofs09;
