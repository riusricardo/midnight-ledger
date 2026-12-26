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

use std::sync::Arc;

use rand::rngs::OsRng;
#[allow(unused_imports)]
use serialize::{peek_tag, tagged_deserialize};
use std::io::{self, Cursor};
use transient_crypto::proofs::{
    KeyLocation, Proof, ProofPreimage, ProvingError, ProvingKeyMaterial, Resolver, Zkir,
};
use zkir as zkir_v2;

use crate::endpoints::prover_params;
use crate::worker_pool::WorkError;

/// A proving error as its job's error. A GPU failure (GPU builds: nothing
/// computes a failed GPU operation on the CPU instead) is the server's fault and
/// keeps its kind; any other proving error is reported as bad input.
pub(crate) fn prove_error(error: ProvingError) -> WorkError {
    match zkir_v2::gpu_failure(&error) {
        Some(failure) => {
            tracing::error!("a proof failed on the GPU: {failure}");
            WorkError::GpuFailure(failure)
        }
        None => WorkError::BadInput(error.to_string()),
    }
}

pub(crate) fn k(request: &[u8]) -> Result<u8, String> {
    let tag = peek_tag(&mut std::io::Cursor::new(request)).map_err(|e| e.to_string())?;
    match tag.as_str() {
        "ir-source[v2]" | "ir-source[v2-generic]" => {
            let ir_v2 = zkir_v2::IrSource::load_from_tagged(Cursor::new(request))
                .map_err(|e| e.to_string())?;
            Ok(ir_v2.k())
        }
        "ir-source[v3-generic]" => {
            let ir_v3 =
                tagged_deserialize::<zkir_v3::IrSource>(request).map_err(|e| e.to_string())?;
            Ok(ir_v3.k())
        }
        _ => Err(format!("Unsupported ZKIR tag: '{tag}'")),
    }
}

pub(crate) fn check(ppi: Arc<ProofPreimage>, ir: &[u8]) -> Result<Vec<Option<usize>>, String> {
    let tag = peek_tag(&mut std::io::Cursor::new(ir)).map_err(|e| e.to_string())?;
    match tag.as_str() {
        "ir-source[v2]" | "ir-source[v2-generic]" => {
            let ir_v2 =
                zkir_v2::IrSource::load_from_tagged(Cursor::new(ir)).map_err(|e| e.to_string())?;
            ppi.check(&ir_v2).map_err(|e| e.to_string())
        }
        "ir-source[v3-generic]" => {
            let ir_v3 = tagged_deserialize::<zkir_v3::IrSource>(ir).map_err(|e| e.to_string())?;
            ppi.check(&ir_v3).map_err(|e| e.to_string())
        }
        _ => Err(format!("Unsupported ZKIR tag: '{tag}'")),
    }
}

/// Resolves every location to the keys it holds.
struct Keys<'a>(&'a ProvingKeyMaterial);

impl Resolver for Keys<'_> {
    async fn resolve_key(&self, _: KeyLocation) -> io::Result<Option<ProvingKeyMaterial>> {
        Ok(Some(self.0.clone()))
    }
}

/// Proves `ppi` against `keys`: the request's own, or a built-in circuit's.
pub(crate) async fn prove(
    ppi: Arc<ProofPreimage>,
    keys: &ProvingKeyMaterial,
) -> Result<(Proof, Vec<Option<usize>>), WorkError> {
    let resolver = &Keys(keys);
    let ir_source = &keys.ir_source[..];
    let bad_input = |e: &dyn std::fmt::Display| WorkError::BadInput(e.to_string());
    let tag = peek_tag(&mut std::io::Cursor::new(ir_source)).map_err(|e| bad_input(&e))?;
    match tag.as_str() {
        "ir-source[v2]" | "ir-source[v2-generic]" => {
            let ir = zkir_v2::IrSource::load_from_tagged(Cursor::new(ir_source))
                .map_err(|e| bad_input(&e))?;
            // Use LocalProvingProvider for v2 IRs to handle V0/V1 backward compat routing.
            use base_crypto::rng::SplittableRng;
            use transient_crypto::proofs::ProvingProvider;

            let mut provider = zkir_v2::LocalProvingProvider {
                rng: OsRng.split(),
                resolver,
                params: prover_params(),
            };
            let proof = provider
                .split()
                .prove(&ppi, None)
                .await
                .map_err(prove_error)?;
            let skips = ppi.check(&ir).map_err(|e| bad_input(&e))?;
            Ok((proof, skips))
        }
        "ir-source[v3-generic]" => {
            //let ir_source = tagged_deserialize::<zkir_v3::IrSource>(ir_source).map_err(|e| e.to_string())?;
            ppi.prove::<zkir_v3::IrSource>(OsRng, prover_params(), resolver)
                .await
                .map_err(prove_error)
        }
        _ => Err(bad_input(&format!("Unsupported ZKIR tag: '{tag}'"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A proving error that is no GPU failure stays the request's, with its text.
    #[test]
    fn another_proving_error_is_bad_input() {
        let error = prove_error(ProvingError::msg(
            "the witness does not satisfy the circuit",
        ));
        assert_eq!(
            error,
            WorkError::BadInput("the witness does not satisfy the circuit".into())
        );
    }
}
