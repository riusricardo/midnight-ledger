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

//! The built-in circuits' keys, kept in memory.
//!
//! The data provider checks a file's hash whenever it reads the file. A proof of a
//! built-in circuit needs three files, its prover key the largest, so they are read
//! and checked the first time a circuit is proven and served from memory after that.

use crate::endpoints::PUBLIC_PARAMS;
use crate::worker_pool::WorkError;
use base_crypto::data_provider::{FetchMode, MidnightDataProvider, OutputMode};
use ledger::dust::DustResolver;
use ledger::prove::Resolver;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use transient_crypto::proofs::{KeyLocation, ProvingKeyMaterial, Resolver as _};

/// The keys read so far. Only a built-in circuit's location gets an entry.
static KEYS: Mutex<BTreeMap<KeyLocation, Arc<ProvingKeyMaterial>>> = Mutex::new(BTreeMap::new());

fn keys() -> MutexGuard<'static, BTreeMap<KeyLocation, Arc<ProvingKeyMaterial>>> {
    KEYS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The keys of the built-in circuit at `location`.
pub(crate) async fn built_in_keys(
    location: &KeyLocation,
) -> Result<Arc<ProvingKeyMaterial>, WorkError> {
    if let Some(known) = keys().get(location) {
        return Ok(known.clone());
    }
    // Read without the lock held. Two jobs asking first at the same time both read
    // the files, and both go on with the keys recorded first.
    let read = read_keys(location).await?;
    Ok(keys()
        .entry(location.clone())
        .or_insert_with(|| Arc::new(read))
        .clone())
}

async fn read_keys(location: &KeyLocation) -> Result<ProvingKeyMaterial, WorkError> {
    let resolver = Resolver::new(
        PUBLIC_PARAMS.clone(),
        DustResolver(
            MidnightDataProvider::new(
                FetchMode::OnDemand,
                OutputMode::Log,
                ledger::dust::DUST_EXPECTED_FILES.to_owned(),
            )
            .expect("data provider initialization failed"),
        ),
        Box::new(|_: KeyLocation| Box::pin(std::future::ready(Ok(None)))),
    );
    resolver
        .resolve_key(location.clone())
        .await
        .map_err(|e| WorkError::BadInput(e.to_string()))?
        .ok_or_else(|| WorkError::BadInput(format!("couldn't find built-in key {}", location.0)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every built-in circuit's keys are its files', and are read once.
    #[tokio::test]
    async fn built_in_keys_are_read_once() {
        for name in [
            "midnight/zswap/spend",
            "midnight/zswap/output",
            "midnight/zswap/sign",
            "midnight/dust/spend",
        ] {
            let location = KeyLocation(name.into());
            let first = built_in_keys(&location).await.expect(name);
            let files = read_keys(&location).await.expect(name);
            assert!(first.prover_key == files.prover_key, "{name}");
            assert!(first.verifier_key == files.verifier_key, "{name}");
            assert!(first.ir_source == files.ir_source, "{name}");
            let again = built_in_keys(&location).await.expect(name);
            assert!(Arc::ptr_eq(&first, &again), "{name} was read again");
        }
    }

    /// Any other location is the request's error, and is not remembered.
    #[tokio::test]
    async fn another_location_has_no_built_in_keys() {
        let location = KeyLocation("contract/circuit".into());
        for _ in 0..2 {
            let error = built_in_keys(&location).await.err();
            let text = "couldn't find built-in key contract/circuit".to_string();
            assert_eq!(error, Some(WorkError::BadInput(text)));
        }
        assert!(!keys().contains_key(&location));
    }
}
