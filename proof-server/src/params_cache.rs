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

//! Prover parameters kept in memory between proofs (GPU builds).
//!
//! The data provider reads, checks and parses a parameter file on every
//! `get_params` call, so every proof job got a new `ParamsKZG` instance. GPU
//! builds keep per instance what they derive from the parameters (the SRS bases
//! uploaded to the device, the ledger's converted instance for circuits before
//! IR v4), so a new instance per job redid that work for every proof. This cache keeps the
//! instances of the most recently used `k` while their bases fit a byte budget
//! (`--params-cache-mib`); a budget of zero keeps none. Evicting an instance
//! releases it (and what was derived from it) once the proofs using it finish.
//! Until then the proofs that start with the same `k` share it, as they share a
//! parameter set larger than the budget: such a set is read again only when no
//! proof is using it, and its bases are on the device once, not once a worker.

use std::any::Any;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak};

use transient_crypto::proofs::{ParamsProver, ParamsProverProvider};

use crate::endpoints::PUBLIC_PARAMS;

/// The budget, in MiB, when nothing sets one (library users, tests).
pub const DEFAULT_PARAMS_CACHE_MIB: u64 = 512;

static BUDGET_BYTES: OnceLock<u64> = OnceLock::new();

/// Sets the cache's budget in MiB; only the first call counts (the binary makes
/// it at start-up, before serving).
pub fn set_budget_mib(mib: u64) {
    // Ignoring the result keeps the first setting, as documented.
    let _ = BUDGET_BYTES.set(bytes_of_mib(mib));
}

fn budget_bytes() -> u64 {
    *BUDGET_BYTES.get_or_init(|| bytes_of_mib(DEFAULT_PARAMS_CACHE_MIB))
}

/// `mib` MiB in bytes, saturating.
const fn bytes_of_mib(mib: u64) -> u64 {
    mib.saturating_mul(1 << 20)
}

/// [`PUBLIC_PARAMS`] behind the cache: the proving endpoints' parameters in GPU
/// builds.
pub(crate) static PROVER_PARAMS: ParamsCache = ParamsCache {
    entries: Mutex::new(Lru::new()),
};

/// What a [`ParamsProver`] shares, without its type, which this crate has no
/// other need to name.
type Instance = dyn Any + Send + Sync;

/// Recently used prover parameters, by `k`, within the byte budget.
pub(crate) struct ParamsCache {
    entries: Mutex<Lru<Instance>>,
}

impl ParamsCache {
    fn entries(&self) -> MutexGuard<'_, Lru<Instance>> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl ParamsProverProvider for ParamsCache {
    async fn get_params(&self, k: u8) -> io::Result<ParamsProver> {
        if let Some(params) = self.entries().get(k) {
            return Ok(params_of(params));
        }
        // Loaded without the lock held. Two workers missing the same `k` at once
        // both load it, and both go on with the instance recorded first.
        let params = PUBLIC_PARAMS.get_params(k).await?;
        let bytes = params_bytes(&params);
        let params = self.entries().insert(k, params.0, bytes, budget_bytes());
        Ok(params_of(params))
    }
}

/// The parameters of an instance the cache holds.
fn params_of(instance: Arc<Instance>) -> ParamsProver {
    ParamsProver(instance.downcast().expect("an instance is a parameter set"))
}

/// The host memory of a parameter set's bases: the coefficient and the Lagrange
/// bases and the Lagrange bases' two suffix sums, of equal length.
fn params_bytes(params: &ParamsProver) -> u64 {
    4 * std::mem::size_of_val(params.as_ref().g_lagrange()) as u64
}

/// Entries by `k`, least recently used first, within a byte budget, and what is
/// alive without being one: a value above the budget, or evicted, that a caller
/// still holds.
struct Lru<T: ?Sized> {
    entries: Vec<(u8, Arc<T>, u64)>,
    used: u64,
    /// The value last handed out for each `k`.
    live: Vec<(u8, Weak<T>)>,
}

impl<T: ?Sized> Lru<T> {
    const fn new() -> Self {
        Self {
            entries: Vec::new(),
            used: 0,
            live: Vec::new(),
        }
    }

    /// The value recorded for `k`, which becomes the most recently used, or the
    /// one a caller still holds.
    fn get(&mut self, k: u8) -> Option<Arc<T>> {
        let Some(position) = self.entries.iter().position(|(key, ..)| *key == k) else {
            let (_, live) = self.live.iter().find(|(key, _)| *key == k)?;
            return live.upgrade();
        };
        let entry = self.entries.remove(position);
        let value = entry.1.clone();
        self.entries.push(entry);
        Some(value)
    }

    /// Records `value`, `bytes` large, for `k`, and returns the value to use: the
    /// one already recorded or alive for `k`, if another caller came first, so that
    /// every caller shares one instance; otherwise `value`, kept unless it alone
    /// exceeds `budget`, after evicting the least recently used entries to make room.
    fn insert(&mut self, k: u8, value: Arc<T>, bytes: u64, budget: u64) -> Arc<T> {
        if let Some(recorded) = self.get(k) {
            return recorded;
        }
        self.live.retain(|(key, _)| *key != k);
        self.live.push((k, Arc::downgrade(&value)));
        if bytes > budget {
            return value;
        }
        // Terminates: while `used` exceeds `budget - bytes`, some entry is left.
        while self.used.saturating_add(bytes) > budget {
            let (_, _, evicted) = self.entries.remove(0);
            self.used -= evicted;
        }
        self.used += bytes;
        self.entries.push((k, value.clone(), bytes));
        value
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Instance, Lru, budget_bytes, bytes_of_mib, params_bytes, params_of, set_budget_mib,
    };
    use crate::endpoints::PUBLIC_PARAMS;
    use std::sync::Arc;
    use transient_crypto::proofs::ParamsProverProvider;

    #[test]
    fn a_budget_in_mib_is_counted_in_bytes() {
        assert_eq!(bytes_of_mib(0), 0);
        assert_eq!(bytes_of_mib(1), 1_048_576);
        assert_eq!(bytes_of_mib(256), 268_435_456);
        assert_eq!(bytes_of_mib(u64::MAX), u64::MAX);
    }

    /// The only test that reads or sets the process-wide budget.
    #[test]
    fn the_first_budget_setting_is_kept() {
        set_budget_mib(64);
        assert_eq!(budget_bytes(), 64 << 20);
        set_budget_mib(128);
        assert_eq!(budget_bytes(), 64 << 20);
    }

    /// The four bases of a parameter set read from the data provider (the files the
    /// integration tests read): 2^k points each.
    #[tokio::test]
    async fn a_parameter_set_counts_every_base() {
        let k = 10;
        let params = PUBLIC_PARAMS
            .get_params(k)
            .await
            .expect("params for k = 10");
        let point = std::mem::size_of_val(&params.as_ref().g_lagrange()[0]) as u64;
        assert_eq!(params_bytes(&params), 4 * (1u64 << k) * point);
    }

    /// What the cache holds is the instance the provider made, not a copy.
    #[tokio::test]
    async fn an_instance_is_the_parameters_it_came_from() {
        let params = PUBLIC_PARAMS
            .get_params(10)
            .await
            .expect("params for k = 10");
        let instance: Arc<Instance> = params.0.clone();
        assert!(Arc::ptr_eq(&params_of(instance).0, &params.0));
    }

    #[test]
    fn a_value_of_exactly_the_budget_is_cached() {
        let mut lru = Lru::new();
        lru.insert(13, Arc::new(13), 30, 100);
        let value = Arc::new(14);
        assert!(Arc::ptr_eq(
            &lru.insert(14, value.clone(), 100, 100),
            &value
        ));
        assert!(Arc::ptr_eq(&lru.get(14).expect("cached"), &value));
        assert_eq!(keys(&lru), [14]);
        assert_eq!(lru.used, 100);
    }

    fn keys(lru: &Lru<u8>) -> Vec<u8> {
        lru.entries.iter().map(|(k, ..)| *k).collect()
    }

    #[test]
    fn a_recorded_value_is_shared() {
        let mut lru = Lru::new();
        let first = Arc::new(13);
        let used = lru.insert(13, first.clone(), 10, 100);
        assert!(Arc::ptr_eq(&used, &first));
        assert!(Arc::ptr_eq(&lru.get(13).expect("recorded"), &first));
        // A later load of the same k goes on with the instance recorded first.
        let second = Arc::new(13);
        assert!(Arc::ptr_eq(&lru.insert(13, second, 10, 100), &first));
        assert_eq!(lru.used, 10);
    }

    #[test]
    fn the_least_recently_used_are_evicted_to_fit() {
        let mut lru = Lru::new();
        for k in [13, 14, 15] {
            lru.insert(k, Arc::new(k), 30, 100);
        }
        // Touching 13 makes 14 the least recently used.
        lru.get(13);
        lru.insert(16, Arc::new(16), 30, 100);
        assert_eq!(keys(&lru), [15, 13, 16]);
        lru.insert(17, Arc::new(17), 70, 100);
        assert_eq!(keys(&lru), [16, 17]);
        assert_eq!(lru.used, 100);
        // Nobody holds it, so it is gone.
        assert!(lru.get(14).is_none());
    }

    #[test]
    fn a_value_larger_than_the_budget_is_used_uncached() {
        let mut lru = Lru::new();
        lru.insert(13, Arc::new(13), 30, 100);
        let large = Arc::new(24);
        assert!(Arc::ptr_eq(
            &lru.insert(24, large.clone(), 101, 100),
            &large
        ));
        // Nothing was evicted for it.
        assert_eq!(keys(&lru), [13]);
        // The callers that come while it is in use share it, whether they ask
        // before they load or after.
        assert!(Arc::ptr_eq(&lru.get(24).expect("in use"), &large));
        assert!(Arc::ptr_eq(&lru.insert(24, Arc::new(24), 101, 100), &large));
        // The cache does not keep it.
        drop(large);
        assert!(lru.get(24).is_none());
        let next = Arc::new(24);
        assert!(Arc::ptr_eq(&lru.insert(24, next.clone(), 101, 100), &next));
        assert!(Arc::ptr_eq(&lru.get(24).expect("in use"), &next));
        assert_eq!(lru.used, 30);
    }

    /// An evicted value that a proof still uses is not loaded a second time, and
    /// does not come back into the cache.
    #[test]
    fn an_evicted_value_in_use_is_shared() {
        let mut lru = Lru::new();
        let held = lru.insert(13, Arc::new(13), 60, 100);
        lru.insert(14, Arc::new(14), 60, 100);
        assert_eq!(keys(&lru), [14]);
        assert!(Arc::ptr_eq(&lru.get(13).expect("in use"), &held));
        assert_eq!((keys(&lru), lru.used), (vec![14], 60));
        drop(held);
        assert!(lru.get(13).is_none());
    }

    #[test]
    fn a_zero_budget_caches_nothing() {
        let mut lru = Lru::new();
        for k in [13, 14] {
            let value = Arc::new(k);
            assert!(Arc::ptr_eq(&lru.insert(k, value.clone(), 1, 0), &value));
            drop(value);
            assert!(lru.get(k).is_none());
        }
        assert_eq!(lru.used, 0);
    }
}
