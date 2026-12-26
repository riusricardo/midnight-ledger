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

// A prover key is read from its bytes once per process and shared after that; one
// that cannot be read keeps its bytes. Checked with a circuit type whose "key" is
// the bytes themselves.

use midnight_transient_crypto::curve::Fr;
use midnight_transient_crypto::proofs::{
    ParamsProverProvider, Proof, ProofPreimage, ProverKey, ProvingError, VerifierKey, Zkir,
};
use rand::{CryptoRng, Rng};
use serialize::{Deserializable, Serializable};
use std::io::{self, Read, Seek, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Keys read so far. The tests of this file count the reads of keys nothing else
/// reads, one after the other in one test.
static READS: AtomicUsize = AtomicUsize::new(0);

#[derive(Debug)]
struct Bytes;

impl Zkir for Bytes {
    type ProverKey = Vec<u8>;

    fn read_raw_pk(mut reader: impl Read) -> io::Result<Vec<u8>> {
        READS.fetch_add(1, Ordering::SeqCst);
        let mut key = Vec::new();
        reader.read_to_end(&mut key)?;
        if key.starts_with(b"unreadable") {
            return Err(io::Error::other("this key cannot be read"));
        }
        Ok(key)
    }
    fn write_raw_pk(mut writer: impl Write, pk: &Vec<u8>) -> io::Result<()> {
        writer.write_all(pk)
    }

    fn check(&self, _: &ProofPreimage) -> Result<Vec<Option<usize>>, ProvingError> {
        unimplemented!()
    }
    async fn prove(
        &self,
        _: impl Rng + CryptoRng,
        _: &impl ParamsProverProvider,
        _: ProverKey<Self>,
        _: &ProofPreimage,
    ) -> Result<(Proof, Vec<Fr>, Vec<Option<usize>>), ProvingError> {
        unimplemented!()
    }
    fn k(&self) -> u8 {
        unimplemented!()
    }
    async fn keygen_vk(&self, _: &impl ParamsProverProvider) -> Result<VerifierKey, ProvingError> {
        unimplemented!()
    }
    async fn keygen(
        &self,
        _: &impl ParamsProverProvider,
    ) -> Result<(ProverKey<Self>, VerifierKey), ProvingError> {
        unimplemented!()
    }
    fn load_ir_from_tagged(_: impl Read + Seek) -> io::Result<Self> {
        unimplemented!()
    }
    fn load_prover_key_from_tagged(_: impl Read + Seek) -> io::Result<ProverKey<Self>> {
        unimplemented!()
    }
}

/// A prover key as it arrives: its length and its bytes.
fn arrive(key: &[u8]) -> ProverKey<Bytes> {
    let mut data = Vec::new();
    key.to_vec().serialize(&mut data).unwrap();
    Deserializable::deserialize(&mut &data[..], 0).unwrap()
}

fn bytes_of(key: &ProverKey<Bytes>) -> Vec<u8> {
    let mut data = Vec::new();
    key.serialize(&mut data).unwrap();
    Deserializable::deserialize(&mut &data[..], 0).unwrap()
}

#[test]
fn a_key_is_read_once_and_shared() {
    let (first, other) = (vec![1; 5000], vec![2; 5000]);

    // Two that arrive before either is read: the second finds the first's.
    let (a, b) = (arrive(&first), arrive(&first));
    let read = a.init().unwrap();
    assert_eq!(*read, first);
    assert_eq!(READS.load(Ordering::SeqCst), 1);
    assert!(Arc::ptr_eq(&read, &b.init().unwrap()));
    assert!(Arc::ptr_eq(&read, &a.init().unwrap()));
    // One that arrives after.
    assert!(Arc::ptr_eq(&read, &arrive(&first).init().unwrap()));
    assert_eq!(READS.load(Ordering::SeqCst), 1);

    // Another key is not mistaken for it.
    assert_eq!(*arrive(&other).init().unwrap(), other);
    assert_eq!(READS.load(Ordering::SeqCst), 2);

    // A key that cannot be read says why once, is not read again, and keeps its bytes.
    let bad = b"unreadable, and long enough to be recognized".to_vec();
    let key = arrive(&bad);
    let error = key.init().unwrap_err().to_string();
    assert!(error.contains("this key cannot be read"), "{error}");
    assert!(key.init().is_err());
    assert_eq!(READS.load(Ordering::SeqCst), 3);
    assert_eq!(bytes_of(&key), bad);
    // Nor is its failure remembered for the next one that arrives.
    assert!(arrive(&bad).init().is_err());
    assert_eq!(READS.load(Ordering::SeqCst), 4);
}
