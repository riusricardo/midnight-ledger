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

//! A verbose server's log (`-v`) says how large a request is and holds nothing of its
//! content, which includes the proof's private inputs, whether the server proves it or
//! refuses it. A test binary of its own: the subscriber is the process's.

use actix_web::rt;
use ledger::structure::ProofPreimageVersioned;
use midnight_proof_server::{log_filter, server, worker_pool::WorkerPool};
use rand::{SeedableRng, rngs::StdRng};
use serialize::tagged_serialize;
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use storage::db::InMemoryDB;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{Layer, Registry};
use transient_crypto::curve::Fr;
use transient_crypto::proofs::{ProofPreimage, ProvingKeyMaterial, WrappedIr};

#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl Write for Log {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn body(request: &(impl serialize::Serializable + serialize::Tagged)) -> Vec<u8> {
    let mut body = Vec::new();
    tagged_serialize(request, &mut body).expect("in-memory serialization");
    body
}

/// A Zswap output's preimage.
fn preimage() -> ProofPreimage {
    let mut rng = StdRng::seed_from_u64(0x42);
    let keys = zswap::keys::SecretKeys::from_rng_seed(&mut rng);
    let coin = coin_structure::coin::Info::new(&mut rng, 100, Default::default());
    let to = keys.coin_public_key();
    let output = zswap::Output::<_, InMemoryDB>::new(&mut rng, &coin, None, &to, None);
    (*output.expect("an output").proof).clone()
}

#[test]
fn a_verbose_log_holds_the_size_of_a_request_and_not_its_content() {
    // Before the log starts: a client making the coin logs it.
    let preimage = preimage();
    let versioned = ProofPreimageVersioned::V2(Arc::new(preimage.clone()));
    // The circuit does not consume the last private input.
    let mut wrong = preimage.clone();
    wrong.private_transcript.push(Fr::from(7));
    let wrong = ProofPreimageVersioned::V2(Arc::new(wrong));
    let requests = [
        ("check", body(&(versioned.clone(), None::<WrappedIr>)), 200),
        ("check", body(&(wrong, None::<WrappedIr>)), 400),
        (
            "prove",
            body(&(versioned, None::<ProvingKeyMaterial>, None::<Fr>)),
            200,
        ),
        (
            "k",
            b"no circuit, but the client's all the same".to_vec(),
            400,
        ),
    ];

    let log = Log::default();
    let writer = log.clone();
    let layer = tracing_subscriber::fmt::layer()
        .with_ansi(false)
        .with_writer(move || writer.clone());
    Registry::default()
        .with(layer.with_filter(log_filter(true)))
        .init();

    rt::System::new().block_on(async {
        let (server, port) = server(0, false, WorkerPool::new(1, 1, 600.0)).expect("a server");
        let handle = server.handle();
        let running = rt::spawn(server);
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(300))
            .build()
            .expect("a client");
        for (endpoint, body, status) in &requests {
            let response = client
                .post(format!("http://127.0.0.1:{port}/{endpoint}"))
                .body(body.clone())
                .send()
                .await
                .expect("an answer");
            assert_eq!(response.status(), *status, "{endpoint}");
        }
        handle.stop(true).await;
        running
            .await
            .expect("the server's task")
            .expect("the server");
    });

    let log = String::from_utf8(log.0.lock().unwrap().clone()).expect("a log in UTF-8");
    let folded = log.to_lowercase();
    let absent = |what: &str, name: &str| {
        let line = folded.lines().find(|line| line.contains(what));
        assert!(line.is_none(), "{name} in the log: {:.300}", line.unwrap());
    };
    for (endpoint, body, _) in &requests {
        let size = format!("Received a request of {} bytes", body.len());
        assert!(log.contains(&size), "{endpoint}: no \"{size}\" in the log");
        for (i, part) in body.as_chunks::<16>().0.iter().enumerate() {
            absent(&hex(part), &format!("{endpoint}: bytes from {}", 16 * i));
        }
    }
    // The private inputs, however they might be printed. Small ones (flags, amounts)
    // could be found in anything.
    let private: Vec<&Fr> = [&preimage.inputs, &preimage.private_transcript]
        .into_iter()
        .flatten()
        .filter(|x| x.as_le_bytes().iter().filter(|b| **b != 0).count() > 16)
        .collect();
    assert!(!private.is_empty());
    for x in private {
        let mut bytes = x.as_le_bytes();
        absent(&format!("{x:?}").to_lowercase(), "a private input");
        absent(&hex(&bytes), "a private input");
        bytes.reverse();
        absent(&hex(&bytes), "a private input");
    }
}
