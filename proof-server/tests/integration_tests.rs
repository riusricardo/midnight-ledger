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

#![deny(warnings)]

mod common {
    use std::sync::{LazyLock, OnceLock};
    use std::time::Duration;

    use actix_web::{dev::ServerHandle, rt};
    use midnight_proof_server::server;
    use midnight_proof_server::worker_pool::WorkerPool;
    use reqwest::Client;

    pub const DEFAULT_NUM_WORKERS: usize = 2;
    pub const DEFAULT_JOB_LIMIT: usize = 2;
    pub const REQUEST_TIMEOUT_SECS: u64 = 5;
    pub const LONG_REQUEST_TIMEOUT_SECS: u64 = 30;

    static LOGGER_INIT: OnceLock<()> = OnceLock::new();

    pub static HTTP_CLIENT: LazyLock<Client> = LazyLock::new(|| {
        Client::builder()
            .timeout(Duration::from_secs(REQUEST_TIMEOUT_SECS))
            .build()
            .expect("Failed to create HTTP client")
    });

    pub struct TestServer {
        pub handle: ServerHandle,
        pub port: u16,
        thread: std::thread::JoinHandle<()>,
    }

    impl TestServer {
        pub fn base_url(&self) -> String {
            format!("http://127.0.0.1:{}", self.port)
        }
    }

    pub fn init_logger() {
        LOGGER_INIT.get_or_init(|| {
            env_logger::init_from_env(env_logger::Env::new().default_filter_or("info"));
        });
    }

    pub fn build_client(timeout_secs: u64) -> Client {
        Client::builder()
            .timeout(Duration::from_secs(timeout_secs))
            .build()
            .expect("Failed to create HTTP client")
    }

    pub fn start_server(num_workers: usize, job_limit: usize) -> TestServer {
        start_server_impl(num_workers, job_limit, false)
    }

    pub fn start_server_with_fetch_params(
        num_workers: usize,
        job_limit: usize,
        fetch_params: bool,
    ) -> TestServer {
        start_server_impl(num_workers, job_limit, fetch_params)
    }

    fn start_server_impl(num_workers: usize, job_limit: usize, fetch_params: bool) -> TestServer {
        init_logger();

        let (tx, rx) = std::sync::mpsc::channel();

        let thread = std::thread::spawn(move || {
            rt::System::new().block_on(async move {
                let pool = WorkerPool::new(num_workers, job_limit, 600.0);
                let (srv, bound_port) =
                    server(0, fetch_params, pool).expect("Failed to start server");
                tx.send((srv.handle(), bound_port))
                    .expect("Failed to send server handle");
                srv.await.expect("Server error");
            });
        });

        let (handle, port) = rx.recv().expect("Failed to receive server handle");
        log::info!("Started test server on port {}", port);

        TestServer {
            handle,
            port,
            thread,
        }
    }

    /// Stops the server and waits for its thread, whose runtime ends only once the proofs it is
    /// still running have returned: no proof outlives the test. A test binary that exits while
    /// a proof runs on the GPU races the CUDA runtime's exit-time teardown, and the proving
    /// thread can crash.
    pub async fn stop_server(server: TestServer) {
        log::info!("Stopping server on port {}", server.port);
        server.handle.stop(false).await;
        let thread = server.thread;
        rt::task::spawn_blocking(move || thread.join().expect("Server thread panicked"))
            .await
            .expect("Failed to join the server thread");
    }
}

mod test_data {
    use std::sync::{Arc, LazyLock};

    use base_crypto::time::Timestamp;
    use coin_structure::coin;
    use ledger::structure::{
        ContractDeploy, Intent, ProofPreimageMarker, ProofPreimageVersioned, Signature,
        SignatureKind, Transaction,
    };
    use ledger::test_utilities::{Resolver, contract_operation, test_resolver};
    use onchain_runtime::state::{ContractState, StateValue, stval};
    use rand::SeedableRng;
    use rand::rngs::StdRng;
    use storage::arena::Sp;
    use storage::db::{DB, InMemoryDB};
    use storage::storage::HashMap;
    use transient_crypto::commitment::PedersenRandomness;
    use zswap::Delta;

    pub static RESOLVER: LazyLock<Resolver> = LazyLock::new(|| test_resolver("fallible"));

    pub fn create_unbalanced_zswap_tx(
        num_outputs: usize,
    ) -> Transaction<Signature, ProofPreimageMarker, PedersenRandomness, InMemoryDB> {
        let mut rng = StdRng::seed_from_u64(0x42);
        let claim_amount = 100u128;
        let sks = zswap::keys::SecretKeys::from_rng_seed(&mut rng);

        let outputs = (0..num_outputs)
            .map(|_| {
                let coin = coin::Info::new(&mut rng, claim_amount, Default::default());
                zswap::Output::new::<_>(
                    &mut rng,
                    &coin,
                    None,
                    &sks.coin_public_key(),
                    Some(sks.enc_public_key()),
                )
                .expect("Failed to create output")
            })
            .fold(storage::storage::Array::new(), |acc, out| acc.push(out));

        let deltas = [Delta {
            token_type: Default::default(),
            value: -((claim_amount * num_outputs as u128) as i128),
        }]
        .into_iter()
        .collect();

        let mut offer = zswap::Offer {
            inputs: vec![].into(),
            outputs,
            transient: vec![].into(),
            deltas,
        };
        offer.normalize();

        Transaction::new(
            "local-test",
            Default::default(),
            Some(offer),
            Default::default(),
        )
    }

    pub async fn create_contract_deploy_tx<S: SignatureKind<D>, D: DB>()
    -> Transaction<S, ProofPreimageMarker, PedersenRandomness, D> {
        let mut rng = StdRng::seed_from_u64(0x42);

        let count_op = contract_operation(&RESOLVER, "count").await;
        let contract = ContractState::new(
            stval!([(0u64), (false), (0u64)]),
            HashMap::new().insert(b"count"[..].into(), count_op),
            Default::default(),
        );

        let deploy = ContractDeploy::new(&mut rng, contract);
        let intent = Intent::empty(&mut rng, Timestamp::from_secs(3600)).add_deploy(deploy);
        let intents = HashMap::new().insert(1, intent);

        Transaction::new("local-test", intents, None, Default::default())
    }

    #[allow(deprecated)]
    pub async fn serialize_prove_tx_body() -> Vec<u8> {
        use ledger::test_utilities::serialize_request_body;
        let tx = create_contract_deploy_tx::<Signature, InMemoryDB>().await;
        serialize_request_body(&tx, &RESOLVER)
            .await
            .expect("Failed to serialize transaction")
    }

    #[allow(deprecated)]
    pub async fn serialize_zswap_body() -> Vec<u8> {
        use ledger::test_utilities::serialize_request_body;
        let tx = create_unbalanced_zswap_tx(1);
        serialize_request_body(&tx, &RESOLVER)
            .await
            .expect("Failed to serialize zswap transaction")
    }

    pub fn create_zswap_output_proof_preimage() -> ProofPreimageVersioned {
        let mut rng = StdRng::seed_from_u64(0x42);
        let sks = zswap::keys::SecretKeys::from_rng_seed(&mut rng);
        let coin = coin::Info::new(&mut rng, 100, Default::default());

        let output = zswap::Output::<_, InMemoryDB>::new(
            &mut rng,
            &coin,
            None,
            &sks.coin_public_key(),
            Some(sks.enc_public_key()),
        )
        .expect("Failed to create output");

        let ppi = (*output.proof).clone();
        ProofPreimageVersioned::V2(Arc::new(ppi))
    }
}

mod health_endpoints {
    use super::common::*;
    use std::env;

    #[tokio::test]
    async fn root_returns_ok_status() {
        let server = start_server(DEFAULT_NUM_WORKERS, DEFAULT_JOB_LIMIT);

        let response = HTTP_CLIENT
            .get(format!("{}/", server.base_url()))
            .send()
            .await
            .expect("Request failed");

        assert_eq!(response.status(), 200);

        let json: serde_json::Value = response.json().await.expect("Failed to parse JSON");
        assert_eq!(json["status"], "ok");

        stop_server(server).await;
    }

    #[tokio::test]
    async fn health_returns_ok_status() {
        let server = start_server(DEFAULT_NUM_WORKERS, DEFAULT_JOB_LIMIT);

        let response = HTTP_CLIENT
            .get(format!("{}/health", server.base_url()))
            .send()
            .await
            .expect("Request failed");

        assert_eq!(response.status(), 200);

        let json: serde_json::Value = response.json().await.expect("Failed to parse JSON");
        assert_eq!(json["status"], "ok");

        stop_server(server).await;
    }

    #[tokio::test]
    async fn version_returns_package_version() {
        let server = start_server(DEFAULT_NUM_WORKERS, DEFAULT_JOB_LIMIT);

        let response = HTTP_CLIENT
            .get(format!("{}/version", server.base_url()))
            .send()
            .await
            .expect("Request failed");

        assert_eq!(response.status(), 200);

        let version = response.text().await.expect("Failed to get response text");
        assert_eq!(version, env!("CARGO_PKG_VERSION"));

        stop_server(server).await;
    }

    #[tokio::test]
    async fn proof_versions_returns_supported_versions() {
        let server = start_server(DEFAULT_NUM_WORKERS, DEFAULT_JOB_LIMIT);

        let response = HTTP_CLIENT
            .get(format!("{}/proof-versions", server.base_url()))
            .send()
            .await
            .expect("Request failed");

        assert_eq!(response.status(), 200);

        let versions = response.text().await.expect("Failed to get response text");
        assert!(versions.contains("V2"), "Expected V2 in proof versions");

        stop_server(server).await;
    }
}

mod prove_tx_endpoint {
    use super::common::*;
    use super::test_data::*;
    use ledger::structure::{ProofMarker, Signature, Transaction};
    use rand::rngs::StdRng;
    use rand::{Rng, SeedableRng};
    use regex::Regex;
    use serialize::tagged_deserialize;
    use storage::db::InMemoryDB;
    use transient_crypto::commitment::PedersenRandomness;

    #[tokio::test]
    async fn rejects_get_requests() {
        let server = start_server(DEFAULT_NUM_WORKERS, DEFAULT_JOB_LIMIT);

        let response = HTTP_CLIENT
            .get(format!("{}/prove-tx", server.base_url()))
            .send()
            .await
            .expect("Request failed");

        assert_eq!(response.status(), 405);

        stop_server(server).await;
    }

    #[tokio::test]
    async fn rejects_empty_body() {
        let server = start_server(DEFAULT_NUM_WORKERS, DEFAULT_JOB_LIMIT);

        let response = HTTP_CLIENT
            .post(format!("{}/prove-tx", server.base_url()))
            .send()
            .await
            .expect("Request failed");

        assert_eq!(response.status(), 400);

        let error_text = response.text().await.expect("Failed to get response text");
        assert!(error_text.contains("expected header tag"));
        assert!(error_text.contains(", got ''"));

        stop_server(server).await;
    }

    #[tokio::test]
    async fn rejects_json_body() {
        let server = start_server(DEFAULT_NUM_WORKERS, DEFAULT_JOB_LIMIT);

        let response = HTTP_CLIENT
            .post(format!("{}/prove-tx", server.base_url()))
            .header("Content-Type", "application/json")
            .body(r#"{"key": "value"}"#)
            .send()
            .await
            .expect("Request failed");

        assert_eq!(response.status(), 400);

        let error_text = response.text().await.expect("Failed to get response text");
        assert!(error_text.contains("expected header tag"));

        stop_server(server).await;
    }

    #[tokio::test]
    async fn proves_valid_transaction() {
        let server = start_server(DEFAULT_NUM_WORKERS, DEFAULT_JOB_LIMIT);
        let body = serialize_prove_tx_body().await;

        let response = HTTP_CLIENT
            .post(format!("{}/prove-tx", server.base_url()))
            .body(body)
            .send()
            .await
            .expect("Request failed");

        assert_eq!(response.status(), 200);

        let bytes = response
            .bytes()
            .await
            .expect("Failed to get response bytes");
        log::info!("Proving response: {} bytes", bytes.len());

        // Verify we can deserialize the proved transaction
        let _proof: Transaction<Signature, ProofMarker, PedersenRandomness, InMemoryDB> =
            tagged_deserialize(&bytes[..]).expect("Failed to deserialize proof");

        stop_server(server).await;
    }

    /// Zswap proofs alone (no contract call), so this needs no compiled contract:
    /// the proved transaction comes back.
    #[tokio::test]
    async fn proves_a_zswap_transaction() {
        let server = start_server(DEFAULT_NUM_WORKERS, DEFAULT_JOB_LIMIT);
        let body = serialize_zswap_body().await;

        let response = build_client(LONG_REQUEST_TIMEOUT_SECS)
            .post(format!("{}/prove-tx", server.base_url()))
            .body(body)
            .send()
            .await
            .expect("Request failed");

        assert_eq!(response.status(), 200);

        let bytes = response
            .bytes()
            .await
            .expect("Failed to get response bytes");
        let _proved: Transaction<Signature, ProofMarker, PedersenRandomness, InMemoryDB> =
            tagged_deserialize(&bytes[..]).expect("Failed to deserialize the proved transaction");

        stop_server(server).await;
    }

    #[tokio::test]
    async fn rejects_repeated_body() {
        let server = start_server(DEFAULT_NUM_WORKERS, DEFAULT_JOB_LIMIT);
        let body = serialize_prove_tx_body().await;
        let doubled_body: Vec<u8> = body.iter().chain(body.iter()).copied().collect();

        let response = HTTP_CLIENT
            .post(format!("{}/prove-tx", server.base_url()))
            .body(doubled_body)
            .send()
            .await
            .expect("Request failed");

        assert_eq!(response.status(), 400);

        let error_text = response.text().await.expect("Failed to get response text");
        let pattern = Regex::new(r"^Not all bytes read deserializing '.*'; \d+ bytes remaining$")
            .expect("Invalid regex");
        assert!(
            pattern.is_match(&error_text),
            "Unexpected error message: {}",
            error_text
        );

        stop_server(server).await;
    }

    #[tokio::test]
    async fn rejects_corrupted_body() {
        let server = start_server(DEFAULT_NUM_WORKERS, DEFAULT_JOB_LIMIT);
        let mut body = serialize_prove_tx_body().await;

        let mut rng = StdRng::seed_from_u64(42);
        for _ in 0..50 {
            let idx = rng.gen_range(0..body.len());
            body[idx] = rng.r#gen();
        }

        let response = HTTP_CLIENT
            .post(format!("{}/prove-tx", server.base_url()))
            .body(body)
            .send()
            .await
            .expect("Request failed");

        assert_eq!(response.status(), 400);

        stop_server(server).await;
    }

    #[tokio::test]
    async fn handles_concurrent_requests() {
        let server = start_server(DEFAULT_NUM_WORKERS, 10);
        let body = serialize_prove_tx_body().await;

        let tasks: Vec<_> = (0..10)
            .map(|i| {
                let client = HTTP_CLIENT.clone();
                let url = format!("{}/prove-tx", server.base_url());
                let body = body.clone();

                tokio::spawn(async move {
                    let response = client.post(url).body(body).send().await?;
                    log::info!("Request {} completed with status {}", i, response.status());
                    assert_eq!(response.status(), 200);
                    Ok::<(), reqwest::Error>(())
                })
            })
            .collect();

        let results = futures::future::join_all(tasks).await;

        for result in results {
            result.expect("Task panicked").expect("Request failed");
        }

        stop_server(server).await;
    }

    #[tokio::test]
    async fn health_check_works_under_load() {
        let server = start_server(DEFAULT_NUM_WORKERS, DEFAULT_JOB_LIMIT);
        let body = serialize_zswap_body().await;

        let base_url = server.base_url();

        for _ in 0..50 {
            let client = build_client(LONG_REQUEST_TIMEOUT_SECS);
            let url = format!("{}/prove-tx", base_url);
            let body = body.clone();

            tokio::spawn(async move {
                let _ = client.post(url).body(body).send().await;
            });
        }

        tokio::time::sleep(std::time::Duration::from_millis(300)).await;

        let response = HTTP_CLIENT
            .get(format!("{}/health", server.base_url()))
            .send()
            .await
            .expect("Health check should succeed under load");

        assert_eq!(response.status(), 200);

        stop_server(server).await;
    }
}

mod ready_endpoint {
    use super::common::*;
    use super::test_data::*;
    use std::time::{Duration, Instant};

    /// What `/ready` answers while every worker proves and `pending` jobs wait.
    /// The state is waited for: on a GPU the first proofs can end before a delay
    /// long enough for the requests to arrive has passed.
    async fn ready_with_pending(base_url: &str, pending: usize) -> (u16, serde_json::Value) {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let response = HTTP_CLIENT
                .get(format!("{base_url}/ready"))
                .send()
                .await
                .expect("Request failed");
            let status = response.status().as_u16();
            let json: serde_json::Value = response.json().await.expect("Failed to parse JSON");
            if json["jobsProcessing"] == DEFAULT_NUM_WORKERS && json["jobsPending"] == pending {
                return (status, json);
            }
            assert!(
                Instant::now() < deadline,
                "never saw {pending} jobs waiting; the last answer: {status} {json}"
            );
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }

    #[tokio::test]
    async fn reports_correct_job_counts() {
        let server = start_server(DEFAULT_NUM_WORKERS, DEFAULT_JOB_LIMIT);
        let body = serialize_zswap_body().await;

        let num_requests = DEFAULT_JOB_LIMIT - 1 + DEFAULT_NUM_WORKERS;
        let base_url = server.base_url();

        for _ in 0..num_requests {
            let client = build_client(LONG_REQUEST_TIMEOUT_SECS);
            let url = format!("{}/prove-tx", base_url);
            let body = body.clone();

            tokio::spawn(async move { client.post(url).body(body).send().await });
            // In turn: a job is refused while as many wait as may.
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let pending = num_requests - DEFAULT_NUM_WORKERS;
        let (status, json) = ready_with_pending(&base_url, pending).await;
        log::info!("Ready response: {:#?}", json);

        assert_eq!(status, 200);
        assert_eq!(json["status"], "ok");

        stop_server(server).await;
    }

    #[tokio::test]
    async fn reports_busy_when_overloaded() {
        let server = start_server(DEFAULT_NUM_WORKERS, DEFAULT_JOB_LIMIT);
        let body = serialize_zswap_body().await;

        let num_requests = DEFAULT_JOB_LIMIT + DEFAULT_NUM_WORKERS;
        let base_url = server.base_url();

        for _ in 0..num_requests {
            let client = build_client(LONG_REQUEST_TIMEOUT_SECS);
            let url = format!("{}/prove-tx", base_url);
            let body = body.clone();

            tokio::spawn(async move { client.post(url).body(body).send().await });
            // In turn: a job is refused while as many wait as may.
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let pending = num_requests - DEFAULT_NUM_WORKERS;
        let (status, json) = ready_with_pending(&base_url, pending).await;

        assert_eq!(status, 503);
        assert_eq!(json["status"], "busy");

        stop_server(server).await;
    }

    #[tokio::test]
    async fn zero_capacity_allows_unlimited_jobs() {
        let server = start_server(DEFAULT_NUM_WORKERS, 0);
        let body = serialize_prove_tx_body().await;

        let base_url = server.base_url();
        let mut tasks = Vec::new();

        for _ in 0..10 {
            let client = HTTP_CLIENT.clone();
            let url = format!("{}/prove-tx", base_url);
            let body = body.clone();

            let task = tokio::spawn(async move {
                let response = client.post(url).body(body).send().await?;
                assert_eq!(response.status(), 200);
                Ok::<(), reqwest::Error>(())
            });
            tasks.push(task);
        }

        let response = HTTP_CLIENT
            .get(format!("{}/ready", server.base_url()))
            .send()
            .await
            .expect("Request failed");

        assert_eq!(response.status(), 200);

        let json: serde_json::Value = response.json().await.expect("Failed to parse JSON");
        assert_eq!(json["status"], "ok");
        assert_eq!(json["jobCapacity"], 0);

        for task in tasks {
            task.await.expect("Task panicked").expect("Request failed");
        }

        stop_server(server).await;
    }
}

mod k_endpoint {
    use super::common::*;
    use serialize::tagged_serialize;
    use transient_crypto::proofs::Zkir;
    use zkir as zkir_v2;

    fn create_minimal_ir_source() -> zkir_v2::IrSource {
        zkir_v2::IrSource {
            version: zkir_v2::IrMinorVersion::V0,
            num_inputs: 1,
            do_communications_commitment: false,
            instructions: std::sync::Arc::new(vec![]),
        }
    }

    #[tokio::test]
    async fn returns_k_value_for_valid_ir() {
        let server = start_server(DEFAULT_NUM_WORKERS, DEFAULT_JOB_LIMIT);

        let ir = create_minimal_ir_source();
        let expected_k = ir.k();

        let mut body = Vec::new();
        tagged_serialize(&ir, &mut body).expect("Failed to serialize IR");

        let response = HTTP_CLIENT
            .post(format!("{}/k", server.base_url()))
            .body(body)
            .send()
            .await
            .expect("Request failed");

        assert_eq!(response.status(), 200);

        let k_str = response.text().await.expect("Failed to get response text");
        let k: u8 = k_str.parse().expect("Failed to parse k value");
        assert_eq!(k, expected_k, "K value mismatch");

        stop_server(server).await;
    }

    #[tokio::test]
    async fn rejects_empty_body() {
        let server = start_server(DEFAULT_NUM_WORKERS, DEFAULT_JOB_LIMIT);

        let response = HTTP_CLIENT
            .post(format!("{}/k", server.base_url()))
            .send()
            .await
            .expect("Request failed");

        assert_eq!(response.status(), 400);

        stop_server(server).await;
    }

    #[tokio::test]
    async fn rejects_invalid_ir_format() {
        let server = start_server(DEFAULT_NUM_WORKERS, DEFAULT_JOB_LIMIT);

        let response = HTTP_CLIENT
            .post(format!("{}/k", server.base_url()))
            .body(vec![0u8; 100])
            .send()
            .await
            .expect("Request failed");

        assert_eq!(response.status(), 400);

        let error_text = dbg!(response.text().await.expect("Failed to get response text"));
        assert!(
            error_text.contains("Unsupported ZKIR version")
                || error_text.contains("expected header tag")
                || error_text.contains("tagged data does not begin with")
                || error_text.contains("Unsupported ZKIR tag"),
            "Unexpected error: {}",
            error_text
        );

        stop_server(server).await;
    }

    #[tokio::test]
    async fn rejects_get_requests() {
        let server = start_server(DEFAULT_NUM_WORKERS, DEFAULT_JOB_LIMIT);

        let response = HTTP_CLIENT
            .get(format!("{}/k", server.base_url()))
            .send()
            .await
            .expect("Request failed");

        assert_eq!(response.status(), 405);

        stop_server(server).await;
    }
}

mod check_endpoint {
    use super::common::*;
    use super::test_data::create_zswap_output_proof_preimage;
    use serialize::tagged_serialize;
    use transient_crypto::proofs::WrappedIr;

    #[tokio::test]
    async fn rejects_empty_body() {
        let server = start_server(DEFAULT_NUM_WORKERS, DEFAULT_JOB_LIMIT);

        let response = HTTP_CLIENT
            .post(format!("{}/check", server.base_url()))
            .send()
            .await
            .expect("Request failed");

        assert_eq!(response.status(), 400);

        stop_server(server).await;
    }

    #[tokio::test]
    async fn rejects_invalid_format() {
        let server = start_server(DEFAULT_NUM_WORKERS, DEFAULT_JOB_LIMIT);

        let response = HTTP_CLIENT
            .post(format!("{}/check", server.base_url()))
            .body(vec![0u8; 100])
            .send()
            .await
            .expect("Request failed");

        assert_eq!(response.status(), 400);

        stop_server(server).await;
    }

    #[tokio::test]
    async fn rejects_get_requests() {
        let server = start_server(DEFAULT_NUM_WORKERS, DEFAULT_JOB_LIMIT);

        let response = HTTP_CLIENT
            .get(format!("{}/check", server.base_url()))
            .send()
            .await
            .expect("Request failed");

        assert_eq!(response.status(), 405);

        stop_server(server).await;
    }

    #[tokio::test]
    async fn processes_valid_request() {
        let server = start_server(DEFAULT_NUM_WORKERS, DEFAULT_JOB_LIMIT);

        let versioned_ppi = create_zswap_output_proof_preimage();
        let ir: Option<WrappedIr> = None;

        let mut body = Vec::new();
        tagged_serialize(&(versioned_ppi, ir), &mut body)
            .expect("Failed to serialize check request");

        let client = build_client(LONG_REQUEST_TIMEOUT_SECS);
        let response = client
            .post(format!("{}/check", server.base_url()))
            .body(body)
            .send()
            .await
            .expect("Request failed");

        assert_eq!(
            response.status(),
            200,
            "Unexpected status: {}",
            response.status()
        );

        stop_server(server).await;
    }
}

mod prove_endpoint {
    use super::common::*;
    use super::test_data::create_zswap_output_proof_preimage;
    use serialize::{tagged_deserialize, tagged_serialize};
    use transient_crypto::proofs::ProvingKeyMaterial;

    #[tokio::test]
    async fn rejects_empty_body() {
        let server = start_server(DEFAULT_NUM_WORKERS, DEFAULT_JOB_LIMIT);

        let response = HTTP_CLIENT
            .post(format!("{}/prove", server.base_url()))
            .send()
            .await
            .expect("Request failed");

        assert_eq!(response.status(), 400);

        stop_server(server).await;
    }

    #[tokio::test]
    async fn rejects_invalid_format() {
        let server = start_server(DEFAULT_NUM_WORKERS, DEFAULT_JOB_LIMIT);

        let response = HTTP_CLIENT
            .post(format!("{}/prove", server.base_url()))
            .body(vec![0u8; 100])
            .send()
            .await
            .expect("Request failed");

        assert_eq!(response.status(), 400);

        stop_server(server).await;
    }

    #[tokio::test]
    async fn rejects_get_requests() {
        let server = start_server(DEFAULT_NUM_WORKERS, DEFAULT_JOB_LIMIT);

        let response = HTTP_CLIENT
            .get(format!("{}/prove", server.base_url()))
            .send()
            .await
            .expect("Request failed");

        assert_eq!(response.status(), 405);

        stop_server(server).await;
    }

    #[tokio::test]
    async fn processes_valid_request() {
        let server = start_server(DEFAULT_NUM_WORKERS, DEFAULT_JOB_LIMIT);

        let versioned_ppi = create_zswap_output_proof_preimage();
        let data: Option<ProvingKeyMaterial> = None;
        let binding_input: Option<transient_crypto::curve::Fr> = None;

        let mut body = Vec::new();
        tagged_serialize(&(versioned_ppi, data, binding_input), &mut body)
            .expect("Failed to serialize prove request");

        let client = build_client(LONG_REQUEST_TIMEOUT_SECS);
        let response = client
            .post(format!("{}/prove", server.base_url()))
            .body(body)
            .send()
            .await
            .expect("Request failed");

        assert_eq!(
            response.status(),
            200,
            "Unexpected status: {}",
            response.status()
        );

        let bytes = response
            .bytes()
            .await
            .expect("Failed to get response bytes");
        log::info!("Prove response: {} bytes", bytes.len());

        let _proof: ledger::structure::ProofVersioned =
            tagged_deserialize(&bytes[..]).expect("Failed to deserialize proof");

        stop_server(server).await;
    }

    /// A zkir-v3 circuit (`ir-source[v3-generic]`) proved through `/prove` with
    /// its key material in the request: the proof verifies under its verifier
    /// key for the binding input it was made for, and not for another.
    #[tokio::test]
    async fn proves_a_zkir_v3_circuit() {
        use ledger::structure::{ProofPreimageVersioned, ProofVersioned};
        use ledger::test_utilities::PUBLIC_PARAMS;
        use std::borrow::Cow;
        use std::sync::Arc;
        use transient_crypto::curve::Fr;
        use transient_crypto::proofs::{KeyLocation, PARAMS_VERIFIER, ProofPreimage, Zkir};

        let server = start_server(DEFAULT_NUM_WORKERS, DEFAULT_JOB_LIMIT);

        let ir = zkir_v3::IrSource::load(
            r#"{
                "version": { "major": 3, "minor": 0 },
                "inputs": [{ "name": "%v_0", "type": "Scalar<BLS12-381>" }],
                "outputs": [],
                "do_communications_commitment": false,
                "instructions": [{ "op": "assert", "cond": "%v_0" }]
            }"#
            .as_bytes(),
        )
        .expect("load the zkir-v3 program");
        let (prover_key, verifier_key) = ir.keygen(&*PUBLIC_PARAMS).await.expect("keygen");
        let mut key_material = ProvingKeyMaterial {
            prover_key: Vec::new(),
            verifier_key: Vec::new(),
            ir_source: Vec::new(),
        };
        tagged_serialize(&prover_key, &mut key_material.prover_key).expect("prover key");
        tagged_serialize(&verifier_key, &mut key_material.verifier_key).expect("verifier key");
        tagged_serialize(&ir, &mut key_material.ir_source).expect("IR");

        let preimage = ProofPreimage {
            binding_input: 42.into(),
            communications_commitment: None,
            inputs: vec![1.into()],
            private_transcript: vec![],
            public_transcript_inputs: vec![],
            public_transcript_outputs: vec![],
            key_location: KeyLocation(Cow::Borrowed("zkir-v3-test")),
        };
        let mut body = Vec::new();
        tagged_serialize(
            &(
                ProofPreimageVersioned::V2(Arc::new(preimage)),
                Some(key_material),
                None::<Fr>,
            ),
            &mut body,
        )
        .expect("Failed to serialize prove request");

        let response = build_client(LONG_REQUEST_TIMEOUT_SECS)
            .post(format!("{}/prove", server.base_url()))
            .body(body)
            .send()
            .await
            .expect("Request failed");
        assert_eq!(response.status(), 200);

        let bytes = response
            .bytes()
            .await
            .expect("Failed to get response bytes");
        let ProofVersioned::V2(proof) =
            tagged_deserialize(&bytes[..]).expect("Failed to deserialize proof")
        else {
            panic!("the endpoint answers a V2 proof");
        };
        verifier_key
            .verify(&PARAMS_VERIFIER, &proof, [42.into()].into_iter())
            .expect("the proof verifies");
        assert!(
            verifier_key
                .verify(&PARAMS_VERIFIER, &proof, [43.into()].into_iter())
                .is_err()
        );

        stop_server(server).await;
    }
}

mod fetch_params_endpoint {
    use super::common::*;

    #[tokio::test]
    async fn not_available_by_default() {
        let server = start_server(DEFAULT_NUM_WORKERS, DEFAULT_JOB_LIMIT);

        let response = HTTP_CLIENT
            .get(format!("{}/fetch-params/8", server.base_url()))
            .send()
            .await
            .expect("Request failed");

        assert_eq!(response.status(), 404);

        stop_server(server).await;
    }

    #[tokio::test]
    async fn rejects_invalid_k() {
        let server = start_server_with_fetch_params(DEFAULT_NUM_WORKERS, DEFAULT_JOB_LIMIT, true);

        let response = HTTP_CLIENT
            .get(format!("{}/fetch-params/30", server.base_url()))
            .send()
            .await
            .expect("Request failed");

        assert_eq!(response.status(), 400);

        let error_text = response.text().await.expect("Failed to get response text");
        assert!(
            error_text.contains("out of range"),
            "Expected 'out of range' error, got: {}",
            error_text
        );

        stop_server(server).await;
    }

    #[tokio::test]
    async fn accepts_valid_k() {
        let server = start_server_with_fetch_params(DEFAULT_NUM_WORKERS, DEFAULT_JOB_LIMIT, true);

        let client = build_client(60);
        let response = client
            .get(format!("{}/fetch-params/8", server.base_url()))
            .send()
            .await
            .expect("Request failed");

        assert_eq!(response.status(), 200);

        let text = response.text().await.expect("Failed to get response text");
        assert_eq!(text, "success");

        stop_server(server).await;
    }
}

mod full_queue {
    use super::common::*;
    use super::test_data::create_zswap_output_proof_preimage;
    use serialize::tagged_serialize;
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::time::{Duration, Instant};
    use transient_crypto::proofs::WrappedIr;

    const JOB_ENDPOINTS: &[&str] = &["/prove", "/check", "/prove-tx"];

    /// A server whose queue holds one job and is full: it has no worker, so the
    /// job stays there.
    async fn full_server() -> TestServer {
        let server = start_server(0, 1);
        let job = (create_zswap_output_proof_preimage(), None::<WrappedIr>);
        let mut body = Vec::new();
        tagged_serialize(&job, &mut body).expect("in-memory serialization");
        let request = HTTP_CLIENT
            .post(format!("{}/check", server.base_url()))
            .body(body);
        tokio::spawn(async move { request.send().await });
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let ready = HTTP_CLIENT.get(format!("{}/ready", server.base_url()));
            if ready.send().await.expect("Request failed").status() == 503 {
                return server;
            }
            assert!(Instant::now() < deadline, "the queue never filled");
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }

    /// The refusal does not wait for the body: a client that has sent the request's
    /// head alone has its answer.
    #[tokio::test]
    async fn refuses_before_the_body_is_sent() {
        let server = full_server().await;
        for endpoint in JOB_ENDPOINTS {
            let port = server.port;
            let answer = tokio::task::spawn_blocking(move || {
                let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .expect("a read timeout");
                let head = format!(
                    "POST {endpoint} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1000000000\r\n\r\n"
                );
                stream.write_all(head.as_bytes()).expect("send the head");
                let mut answer = [0; 12];
                stream
                    .read_exact(&mut answer)
                    .map(|()| String::from_utf8_lossy(&answer).into_owned())
            })
            .await
            .expect("the client's thread");
            assert_eq!(
                answer.expect("an answer before the body"),
                "HTTP/1.1 429",
                "{endpoint}"
            );
        }
        stop_server(server).await;
    }

    /// A client in the middle of a large body gets the refusal, not an error.
    #[tokio::test]
    async fn a_client_sending_a_large_body_gets_the_refusal() {
        let server = full_server().await;
        let body = vec![0u8; 64 << 20];
        for endpoint in JOB_ENDPOINTS {
            let response = build_client(LONG_REQUEST_TIMEOUT_SECS)
                .post(format!("{}{endpoint}", server.base_url()))
                .body(body.clone())
                .send()
                .await
                .unwrap_or_else(|e| panic!("{endpoint}: {e:?}"));
            assert_eq!(response.status(), 429, "{endpoint}");
        }
        stop_server(server).await;
    }
}
