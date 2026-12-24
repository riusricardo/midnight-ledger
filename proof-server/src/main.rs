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

#![deny(unreachable_pub)]
#![deny(warnings)]
use clap::Parser;

use base_crypto::data_provider::{FetchMode, MidnightDataProvider, OutputMode};
use futures::future::join;
use ledger::dust::DustResolver;
use ledger::prove::Resolver;
use midnight_proof_server::endpoints::PUBLIC_PARAMS;
use midnight_proof_server::{server, worker_pool::WorkerPool};
use tracing::{Level, info};
use tracing_subscriber::filter::Targets;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{Layer, Registry};
use transient_crypto::proofs::{KeyLocation, Resolver as ResolverT};

#[cfg(feature = "gpu")]
mod gpu;
mod job_capacity;
use job_capacity::{DEFAULT_JOB_CAPACITY, JobCapacity};
mod num_workers;
use num_workers::{DEFAULT_NUM_WORKERS, NumWorkers};

#[derive(Parser, Debug)]
#[cfg_attr(feature = "gpu", command(after_help = gpu::AUTOTUNE_HELP))]
struct Args {
    #[arg(
        short,
        long,
        default_value_t = 6300,
        env = "MIDNIGHT_PROOF_SERVER_PORT"
    )]
    port: u16,
    #[arg(short, long, env = "MIDNIGHT_PROOF_SERVER_VERBOSE")]
    verbose: bool,
    /// Requests that may wait for a worker (one more is answered 429): a number
    /// (0: no limit), or `auto` for 8 per worker and at least 10.
    #[arg(long, default_value_t = DEFAULT_JOB_CAPACITY, env = "MIDNIGHT_PROOF_SERVER_JOB_CAPACITY")]
    job_capacity: JobCapacity,
    /// Proofs proved at once: a number, or `auto` for one per CPU available to the
    /// process (at least 2).
    #[arg(long, default_value_t = DEFAULT_NUM_WORKERS, env = "MIDNIGHT_PROOF_SERVER_NUM_WORKERS")]
    num_workers: NumWorkers,
    #[arg(
        long,
        default_value_t = 600.0,
        env = "MIDNIGHT_PROOF_SERVER_JOB_TIMEOUT"
    )]
    job_timeout: f64,
    #[arg(
        long,
        default_value_t = false,
        env = "MIDNIGHT_PROOF_SERVER_NO_FETCH_PARAMS"
    )]
    no_fetch_params: bool,
    #[cfg(feature = "gpu")]
    #[command(flatten)]
    gpu: gpu::GpuArgs,
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    #[cfg(feature = "gpu")]
    gpu::run_autotune_if_asked();
    let args = Args::parse();
    init_logging(args.verbose);
    #[cfg(feature = "gpu")]
    {
        gpu::init_backend();
        gpu::set_params_cache_budget(&args.gpu);
    }
    if !args.no_fetch_params {
        info!("Ensuring zswap key material is available...");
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
            Box::new(move |_: KeyLocation| Box::pin(std::future::ready(Ok(None)))),
        );
        let ks = futures::future::join_all((10..=15).map(|k| PUBLIC_PARAMS.0.fetch_k(k)));
        let keys = futures::future::join_all(
            [
                "midnight/zswap/spend",
                "midnight/zswap/output",
                "midnight/zswap/sign",
                "midnight/dust/spend",
            ]
            .into_iter()
            .map(|k| resolver.resolve_key(KeyLocation(k.into()))),
        );
        let (ks, keys) = join(ks, keys).await;
        ks.into_iter().collect::<Result<Vec<_>, _>>()?;
        keys.into_iter().collect::<Result<Vec<_>, _>>()?;
    }
    let num_workers = args.num_workers.for_this_process();
    let pool = WorkerPool::new(
        num_workers,
        args.job_capacity.for_workers(num_workers),
        args.job_timeout,
    );
    server(args.port, !args.no_fetch_params, pool)
        .unwrap()
        .0
        .await
}

fn init_logging(verbose: bool) {
    let level = if verbose { Level::DEBUG } else { Level::INFO };
    Registry::default()
        .with(
            tracing_subscriber::fmt::layer().with_filter(
                Targets::new()
                    .with_default(level)
                    .with_target("zkir", tracing_subscriber::filter::LevelFilter::OFF),
            ),
        )
        .try_init()
        .ok();
}
