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

//! GPU proving at start-up (GPU builds): the `autotune` subcommand, the parameter
//! cache's option, and the backend's initialization with its log lines.

use ledger::gpu::{GpuCalibration, GpuCalibrationSource, LINES};
use tracing::{error, info, warn};

// (A plain comment: clap would turn a doc comment on a flattened group into the
// command's description in `--help`.)
#[derive(clap::Args, Debug)]
pub(crate) struct GpuArgs {
    /// Prover parameters kept in memory between proofs, in MiB of base points: the
    /// most recently used sizes that fit (0 reads them again for every proof).
    #[arg(
        long,
        default_value_t = midnight_proof_server::params_cache::DEFAULT_PARAMS_CACHE_MIB,
        env = "MIDNIGHT_PROOF_SERVER_PARAMS_CACHE_MIB"
    )]
    params_cache_mib: u64,
}

/// The `autotune` subcommand, listed under `--help`.
pub(crate) const AUTOTUNE_HELP: &str = "\
GPU calibration:
  midnight-proof-server autotune [--refresh | --show] [--quiet]
      Measures this machine's GPU/CPU crossovers and persists them, unless
      they are persisted already (--refresh re-measures; --show prints the
      values in effect and never measures). The server loads them at start-up,
      measuring first if there are none. The file is MIDNIGHT_AUTOTUNE_CACHE,
      else midnight-gpu/autotune-v1.conf in $XDG_CACHE_HOME or ~/.cache.";

/// Runs `midnight-proof-server autotune ...` and exits with its code, if that
/// is the command line: the CUDA backend's calibration command as a subcommand.
/// It is dispatched before clap parses, so its flags, output and exit codes are
/// those of the backend's standalone `midnight-gpu-autotune`.
pub(crate) fn run_autotune_if_asked() {
    if std::env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == "autotune")
    {
        let code =
            ledger::gpu::autotune_cli("midnight-proof-server autotune", std::env::args().skip(2));
        std::process::exit(code.into());
    }
}

/// Loads and warms the CUDA backend once, on the main thread, before the worker
/// pool exists, and makes its calibration effective (measuring it first if none
/// is persisted for this machine), so the first proof pays for neither.
///
/// Only `MIDNIGHT_DEVICE=cpu` proves on the CPU: in any other mode a server
/// without a usable GPU could prove nothing, so this logs the backend's error
/// (the device, the cause, the CPU mode) and exits, before the server listens.
pub(crate) fn init_backend() {
    let calibration = ledger::gpu::init_gpu_backend().unwrap_or_else(|failure| {
        error!("GPU proving cannot start: {failure}");
        std::process::exit(1)
    });
    match calibration {
        Some(calibration) => {
            for line in LINES {
                info!("GPU proving backend for {line} initialized");
            }
            log_gpu_calibration(calibration);
        }
        None => info!("MIDNIGHT_DEVICE=cpu: GPU proving backend not initialized"),
    }
    info!("GPU proving: {}", ledger::gpu::gpu_backend_info());
}

/// Sets the budget of the prover parameters kept in memory (`--params-cache-mib`).
pub(crate) fn set_params_cache_budget(args: &GpuArgs) {
    midnight_proof_server::params_cache::set_budget_mib(args.params_cache_mib);
    info!(
        "GPU proving: prover parameters kept in memory up to {} MiB",
        args.params_cache_mib
    );
}

/// Logs where the GPU/CPU crossovers come from, warning if any is the backend's
/// built-in default rather than measured on this machine.
fn log_gpu_calibration(calibration: GpuCalibration) {
    info!("GPU calibration: {calibration}");
    if calibration.on_fallback() {
        match calibration.source() {
            GpuCalibrationSource::Disabled => warn!(
                "MIDNIGHT_AUTOTUNE=0: proving with the built-in GPU crossovers, not ones \
                 measured on this machine"
            ),
            _ => warn!(
                "proving with the built-in GPU crossovers: no calibration could be measured or \
                 loaded; check `midnight-proof-server autotune --show`"
            ),
        }
    }
}
