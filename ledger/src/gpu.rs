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

//! GPU proving (feature `gpu`): the start-up check ([`init_gpu_backend`]) with
//! the calibration it puts in effect, a GPU failure as a proof's caller sees it
//! ([`GpuFailure`], [`gpu_failure`]), and the backend's autotune command
//! ([`autotune_cli`]).
//!
//! [`proving_versions`](crate::proving_versions) proves with three lines of
//! midnight-proofs ([`LINES`]), each patched with GPU support. They link one
//! instance of the CUDA backend crate, so the libraries, the device, the
//! warm-up and the calibration are the process's, whichever line asks first.
//!
//! The rule the lines prove by: only `MIDNIGHT_DEVICE=cpu` proves on the CPU.
//! In every other mode a GPU build needs a usable GPU ([`init_gpu_backend`]
//! says so at start-up), and a GPU operation that fails fails its proof
//! ([`gpu_failure`] recognizes that error); nothing is computed on the CPU in
//! its place.

use midnight_proofs::gpu_accel as backend;
use std::any::Any;
use std::io;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use transient_crypto::proofs::ParamsProver;
use transient_crypto_3::proofs as v3;

/// The midnight-proofs lines and the circuits each proves. Naming every line's
/// start-up check here fails the build if a line's patch is unused (upstream's
/// crate has no `gpu_accel`) or if the lines link two backends (their
/// `GpuError` would be two types).
pub const LINES: [&str; 3] = [LINE_CHECKS[0].0, LINE_CHECKS[1].0, LINE_CHECKS[2].0];

type LineCheck = (&'static str, fn() -> Result<(), backend::GpuError>);
const LINE_CHECKS: [LineCheck; 3] = [
    (
        "midnight-proofs 0.9.x (IR v4)",
        midnight_proofs::init_gpu_backend,
    ),
    (
        "midnight-proofs 0.8.x (IR v2.2 and v3)",
        midnight_proofs_v2::init_gpu_backend,
    ),
    (
        "midnight-proofs 0.7.x (IR v2.0 and v2.1)",
        midnight_proofs_v1::init_gpu_backend,
    ),
];

/// What a GPU failure is, for a caller that has to decide what to tell its own
/// caller. It comes from the code the device libraries answered, never from a
/// message's text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GpuFailureKind {
    /// The device had no memory for the operation.
    OutOfDeviceMemory,
    /// A size, a shape or an argument the GPU operation does not take.
    Unsupported,
    /// The GPU cannot be used: no backend, no such device.
    DeviceUnavailable,
    /// Any other failure of the device or of its libraries.
    Other,
}

impl std::fmt::Display for GpuFailureKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            GpuFailureKind::OutOfDeviceMemory => "out of device memory",
            GpuFailureKind::Unsupported => "unsupported",
            GpuFailureKind::DeviceUnavailable => "device unavailable",
            GpuFailureKind::Other => "device error",
        })
    }
}

/// A GPU failure: why [`init_gpu_backend`] refused to start, or why a proof
/// failed ([`gpu_failure`]). The proof's input is not at fault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GpuFailure {
    /// See [`GpuFailureKind`].
    pub kind: GpuFailureKind,
    /// The backend's text, for a log: the operation, the device, the cause.
    pub message: String,
}

impl std::fmt::Display for GpuFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.kind, self.message)
    }
}

impl std::error::Error for GpuFailure {}

impl From<&backend::GpuFailure> for GpuFailure {
    fn from(failure: &backend::GpuFailure) -> Self {
        use backend::ErrorKind;
        GpuFailure {
            kind: match failure.kind() {
                ErrorKind::OutOfDeviceMemory => GpuFailureKind::OutOfDeviceMemory,
                ErrorKind::Unsupported => GpuFailureKind::Unsupported,
                ErrorKind::DeviceUnavailable => GpuFailureKind::DeviceUnavailable,
                ErrorKind::Other => GpuFailureKind::Other,
            },
            message: failure.to_string(),
        }
    }
}

/// The GPU failure that failed a proof, if that is what `error` is: the proving
/// pipelines return the proofs crate's error as the source of theirs, and that
/// error carries the backend's failure; this looks for it by type, along the
/// chain of sources. `None` for every other error (a wrong witness, a key that
/// does not match, ...).
///
/// Two failures are not recognized, though the proof fails all the same: one in
/// a circuit of IR v2.0 or v2.1, whose pipeline (midnight-zkir 2.2) keeps the
/// text of the error and drops its source; and one of the verifier's GPU
/// operations (forced GPU mode routes them), which the verifying key's `verify`
/// reports as an invalid proof.
pub fn gpu_failure(error: &anyhow::Error) -> Option<GpuFailure> {
    error
        .chain()
        .find_map(|cause| cause.downcast_ref::<backend::GpuFailure>())
        .map(GpuFailure::from)
}

/// Where a GPU/CPU crossover in effect comes from. The backend's autotune
/// resolves it with the precedence its prover uses (env override, then the
/// calibration, then the built-in default), and [`autotune_cli`]'s `--show`
/// prints the same words.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum GpuCalibrationSource {
    /// Measured for this machine's GPU and CPU: the persisted calibration, or
    /// one this process measured.
    Calibrated,
    /// Pinned by `MIDNIGHT_GPU_MIN_K` (MSM) or `MIDNIGHT_NTT_MIN_K` (NTT).
    EnvOverride,
    /// Autotune is on but no calibration is in effect (it could not measure),
    /// so the backend's built-in default applies. Forced GPU mode only, which
    /// routes by no crossover: in Auto mode this is a start-up error.
    Fallback,
    /// `MIDNIGHT_AUTOTUNE=0`: autotune is off and the built-in default applies.
    Disabled,
}

impl std::fmt::Display for GpuCalibrationSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            GpuCalibrationSource::Calibrated => "calibrated",
            GpuCalibrationSource::EnvOverride => "env-override",
            GpuCalibrationSource::Fallback => "fallback",
            GpuCalibrationSource::Disabled => "disabled",
        })
    }
}

/// The GPU/CPU crossovers every line's prover routes by, read back from the
/// backend once [`init_gpu_backend`] has made its calibration effective. Under
/// `MIDNIGHT_DEVICE=auto` (the default), MSMs of at least 2^`msm_min_k` points
/// and NTTs of at least 2^`ntt_min_k` elements run on the GPU and smaller ones
/// on CPU; `MIDNIGHT_DEVICE=gpu` sends every operation to the GPU regardless.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GpuCalibration {
    /// log2 of the MSM crossover, in points.
    pub msm_min_k: u32,
    /// Where `msm_min_k` comes from.
    pub msm_source: GpuCalibrationSource,
    /// log2 of the NTT crossover, in elements.
    pub ntt_min_k: u32,
    /// Where `ntt_min_k` comes from.
    pub ntt_source: GpuCalibrationSource,
}

impl GpuCalibration {
    /// The source as one value: the crossovers' source when they agree, else
    /// the less measured of the two (in declaration order of
    /// [`GpuCalibrationSource`]).
    pub fn source(&self) -> GpuCalibrationSource {
        self.msm_source.max(self.ntt_source)
    }

    /// Whether a crossover is the backend's built-in default, neither measured
    /// on this machine nor pinned by the operator.
    pub fn on_fallback(&self) -> bool {
        self.source() >= GpuCalibrationSource::Fallback
    }

    /// Makes the calibration effective in the backend now, rather than inside
    /// the first proof, and reads back the crossovers.
    fn make_effective() -> Self {
        // The backend's own lazy load (nothing is measured under
        // MIDNIGHT_AUTOTUNE=0).
        let msm_min_k = backend::min_gpu_size().trailing_zeros();
        let ntt_min_k = backend::min_ntt_gpu_size().trailing_zeros();
        let report = backend::calibration_report();
        // With both crossovers pinned by env, neither query reached the
        // calibration, but the MSM window still reads it, at the first MSM.
        // Persist one now, so that read loads a file instead of measuring
        // inside a proof.
        if report.autotune_enabled
            && report.gpu_available
            && !report.cache_valid
            && report.window_env.is_none()
            && report.msm_min_k.1 == backend::Provenance::EnvOverride
            && report.ntt_min_k.1 == backend::Provenance::EnvOverride
            && let Err(e) = backend::run_calibration(false)
        {
            tracing::warn!("GPU autotune calibration failed: {e}");
        }
        let source = |reported, effective_k| {
            effective_source(reported, effective_k, report.autotune_enabled)
        };
        GpuCalibration {
            msm_min_k,
            msm_source: source(report.msm_min_k, msm_min_k),
            ntt_min_k,
            ntt_source: source(report.ntt_min_k, ntt_min_k),
        }
    }
}

impl std::fmt::Display for GpuCalibration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (msm, ntt) = (self.msm_min_k, self.ntt_min_k);
        if self.msm_source == self.ntt_source {
            write!(
                f,
                "{}: MSM crossover K{msm}, NTT crossover K{ntt}",
                self.msm_source
            )
        } else {
            write!(
                f,
                "MSM crossover K{msm} ({}), NTT crossover K{ntt} ({})",
                self.msm_source, self.ntt_source
            )
        }
    }
}

/// The source of the crossover a prover holds (`effective_k`), given the
/// report's view of it. The report reads the persisted file, the prover what
/// it loaded or measured; they disagree only if this process measured a
/// calibration it could not persist (an unwritable `MIDNIGHT_AUTOTUNE_CACHE`)
/// or another process rewrote the file since, so a mismatch is calibrated.
/// (A measured value that happens to equal the built-in default keeps the
/// report's word, which is also what [`autotune_cli`] `--show` prints.)
fn effective_source(
    (reported_k, provenance): (u32, backend::Provenance),
    effective_k: u32,
    autotune_enabled: bool,
) -> GpuCalibrationSource {
    use backend::Provenance;
    if effective_k != reported_k {
        return GpuCalibrationSource::Calibrated;
    }
    match provenance {
        Provenance::EnvOverride => GpuCalibrationSource::EnvOverride,
        Provenance::Calibrated => GpuCalibrationSource::Calibrated,
        Provenance::Fallback if autotune_enabled => GpuCalibrationSource::Fallback,
        Provenance::Fallback => GpuCalibrationSource::Disabled,
    }
}

/// Checks, once per process, that every line can prove in the selected device
/// mode: the backend libraries load, the configured device is selected, a
/// warm-up operation of each line succeeds, and in Auto mode a calibration is
/// in effect, which is returned. `None` with `MIDNIGHT_DEVICE=cpu`: no GPU
/// operation is attempted, nothing is initialized and nothing can fail.
///
/// An error means this process cannot prove on the GPU: it names the device,
/// the cause and the CPU mode. A caller that goes on gets the same error from
/// every proof, so a server exits instead.
///
/// Call once at process start-up, before any proving, so backend loading,
/// device selection, warm-up and calibration happen up front rather than
/// inside the first proof.
///
/// Calibration: the backend loads its GPU/CPU crossovers once per process, on
/// the first size check, from the file the autotune persisted for this
/// machine, or by measuring them (about a second) and persisting the result if
/// there is none. This function makes that happen here, so nothing is measured
/// inside a proof. `MIDNIGHT_AUTOTUNE=0` turns calibration off (built-in
/// defaults; nothing is measured). `MIDNIGHT_AUTOTUNE=refresh` re-measures
/// once, at that first load; [`autotune_cli`] with `--refresh` does the same
/// from the command line.
pub fn init_gpu_backend() -> Result<Option<GpuCalibration>, GpuFailure> {
    if cpu_device_selected() {
        return Ok(None);
    }
    for (_, check) in LINE_CHECKS {
        check().map_err(|e| GpuFailure::from(&backend::GpuFailure::from(e)))?;
    }
    Ok(Some(GpuCalibration::make_effective()))
}

/// Whether `MIDNIGHT_DEVICE` selects CPU-only proving, parsed as the GPU
/// backend does (`DeviceType::from_env` in midnight-bls12-381-cuda: `cpu` or
/// `blst`, any case).
fn cpu_device_selected() -> bool {
    std::env::var("MIDNIGHT_DEVICE")
        .is_ok_and(|device| matches!(device.to_lowercase().as_str(), "cpu" | "blst"))
}

/// One line describing the GPU proving configuration in effect: the device
/// mode (`MIDNIGHT_DEVICE`: Auto, GPU or CPU) and, when the CUDA backend is in
/// use, the device and the MSM / NTT sizes below which work stays on the CPU.
/// In CPU mode the backend is not probed, so nothing touches the GPU.
pub fn gpu_backend_info() -> String {
    backend::backend_info()
}

/// The GPU backend's autotune command (`midnight-gpu-autotune`), for a binary
/// to mount as a subcommand: `program` is the command name its usage text
/// shows, `args` the arguments after it, and the result the process exit
/// code. Flags, output and exit codes are the standalone command's:
///
/// ```text
/// (none)     use the persisted calibration if it matches, else measure + persist
/// --refresh  re-measure and overwrite it
/// --show     print the effective values and their sources; never measures
/// --quiet    stable key=value output, combined with the above
/// ```
///
/// Exit codes: `0` calibrated values in effect, `2` none in effect (no GPU,
/// `MIDNIGHT_AUTOTUNE=0`, or none persisted for this hardware: built-in
/// defaults in effect), `1` failure. The file is `MIDNIGHT_AUTOTUNE_CACHE` (an
/// absolute path), else `autotune-v1.conf` in `$XDG_CACHE_HOME/midnight-gpu` or
/// `~/.cache/midnight-gpu`.
pub fn autotune_cli<I, S>(program: &str, args: I) -> u8
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    backend::autotune_cli(program, args)
}

/// `convert(current)`, reused while `current`'s instance lives.
///
/// The GPU provers keep per parameter instance what they derive from it (the
/// SRS bases on the device), so an instance converted anew for every proof
/// would redo that work every time. A provider that hands out clones of one
/// instance gets one converted instance; an instance nobody else holds is
/// converted and not kept. An entry goes, at the next conversion, once its
/// source is gone; the entry's weak reference keeps the source's address from
/// being reused meanwhile, so no later instance is mistaken for it.
pub(crate) fn converted_once(
    current: &ParamsProver,
    convert: impl FnOnce(&ParamsProver) -> io::Result<v3::ParamsProver>,
) -> io::Result<v3::ParamsProver> {
    type Entry = (Weak<dyn Any + Send + Sync>, v3::ParamsProver);
    static CONVERTED: Mutex<Vec<Entry>> = Mutex::new(Vec::new());

    if Arc::strong_count(&current.0) == 1 {
        return convert(current);
    }
    let mut converted = CONVERTED.lock().unwrap_or_else(PoisonError::into_inner);
    converted.retain(|(source, _)| source.strong_count() > 0);
    let hit = converted
        .iter()
        .find(|(source, _)| std::ptr::addr_eq(source.as_ptr(), Arc::as_ptr(&current.0)));
    if let Some((_, params)) = hit {
        return Ok(params.clone());
    }
    let params = convert(current)?;
    let source: Arc<dyn Any + Send + Sync> = current.0.clone();
    converted.push((Arc::downgrade(&source), params.clone()));
    Ok(params)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proving_versions::params_to_v3;
    use midnight_proofs::poly::kzg::params::ParamsKZG;
    use rand::SeedableRng;

    const KINDS: [(backend::ErrorKind, GpuFailureKind); 4] = [
        (
            backend::ErrorKind::OutOfDeviceMemory,
            GpuFailureKind::OutOfDeviceMemory,
        ),
        (backend::ErrorKind::Unsupported, GpuFailureKind::Unsupported),
        (
            backend::ErrorKind::DeviceUnavailable,
            GpuFailureKind::DeviceUnavailable,
        ),
        (backend::ErrorKind::Other, GpuFailureKind::Other),
    ];

    /// A GPU failure of each kind, in the error the pipelines that keep it
    /// return: the proofs crate's error, converted with `?`.
    #[test]
    fn a_gpu_failure_is_found_in_the_pipelines_errors() {
        for (kind, expected) in KINDS {
            let failure = || backend::GpuFailure::new(kind, "MSM on CUDA:0: the cause");
            let v4 = anyhow::Error::new(midnight_proofs::plonk::Error::Gpu(failure()));
            let v3 = anyhow::Error::new(midnight_proofs_v2::plonk::Error::Gpu(failure()));
            for (pipeline, error) in [("0.9.x", v4), ("0.8.x", v3)] {
                let found = gpu_failure(&error)
                    .unwrap_or_else(|| panic!("{pipeline}: no GPU failure found in `{error:#}`"));
                assert_eq!(found.kind, expected, "{pipeline}");
                assert_eq!(found.message, "MSM on CUDA:0: the cause", "{pipeline}");
                assert_eq!(
                    found.to_string(),
                    format!("{expected}: MSM on CUDA:0: the cause")
                );
            }
        }
    }

    /// Any other proving error is none, whatever its text says.
    #[test]
    fn another_proving_error_is_no_gpu_failure() {
        let text_only = anyhow::anyhow!("GPU failure: out of device memory");
        assert_eq!(gpu_failure(&text_only), None);
        let v4 = anyhow::Error::new(midnight_proofs::plonk::Error::ConstraintSystemFailure);
        assert_eq!(gpu_failure(&v4), None);
        let v3 = anyhow::Error::new(midnight_proofs_v2::plonk::Error::ConstraintSystemFailure);
        assert_eq!(gpu_failure(&v3), None);
    }

    fn source(seed: u64) -> ParamsProver {
        let rng = rand_chacha::ChaCha8Rng::seed_from_u64(seed);
        ParamsProver(Arc::new(ParamsKZG::unsafe_setup(4, rng)))
    }

    #[test]
    fn converted_params_follow_the_live_source_instance() {
        let converted = |params: &ParamsProver| converted_once(params, params_to_v3).unwrap();
        // What a memoizing provider keeps, and hands out clones of.
        let memo = source(1);
        let a = converted(&memo.clone());
        let b = converted(&memo.clone());
        assert!(Arc::ptr_eq(&a.0, &b.0), "same live source, same instance");

        // The conversion itself is faithful.
        let (mut before, mut after) = (Vec::new(), Vec::new());
        memo.write(&mut before).unwrap();
        a.0.write_custom(
            &mut after,
            midnight_proofs_v2::utils::SerdeFormat::RawBytesUnchecked,
        )
        .unwrap();
        assert!(before == after);

        // Another instance never matches, even with equal contents.
        let twin = source(1);
        assert!(!Arc::ptr_eq(&a.0, &converted(&twin.clone()).0));

        // A source that nobody else holds is converted but not kept.
        let lone = source(2);
        assert!(!Arc::ptr_eq(&converted(&lone).0, &converted(&lone).0));

        // Once its source is gone an entry cannot match any later source, and the
        // next conversion releases what it held.
        drop(memo);
        let next = source(1);
        assert!(!Arc::ptr_eq(&a.0, &converted(&next.clone()).0));
        let released = Arc::downgrade(&a.0);
        drop((a, b));
        assert!(released.upgrade().is_none(), "kept after its source");
    }
}
