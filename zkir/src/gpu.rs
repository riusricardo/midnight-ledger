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

//! GPU proving: start-up of the GPU-accelerated midnight-proofs lines
//! ([`init_gpu_backend`]), their calibration as reported to callers, a GPU
//! failure as a proof's caller sees it ([`GpuFailure`], [`gpu_failure`]), and
//! the backend's autotune command ([`autotune_cli`]). Both lines link one
//! instance of the CUDA backend crate; in a build without `gpu-v1` / `gpu-v2`
//! every line reports [`GpuLineStatus::NotCompiled`].
//!
//! The rule the lines prove by: only `MIDNIGHT_DEVICE=cpu` proves on the CPU.
//! In every other mode a GPU build needs a usable GPU ([`init_gpu_backend`]
//! says so at start-up), and a GPU operation that fails fails its proof
//! ([`gpu_failure`] recognizes that error); nothing is computed on the CPU in
//! its place.

// `line_accel`: the backend's types, reached through a fork that is compiled
// in. Both forks re-export the one backend crate, so these are the same types
// on either path.
#[cfg(all(feature = "gpu-v2", not(feature = "gpu-v1")))]
use midnight_proofs::gpu_accel as line_accel;
#[cfg(feature = "gpu-v1")]
use midnight_proofs_v1::gpu_accel as line_accel;

/// Start-up state of one GPU-accelerated midnight-proofs line, as reported by
/// [`init_gpu_backend`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GpuLineStatus {
    /// This line's GPU support is not compiled into the build.
    NotCompiled,
    /// `MIDNIGHT_DEVICE=cpu`: the backend was not touched; the line proves on CPU.
    Skipped,
    /// The GPU is usable and the line's warm-up operation succeeded.
    Initialized,
}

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

#[cfg(any(feature = "gpu-v1", feature = "gpu-v2"))]
impl From<&line_accel::GpuFailure> for GpuFailure {
    fn from(failure: &line_accel::GpuFailure) -> Self {
        use line_accel::ErrorKind;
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

/// The GPU failure that failed a proof, if that is what `error` is. Both
/// proving pipelines return the proofs crate's error as the source of theirs,
/// and that error carries the backend's failure; this looks for it by type,
/// along the chain of sources. `None` for every other error (a wrong witness,
/// a key that does not match, ...) and in a build without GPU support.
///
/// A failure of the verifier's GPU operations (forced GPU mode routes them) is
/// not recognized: the verifying key's `verify` reports every failure as an
/// invalid proof. The proof fails all the same.
pub fn gpu_failure(error: &anyhow::Error) -> Option<GpuFailure> {
    #[cfg(any(feature = "gpu-v1", feature = "gpu-v2"))]
    {
        error
            .chain()
            .find_map(|cause| cause.downcast_ref::<line_accel::GpuFailure>())
            .map(GpuFailure::from)
    }
    #[cfg(not(any(feature = "gpu-v1", feature = "gpu-v2")))]
    {
        let _ = error;
        None
    }
}

/// Where a GPU/CPU crossover in effect on a line comes from. The backend's
/// autotune resolves it with the precedence its prover uses (env override,
/// then the calibration, then the built-in default), and [`autotune_cli`]'s
/// `--show` prints the same words.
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

/// The GPU/CPU crossovers one line's prover routes by, read back from the
/// backend (one instance, shared by both lines) once [`init_gpu_backend`] has
/// made its calibration effective. Under `MIDNIGHT_DEVICE=auto` (the default), MSMs of at least
/// 2^`msm_min_k` points and NTTs of at least 2^`ntt_min_k` elements run on the
/// GPU and smaller ones on CPU; `MIDNIGHT_DEVICE=gpu` sends every operation to
/// the GPU regardless.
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
    /// The line's source as one value: the crossovers' source when they agree,
    /// else the less measured of the two (in declaration order of
    /// [`GpuCalibrationSource`]).
    pub fn source(&self) -> GpuCalibrationSource {
        self.msm_source.max(self.ntt_source)
    }

    /// Whether a crossover is the backend's built-in default, neither measured
    /// on this machine nor pinned by the operator.
    pub fn on_fallback(&self) -> bool {
        self.source() >= GpuCalibrationSource::Fallback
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

/// Per-line result of [`init_gpu_backend`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GpuInitStatus {
    /// midnight-proofs 0.7.x (feature `gpu-v1`): IR V0/V1, i.e. every built-in
    /// Zswap/Dust circuit and compactc's default zkir 2.0 contracts.
    pub v1: GpuLineStatus,
    /// midnight-proofs 0.8.x (feature `gpu-v2`): IR V2+ and zkir-v3.
    pub v2: GpuLineStatus,
    /// The 0.7.x line's crossovers; `None` unless `v1` is
    /// [`GpuLineStatus::Initialized`].
    pub v1_calibration: Option<GpuCalibration>,
    /// The 0.8.x line's crossovers; `None` unless `v2` is
    /// [`GpuLineStatus::Initialized`].
    pub v2_calibration: Option<GpuCalibration>,
}

impl GpuInitStatus {
    /// Each line with a human-readable name, for logging.
    pub fn lines(&self) -> [(&'static str, GpuLineStatus); 2] {
        [
            ("midnight-proofs 0.7.x (IR V0/V1)", self.v1),
            ("midnight-proofs 0.8.x (IR V2+)", self.v2),
        ]
    }

    /// [`lines`](Self::lines), with each line's calibration.
    pub fn lines_with_calibration(
        &self,
    ) -> [(&'static str, GpuLineStatus, Option<GpuCalibration>); 2] {
        let [(v1_name, v1), (v2_name, v2)] = self.lines();
        [
            (v1_name, v1, self.v1_calibration),
            (v2_name, v2, self.v2_calibration),
        ]
    }
}

/// One line's handle on the backend's autotune, reached through that line's
/// midnight-proofs fork. Both forks re-export the one backend crate, but this
/// crate names its types only through a fork's `gpu_accel` (either fork may be
/// compiled out), so `gpu_line_calibration!` adapts each path to this.
#[cfg(any(feature = "gpu-v1", feature = "gpu-v2"))]
struct GpuLineCalibration {
    /// The backend's `min_gpu_size` / `min_ntt_gpu_size`: the crossovers its
    /// prover routes by. Unless pinned by its env override, the first call to
    /// either, from whichever line, loads the calibration once per process:
    /// the persisted one if it matches this machine, else one it measures and
    /// persists. A later call from the other line reads the loaded values.
    msm_min_size: fn() -> usize,
    ntt_min_size: fn() -> usize,
    /// `calibration_report()`: env overrides and the persisted calibration.
    /// Never measures.
    report: fn() -> GpuCalibrationReport,
    /// `run_calibration(false)`: persists a calibration, measuring only if
    /// none matches this machine.
    ensure: fn() -> Result<GpuCalibrationReport, String>,
}

/// The parts of the backend's `CalibrationReport` used here.
#[cfg(any(feature = "gpu-v1", feature = "gpu-v2"))]
struct GpuCalibrationReport {
    msm_min_k: (u32, GpuCalibrationSource),
    ntt_min_k: (u32, GpuCalibrationSource),
    /// `MIDNIGHT_MSM_WINDOW` pins the MSM window, which then ignores the
    /// calibration.
    window_pinned: bool,
    /// A persisted calibration matches this machine.
    persisted: bool,
    gpu_available: bool,
    autotune_enabled: bool,
}

/// [`GpuLineCalibration`] for the midnight-proofs crate `$proofs`, whose GPU
/// fork re-exports the backend's autotune from `gpu_accel`.
#[cfg(any(feature = "gpu-v1", feature = "gpu-v2"))]
macro_rules! gpu_line_calibration {
    ($proofs:ident) => {{
        use $proofs::gpu_accel::{CalibrationReport, Provenance};
        fn convert(report: CalibrationReport) -> GpuCalibrationReport {
            let source = |provenance: Provenance| match provenance {
                Provenance::EnvOverride => GpuCalibrationSource::EnvOverride,
                Provenance::Calibrated => GpuCalibrationSource::Calibrated,
                Provenance::Fallback if report.autotune_enabled => GpuCalibrationSource::Fallback,
                Provenance::Fallback => GpuCalibrationSource::Disabled,
            };
            GpuCalibrationReport {
                msm_min_k: (report.msm_min_k.0, source(report.msm_min_k.1)),
                ntt_min_k: (report.ntt_min_k.0, source(report.ntt_min_k.1)),
                window_pinned: report.window_env.is_some(),
                persisted: report.cache_valid,
                gpu_available: report.gpu_available,
                autotune_enabled: report.autotune_enabled,
            }
        }
        GpuLineCalibration {
            msm_min_size: $proofs::gpu_accel::min_gpu_size,
            ntt_min_size: $proofs::gpu_accel::min_ntt_gpu_size,
            report: || convert($proofs::gpu_accel::calibration_report()),
            ensure: || $proofs::gpu_accel::run_calibration(false).map(convert),
        }
    }};
}

#[cfg(any(feature = "gpu-v1", feature = "gpu-v2"))]
impl GpuLineCalibration {
    /// Makes the calibration effective in the backend now, rather than inside
    /// this line's first proof, and reads back the crossovers this line's
    /// prover uses.
    fn make_effective(&self) -> GpuCalibration {
        // The backend's own lazy load (nothing is measured under
        // MIDNIGHT_AUTOTUNE=0).
        let msm_min_k = (self.msm_min_size)().trailing_zeros();
        let ntt_min_k = (self.ntt_min_size)().trailing_zeros();
        let report = (self.report)();
        // With both crossovers pinned by env, neither query reached the
        // calibration, but the MSM window still reads it, at the first MSM.
        // Persist one now, so that read loads a file instead of measuring
        // inside a proof.
        if report.autotune_enabled
            && report.gpu_available
            && !report.persisted
            && !report.window_pinned
            && report.msm_min_k.1 == GpuCalibrationSource::EnvOverride
            && report.ntt_min_k.1 == GpuCalibrationSource::EnvOverride
            && let Err(e) = (self.ensure)()
        {
            warn!("GPU autotune calibration failed: {e}");
        }
        GpuCalibration {
            msm_min_k,
            msm_source: effective_source(report.msm_min_k, msm_min_k),
            ntt_min_k,
            ntt_source: effective_source(report.ntt_min_k, ntt_min_k),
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
#[cfg(any(feature = "gpu-v1", feature = "gpu-v2"))]
fn effective_source(
    (reported_k, source): (u32, GpuCalibrationSource),
    effective_k: u32,
) -> GpuCalibrationSource {
    if effective_k == reported_k {
        source
    } else {
        GpuCalibrationSource::Calibrated
    }
}

/// Checks, once per process, that the GPU proving line(s) compiled into this
/// build (features `gpu-v1` / `gpu-v2`) can prove in the selected device mode,
/// and reports each line. Both lines link ONE instance of the CUDA backend
/// crate, and its start-up check is process-wide: the backend libraries load,
/// the configured device is selected, a warm-up operation of every compiled
/// line succeeds, and in Auto mode a calibration is in effect.
///
/// An error means this process cannot prove on the GPU: it names the device,
/// the cause and the CPU mode. A caller that goes on gets the same error from
/// every proof, so a server exits instead. With `MIDNIGHT_DEVICE=cpu` no GPU
/// operation is attempted, nothing is initialized and nothing can fail (every
/// compiled-in line reports [`GpuLineStatus::Skipped`]).
///
/// Call once at process start-up, before any proving, so backend loading,
/// device selection, warm-up and calibration happen up front rather than
/// inside the first proof.
///
/// Calibration: the backend loads its GPU/CPU crossovers once per process, on
/// the first size check, from the file the autotune persisted for this
/// machine, or by measuring them (about a second) and persisting the result if
/// there is none. This function makes that happen here, right after the first
/// line that came up warmed up (the 0.7.x line, when both are compiled in);
/// the other line then reads the values already loaded. So nothing is measured
/// inside a proof, and both lines prove with the same crossovers, reported per
/// line. `MIDNIGHT_AUTOTUNE=0` turns calibration off (built-in defaults;
/// nothing is measured). `MIDNIGHT_AUTOTUNE=refresh` re-measures once, at that
/// first load; [`autotune_cli`] with `--refresh` does the same from the
/// command line.
pub fn init_gpu_backend() -> Result<GpuInitStatus, GpuFailure> {
    #[cfg(feature = "gpu-v1")]
    let (v1, v1_calibration) = init_gpu_line(
        midnight_proofs_v1::init_gpu_backend,
        gpu_line_calibration!(midnight_proofs_v1),
    )?;
    #[cfg(not(feature = "gpu-v1"))]
    let (v1, v1_calibration) = (GpuLineStatus::NotCompiled, None);
    // After the 0.7.x line: the calibration it loaded (once per process) is
    // what this line reads back (see above).
    #[cfg(feature = "gpu-v2")]
    let (v2, v2_calibration) = init_gpu_line(
        midnight_proofs::init_gpu_backend,
        gpu_line_calibration!(midnight_proofs),
    )?;
    #[cfg(not(feature = "gpu-v2"))]
    let (v2, v2_calibration) = (GpuLineStatus::NotCompiled, None);
    Ok(GpuInitStatus {
        v1,
        v2,
        v1_calibration,
        v2_calibration,
    })
}

/// Runs one line's start-up check (the backend's, which answers once per
/// process) and reads back its calibration.
#[cfg(any(feature = "gpu-v1", feature = "gpu-v2"))]
fn init_gpu_line(
    line_init: fn() -> Result<(), line_accel::GpuError>,
    calibration: GpuLineCalibration,
) -> Result<(GpuLineStatus, Option<GpuCalibration>), GpuFailure> {
    if cpu_device_selected() {
        return Ok((GpuLineStatus::Skipped, None));
    }
    line_init().map_err(|e| GpuFailure::from(&line_accel::GpuFailure::from(e)))?;
    Ok((
        GpuLineStatus::Initialized,
        Some(calibration.make_effective()),
    ))
}

/// Whether `MIDNIGHT_DEVICE` selects CPU-only proving, parsed as the GPU
/// backend does (`DeviceType::from_env` in midnight-bls12-381-cuda: `cpu` or
/// `blst`, any case).
#[cfg(any(feature = "gpu-v1", feature = "gpu-v2"))]
fn cpu_device_selected() -> bool {
    std::env::var("MIDNIGHT_DEVICE")
        .is_ok_and(|device| matches!(device.to_lowercase().as_str(), "cpu" | "blst"))
}

/// One line describing the GPU proving configuration in effect: the device
/// mode (`MIDNIGHT_DEVICE`: Auto, GPU or CPU) and, when the CUDA backend is in
/// use, the device and the MSM / NTT sizes below which work stays on the CPU.
/// Both lines share one backend, so this reads it through whichever line is
/// compiled in (the 0.7.x line's fork when both are). In CPU mode the backend
/// is not probed, so nothing touches the GPU. `None` in a build without GPU
/// support.
pub fn gpu_backend_info() -> Option<String> {
    #[cfg(feature = "gpu-v1")]
    {
        Some(midnight_proofs_v1::gpu_accel::backend_info())
    }
    #[cfg(all(feature = "gpu-v2", not(feature = "gpu-v1")))]
    {
        Some(midnight_proofs::gpu_accel::backend_info())
    }
    #[cfg(not(any(feature = "gpu-v1", feature = "gpu-v2")))]
    {
        None
    }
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
/// defaults in effect), `1` failure.
///
/// Both lines share one backend, which reads one file
/// (`MIDNIGHT_AUTOTUNE_CACHE`, an absolute path, else `autotune-v1.conf` in
/// `$XDG_CACHE_HOME/midnight-gpu` or `~/.cache/midnight-gpu`), so this reaches
/// the command through the 0.7.x line's fork (the 0.8.x line's in a build with
/// zkir's `gpu-v2` alone); it is the same command either way. In a build without
/// either it prints why to stderr and returns 2, as for a missing GPU.
pub fn autotune_cli<I, S>(program: &str, args: I) -> u8
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    #[cfg(feature = "gpu-v1")]
    {
        midnight_proofs_v1::gpu_accel::autotune_cli(program, args)
    }
    #[cfg(all(feature = "gpu-v2", not(feature = "gpu-v1")))]
    {
        midnight_proofs::gpu_accel::autotune_cli(program, args)
    }
    #[cfg(not(any(feature = "gpu-v1", feature = "gpu-v2")))]
    {
        drop(args);
        eprintln!("{program}: this build has no GPU support (enable the `gpu` feature)");
        2
    }
}

#[cfg(all(test, feature = "gpu-v1", feature = "gpu-v2"))]
mod tests {
    use super::line_accel::{ErrorKind, GpuFailure as BackendFailure};
    use super::*;

    const KINDS: [(ErrorKind, GpuFailureKind); 4] = [
        (
            ErrorKind::OutOfDeviceMemory,
            GpuFailureKind::OutOfDeviceMemory,
        ),
        (ErrorKind::Unsupported, GpuFailureKind::Unsupported),
        (
            ErrorKind::DeviceUnavailable,
            GpuFailureKind::DeviceUnavailable,
        ),
        (ErrorKind::Other, GpuFailureKind::Other),
    ];

    /// A GPU failure of each kind, in the error each pipeline returns for it:
    /// the current one converts the proofs crate's error with `?`, the old one
    /// with `ir_v1::prove_error`.
    #[test]
    fn a_gpu_failure_is_found_in_both_pipelines_errors() {
        for (kind, expected) in KINDS {
            let failure = || BackendFailure::new(kind, "MSM on CUDA:0: the cause");
            let current = anyhow::Error::new(midnight_proofs::plonk::Error::Gpu(failure()));
            let old = crate::ir_v1::prove_error(midnight_proofs_v1::plonk::Error::Gpu(failure()));
            for (pipeline, error) in [("0.8.x", current), ("0.7.x", old)] {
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
        let current = anyhow::Error::new(midnight_proofs::plonk::Error::ConstraintSystemFailure);
        assert_eq!(gpu_failure(&current), None);
        let old =
            crate::ir_v1::prove_error(midnight_proofs_v1::plonk::Error::ConstraintSystemFailure);
        assert_eq!(gpu_failure(&old), None);
    }

    /// The old pipeline's error reads as it did before it kept its source.
    #[test]
    fn the_old_pipelines_error_keeps_its_text() {
        let error = midnight_proofs_v1::plonk::Error::ConstraintSystemFailure;
        let text = format!("v1 prove: {error}");
        assert_eq!(crate::ir_v1::prove_error(error).to_string(), text);
    }
}
