//! 4-Gate OOM-Proof Admission Controller for parallel ebuild builds.
//!
//! - **Gate 1 (PSI)**: Reads `/proc/pressure/memory` (`some avg10 > 5.0` or
//!   `full avg10 > 2.0` pauses new admissions; clean no-op when unreadable).
//! - **Gate 2 (Predictive RAM + `tmpfs` `PORTAGE_TMPDIR` + `MEGA`-class +
//!   `--load-average`)**: Reads `/proc/meminfo`, `statvfs` + `/proc/mounts` on
//!   `PORTAGE_TMPDIR`, deducts `tmpfs` build reservations from RAM headroom,
//!   and caps `MEGA`-class builds to 1 concurrent unless available RAM covers
//!   both plus safety margin.
//! - **Gate 3 (Build-System-Aware Parallelism)**: Computes per-job
//!   `K = min(free_cores, ram_headroom / per_thread_est)` and builds bounded
//!   `NINJAOPTS`, `CMAKE_BUILD_PARALLEL_LEVEL`, `CARGO_BUILD_JOBS`, and
//!   optional FIFO jobserver `MAKEFLAGS` + `SANDBOX_WRITE` — **strictly
//!   respecting any existing `-j` cap in `MAKEOPTS`/`NINJAOPTS`/`package.env`
//!   (never overriding `-j1`)**.

mod caps;
pub mod linux_sys;
mod probe;
pub mod profile;

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use crate::jobserver::FifoJobserver;
use crate::seam::BuildEnv;

use caps::apply_jobs_flag;
pub use caps::{
    ExistingCaps, existing_caps_for_pkg, is_mega_package, parse_checkreqs_memory, parse_jobs_flag,
    portage_tmpdir_for_pkg, portage_tmpdir_override, sandbox_write_for_pkg,
    scan_ebuild_checkreqs_memory, strip_jobs_flag,
};
pub(crate) use caps::{parse_and_strip_job_tokens, sandbox_write_for_pkg_os};
pub use probe::{
    CpuStatSample, HostLoadSampler, HostMetrics, HostProbe, LinuxHostProbe, LiveHostLoad,
    MemSnapshot, PsiSnapshot, TmpdirSnapshot, is_tmpfs_in_mounts, parse_cpu_stat, parse_loadavg,
    parse_loadavg_1m, parse_meminfo, parse_memory_psi, stderr_terminal_cols, stderr_terminal_rows,
};

pub(super) const MIB: u64 = 1024 * 1024;
pub(super) const GIB: u64 = 1024 * MIB;

/// Default RAM estimate for a `MEGA`-class package (8 GiB).
pub const DEFAULT_MEGA_RAM_BYTES: u64 = 8 * GIB;
/// Default `tmpfs` build-space estimate for a `MEGA`-class package (6 GiB).
pub const DEFAULT_MEGA_TMP_BYTES: u64 = 6 * GIB;
/// Default RAM estimate for a standard package (512 MiB).
pub const DEFAULT_STANDARD_RAM_BYTES: u64 = 512 * MIB;
/// Default `tmpfs` build-space estimate for a standard package (256 MiB).
pub const DEFAULT_STANDARD_TMP_BYTES: u64 = 256 * MIB;
/// Default safety margin retained free in RAM (2 GiB).
pub const DEFAULT_RAM_SAFETY_MARGIN: u64 = 2 * GIB;
/// Default per-compiler-thread RAM estimate (1 GiB).
pub const DEFAULT_PER_THREAD_RAM_BYTES: u64 = GIB;
/// `CHECKREQS_MEMORY` threshold that classifies any package as `MEGA` (4 GiB).
pub const MEGA_CHECKREQS_THRESHOLD: u64 = 4 * GIB;

/// Computes the hardware-aware default concurrent source-build cap (`1..=8`)
/// from logical CPU core count and optional total host RAM in bytes.
///
/// - CPU cap: `cores` for `<= 2` cores, otherwise `cores / 2`.
/// - RAM cap (when known): `max(total_gib / 2, 1)`.
/// - Result: `min(cpu_cap, ram_cap).clamp(1, 8)`.
pub fn auto_build_jobs_from(cores: usize, total_ram_bytes: Option<u64>) -> usize {
    let cores = cores.max(1);
    let cpu_cap = if cores <= 2 { cores } else { cores / 2 };
    let cap = match total_ram_bytes {
        Some(bytes) => {
            let gib = (bytes / GIB) as usize;
            let ram_cap = (gib / 2).max(1);
            cpu_cap.min(ram_cap)
        }
        None => cpu_cap,
    };
    cap.clamp(1, 8)
}

/// Probes host logical CPU cores and `/proc/meminfo` `MemTotal` to return the
/// hardware-aware default concurrent source-build cap (`1..=8`).
pub fn auto_build_jobs() -> usize {
    let cores = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1);
    let total_ram = probe::read_meminfo(Path::new("/proc/meminfo")).map(|m| m.total_bytes);
    auto_build_jobs_from(cores, total_ram)
}

/// Resource weight class of a package being admitted for source build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackageClass {
    /// Normal package.
    Standard,
    /// Heavyweight / `MEGA`-class build (LLVM, Rust, GCC, Chromium, Firefox,
    /// WebKitGTK, QtWebEngine, LibreOffice, or `CHECKREQS_MEMORY >= 4 GiB`).
    Mega,
}

/// Per-package hint used by the admission controller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageHint {
    /// Package CPV (`category/package-version`).
    pub cpv: String,
    /// Target `SLOT`.
    pub slot: String,
    /// Repository name, if known.
    pub repo: Option<String>,
    /// Optional `CHECKREQS_MEMORY` hint in bytes.
    pub checkreqs_memory_bytes: Option<u64>,
}

impl PackageHint {
    /// Classifies this package into [`PackageClass::Mega`] or [`PackageClass::Standard`].
    pub fn class(&self) -> PackageClass {
        if is_mega_package(&self.cpv, self.checkreqs_memory_bytes) {
            PackageClass::Mega
        } else {
            PackageClass::Standard
        }
    }

    /// Estimated RAM reservation in bytes.
    pub fn ram_estimate(&self) -> u64 {
        let base = match self.class() {
            PackageClass::Mega => DEFAULT_MEGA_RAM_BYTES,
            PackageClass::Standard => DEFAULT_STANDARD_RAM_BYTES,
        };
        self.checkreqs_memory_bytes.unwrap_or(0).max(base)
    }

    /// Estimated temporary build directory usage in bytes.
    pub fn tmp_estimate(&self) -> u64 {
        match self.class() {
            PackageClass::Mega => DEFAULT_MEGA_TMP_BYTES,
            PackageClass::Standard => DEFAULT_STANDARD_TMP_BYTES,
        }
    }
}

/// Snapshot of currently active parallel source builds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ActiveBuilds {
    /// Total in-flight source builds.
    pub total: usize,
    /// In-flight `MEGA`-class source builds.
    pub mega_count: usize,
    /// Sum of parallel job budgets allocated across in-flight builds.
    pub allocated_cores: usize,
    /// Sum of RAM reservations across in-flight builds (bytes).
    pub reserved_ram_bytes: u64,
    /// Sum of `tmpfs` build-space reservations across in-flight builds (bytes;
    /// deducted from RAM headroom).
    pub reserved_tmpfs_bytes: u64,
    /// Sum of `PORTAGE_TMPDIR` build-space reservations across ALL in-flight
    /// builds, including disk-backed filesystems (`ext4`/`btrfs`/`xfs`) (`O-09`).
    pub reserved_tmpdir_bytes: u64,
}

/// Reason a build admission was deferred.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmissionReason {
    /// Concurrent build cap (`--jobs`) reached.
    ConcurrencyLimit,
    /// Gate 1: Linux memory PSI threshold exceeded.
    PsiPressure,
    /// Gate 2: `MEGA`-class concurrency cap reached without sufficient RAM headroom.
    MegaLimit,
    /// Gate 2: Insufficient available RAM headroom (including `tmpfs` deduction).
    LowMemory,
    /// Gate 2: Insufficient free space on `PORTAGE_TMPDIR`.
    LowTmpdirSpace,
    /// Gate 2 secondary: 1-minute load average exceeds `--load-average`.
    LoadAverage,
}

/// Outcome of evaluating all admission gates for a candidate build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmissionDecision {
    /// Build may start with the allocated parallelism and reservations.
    Admit {
        /// Bounded parallelism (`K`) allocated to this build.
        parallel_jobs: usize,
        /// RAM-derived parallelism ceiling (`ram_headroom / per_thread_ram_bytes`),
        /// or `None` when memory metrics or per-thread estimate are unavailable.
        max_ram_jobs: Option<usize>,
        /// RAM reservation to account while in flight.
        ram_reservation_bytes: u64,
        /// `tmpfs` reservation to account against RAM while in flight (`0` if not tmpfs).
        tmpfs_reservation_bytes: u64,
        /// `PORTAGE_TMPDIR` space reservation to account while in flight (all filesystems).
        tmpdir_reservation_bytes: u64,
        /// True when classified as `MEGA`.
        is_mega: bool,
    },
    /// Build must wait before starting.
    Deny(AdmissionReason),
}

/// Tuning knobs for [`AdmissionController`].
#[derive(Debug, Clone, PartialEq)]
pub struct AdmissionConfig {
    /// Maximum concurrent builds (`--jobs`).
    pub max_jobs: usize,
    /// Optional 1-minute load average cap (`--load-average`).
    pub load_average: Option<f64>,
    /// Gate 1 PSI `some avg10` pause threshold (default `5.0`).
    pub psi_some_threshold: f64,
    /// Gate 1 PSI `full avg10` pause threshold (default `2.0`).
    pub psi_full_threshold: f64,
    /// RAM safety margin preserved free (bytes, default 2 GiB).
    pub safety_margin_bytes: u64,
    /// Estimated RAM consumed per compiler thread (bytes, default 1 GiB).
    pub per_thread_ram_bytes: u64,
    /// `PORTAGE_TMPDIR` directory to check via `statvfs` / `/proc/mounts`.
    pub portage_tmpdir: PathBuf,
}

impl Default for AdmissionConfig {
    fn default() -> Self {
        Self {
            max_jobs: 1,
            load_average: None,
            psi_some_threshold: 5.0,
            psi_full_threshold: 2.0,
            safety_margin_bytes: DEFAULT_RAM_SAFETY_MARGIN,
            per_thread_ram_bytes: DEFAULT_PER_THREAD_RAM_BYTES,
            portage_tmpdir: PathBuf::from("/var/tmp"),
        }
    }
}

/// 4-Gate OOM-Proof admission controller.
#[derive(Debug, Clone)]
pub struct AdmissionController {
    config: AdmissionConfig,
}

impl AdmissionController {
    /// Creates an admission controller with `config`.
    pub fn new(config: AdmissionConfig) -> Self {
        Self { config }
    }

    /// Returns the active admission configuration.
    pub fn config(&self) -> &AdmissionConfig {
        &self.config
    }

    /// Evaluates Gates 1–3 purely from `metrics` and `active` state.
    pub fn evaluate(
        &self,
        pkg: &PackageHint,
        active: &ActiveBuilds,
        metrics: &HostMetrics,
    ) -> AdmissionDecision {
        let max_jobs = self.config.max_jobs.max(1);
        if active.total >= max_jobs {
            return AdmissionDecision::Deny(AdmissionReason::ConcurrencyLimit);
        }

        // Gate 1: Memory PSI (no-op when unreadable; only gates when >= 1 build
        // is active so persistent external memory pressure cannot deadlock even
        // a single build indefinitely).
        if let Some(psi) = metrics.psi
            && active.total > 0
            && (psi.some_avg10 > self.config.psi_some_threshold
                || psi.full_avg10 > self.config.psi_full_threshold)
        {
            return AdmissionDecision::Deny(AdmissionReason::PsiPressure);
        }

        // Gate 2 secondary: --load-average (only gates when >= 1 build is active).
        if let (Some(limit), Some(load1)) = (self.config.load_average, metrics.load_avg_1m)
            && active.total > 0
            && load1 > limit
        {
            return AdmissionDecision::Deny(AdmissionReason::LoadAverage);
        }

        let is_mega = pkg.class() == PackageClass::Mega;
        let pkg_ram = pkg.ram_estimate();
        let pkg_tmp = pkg.tmp_estimate();
        let is_tmpfs = metrics.tmpdir.is_some_and(|t| t.is_tmpfs);
        let tmpfs_deduct = if is_tmpfs { pkg_tmp } else { 0 };

        // Gate 2: PORTAGE_TMPDIR free space check (both tmpfs and disk-backed).
        if let Some(tmp) = metrics.tmpdir {
            let reserved_tmp = active
                .reserved_tmpdir_bytes
                .max(active.reserved_tmpfs_bytes);
            let needed_tmp = reserved_tmp
                .saturating_add(pkg_tmp)
                .min(tmp.free_bytes.saturating_add(1));
            if tmp.free_bytes < needed_tmp && active.total > 0 {
                return AdmissionDecision::Deny(AdmissionReason::LowTmpdirSpace);
            }
        }

        // Gate 2: Predictive RAM + tmpfs deduction + MEGA concurrency cap.
        let mut ram_headroom: Option<u64> = None;
        if let Some(mem) = metrics.mem {
            let reserved = active
                .reserved_ram_bytes
                .saturating_add(active.reserved_tmpfs_bytes);
            let available_after_active = mem.available_bytes.saturating_sub(reserved);
            let needed = pkg_ram
                .saturating_add(tmpfs_deduct)
                .saturating_add(self.config.safety_margin_bytes);

            if is_mega && active.mega_count >= 1 && available_after_active < needed {
                return AdmissionDecision::Deny(AdmissionReason::MegaLimit);
            }
            if active.total > 0 && available_after_active < needed {
                return AdmissionDecision::Deny(AdmissionReason::LowMemory);
            }
            ram_headroom = Some(
                available_after_active
                    .saturating_sub(tmpfs_deduct)
                    .saturating_sub(self.config.safety_margin_bytes),
            );
        } else if is_mega && active.mega_count >= 1 {
            return AdmissionDecision::Deny(AdmissionReason::MegaLimit);
        }

        // Gate 3: Build-system-aware parallelism K = min(free_cores, ram_headroom / per_thread).
        let total_cores = metrics.total_cores.max(1);
        let free_cores = total_cores.saturating_sub(active.allocated_cores).max(1);
        let max_ram_jobs = match ram_headroom {
            Some(headroom) if self.config.per_thread_ram_bytes > 0 => {
                Some((headroom / self.config.per_thread_ram_bytes).max(1) as usize)
            }
            _ => None,
        };
        let ram_jobs = max_ram_jobs.unwrap_or(free_cores);
        let parallel_jobs = free_cores.min(ram_jobs).clamp(1, total_cores);

        AdmissionDecision::Admit {
            parallel_jobs,
            max_ram_jobs,
            ram_reservation_bytes: pkg_ram,
            tmpfs_reservation_bytes: tmpfs_deduct,
            tmpdir_reservation_bytes: pkg_tmp,
            is_mega,
        }
    }

    /// Gate 3: computes [`BuildEnv`] for a package, bounding `NINJAOPTS`,
    /// `CMAKE_BUILD_PARALLEL_LEVEL`, `CARGO_BUILD_JOBS`, and optional FIFO
    /// jobserver `MAKEFLAGS` + `SANDBOX_WRITE` while **never overriding an
    /// explicit user `-j` cap (especially `-j1`)** from `make.conf` or
    /// `/etc/portage/package.env`.
    ///
    /// Never inherits arbitrary ambient `MAKEFLAGS` (`E1-08`): emits clean
    /// `MAKEFLAGS="-j<base_k> --jobserver-auth=fifo:<path>"` when attached,
    /// and marks `MAKEFLAGS`, `GNUMAKEFLAGS`, `MFLAGS` (plus `MAKEOPTS` when
    /// deferring to `make.conf`/`package.env`) in [`BuildEnv::env_remove`].
    pub fn build_env(
        &self,
        allocated_jobs: usize,
        caps: &ExistingCaps,
        jobserver: Option<&FifoJobserver>,
        _existing_makeflags: Option<&str>,
        existing_sandbox_write: Option<&str>,
    ) -> BuildEnv {
        self.build_env_os(
            allocated_jobs,
            None,
            caps,
            jobserver,
            existing_sandbox_write.map(OsStr::new),
        )
    }

    pub(crate) fn build_env_os(
        &self,
        allocated_jobs: usize,
        max_ram_jobs: Option<usize>,
        caps: &ExistingCaps,
        jobserver: Option<&FifoJobserver>,
        existing_sandbox_write: Option<&OsStr>,
    ) -> BuildEnv {
        let base_k = allocated_jobs
            .max(1)
            .min(caps.make_jobs.unwrap_or(usize::MAX))
            .max(1);
        let k_ninja = base_k.min(caps.ninja_jobs.unwrap_or(usize::MAX)).max(1);
        let k_cmake = base_k.min(caps.cmake_jobs.unwrap_or(usize::MAX)).max(1);
        let k_cargo = base_k.min(caps.cargo_jobs.unwrap_or(usize::MAX)).max(1);

        let mut env_vars = Vec::with_capacity(6);
        let mut env_vars_os = Vec::new();
        let mut env_remove = vec!["GNUMAKEFLAGS".to_owned(), "MFLAGS".to_owned()];
        env_vars.push(("CMAKE_BUILD_PARALLEL_LEVEL".to_owned(), k_cmake.to_string()));
        env_vars.push(("CARGO_BUILD_JOBS".to_owned(), k_cargo.to_string()));

        // GNU Make 4.4+ resets/disables the FIFO jobserver if `-jN` is passed on
        // the command line via `emake` (`MAKEOPTS`), so we strip `-j` from
        // `MAKEOPTS` while exporting clean `-j<base_k> --jobserver-auth=fifo:<path>`
        // in `MAKEFLAGS`. Gentoo's `multiprocessing.eclass` (`_get_all_makeopts`)
        // reads `${MAKEOPTS} ${GNUMAKEFLAGS} ${MAKEFLAGS}`, so `makeopts_jobs`
        // / `get_makeopts_jobs` still recover `<base_k>` cleanly.
        // Attach the FIFO only when `base_k > 1`, any explicit `MAKEOPTS -j` cap
        // is `>= js.capacity()`, AND the Gate 3 RAM bound `max_ram_jobs` is
        // `>= js.capacity()` (never gating on `base_k >= js.capacity()`, so
        // `MAKEOPTS > cores`, mixed waves, and `counted_cores = 1` keep sharing).
        let attach_jobserver = jobserver.filter(|js| {
            base_k > 1
                && caps.make_jobs.is_none_or(|m| m >= js.capacity())
                && max_ram_jobs.is_none_or(|r| r >= js.capacity())
        });
        if let Some(js) = attach_jobserver {
            let sanitized = strip_jobs_flag(caps.raw_makeopts.as_deref().unwrap_or_default());
            env_vars.push(("MAKEOPTS".to_owned(), sanitized));
            env_vars.push(("MAKEFLAGS".to_owned(), js.makeflags_value(None, base_k)));
            let sb_os = js.sandbox_write_value_os(existing_sandbox_write);
            if let Some(sb_utf8) = sb_os.to_str() {
                env_vars.push(("SANDBOX_WRITE".to_owned(), sb_utf8.to_owned()));
            } else {
                env_vars_os.push((OsString::from("SANDBOX_WRITE"), sb_os));
            }
            // Gentoo's `ninja-utils.eclass` connects Ninja 1.13+ to the shared
            // FIFO jobserver only when `NINJAOPTS` omits `-j`; keep `-j` only
            // when the user explicitly capped Ninja below FIFO capacity.
            if caps.ninja_jobs.is_some_and(|n| n < js.capacity()) {
                let ninjaopts = apply_jobs_flag(caps.raw_ninjaopts.as_deref(), k_ninja);
                env_vars.push(("NINJAOPTS".to_owned(), ninjaopts));
            } else if let Some(raw_ninja) = caps.raw_ninjaopts.as_deref() {
                env_vars.push(("NINJAOPTS".to_owned(), strip_jobs_flag(raw_ninja)));
            }
        } else {
            env_remove.push("MAKEFLAGS".to_owned());
            let ninjaopts = apply_jobs_flag(caps.raw_ninjaopts.as_deref(), k_ninja);
            env_vars.push(("NINJAOPTS".to_owned(), ninjaopts));
            if caps.make_jobs != Some(base_k) {
                let bounded = apply_jobs_flag(caps.raw_makeopts.as_deref(), base_k);
                env_vars.push(("MAKEOPTS".to_owned(), bounded));
            } else if caps.makeopts_from_env {
                if let Some(raw) = caps.raw_makeopts.as_deref() {
                    env_vars.push(("MAKEOPTS".to_owned(), raw.to_owned()));
                }
            } else {
                // Defer to `make.conf`/`package.env` without letting ambient
                // process `MAKEOPTS` shadow `package.env` (`E3-07`).
                env_remove.push("MAKEOPTS".to_owned());
            }
        }

        BuildEnv {
            parallel_jobs: base_k,
            jobserver_fifo: attach_jobserver.map(|js| js.path().to_path_buf()),
            env_vars,
            env_vars_os,
            env_remove,
        }
    }

    /// Formats a concise human-readable live throttle reason for
    /// [`crate::ExecEvent::AdmissionStatus`], returning `None` for normal
    /// [`AdmissionReason::ConcurrencyLimit`] saturation.
    pub(crate) fn format_throttle_reason(
        &self,
        reason: AdmissionReason,
        active: &ActiveBuilds,
        metrics: &HostMetrics,
    ) -> Option<String> {
        match reason {
            AdmissionReason::ConcurrencyLimit => None,
            AdmissionReason::PsiPressure => Some("PSI memory".to_owned()),
            AdmissionReason::MegaLimit => Some("MEGA limit".to_owned()),
            AdmissionReason::LoadAverage => match (metrics.load_avg_1m, self.config.load_average) {
                (Some(load1), Some(limit)) => Some(format!("load {load1:.1} > {limit:.1}")),
                _ => Some("load average".to_owned()),
            },
            AdmissionReason::LowMemory => match metrics.mem {
                Some(mem) => {
                    let reserved = active
                        .reserved_ram_bytes
                        .saturating_add(active.reserved_tmpfs_bytes);
                    let avail = mem.available_bytes.saturating_sub(reserved);
                    Some(format!("RAM {} free", format_bytes_short(avail)))
                }
                None => Some("low RAM".to_owned()),
            },
            AdmissionReason::LowTmpdirSpace => match metrics.tmpdir {
                Some(tmp) => {
                    let reserved_tmp = active
                        .reserved_tmpdir_bytes
                        .max(active.reserved_tmpfs_bytes);
                    let avail = tmp.free_bytes.saturating_sub(reserved_tmp);
                    let label = if tmp.is_tmpfs { "tmpfs" } else { "tmpdir" };
                    Some(format!("{label} {} free", format_bytes_short(avail)))
                }
                None => Some("low tmpdir space".to_owned()),
            },
        }
    }
}

fn format_bytes_short(bytes: u64) -> String {
    if bytes >= GIB {
        format!("{:.1} GiB", bytes as f64 / GIB as f64)
    } else {
        format!("{} MiB", bytes / MIB)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hint(cpv: &str) -> PackageHint {
        PackageHint {
            cpv: cpv.to_owned(),
            slot: "0".to_owned(),
            repo: Some("gentoo".to_owned()),
            checkreqs_memory_bytes: None,
        }
    }

    fn get_env<'a>(env: &'a BuildEnv, k: &str) -> Option<&'a str> {
        env.env_vars
            .iter()
            .find(|(ek, _)| ek == k)
            .map(|(_, v)| v.as_str())
    }

    #[test]
    fn gate1_psi_pauses_when_exceeded_and_passes_when_missing() {
        let ctrl = AdmissionController::new(AdmissionConfig {
            max_jobs: 4,
            ..Default::default()
        });
        let pkg = hint("dev-libs/foo-1.0");
        let active = ActiveBuilds::default();

        let ok_metrics = HostMetrics {
            psi: None,
            mem: Some(MemSnapshot {
                total_bytes: 32 * GIB,
                available_bytes: 16 * GIB,
            }),
            tmpdir: Some(TmpdirSnapshot {
                free_bytes: 20 * GIB,
                is_tmpfs: false,
            }),
            load_avg_1m: Some(1.0),
            total_cores: 8,
        };
        assert!(matches!(
            ctrl.evaluate(&pkg, &active, &ok_metrics),
            AdmissionDecision::Admit { .. }
        ));

        let mut some_hot = ok_metrics.clone();
        some_hot.psi = Some(PsiSnapshot {
            some_avg10: 5.5,
            full_avg10: 0.0,
        });
        // Gate 1 exempts `active.total == 0` so persistent external pressure
        // cannot deadlock a wave with zero active builds.
        assert!(matches!(
            ctrl.evaluate(&pkg, &active, &some_hot),
            AdmissionDecision::Admit { .. }
        ));

        let active_one = ActiveBuilds {
            total: 1,
            allocated_cores: 2,
            ..ActiveBuilds::default()
        };
        assert_eq!(
            ctrl.evaluate(&pkg, &active_one, &some_hot),
            AdmissionDecision::Deny(AdmissionReason::PsiPressure)
        );

        let mut full_reclaim = ok_metrics.clone();
        full_reclaim.psi = Some(PsiSnapshot {
            some_avg10: 0.2,
            full_avg10: 1.60,
        });
        assert!(matches!(
            ctrl.evaluate(&pkg, &active_one, &full_reclaim),
            AdmissionDecision::Admit { .. }
        ));

        let mut full_hot = ok_metrics;
        full_hot.psi = Some(PsiSnapshot {
            some_avg10: 0.2,
            full_avg10: 2.05,
        });
        assert!(matches!(
            ctrl.evaluate(&pkg, &active, &full_hot),
            AdmissionDecision::Admit { .. }
        ));
        assert_eq!(
            ctrl.evaluate(&pkg, &active_one, &full_hot),
            AdmissionDecision::Deny(AdmissionReason::PsiPressure)
        );
    }

    #[test]
    fn gate2_mega_and_tmpfs_ram_gating() {
        let ctrl = AdmissionController::new(AdmissionConfig {
            max_jobs: 4,
            ..Default::default()
        });
        let llvm = hint("llvm-core/llvm-19.1.0");
        assert_eq!(llvm.class(), PackageClass::Mega);

        let active_one_mega = ActiveBuilds {
            total: 1,
            mega_count: 1,
            allocated_cores: 4,
            reserved_ram_bytes: DEFAULT_MEGA_RAM_BYTES,
            reserved_tmpfs_bytes: DEFAULT_MEGA_TMP_BYTES,
            reserved_tmpdir_bytes: DEFAULT_MEGA_TMP_BYTES,
        };
        let metrics_tight = HostMetrics {
            psi: Some(PsiSnapshot {
                some_avg10: 0.0,
                full_avg10: 0.0,
            }),
            mem: Some(MemSnapshot {
                total_bytes: 32 * GIB,
                available_bytes: 24 * GIB,
            }),
            tmpdir: Some(TmpdirSnapshot {
                free_bytes: 20 * GIB,
                is_tmpfs: true,
            }),
            load_avg_1m: Some(2.0),
            total_cores: 16,
        };
        assert_eq!(
            ctrl.evaluate(&llvm, &active_one_mega, &metrics_tight),
            AdmissionDecision::Deny(AdmissionReason::MegaLimit)
        );

        let mut metrics_huge = metrics_tight;
        metrics_huge.mem = Some(MemSnapshot {
            total_bytes: 96 * GIB,
            available_bytes: 64 * GIB,
        });
        assert!(matches!(
            ctrl.evaluate(&llvm, &active_one_mega, &metrics_huge),
            AdmissionDecision::Admit { is_mega: true, .. }
        ));
    }

    #[test]
    fn gate3_respects_existing_caps_and_gnu_make_jobserver_rules() {
        let ctrl = AdmissionController::new(AdmissionConfig::default());
        let js = FifoJobserver::new(8).unwrap();

        // 1. Explicit -j1: omit FIFO, leave MAKEOPTS untouched, cap all build systems to 1.
        let caps_j1 = ExistingCaps {
            make_jobs: Some(1),
            raw_makeopts: Some("-j1 -l 4".into()),
            ..ExistingCaps::default()
        };
        let env = ctrl.build_env(8, &caps_j1, Some(&js), None, None);
        assert_eq!(
            (env.parallel_jobs, env.jobserver_fifo.is_some()),
            (1, false)
        );
        assert_eq!(get_env(&env, "NINJAOPTS"), Some("-j1"));
        assert_eq!(get_env(&env, "CMAKE_BUILD_PARALLEL_LEVEL"), Some("1"));
        assert_eq!(get_env(&env, "CARGO_BUILD_JOBS"), Some("1"));
        assert_eq!(get_env(&env, "MAKEFLAGS"), None);
        assert_eq!(get_env(&env, "MAKEOPTS"), None);
        assert!(env.env_remove.contains(&"MAKEFLAGS".to_owned()));
        assert!(env.env_remove.contains(&"GNUMAKEFLAGS".to_owned()));
        assert!(env.env_remove.contains(&"MFLAGS".to_owned()));
        assert!(env.env_remove.contains(&"MAKEOPTS".to_owned()));

        // 1b. Explicit env_overrides MAKEOPTS="-j1" emits MAKEOPTS instead of removing it.
        let caps_env_j1 = ExistingCaps {
            make_jobs: Some(1),
            raw_makeopts: Some("-j1".into()),
            makeopts_from_env: true,
            ..ExistingCaps::default()
        };
        let env_explicit = ctrl.build_env(8, &caps_env_j1, Some(&js), Some("-j32"), None);
        assert_eq!(get_env(&env_explicit, "MAKEOPTS"), Some("-j1"));
        assert!(!env_explicit.env_remove.contains(&"MAKEOPTS".to_owned()));
        assert!(env_explicit.env_remove.contains(&"MAKEFLAGS".to_owned()));

        // 2. Explicit package.env -j2 (< FIFO capacity 8): omit FIFO so Make cannot grab 8 tokens.
        let caps_j2 = ExistingCaps {
            make_jobs: Some(2),
            raw_makeopts: Some("-j2 -l 8".into()),
            ..ExistingCaps::default()
        };
        let env_j2 = ctrl.build_env(6, &caps_j2, Some(&js), None, None);
        assert_eq!(
            (env_j2.parallel_jobs, env_j2.jobserver_fifo.is_some()),
            (2, false)
        );
        assert_eq!(get_env(&env_j2, "MAKEOPTS"), None);
        assert_eq!(get_env(&env_j2, "MAKEFLAGS"), None);

        // 3. RAM-throttled allocated_jobs=1 with make.conf -j12: omit FIFO and tighten MAKEOPTS to -j1.
        let caps_12 = ExistingCaps {
            make_jobs: Some(12),
            raw_makeopts: Some("--jobs 12 --load-average 28 -O".into()),
            ninja_jobs: Some(2),
            raw_ninjaopts: Some("-l 8 -j2".into()),
            cmake_jobs: Some(3),
            cargo_jobs: None,
            ..ExistingCaps::default()
        };
        let env_throttled = ctrl.build_env(1, &caps_12, Some(&js), None, None);
        assert_eq!(
            (
                env_throttled.parallel_jobs,
                env_throttled.jobserver_fifo.is_some()
            ),
            (1, false)
        );
        assert_eq!(
            get_env(&env_throttled, "MAKEOPTS"),
            Some("--load-average 28 -O -j1")
        );

        // 4. Normal parallel build (make_jobs 12 >= FIFO 8, base_k=6): attach FIFO & strip -j from MAKEOPTS.
        // Arbitrary ambient MAKEFLAGS (`-k --foo`) must NOT leak into clean FIFO MAKEFLAGS (`E1-08`).
        let env2 = ctrl.build_env(6, &caps_12, Some(&js), Some("-k -j32"), Some("/dev/null"));
        assert_eq!(
            (env2.parallel_jobs, env2.jobserver_fifo.is_some()),
            (6, true)
        );
        assert_eq!(get_env(&env2, "MAKEOPTS"), Some("--load-average 28 -O"));
        assert_eq!(
            get_env(&env2, "MAKEFLAGS"),
            Some(format!("-j6 --jobserver-auth=fifo:{}", js.path().display()).as_str())
        );
        assert_eq!(get_env(&env2, "NINJAOPTS"), Some("-l 8 -j2"));
        assert_eq!(get_env(&env2, "CMAKE_BUILD_PARALLEL_LEVEL"), Some("3"));
        assert_eq!(get_env(&env2, "CARGO_BUILD_JOBS"), Some("6"));
        assert!(
            get_env(&env2, "SANDBOX_WRITE")
                .is_some_and(|v| v.contains(&js.path().display().to_string()))
        );

        // 5. Normal parallel build with no Ninja cap: omits NINJAOPTS -j so eninja joins FIFO.
        let caps_default_ninja = ExistingCaps {
            make_jobs: Some(12),
            raw_makeopts: Some("-j12 -l28".into()),
            ..ExistingCaps::default()
        };
        let env3 = ctrl.build_env(6, &caps_default_ninja, Some(&js), None, None);
        assert!(env3.jobserver_fifo.is_some());
        assert_eq!(get_env(&env3, "NINJAOPTS"), None);

        // 6. E-04: RAM-throttled `max_ram_jobs = Some(4) < FIFO 8` detaches FIFO and bounds MAKEOPTS,
        //    while unthrottled `max_ram_jobs = Some(16) >= FIFO 8` keeps FIFO even when `base_k < 8`
        //    (e.g. MAKEOPTS > cores, mixed wave, or `counted_cores = 1`).
        let env_ram_cap = ctrl.build_env_os(4, Some(4), &caps_default_ninja, Some(&js), None);
        assert!(env_ram_cap.jobserver_fifo.is_none());
        assert_eq!(get_env(&env_ram_cap, "MAKEOPTS"), Some("-l28 -j4"));
        assert_eq!(get_env(&env_ram_cap, "NINJAOPTS"), Some("-j4"));
        let env_unthrottled_mixed =
            ctrl.build_env_os(6, Some(16), &caps_default_ninja, Some(&js), None);
        assert!(env_unthrottled_mixed.jobserver_fifo.is_some());
        assert_eq!(get_env(&env_unthrottled_mixed, "MAKEOPTS"), Some("-l28"));
    }

    #[test]
    fn format_throttle_reason_covers_all_gates() {
        let ctrl = AdmissionController::new(AdmissionConfig {
            max_jobs: 4,
            load_average: Some(28.0),
            ..Default::default()
        });
        let active = ActiveBuilds {
            total: 1,
            mega_count: 1,
            allocated_cores: 4,
            reserved_ram_bytes: GIB,
            reserved_tmpfs_bytes: 512 * MIB,
            reserved_tmpdir_bytes: 512 * MIB,
        };
        let metrics = HostMetrics {
            psi: Some(PsiSnapshot {
                some_avg10: 8.0,
                full_avg10: 0.0,
            }),
            mem: Some(MemSnapshot {
                total_bytes: 32 * GIB,
                // After deducting 1.5 GiB reserved -> ~2.1 GiB free
                available_bytes: (36 * GIB) / 10,
            }),
            tmpdir: Some(TmpdirSnapshot {
                // After deducting 0.5 GiB reserved -> ~1.2 GiB free
                free_bytes: (17 * GIB) / 10,
                is_tmpfs: true,
            }),
            load_avg_1m: Some(29.4),
            total_cores: 16,
        };
        assert_eq!(
            ctrl.format_throttle_reason(AdmissionReason::ConcurrencyLimit, &active, &metrics),
            None
        );
        assert_eq!(
            ctrl.format_throttle_reason(AdmissionReason::PsiPressure, &active, &metrics)
                .as_deref(),
            Some("PSI memory")
        );
        assert_eq!(
            ctrl.format_throttle_reason(AdmissionReason::MegaLimit, &active, &metrics)
                .as_deref(),
            Some("MEGA limit")
        );
        assert_eq!(
            ctrl.format_throttle_reason(AdmissionReason::LoadAverage, &active, &metrics)
                .as_deref(),
            Some("load 29.4 > 28.0")
        );
        assert_eq!(
            ctrl.format_throttle_reason(AdmissionReason::LowMemory, &active, &metrics)
                .as_deref(),
            Some("RAM 2.1 GiB free")
        );
        assert_eq!(
            ctrl.format_throttle_reason(AdmissionReason::LowTmpdirSpace, &active, &metrics)
                .as_deref(),
            Some("tmpfs 1.2 GiB free")
        );
    }

    #[test]
    fn auto_build_jobs_from_scales_across_hardware_tiers() {
        let cases = [
            (0, Some(GIB), 1),
            (1, Some(GIB), 1),
            (2, Some(2 * GIB), 1),
            (2, Some(4 * GIB), 2),
            (4, Some(8 * GIB), 2),
            (8, Some(16 * GIB), 4),
            (16, Some(8 * GIB), 4),
            (16, Some(32 * GIB), 8),
            (32, Some(64 * GIB), 8),
            (8, Some(0), 1),
            (0, None, 1),
            (2, None, 2),
            (8, None, 4),
            (32, None, 8),
        ];
        for (cores, ram, expected) in cases {
            assert_eq!(
                auto_build_jobs_from(cores, ram),
                expected,
                "cores={cores} ram={ram:?}"
            );
        }
        assert!((1..=8).contains(&auto_build_jobs()));
    }

    #[test]
    fn o09_disk_backed_tmpdir_tracks_reserved_tmpdir_bytes_without_ram_deduction() {
        let ctrl = AdmissionController::new(AdmissionConfig {
            max_jobs: 4,
            ..Default::default()
        });
        let pkg = hint("dev-libs/foo-1.0");
        let disk_metrics = HostMetrics {
            psi: None,
            mem: Some(MemSnapshot {
                total_bytes: 32 * GIB,
                available_bytes: 16 * GIB,
            }),
            // Disk-backed ext4/btrfs with 400 MiB free (fits 1 x 256 MiB, NOT 2 x 256 MiB).
            tmpdir: Some(TmpdirSnapshot {
                free_bytes: 400 * MIB,
                is_tmpfs: false,
            }),
            load_avg_1m: Some(0.5),
            total_cores: 8,
        };

        // First build is admitted with tmpfs_reservation=0 and tmpdir_reservation=256 MiB.
        let first = ctrl.evaluate(&pkg, &ActiveBuilds::default(), &disk_metrics);
        let (ram_res, tmpfs_res, tmpdir_res) = match first {
            AdmissionDecision::Admit {
                ram_reservation_bytes,
                tmpfs_reservation_bytes,
                tmpdir_reservation_bytes,
                ..
            } => (
                ram_reservation_bytes,
                tmpfs_reservation_bytes,
                tmpdir_reservation_bytes,
            ),
            other => panic!("expected first build admitted, got {other:?}"),
        };
        assert_eq!(tmpfs_res, 0, "disk-backed tmpdir must not deduct from RAM");
        assert_eq!(tmpdir_res, DEFAULT_STANDARD_TMP_BYTES);

        // Second concurrent build sees active.reserved_tmpdir_bytes=256 MiB -> 512 MiB > 400 MiB free!
        let active_one = ActiveBuilds {
            total: 1,
            mega_count: 0,
            allocated_cores: 2,
            reserved_ram_bytes: ram_res,
            reserved_tmpfs_bytes: tmpfs_res,
            reserved_tmpdir_bytes: tmpdir_res,
        };
        assert_eq!(
            ctrl.evaluate(&pkg, &active_one, &disk_metrics),
            AdmissionDecision::Deny(AdmissionReason::LowTmpdirSpace)
        );
        assert_eq!(
            ctrl.format_throttle_reason(
                AdmissionReason::LowTmpdirSpace,
                &active_one,
                &disk_metrics
            )
            .as_deref(),
            Some("tmpdir 144 MiB free")
        );

        // Verify disk-backed reservation is NOT deducted from RAM headroom:
        // with 3.2 GiB RAM available (margin 2 GiB + 512 MiB active + 512 MiB next = 3.0 GiB),
        // even a 6 GiB disk tmpdir reservation must NOT trigger LowMemory!
        let ample_disk_tight_ram = HostMetrics {
            mem: Some(MemSnapshot {
                total_bytes: 8 * GIB,
                available_bytes: 3200 * MIB,
            }),
            tmpdir: Some(TmpdirSnapshot {
                free_bytes: 100 * GIB,
                is_tmpfs: false,
            }),
            ..disk_metrics
        };
        let active_big_disk = ActiveBuilds {
            total: 1,
            mega_count: 0,
            allocated_cores: 1,
            reserved_ram_bytes: 512 * MIB,
            reserved_tmpfs_bytes: 0,
            reserved_tmpdir_bytes: 6 * GIB,
        };
        assert!(matches!(
            ctrl.evaluate(&pkg, &active_big_disk, &ample_disk_tight_ram),
            AdmissionDecision::Admit { .. }
        ));
    }
}
