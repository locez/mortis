//! Closed-loop OOM-proof admission controller & build-tool parallelism emitter.
//!
//! Combines:
//! - **Macro Admission ([`AdmissionController::evaluate_macro`])**:
//!   zero-double-count unmaterialized peak RAM (`U_i = P_peak - L_ram_i`),
//!   per-mount `st_dev` `PORTAGE_TMPDIR` free-space & `tmpfs` accounting, tier
//!   concurrency caps (`MAX_CONCURRENT_MEGA`, `max_heavy_concurrent`),
//!   closed-loop PSI/swap hysteresis, opt-in `--load-average` hysteresis +
//!   pacing, and universal Gate 8 slot-budget saturation protection.
//! - **Micro Parallelism ([`AimdState`])**: asymmetric 3-zone AIMD driving a
//!   shared dynamic FIFO [`crate::jobserver::JobserverVault`].
//! - **Build-Tool Environment (`build_env_os`)**: keeps verified FIFO tools
//!   (`emake`, `cargo`, BROOT `ninja >= 1.13`) attached under tight RAM,
//!   preserves non-`-j` `MAKEOPTS` across Portage `emake`, emits
//!   `NINJAOPTS="-l0"` when `make.conf` sets `NINJAOPTS=-jN`, and bounds
//!   non-jobserver tools while strictly respecting `env > package.env > make.conf`.

mod aimd;
mod caps;
pub mod linux_sys;
mod probe;
pub mod profile;

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::time::Instant;

use crate::jobserver::{FifoJobserver, build_makeflags_with_jobserver};
use crate::seam::BuildEnv;

use aimd::max_mem_psi_avg10;
pub use aimd::{AimdState, AimdTickOutcome, PressureLevel};
use caps::apply_jobs_flag;
pub use caps::{
    CheckreqsSpec, ExistingCaps, existing_caps_for_pkg, parse_checkreqs_memory, parse_jobs_flag,
    portage_tmpdir_for_pkg, portage_tmpdir_override, sandbox_write_for_pkg, scan_ebuild_checkreqs,
    scan_ebuild_checkreqs_memory, strip_jobs_flag,
};
pub(crate) use caps::{parse_and_strip_job_tokens, sandbox_write_for_pkg_os};
pub use linux_sys::{CgroupLimits, ProcTreeMem, ProcessTreeSampler, read_cgroup_limits};
pub use probe::{
    CpuStatSample, HostLoadSampler, HostMetrics, HostProbe, LinuxHostProbe, LiveHostLoad,
    MemSnapshot, PsiSnapshot, TmpdirSnapshot, is_tmpfs_in_mounts, parse_cpu_stat, parse_loadavg,
    parse_loadavg_1m, parse_meminfo, parse_memory_psi, stderr_terminal_cols, stderr_terminal_rows,
};
pub use profile::{
    BuildProfileStore, BuildToolKind, LearnedProfile, PackageProfile, PackageTier,
    classify_package, probe_broot_ninja_supports_fifo,
};

pub(super) const MIB: u64 = 1024 * 1024;
pub(super) const GIB: u64 = 1024 * MIB;

/// Memory PSI `some` shrink threshold (`avg10` or fast `Δtotal_us` %).
pub const PSI_SOME_SHRINK: f64 = 5.0;
/// Memory PSI `full` emergency shrink threshold (`avg10` or fast `Δtotal_us` %).
pub const PSI_FULL_SHRINK: f64 = 2.0;
/// Memory PSI `some` hysteresis hold floor (`avg10` %).
pub const PSI_SOME_HOLD: f64 = 2.0;
/// Memory PSI `full` early shrink / hold floor (`%`).
pub const PSI_FULL_HOLD: f64 = 0.5;
/// Fast memory PSI `some` emergency threshold (`%`).
pub const PSI_SOME_EMERGENCY: f64 = 15.0;
/// I/O PSI `full` shrink threshold (`%`).
pub const IO_PSI_FULL_SHRINK: f64 = 10.0;
/// I/O PSI `full` hysteresis hold floor (`%`).
pub const IO_PSI_FULL_HOLD: f64 = 4.0;
/// Swap-in rate (`Δpswpin / Δt`, pages/s) triggering `YellowShrink` (2 ticks).
pub const SWAP_IN_RATE_SHRINK: f64 = 500.0;
/// Swap-in rate (`Δpswpin / Δt`, pages/s) triggering `Emergency` (2 ticks).
pub const SWAP_IN_RATE_EMERGENCY: f64 = 2000.0;
/// Swap-in rate (`Δpswpin / Δt`, pages/s) holding AIMD grow-back.
pub const SWAP_IN_RATE_HOLD: f64 = 100.0;
/// Hard cap on simultaneous `Mega`-tier builds to prevent 3-way link cliffs.
pub const MAX_CONCURRENT_MEGA: usize = 2;
/// Free-space safety floor kept on `tmpfs` `PORTAGE_TMPDIR` mounts (512 MiB).
pub const TMPFS_FREE_MARGIN_BYTES: u64 = 512 * MIB;
/// Free-space safety floor kept on disk `PORTAGE_TMPDIR` mounts (256 MiB).
pub const DISK_FREE_MARGIN_BYTES: u64 = 256 * MIB;

/// Computes the dynamic RAM safety margin preserved free for `total_bytes`:
/// `min(2 GiB, 15% MemTotal)` floored at `min(512 MiB, 25% MemTotal)`.
pub fn safety_margin_bytes(total_bytes: u64) -> u64 {
    let pct15 = ((u128::from(total_bytes) * 15) / 100) as u64;
    let floor = (total_bytes / 4).min(512 * MIB);
    pct15.min(2 * GIB).max(floor)
}

/// Computes the concurrent `Heavy + Mega` build cap from effective CPU cores
/// and optional effective total RAM (`1..=4`).
pub fn max_heavy_concurrent(effective_cores: usize, effective_total_ram: Option<u64>) -> usize {
    let cpu_cap = (effective_cores / 4).clamp(1, 4);
    match effective_total_ram {
        Some(total) => {
            let ram_cap = if total < 14 * GIB {
                1
            } else {
                ((total / (10 * GIB)) as usize).clamp(2, 4)
            };
            cpu_cap.min(ram_cap).max(1)
        }
        None => cpu_cap,
    }
}

/// Computes the hardware-aware default concurrent source-build cap (`1..=8`)
/// from effective logical CPU core count and optional effective total RAM.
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

/// Probes cgroup-aware effective logical cores and total RAM to return the
/// hardware-aware default concurrent source-build cap (`1..=8`).
pub fn auto_build_jobs() -> usize {
    let host_cores = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1);
    let cg = read_cgroup_limits();
    let eff_cores = cg.effective_cores(host_cores);
    let total_ram = probe::read_meminfo(Path::new("/proc/meminfo"))
        .map(|m| cg.effective_mem_total(m.total_bytes))
        .or_else(|| cg.cg_soft_bytes());
    auto_build_jobs_from(eff_cores, total_ram)
}

/// Per-mount key isolating `tmpfs` vs disk mounts even in mock tests (`dev_id == 0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct MountKey {
    /// Filesystem `st_dev`.
    pub dev_id: u64,
    /// Whether the mount is `tmpfs`.
    pub is_tmpfs: bool,
}

impl From<TmpdirSnapshot> for MountKey {
    fn from(t: TmpdirSnapshot) -> Self {
        Self {
            dev_id: t.dev_id,
            is_tmpfs: t.is_tmpfs,
        }
    }
}

/// Snapshot of currently active parallel source builds with FIFO / non-FIFO
/// and per-mount `PORTAGE_TMPDIR` separation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ActiveBuilds {
    /// Total in-flight source builds.
    pub total: usize,
    /// In-flight builds attached to the shared FIFO jobserver.
    pub fifo_count: usize,
    /// Sum of statically bounded thread budgets across non-FIFO builds.
    pub non_fifo_reserved: usize,
    /// Active `Heavy`-tier builds not yet in `install`/`package`.
    pub compiling_heavy: usize,
    /// Active `Mega`-tier builds not yet in `install`/`package`.
    pub compiling_mega: usize,
    /// Sum of unmaterialized RAM reserves `U_i = max(0, P_peak - L_ram_i)`.
    pub unmat_ram_bytes: u64,
    /// Sum of unmaterialized RAM reserves for non-FIFO builds only.
    pub unmat_non_fifo_ram_bytes: u64,
    /// Sum of live resident `RssAnon` across FIFO builds only.
    pub live_fifo_ram_bytes: u64,
    /// Sum of live resident `RssAnon` across all active builds.
    pub live_total_ram_bytes: u64,
    /// True when live `/proc` process-tree RSS measurement is active (not `hidepid=2`).
    pub live_rss_ok: bool,
    /// Total unmaterialized `tmpfs` bytes across all active `tmpfs` mounts.
    pub unmat_tmpfs_bytes: u64,
    /// Per-mount unmaterialized `PORTAGE_TMPDIR` bytes (both `tmpfs` and disk).
    pub mount_unmat_tmp: BTreeMap<MountKey, u64>,
    /// Maximum `per_thread_ram_bytes` among active compiling FIFO builds.
    pub max_fifo_per_thread_bytes: u64,
    /// Maximum `per_thread_ram_bytes` among all active compiling builds.
    pub max_all_per_thread_bytes: u64,
    /// Maximum `link_headroom_bytes` among active compiling FIFO builds.
    pub max_fifo_link_headroom_bytes: u64,
}

/// How parallelism is delivered to an admitted build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParallelismMode {
    /// Attached to the shared dynamic FIFO jobserver with defense-in-depth `-j<safe_k>`.
    FifoShared {
        /// Defense-in-depth cap for unrecognized non-jobserver subprocesses.
        safe_k: usize,
    },
    /// Detached from FIFO with bounded static parallelism `-j<jobs>`.
    StaticBounded {
        /// Bounded thread count deducted via `non_fifo_reserved`.
        jobs: usize,
    },
}

/// Reason a build admission was deferred.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmissionReason {
    /// Concurrent build cap (`--jobs`) reached.
    ConcurrencyLimit,
    /// Linux memory PSI threshold exceeded.
    PsiPressure,
    /// Linux I/O PSI threshold exceeded.
    IoPsiPressure,
    /// Sustained swap/zram thrashing (`Δpswpin/Δt`).
    SwapThrash,
    /// `Mega`-tier concurrency cap or headroom reached.
    MegaLimit,
    /// Combined `Heavy + Mega` concurrency cap reached.
    HeavyLimit,
    /// Insufficient zero-double-count RAM headroom.
    LowMemory,
    /// Insufficient free space on this package's `PORTAGE_TMPDIR` mount.
    LowTmpdirSpace,
    /// 1-minute load average exceeds `--load-average` (with hysteresis/pacing).
    LoadAverage,
    /// Global slot budget saturated (`fifo_count + non_fifo_reserved >= target`).
    SlotBudgetSaturated,
    /// Draining active FIFO builds to cleanly reseed leaked tokens (`active_fifo == 0`).
    JobserverDrain,
}

/// Outcome of evaluating macro admission Gates 0–8 for a candidate build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmissionDecision {
    /// Candidate may be admitted (caller then clamps AIMD, pre-drains FIFO, and builds env).
    Admit {
        /// Whether this build can share the dynamic FIFO jobserver.
        can_fifo: bool,
        /// Remaining macro RAM headroom (`u64::MAX` when memory metrics are absent).
        admission_headroom: u64,
        /// Whether the candidate's `PORTAGE_TMPDIR` resides on `tmpfs`.
        is_tmpfs: bool,
        /// Mount identity key for per-mount tmpdir tracking.
        mount_key: MountKey,
    },
    /// Candidate must wait before starting.
    Deny(AdmissionReason),
}

/// Tuning knobs for [`AdmissionController`].
#[derive(Debug, Clone, PartialEq)]
pub struct AdmissionConfig {
    /// Maximum concurrent builds (`--jobs`).
    pub max_jobs: usize,
    /// Optional 1-minute load average cap (`--load-average`).
    pub load_average: Option<f64>,
    /// Memory PSI `some` shrink threshold (default `5.0`).
    pub psi_some_threshold: f64,
    /// Memory PSI `full` emergency threshold (default `2.0`).
    pub psi_full_threshold: f64,
    /// Optional explicit RAM safety margin override (`None` = dynamic `safety_margin_bytes`).
    pub safety_margin_bytes: Option<u64>,
    /// Default `PORTAGE_TMPDIR` directory.
    pub portage_tmpdir: PathBuf,
}

impl Default for AdmissionConfig {
    fn default() -> Self {
        Self {
            max_jobs: 1,
            load_average: None,
            psi_some_threshold: PSI_SOME_SHRINK,
            psi_full_threshold: PSI_FULL_SHRINK,
            safety_margin_bytes: None,
            portage_tmpdir: PathBuf::from("/var/tmp"),
        }
    }
}

/// Closed-loop OOM-proof admission controller.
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

    /// Returns the effective RAM safety margin for `total_bytes`.
    pub fn effective_safety_margin(&self, total_bytes: u64) -> u64 {
        self.config
            .safety_margin_bytes
            .unwrap_or_else(|| safety_margin_bytes(total_bytes))
    }

    /// Returns `true` when `pkg` can safely attach to the shared FIFO jobserver
    /// (never detaching solely for RAM; respects explicit user caps & Ninja probe).
    pub fn can_attach_fifo(
        pkg: &PackageProfile,
        caps: &ExistingCaps,
        pool_cap: usize,
        ninja_supports_fifo: bool,
        has_jobserver: bool,
    ) -> bool {
        if !has_jobserver || pool_cap <= 1 {
            return false;
        }
        let tool_ok = match pkg.tool_kind {
            BuildToolKind::FifoMake | BuildToolKind::FifoCargo => true,
            BuildToolKind::NinjaFamily => ninja_supports_fifo,
            BuildToolKind::NonFifoStatic => false,
        };
        if !tool_ok {
            return false;
        }
        caps.make_jobs.is_none_or(|m| m >= pool_cap)
            && caps.cargo_jobs.is_none_or(|c| c >= pool_cap)
            && caps.cmake_jobs.is_none_or(|c| c >= pool_cap)
            && (pkg.tool_kind != BuildToolKind::NinjaFamily
                || caps.ninja_jobs.is_none_or(|n| n >= pool_cap))
    }

    /// Evaluates macro admission Gates 0–8 for candidate `pkg`.
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_macro(
        &self,
        pkg: &PackageProfile,
        caps: &ExistingCaps,
        active: &ActiveBuilds,
        metrics: &HostMetrics,
        aimd: &mut AimdState,
        pool_cap: usize,
        ninja_supports_fifo: bool,
        has_jobserver: bool,
        drain_to_reseed: bool,
        now: Instant,
    ) -> AdmissionDecision {
        let max_jobs = self.config.max_jobs.max(1);
        if active.total >= max_jobs {
            return AdmissionDecision::Deny(AdmissionReason::ConcurrencyLimit);
        }

        let can_fifo =
            Self::can_attach_fifo(pkg, caps, pool_cap, ninja_supports_fifo, has_jobserver);
        let is_tmpfs = metrics.tmpdir.is_some_and(|t| t.is_tmpfs);
        let mount_key = metrics.tmpdir.map(MountKey::from).unwrap_or_default();
        let headroom = metrics.mem.map_or(u64::MAX, |mem| {
            let margin = self.effective_safety_margin(mem.total_bytes);
            mem.available_bytes
                .saturating_sub(margin)
                .saturating_sub(active.unmat_ram_bytes)
                .saturating_sub(active.unmat_tmpfs_bytes)
        });

        // Zero-deadlock invariant: active.total == 0 always makes progress.
        if active.total == 0 {
            return AdmissionDecision::Admit {
                can_fifo,
                admission_headroom: headroom,
                is_tmpfs,
                mount_key,
            };
        }

        // Gate 1: Drain-to-reseed pauses new FIFO admissions until active_fifo == 0.
        if can_fifo && drain_to_reseed {
            return AdmissionDecision::Deny(AdmissionReason::JobserverDrain);
        }

        // Gate 2: Closed-loop pressure & live PSI snapshot.
        if let Some(reason) = aimd.admission_pause_reason(now) {
            return AdmissionDecision::Deny(reason);
        }
        let (some_avg, full_avg) = max_mem_psi_avg10(metrics);
        if some_avg >= self.config.psi_some_threshold || full_avg >= self.config.psi_full_threshold
        {
            return AdmissionDecision::Deny(AdmissionReason::PsiPressure);
        }

        // Gate 3: Opt-in --load-average with 10% hysteresis + 2s pacing.
        if let (Some(limit), Some(load1)) = (self.config.load_average, metrics.load_avg_1m)
            && !aimd.check_load_average(limit, load1, now)
        {
            return AdmissionDecision::Deny(AdmissionReason::LoadAverage);
        }

        // Gate 4: Per-mount PORTAGE_TMPDIR free space guard (tmpfs and disk).
        if let Some(tmp) = metrics.tmpdir {
            let active_mount = active.mount_unmat_tmp.get(&mount_key).copied().unwrap_or(0);
            let tmp_margin = if tmp.is_tmpfs {
                TMPFS_FREE_MARGIN_BYTES
            } else {
                DISK_FREE_MARGIN_BYTES
            };
            let needed_tmp = active_mount
                .saturating_add(pkg.tmp_est_bytes)
                .saturating_add(tmp_margin);
            if tmp.free_bytes < needed_tmp {
                return AdmissionDecision::Deny(AdmissionReason::LowTmpdirSpace);
            }
        }

        // Gate 5: Tier concurrency caps (Mega <= 2, Heavy+Mega <= max_heavy).
        let is_mega = pkg.tier == PackageTier::Mega;
        let is_heavy = pkg.tier == PackageTier::Heavy;
        if is_mega && active.compiling_mega >= MAX_CONCURRENT_MEGA {
            return AdmissionDecision::Deny(AdmissionReason::MegaLimit);
        }
        let max_heavy = max_heavy_concurrent(
            metrics.total_cores.max(1),
            metrics.mem.map(|m| m.total_bytes),
        );
        if (is_mega || is_heavy)
            && active.compiling_heavy.saturating_add(active.compiling_mega) >= max_heavy
        {
            return AdmissionDecision::Deny(if is_mega && active.compiling_mega >= 1 {
                AdmissionReason::MegaLimit
            } else {
                AdmissionReason::HeavyLimit
            });
        }

        // Gate 6: Zero-double-count macro RAM check.
        if metrics.mem.is_some() {
            let needed =
                pkg.peak_ram_bytes
                    .saturating_add(if is_tmpfs { pkg.tmp_est_bytes } else { 0 });
            if headroom < needed {
                return AdmissionDecision::Deny(if is_mega && active.compiling_mega >= 1 {
                    AdmissionReason::MegaLimit
                } else {
                    AdmissionReason::LowMemory
                });
            }
        } else if is_mega && active.compiling_mega >= 1 {
            return AdmissionDecision::Deny(AdmissionReason::MegaLimit);
        }

        // Gate 8 (universal): block BOTH FifoShared and StaticBounded when
        // active implicit/reserved slots already fill target_global_slots.
        if active.fifo_count.saturating_add(active.non_fifo_reserved) >= aimd.target_slots().max(1)
        {
            return AdmissionDecision::Deny(AdmissionReason::SlotBudgetSaturated);
        }

        AdmissionDecision::Admit {
            can_fifo,
            admission_headroom: headroom,
            is_tmpfs,
            mount_key,
        }
    }

    /// Computes panic-free defense-in-depth `safe_k` for a `FifoShared` build.
    pub fn compute_fifo_safe_k(
        target_global_slots: usize,
        active_after: usize,
        caps: &ExistingCaps,
    ) -> usize {
        let target = target_global_slots.max(1);
        (target / active_after.max(1))
            .max(2)
            .min(target)
            .min(caps.make_jobs.unwrap_or(usize::MAX))
            .max(1)
    }

    /// Computes RAM- and tier-aware bounded parallelism for a `StaticBounded` build.
    #[allow(clippy::too_many_arguments)]
    pub fn compute_static_k(
        &self,
        pkg: &PackageProfile,
        caps: &ExistingCaps,
        active: &ActiveBuilds,
        metrics: &HostMetrics,
        target_global_slots: usize,
        admission_headroom: u64,
        is_tmpfs: bool,
        ready_count: usize,
    ) -> usize {
        let target = target_global_slots.max(1);
        let max_jobs = self.config.max_jobs.max(1);
        let cand_footprint = pkg
            .peak_ram_bytes
            .saturating_add(if is_tmpfs { pkg.tmp_est_bytes } else { 0 })
            .max(1);
        let more_fit = if admission_headroom == u64::MAX {
            max_jobs
        } else {
            ((admission_headroom / cand_footprint) as usize).max(1)
        };
        let m_tot = metrics.mem.map(|m| m.total_bytes);
        let tier_cap = match pkg.tier {
            PackageTier::Mega => {
                if m_tot.is_none_or(|t| t >= 32 * GIB) {
                    2
                } else {
                    1
                }
            }
            PackageTier::Heavy => max_heavy_concurrent(metrics.total_cores.max(1), m_tot),
            PackageTier::Standard | PackageTier::Light => max_jobs,
        };
        let expected_conc = active
            .total
            .saturating_add(more_fit.min(ready_count.max(1)))
            .min(max_jobs)
            .min(tier_cap)
            .clamp(1, 3);
        let fair_share = target.div_ceil(expected_conc);
        let max_safe = target
            .saturating_sub(active.non_fifo_reserved.saturating_add(active.fifo_count))
            .max(1);
        let ram_cap = if admission_headroom != u64::MAX && pkg.per_thread_ram_bytes > 0 {
            let tmp_res = if is_tmpfs {
                pkg.tmp_est_bytes.min(admission_headroom / 2)
            } else {
                0
            };
            (admission_headroom.saturating_sub(tmp_res) / pkg.per_thread_ram_bytes).max(1) as usize
        } else {
            target
        };
        let user_cap = static_user_cap(pkg.tool_kind, caps);
        fair_share.min(max_safe).min(ram_cap).min(user_cap).max(1)
    }

    /// Computes [`BuildEnv`] for an admitted build, enforcing Gentoo eclass
    /// jobserver rules (`emake` non-`-j` preservation in `MAKEFLAGS`,
    /// `NINJAOPTS="-l0"` override when `make.conf` sets `NINJAOPTS=-jN`,
    /// `CMAKE_BUILD_PARALLEL_LEVEL` FIFO safety, defense-in-depth `NINJAOPTS`
    /// when `!ninja_supports_fifo`, `GOMAXPROCS` clamping, lossless `OsString`
    /// `SANDBOX_WRITE`, and strict user cap respect).
    pub(crate) fn build_env_os(
        &self,
        mode: ParallelismMode,
        tool_kind: BuildToolKind,
        caps: &ExistingCaps,
        jobserver: Option<&FifoJobserver>,
        ninja_supports_fifo: bool,
        existing_sandbox_write: Option<&OsStr>,
    ) -> BuildEnv {
        let mut env_vars = Vec::with_capacity(7);
        let mut env_vars_os = Vec::new();
        let mut env_remove = vec!["GNUMAKEFLAGS".to_owned(), "MFLAGS".to_owned()];

        let attached = match (mode, jobserver) {
            (ParallelismMode::FifoShared { safe_k }, Some(js)) => Some((safe_k.max(1), js)),
            _ => None,
        };

        if let Some((raw_safe_k, js)) = attached {
            let safe_k = raw_safe_k.min(caps.make_jobs.unwrap_or(usize::MAX)).max(1);
            let k_ninja = safe_k.min(caps.ninja_jobs.unwrap_or(usize::MAX)).max(1);
            let k_cmake = safe_k.min(caps.cmake_jobs.unwrap_or(usize::MAX)).max(1);
            let k_cargo = safe_k.min(caps.cargo_jobs.unwrap_or(usize::MAX)).max(1);
            if !ninja_supports_fifo {
                env_vars.push(("CMAKE_BUILD_PARALLEL_LEVEL".to_owned(), k_cmake.to_string()));
            } else if caps.cmake_jobs.is_none() {
                env_remove.push("CMAKE_BUILD_PARALLEL_LEVEL".to_owned());
            } else if tool_kind == BuildToolKind::NinjaFamily {
                env_vars.push(("CMAKE_BUILD_PARALLEL_LEVEL".to_owned(), String::new()));
            } else {
                env_vars.push(("CMAKE_BUILD_PARALLEL_LEVEL".to_owned(), k_cmake.to_string()));
            }
            env_vars.push(("CARGO_BUILD_JOBS".to_owned(), k_cargo.to_string()));
            if caps.gomaxprocs.is_none_or(|g| g > safe_k) {
                env_vars.push(("GOMAXPROCS".to_owned(), safe_k.to_string()));
            }
            let sanitized = strip_jobs_flag(caps.raw_makeopts.as_deref().unwrap_or_default());
            env_vars.push(("MAKEOPTS".to_owned(), sanitized));
            env_vars.push((
                "MAKEFLAGS".to_owned(),
                build_makeflags_with_jobserver(caps.raw_makeopts.as_deref(), safe_k, js.path()),
            ));
            let sb_os = js.sandbox_write_value_os(existing_sandbox_write);
            if let Some(sb_utf8) = sb_os.to_str() {
                env_vars.push(("SANDBOX_WRITE".to_owned(), sb_utf8.to_owned()));
            } else {
                env_vars_os.push((OsString::from("SANDBOX_WRITE"), sb_os));
            }
            if !ninja_supports_fifo || caps.ninja_jobs.is_some_and(|n| n < js.capacity()) {
                env_vars.push((
                    "NINJAOPTS".to_owned(),
                    apply_jobs_flag(caps.raw_ninjaopts.as_deref(), k_ninja),
                ));
            } else if let Some(raw_ninja) = caps.raw_ninjaopts.as_deref() {
                let stripped = strip_jobs_flag(raw_ninja);
                if stripped.is_empty() {
                    env_vars.push(("NINJAOPTS".to_owned(), "-l0".to_owned()));
                } else {
                    env_vars.push(("NINJAOPTS".to_owned(), stripped));
                }
            } else {
                env_remove.push("NINJAOPTS".to_owned());
            }
            BuildEnv {
                parallel_jobs: safe_k,
                jobserver_fifo: Some(js.path().to_path_buf()),
                env_vars,
                env_vars_os,
                env_remove,
            }
        } else {
            let requested = match mode {
                ParallelismMode::StaticBounded { jobs } => jobs.max(1),
                ParallelismMode::FifoShared { safe_k } => safe_k.max(1),
            };
            let base_k = requested.min(caps.make_jobs.unwrap_or(usize::MAX)).max(1);
            let k_ninja = base_k.min(caps.ninja_jobs.unwrap_or(usize::MAX)).max(1);
            let k_cmake = base_k.min(caps.cmake_jobs.unwrap_or(usize::MAX)).max(1);
            let k_cargo = base_k.min(caps.cargo_jobs.unwrap_or(usize::MAX)).max(1);
            env_remove.push("MAKEFLAGS".to_owned());
            env_vars.push(("CMAKE_BUILD_PARALLEL_LEVEL".to_owned(), k_cmake.to_string()));
            env_vars.push(("CARGO_BUILD_JOBS".to_owned(), k_cargo.to_string()));
            if caps.gomaxprocs.is_none_or(|g| g > base_k) {
                env_vars.push(("GOMAXPROCS".to_owned(), base_k.to_string()));
            }
            env_vars.push((
                "NINJAOPTS".to_owned(),
                apply_jobs_flag(caps.raw_ninjaopts.as_deref(), k_ninja),
            ));
            if caps.make_jobs != Some(base_k) {
                env_vars.push((
                    "MAKEOPTS".to_owned(),
                    apply_jobs_flag(caps.raw_makeopts.as_deref(), base_k),
                ));
            } else if caps.makeopts_from_env {
                if let Some(raw) = caps.raw_makeopts.as_deref() {
                    env_vars.push(("MAKEOPTS".to_owned(), raw.to_owned()));
                }
            } else {
                env_remove.push("MAKEOPTS".to_owned());
            }
            BuildEnv {
                parallel_jobs: base_k,
                jobserver_fifo: None,
                env_vars,
                env_vars_os,
                env_remove,
            }
        }
    }

    /// Formats a concise live throttle reason for [`crate::ExecEvent::AdmissionStatus`],
    /// returning `None` for normal [`AdmissionReason::ConcurrencyLimit`] saturation.
    pub(crate) fn format_throttle_reason(
        &self,
        reason: AdmissionReason,
        active: &ActiveBuilds,
        metrics: &HostMetrics,
    ) -> Option<String> {
        match reason {
            AdmissionReason::ConcurrencyLimit => None,
            AdmissionReason::PsiPressure => Some("PSI memory".to_owned()),
            AdmissionReason::IoPsiPressure => Some("PSI I/O".to_owned()),
            AdmissionReason::SwapThrash => Some("swap thrash".to_owned()),
            AdmissionReason::MegaLimit => Some("MEGA limit".to_owned()),
            AdmissionReason::HeavyLimit => Some("Heavy limit".to_owned()),
            AdmissionReason::SlotBudgetSaturated => Some("slot budget".to_owned()),
            AdmissionReason::JobserverDrain => Some("jobserver reseed".to_owned()),
            AdmissionReason::LoadAverage => match (metrics.load_avg_1m, self.config.load_average) {
                (Some(load1), Some(limit)) => Some(format!("load {load1:.1} > {limit:.1}")),
                _ => Some("load average".to_owned()),
            },
            AdmissionReason::LowMemory => match metrics.mem {
                Some(mem) => {
                    let avail = mem
                        .available_bytes
                        .saturating_sub(active.unmat_ram_bytes)
                        .saturating_sub(active.unmat_tmpfs_bytes);
                    Some(format!("RAM {} free", format_bytes_short(avail)))
                }
                None => Some("low RAM".to_owned()),
            },
            AdmissionReason::LowTmpdirSpace => match metrics.tmpdir {
                Some(tmp) => {
                    let key = MountKey::from(tmp);
                    let unmat = active.mount_unmat_tmp.get(&key).copied().unwrap_or(0);
                    let avail = tmp.free_bytes.saturating_sub(unmat);
                    let label = if tmp.is_tmpfs { "tmpfs" } else { "tmpdir" };
                    Some(format!("{label} {} free", format_bytes_short(avail)))
                }
                None => Some("low tmpdir space".to_owned()),
            },
        }
    }
}

fn static_user_cap(tool_kind: BuildToolKind, caps: &ExistingCaps) -> usize {
    let mut cap = caps.make_jobs.unwrap_or(usize::MAX);
    match tool_kind {
        BuildToolKind::NinjaFamily => cap = cap.min(caps.ninja_jobs.unwrap_or(usize::MAX)),
        BuildToolKind::FifoCargo => cap = cap.min(caps.cargo_jobs.unwrap_or(usize::MAX)),
        BuildToolKind::NonFifoStatic => {
            cap = cap
                .min(caps.gomaxprocs.unwrap_or(usize::MAX))
                .min(caps.ninja_jobs.unwrap_or(usize::MAX))
                .min(caps.cargo_jobs.unwrap_or(usize::MAX));
        }
        BuildToolKind::FifoMake => {}
    }
    cap.max(1)
}

fn format_bytes_short(bytes: u64) -> String {
    if bytes >= GIB {
        format!("{:.1} GiB", bytes as f64 / GIB as f64)
    } else {
        format!("{} MiB", bytes / MIB)
    }
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
