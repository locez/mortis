//! 4-Gate OOM-Proof Admission Controller for parallel ebuild builds.
//!
//! - **Gate 1 (PSI)**: Reads `/proc/pressure/memory` (`some avg10 > 5.0` or
//!   `full avg10 > 0.0` pauses new admissions; clean no-op when unreadable).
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

mod probe;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use mortis_pms::{Cpv, PackagePattern, Slot};
use mortis_store::config::PortageConfig;

use crate::jobserver::FifoJobserver;
use crate::seam::BuildEnv;

pub use probe::{
    HostMetrics, HostProbe, LinuxHostProbe, MemSnapshot, PsiSnapshot, TmpdirSnapshot,
    is_tmpfs_in_mounts, parse_loadavg_1m, parse_meminfo, parse_memory_psi,
};

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;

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
    /// Sum of `tmpfs` build-space reservations across in-flight builds (bytes).
    pub reserved_tmpfs_bytes: u64,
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
        /// RAM reservation to account while in flight.
        ram_reservation_bytes: u64,
        /// `tmpfs` reservation to account while in flight (`0` if not tmpfs).
        tmpfs_reservation_bytes: u64,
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
    /// Gate 1 PSI `full avg10` pause threshold (default `0.0`).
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
            psi_full_threshold: 0.0,
            safety_margin_bytes: DEFAULT_RAM_SAFETY_MARGIN,
            per_thread_ram_bytes: DEFAULT_PER_THREAD_RAM_BYTES,
            portage_tmpdir: PathBuf::from("/var/tmp"),
        }
    }
}

/// Existing user-configured parallelism caps extracted from `make.conf` and
/// `/etc/portage/package.env` (never overridden upward).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExistingCaps {
    /// Explicit `-j` cap in `MAKEOPTS`, if any.
    pub make_jobs: Option<usize>,
    /// Raw existing `MAKEOPTS` value (preserving non-`-j` flags like `-l`/`-O`).
    pub raw_makeopts: Option<String>,
    /// Explicit `-j` cap in `NINJAOPTS`, if any.
    pub ninja_jobs: Option<usize>,
    /// Raw existing `NINJAOPTS` value (preserving non-`-j` flags).
    pub raw_ninjaopts: Option<String>,
    /// Explicit `CMAKE_BUILD_PARALLEL_LEVEL`, if any.
    pub cmake_jobs: Option<usize>,
    /// Explicit `CARGO_BUILD_JOBS`, if any.
    pub cargo_jobs: Option<usize>,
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

        // Gate 1: Memory PSI (no-op when unreadable).
        if let Some(psi) = metrics.psi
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

        // Gate 2: PORTAGE_TMPDIR free space check.
        if let Some(tmp) = metrics.tmpdir {
            let needed_tmp = active
                .reserved_tmpfs_bytes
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
            // Without /proc/meminfo telemetry, conservatively cap MEGA to 1.
            return AdmissionDecision::Deny(AdmissionReason::MegaLimit);
        }

        // Gate 3: Build-system-aware parallelism K = min(free_cores, ram_headroom / per_thread).
        let total_cores = metrics.total_cores.max(1);
        let free_cores = total_cores.saturating_sub(active.allocated_cores).max(1);
        let ram_jobs = match ram_headroom {
            Some(headroom) if self.config.per_thread_ram_bytes > 0 => {
                (headroom / self.config.per_thread_ram_bytes).max(1) as usize
            }
            _ => free_cores,
        };
        let parallel_jobs = free_cores.min(ram_jobs).clamp(1, total_cores);

        AdmissionDecision::Admit {
            parallel_jobs,
            ram_reservation_bytes: pkg_ram,
            tmpfs_reservation_bytes: tmpfs_deduct,
            is_mega,
        }
    }

    /// Gate 3: computes [`BuildEnv`] for a package, bounding `NINJAOPTS`,
    /// `CMAKE_BUILD_PARALLEL_LEVEL`, `CARGO_BUILD_JOBS`, and optional FIFO
    /// jobserver `MAKEFLAGS` + `SANDBOX_WRITE` while **never overriding an
    /// explicit user `-j` cap (especially `-j1`)** from `make.conf` or
    /// `/etc/portage/package.env`.
    pub fn build_env(
        &self,
        allocated_jobs: usize,
        caps: &ExistingCaps,
        jobserver: Option<&FifoJobserver>,
        existing_makeflags: Option<&str>,
        existing_sandbox_write: Option<&str>,
    ) -> BuildEnv {
        let base_k = allocated_jobs
            .max(1)
            .min(caps.make_jobs.unwrap_or(usize::MAX))
            .max(1);
        let k_ninja = base_k.min(caps.ninja_jobs.unwrap_or(usize::MAX)).max(1);
        let k_cmake = base_k.min(caps.cmake_jobs.unwrap_or(usize::MAX)).max(1);
        let k_cargo = base_k.min(caps.cargo_jobs.unwrap_or(usize::MAX)).max(1);

        let mut env_vars = Vec::with_capacity(6);
        let ninjaopts = apply_jobs_flag(caps.raw_ninjaopts.as_deref(), k_ninja);
        env_vars.push(("NINJAOPTS".to_owned(), ninjaopts));
        env_vars.push(("CMAKE_BUILD_PARALLEL_LEVEL".to_owned(), k_cmake.to_string()));
        env_vars.push(("CARGO_BUILD_JOBS".to_owned(), k_cargo.to_string()));

        // Never attach a multi-token FIFO jobserver when MAKEOPTS pins -j1.
        // When attaching the FIFO jobserver, strip -jN/--jobs=N from MAKEOPTS so
        // Gentoo's `emake` does not force `-jN` on make's argv (which causes GNU
        // Make to reset jobserver mode), while passing `-j{base_k}` + FIFO auth
        // via `MAKEFLAGS`.
        let attach_jobserver = jobserver.filter(|_| caps.make_jobs != Some(1));
        if let Some(js) = attach_jobserver {
            let sanitized_makeopts =
                strip_jobs_flag(caps.raw_makeopts.as_deref().unwrap_or_default());
            env_vars.push(("MAKEOPTS".to_owned(), sanitized_makeopts));
            env_vars.extend(js.env_overrides(base_k, existing_makeflags, existing_sandbox_write));
        }

        BuildEnv {
            parallel_jobs: base_k,
            jobserver_fifo: attach_jobserver.map(|js| js.path().to_path_buf()),
            env_vars,
        }
    }
}

/// Resolves per-package existing parallelism caps from `PortageConfig`
/// (`make.conf` / `vars` + matching `/etc/portage/package.env` entries).
pub fn existing_caps_for_pkg(
    config: &PortageConfig,
    cpv_str: &str,
    slot_str: &str,
    repo: Option<&str>,
) -> ExistingCaps {
    let mut vars: BTreeMap<&str, &str> = BTreeMap::new();
    for key in [
        "MAKEOPTS",
        "NINJAOPTS",
        "CMAKE_BUILD_PARALLEL_LEVEL",
        "CARGO_BUILD_JOBS",
    ] {
        if let Some(val) = config.var(key) {
            vars.insert(key, val);
        }
    }

    if let Ok(cpv) = cpv_str.parse::<Cpv>() {
        let slot = slot_str.parse::<Slot>().ok();
        for (pattern_str, env_names) in &config.user_package_env {
            let Ok(pat) = pattern_str.parse::<PackagePattern>() else {
                continue;
            };
            if !pat.matches_pkg(&cpv, slot.as_ref(), repo) {
                continue;
            }
            for env_name in env_names {
                if let Some(env_map) = config.env_files.get(env_name) {
                    for key in [
                        "MAKEOPTS",
                        "NINJAOPTS",
                        "CMAKE_BUILD_PARALLEL_LEVEL",
                        "CARGO_BUILD_JOBS",
                    ] {
                        if let Some(val) = env_map.get(key) {
                            vars.insert(key, val.as_str());
                        }
                    }
                }
            }
        }
    }

    ExistingCaps {
        make_jobs: vars.get("MAKEOPTS").and_then(|v| parse_jobs_flag(v)),
        raw_makeopts: vars.get("MAKEOPTS").map(|v| (*v).to_owned()),
        ninja_jobs: vars.get("NINJAOPTS").and_then(|v| parse_jobs_flag(v)),
        raw_ninjaopts: vars.get("NINJAOPTS").map(|v| (*v).to_owned()),
        cmake_jobs: vars
            .get("CMAKE_BUILD_PARALLEL_LEVEL")
            .and_then(|v| v.trim().parse::<usize>().ok())
            .filter(|&n| n > 0),
        cargo_jobs: vars
            .get("CARGO_BUILD_JOBS")
            .and_then(|v| v.trim().parse::<usize>().ok())
            .filter(|&n| n > 0),
    }
}

/// Returns a per-package `PORTAGE_TMPDIR` override from `/etc/portage/package.env`,
/// or `None` when no matching `package.env` entry overrides `PORTAGE_TMPDIR`.
pub fn portage_tmpdir_override(
    config: &PortageConfig,
    cpv_str: &str,
    slot_str: &str,
    repo: Option<&str>,
) -> Option<PathBuf> {
    let cpv = cpv_str.parse::<Cpv>().ok()?;
    let slot = slot_str.parse::<Slot>().ok();
    let mut found: Option<&str> = None;
    for (pattern_str, env_names) in &config.user_package_env {
        let Ok(pat) = pattern_str.parse::<PackagePattern>() else {
            continue;
        };
        if !pat.matches_pkg(&cpv, slot.as_ref(), repo) {
            continue;
        }
        for env_name in env_names {
            if let Some(val) = config
                .env_files
                .get(env_name)
                .and_then(|m| m.get("PORTAGE_TMPDIR"))
                .filter(|s| !s.is_empty())
            {
                found = Some(val.as_str());
            }
        }
    }
    found.map(PathBuf::from)
}

/// Resolves effective `PORTAGE_TMPDIR` for a package (honoring `package.env`).
pub fn portage_tmpdir_for_pkg(
    config: &PortageConfig,
    cpv_str: &str,
    slot_str: &str,
    repo: Option<&str>,
) -> PathBuf {
    portage_tmpdir_override(config, cpv_str, slot_str, repo).unwrap_or_else(|| {
        PathBuf::from(
            config
                .var("PORTAGE_TMPDIR")
                .filter(|s| !s.is_empty())
                .unwrap_or("/var/tmp"),
        )
    })
}

/// Returns `true` when `cpv` is a known `MEGA`-class package or declares
/// `CHECKREQS_MEMORY >= 4 GiB`.
pub fn is_mega_package(cpv_str: &str, checkreqs_memory_bytes: Option<u64>) -> bool {
    if checkreqs_memory_bytes.is_some_and(|bytes| bytes >= MEGA_CHECKREQS_THRESHOLD) {
        return true;
    }
    let cp = cpv_str
        .parse::<Cpv>()
        .map(|c| c.cp())
        .unwrap_or_else(|_| cpv_str.to_owned());
    if cp.starts_with("llvm-core/") {
        return true;
    }
    matches!(
        cp.as_str(),
        "sys-devel/llvm"
            | "dev-lang/rust"
            | "sys-devel/gcc"
            | "www-client/chromium"
            | "www-client/firefox"
            | "net-libs/webkit-gtk"
            | "dev-qt/qtwebengine"
            | "app-office/libreoffice"
    )
}

/// Parses a `check-reqs.eclass` `CHECKREQS_MEMORY` value (e.g. `"8G"`,
/// `"4096M"`, `"4096"`, `"1T"`) into bytes.
pub fn parse_checkreqs_memory(raw: &str) -> Option<u64> {
    let s = raw.trim().trim_matches(|c| c == '"' || c == '\'');
    if s.is_empty() {
        return None;
    }
    let last = s.as_bytes()[s.len() - 1];
    let (num_str, mult) = match last {
        b'T' | b't' => (&s[..s.len() - 1], 1024 * GIB),
        b'G' | b'g' => (&s[..s.len() - 1], GIB),
        b'M' | b'm' => (&s[..s.len() - 1], MIB),
        b'K' | b'k' => (&s[..s.len() - 1], 1024),
        b'0'..=b'9' => (s, MIB),
        _ => return None,
    };
    let val: u64 = num_str.trim().parse().ok()?;
    val.checked_mul(mult)
}

/// Scans an ebuild file for a simple top-level `CHECKREQS_MEMORY=...` hint.
pub fn scan_ebuild_checkreqs_memory(ebuild_path: &Path) -> Option<u64> {
    let text = fs::read_to_string(ebuild_path).ok()?;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("CHECKREQS_MEMORY=") {
            let token = rest.split('#').next().unwrap_or(rest).trim();
            if let Some(bytes) = parse_checkreqs_memory(token) {
                return Some(bytes);
            }
        }
    }
    None
}

/// Extracts an explicit `-jN`, `-j N`, `--jobs=N`, or `--jobs N` value from
/// `MAKEOPTS` or `NINJAOPTS` (last occurrence wins, matching GNU Make / Ninja).
pub fn parse_jobs_flag(flags: &str) -> Option<usize> {
    let tokens: Vec<&str> = flags.split_whitespace().collect();
    let mut found = None;
    let mut i = 0;
    while i < tokens.len() {
        let tok = tokens[i];
        if tok == "-j" || tok == "--jobs" {
            if let Some(next) = tokens.get(i + 1)
                && let Ok(n) = next.parse::<usize>()
                && n > 0
            {
                found = Some(n);
                i += 2;
                continue;
            }
        } else if let Some(rest) = tok.strip_prefix("-j") {
            if let Ok(n) = rest.parse::<usize>()
                && n > 0
            {
                found = Some(n);
            }
        } else if let Some(rest) = tok.strip_prefix("--jobs=")
            && let Ok(n) = rest.parse::<usize>()
            && n > 0
        {
            found = Some(n);
        }
        i += 1;
    }
    found
}

/// Strips `-jN`, `-j N`, `--jobs=N`, and `--jobs N` tokens from `MAKEOPTS` or
/// `NINJAOPTS` while preserving unrelated flags (`-l`, `--load-average`, `-O`, etc.).
pub fn strip_jobs_flag(flags: &str) -> String {
    strip_jobs_tokens(flags).join(" ")
}

fn strip_jobs_tokens(raw: &str) -> Vec<&str> {
    let tokens: Vec<&str> = raw.split_whitespace().collect();
    let mut out = Vec::with_capacity(tokens.len());
    let mut i = 0;
    while i < tokens.len() {
        let tok = tokens[i];
        if tok == "-j" || tok == "--jobs" {
            if tokens
                .get(i + 1)
                .is_some_and(|next| next.parse::<usize>().is_ok())
            {
                i += 2;
                continue;
            }
        } else if tok
            .strip_prefix("-j")
            .is_some_and(|r| r.parse::<usize>().is_ok())
            || tok
                .strip_prefix("--jobs=")
                .is_some_and(|r| r.parse::<usize>().is_ok())
        {
            i += 1;
            continue;
        }
        out.push(tok);
        i += 1;
    }
    out
}

fn apply_jobs_flag(existing: Option<&str>, k: usize) -> String {
    let k_flag = format!("-j{k}");
    let Some(raw) = existing.map(str::trim).filter(|s| !s.is_empty()) else {
        return k_flag;
    };
    let mut out = strip_jobs_tokens(raw);
    out.push(&k_flag);
    out.join(" ")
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
        assert_eq!(
            ctrl.evaluate(&pkg, &active, &some_hot),
            AdmissionDecision::Deny(AdmissionReason::PsiPressure)
        );

        let mut full_hot = ok_metrics;
        full_hot.psi = Some(PsiSnapshot {
            some_avg10: 0.2,
            full_avg10: 0.05,
        });
        assert_eq!(
            ctrl.evaluate(&pkg, &active, &full_hot),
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
    fn gate3_respects_existing_j1_and_sanitizes_makeopts_for_jobserver() {
        let ctrl = AdmissionController::new(AdmissionConfig::default());
        let js = FifoJobserver::new(8).unwrap();

        let caps_j1 = ExistingCaps {
            make_jobs: Some(1),
            raw_makeopts: Some("-j1 -l 4".into()),
            ..ExistingCaps::default()
        };
        let env = ctrl.build_env(8, &caps_j1, Some(&js), None, None);
        assert_eq!(env.parallel_jobs, 1);
        assert!(env.jobserver_fifo.is_none());
        assert!(env.env_vars.contains(&("NINJAOPTS".into(), "-j1".into())));
        assert!(
            env.env_vars
                .contains(&("CMAKE_BUILD_PARALLEL_LEVEL".into(), "1".into()))
        );
        assert!(
            env.env_vars
                .contains(&("CARGO_BUILD_JOBS".into(), "1".into()))
        );
        assert!(!env.env_vars.iter().any(|(k, _)| k == "MAKEFLAGS"));
        assert!(!env.env_vars.iter().any(|(k, _)| k == "MAKEOPTS"));

        let caps_ninja = ExistingCaps {
            make_jobs: Some(12),
            raw_makeopts: Some("--jobs 12 --load-average 28 -O".into()),
            ninja_jobs: Some(2),
            raw_ninjaopts: Some("-l 8 -j2".into()),
            cmake_jobs: Some(3),
            cargo_jobs: None,
        };
        let env2 = ctrl.build_env(6, &caps_ninja, Some(&js), None, Some("/dev/null"));
        assert_eq!(env2.parallel_jobs, 6);
        assert!(env2.jobserver_fifo.is_some());
        assert!(
            env2.env_vars
                .contains(&("MAKEOPTS".into(), "--load-average 28 -O".into()))
        );
        assert!(env2.env_vars.contains(&(
            "MAKEFLAGS".into(),
            format!("-j6 --jobserver-auth=fifo:{}", js.path().display())
        )));
        assert!(
            env2.env_vars
                .contains(&("NINJAOPTS".into(), "-l 8 -j2".into()))
        );
        assert!(
            env2.env_vars
                .contains(&("CMAKE_BUILD_PARALLEL_LEVEL".into(), "3".into()))
        );
        assert!(
            env2.env_vars
                .contains(&("CARGO_BUILD_JOBS".into(), "6".into()))
        );
        assert!(
            env2.env_vars
                .iter()
                .any(|(k, v)| k == "SANDBOX_WRITE" && v.contains(&js.path().display().to_string()))
        );
    }

    #[test]
    fn parsers_handle_checkreqs_and_jobs_flags() {
        assert_eq!(parse_checkreqs_memory("\"8G\""), Some(8 * GIB));
        assert_eq!(parse_checkreqs_memory("4096M"), Some(4 * GIB));
        assert_eq!(parse_checkreqs_memory("2048"), Some(2 * GIB));
        assert!(is_mega_package("app-misc/custom-1.0", Some(4 * GIB)));
        assert!(!is_mega_package("app-misc/custom-1.0", Some(GIB)));
        assert_eq!(parse_jobs_flag("--jobs 24 --load-average 28"), Some(24));
        assert_eq!(parse_jobs_flag("-j1"), Some(1));
        assert_eq!(
            strip_jobs_flag("--jobs 24 --load-average 28 -O"),
            "--load-average 28 -O"
        );
    }
}
