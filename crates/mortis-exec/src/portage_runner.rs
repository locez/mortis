//! Portage 3.0.83 [`BuildRunner`] invoking `ebuild` for phases up to `install`.
//!
//! Delegates upfront `pkg_pretend` (only when `"pretend"` is in
//! `defined_phases`) and parallel source builds to
//! `ebuild <path> clean setup unpack prepare configure compile [test] install`
//! (**never** `ebuild merge` / `qmerge`!), capturing stdout+stderr into a
//! per-package build log, streaming live [`crate::ExecEvent::BuildPhase`] updates, and
//! reporting concise phase/exit/headline diagnostics on failure without
//! inlining raw log tails.
//!
//! Serialized merge types ([`PortageMergeConfig`], [`PortageMergeProvider`])
//! live in [`crate::portage_merge`] and are re-exported here for convenience.

use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use mortis_merge::pkg_env::{matching_package_env_maps, resolve_pkg_features, resolve_pkg_var};
use mortis_pms::Cpv;
use mortis_store::config::PortageConfig;
use tokio::io::AsyncReadExt;
use tokio::process::Command;

use crate::admission::portage_tmpdir_for_pkg;
pub use crate::build_log::{FAILURE_LOG_TAIL_LINES, append_log_note, read_log_tail};
use crate::build_log::{PhaseWatcherGuard, extract_failure_details, format_build_failure};
use crate::portage_merge::PYTHON_ENV_SCRUB;
pub use crate::portage_merge::{PortageMergeConfig, PortageMergeProvider};
use crate::runner_env::{
    MAX_BUILD_INFO_BYTES, apply_ionice_best_effort, backfill_build_id_from_pkgdir,
    parse_portage_niceness, pkg_test_allowed, scan_ebuild_test_meta, target_nice_priority,
};
use crate::safe_fs::{
    ensure_real_dir_chain, ensure_safe_log_dir, is_root_slash, random_u64,
    read_regular_to_string_nofollow, remove_dir_all_writable, remove_path_nofollow,
    sanitize_eprefix, validate_build_id, verify_existing_real_dir_chain, verify_real_dir,
};
use crate::seam::{
    BoxFuture, BuildEnv, BuildFailure, BuildRunner, BuildTask, ExecError, ExecEventSink,
    StagedBuild,
};

static LOG_SEQ: AtomicU64 = AtomicU64::new(0);

/// Maximum attempts to create a unique random-nonce log file (`S-03`).
const LOG_CREATE_ATTEMPTS: usize = 32;

/// RAII guard terminating an entire child process group (`-pgid`) if a build
/// future is dropped before `child.wait()` finishes (fatal failure,
/// `--keep-going` dependent cancellation, or `SIGINT`/`SIGTERM`), preventing
/// orphan `sandbox`/`cargo`/`ninja` descendants from outliving `mortis`.
struct ProcessGroupGuard {
    pgid: libc::pid_t,
    armed: bool,
}

impl ProcessGroupGuard {
    fn new(pid: u32) -> Option<Self> {
        let pgid = libc::pid_t::try_from(pid).ok()?;
        (pgid > 1).then_some(Self { pgid, armed: true })
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for ProcessGroupGuard {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if !self.armed || self.pgid <= 1 {
            return;
        }
        // SAFETY: `self.pgid > 1`, so `-self.pgid <= -2` (never 0 or -1) and
        // targets strictly the child process group created via `.process_group(0)`
        // before the direct child is reaped (disarmed immediately after
        // `child.wait().await` returns).
        unsafe {
            libc::kill(-self.pgid, libc::SIGKILL);
        }
    }
}

/// Configuration for [`PortageBuildRunner`].
#[derive(Debug, Clone)]
pub struct PortageRunnerConfig {
    /// Path to the `ebuild` executable (default `"ebuild"`).
    pub ebuild_bin: PathBuf,
    /// `PORTAGE_CONFIGROOT`.
    pub config_root: PathBuf,
    /// Target `ROOT`.
    pub root: PathBuf,
    /// Default `PORTAGE_TMPDIR` (used when `package.env` does not override).
    pub portage_tmpdir: PathBuf,
    /// Directory where per-package build logs are written.
    pub log_dir: PathBuf,
    /// Snapshot of `PortageConfig` for per-package `PORTAGE_TMPDIR` resolution.
    pub portage_config: Option<PortageConfig>,
}

impl PortageRunnerConfig {
    /// Derives runner settings from a loaded [`PortageConfig`].
    pub fn from_config(config: &PortageConfig) -> Self {
        let portage_tmpdir = PathBuf::from(
            config
                .var("PORTAGE_TMPDIR")
                .filter(|s| !s.is_empty())
                .unwrap_or("/var/tmp"),
        );
        let log_dir = config
            .var("PORTAGE_LOGDIR")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                portage_tmpdir.join(format!(
                    "mortis-logs-{}-{:016x}",
                    std::process::id(),
                    random_u64()
                ))
            });
        Self {
            ebuild_bin: PathBuf::from("ebuild"),
            config_root: config.config_root.clone(),
            root: config.root.clone(),
            portage_tmpdir,
            log_dir,
            portage_config: Some(config.clone()),
        }
    }
}

/// Phase 3A [`BuildRunner`] invoking Portage's `ebuild` for phases up to
/// `install` (`${D}` + `build-info/`).
#[derive(Debug, Clone)]
pub struct PortageBuildRunner {
    config: PortageRunnerConfig,
}

impl PortageBuildRunner {
    /// Creates a runner from explicit [`PortageRunnerConfig`].
    pub fn new(config: PortageRunnerConfig) -> Self {
        Self { config }
    }

    /// Creates a runner from a loaded [`PortageConfig`].
    pub fn from_config(config: &PortageConfig) -> Self {
        Self::new(PortageRunnerConfig::from_config(config))
    }

    /// Resolves the expected `PORTAGE_BUILDDIR` and `${D}` for `task`.
    fn staged_paths(&self, task: &BuildTask) -> (Option<PathBuf>, Option<PathBuf>) {
        let Ok(cpv) = task.cpv.parse::<Cpv>() else {
            return (None, None);
        };
        let tmpdir = match &self.config.portage_config {
            Some(cfg) => portage_tmpdir_for_pkg(cfg, &task.cpv, &task.slot, task.repo.as_deref()),
            None => self.config.portage_tmpdir.clone(),
        };
        let real_tmp = fs::canonicalize(&tmpdir).unwrap_or(tmpdir);
        let build_dir = real_tmp.join("portage").join(&cpv.category).join(cpv.pf());
        let image_dir = build_dir.join("image");
        (Some(build_dir), Some(image_dir))
    }

    /// Ensures `self.config.log_dir` is a safe non-symlink directory (creating
    /// a private `0700` dir when absent, rejecting symlinks, world-writable
    /// dirs, or untrusted owners) and atomically creates a fresh `0640` log
    /// file with `O_CREAT | O_EXCL | O_NOFOLLOW | O_NONBLOCK` and a random
    /// nonce suffix (`S-03`).
    fn create_log_file(&self, cpv: &str, phase_tag: &str) -> io::Result<(PathBuf, File)> {
        ensure_safe_log_dir(&self.config.log_dir)?;
        let safe_cpv = cpv.replace('/', ":");
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        for _ in 0..LOG_CREATE_ATTEMPTS {
            let seq = LOG_SEQ.fetch_add(1, Ordering::Relaxed);
            let nonce = random_u64();
            let fname = format!("{safe_cpv}-{phase_tag}-{ts}-{seq}-{nonce:016x}.log");
            let mut comps = Path::new(&fname).components();
            if !matches!(
                (comps.next(), comps.next()),
                (Some(Component::Normal(_)), None)
            ) {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    format!("invalid log filename for CPV '{cpv}'"),
                ));
            }
            let candidate = self.config.log_dir.join(&fname);
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o640)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(&candidate)
            {
                Ok(file) => {
                    if !file.metadata()?.file_type().is_file() {
                        return Err(io::Error::new(
                            ErrorKind::InvalidInput,
                            "created log path is not a regular file",
                        ));
                    }
                    return Ok((candidate, file));
                }
                Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::new(
            ErrorKind::AlreadyExists,
            "exhausted unique build log filename attempts",
        ))
    }

    async fn run_ebuild_logged(
        &self,
        task: &BuildTask,
        phase_tag: &str,
        phases: &[&str],
        opts: &BuildEnv,
        sink: Option<Arc<dyn ExecEventSink>>,
    ) -> Result<PathBuf, ExecError> {
        let (log_path, log_file) = self
            .create_log_file(&task.cpv, phase_tag)
            .map_err(ExecError::Io)?;
        let stderr_file = log_file.try_clone().map_err(ExecError::Io)?;

        let eff_config_root = if self.config.config_root.as_os_str().is_empty() {
            Path::new("/")
        } else {
            self.config.config_root.as_path()
        };
        let eff_root = if self.config.root.as_os_str().is_empty() {
            Path::new("/")
        } else {
            self.config.root.as_path()
        };

        let mut cmd = Command::new(&self.config.ebuild_bin);
        cmd.arg("--ignore-default-opts").arg(&task.ebuild_path);
        for phase in phases {
            cmd.arg(phase);
        }
        // E1-02 / E1-08 / E3-07 / E3-08 / E3-10: scrub ambient Python, Make,
        // sandbox, quiet, and default-opts env vars before applying BuildEnv.
        for key in PYTHON_ENV_SCRUB {
            cmd.env_remove(key);
        }
        for key in [
            "GNUMAKEFLAGS",
            "MFLAGS",
            "MAKEFLAGS",
            "SANDBOX_ACTIVE",
            "SANDBOX_ON",
            "PORTAGE_QUIET",
            "EBUILD_DEFAULT_OPTS",
        ] {
            cmd.env_remove(key);
        }
        cmd.env("PYTHONNOUSERSITE", "1")
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .env("PORTAGE_CONFIGROOT", eff_config_root)
            .env("ROOT", eff_root)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_file))
            .stderr(Stdio::from(stderr_file))
            .process_group(0)
            .kill_on_drop(true);
        if is_root_slash(eff_root) {
            cmd.env("SYSROOT", "/");
        }
        if let Some(cfg) = self.config.portage_config.as_ref() {
            let eprefix = if !cfg.eprefix.is_empty() {
                cfg.eprefix.as_str()
            } else {
                cfg.vars.get("EPREFIX").map(String::as_str).unwrap_or("")
            };
            cmd.env("EPREFIX", eprefix);
            if !cfg.env_overrides.contains_key("MAKEOPTS")
                && !opts.env_vars.iter().any(|(k, _)| k == "MAKEOPTS")
            {
                cmd.env_remove("MAKEOPTS");
            }
        }
        if !task.replacing_versions.is_empty() {
            cmd.env("REPLACING_VERSIONS", task.replacing_versions.join(" "));
        }
        for key in &opts.env_remove {
            cmd.env_remove(key);
        }
        for (k, v) in &opts.env_vars {
            cmd.env(k, v);
        }
        for (k, v) in &opts.env_vars_os {
            cmd.env(k, v);
        }

        // E2-12: apply PORTAGE_NICENESS via setpriority(2) in pre_exec.
        if let Some(target_nice) = self.effective_niceness(task) {
            #[allow(unsafe_code)]
            // SAFETY: `setpriority(2)` is async-signal-safe and mutates only
            // the newly forked child process prior to `execve`.
            unsafe {
                cmd.pre_exec(move || {
                    let _ = libc::setpriority(libc::PRIO_PROCESS, 0, target_nice);
                    Ok(())
                });
            }
        }

        let ionice_cmd = self.effective_ionice_command(task);

        let mut child = cmd.spawn().map_err(|e| {
            ExecError::Build(Box::new(BuildFailure {
                cpv: task.cpv.clone(),
                phase: (phase_tag == "pretend").then(|| "pretend".to_owned()),
                exit_code: None,
                headline: None,
                log_path: Some(log_path.clone()),
                message: format!("failed to spawn {}: {e}", self.config.ebuild_bin.display()),
            }))
        })?;
        // Declared after `child` so on future drop/abort `pg_guard` signals
        // `-pgid` before `child` is dropped/reaped (immune to PID recycling).
        let mut pg_guard = child.id().and_then(ProcessGroupGuard::new);
        if let (Some(pid), Some(ionice)) = (child.id(), ionice_cmd.as_deref()) {
            apply_ionice_best_effort(ionice, pid).await;
        }
        let watcher = (phase_tag == "build")
            .then_some(sink)
            .flatten()
            .map(|s| PhaseWatcherGuard::spawn(task.cpv.clone(), log_path.clone(), s));

        let wait_res = child.wait().await;
        // Disarm IMMEDIATELY after `child.wait().await` reaps the child,
        // before any further `.await` or early `?` return, so Drop can NEVER
        // signal a recycled PID.
        if let Some(guard) = pg_guard.as_mut() {
            guard.disarm();
        }
        if let Some(guard) = watcher {
            guard.stop().await;
        }
        let status = wait_res.map_err(|e| {
            ExecError::Build(Box::new(BuildFailure {
                cpv: task.cpv.clone(),
                phase: (phase_tag == "pretend").then(|| "pretend".to_owned()),
                exit_code: None,
                headline: None,
                log_path: Some(log_path.clone()),
                message: format!(
                    "failed waiting on {}: {e}",
                    self.config.ebuild_bin.display()
                ),
            }))
        })?;

        if status.success() {
            Ok(log_path)
        } else {
            let exit_code = status.code();
            let (phase, headline) = extract_failure_details(&log_path, phase_tag);
            let message =
                format_build_failure(phase.as_deref(), phase_tag, exit_code, headline.as_deref());
            Err(ExecError::Build(Box::new(BuildFailure {
                cpv: task.cpv.clone(),
                phase,
                exit_code,
                headline,
                log_path: Some(log_path),
                message,
            })))
        }
    }
    fn effective_niceness(&self, task: &BuildTask) -> Option<libc::c_int> {
        let cfg = self.config.portage_config.as_ref()?;
        let raw = resolve_pkg_var(
            cfg,
            "PORTAGE_NICENESS",
            &task.cpv,
            &task.slot,
            task.repo.as_deref(),
        )?;
        parse_portage_niceness(&raw).and_then(target_nice_priority)
    }

    fn effective_ionice_command(&self, task: &BuildTask) -> Option<String> {
        let cfg = self.config.portage_config.as_ref()?;
        resolve_pkg_var(
            cfg,
            "PORTAGE_IONICE_COMMAND",
            &task.cpv,
            &task.slot,
            task.repo.as_deref(),
        )
        .filter(|s| !s.trim().is_empty())
    }

    /// Returns `true` when `FEATURES=buildpkg` (or `FEATURES=buildsyspkg` for
    /// `@system` packages, in strict Portage `env > pkg > conf` order honoring
    /// `FEATURES="-*"`) requires running Portage's `package` phase.
    fn should_build_pkg(&self, task: &BuildTask) -> bool {
        let Some(cfg) = self.config.portage_config.as_ref() else {
            return false;
        };
        let feats = resolve_pkg_features(cfg, &task.cpv, &task.slot, task.repo.as_deref());
        feats.contains("buildpkg") || (feats.contains("buildsyspkg") && task.in_system)
    }

    /// Returns `true` when `FEATURES=fail-clean` is active and `noclean` is not
    /// (in strict `env > pkg > conf` order honoring `FEATURES="-*"`) (`E3-10`).
    fn should_fail_clean(&self, task: &BuildTask) -> bool {
        let Some(cfg) = self.config.portage_config.as_ref() else {
            return false;
        };
        let feats = resolve_pkg_features(cfg, &task.cpv, &task.slot, task.repo.as_deref());
        feats.contains("fail-clean") && !feats.contains("noclean")
    }

    /// Resolves whether `"test"` should be passed to `ebuild` (`E2-01`/`E3-06`).
    /// Never passes `"test"` when `USE=-test`, `use.mask`, or `RESTRICT=test`
    /// disabled tests (preventing `ebuild(1)` `EBUILD_FORCE_TEST=1` override).
    fn should_run_tests(&self, task: &BuildTask) -> bool {
        if !task.run_tests {
            return false;
        }
        let Some(cfg) = self.config.portage_config.as_ref() else {
            return true;
        };
        let feats = resolve_pkg_features(cfg, &task.cpv, &task.slot, task.repo.as_deref());
        let has_feat_cfg = cfg.features.contains("test")
            || cfg.env_overrides.contains_key("FEATURES")
            || matching_package_env_maps(cfg, &task.cpv, &task.slot, task.repo.as_deref())
                .iter()
                .any(|m| m.contains_key("FEATURES"));
        if has_feat_cfg && !feats.contains("test") {
            return false;
        }
        if let Some(meta) = scan_ebuild_test_meta(&task.ebuild_path) {
            return pkg_test_allowed(
                cfg,
                &task.cpv,
                &task.slot,
                task.repo.as_deref(),
                &meta.eapi,
                &meta.keywords,
                &meta.iuse,
                &meta.restrict,
                &meta.properties,
                None,
            );
        }
        true
    }

    async fn cleanup_failed_build_dir(&self, task: &BuildTask) {
        if !self.should_fail_clean(task) {
            return;
        }
        let (Some(bdir), _) = self.staged_paths(task) else {
            return;
        };
        let _ = tokio::task::spawn_blocking(move || {
            if verify_real_dir(&bdir).is_ok() {
                let _ = remove_dir_all_writable(&bdir);
            }
        })
        .await;
    }
}

/// Returns the exact ordered `ebuild` phase list for source compilation.
/// When `build_pkg` is true (`FEATURES=buildpkg` or `FEATURES=buildsyspkg` on
/// `@system`), appends Portage's `package` phase to produce a `.gpkg.tar` in
/// `$PKGDIR`. **NEVER** includes `merge` or `qmerge`.
pub fn build_phase_args(run_tests: bool, build_pkg: bool) -> Vec<&'static str> {
    let mut phases = vec![
        "clean",
        "setup",
        "unpack",
        "prepare",
        "configure",
        "compile",
    ];
    if run_tests {
        phases.push("test");
    }
    phases.push("install");
    if build_pkg {
        phases.push("package");
    }
    phases
}

impl BuildRunner for PortageBuildRunner {
    fn pretend<'a>(&'a self, task: &'a BuildTask) -> BoxFuture<'a, Result<(), ExecError>> {
        Box::pin(async move {
            if !task.defined_phases.iter().any(|p| p == "pretend") {
                return Ok(());
            }
            let _ = self
                .run_ebuild_logged(task, "pretend", &["pretend"], &BuildEnv::default(), None)
                .await?;
            Ok(())
        })
    }

    fn build<'a>(
        &'a self,
        task: &'a BuildTask,
        opts: &'a BuildEnv,
        sink: Option<Arc<dyn ExecEventSink>>,
    ) -> BoxFuture<'a, Result<StagedBuild, ExecError>> {
        Box::pin(async move {
            let t0 = Instant::now();
            let run_tests = self.should_run_tests(task);
            let build_pkg = self.should_build_pkg(task);
            let split_pkg = build_pkg && self.needs_split_package_phase(task);
            let phases = build_phase_args(run_tests, build_pkg && !split_pkg);
            let log_path = match self
                .run_ebuild_logged(task, "build", &phases, opts, sink)
                .await
            {
                Ok(p) => p,
                Err(err) => {
                    self.cleanup_failed_build_dir(task).await;
                    return Err(err);
                }
            };
            let (build_dir, image_dir) = self.staged_paths(task);
            if let (Some(bdir), Some(pcfg)) =
                (build_dir.as_deref(), self.config.portage_config.as_ref())
            {
                if split_pkg && let Some(idir) = image_dir.as_deref() {
                    if let Err(err) = self
                        .run_package_phase_with_mask(task, opts, bdir, idir, pcfg)
                        .await
                    {
                        self.cleanup_failed_build_dir(task).await;
                        return Err(err);
                    }
                } else if build_pkg {
                    backfill_build_id_from_pkgdir(
                        &bdir.join("build-info"),
                        &pcfg.pkgdir,
                        &task.cpv,
                    );
                }
            }
            Ok(StagedBuild {
                cpv: task.cpv.clone(),
                slot: task.slot.clone(),
                ebuild_path: task.ebuild_path.clone(),
                image_dir,
                build_dir,
                log_path: Some(log_path),
                elapsed_ms: t0.elapsed().as_millis() as u64,
            })
        })
    }

    fn clean<'a>(&'a self, task: &'a BuildTask) -> BoxFuture<'a, Result<(), ExecError>> {
        Box::pin(async move {
            let _ = self
                .run_ebuild_logged(task, "clean", &["clean"], &BuildEnv::default(), None)
                .await?;
            Ok(())
        })
    }
}

/// Drop guard that restores `image.mortis-orig` back to `image` after applying
/// `PKG_INSTALL_MASK` to a temporary copy for the `package` phase (matching
/// `_emerge/PackagePhase.py` while leaving the unmasked `${D}` intact for merge).
struct RestoreImageGuard {
    image_dir: PathBuf,
    orig_dir: PathBuf,
    eprefix_rel: PathBuf,
    preserve_packdebug_tarball: bool,
    active: bool,
}

impl RestoreImageGuard {
    fn restore_now(&mut self) -> io::Result<()> {
        if !self.active {
            return Ok(());
        }
        self.active = false;
        if self.preserve_packdebug_tarball
            && verify_real_dir(&self.image_dir).is_ok()
            && verify_real_dir(&self.orig_dir).is_ok()
        {
            let tarball_rel = self.eprefix_rel.join("usr/lib/debug/.tarball");
            let debug_rel = self.eprefix_rel.join("usr/lib/debug");
            if let Ok(Some(src_tarball)) =
                verify_existing_real_dir_chain(&self.image_dir, &tarball_rel)
                && let Ok(dst_debug) = ensure_real_dir_chain(&self.orig_dir, &debug_rel)
            {
                let dst_tarball = dst_debug.join(".tarball");
                let _ = remove_path_nofollow(&dst_tarball);
                let _ = fs::rename(&src_tarball, &dst_tarball);
            }
        }
        let _ = remove_path_nofollow(&self.image_dir);
        fs::rename(&self.orig_dir, &self.image_dir)
    }
}

impl Drop for RestoreImageGuard {
    fn drop(&mut self) {
        let _ = self.restore_now();
    }
}

/// RAII cleanup guard for temporary staging directories created during
/// `FEATURES=packdebug` tarball assembly. Declared BEFORE the child command's
/// [`ProcessGroupGuard`] so abort kills `tar` first, then cleans up.
struct StageDirCleanupGuard {
    path: PathBuf,
    armed: bool,
}

impl StageDirCleanupGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for StageDirCleanupGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = remove_path_nofollow(&self.path);
        }
    }
}

/// Runs `cmd` in an isolated process group with `.kill_on_drop(true)` and
/// [`ProcessGroupGuard`] so future cancellation never orphans descendants (`O-03`).
async fn run_command_pgrp_status(cmd: &mut Command) -> io::Result<ExitStatus> {
    cmd.process_group(0).kill_on_drop(true);
    let mut child = cmd.spawn()?;
    let mut pg_guard = child.id().and_then(ProcessGroupGuard::new);
    let status = child.wait().await;
    if let Some(guard) = pg_guard.as_mut() {
        guard.disarm();
    }
    status
}

/// Like [`run_command_pgrp_status`], capturing bounded stderr while `child` runs.
async fn run_command_pgrp_stderr(cmd: &mut Command) -> io::Result<(ExitStatus, Vec<u8>)> {
    cmd.stderr(Stdio::piped())
        .process_group(0)
        .kill_on_drop(true);
    let mut child = cmd.spawn()?;
    let stderr_task = child.stderr.take().map(|s| {
        tokio::spawn(async move {
            let mut buf = Vec::new();
            let _ = s.take(64 * 1024).read_to_end(&mut buf).await;
            buf
        })
    });
    let mut pg_guard = child.id().and_then(ProcessGroupGuard::new);
    let status = child.wait().await;
    if let Some(guard) = pg_guard.as_mut() {
        guard.disarm();
    }
    let stderr_bytes = match stderr_task {
        Some(handle) => handle.await.unwrap_or_default(),
        None => Vec::new(),
    };
    Ok((status?, stderr_bytes))
}

impl PortageBuildRunner {
    /// Resolves effective `FEATURES=packdebug` in strict Portage `env > pkg > conf`
    /// order honoring `FEATURES="-*"` (`E2-01`).
    fn effective_packdebug(&self, task: &BuildTask) -> bool {
        let Some(cfg) = self.config.portage_config.as_ref() else {
            return false;
        };
        resolve_pkg_features(cfg, &task.cpv, &task.slot, task.repo.as_deref()).contains("packdebug")
    }

    fn effective_pkg_install_mask(&self, task: &BuildTask) -> Vec<String> {
        let Some(cfg) = self.config.portage_config.as_ref() else {
            return Vec::new();
        };
        resolve_pkg_var(
            cfg,
            "PKG_INSTALL_MASK",
            &task.cpv,
            &task.slot,
            task.repo.as_deref(),
        )
        .map(|raw| raw.split_whitespace().map(str::to_owned).collect())
        .unwrap_or_default()
    }

    fn needs_split_package_phase(&self, task: &BuildTask) -> bool {
        self.effective_packdebug(task) || !self.effective_pkg_install_mask(task).is_empty()
    }

    async fn run_package_phase_with_mask(
        &self,
        task: &BuildTask,
        opts: &BuildEnv,
        build_dir: &Path,
        image_dir: &Path,
        pcfg: &PortageConfig,
    ) -> Result<(), ExecError> {
        verify_real_dir(build_dir).map_err(ExecError::Io)?;
        let build_info = build_dir.join("build-info");
        let packdebug = self.effective_packdebug(task);
        let mut pkg_mask: Vec<String> = match read_regular_to_string_nofollow(
            &build_info.join("PKG_INSTALL_MASK"),
            MAX_BUILD_INFO_BYTES,
        ) {
            Ok(raw) => raw.split_whitespace().map(str::to_owned).collect(),
            Err(err) if err.kind() == ErrorKind::NotFound => self.effective_pkg_install_mask(task),
            Err(err) => return Err(ExecError::Io(err)),
        };
        if packdebug {
            pkg_mask.push("/usr/src/debug/".to_owned());
            pkg_mask.push("/usr/lib/debug/".to_owned());
        }

        let eprefix_raw = match read_regular_to_string_nofollow(
            &build_info.join("EPREFIX"),
            MAX_BUILD_INFO_BYTES,
        ) {
            Ok(raw) => raw,
            Err(err) if err.kind() == ErrorKind::NotFound => pcfg.eprefix.clone(),
            Err(err) => return Err(ExecError::Io(err)),
        };
        let eprefix_rel = sanitize_eprefix(&eprefix_raw).map_err(|e| ExecError::Merge {
            cpv: task.cpv.clone(),
            message: format!("invalid build-info/EPREFIX: {e}"),
        })?;
        let eprefix_str = eprefix_rel.to_string_lossy().into_owned();

        let has_real_image = match fs::symlink_metadata(image_dir) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_dir() => {
                return Err(ExecError::Io(io::Error::new(
                    ErrorKind::PermissionDenied,
                    format!(
                        "refusing symlink or non-directory image_dir: {}",
                        image_dir.display()
                    ),
                )));
            }
            Ok(_) => true,
            Err(err) if err.kind() == ErrorKind::NotFound => false,
            Err(err) => return Err(ExecError::Io(err)),
        };

        let mut restore_guard = None;
        if !pkg_mask.is_empty() && has_real_image {
            verify_existing_real_dir_chain(image_dir, &eprefix_rel).map_err(ExecError::Io)?;
            let orig_dir = build_dir.join("image.mortis-orig");
            remove_path_nofollow(&orig_dir).map_err(ExecError::Io)?;
            fs::rename(image_dir, &orig_dir).map_err(ExecError::Io)?;
            // `guard` lives in this outer frame so inner `copy_image_tree_for_pkg`
            // and `run_ebuild_logged` drop their `ProcessGroupGuard` BEFORE
            // `RestoreImageGuard::drop` restores `image_dir` (`O-03`).
            let guard = RestoreImageGuard {
                image_dir: image_dir.to_path_buf(),
                orig_dir: orig_dir.clone(),
                eprefix_rel: eprefix_rel.clone(),
                preserve_packdebug_tarball: packdebug,
                active: true,
            };
            copy_image_tree_for_pkg(&orig_dir, image_dir).await?;
            mortis_merge::mask::apply_install_mask(image_dir, &eprefix_str, &pkg_mask).map_err(
                |e| ExecError::Merge {
                    cpv: task.cpv.clone(),
                    message: format!("PKG_INSTALL_MASK failed: {e}"),
                },
            )?;
            restore_guard = Some(guard);
        }

        let pkg_res = self
            .run_ebuild_logged(task, "package", &["package"], opts, None)
            .await;
        if let Some(mut guard) = restore_guard {
            guard.restore_now().map_err(ExecError::Io)?;
        }
        pkg_res?;

        backfill_build_id_from_pkgdir(&build_info, &pcfg.pkgdir, &task.cpv);

        if packdebug && has_real_image {
            ensure_packdebug_tarball(build_dir, image_dir, &build_info, &eprefix_rel, &task.cpv)
                .await?;
        }
        Ok(())
    }
}

/// Generates `${PORTAGE_BUILDDIR}/image/${EPREFIX}/usr/lib/debug/.tarball/
/// ${CATEGORY}/${PN}/${PF}-${BUILD_ID}-debug.tar.xz` when `FEATURES=packdebug`
/// is active and `ebuild package` ran against a debug-masked staging copy
/// (matching Portage 3.0.83 `misc-functions.sh::__generate_packdebug`).
async fn ensure_packdebug_tarball(
    build_dir: &Path,
    image_dir: &Path,
    build_info: &Path,
    eprefix_rel: &Path,
    cpv_str: &str,
) -> Result<(), ExecError> {
    verify_real_dir(build_dir).map_err(ExecError::Io)?;
    let Some(ed_dir) =
        verify_existing_real_dir_chain(image_dir, eprefix_rel).map_err(ExecError::Io)?
    else {
        return Ok(());
    };
    if verify_existing_real_dir_chain(&ed_dir, Path::new("usr/lib/debug/.tarball"))
        .map_err(ExecError::Io)?
        .is_some()
    {
        return Ok(());
    }
    let has_src_debug = verify_existing_real_dir_chain(&ed_dir, Path::new("usr/src/debug"))
        .map_err(ExecError::Io)?
        .is_some();
    let has_lib_debug = verify_existing_real_dir_chain(&ed_dir, Path::new("usr/lib/debug"))
        .map_err(ExecError::Io)?
        .is_some();
    if !has_src_debug && !has_lib_debug {
        return Ok(());
    }
    let raw_build_id =
        match read_regular_to_string_nofollow(&build_info.join("BUILD_ID"), MAX_BUILD_INFO_BYTES) {
            Ok(raw) => raw,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
            Err(err) => {
                return Err(ExecError::Merge {
                    cpv: cpv_str.to_owned(),
                    message: format!("refusing unsafe build-info/BUILD_ID: {err}"),
                });
            }
        };
    let Some(build_id) = validate_build_id(&raw_build_id).map_err(|err| ExecError::Merge {
        cpv: cpv_str.to_owned(),
        message: err.to_string(),
    })?
    else {
        return Ok(());
    };
    let Ok(cpv) = cpv_str.parse::<Cpv>() else {
        return Ok(());
    };

    let temp_dir = ensure_real_dir_chain(build_dir, Path::new("temp")).map_err(ExecError::Io)?;
    let stage_dir = temp_dir.join(".tarball");
    remove_path_nofollow(&stage_dir).map_err(ExecError::Io)?;
    let rel_parent = ensure_real_dir_chain(
        &temp_dir,
        &Path::new(".tarball").join(&cpv.category).join(&cpv.package),
    )
    .map_err(ExecError::Io)?;
    // Declared BEFORE spawning `tar` so `tar`'s `ProcessGroupGuard` drops first
    // on abort, then `stage_guard` removes `temp/.tarball` (`O-03`).
    let mut stage_guard = StageDirCleanupGuard::new(stage_dir.clone());
    let tarfile = rel_parent.join(format!("{}-{build_id}-debug.tar.xz", cpv.pf()));

    let mut cmd = Command::new("tar");
    cmd.arg("-cJf").arg(&tarfile).arg("-C").arg(&ed_dir);
    if has_src_debug {
        cmd.arg("./usr/src/debug");
    }
    if has_lib_debug {
        cmd.arg("./usr/lib/debug");
    }
    cmd.env_remove("TAR_OPTIONS")
        .env_remove("XZ_OPT")
        .env_remove("XZ_DEFAULTS")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::null());
    let (status, stderr_bytes) =
        run_command_pgrp_stderr(&mut cmd)
            .await
            .map_err(|e| ExecError::Merge {
                cpv: cpv_str.to_owned(),
                message: format!("failed to spawn tar for FEATURES=packdebug: {e}"),
            })?;
    if !status.success() {
        let stderr = String::from_utf8_lossy(&stderr_bytes).trim().to_owned();
        return Err(ExecError::Merge {
            cpv: cpv_str.to_owned(),
            message: format!("failed to pack up debug info for FEATURES=packdebug: {stderr}"),
        });
    }

    let debug_root =
        ensure_real_dir_chain(&ed_dir, Path::new("usr/lib/debug")).map_err(ExecError::Io)?;
    let dst_tarball_dir = debug_root.join(".tarball");
    if let Ok(meta) = fs::symlink_metadata(&dst_tarball_dir) {
        return Err(ExecError::Io(io::Error::new(
            ErrorKind::AlreadyExists,
            format!(
                "refusing to overwrite existing .tarball ({:?}): {}",
                meta.file_type(),
                dst_tarball_dir.display()
            ),
        )));
    }
    fs::rename(&stage_dir, &dst_tarball_dir).map_err(ExecError::Io)?;
    stage_guard.disarm();
    Ok(())
}

async fn copy_image_tree_for_pkg(src: &Path, dst: &Path) -> Result<(), ExecError> {
    let mut cmd_hl = Command::new("cp");
    cmd_hl
        .args(["-pPR", "-l"])
        .arg(src)
        .arg(dst)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if run_command_pgrp_status(&mut cmd_hl)
        .await
        .is_ok_and(|s| s.success())
    {
        return Ok(());
    }
    let _ = remove_path_nofollow(dst);
    let mut cmd = Command::new("cp");
    cmd.args(["-pPR"])
        .arg(src)
        .arg(dst)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let status = run_command_pgrp_status(&mut cmd)
        .await
        .map_err(ExecError::Io)?;
    if !status.success() {
        return Err(ExecError::Io(io::Error::other(
            "cp -pPR failed cloning image for PKG_INSTALL_MASK",
        )));
    }
    Ok(())
}

#[cfg(test)]
#[path = "portage_runner_tests.rs"]
mod tests;
