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

use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use mortis_pms::{Cpv, PackagePattern, Slot};
use mortis_store::config::PortageConfig;
use tokio::process::Command;

use crate::admission::portage_tmpdir_for_pkg;
pub use crate::build_log::{FAILURE_LOG_TAIL_LINES, append_log_note, read_log_tail};
use crate::build_log::{PhaseWatcherGuard, extract_failure_details, format_build_failure};
pub use crate::portage_merge::{PortageMergeConfig, PortageMergeProvider};
use crate::seam::{
    BoxFuture, BuildEnv, BuildFailure, BuildRunner, BuildTask, ExecError, ExecEventSink,
    StagedBuild,
};

static LOG_SEQ: AtomicU64 = AtomicU64::new(0);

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
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| portage_tmpdir.join("mortis-logs"));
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

    fn allocate_log_path(&self, cpv: &str, phase_tag: &str) -> io::Result<PathBuf> {
        fs::create_dir_all(&self.config.log_dir)?;
        let safe_cpv = cpv.replace('/', ":");
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let seq = LOG_SEQ.fetch_add(1, Ordering::Relaxed);
        Ok(self
            .config
            .log_dir
            .join(format!("{safe_cpv}-{phase_tag}-{ts}-{seq}.log")))
    }

    async fn run_ebuild_logged(
        &self,
        task: &BuildTask,
        phase_tag: &str,
        phases: &[&str],
        extra_env: &[(String, String)],
        sink: Option<Arc<dyn ExecEventSink>>,
    ) -> Result<PathBuf, ExecError> {
        let log_path = self
            .allocate_log_path(&task.cpv, phase_tag)
            .map_err(ExecError::Io)?;
        let log_file = File::create(&log_path).map_err(ExecError::Io)?;
        let stderr_file = log_file.try_clone().map_err(ExecError::Io)?;

        let mut cmd = Command::new(&self.config.ebuild_bin);
        cmd.arg(&task.ebuild_path);
        for phase in phases {
            cmd.arg(phase);
        }
        cmd.env("PORTAGE_CONFIGROOT", &self.config.config_root)
            .env("ROOT", &self.config.root)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_file))
            .stderr(Stdio::from(stderr_file))
            .process_group(0)
            .kill_on_drop(true);
        if !task.replacing_versions.is_empty() {
            cmd.env("REPLACING_VERSIONS", task.replacing_versions.join(" "));
        }
        for (k, v) in extra_env {
            cmd.env(k, v);
        }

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
    fn for_each_pkg_env_var(&self, task: &BuildTask, key: &str, mut f: impl FnMut(&str)) {
        let Some(cfg) = self.config.portage_config.as_ref() else {
            return;
        };
        let Ok(cpv) = task.cpv.parse::<Cpv>() else {
            return;
        };
        let slot = task.slot.parse::<Slot>().ok();
        for (pattern_str, env_names) in &cfg.user_package_env {
            let Ok(pat) = pattern_str.parse::<PackagePattern>() else {
                continue;
            };
            if !pat.matches_pkg(&cpv, slot.as_ref(), task.repo.as_deref()) {
                continue;
            }
            for env_name in env_names {
                if let Some(val) = cfg.env_files.get(env_name).and_then(|m| m.get(key)) {
                    f(val);
                }
            }
        }
    }

    fn for_each_pkg_env_feature(&self, task: &BuildTask, mut f: impl FnMut(&str)) {
        self.for_each_pkg_env_var(task, "FEATURES", |raw| {
            raw.split_whitespace().for_each(&mut f);
        });
    }

    /// Returns `true` when `FEATURES=buildpkg` (or `FEATURES=buildsyspkg` for
    /// `@system` packages, including per-package `/etc/portage/package.env`
    /// `FEATURES` overrides) requires running Portage's `package` phase.
    fn should_build_pkg(&self, task: &BuildTask) -> bool {
        let Some(cfg) = self.config.portage_config.as_ref() else {
            return false;
        };
        let mut buildpkg = cfg.features.contains("buildpkg");
        let mut buildsyspkg = cfg.features.contains("buildsyspkg");
        self.for_each_pkg_env_feature(task, |tok| match tok {
            "buildpkg" => buildpkg = true,
            "-buildpkg" => buildpkg = false,
            "buildsyspkg" => buildsyspkg = true,
            "-buildsyspkg" => buildsyspkg = false,
            _ => {}
        });
        buildpkg || (buildsyspkg && task.in_system)
    }

    /// Resolves effective `FEATURES=test` for `task` including per-package
    /// `/etc/portage/package.env` overrides (`test` / `-test`).
    fn should_run_tests(&self, task: &BuildTask) -> bool {
        let mut run = task.run_tests;
        self.for_each_pkg_env_feature(task, |tok| match tok {
            "test" => run = true,
            "-test" => run = false,
            _ => {}
        });
        run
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
                .run_ebuild_logged(task, "pretend", &["pretend"], &[], None)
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
            let log_path = self
                .run_ebuild_logged(task, "build", &phases, &opts.env_vars, sink)
                .await?;
            let (build_dir, image_dir) = self.staged_paths(task);
            if let (Some(bdir), Some(pcfg)) =
                (build_dir.as_deref(), self.config.portage_config.as_ref())
            {
                if split_pkg && let Some(idir) = image_dir.as_deref() {
                    self.run_package_phase_with_mask(task, opts, bdir, idir, pcfg)
                        .await?;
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
                .run_ebuild_logged(task, "clean", &["clean"], &[], None)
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
    eprefix: String,
    preserve_packdebug_tarball: bool,
    active: bool,
}

impl RestoreImageGuard {
    fn restore_now(&mut self) -> io::Result<()> {
        if !self.active {
            return Ok(());
        }
        self.active = false;
        if self.preserve_packdebug_tarball {
            let src_ed = join_eprefix(&self.image_dir, &self.eprefix);
            let dst_ed = join_eprefix(&self.orig_dir, &self.eprefix);
            let src_tarball = src_ed.join("usr/lib/debug/.tarball");
            if src_tarball.is_dir() {
                let dst_debug = dst_ed.join("usr/lib/debug");
                let _ = fs::create_dir_all(&dst_debug);
                let dst_tarball = dst_debug.join(".tarball");
                let _ = crate::native_merge::remove_dir_all_writable(&dst_tarball);
                let _ = fs::rename(&src_tarball, &dst_tarball);
            }
        }
        let _ = crate::native_merge::remove_dir_all_writable(&self.image_dir);
        fs::rename(&self.orig_dir, &self.image_dir)
    }
}

impl Drop for RestoreImageGuard {
    fn drop(&mut self) {
        let _ = self.restore_now();
    }
}

fn join_eprefix(base: &Path, eprefix: &str) -> PathBuf {
    let trimmed = eprefix.trim_matches('/');
    if trimmed.is_empty() {
        base.to_path_buf()
    } else {
        base.join(trimmed)
    }
}

impl PortageBuildRunner {
    /// Resolves effective `FEATURES=packdebug` honoring global `FEATURES` and
    /// per-package `/etc/portage/package.env` (`packdebug` / `-packdebug`).
    fn effective_packdebug(&self, task: &BuildTask) -> bool {
        let Some(cfg) = self.config.portage_config.as_ref() else {
            return false;
        };
        let mut packdebug = cfg.features.contains("packdebug");
        self.for_each_pkg_env_feature(task, |tok| match tok {
            "packdebug" => packdebug = true,
            "-packdebug" => packdebug = false,
            _ => {}
        });
        packdebug
    }

    fn effective_pkg_install_mask(&self, task: &BuildTask) -> Vec<String> {
        let Some(cfg) = self.config.portage_config.as_ref() else {
            return Vec::new();
        };
        let mut mask = cfg.var("PKG_INSTALL_MASK").unwrap_or("").to_owned();
        self.for_each_pkg_env_var(task, "PKG_INSTALL_MASK", |val| mask = val.to_owned());
        mask.split_whitespace().map(str::to_owned).collect()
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
        let build_info = build_dir.join("build-info");
        let packdebug = self.effective_packdebug(task);
        let mut pkg_mask: Vec<String> =
            match fs::read_to_string(build_info.join("PKG_INSTALL_MASK")) {
                Ok(raw) => raw.split_whitespace().map(str::to_owned).collect(),
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    self.effective_pkg_install_mask(task)
                }
                Err(_) => Vec::new(),
            };
        if packdebug {
            pkg_mask.push("/usr/src/debug/".to_owned());
            pkg_mask.push("/usr/lib/debug/".to_owned());
        }

        let eprefix = fs::read_to_string(build_info.join("EPREFIX"))
            .map(|s| s.trim().trim_matches('/').to_owned())
            .unwrap_or_else(|_| pcfg.eprefix.trim_matches('/').to_owned());

        let mut restore_guard = None;
        if !pkg_mask.is_empty() && image_dir.is_dir() {
            let orig_dir = build_dir.join("image.mortis-orig");
            let _ = crate::native_merge::remove_dir_all_writable(&orig_dir);
            fs::rename(image_dir, &orig_dir).map_err(ExecError::Io)?;
            let guard = RestoreImageGuard {
                image_dir: image_dir.to_path_buf(),
                orig_dir: orig_dir.clone(),
                eprefix: eprefix.clone(),
                preserve_packdebug_tarball: packdebug,
                active: true,
            };
            copy_image_tree_for_pkg(&orig_dir, image_dir).await?;
            mortis_merge::mask::apply_install_mask(image_dir, &eprefix, &pkg_mask).map_err(
                |e| ExecError::Merge {
                    cpv: task.cpv.clone(),
                    message: format!("PKG_INSTALL_MASK failed: {e}"),
                },
            )?;
            restore_guard = Some(guard);
        }

        let pkg_res = self
            .run_ebuild_logged(task, "package", &["package"], &opts.env_vars, None)
            .await;
        if let Some(mut guard) = restore_guard {
            guard.restore_now().map_err(ExecError::Io)?;
        }
        pkg_res?;

        backfill_build_id_from_pkgdir(&build_info, &pcfg.pkgdir, &task.cpv);

        if packdebug && image_dir.is_dir() {
            ensure_packdebug_tarball(build_dir, image_dir, &build_info, &eprefix, &task.cpv)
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
    eprefix: &str,
    cpv_str: &str,
) -> Result<(), ExecError> {
    let ed_dir = join_eprefix(image_dir, eprefix);
    let dst_tarball_dir = ed_dir.join("usr/lib/debug/.tarball");
    if dst_tarball_dir.is_dir() {
        return Ok(());
    }
    let has_src_debug = ed_dir.join("usr/src/debug").is_dir();
    let has_lib_debug = ed_dir.join("usr/lib/debug").is_dir();
    if !has_src_debug && !has_lib_debug {
        return Ok(());
    }
    let Ok(build_id) = fs::read_to_string(build_info.join("BUILD_ID")) else {
        return Ok(());
    };
    let build_id = build_id.trim();
    if build_id.is_empty() {
        return Ok(());
    }
    let Ok(cpv) = cpv_str.parse::<Cpv>() else {
        return Ok(());
    };

    let stage_dir = build_dir.join("temp/.tarball");
    let _ = crate::native_merge::remove_dir_all_writable(&stage_dir);
    let rel_parent = stage_dir.join(&cpv.category).join(&cpv.package);
    fs::create_dir_all(&rel_parent).map_err(ExecError::Io)?;
    let tarfile = rel_parent.join(format!("{}-{build_id}-debug.tar.xz", cpv.pf()));

    let mut cmd = Command::new("tar");
    cmd.arg("-cJf").arg(&tarfile).arg("-C").arg(&ed_dir);
    if has_src_debug {
        cmd.arg("./usr/src/debug");
    }
    if has_lib_debug {
        cmd.arg("./usr/lib/debug");
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let out = cmd.output().await.map_err(|e| {
        let _ = crate::native_merge::remove_dir_all_writable(&stage_dir);
        ExecError::Merge {
            cpv: cpv_str.to_owned(),
            message: format!("failed to spawn tar for FEATURES=packdebug: {e}"),
        }
    })?;
    if !out.status.success() {
        let _ = crate::native_merge::remove_dir_all_writable(&stage_dir);
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        return Err(ExecError::Merge {
            cpv: cpv_str.to_owned(),
            message: format!("failed to pack up debug info for FEATURES=packdebug: {stderr}"),
        });
    }

    let debug_root = ed_dir.join("usr/lib/debug");
    fs::create_dir_all(&debug_root).map_err(ExecError::Io)?;
    if let Err(err) = fs::rename(&stage_dir, &dst_tarball_dir) {
        let _ = crate::native_merge::remove_dir_all_writable(&stage_dir);
        return Err(ExecError::Io(err));
    }
    Ok(())
}

async fn copy_image_tree_for_pkg(src: &Path, dst: &Path) -> Result<(), ExecError> {
    let ok_hl = Command::new("cp")
        .args(["-pPR", "-l"])
        .arg(src)
        .arg(dst)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .is_ok_and(|s| s.success());
    if ok_hl {
        return Ok(());
    }
    let _ = crate::native_merge::remove_dir_all_writable(dst);
    let status = Command::new("cp")
        .args(["-pPR"])
        .arg(src)
        .arg(dst)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .map_err(ExecError::Io)?;
    if !status.success() {
        return Err(ExecError::Io(io::Error::other(
            "cp -pPR failed cloning image for PKG_INSTALL_MASK",
        )));
    }
    Ok(())
}

/// Backfills `build-info/BUILD_ID` from `$PKGDIR/Packages` when `ebuild package`
/// allocated a multi-instance `BUILD_ID` via `bintree.inject()` without writing
/// `build-info/BUILD_ID` (matching `emerge`'s `EbuildBuild` VDB metadata).
fn backfill_build_id_from_pkgdir(build_info: &Path, pkgdir: &Path, cpv: &str) {
    let bid_path = build_info.join("BUILD_ID");
    if bid_path.is_file() {
        return;
    }
    let md5 = match fs::read_to_string(build_info.join("BINPKGMD5")) {
        Ok(s) if !s.trim().is_empty() => s.trim().to_owned(),
        _ => return,
    };
    let Ok(index) = fs::read_to_string(pkgdir.join("Packages")) else {
        return;
    };
    let pf = cpv.split_once('/').map(|(_, pf)| pf).unwrap_or(cpv);
    for block in index.split("\n\n").skip(1) {
        let (mut b_cpv, mut b_md5, mut b_id, mut b_path) = (None, None, None, None);
        for line in block.lines() {
            if let Some((k, v)) = line.split_once(':') {
                match k.trim() {
                    "CPV" => b_cpv = Some(v.trim()),
                    "MD5" => b_md5 = Some(v.trim()),
                    "BUILD_ID" => b_id = Some(v.trim()),
                    "PATH" => b_path = Some(v.trim()),
                    _ => {}
                }
            }
        }
        if b_cpv == Some(cpv) && b_md5 == Some(md5.as_str()) {
            let resolved = b_id.filter(|s| !s.is_empty()).or_else(|| {
                let fname = b_path?.rsplit('/').next()?;
                let stem = fname
                    .strip_suffix(".gpkg.tar")
                    .or_else(|| fname.strip_suffix(".xpak"))?;
                let rest = stem.strip_prefix(pf)?.strip_prefix('-')?;
                (!rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit())).then_some(rest)
            });
            if let Some(id) = resolved {
                let _ = fs::write(&bid_path, format!("{id}\n"));
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::seam::ExecEvent;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Mutex;

    fn make_fake_runner(label: &str, script: &str) -> (PathBuf, PortageBuildRunner, BuildTask) {
        let dir = std::env::temp_dir().join(format!(
            "mortis-runner-{label}-{}-{}",
            std::process::id(),
            LOG_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        let fake_bin = dir.join("fake-ebuild.sh");
        fs::write(&fake_bin, script).unwrap();
        fs::set_permissions(&fake_bin, fs::Permissions::from_mode(0o755)).unwrap();
        let runner = PortageBuildRunner::new(PortageRunnerConfig {
            ebuild_bin: fake_bin,
            config_root: dir.join("cfg"),
            root: dir.join("root"),
            portage_tmpdir: dir.join("tmp"),
            log_dir: dir.join("logs"),
            portage_config: None,
        });
        let task = BuildTask {
            cpv: "app-misc/demo-1.0".into(),
            slot: "0".into(),
            ebuild_path: dir.join("demo-1.0.ebuild"),
            repo: Some("gentoo".into()),
            defined_phases: vec!["compile".into(), "install".into()],
            run_tests: false,
            replacing_versions: Vec::new(),
            in_system: false,
        };
        (dir, runner, task)
    }

    #[test]
    fn build_phase_args_never_include_merge_or_qmerge_and_support_buildpkg() {
        for run_tests in [false, true] {
            for build_pkg in [false, true] {
                let phases = build_phase_args(run_tests, build_pkg);
                assert!(!phases.contains(&"merge"), "must never invoke ebuild merge");
                assert!(
                    !phases.contains(&"qmerge"),
                    "must never invoke ebuild qmerge"
                );
                assert_eq!(phases.first(), Some(&"clean"));
                assert_eq!(phases.contains(&"test"), run_tests);
                assert_eq!(phases.contains(&"package"), build_pkg);
                assert_eq!(
                    phases.last(),
                    Some(if build_pkg { &"package" } else { &"install" })
                );
            }
        }
    }

    #[test]
    fn should_build_pkg_honors_buildpkg_buildsyspkg_and_package_env() {
        let mut cfg = PortageConfig::default();
        cfg.features.insert("buildsyspkg".into());
        let runner = PortageBuildRunner::from_config(&cfg);
        let mut task = BuildTask {
            cpv: "sys-apps/coreutils-9.5".into(),
            slot: "0".into(),
            ebuild_path: PathBuf::from("/tmp/coreutils-9.5.ebuild"),
            repo: Some("gentoo".into()),
            defined_phases: vec!["compile".into(), "install".into()],
            run_tests: false,
            replacing_versions: Vec::new(),
            in_system: false,
        };
        assert!(!runner.should_build_pkg(&task));
        task.in_system = true;
        assert!(runner.should_build_pkg(&task));

        // Explicit package.env `-buildsyspkg` disables it per package.
        cfg.user_package_env
            .push(("sys-apps/coreutils".into(), vec!["nobin".into()]));
        cfg.env_files.insert(
            "nobin".into(),
            std::collections::BTreeMap::from([("FEATURES".into(), "-buildsyspkg".into())]),
        );
        let runner_env = PortageBuildRunner::from_config(&cfg);
        assert!(!runner_env.should_build_pkg(&task));

        // `buildpkg` enables package phase for non-@system packages too.
        let mut cfg2 = PortageConfig::default();
        cfg2.features.insert("buildpkg".into());
        task.in_system = false;
        assert!(PortageBuildRunner::from_config(&cfg2).should_build_pkg(&task));
    }

    #[test]
    fn process_group_guard_disarm_prevents_signal_and_source_order_is_safe() {
        // Verify disarm sets armed=false without signalling an arbitrary pid.
        let mut guard = ProcessGroupGuard::new(999_999).expect("valid pid");
        assert!(guard.armed);
        guard.disarm();
        assert!(!guard.armed);
        drop(guard);

        // Verify pid <= 1 is refused.
        assert!(ProcessGroupGuard::new(0).is_none());
        assert!(ProcessGroupGuard::new(1).is_none());

        // Regression guard: `guard.disarm()` must appear BEFORE `watcher.stop()`
        // in `run_ebuild_logged` so cancellation during watcher teardown never
        // kills a reaped PID.
        let src = include_str!("portage_runner.rs");
        let wait_pos = src.find("let wait_res = child.wait().await;").unwrap();
        let after_wait = &src[wait_pos..];
        let disarm_pos = after_wait.find("guard.disarm();").unwrap();
        let stop_pos = after_wait.find("guard.stop().await;").unwrap();
        assert!(
            disarm_pos < stop_pos,
            "pg_guard.disarm() must execute before watcher.stop().await"
        );
    }

    #[test]
    fn portage_build_runner_logs_and_tails_on_failure_with_fake_ebuild() {
        let args_dir = std::env::temp_dir().join(format!(
            "mortis-runner-args-{}-{}",
            std::process::id(),
            LOG_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&args_dir).unwrap();
        let args_record = args_dir.join("args.txt");
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"{}\"\n\
             printf 'NINJA=%s CARGO=%s\\n' \"$NINJAOPTS\" \"$CARGO_BUILD_JOBS\"\n\
             if [ \"$FAIL_BUILD\" = \"1\" ]; then\n\
               echo '>>> Unpacking source...'\n\
               echo '>>> Compiling source in /tmp/work ...'\n\
               i=1; while [ $i -le 50 ]; do echo \"err-line-$i\"; i=$((i+1)); done\n\
               echo 'src/main.c:12:5: fatal error: missing.h: No such file or directory'\n\
               echo ' * ERROR: app-misc/demo-1.0::gentoo failed (compile phase):'\n\
               echo ' *   emake failed'\n\
               exit 1\n\
             fi\nexit 0\n",
            args_record.display()
        );
        let (dir, runner, task_no_pretend) = make_fake_runner("fail", &script);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        // Skips subprocess when "pretend" is absent.
        rt.block_on(runner.pretend(&task_no_pretend)).unwrap();
        assert!(!args_record.exists());

        // Build captures log + passes clean..install (never merge/qmerge).
        let env = BuildEnv {
            parallel_jobs: 3,
            jobserver_fifo: None,
            env_vars: vec![
                ("NINJAOPTS".into(), "-j3".into()),
                ("CARGO_BUILD_JOBS".into(), "3".into()),
            ],
        };
        let staged = rt
            .block_on(runner.build(&task_no_pretend, &env, None))
            .unwrap();
        let recorded = fs::read_to_string(&args_record).unwrap();
        assert!(recorded.contains("clean setup unpack prepare configure compile install"));
        assert!(!recorded.contains("merge"));
        let log_body = fs::read_to_string(staged.log_path.unwrap()).unwrap();
        assert!(log_body.contains("NINJA=-j3 CARGO=3"));

        // Failure captures concise phase + exit_code + headline + log_path without inlining raw tail.
        let mut fail_env = env;
        fail_env.env_vars.push(("FAIL_BUILD".into(), "1".into()));
        let err = rt
            .block_on(runner.build(&task_no_pretend, &fail_env, None))
            .unwrap_err();
        match &err {
            ExecError::Build(fail) => {
                assert_eq!(fail.phase.as_deref(), Some("compile"));
                assert_eq!(fail.exit_code, Some(1));
                assert_eq!(
                    fail.headline.as_deref(),
                    Some("src/main.c:12:5: fatal error: missing.h: No such file or directory")
                );
                let lp = fail.log_path.as_ref().expect("log_path present");
                assert!(!fail.message.contains("--- last "));
                assert!(!fail.message.contains(&lp.display().to_string()));
                assert!(!fail.message.contains('\n'));
                assert!(fail.message.contains("compile phase failed (exit 1)"));
                assert!(fail.message.contains("missing.h"));
                assert!(!err.to_string().contains(&lp.display().to_string()));
                let disk_tail = read_log_tail(lp, FAILURE_LOG_TAIL_LINES);
                assert!(disk_tail.contains("err-line-50"));
                assert!(!disk_tail.contains("err-line-1\n"));
            }
            other => panic!("expected Build error, got {other:?}"),
        }

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&args_dir);
    }

    #[test]
    fn portage_build_runner_emits_live_build_phase_transitions() {
        struct PhaseCollector(Mutex<Vec<(String, String)>>);
        impl ExecEventSink for PhaseCollector {
            fn event(&self, event: &ExecEvent<'_>) {
                if let ExecEvent::BuildPhase { cpv, phase } = event {
                    self.0
                        .lock()
                        .unwrap()
                        .push(((*cpv).to_owned(), (*phase).to_owned()));
                }
            }
        }

        let script = "#!/bin/sh\n\
            echo '>>> Unpacking source...'\n\
            echo '>>> Unpacking demo-1.0.tar.xz to /work'\n\
            sleep 0.38\n\
            echo '>>> Compiling source in /work ...'\n\
            sleep 0.38\n\
            echo '>>> Install app-misc/demo-1.0 into /image'\n\
            sleep 0.38\n";
        let (dir, runner, task) = make_fake_runner("phases", script);
        let collector = Arc::new(PhaseCollector(Mutex::new(Vec::new())));
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(runner.build(
            &task,
            &BuildEnv::default(),
            Some(Arc::clone(&collector) as Arc<dyn ExecEventSink>),
        ))
        .unwrap();

        let seen: Vec<String> = collector
            .0
            .lock()
            .unwrap()
            .iter()
            .map(|(cpv, ph)| {
                assert_eq!(cpv, "app-misc/demo-1.0");
                ph.clone()
            })
            .collect();
        assert_eq!(seen, vec!["unpack", "compile", "install"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn backfill_build_id_reads_matching_cpv_and_md5_from_packages_index() {
        let dir = std::env::temp_dir().join(format!(
            "mortis-bid-{}-{}",
            std::process::id(),
            LOG_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let binfo = dir.join("build-info");
        let pkgdir = dir.join("pkgdir");
        fs::create_dir_all(&binfo).unwrap();
        fs::create_dir_all(&pkgdir).unwrap();
        fs::write(
            binfo.join("BINPKGMD5"),
            "deadbeef0123456789abcdef01234567\n",
        )
        .unwrap();
        fs::write(
            pkgdir.join("Packages"),
            "VERSION: 0\n\nCPV: app-misc/demo-1.0\nBUILD_ID: 1\nMD5: 0000\n\nCPV: app-misc/demo-1.0\nBUILD_ID: 3\nMD5: deadbeef0123456789abcdef01234567\n",
        )
        .unwrap();
        backfill_build_id_from_pkgdir(&binfo, &pkgdir, "app-misc/demo-1.0");
        assert_eq!(fs::read_to_string(binfo.join("BUILD_ID")).unwrap(), "3\n");

        // Also falls back to parsing `-<id>.gpkg.tar` from `PATH:` when `BUILD_ID:` is absent.
        fs::remove_file(binfo.join("BUILD_ID")).unwrap();
        fs::write(
            pkgdir.join("Packages"),
            "VERSION: 0\n\nCPV: app-misc/demo-1.0\nPATH: app-misc/demo/demo-1.0-7.gpkg.tar\nMD5: deadbeef0123456789abcdef01234567\n",
        )
        .unwrap();
        backfill_build_id_from_pkgdir(&binfo, &pkgdir, "app-misc/demo-1.0");
        assert_eq!(fs::read_to_string(binfo.join("BUILD_ID")).unwrap(), "7\n");
        let _ = fs::remove_dir_all(&dir);
    }
}
