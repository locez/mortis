//! Portage 3.0.83 [`BuildRunner`] invoking `ebuild` for phases up to `install`.
//!
//! Delegates upfront `pkg_pretend` (only when `"pretend"` is in
//! `defined_phases`) and parallel source builds to
//! `ebuild <path> clean setup unpack prepare configure compile [test] install`
//! (**never** `ebuild merge` / `qmerge`!), capturing stdout+stderr into a
//! per-package build log and reporting path + last 40 lines on failure.
//!
//! Serialized merge types ([`PortageMergeConfig`], [`PortageMergeProvider`])
//! live in [`crate::portage_merge`] and are re-exported here for convenience.

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use mortis_pms::Cpv;
use mortis_store::config::PortageConfig;
use tokio::process::Command;

use crate::admission::portage_tmpdir_for_pkg;
pub use crate::portage_merge::{PortageMergeConfig, PortageMergeProvider};
use crate::seam::{BoxFuture, BuildEnv, BuildRunner, BuildTask, ExecError, StagedBuild};

/// Number of trailing log lines included in [`ExecError::Build::message`].
pub const FAILURE_LOG_TAIL_LINES: usize = 40;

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
        // before the direct child is reaped.
        unsafe {
            libc::kill(-self.pgid, libc::SIGTERM);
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

        let mut child = cmd.spawn().map_err(|e| ExecError::Build {
            cpv: task.cpv.clone(),
            log_path: Some(log_path.clone()),
            message: format!("failed to spawn {}: {e}", self.config.ebuild_bin.display()),
        })?;
        // Declared after `child` so on future drop/abort `pg_guard` signals
        // `-pgid` before `child` is dropped/reaped (immune to PID recycling).
        let mut pg_guard = child.id().and_then(ProcessGroupGuard::new);

        let status = child.wait().await.map_err(|e| ExecError::Build {
            cpv: task.cpv.clone(),
            log_path: Some(log_path.clone()),
            message: format!(
                "failed waiting on {}: {e}",
                self.config.ebuild_bin.display()
            ),
        })?;
        if let Some(guard) = pg_guard.as_mut() {
            guard.disarm();
        }

        if status.success() {
            Ok(log_path)
        } else {
            let tail = read_log_tail(&log_path, FAILURE_LOG_TAIL_LINES);
            let code = status
                .code()
                .map(|c| c.to_string())
                .unwrap_or_else(|| "signal".to_owned());
            let message = if tail.is_empty() {
                format!("ebuild {phase_tag} exited with status {code}")
            } else {
                format!(
                    "ebuild {phase_tag} exited with status {code}\n--- last {FAILURE_LOG_TAIL_LINES} lines of {} ---\n{tail}",
                    log_path.display()
                )
            };
            Err(ExecError::Build {
                cpv: task.cpv.clone(),
                log_path: Some(log_path),
                message,
            })
        }
    }
}

/// Returns the exact ordered `ebuild` phase list for source compilation.
/// **NEVER** includes `merge` or `qmerge`.
pub fn build_phase_args(run_tests: bool) -> Vec<&'static str> {
    if run_tests {
        vec![
            "clean",
            "setup",
            "unpack",
            "prepare",
            "configure",
            "compile",
            "test",
            "install",
        ]
    } else {
        vec![
            "clean",
            "setup",
            "unpack",
            "prepare",
            "configure",
            "compile",
            "install",
        ]
    }
}

impl BuildRunner for PortageBuildRunner {
    fn pretend<'a>(&'a self, task: &'a BuildTask) -> BoxFuture<'a, Result<(), ExecError>> {
        Box::pin(async move {
            if !task.defined_phases.iter().any(|p| p == "pretend") {
                return Ok(());
            }
            let _ = self
                .run_ebuild_logged(task, "pretend", &["pretend"], &[])
                .await?;
            Ok(())
        })
    }

    fn build<'a>(
        &'a self,
        task: &'a BuildTask,
        opts: &'a BuildEnv,
    ) -> BoxFuture<'a, Result<StagedBuild, ExecError>> {
        Box::pin(async move {
            let t0 = Instant::now();
            let phases = build_phase_args(task.run_tests);
            let log_path = self
                .run_ebuild_logged(task, "build", &phases, &opts.env_vars)
                .await?;
            let (build_dir, image_dir) = self.staged_paths(task);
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
                .run_ebuild_logged(task, "clean", &["clean"], &[])
                .await?;
            Ok(())
        })
    }
}

/// Reads the last `max_lines` lines from a build log file.
pub fn read_log_tail(path: &Path, max_lines: usize) -> String {
    let Ok(text) = fs::read_to_string(path) else {
        return String::new();
    };
    tail_str(&text, max_lines)
}

fn tail_str(text: &str, max_lines: usize) -> String {
    if max_lines == 0 {
        return String::new();
    }
    let lines: Vec<&str> = text.lines().collect();
    let start = lines.len().saturating_sub(max_lines);
    let mut out = String::new();
    for (idx, line) in lines[start..].iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        out.push_str(line);
    }
    out
}

/// Appends a diagnostic line to a per-package log file (best-effort helper).
pub fn append_log_note(path: &Path, line: &str) {
    if let Ok(mut f) = fs::OpenOptions::new().append(true).open(path) {
        let _ = writeln!(f, "{line}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_phase_args_never_include_merge_or_qmerge() {
        for run_tests in [false, true] {
            let phases = build_phase_args(run_tests);
            assert!(!phases.contains(&"merge"), "must never invoke ebuild merge");
            assert!(
                !phases.contains(&"qmerge"),
                "must never invoke ebuild qmerge"
            );
            assert_eq!(phases.first(), Some(&"clean"));
            assert_eq!(phases.last(), Some(&"install"));
            assert_eq!(phases.contains(&"test"), run_tests);
        }
    }

    #[test]
    fn log_tail_returns_at_most_40_lines() {
        let body: String = (1..=60).map(|i| format!("line-{i}\n")).collect();
        let tail = tail_str(&body, FAILURE_LOG_TAIL_LINES);
        let lines: Vec<&str> = tail.lines().collect();
        assert_eq!(lines.len(), 40);
        assert_eq!(lines[0], "line-21");
        assert_eq!(lines[39], "line-60");
    }

    #[test]
    fn portage_build_runner_logs_and_tails_on_failure_with_fake_ebuild() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "mortis-runner-test-{}-{}",
            std::process::id(),
            LOG_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        let fake_bin = dir.join("fake-ebuild.sh");
        let args_record = dir.join("args.txt");
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"{}\"\n\
             printf 'NINJA=%s CARGO=%s\\n' \"$NINJAOPTS\" \"$CARGO_BUILD_JOBS\"\n\
             if [ \"$FAIL_BUILD\" = \"1\" ]; then\n\
               i=1; while [ $i -le 55 ]; do echo \"err-line-$i\"; i=$((i+1)); done\n\
               exit 1\n\
             fi\nexit 0\n",
            args_record.display()
        );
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

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        let task_no_pretend = BuildTask {
            cpv: "app-misc/demo-1.0".into(),
            slot: "0".into(),
            ebuild_path: dir.join("demo-1.0.ebuild"),
            repo: Some("gentoo".into()),
            defined_phases: vec!["compile".into(), "install".into()],
            run_tests: false,
            replacing_versions: Vec::new(),
        };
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
        let staged = rt.block_on(runner.build(&task_no_pretend, &env)).unwrap();
        let recorded = fs::read_to_string(&args_record).unwrap();
        assert!(recorded.contains("clean setup unpack prepare configure compile install"));
        assert!(!recorded.contains("merge"));
        let log_body = fs::read_to_string(staged.log_path.unwrap()).unwrap();
        assert!(log_body.contains("NINJA=-j3 CARGO=3"));

        // Failure includes log path + last 40 lines (lines 16..55, excluding line 1).
        let mut fail_env = env;
        fail_env.env_vars.push(("FAIL_BUILD".into(), "1".into()));
        let err = rt
            .block_on(runner.build(&task_no_pretend, &fail_env))
            .unwrap_err();
        match err {
            ExecError::Build {
                log_path, message, ..
            } => {
                assert!(log_path.is_some());
                assert!(message.contains("err-line-55"));
                assert!(message.contains("err-line-16"));
                assert!(!message.contains("err-line-1\n"));
            }
            other => panic!("expected Build error, got {other:?}"),
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
