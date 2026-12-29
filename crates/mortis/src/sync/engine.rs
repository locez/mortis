//! Repository selection, dry-run planning, Portage-compatible per-repo locking,
//! bounded parallel Tokio sync orchestration (`Semaphore(jobs)`), serialized
//! `repo.postsync.d` execution, deduplicated global `postsync.d`, `emerge.log`
//! sync recording, deterministic selection-ordered results, and
//! `SIGINT`/`SIGTERM` child process-group shutdown.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs::{self, OpenOptions, Permissions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, fchown};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mortis_exec::EmergeLog;
use mortis_plan::{RepoSyncResult, RepoSyncStatus, SCHEMA_VERSION, SyncReport};
use mortis_store::cache::warm_repo_snapshot;
use mortis_store::config::{LoadOptions, PortageConfig, RepoConfig, load_sync_repos};
use mortis_store::fuzzy::suggest;
use mortis_store::hooks::is_effective_root;
use mortis_store::lock::{LockGuard, is_path_writable};
use mortis_store::user_db;
use tokio::sync::{Mutex as AsyncMutex, Semaphore};

use super::SyncOptions;
use super::dash::{SyncDashboard, SyncVerboseNotes, write_sync_human, write_sync_json};
use super::diff::{WARMED_SNAPSHOT_NOTE, capture_pre_sync_baseline, compute_post_sync_diff};
use super::git::sync_git;
use super::postsync::{PostSyncOutcome, run_global_postsync_hooks, run_postsync_hooks};
use super::proc::{ActiveProcessRegistry, SyncCtx, collect_make_conf_proxy_envs};
use super::rsync::{RsyncStrategy, select_rsync_strategy, sync_emaint, sync_rsync};
use crate::args::Verbosity;
use crate::output::Style;
use crate::prompt::preflight_writable_with_flag;
use crate::startup::{race_term_signal, register_term_signals, term_signal_exit_code};

/// Exit code for `SIGINT` interruption (`128 + 2`).
const EXIT_SIGINT: u8 = 130;
/// Poll interval when waiting on a contended Portage repository lockfile.
const REPO_LOCK_POLL: Duration = Duration::from_millis(50);

/// Internal backend result prior to `repo.postsync.d` execution.
#[derive(Debug)]
pub(crate) struct BackendOutcome {
    /// Sync status reported by the backend.
    pub(crate) status: RepoSyncStatus,
    /// Optional concise summary or error detail.
    pub(crate) message: Option<String>,
    /// Non-fatal warnings from the backend.
    pub(crate) warnings: Vec<String>,
    /// Informational notes shown only in verbose (`-v`) human output and never
    /// emitted into `SyncReport.warnings`.
    pub(crate) notes: Vec<String>,
    /// True when delegated to `emaint sync` (which already executes
    /// `/etc/portage/repo.postsync.d/*`, `/etc/portage/postsync.d/*`, and
    /// `emerge.log` sync recording internally).
    pub(crate) ran_via_emaint: bool,
}

impl BackendOutcome {
    /// Constructs a native backend outcome (eligible for `repo.postsync.d`).
    pub(crate) fn native(status: RepoSyncStatus, message: Option<String>) -> Self {
        Self {
            status,
            message,
            warnings: Vec::new(),
            notes: Vec::new(),
            ran_via_emaint: false,
        }
    }

    /// Constructs an `emaint`-delegated outcome (skips duplicate `repo.postsync.d`).
    pub(crate) fn emaint(status: RepoSyncStatus, message: Option<String>) -> Self {
        Self {
            status,
            message,
            warnings: Vec::new(),
            notes: Vec::new(),
            ran_via_emaint: true,
        }
    }

    /// Constructs a failed outcome with an actionable error message.
    pub(crate) fn failed(message: String) -> Self {
        Self {
            status: RepoSyncStatus::Failed,
            message: Some(message),
            warnings: Vec::new(),
            notes: Vec::new(),
            ran_via_emaint: false,
        }
    }
}

/// Lightweight callback updating one repository's live stage in [`SyncDashboard`].
#[derive(Debug, Clone)]
pub(crate) struct StageReporter {
    index: usize,
    dash: SyncDashboard,
}

impl StageReporter {
    /// Updates the displayed stage for this repository.
    pub(crate) fn set(&self, stage: &str) {
        self.dash.on_stage(self.index, stage);
    }
}

/// Best-effort Portage-compatible `emerge.log` sync completion recorder
/// targeting [`EmergeLog::from_config`]'s resolved path.
#[derive(Debug)]
pub(super) struct SyncEmergeLogger {
    path: PathBuf,
    last_ts: Mutex<u64>,
}

impl SyncEmergeLogger {
    fn from_config(cfg: &PortageConfig) -> Self {
        Self {
            path: EmergeLog::from_config(cfg).path().to_path_buf(),
            last_ts: Mutex::new(0),
        }
    }

    #[cfg(test)]
    pub(super) fn for_path(path: PathBuf) -> Self {
        Self {
            path,
            last_ts: Mutex::new(0),
        }
    }

    /// Appends a monotonic `( === sync, === Sync completed for <repo>)` pair
    /// under Portage's direct `emerge.log` OFD lock (`wantnewlockfile=False`)
    /// for `qlop -s` / `emlop` parity. Best-effort: unwritable paths, symlinks,
    /// and non-regular files (e.g. FIFOs) degrade cleanly without following
    /// symlinks or modifying existing inode permissions/ownership.
    pub(super) fn log_sync_completed(&self, repo_name: &str, started_ts: u64) {
        let Ok(mut last) = self.last_ts.lock() else {
            return;
        };
        let end_ts = now_unix_secs();
        let start = started_ts.max(*last);
        let end = end_ts.max(start);
        *last = end;

        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
            && fs::create_dir_all(parent).is_err()
        {
            return;
        }
        // Atomically distinguish fresh creation (`O_CREAT | O_EXCL`) from
        // opening an existing regular file, refusing symlinks (`O_NOFOLLOW`)
        // and never blocking on FIFOs (`O_NONBLOCK`).
        let (mut file, created) = match OpenOptions::new()
            .append(true)
            .create_new(true)
            .mode(0o660)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&self.path)
        {
            Ok(file) => (file, true),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => match OpenOptions::new()
                .append(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(&self.path)
            {
                Ok(file) => (file, false),
                Err(_) => return,
            },
            Err(_) => return,
        };
        let Ok(meta) = file.metadata() else {
            return;
        };
        if !meta.file_type().is_file() {
            return;
        }
        if created && is_effective_root() {
            let root = Path::new("/");
            let uid = user_db::lookup_uid(root, "portage");
            if let Some(gid) = user_db::lookup_gid(root, "portage") {
                let _ = fchown(&file, uid, Some(gid));
            }
            let _ = file.set_permissions(Permissions::from_mode(0o660));
        }
        let Ok(_lock) = LockGuard::acquire_direct(&self.path) else {
            return;
        };
        let entry = format!("{start}:  === sync\n{end}: === Sync completed for {repo_name}\n");
        let _ = file.write_all(entry.as_bytes());
        let _ = file.flush();
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Selects repositories to synchronize from `configured` according to
/// `requested`:
/// - Empty `requested`: all configured repos with `auto_sync == true` AND
///   `sync_type.is_some()` (preserving deterministic `configured` order).
/// - Non-empty `requested`: explicitly named repos in requested order
///   (deduplicated), including repos with `auto_sync == false`; fails clearly
///   on unknown repository names or repositories without `sync-type`.
pub(crate) fn select_repos(
    configured: &[RepoConfig],
    requested: &[String],
) -> Result<Vec<RepoConfig>, String> {
    if requested.is_empty() {
        return Ok(configured
            .iter()
            .filter(|r| r.auto_sync && r.sync_type.is_some())
            .cloned()
            .collect());
    }

    let mut selected = Vec::with_capacity(requested.len());
    let mut seen = BTreeSet::new();
    for raw in requested {
        let name = raw.trim();
        if !seen.insert(name.to_owned()) {
            continue;
        }
        let Some(repo) = configured.iter().find(|r| r.name == name) else {
            let names = configured.iter().map(|r| r.name.as_str());
            let mut msg = format!("unknown repository '{name}'");
            if let Some(best) = suggest(name, names, 1).into_iter().next() {
                msg.push_str(&format!("\nhint: did you mean '{best}'?"));
            }
            return Err(msg);
        };
        if repo.sync_type.is_none() {
            return Err(format!(
                "repository '{name}' has no sync-type configured in repos.conf"
            ));
        }
        selected.push(repo.clone());
    }
    Ok(selected)
}

/// Describes the planned backend operation for `--dry-run` output without
/// executing any external tools or mutating disk.
pub(crate) fn describe_planned_backend(repo: &RepoConfig, emaint_available: bool) -> String {
    let sync_type = repo.sync_type.as_deref().unwrap_or("unknown");
    let lower = sync_type.to_ascii_lowercase();
    match lower.as_str() {
        "git" => {
            let action = if repo.location.join(".git").exists() {
                "would update via git"
            } else {
                "would clone via git"
            };
            match repo.sync_uri.as_deref() {
                Some(uri) => format!("{action} ({uri})"),
                None => format!("{action} (missing sync-uri)"),
            }
        }
        "rsync" => match select_rsync_strategy(repo, emaint_available) {
            RsyncStrategy::Emaint => "would sync via emaint (rsync + MetaManifest)".to_owned(),
            RsyncStrategy::DirectRsync {
                verify_metamanifest: true,
            } => match repo.sync_uri.as_deref() {
                Some(uri) => format!("would sync via rsync + gemato ({uri})"),
                None => "would sync via rsync + gemato (missing sync-uri)".to_owned(),
            },
            RsyncStrategy::DirectRsync {
                verify_metamanifest: false,
            } => match repo.sync_uri.as_deref() {
                Some(uri) => format!("would sync via rsync ({uri})"),
                None => "would sync via rsync (missing sync-uri)".to_owned(),
            },
        },
        _ => format!("would sync via emaint ({sync_type})"),
    }
}

/// Constructs a `--dry-run` [`SyncReport`] without touching disk or spawning
/// any subprocesses.
pub(crate) fn build_dry_run_report(
    selected: &[RepoConfig],
    warnings: Vec<String>,
    elapsed_ms: u64,
    emaint_available: bool,
) -> SyncReport {
    let repos = selected
        .iter()
        .map(|repo| RepoSyncResult {
            repo: repo.name.clone(),
            location: repo.location.clone(),
            sync_type: repo.sync_type.clone(),
            sync_uri: repo.sync_uri.clone(),
            status: RepoSyncStatus::DryRun,
            elapsed_ms: 0,
            message: Some(describe_planned_backend(repo, emaint_available)),
            warnings: Vec::new(),
        })
        .collect();
    SyncReport {
        schema_version: SCHEMA_VERSION,
        dry_run: true,
        repos,
        elapsed_ms,
        warnings,
        diff: None,
    }
}

/// Checks the target write path(s) for a single repository location:
/// - If `<location>/.git` exists: checks `<location>/.git` and `<location>`.
/// - Else if `<location>` exists: checks `<location>`.
/// - Else: checks the nearest existing ancestor directory of `<location>`.
///
/// Returns `Some(path)` for the first unwritable target, or `None` if writable.
pub(crate) fn check_repo_writable_path(location: &Path) -> Option<PathBuf> {
    let git_dir = location.join(".git");
    if git_dir.exists() {
        if !is_path_writable(&git_dir) {
            return Some(git_dir);
        }
        if !is_path_writable(location) {
            return Some(location.to_path_buf());
        }
        return None;
    }
    if location.exists() {
        return (!is_path_writable(location)).then(|| location.to_path_buf());
    }
    let ancestor = location
        .ancestors()
        .map(|p| {
            if p.as_os_str().is_empty() {
                Path::new(".")
            } else {
                p
            }
        })
        .find(|p| p.exists())
        .unwrap_or(location);
    (!is_path_writable(ancestor)).then(|| ancestor.to_path_buf())
}

/// Finds the first selected repository whose target directory (or nearest
/// existing ancestor) is not writable by the current effective user.
pub(crate) fn first_unwritable_repo_path(selected: &[RepoConfig]) -> Option<PathBuf> {
    selected
        .iter()
        .find_map(|repo| check_repo_writable_path(&repo.location))
}

/// Executes `mortis sync` end-to-end and writes JSON (to stdout) or human
/// summary (to stderr).
pub(crate) fn run_sync_inner(
    opts: &SyncOptions,
    emit_json: bool,
    path_override: Option<OsString>,
) -> Result<u8, String> {
    let outcome = execute_sync(opts, emit_json, path_override)?;
    match outcome {
        SyncRunOutcome::Completed {
            report,
            global_postsync_failures,
            verbose_notes,
        } => {
            let style = Style::for_stderr(opts.color);
            if emit_json {
                write_sync_json(&mut io::stdout().lock(), &report)?;
                if !global_postsync_failures.is_empty() {
                    let mut err = io::stderr().lock();
                    let warn_pfx = style.paint("33;1", "!!!");
                    for failure in &global_postsync_failures {
                        let _ = writeln!(err, "{warn_pfx} {failure}");
                    }
                }
            } else {
                let mut err = io::stderr().lock();
                if opts.verbosity == Verbosity::Quiet && !global_postsync_failures.is_empty() {
                    let warn_pfx = style.paint("33;1", "!!!");
                    for failure in &global_postsync_failures {
                        let _ = writeln!(err, "{warn_pfx} {failure}");
                    }
                }
                write_sync_human(&mut err, &report, &verbose_notes, opts.verbosity, style)?;
            }
            let ok = report.is_success() && global_postsync_failures.is_empty();
            Ok(if ok { 0 } else { 1 })
        }
        SyncRunOutcome::Aborted => Ok(1),
        SyncRunOutcome::Interrupted { signal_name, code } => {
            if !emit_json {
                let prefix = Style::for_stderr(opts.color).paint("33;1", "mortis sync:");
                let _ = writeln!(
                    io::stderr().lock(),
                    "{prefix} {signal_name} received; cancelled."
                );
            }
            Ok(code)
        }
    }
}

/// Outcome returned by [`execute_sync`] (used by tests to inspect `SyncReport`
/// directly as well as by [`run_sync_inner`]).
#[derive(Debug)]
#[allow(clippy::large_enum_variant)] // SyncReport includes optional SyncDiffSummary
pub(crate) enum SyncRunOutcome {
    /// Completed normally (with zero or more failed repos or global postsync failures).
    Completed {
        /// Structured sync report (`SyncReport` JSON schema).
        report: SyncReport,
        /// Failure diagnostics from global `/etc/portage/postsync.d/*` hooks.
        global_postsync_failures: Vec<String>,
        /// Informational notes rendered only under `-v` (never in `SyncReport.warnings`).
        verbose_notes: SyncVerboseNotes,
    },
    /// User declined interactive `--dry-run` preflight prompt (`Quitting.`).
    Aborted,
    /// Interrupted by `SIGINT` (`130`) or `SIGTERM` (`143`).
    Interrupted {
        /// Human-readable signal name (`"SIGINT"` / `"SIGTERM"`).
        signal_name: &'static str,
        /// Process exit code (`130` or `143`).
        code: u8,
    },
}

pub(super) fn resolve_fallback_eprefix(
    env_overrides: &BTreeMap<String, String>,
    make_conf: &BTreeMap<String, String>,
) -> String {
    let raw = if let Some(v) = env_overrides.get("EPREFIX") {
        // Explicit `EPREFIX=""` targets unprefixed `/` even when
        // `PORTAGE_OVERRIDE_EPREFIX` or `make.conf EPREFIX` is set (E2-05).
        v.as_str()
    } else if let Some(v) = env_overrides
        .get("PORTAGE_OVERRIDE_EPREFIX")
        .filter(|s| !s.trim().is_empty())
    {
        v.as_str()
    } else {
        make_conf.get("EPREFIX").map(String::as_str).unwrap_or("")
    };
    let trimmed = raw.trim().trim_matches('/');
    if trimmed.is_empty() {
        String::new()
    } else {
        format!("/{trimmed}")
    }
}

/// Core sync execution returning a structured [`SyncRunOutcome`].
pub(crate) fn execute_sync(
    opts: &SyncOptions,
    emit_json: bool,
    path_override: Option<OsString>,
) -> Result<SyncRunOutcome, String> {
    let t0 = Instant::now();
    let mut base_opts = LoadOptions {
        config_root: opts.config_root.clone(),
        root: opts.root.clone(),
        repo_overrides: opts.repo_overrides.clone(),
        env_overrides: BTreeMap::new(),
    };
    if opts.root.as_os_str().is_empty() {
        base_opts = base_opts.with_unset_root();
    }
    #[cfg(test)]
    let load_opts = if opts.ignore_host_env {
        base_opts
    } else {
        base_opts.with_host_env()
    };
    #[cfg(not(test))]
    let load_opts = base_opts.with_host_env();
    let (_, configured, mut warnings) = load_sync_repos(&load_opts).map_err(|e| e.to_string())?;
    let selected = select_repos(&configured, &opts.repos)?;

    let empty_map = BTreeMap::new();
    let pre_cfg = PortageConfig::load(&load_opts).unwrap_or_else(|_| PortageConfig {
        config_root: load_opts.config_root.clone(),
        root: crate::startup::effective_root_or_slash(&load_opts.root).to_path_buf(),
        eprefix: resolve_fallback_eprefix(&load_opts.env_overrides, &empty_map),
        ..PortageConfig::default()
    });
    let eprefix = resolve_fallback_eprefix(&load_opts.env_overrides, &pre_cfg.make_conf);
    let proxy_envs =
        collect_make_conf_proxy_envs(&pre_cfg.make_conf, |k| std::env::var_os(k).is_some());

    let procs = Arc::new(ActiveProcessRegistry::new());
    let ctx = SyncCtx {
        config_root: opts.config_root.clone(),
        root: pre_cfg.root.clone(),
        eprefix: eprefix.clone(),
        proxy_envs,
        procs: Arc::clone(&procs),
        path_override,
        command_timeout: None,
    };

    let mut dry_run = opts.dry_run;
    if !dry_run
        && !selected.is_empty()
        && !is_effective_root()
        && let Some(unwritable) = first_unwritable_repo_path(&selected)
    {
        let mut ask = false;
        let ok = preflight_writable_with_flag(
            &unwritable,
            "--dry-run",
            &mut dry_run,
            &mut ask,
            !emit_json,
            false,
            opts.color,
        )?;
        if !ok {
            return Ok(SyncRunOutcome::Aborted);
        }
    }

    if dry_run {
        let emaint_available = ctx.find_binary("emaint").is_some();
        let report = build_dry_run_report(
            &selected,
            warnings,
            t0.elapsed().as_millis() as u64,
            emaint_available,
        );
        return Ok(SyncRunOutcome::Completed {
            report,
            global_postsync_failures: Vec::new(),
            verbose_notes: SyncVerboseNotes::default(),
        });
    }

    if selected.is_empty() {
        warnings.push("no repositories configured with auto-sync and sync-type".to_owned());
        return Ok(SyncRunOutcome::Completed {
            report: SyncReport {
                schema_version: SCHEMA_VERSION,
                dry_run: false,
                repos: Vec::new(),
                elapsed_ms: t0.elapsed().as_millis() as u64,
                warnings,
                diff: None,
            },
            global_postsync_failures: Vec::new(),
            verbose_notes: SyncVerboseNotes::default(),
        });
    }

    let emerge_log = Arc::new(SyncEmergeLogger::from_config(&pre_cfg));
    let want_diff = emit_json || opts.verbosity != Verbosity::Quiet;
    let pre_snapshot = want_diff
        .then(|| capture_pre_sync_baseline(&load_opts, &eprefix, &configured))
        .flatten();

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("tokio runtime: {e}"))?;

    let dash = SyncDashboard::new(selected.len(), emit_json, opts.verbosity, opts.color);
    let ticker = dash.start_ticker();
    let jobs = opts.jobs.max(1);

    let run_res = runtime.block_on(run_parallel_with_signals(
        selected,
        ctx,
        dash.clone(),
        emerge_log,
        jobs,
    ));

    drop(ticker);
    dash.close();

    match run_res {
        ParallelOutcome::Done(repos, per_repo_notes, global_postsync) => {
            let global_postsync_failures = global_postsync.failures;
            warnings.extend(global_postsync_failures.iter().cloned());
            let any_updated = repos.iter().any(|r| r.status == RepoSyncStatus::Updated);
            let any_warmed = per_repo_notes
                .iter()
                .flatten()
                .any(|note| note == WARMED_SNAPSHOT_NOTE);
            let diff = if want_diff && any_updated {
                pre_snapshot
                    .as_ref()
                    .and_then(|before| compute_post_sync_diff(before, &load_opts))
            } else {
                None
            };
            let baseline_created = want_diff && any_updated && pre_snapshot.is_none() && any_warmed;
            Ok(SyncRunOutcome::Completed {
                report: SyncReport {
                    schema_version: SCHEMA_VERSION,
                    dry_run: false,
                    repos,
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                    warnings,
                    diff,
                },
                global_postsync_failures,
                verbose_notes: SyncVerboseNotes {
                    per_repo: per_repo_notes,
                    global: global_postsync.notes,
                    baseline_created,
                },
            })
        }
        ParallelOutcome::Signal { signal_name, code } => {
            Ok(SyncRunOutcome::Interrupted { signal_name, code })
        }
    }
}

enum ParallelOutcome {
    Done(Vec<RepoSyncResult>, Vec<Vec<String>>, PostSyncOutcome),
    Signal { signal_name: &'static str, code: u8 },
}

async fn run_parallel_with_signals(
    selected: Vec<RepoConfig>,
    ctx: SyncCtx,
    dash: SyncDashboard,
    emerge_log: Arc<SyncEmergeLogger>,
    jobs: usize,
) -> ParallelOutcome {
    let sigs = register_term_signals();

    let sem = Arc::new(Semaphore::new(jobs));
    let postsync_lock = Arc::new(AsyncMutex::new(()));
    let mut handles = Vec::with_capacity(selected.len());

    for (index, repo) in selected.into_iter().enumerate() {
        let sem = Arc::clone(&sem);
        let postsync_lock = Arc::clone(&postsync_lock);
        let emerge_log = Arc::clone(&emerge_log);
        let hooks_only = repo.sync_hooks_only_on_change;
        let ctx = ctx.clone();
        let dash = dash.clone();
        handles.push(tokio::spawn(async move {
            let _permit = sem.acquire_owned().await;
            if ctx.procs.is_cancelled() {
                return (
                    index,
                    RepoSyncResult {
                        repo: repo.name,
                        location: repo.location,
                        sync_type: repo.sync_type,
                        sync_uri: repo.sync_uri,
                        status: RepoSyncStatus::Skipped,
                        elapsed_ms: 0,
                        message: Some("cancelled".to_owned()),
                        warnings: Vec::new(),
                    },
                    Vec::new(),
                    false,
                    hooks_only,
                );
            }
            let (res, notes, ran_via_emaint) = sync_one_repo(
                index,
                &repo,
                &ctx,
                &dash,
                &postsync_lock,
                &emerge_log,
                hooks_only,
            )
            .await;
            (index, res, notes, ran_via_emaint, hooks_only)
        }));
    }

    let procs = Arc::clone(&ctx.procs);
    let wait_all = async move {
        let mut indexed = Vec::with_capacity(handles.len());
        for handle in handles {
            if let Ok(item) = handle.await {
                indexed.push(item);
            }
        }
        indexed.sort_by_key(|(idx, _, _, _, _)| *idx);
        let mut results = Vec::with_capacity(indexed.len());
        let mut per_repo_notes = Vec::with_capacity(indexed.len());
        let mut any_native_hooks_enabled = false;
        let mut any_emaint_ran_global = false;
        for (_, res, notes, ran_via_emaint, hooks_only) in indexed {
            let hooks_enabled = res.status == RepoSyncStatus::Updated
                || (res.status == RepoSyncStatus::UpToDate && !hooks_only);
            if hooks_enabled {
                if ran_via_emaint {
                    any_emaint_ran_global = true;
                } else {
                    any_native_hooks_enabled = true;
                }
            }
            results.push(res);
            per_repo_notes.push(notes);
        }

        // `emaint sync -r <repo>` already runs `/etc/portage/postsync.d/*`
        // internally whenever hooks are enabled for that repo; run global
        // `postsync.d/*` once here only when at least one native repo triggered
        // hooks AND no `emaint` invocation already executed global `postsync.d`.
        let global_postsync =
            if any_native_hooks_enabled && !any_emaint_ran_global && !ctx.procs.is_cancelled() {
                let out = run_global_postsync_hooks(&ctx, |script| {
                    dash.on_global_hook_started(&format!("postsync.d/{script}"));
                })
                .await;
                dash.on_global_hook_finished();
                out
            } else {
                PostSyncOutcome::default()
            };

        (results, per_repo_notes, global_postsync)
    };

    let mut wait_all = std::pin::pin!(wait_all);
    match race_term_signal(wait_all.as_mut(), sigs).await {
        Ok((results, per_repo_notes, global_postsync)) => {
            if let Some(code) = procs.signal_exit_code() {
                let signal_name = if code == EXIT_SIGINT {
                    "SIGINT"
                } else {
                    "SIGTERM"
                };
                ParallelOutcome::Signal { signal_name, code }
            } else {
                ParallelOutcome::Done(results, per_repo_notes, global_postsync)
            }
        }
        Err(signal_name) => {
            let code = term_signal_exit_code(signal_name);
            procs.terminate_all_gracefully(code).await;
            // Reap tasks briefly after child process groups have been killed.
            let _ = tokio::time::timeout(Duration::from_millis(500), wait_all).await;
            ParallelOutcome::Signal { signal_name, code }
        }
    }
}

fn uses_emaint_backend(repo: &RepoConfig, ctx: &SyncCtx) -> bool {
    match repo
        .sync_type
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "git" => false,
        "rsync" => {
            let emaint_available = ctx.find_binary("emaint").is_some();
            select_rsync_strategy(repo, emaint_available) == RsyncStrategy::Emaint
        }
        _ => true,
    }
}

async fn acquire_repo_lock(
    location: &Path,
    ctx: &SyncCtx,
    stage: &StageReporter,
) -> Result<Option<LockGuard>, String> {
    if let Some(parent) = location.parent()
        && !parent.as_os_str().is_empty()
        && let Err(e) = fs::create_dir_all(parent)
    {
        return Err(format!(
            "cannot create repository parent directory {}: {e}",
            parent.display()
        ));
    }
    let mut waited = false;
    loop {
        if ctx.procs.is_cancelled() {
            return Ok(None);
        }
        match LockGuard::try_acquire(location) {
            Ok(Some(guard)) => return Ok(Some(guard)),
            Ok(None) => {
                if !waited {
                    stage.set("waiting for lock");
                    waited = true;
                }
                tokio::time::sleep(REPO_LOCK_POLL).await;
            }
            Err(e) => {
                return Err(format!(
                    "cannot acquire repository lock for {}: {e}",
                    location.display()
                ));
            }
        }
    }
}

async fn sync_one_repo(
    index: usize,
    repo: &RepoConfig,
    ctx: &SyncCtx,
    dash: &SyncDashboard,
    postsync_lock: &AsyncMutex<()>,
    emerge_log: &Arc<SyncEmergeLogger>,
    hooks_only_on_change: bool,
) -> (RepoSyncResult, Vec<String>, bool) {
    let started = Instant::now();
    let started_ts = now_unix_secs();
    let sync_type_label = repo.sync_type.as_deref().unwrap_or("unknown");
    dash.on_started(index, &repo.name, sync_type_label, "starting");

    let stage = StageReporter {
        index,
        dash: dash.clone(),
    };

    // Hold Portage's `.repo.portage_lockfile` OFD lock across native backend
    // syncs (never across `emaint sync`, which acquires the same lock itself).
    let repo_lock = if !uses_emaint_backend(repo, ctx) {
        match acquire_repo_lock(&repo.location, ctx, &stage).await {
            Ok(Some(guard)) => Some(guard),
            Ok(None) => {
                dash.on_finished(index, RepoSyncStatus::Skipped);
                return (
                    RepoSyncResult {
                        repo: repo.name.clone(),
                        location: repo.location.clone(),
                        sync_type: repo.sync_type.clone(),
                        sync_uri: repo.sync_uri.clone(),
                        status: RepoSyncStatus::Skipped,
                        elapsed_ms: started.elapsed().as_millis() as u64,
                        message: Some("cancelled".to_owned()),
                        warnings: Vec::new(),
                    },
                    Vec::new(),
                    false,
                );
            }
            Err(err) => {
                dash.on_finished(index, RepoSyncStatus::Failed);
                return (
                    RepoSyncResult {
                        repo: repo.name.clone(),
                        location: repo.location.clone(),
                        sync_type: repo.sync_type.clone(),
                        sync_uri: repo.sync_uri.clone(),
                        status: RepoSyncStatus::Failed,
                        elapsed_ms: started.elapsed().as_millis() as u64,
                        message: Some(err),
                        warnings: Vec::new(),
                    },
                    Vec::new(),
                    false,
                );
            }
        }
    } else {
        None
    };

    let backend = match sync_type_label.to_ascii_lowercase().as_str() {
        "git" => sync_git(repo, ctx, &stage).await,
        "rsync" => sync_rsync(repo, ctx, &stage).await,
        _ => sync_emaint(repo, ctx, &stage).await,
    };

    let mut status = backend.status;
    let mut message = backend.message;
    let mut warnings = backend.warnings;
    let mut notes = backend.notes;
    let ran_via_emaint = backend.ran_via_emaint;

    // Release the Portage repository lock cleanly once backend sync finishes
    // (before running `repo.postsync.d/*` hooks so hooks cannot deadlock on
    // Portage locks).
    drop(repo_lock);

    let should_run_postsync = !ran_via_emaint
        && !ctx.procs.is_cancelled()
        && (status == RepoSyncStatus::Updated
            || (status == RepoSyncStatus::UpToDate && !hooks_only_on_change));

    if should_run_postsync {
        let _hook_guard = postsync_lock.lock().await;
        if !ctx.procs.is_cancelled() {
            stage.set("postsync");
            let hook_out = run_postsync_hooks(repo, ctx).await;
            notes.extend(hook_out.notes);
            if !hook_out.failures.is_empty() {
                let summary = hook_out.failures.join("; ");
                warnings.extend(hook_out.failures);
                status = RepoSyncStatus::Failed;
                message = Some(match message {
                    Some(prev) => format!("{prev}; {summary}"),
                    None => summary,
                });
            }
        }
    }

    // Warm the repository md5-cache snapshot AFTER `repo.postsync.d/*` hooks
    // complete so cache-generating hooks (such as `egencache --update`) are
    // reflected in the freshly warmed snapshot rather than immediately staling it.
    if status == RepoSyncStatus::Updated
        && !ctx.procs.is_cancelled()
        && repo.location.join("metadata/md5-cache").is_dir()
    {
        stage.set("indexing cache");
        let config_root = ctx.config_root.clone();
        let repo_for_warm = repo.clone();
        if let Ok(Ok(true)) =
            tokio::task::spawn_blocking(move || warm_repo_snapshot(&config_root, &repo_for_warm))
                .await
        {
            notes.push(WARMED_SNAPSHOT_NOTE.to_owned());
        }
    }

    if !ran_via_emaint
        && matches!(status, RepoSyncStatus::Updated | RepoSyncStatus::UpToDate)
        && !ctx.procs.is_cancelled()
    {
        let logger = Arc::clone(emerge_log);
        let repo_name = repo.name.clone();
        let _ = tokio::task::spawn_blocking(move || {
            logger.log_sync_completed(&repo_name, started_ts);
        })
        .await;
    }

    dash.on_finished(index, status);
    (
        RepoSyncResult {
            repo: repo.name.clone(),
            location: repo.location.clone(),
            sync_type: repo.sync_type.clone(),
            sync_uri: repo.sync_uri.clone(),
            status,
            elapsed_ms: started.elapsed().as_millis() as u64,
            message,
            warnings,
        },
        notes,
        ran_via_emaint,
    )
}
