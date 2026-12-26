//! Repository selection, dry-run planning, bounded parallel Tokio sync
//! orchestration (`Semaphore(jobs)`), deterministic selection-ordered results,
//! and `SIGINT`/`SIGTERM` child process-group shutdown.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::io::{self, Write};
use std::sync::Arc;
use std::time::Instant;

use mortis_plan::{RepoSyncResult, RepoSyncStatus, SCHEMA_VERSION, SyncReport};
use mortis_store::config::{LoadOptions, RepoConfig, load_sync_repos};
use mortis_store::fuzzy::suggest;
use tokio::sync::Semaphore;

use super::SyncOptions;
use super::dash::{SyncDashboard, write_sync_human, write_sync_json};
use super::git::sync_git;
use super::postsync::run_postsync_hooks;
use super::proc::{ActiveProcessRegistry, SyncCtx};
use super::rsync::{RsyncStrategy, select_rsync_strategy, sync_emaint, sync_rsync};
use crate::args::Verbosity;
use crate::output::Style;

/// Exit code for `SIGINT` interruption (`128 + 2`).
const EXIT_SIGINT: u8 = 130;
/// Exit code for `SIGTERM` interruption (`128 + 15`).
const EXIT_SIGTERM: u8 = 143;

/// Internal backend result prior to `repo.postsync.d` execution.
#[derive(Debug)]
pub(crate) struct BackendOutcome {
    /// Sync status reported by the backend.
    pub(crate) status: RepoSyncStatus,
    /// Optional concise summary or error detail.
    pub(crate) message: Option<String>,
    /// Non-fatal warnings from the backend.
    pub(crate) warnings: Vec<String>,
    /// True when delegated to `emaint sync` (which already executes
    /// `/etc/portage/repo.postsync.d/*` internally).
    pub(crate) ran_via_emaint: bool,
}

impl BackendOutcome {
    /// Constructs a native backend outcome (eligible for `repo.postsync.d`).
    pub(crate) fn native(status: RepoSyncStatus, message: Option<String>) -> Self {
        Self {
            status,
            message,
            warnings: Vec::new(),
            ran_via_emaint: false,
        }
    }

    /// Constructs an `emaint`-delegated outcome (skips duplicate `repo.postsync.d`).
    pub(crate) fn emaint(status: RepoSyncStatus, message: Option<String>) -> Self {
        Self {
            status,
            message,
            warnings: Vec::new(),
            ran_via_emaint: true,
        }
    }

    /// Constructs a failed outcome with an actionable error message.
    pub(crate) fn failed(message: String) -> Self {
        Self {
            status: RepoSyncStatus::Failed,
            message: Some(message),
            warnings: Vec::new(),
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
    }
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
        SyncRunOutcome::Completed(report) => {
            if emit_json {
                write_sync_json(&mut io::stdout().lock(), &report)?;
            } else {
                write_sync_human(
                    &mut io::stderr().lock(),
                    &report,
                    opts.verbosity,
                    Style::for_stderr(opts.color),
                )?;
            }
            Ok(if report.is_success() { 0 } else { 1 })
        }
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
pub(crate) enum SyncRunOutcome {
    /// Completed normally (with zero or more failed repos).
    Completed(SyncReport),
    /// Interrupted by `SIGINT` (`130`) or `SIGTERM` (`143`).
    Interrupted {
        /// Human-readable signal name (`"SIGINT"` / `"SIGTERM"`).
        signal_name: &'static str,
        /// Process exit code (`130` or `143`).
        code: u8,
    },
}

/// Core sync execution returning a structured [`SyncRunOutcome`].
pub(crate) fn execute_sync(
    opts: &SyncOptions,
    emit_json: bool,
    path_override: Option<OsString>,
) -> Result<SyncRunOutcome, String> {
    let t0 = Instant::now();
    let load_opts = LoadOptions {
        config_root: opts.config_root.clone(),
        root: opts.root.clone(),
        repo_overrides: opts.repo_overrides.clone(),
        env_overrides: BTreeMap::new(),
    };
    let (_, configured, mut warnings) = load_sync_repos(&load_opts).map_err(|e| e.to_string())?;
    let selected = select_repos(&configured, &opts.repos)?;

    let procs = Arc::new(ActiveProcessRegistry::new());
    let ctx = SyncCtx {
        config_root: opts.config_root.clone(),
        root: opts.root.clone(),
        procs: Arc::clone(&procs),
        path_override,
    };

    if opts.dry_run {
        let emaint_available = ctx.find_binary("emaint").is_some();
        let report = build_dry_run_report(
            &selected,
            warnings,
            t0.elapsed().as_millis() as u64,
            emaint_available,
        );
        return Ok(SyncRunOutcome::Completed(report));
    }

    if selected.is_empty() {
        warnings.push("no repositories configured with auto-sync and sync-type".to_owned());
        return Ok(SyncRunOutcome::Completed(SyncReport {
            schema_version: SCHEMA_VERSION,
            dry_run: false,
            repos: Vec::new(),
            elapsed_ms: t0.elapsed().as_millis() as u64,
            warnings,
        }));
    }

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
        jobs,
        opts.verbosity,
    ));

    drop(ticker);
    dash.close();

    match run_res {
        ParallelOutcome::Done(repos) => Ok(SyncRunOutcome::Completed(SyncReport {
            schema_version: SCHEMA_VERSION,
            dry_run: false,
            repos,
            elapsed_ms: t0.elapsed().as_millis() as u64,
            warnings,
        })),
        ParallelOutcome::Signal { signal_name, code } => {
            Ok(SyncRunOutcome::Interrupted { signal_name, code })
        }
    }
}

enum ParallelOutcome {
    Done(Vec<RepoSyncResult>),
    Signal { signal_name: &'static str, code: u8 },
}

async fn run_parallel_with_signals(
    selected: Vec<RepoConfig>,
    ctx: SyncCtx,
    dash: SyncDashboard,
    jobs: usize,
    verbosity: Verbosity,
) -> ParallelOutcome {
    use tokio::signal::unix::{SignalKind, signal};

    let mut sigint = signal(SignalKind::interrupt()).ok();
    let mut sigterm = signal(SignalKind::terminate()).ok();

    let sem = Arc::new(Semaphore::new(jobs));
    let mut handles = Vec::with_capacity(selected.len());

    for (index, repo) in selected.into_iter().enumerate() {
        let sem = Arc::clone(&sem);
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
                );
            }
            let res = sync_one_repo(index, &repo, &ctx, &dash, verbosity).await;
            (index, res)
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
        indexed.sort_by_key(|(idx, _)| *idx);
        indexed.into_iter().map(|(_, res)| res).collect::<Vec<_>>()
    };

    let mut wait_all = std::pin::pin!(wait_all);
    let raced = std::future::poll_fn(|cx| {
        if let std::task::Poll::Ready(results) = wait_all.as_mut().poll(cx) {
            return std::task::Poll::Ready(Ok(results));
        }
        if let Some(s) = sigint.as_mut()
            && s.poll_recv(cx).is_ready()
        {
            return std::task::Poll::Ready(Err(("SIGINT", EXIT_SIGINT)));
        }
        if let Some(s) = sigterm.as_mut()
            && s.poll_recv(cx).is_ready()
        {
            return std::task::Poll::Ready(Err(("SIGTERM", EXIT_SIGTERM)));
        }
        std::task::Poll::Pending
    })
    .await;

    match raced {
        Ok(results) => {
            if let Some(code) = procs.signal_exit_code() {
                let signal_name = if code == EXIT_SIGINT {
                    "SIGINT"
                } else {
                    "SIGTERM"
                };
                ParallelOutcome::Signal { signal_name, code }
            } else {
                ParallelOutcome::Done(results)
            }
        }
        Err((signal_name, code)) => {
            procs.terminate_all_gracefully(code).await;
            // Reap tasks briefly after child process groups have been killed.
            let _ = tokio::time::timeout(std::time::Duration::from_millis(500), wait_all).await;
            ParallelOutcome::Signal { signal_name, code }
        }
    }
}

async fn sync_one_repo(
    index: usize,
    repo: &RepoConfig,
    ctx: &SyncCtx,
    dash: &SyncDashboard,
    verbosity: Verbosity,
) -> RepoSyncResult {
    let started = Instant::now();
    let sync_type_label = repo.sync_type.as_deref().unwrap_or("unknown");
    dash.on_started(index, &repo.name, sync_type_label, "starting");

    let stage = StageReporter {
        index,
        dash: dash.clone(),
    };

    let backend = match sync_type_label.to_ascii_lowercase().as_str() {
        "git" => sync_git(repo, ctx, &stage).await,
        "rsync" => sync_rsync(repo, ctx, &stage).await,
        _ => sync_emaint(repo, ctx, &stage).await,
    };

    let mut status = backend.status;
    let mut message = backend.message;
    let mut warnings = backend.warnings;

    let should_run_postsync = matches!(status, RepoSyncStatus::Updated | RepoSyncStatus::UpToDate)
        && !backend.ran_via_emaint
        && !ctx.procs.is_cancelled();

    if should_run_postsync {
        stage.set("postsync");
        let hook_out = run_postsync_hooks(repo, ctx).await;
        if verbosity == Verbosity::Verbose {
            warnings.extend(hook_out.notes);
        }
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

    dash.on_finished(index, status);
    RepoSyncResult {
        repo: repo.name.clone(),
        location: repo.location.clone(),
        sync_type: repo.sync_type.clone(),
        sync_uri: repo.sync_uri.clone(),
        status,
        elapsed_ms: started.elapsed().as_millis() as u64,
        message,
        warnings,
    }
}
