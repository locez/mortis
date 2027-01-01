//! `mortis --resume [--skipfirst]` / `mortis weave --resume` /
//! `mortis upgrade --resume` resumable execution engine and live `mtimedb`
//! tracker backed by `mortis_exec::mtimedb`.

#[path = "resume_opts.rs"]
mod opts;

use std::collections::{BTreeMap, HashSet};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use mortis_exec::ExecEventSink;
use mortis_exec::mtimedb::{MtimeDb, ResumeEntry, ResumeList, ResumePkgType};
use mortis_plan::{
    ActionKind, DepEdgeKind, ExecItemOutcome, ExecReport, ResolvePlan, ResolveRequest,
    ResolveStats, ResolveStatus, SCHEMA_VERSION,
};
use mortis_solver::{Engine as SolverEngine, SolverConfig, SolverData};
use serde_json::{Value, json};

use crate::args::{Output, Verbosity, WeaveArgs};
use crate::cmd_weave::{
    ResumedContext, WeaveResumeContext, execute_resolved_weave, finish_autounmask_only_resolved,
    resolve_weave_plan, sync_autounmask_request,
};
use crate::completions::{split_atom_op, split_pf};
use crate::hook_exec::AutounmaskOutcome;
use crate::output::{ColorChoice, Style};
use crate::spinner::Spinner;
use crate::startup::{
    ColdStartOutcome, canonicalize_hook_targets, cold_start_writable, empty_exec_report,
};
use crate::{output, prompt, resolve_out, weave_out, wiring};

/// Runs blocking `mtimedb` lock/fsync I/O via `tokio::task::block_in_place`
/// when invoked on a multi-threaded Tokio worker, falling back to direct
/// execution on sync or `current_thread` contexts.
fn run_blocking_mtimedb<F, R>(f: F) -> R
where
    F: FnOnce() -> R,
{
    match tokio::runtime::Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(f)
        }
        _ => f(),
    }
}

/// Live per-merge `mtimedb` tracker shared between pre-exec save, the
/// [`weave_out::MergeObserverSink`] callback, and post-exec finalization.
pub(crate) struct ResumeTracker {
    eroot: PathBuf,
    db: Arc<Mutex<MtimeDb>>,
    failed_cpvs: Arc<Mutex<Vec<String>>>,
    merged_cpvs: Arc<Mutex<Vec<String>>>,
    disk_dirty: Arc<AtomicBool>,
}

impl ResumeTracker {
    #[cfg(test)]
    fn from_db(eroot: PathBuf, db: MtimeDb) -> Self {
        Self {
            eroot,
            db: Arc::new(Mutex::new(db)),
            failed_cpvs: Arc::new(Mutex::new(Vec::new())),
            merged_cpvs: Arc::new(Mutex::new(Vec::new())),
            disk_dirty: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Initializes live `mtimedb` tracking for a fresh `weave` / `upgrade`
    /// wave, rotating any prior non-empty `resume` into `resume_backup`.
    ///
    /// Returns `None` when `plan` contains zero `Ebuild`/`Binpkg` merge
    /// actions (never reading or mutating `mtimedb` on empty/uninstall-only
    /// waves).
    pub(crate) fn begin_fresh(
        eroot: &Path,
        data: &SolverData,
        plan: &ResolvePlan,
        args: &WeaveArgs,
    ) -> Option<Self> {
        let mergelist = build_mergelist(eroot, plan);
        if mergelist.is_empty() {
            return None;
        }
        let favorites = canonicalize_hook_targets(data, &args.request.targets);
        let myopts = opts::myopts_from_weave_args(&args.request, &args.exec, &args.explicit);
        let binpkgs = build_binpkgs_metadata(eroot, data, plan);
        let list = ResumeList {
            mergelist,
            favorites,
            myopts,
            binpkgs,
        };
        let db = match MtimeDb::update_locked(eroot, |disk| {
            disk.begin_resume(list);
            disk.clone()
        }) {
            Ok(updated) => updated,
            Err(err) => {
                warn_mtimedb(&format!("failed to save mtimedb: {err}"), args.color);
                return None;
            }
        };
        Some(Self {
            eroot: eroot.to_path_buf(),
            db: Arc::new(Mutex::new(db)),
            failed_cpvs: Arc::new(Mutex::new(Vec::new())),
            merged_cpvs: Arc::new(Mutex::new(Vec::new())),
            disk_dirty: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Initializes live `mtimedb` tracking for a `--resume` wave, replacing
    /// `db.resume` in place (clearing stale `resume_installed`/`resume_extra`)
    /// without rotating/clobbering `db.resume_backup`.
    pub(crate) fn begin_resumed(
        eroot: &Path,
        mut db: MtimeDb,
        plan: &ResolvePlan,
        favorites: Vec<String>,
        original_myopts: BTreeMap<String, Value>,
        preserved_binpkgs: Option<Vec<Value>>,
        args: &WeaveArgs,
    ) -> Option<Self> {
        let mergelist = build_mergelist(eroot, plan);
        if mergelist.is_empty() {
            return None;
        }
        let remaining_cpvs: HashSet<&str> = mergelist.iter().map(|e| e.cpv.as_str()).collect();
        let binpkgs = filter_preserved_binpkgs(preserved_binpkgs, &remaining_cpvs);
        let myopts = merge_resumed_myopts(original_myopts, args);
        let list = ResumeList {
            mergelist,
            favorites,
            myopts,
            binpkgs,
        };
        db.replace_resume(list.clone());
        let mut initial_dirty = false;
        match MtimeDb::update_locked(eroot, |disk| {
            disk.promote_backup_if_needed();
            disk.replace_resume(list);
            disk.clone()
        }) {
            Ok(updated) => db = updated,
            Err(err) => {
                initial_dirty = true;
                warn_mtimedb(&format!("failed to save mtimedb: {err}"), args.color);
            }
        }
        Some(Self {
            eroot: eroot.to_path_buf(),
            db: Arc::new(Mutex::new(db)),
            failed_cpvs: Arc::new(Mutex::new(Vec::new())),
            merged_cpvs: Arc::new(Mutex::new(Vec::new())),
            disk_dirty: Arc::new(AtomicBool::new(initial_dirty)),
        })
    }

    /// Wraps an optional UI/NDJSON [`ExecEventSink`] so every completed merge
    /// immediately persists `mtimedb.mark_merged(&cpv)` under Portage's OFD
    /// lock (mutating in-memory state ONLY on disk success so transient errors
    /// are retried by [`Self::finalize`]) and records failed CPVs for
    /// [`Self::finalize_on_err`].
    pub(crate) fn observer_sink(
        &self,
        inner: Option<Arc<dyn ExecEventSink>>,
        dashboard: Option<weave_out::LiveDashboard>,
        color: ColorChoice,
    ) -> Arc<dyn ExecEventSink> {
        let db = Arc::clone(&self.db);
        let failed_cpvs = Arc::clone(&self.failed_cpvs);
        let merged_cpvs = Arc::clone(&self.merged_cpvs);
        let disk_dirty = Arc::clone(&self.disk_dirty);
        let eroot = self.eroot.clone();
        Arc::new(weave_out::MergeObserverSink::new(
            inner,
            move |ev| match ev {
                weave_out::ObservedPkgEvent::Failed(cpv) => {
                    let mut failed = failed_cpvs.lock().unwrap_or_else(|e| e.into_inner());
                    if !failed.iter().any(|c| c == cpv) {
                        failed.push(cpv.to_owned());
                    }
                }
                weave_out::ObservedPkgEvent::Merged(cpv) => {
                    {
                        let mut merged = merged_cpvs.lock().unwrap_or_else(|e| e.into_inner());
                        if !merged.iter().any(|c| c == cpv) {
                            merged.push(cpv.to_owned());
                        }
                    }
                    let present_in_mem = {
                        let guard = db.lock().unwrap_or_else(|e| e.into_inner());
                        guard
                            .resume
                            .as_ref()
                            .is_some_and(|r| r.mergelist.iter().any(|e| e.cpv == cpv))
                    };
                    if !present_in_mem {
                        return;
                    }
                    let res = run_blocking_mtimedb(|| {
                        MtimeDb::update_locked(&eroot, |disk| {
                            if disk.mark_merged(cpv) {
                                prune_binpkg_cpv(disk, cpv);
                            }
                        })
                    });
                    match res {
                        Ok(()) => {
                            let mut guard = db.lock().unwrap_or_else(|e| e.into_inner());
                            if guard.mark_merged(cpv) {
                                prune_binpkg_cpv(&mut guard, cpv);
                            }
                        }
                        Err(err) => {
                            disk_dirty.store(true, Ordering::Release);
                            warn_mtimedb_with(
                                dashboard.as_ref(),
                                &format!("failed to update mtimedb: {err}"),
                                color,
                            );
                        }
                    }
                }
            },
        ))
    }

    /// Finalizes `mtimedb` after scheduler completion:
    /// - defensively marks any `Merged` items in `report` (retrying any
    ///   transiently failed `observer_sink` updates),
    /// - promotes any failed merge CPVs to index `0` of remaining `mergelist`
    ///   (so `--resume --skipfirst` skips the failing package even after
    ///   parallel builds),
    /// - clears `resume = None` (preserving `resume_backup`) on full success.
    pub(crate) fn finalize(&self, report: &ExecReport, color: ColorChoice) {
        let mut merged_cpvs = self
            .merged_cpvs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let mut failed_cpvs = Vec::new();
        for item in &report.items {
            if item.kind == ActionKind::Uninstall {
                continue;
            }
            match item.outcome {
                ExecItemOutcome::Merged if !merged_cpvs.iter().any(|c| c == &item.cpv) => {
                    merged_cpvs.push(item.cpv.clone());
                }
                ExecItemOutcome::Failed if !failed_cpvs.iter().any(|c| c == &item.cpv) => {
                    failed_cpvs.push(item.cpv.clone());
                }
                _ => {}
            }
        }
        let clear_on_success = failed_cpvs.is_empty() && report.is_success();
        self.persist_final_state(&merged_cpvs, &failed_cpvs, clear_on_success, color);
    }

    /// Best-effort `mtimedb` persistence when `Scheduler::run` returns `Err`
    /// (for example a `finalize_wave` error), flushing any unpersisted merged
    /// CPVs and promoting tracked failed CPVs to index `0` for `--skipfirst`.
    pub(crate) fn finalize_on_err(&self, color: ColorChoice) {
        let merged_cpvs = self
            .merged_cpvs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let failed_cpvs = self
            .failed_cpvs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        self.persist_final_state(&merged_cpvs, &failed_cpvs, false, color);
    }

    fn persist_final_state(
        &self,
        merged_cpvs: &[String],
        failed_cpvs: &[String],
        clear_on_success: bool,
        color: ColorChoice,
    ) {
        let mut guard = self.db.lock().unwrap_or_else(|e| e.into_inner());
        let mut candidate = guard.clone();
        let mut dirty = self.disk_dirty.load(Ordering::Acquire);
        for cpv in merged_cpvs {
            if candidate.mark_merged(cpv) {
                prune_binpkg_cpv(&mut candidate, cpv);
                dirty = true;
            }
        }
        if !failed_cpvs.is_empty() {
            dirty |= candidate.promote_failed_first(failed_cpvs);
        } else if clear_on_success && candidate.resume.is_some() {
            candidate.resume = None;
            dirty = true;
        }
        if dirty {
            let res = run_blocking_mtimedb(|| {
                MtimeDb::update_locked(&self.eroot, |disk| {
                    for cpv in merged_cpvs {
                        if disk.mark_merged(cpv) {
                            prune_binpkg_cpv(disk, cpv);
                        }
                    }
                    if !failed_cpvs.is_empty() {
                        disk.promote_failed_first(failed_cpvs);
                    } else if clear_on_success {
                        disk.resume = None;
                    }
                })
            });
            match res {
                Ok(()) => {
                    *guard = candidate;
                    self.disk_dirty.store(false, Ordering::Release);
                }
                Err(err) => {
                    self.disk_dirty.store(true, Ordering::Release);
                    warn_mtimedb(&format!("failed to save mtimedb: {err}"), color);
                }
            }
        }
    }
}

/// Resumes the last interrupted weave/upgrade from `/var/cache/edb/mtimedb`.
pub(crate) fn run_resume_weave(args: WeaveArgs, cfg: SolverConfig) -> Result<u8, String> {
    let (config, mut args, discovery, hook_ctx) = match cold_start_writable(&cfg, args, |_| {
        Ok(None)
    })? {
        ColdStartOutcome::Ready(ready) => (ready.config, ready.args, ready.discovery, ready.ctx),
        ColdStartOutcome::Stop(code) => return Ok(code),
    };

    let read_only = args.pretend || args.exec.dry_run;
    output::emit_backtrack_notice(args.backtrack, args.verbosity, args.color);
    let eroot = config.eroot();
    let (mut db, warn) = MtimeDb::load_lenient(&eroot).map_err(|e| e.to_string())?;
    if let Some(msg) = warn {
        warn_mtimedb(&msg, args.color);
    }

    // Check active `resume`; fall back to `resume_backup` in memory (never
    // writing to disk during `--pretend` / `--dry-run` or declined `--ask`).
    let Some(saved) = db.active_or_backup().cloned() else {
        return emit_empty_resume(&args, "Nothing to resume.");
    };

    // Restore saved myopts strictly where `!args.explicit.*` (ignoring
    // ephemeral UI flags); current CLI always takes precedence.
    opts::restore_myopts(&mut args, &saved.myopts);
    sync_autounmask_request(&mut args);

    let mut spin = Spinner::start(
        "Loading repositories...",
        args.output == Output::Human && args.verbosity != Verbosity::Quiet,
        args.color,
    );
    let binhost_overrides =
        wiring::refresh_binhosts_phase0(&config, &args.request, args.verbosity, args.color);
    let (mut data, load_ms) = wiring::load_solver_data_readonly(config, &binhost_overrides)?;
    let solver = SolverEngine::new(cfg);

    let expected_root = MtimeDb::normalize_root_str(&eroot);
    let (mut remaining, cross_root_skipped) =
        filter_mergelist_for_root(&saved.mergelist, &expected_root);
    if cross_root_skipped > 0 {
        let noun = if cross_root_skipped == 1 {
            "entry"
        } else {
            "entries"
        };
        warn_mtimedb(
            &format!(
                "ignoring {cross_root_skipped} saved resume {noun} targeting a different ROOT (expected '{expected_root}')"
            ),
            args.color,
        );
    }
    if remaining.is_empty() {
        spin.stop();
        return emit_empty_resume(&args, "Nothing to resume.");
    }

    let mut skipped_cpvs: Vec<String> = Vec::new();
    if args.skipfirst {
        spin.set_message("Analyzing dependencies for --skipfirst...");
        let outcome = apply_skipfirst(&solver, &mut data, &remaining, &saved.favorites, &args);
        spin.stop();
        emit_skipfirst_notice(&outcome, args.color);
        if outcome.remaining.is_empty() {
            let msg = format!(
                "Nothing left to resume after skipping {}.",
                outcome.first.cpv
            );
            if !read_only {
                if args.ask && args.output == Output::Human {
                    let question = format!("{msg} Clear saved resume list?");
                    if !prompt::confirm(&question, args.color)? {
                        eprintln!("Quitting.");
                        return Ok(0);
                    }
                }
                if let Err(err) = clear_active_resume_locked(&eroot) {
                    warn_mtimedb(&format!("failed to save mtimedb: {err}"), args.color);
                }
            }
            return emit_empty_resume(&args, &msg);
        }
        skipped_cpvs.push(outcome.first.cpv);
        skipped_cpvs.extend(outcome.cascade_skipped.into_iter().map(|e| e.cpv));
        remaining = outcome.remaining;
        spin = Spinner::start(
            "Resolving dependencies...",
            args.output == Output::Human && args.verbosity != Verbosity::Quiet,
            args.color,
        );
    } else {
        spin.set_message("Resolving dependencies...");
    }

    let resolve_req =
        build_resume_resolve_request(&data, &remaining, &saved.favorites, &args, &skipped_cpvs);
    let plan = match resolve_weave_plan(
        &solver,
        &mut data,
        &resolve_req,
        load_ms,
        &args,
        &discovery,
        &hook_ctx,
        read_only,
        spin,
    )? {
        AutounmaskOutcome::Resolved(plan) => *plan,
        AutounmaskOutcome::Stop { exit_code } => return Ok(exit_code),
    };

    if args.autounmask.only {
        return finish_autounmask_only_resolved(&plan, &args);
    }

    execute_resolved_weave(
        data,
        plan,
        args,
        discovery,
        hook_ctx,
        WeaveResumeContext::Resumed(Box::new(ResumedContext {
            db,
            favorites: saved.favorites,
            original_myopts: saved.myopts,
            preserved_binpkgs: saved.binpkgs,
        })),
    )
}

fn build_mergelist(eroot: &Path, plan: &ResolvePlan) -> Vec<ResumeEntry> {
    let root = MtimeDb::normalize_root_str(eroot);
    plan.actions
        .iter()
        .filter_map(|action| {
            let pkg_type = match action.kind {
                ActionKind::Ebuild => ResumePkgType::Ebuild,
                ActionKind::Binpkg => ResumePkgType::Binary,
                ActionKind::Uninstall => return None,
            };
            Some(ResumeEntry {
                pkg_type,
                root: root.clone(),
                cpv: action.cpv.clone(),
                action: "merge".to_owned(),
            })
        })
        .collect()
}

fn build_binpkgs_metadata(
    eroot: &Path,
    data: &SolverData,
    plan: &ResolvePlan,
) -> Option<Vec<Value>> {
    let root = MtimeDb::normalize_root_str(eroot);
    let entries: Vec<Value> = plan
        .actions
        .iter()
        .filter(|a| a.kind == ActionKind::Binpkg)
        .filter_map(|action| {
            let entry = data
                .binpkgs
                .packages
                .iter()
                .filter(|e| {
                    e.cpv.to_string() == action.cpv
                        && (action.build_id.is_none() || e.build_id == action.build_id)
                })
                .max_by_key(|e| {
                    (
                        u8::from(e.build_id == action.build_id),
                        u8::from(e.is_remote == action.is_remote_binpkg),
                        u8::from(e.binhost == action.binhost),
                        u8::from(e.slot.slot == action.slot && e.slot.subslot == action.subslot),
                        u8::from(action.repo.as_deref().is_some_and(|r| e.repo == r)),
                    )
                })?;
            Some(json!({
                "BUILD_ID": entry.build_id,
                "BUILD_TIME": (entry.build_time != 0).then_some(entry.build_time),
                "CPV": action.cpv,
                "EROOT": root,
                "MTIME": entry.mtime,
                "SIZE": entry.size,
            }))
        })
        .collect();
    (!entries.is_empty()).then_some(entries)
}

fn prune_binpkg_cpv(db: &mut MtimeDb, cpv: &str) {
    if let Some(resume) = db.resume.as_mut()
        && let Some(binpkgs) = resume.binpkgs.as_mut()
    {
        binpkgs.retain(|v| v.get("CPV").and_then(Value::as_str) != Some(cpv));
        if binpkgs.is_empty() {
            resume.binpkgs = None;
        }
    }
}

fn filter_preserved_binpkgs(
    preserved: Option<Vec<Value>>,
    remaining_cpvs: &HashSet<&str>,
) -> Option<Vec<Value>> {
    let filtered: Vec<Value> = preserved?
        .into_iter()
        .filter(|v| {
            v.get("CPV")
                .and_then(Value::as_str)
                .is_some_and(|cpv| remaining_cpvs.contains(cpv))
        })
        .collect();
    (!filtered.is_empty()).then_some(filtered)
}

fn filter_mergelist_for_root(
    mergelist: &[ResumeEntry],
    expected_root: &str,
) -> (Vec<ResumeEntry>, usize) {
    let mut kept = Vec::new();
    let mut cross_root_skipped = 0usize;
    for entry in mergelist {
        if entry.action != "merge" {
            continue;
        }
        if MtimeDb::normalize_root_str(Path::new(&entry.root)) == expected_root {
            kept.push(entry.clone());
        } else {
            cross_root_skipped += 1;
        }
    }
    (kept, cross_root_skipped)
}

fn merge_resumed_myopts(
    original: BTreeMap<String, Value>,
    args: &WeaveArgs,
) -> BTreeMap<String, Value> {
    let mut merged = opts::myopts_from_weave_args(&args.request, &args.exec, &args.explicit);
    for (k, v) in original {
        if !opts::is_managed_myopt_key(&k) {
            merged.entry(k).or_insert(v);
        } else if k == "--select" && opts::is_explicit_true_bool_opt(&v) {
            merged
                .entry("--oneshot".to_owned())
                .or_insert(Value::String("n".to_owned()));
        } else if opts::is_explicit_false_bool_opt(&k, &v) {
            merged.entry(k).or_insert(Value::String("n".to_owned()));
        }
    }
    merged
}

fn emit_empty_resume(args: &WeaveArgs, human_msg: &str) -> Result<u8, String> {
    match args.output {
        Output::Human => {
            let _ = writeln!(io::stdout().lock(), "{human_msg}");
            Ok(0)
        }
        Output::Json if args.pretend && !args.exec.dry_run => {
            let plan = ResolvePlan {
                schema_version: SCHEMA_VERSION,
                status: ResolveStatus::Resolved,
                actions: Vec::new(),
                nomerge_nodes: Vec::new(),
                blockers: Vec::new(),
                warnings: Vec::new(),
                conflict: None,
                stats: ResolveStats::default(),
                skipped_updates: Vec::new(),
                rebuild_causes: Vec::new(),
                use_expand: Vec::new(),
                use_expand_hidden: Vec::new(),
                autounmask_applied: false,
                applied_changes: Vec::new(),
            };
            resolve_out::render(&plan, true, args.verbosity, args.tree, args.color)?;
            Ok(0)
        }
        Output::Json | Output::Ndjson => {
            let report = empty_exec_report(args.exec.dry_run || args.pretend);
            weave_out::finish(
                args.output,
                &report,
                args.invoked_as,
                args.verbosity,
                args.color,
            )?;
            Ok(0)
        }
    }
}

/// Atomically clears the active `resume` entry (or `resume_backup` when
/// `resume` was already empty) under Portage's OFD advisory lock while
/// preserving unrelated `mtimedb` keys (`ldpath`, `updates`, etc.).
pub(crate) fn clear_active_resume_locked(eroot: &Path) -> Result<(), mortis_store::StoreError> {
    MtimeDb::update_locked(eroot, |disk| {
        if disk.resume.is_some() {
            disk.resume = None;
        } else {
            disk.resume_backup = None;
        }
    })
}

pub(crate) fn warn_mtimedb(msg: &str, color: ColorChoice) {
    warn_mtimedb_with(None, msg, color);
}

pub(crate) fn warn_mtimedb_with(
    dashboard: Option<&weave_out::LiveDashboard>,
    msg: &str,
    color: ColorChoice,
) {
    let warn = Style::for_stderr(color).paint("33;1", "warning:");
    let line = format!("mortis: {warn} {msg}");
    if let Some(dash) = dashboard {
        dash.print_line(&line);
    } else {
        eprintln!("{line}");
    }
}

/// Builds a solver [`ResolveRequest`] for `entries`, preserving each entry's
/// `Ebuild` vs `Binary` type faithfully and disabling `-u`/`-D`/`-N`/`-U`/`-e`/`-n`
/// so exact `=cpv` resume targets re-merge cleanly without pulling unrelated
/// updates.
fn build_resume_resolve_request(
    data: &SolverData,
    entries: &[ResumeEntry],
    favorites: &[String],
    args: &WeaveArgs,
    skipped_cpvs: &[String],
) -> ResolveRequest {
    let mut req = args.request.clone();
    req.upgrade.update = false;
    req.upgrade.deep = false;
    req.upgrade.deep_limit = None;
    req.upgrade.newuse = false;
    req.upgrade.changed_use = false;
    req.upgrade.changed_deps = false;
    req.upgrade.empty_tree = false;
    req.selection.noreplace = false;
    // Keep --newrepo ordering for unpinned CPVs, but always replay a
    // pending merge even if the same version is already installed.
    req.selection.selective = req.upgrade.newrepo.then_some(false);

    let mut targets = Vec::with_capacity(entries.len());
    let mut seen = HashSet::with_capacity(entries.len());
    let mut has_binary = false;
    let mut has_remote_binary = false;
    let mut has_ebuild = false;
    let mut ebuild_cpvs = Vec::new();

    for entry in entries {
        if entry.action != "merge" || !seen.insert(entry.cpv.clone()) {
            continue;
        }
        let repo_pin = pinned_repo_for_cpv(data, favorites, &entry.cpv, entry.pkg_type);
        let atom = match repo_pin {
            Some(repo) => format!("={}::{repo}", entry.cpv),
            None => format!("={}", entry.cpv),
        };
        targets.push(atom);
        match entry.pkg_type {
            ResumePkgType::Binary => {
                has_binary = true;
                if has_remote_binpkg(data, &entry.cpv) {
                    has_remote_binary = true;
                }
            }
            ResumePkgType::Ebuild => {
                has_ebuild = true;
                ebuild_cpvs.push(entry.cpv.clone());
            }
        }
    }
    req.targets = targets;

    // Enable binpkg selection when `Binary` entries exist (unless CLI
    // explicitly negated `--usepkg=n` / `--getbinpkg=n`).
    let cli_no_usepkg = args.explicit.usepkg && !args.request.binpkg.usepkg;
    let cli_no_getbinpkg = args.request.binpkg.no_getbinpkg
        || (args.explicit.getbinpkg && !args.request.binpkg.getbinpkg);
    if has_binary && !cli_no_usepkg {
        req.binpkg.usepkg = true;
        if has_remote_binary && !cli_no_getbinpkg {
            req.binpkg.getbinpkg = true;
        }
    }
    // Preserve `Ebuild` entries against binpkg substitution when `usepkg` or
    // `getbinpkg` is active (unless the user explicitly passed `-K`/`-G` on CLI).
    let cli_force_binpkg_only =
        (args.explicit.usepkgonly || args.explicit.getbinpkgonly) && args.request.binpkg.usepkgonly;
    if has_ebuild && !cli_force_binpkg_only {
        req.binpkg.usepkgonly = false;
        if req.binpkg.usepkg || req.binpkg.getbinpkg {
            for cpv in &ebuild_cpvs {
                let exact = format!("={cpv}");
                if !req.selection.usepkg_exclude.contains(&exact) {
                    req.selection.usepkg_exclude.push(exact.clone());
                }
                if !req.selection.getbinpkg_exclude.contains(&exact) {
                    req.selection.getbinpkg_exclude.push(exact.clone());
                }
                remove_exact_filter_token(&mut req.selection.usepkg_include, &exact);
                remove_exact_filter_token(&mut req.selection.getbinpkg_include, &exact);
            }
        }
    }

    for cpv in skipped_cpvs {
        let exact = format!("={cpv}");
        if !req.selection.exclude.contains(&exact) {
            req.selection.exclude.push(exact);
        }
    }

    req
}

fn remove_exact_filter_token(list: &mut Vec<String>, exact: &str) {
    let mut cleaned = Vec::with_capacity(list.len());
    for entry in list.drain(..) {
        let kept: Vec<&str> = entry
            .split_ascii_whitespace()
            .filter(|&tok| tok != exact)
            .collect();
        if !kept.is_empty() {
            cleaned.push(kept.join(" "));
        }
    }
    *list = cleaned;
}

fn has_remote_binpkg(data: &SolverData, cpv: &str) -> bool {
    data.binpkgs
        .packages
        .iter()
        .any(|p| p.is_remote && p.cpv.to_string() == cpv)
}

fn pinned_repo_for_cpv(
    data: &SolverData,
    favorites: &[String],
    cpv: &str,
    pkg_type: ResumePkgType,
) -> Option<String> {
    if pkg_type != ResumePkgType::Ebuild {
        return None;
    }
    let cpn = cpv_to_cpn(cpv)?;
    for fav in favorites {
        let Some((left, repo)) = fav.trim().split_once("::") else {
            continue;
        };
        if repo.is_empty() {
            continue;
        }
        let (_, rest) = split_atom_op(left);
        let head = rest.split([':', '[']).next().unwrap_or(rest);
        let fav_cpn = cpv_to_cpn(head).unwrap_or_else(|| head.to_owned());
        if fav_cpn == cpn
            && data
                .repos
                .packages
                .iter()
                .any(|p| p.repo == repo && p.cpv.to_string() == cpv)
        {
            return Some(repo.to_owned());
        }
    }
    None
}

struct SkipFirstOutcome {
    first: ResumeEntry,
    cascade_skipped: Vec<ResumeEntry>,
    remaining: Vec<ResumeEntry>,
}

fn emit_skipfirst_notice(outcome: &SkipFirstOutcome, color: ColorChoice) {
    let style = Style::for_stderr(color);
    let pfx = style.paint("33;1", ">>>");
    eprintln!(
        "{pfx} Skipping first package: {}",
        style.paint("33", &outcome.first.cpv)
    );
    if !outcome.cascade_skipped.is_empty() {
        let deps: Vec<&str> = outcome
            .cascade_skipped
            .iter()
            .map(|e| e.cpv.as_str())
            .collect();
        eprintln!(
            "{pfx} Also skipping dependent(s): {}",
            style.paint("33", &deps.join(", "))
        );
    }
}

/// Drops index `0` (`first`) from `entries` and transitively cascade-skips any
/// remaining entry whose active dependencies require a skipped package without
/// already being satisfied by an installed VDB package (not scheduled for
/// removal).
fn apply_skipfirst(
    solver: &SolverEngine,
    data: &mut SolverData,
    entries: &[ResumeEntry],
    favorites: &[String],
    args: &WeaveArgs,
) -> SkipFirstOutcome {
    let first = entries[0].clone();
    let tail = &entries[1..];
    if tail.is_empty() {
        return SkipFirstOutcome {
            first,
            cascade_skipped: Vec::new(),
            remaining: Vec::new(),
        };
    }

    // Primary: solve the full `entries` DAG via `mortis-solver` so every active
    // `RDEPEND`/`DEPEND`/`BDEPEND`/`IDEPEND`/`PDEPEND` edge carries exact PMS
    // USE, version/slot, `|| ( )`, and `satisfied_by_vdb` truth (including
    // excluding VDB packages being uninstalled).
    let probe_req = build_resume_resolve_request(data, entries, favorites, args, &[]);
    let full_plan = solver.resolve_with_hydration(data, &probe_req, 0);
    let cascade_set = if full_plan.is_resolved() {
        cascade_from_solved_plan(&full_plan, &first.cpv)
    } else {
        // Fallback when `first` is masked/missing/unresolvable: inspect each
        // remaining package's active deps directly via `UseEvaluator` + VDB.
        opts::cascade_from_metadata(data, &first, tail)
    };

    let mut cascade_skipped = Vec::new();
    let mut remaining = Vec::new();
    for entry in tail {
        if cascade_set.contains(&entry.cpv) {
            cascade_skipped.push(entry.clone());
        } else {
            remaining.push(entry.clone());
        }
    }
    SkipFirstOutcome {
        first,
        cascade_skipped,
        remaining,
    }
}

fn cascade_from_solved_plan(plan: &ResolvePlan, first_cpv: &str) -> HashSet<String> {
    let mut skipped_idxs = HashSet::new();
    for (idx, action) in plan.actions.iter().enumerate() {
        if action.kind != ActionKind::Uninstall && action.cpv == first_cpv {
            skipped_idxs.insert(idx);
        }
    }
    if skipped_idxs.is_empty() {
        return HashSet::new();
    }

    loop {
        let mut added = false;
        for (idx, action) in plan.actions.iter().enumerate() {
            if action.kind == ActionKind::Uninstall || skipped_idxs.contains(&idx) {
                continue;
            }
            let depends_on_skipped = action.deps.iter().any(|dep| {
                !matches!(
                    dep.kind,
                    DepEdgeKind::HardBlocker | DepEdgeKind::SoftBlocker
                ) && skipped_idxs.contains(&dep.target_index)
                    && !dep.satisfied_by_vdb
            });
            if depends_on_skipped {
                skipped_idxs.insert(idx);
                added = true;
            }
        }
        if !added {
            break;
        }
    }

    skipped_idxs
        .into_iter()
        .filter_map(|i| {
            let cpv = &plan.actions[i].cpv;
            (cpv != first_cpv).then(|| cpv.clone())
        })
        .collect()
}

fn cpv_to_cpn(cpv: &str) -> Option<String> {
    let (cat, pf) = cpv.split_once('/')?;
    let (pn, _) = split_pf(pf)?;
    Some(format!("{cat}/{pn}"))
}

#[cfg(test)]
#[path = "resume_tests.rs"]
mod tests;
