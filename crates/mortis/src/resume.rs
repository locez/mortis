//! `mortis --resume [--skipfirst]` / `mortis weave --resume` /
//! `mortis upgrade --resume` resumable execution engine and live `mtimedb`
//! tracker backed by `mortis_exec::mtimedb`.

#[path = "resume_opts.rs"]
mod opts;

use std::collections::{BTreeMap, HashSet};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Instant;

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
    ResumedContext, WeaveResumeContext, execute_resolved_weave, resolve_weave_plan,
};
use crate::completions::{split_atom_op, split_pf};
use crate::hook_exec::AutounmaskOutcome;
use crate::output::{ColorChoice, Style};
use crate::spinner::Spinner;
use crate::startup::{
    ColdStartOutcome, canonicalize_hook_targets, cold_start_writable, empty_exec_report,
};
use crate::{prompt, resolve_out, weave_out, wiring};

/// Live per-merge `mtimedb` tracker shared between pre-exec save, the
/// [`weave_out::MergeObserverSink`] callback, and post-exec finalization.
pub(crate) struct ResumeTracker {
    eroot: PathBuf,
    db: Arc<Mutex<MtimeDb>>,
}

impl ResumeTracker {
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
        let myopts = opts::myopts_from_weave_args(&args.request, &args.exec);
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
        })
    }

    /// Initializes live `mtimedb` tracking for a `--resume` wave, updating
    /// `db.resume` in place without rotating/clobbering `db.resume_backup`.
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
        db.resume = Some(list.clone());
        match MtimeDb::update_locked(eroot, |disk| {
            disk.promote_backup_if_needed();
            disk.resume = Some(list);
            disk.clone()
        }) {
            Ok(updated) => db = updated,
            Err(err) => warn_mtimedb(&format!("failed to save mtimedb: {err}"), args.color),
        }
        Some(Self {
            eroot: eroot.to_path_buf(),
            db: Arc::new(Mutex::new(db)),
        })
    }

    /// Wraps an optional UI/NDJSON [`ExecEventSink`] so every completed merge
    /// immediately calls `mtimedb.mark_merged(&cpv)` under Portage's OFD lock
    /// without clobbering concurrent `ldpath`/`updates` writes.
    pub(crate) fn observer_sink(
        &self,
        inner: Option<Arc<dyn ExecEventSink>>,
        color: ColorChoice,
    ) -> Arc<dyn ExecEventSink> {
        let db = Arc::clone(&self.db);
        let eroot = self.eroot.clone();
        Arc::new(weave_out::MergeObserverSink::new(inner, move |cpv| {
            let mut guard = db.lock().unwrap_or_else(|e| e.into_inner());
            if guard.mark_merged(cpv) {
                prune_binpkg_cpv(&mut guard, cpv);
                if let Err(err) = MtimeDb::update_locked(&eroot, |disk| {
                    if disk.mark_merged(cpv) {
                        prune_binpkg_cpv(disk, cpv);
                    }
                }) {
                    warn_mtimedb(&format!("failed to update mtimedb: {err}"), color);
                }
            }
        }))
    }

    /// Finalizes `mtimedb` after scheduler completion:
    /// - defensively marks any `Merged` items in `report`,
    /// - promotes any failed merge CPVs to index `0` of remaining `mergelist`
    ///   (so `--resume --skipfirst` skips the failing package even after
    ///   parallel builds),
    /// - clears `resume = None` (preserving `resume_backup`) on full success.
    pub(crate) fn finalize(&self, report: &ExecReport, color: ColorChoice) {
        let mut guard = self.db.lock().unwrap_or_else(|e| e.into_inner());
        let mut dirty = false;
        let mut merged_cpvs = Vec::new();
        let mut failed_cpvs = Vec::new();
        for item in &report.items {
            if item.kind == ActionKind::Uninstall {
                continue;
            }
            match item.outcome {
                ExecItemOutcome::Merged => {
                    merged_cpvs.push(item.cpv.clone());
                    if guard.mark_merged(&item.cpv) {
                        prune_binpkg_cpv(&mut guard, &item.cpv);
                        dirty = true;
                    }
                }
                ExecItemOutcome::Failed => failed_cpvs.push(item.cpv.clone()),
                _ => {}
            }
        }
        let clear_on_success = failed_cpvs.is_empty() && report.is_success();
        if !failed_cpvs.is_empty() {
            dirty |= guard.promote_failed_first(&failed_cpvs);
        } else if clear_on_success && guard.resume.is_some() {
            guard.resume = None;
            dirty = true;
        }
        if dirty
            && let Err(err) = MtimeDb::update_locked(&self.eroot, |disk| {
                for cpv in &merged_cpvs {
                    if disk.mark_merged(cpv) {
                        prune_binpkg_cpv(disk, cpv);
                    }
                }
                if !failed_cpvs.is_empty() {
                    disk.promote_failed_first(&failed_cpvs);
                } else if clear_on_success {
                    disk.resume = None;
                }
            })
        {
            warn_mtimedb(&format!("failed to save mtimedb: {err}"), color);
        }
    }
}

/// Resumes the last interrupted weave/upgrade from `/var/cache/edb/mtimedb`.
pub(crate) fn run_resume_weave(args: WeaveArgs, cfg: SolverConfig) -> Result<u8, String> {
    let t0 = Instant::now();
    let (config, mut args, discovery, hook_ctx) = match cold_start_writable(&cfg, args, |_| {
        Ok(None)
    })? {
        ColdStartOutcome::Ready(ready) => (ready.config, ready.args, ready.discovery, ready.ctx),
        ColdStartOutcome::Stop(code) => return Ok(code),
    };

    let read_only = args.pretend || args.exec.dry_run;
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
    args.request.autounmask_license = Some(args.autounmask.license);

    let mut spin = Spinner::start(
        "Loading repositories...",
        args.output == Output::Human && args.verbosity != Verbosity::Quiet,
        args.color,
    );
    let (mut data, load_ms) = wiring::load_solver_data(config, t0)?;
    let solver = SolverEngine::new(cfg);

    let mut remaining: Vec<ResumeEntry> = saved
        .mergelist
        .iter()
        .filter(|e| e.action == "merge")
        .cloned()
        .collect();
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
                "BUILD_TIME": entry.build_time,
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

fn merge_resumed_myopts(
    original: BTreeMap<String, Value>,
    args: &WeaveArgs,
) -> BTreeMap<String, Value> {
    let mut merged = opts::myopts_from_weave_args(&args.request, &args.exec);
    for (k, v) in original {
        if !opts::MANAGED_MYOPT_KEYS.contains(&k.as_str()) {
            merged.entry(k).or_insert(v);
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
    let warn = Style::for_stderr(color).paint("33;1", "warning:");
    eprintln!("mortis: {warn} {msg}");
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
    req.update = false;
    req.deep = false;
    req.newuse = false;
    req.changed_use = false;
    req.empty_tree = false;
    req.noreplace = false;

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
    let cli_no_usepkg = args.explicit.usepkg && !args.request.usepkg;
    let cli_no_getbinpkg = args.explicit.getbinpkg && !args.request.getbinpkg;
    if has_binary && !cli_no_usepkg {
        req.usepkg = true;
        if has_remote_binary && !cli_no_getbinpkg {
            req.getbinpkg = true;
        }
    }
    // Preserve `Ebuild` entries against binpkg substitution when `usepkg` or
    // `getbinpkg` is active (unless the user explicitly passed `-K`/`-G` on CLI).
    let cli_force_binpkg_only =
        (args.explicit.usepkgonly || args.explicit.getbinpkgonly) && args.request.usepkgonly;
    if has_ebuild && !cli_force_binpkg_only {
        req.usepkgonly = false;
        if req.usepkg || req.getbinpkg {
            for cpv in &ebuild_cpvs {
                let exact = format!("={cpv}");
                if !req.usepkg_exclude.contains(&exact) {
                    req.usepkg_exclude.push(exact.clone());
                }
                if !req.getbinpkg_exclude.contains(&exact) {
                    req.getbinpkg_exclude.push(exact.clone());
                }
                remove_exact_filter_token(&mut req.usepkg_include, &exact);
                remove_exact_filter_token(&mut req.getbinpkg_include, &exact);
            }
        }
    }

    for cpv in skipped_cpvs {
        let exact = format!("={cpv}");
        if !req.exclude.contains(&exact) {
            req.exclude.push(exact);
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
mod tests {
    use mortis_plan::{ChangeKind, ExecItemReport, ExecSummary, PlannedAction, PlannedDep};

    use super::*;

    fn mk_action(cpv: &str, kind: ActionKind, deps: Vec<PlannedDep>) -> PlannedAction {
        PlannedAction {
            kind,
            change: ChangeKind::New,
            cpv: cpv.to_owned(),
            old_cpv: None,
            old_repo: None,
            slot: "0".to_owned(),
            subslot: None,
            repo: Some("test".to_owned()),
            binhost: None,
            is_remote_binpkg: false,
            build_id: None,
            use_flags: Vec::new(),
            download_size: 0,
            keyword_tag: None,
            in_world: false,
            in_system: false,
            defined_phases: Vec::new(),
            ebuild_path: None,
            deps,
        }
    }

    #[test]
    fn solved_plan_cascade_skips_transitive_unmet_deps_but_keeps_vdb_satisfied() {
        let plan = ResolvePlan {
            schema_version: SCHEMA_VERSION,
            status: ResolveStatus::Resolved,
            actions: vec![
                mk_action("dev-libs/a-1.0", ActionKind::Ebuild, vec![]),
                mk_action(
                    "dev-libs/b-1.0",
                    ActionKind::Ebuild,
                    vec![PlannedDep {
                        target_index: 0,
                        kind: DepEdgeKind::Rdepend,
                        satisfied_by_vdb: false,
                    }],
                ),
                mk_action(
                    "app-misc/c-1.0",
                    ActionKind::Ebuild,
                    vec![PlannedDep {
                        target_index: 1,
                        kind: DepEdgeKind::Depend,
                        satisfied_by_vdb: false,
                    }],
                ),
                mk_action(
                    "app-misc/vdb-ok-1.0",
                    ActionKind::Ebuild,
                    vec![PlannedDep {
                        target_index: 0,
                        kind: DepEdgeKind::Rdepend,
                        satisfied_by_vdb: true,
                    }],
                ),
                mk_action("app-misc/indep-1.0", ActionKind::Binpkg, vec![]),
            ],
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

        let skipped = cascade_from_solved_plan(&plan, "dev-libs/a-1.0");
        assert!(skipped.contains("dev-libs/b-1.0"));
        assert!(skipped.contains("app-misc/c-1.0"));
        assert!(!skipped.contains("dev-libs/a-1.0"));
        assert!(!skipped.contains("app-misc/vdb-ok-1.0"));
        assert!(!skipped.contains("app-misc/indep-1.0"));
    }

    #[test]
    fn resume_tracker_observer_updates_live_and_finalizes_failed_first_and_clear() {
        let dir = std::env::temp_dir().join(format!("mortis-resume-unit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let norm = MtimeDb::normalize_root_str(&dir);

        let mut db = MtimeDb::default();
        db.begin_resume(ResumeList {
            mergelist: vec![
                ResumeEntry {
                    pkg_type: ResumePkgType::Ebuild,
                    root: norm.clone(),
                    cpv: "dev-libs/a-1.0".into(),
                    action: "merge".into(),
                },
                ResumeEntry {
                    pkg_type: ResumePkgType::Binary,
                    root: norm.clone(),
                    cpv: "dev-libs/b-1.0".into(),
                    action: "merge".into(),
                },
                ResumeEntry {
                    pkg_type: ResumePkgType::Ebuild,
                    root: norm,
                    cpv: "dev-libs/c-1.0".into(),
                    action: "merge".into(),
                },
            ],
            favorites: vec!["@world".into()],
            myopts: BTreeMap::new(),
            binpkgs: None,
        });
        db.save(&dir).unwrap();

        let tracker = ResumeTracker {
            eroot: dir.clone(),
            db: Arc::new(Mutex::new(db)),
        };
        let sink = tracker.observer_sink(None, ColorChoice::Never);
        let merged_a = ExecItemReport {
            kind: ActionKind::Ebuild,
            cpv: "dev-libs/a-1.0".into(),
            slot: "0".into(),
            outcome: ExecItemOutcome::Merged,
            barrier: false,
            log_path: None,
            elapsed_ms: 10,
            build_elapsed_ms: None,
            message: None,
        };
        sink.event(&mortis_exec::ExecEvent::MergeFinished { item: &merged_a });

        // Live disk update removed `a-1.0` immediately.
        let live = MtimeDb::load(&dir).unwrap();
        let live_cpvs: Vec<&str> = live
            .resume
            .as_ref()
            .unwrap()
            .mergelist
            .iter()
            .map(|e| e.cpv.as_str())
            .collect();
        assert_eq!(live_cpvs, vec!["dev-libs/b-1.0", "dev-libs/c-1.0"]);

        // Concurrent `ldpath` written to disk mid-wave must survive `observer_sink` and `finalize`.
        MtimeDb::update_locked(&dir, |disk| {
            disk.preserved.insert(
                "ldpath".to_owned(),
                serde_json::json!({"/usr/lib64": 123456}),
            );
        })
        .unwrap();
        let merged_b = ExecItemReport {
            cpv: "dev-libs/b-1.0".into(),
            ..merged_a.clone()
        };
        sink.event(&mortis_exec::ExecEvent::MergeFinished { item: &merged_b });
        let after_obs = MtimeDb::load(&dir).unwrap();
        assert_eq!(
            after_obs.preserved.get("ldpath"),
            Some(&serde_json::json!({"/usr/lib64": 123456}))
        );

        // Finalize with `c-1.0` failed promotes `c-1.0` to index 0 ahead of `b-1.0`
        // (here only `c-1.0` remains after `b-1.0` merged).
        let report = ExecReport {
            schema_version: SCHEMA_VERSION,
            dry_run: false,
            items: vec![
                merged_a,
                merged_b,
                ExecItemReport {
                    kind: ActionKind::Ebuild,
                    cpv: "dev-libs/c-1.0".into(),
                    slot: "0".into(),
                    outcome: ExecItemOutcome::Failed,
                    barrier: false,
                    log_path: None,
                    elapsed_ms: 5,
                    build_elapsed_ms: None,
                    message: Some("boom".into()),
                },
            ],
            summary: ExecSummary {
                merged: 2,
                failed: 1,
                ..ExecSummary::default()
            },
            aborted: false,
            elogs: Vec::new(),
            protected_files: Vec::new(),
            preserved_libs: Vec::new(),
            world_notices: Vec::new(),
            recorded_world: Vec::new(),
            deselected_world: Vec::new(),
        };
        tracker.finalize(&report, ColorChoice::Never);
        let after_fail = MtimeDb::load(&dir).unwrap();
        let fail_cpvs: Vec<&str> = after_fail
            .resume
            .as_ref()
            .unwrap()
            .mergelist
            .iter()
            .map(|e| e.cpv.as_str())
            .collect();
        assert_eq!(fail_cpvs, vec!["dev-libs/c-1.0"]);
        assert_eq!(
            after_fail.preserved.get("ldpath"),
            Some(&serde_json::json!({"/usr/lib64": 123456}))
        );

        // Full success clears `resume` while preserving `ldpath`.
        let ok_report = ExecReport {
            items: Vec::new(),
            summary: ExecSummary::default(),
            ..report
        };
        tracker.finalize(&ok_report, ColorChoice::Never);
        let after_ok = MtimeDb::load(&dir).unwrap();
        assert!(after_ok.resume.is_none());
        assert_eq!(
            after_ok.preserved.get("ldpath"),
            Some(&serde_json::json!({"/usr/lib64": 123456}))
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mixed_ebuild_binary_resume_excludes_ebuild_from_usepkg_and_getbinpkg() {
        let data = SolverData {
            config: Default::default(),
            repos: Default::default(),
            vdb: Default::default(),
            binpkgs: Default::default(),
        };
        let mut args = match crate::args::parse(["--resume"].into_iter().map(Into::into)).unwrap() {
            crate::args::Command::Weave(w) => w,
            other => panic!("expected Weave, got {other:?}"),
        };
        args.request.usepkg = true;
        args.request.getbinpkg = true;
        args.request.usepkg_include = vec!["dev-libs/*".into(), "=dev-libs/src-1.0".into()];
        args.request.getbinpkg_include = vec!["=dev-libs/src-1.0 dev-libs/*".into()];

        let entries = vec![
            ResumeEntry {
                pkg_type: ResumePkgType::Ebuild,
                root: "/".into(),
                cpv: "dev-libs/src-1.0".into(),
                action: "merge".into(),
            },
            ResumeEntry {
                pkg_type: ResumePkgType::Binary,
                root: "/".into(),
                cpv: "dev-libs/bin-1.0".into(),
                action: "merge".into(),
            },
        ];
        let req = build_resume_resolve_request(&data, &entries, &[], &args, &[]);
        assert!(req.usepkg_exclude.contains(&"=dev-libs/src-1.0".to_owned()));
        assert!(
            req.getbinpkg_exclude
                .contains(&"=dev-libs/src-1.0".to_owned())
        );
        assert_eq!(req.usepkg_include, vec!["dev-libs/*"]);
        assert_eq!(req.getbinpkg_include, vec!["dev-libs/*"]);
    }
}
