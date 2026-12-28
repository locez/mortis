//! `mortis weave` and `mortis upgrade` command handler + shared wave scheduler
//! runner with cold-start recovery, `upgrade --sync`, `pre-resolve`,
//! `--autounmask-write` / `config-writer`, and `post-weave` hook integration.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use mortis_exec::mtimedb::MtimeDb;
use mortis_exec::{
    ActionFetcher, AdmissionConfig, BuildRunner, EmergeLog, ExecEventSink, HostProbe,
    MergeProvider, Scheduler, WorldDeselect, WorldTargets,
};
use mortis_kernel::Capabilities;
use mortis_plan::{
    ActionKind, ExecOptions, ExecReport, FetchManifest, ResolvePlan, ResolveRequest,
};
use mortis_solver::{Engine as SolverEngine, SolverData};
use mortis_store::config::PortageConfig;
use mortis_store::hooks::HookDiscovery;
use mortis_store::signature::SignatureVerifier;
use serde_json::Value;

use crate::args::{CommandKind, Output, Verbosity, WeaveArgs};
use crate::completions::{split_atom_op, split_pf};
use crate::hook_exec::{AutounmaskOutcome, HookContext, PostWeavePayload};
use crate::output::ColorChoice;
use crate::resume::{ResumeTracker, clear_active_resume_locked, warn_mtimedb};
use crate::spinner::Spinner;
use crate::startup::{
    ColdStartOutcome, WritableStartupArgs, canonicalize_hook_targets, cold_start_writable,
    emit_signal_notice, empty_exec_report, finish_post_hook_result, glob_match,
    register_term_signals, solver_config, wait_term_signal,
};
use crate::sync::{DEFAULT_SYNC_JOBS, SyncOptions, run_sync_for_upgrade};
use crate::weave_dash::DashMode;
use crate::{default_opts, hook_exec, output, prompt, resolve_out, weave_out, wiring};

/// Resumed `mtimedb` state handed from [`crate::resume::run_resume_weave`] to
/// [`execute_resolved_weave`].
pub(crate) struct ResumedContext {
    pub(crate) db: MtimeDb,
    pub(crate) favorites: Vec<String>,
    pub(crate) original_myopts: BTreeMap<String, Value>,
    pub(crate) preserved_binpkgs: Option<Vec<Value>>,
}

/// Controls how [`execute_resolved_weave`] persists `mtimedb` and `@world`
/// targets for a fresh `weave`/`upgrade` vs a `--resume` wave.
pub(crate) enum WeaveResumeContext {
    /// Fresh `weave`/`upgrade`: rotates previous `resume` -> `resume_backup`
    /// and uses `args.request.targets` for `@world` and `post-weave`.
    Fresh,
    /// Resumed wave: preserves `favorites` for `@world`/`post-weave` and
    /// updates `db.resume` in place without clobbering `resume_backup`.
    Resumed(Box<ResumedContext>),
}

impl WritableStartupArgs for WeaveArgs {
    fn command_label(&self) -> &'static str {
        self.invoked_as.label()
    }
    fn targets(&self) -> &[String] {
        &self.request.targets
    }
    fn no_hooks(&self) -> bool {
        self.no_hooks
    }
    fn is_read_only(&self) -> bool {
        self.pretend || self.exec.dry_run
    }
    fn preflight_fields(&mut self) -> (&mut bool, &mut bool, Output, bool, ColorChoice) {
        (
            &mut self.pretend,
            &mut self.ask,
            self.output,
            self.explicit.ask,
            self.color,
        )
    }
    fn replay_defaults(
        baseline: &Self,
        config: &PortageConfig,
        preflight_downgraded_pretend: bool,
    ) -> Self {
        default_opts::replay_weave_defaults(baseline, config, preflight_downgraded_pretend)
    }
}

/// Runs `mortis weave` / `mortis upgrade`: optional `upgrade --sync`,
/// cold-start `pre-resolve` hooks, native resolve / `--autounmask-write` loop,
/// optional `--ask` confirmation, pipelined wave execution, and `post-weave`.
pub(crate) fn weave_cmd(args: WeaveArgs) -> Result<u8, String> {
    let t0 = Instant::now();
    let cfg = solver_config(&args.paths);

    // Strict pipeline order for `mortis upgrade --sync`:
    // preflight -> sync -> pre-resolve -> resolve/autounmask -> weave -> post-weave.
    let (config, mut args, discovery, hook_ctx) = match cold_start_writable(&cfg, args, |a| {
        if !a.sync {
            return Ok(None);
        }
        let sync_jobs = if a.explicit.jobs {
            a.exec.jobs
        } else {
            DEFAULT_SYNC_JOBS
        };
        let code = run_sync_for_upgrade(SyncOptions {
            repos: Vec::new(),
            config_root: cfg.config_root.clone(),
            root: cfg.root.clone(),
            repo_overrides: cfg.repo_overrides.clone(),
            jobs: sync_jobs,
            dry_run: a.pretend || a.exec.dry_run,
            json: false,
            verbosity: a.verbosity,
            color: a.color,
        })?;
        Ok((code != 0).then_some(code))
    })? {
        ColdStartOutcome::Ready(ready) => (ready.config, ready.args, ready.discovery, ready.ctx),
        ColdStartOutcome::Stop(code) => return Ok(code),
    };

    let read_only = args.pretend || args.exec.dry_run;
    output::emit_backtrack_notice(args.backtrack, args.verbosity, args.color);
    args.request.autounmask_license = Some(args.autounmask.license);

    let spin = Spinner::start(
        "Loading repositories...",
        args.output == Output::Human && args.verbosity != Verbosity::Quiet,
        args.color,
    );
    let (mut data, load_ms) = wiring::load_solver_data(config, t0)?;
    let solver = SolverEngine::new(cfg);

    let plan = match resolve_weave_plan(
        &solver,
        &mut data,
        &args.request,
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
        WeaveResumeContext::Fresh,
    )
}

/// Shared resolve + optional bounded `--autounmask-write` orchestration used by
/// both fresh `weave`/`upgrade` and `--resume`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_weave_plan(
    solver: &SolverEngine,
    data: &mut SolverData,
    request: &ResolveRequest,
    load_ms: u64,
    args: &WeaveArgs,
    discovery: &HookDiscovery,
    hook_ctx: &HookContext,
    read_only: bool,
    mut spin: Spinner,
) -> Result<AutounmaskOutcome, String> {
    if !read_only && args.autounmask.write {
        spin.stop();
        return hook_exec::resolve_with_autounmask(
            solver,
            data,
            request,
            load_ms,
            args.autounmask,
            discovery,
            hook_ctx,
            read_only,
            args.ask,
            args.output,
            args.verbosity,
            args.color,
        );
    }
    spin.set_message("Resolving dependencies...");
    let mut plan = solver.resolve_with_hydration(data, request, load_ms);
    spin.stop();
    if !plan.is_resolved() {
        if !args.autounmask.write {
            resolve_out::append_autounmask_hint(&mut plan);
        }
        match args.output {
            Output::Human => {
                resolve_out::render(&plan, false, args.verbosity, args.tree, args.color)?;
            }
            Output::Json => {
                resolve_out::render(&plan, true, args.verbosity, args.tree, args.color)?;
            }
            Output::Ndjson => weave_out::unsat_ndjson(&plan),
        }
        return Ok(AutounmaskOutcome::Stop { exit_code: 1 });
    }
    Ok(AutounmaskOutcome::Resolved(Box::new(plan)))
}

/// Shared execution pipeline for both `weave`/`upgrade` and `--resume`:
/// handles `-p`/`--pretend`, empty plans, `-a`/`--ask`, capability wiring,
/// live per-merge `mtimedb` persistence, scheduler execution, post-exec
/// `mtimedb` finalization (failed-first promotion / clear-on-success), and
/// `post-weave` lifecycle hooks.
pub(crate) fn execute_resolved_weave(
    data: SolverData,
    plan: ResolvePlan,
    mut args: WeaveArgs,
    discovery: HookDiscovery,
    hook_ctx: HookContext,
    resume_ctx: WeaveResumeContext,
) -> Result<u8, String> {
    if args.pretend && !args.exec.dry_run {
        match args.output {
            Output::Human => {
                resolve_out::render(&plan, false, args.verbosity, args.tree, args.color)?;
                return Ok(0);
            }
            Output::Json => {
                resolve_out::render(&plan, true, args.verbosity, args.tree, args.color)?;
                return Ok(0);
            }
            Output::Ndjson => args.exec.dry_run = true,
        }
    }
    if args.output == Output::Human && args.ask {
        resolve_out::render(&plan, false, args.verbosity, args.tree, args.color)?;
    }
    if plan.actions.is_empty() {
        if !args.exec.dry_run && matches!(resume_ctx, WeaveResumeContext::Resumed(_)) {
            let eroot = data.config.eroot();
            if let Err(err) = clear_active_resume_locked(&eroot) {
                warn_mtimedb(&format!("failed to clear mtimedb: {err}"), args.color);
            }
        }
        if args.output != Output::Human {
            let report = empty_exec_report(args.exec.dry_run);
            weave_out::finish(
                args.output,
                &report,
                args.invoked_as,
                args.verbosity,
                args.color,
            )?;
        } else if !args.ask {
            resolve_out::render(&plan, false, args.verbosity, args.tree, args.color)?;
        }
        return Ok(0);
    }
    if args.ask
        && !prompt::confirm_plan(
            "Would you like to merge these packages?",
            &plan,
            args.verbosity,
            args.tree,
            args.color,
        )?
    {
        eprintln!("Quitting.");
        return Ok(0);
    }

    args.exec.run_tests |= data.config.features.contains("test");
    let needs_verifier =
        !args.exec.dry_run && plan.actions.iter().any(|a| a.kind == ActionKind::Binpkg);
    let target_source: &[String] = match &resume_ctx {
        WeaveResumeContext::Fresh => &args.request.targets,
        WeaveResumeContext::Resumed(resumed) => &resumed.favorites,
    };
    let world_targets = explicit_world_targets(&data, target_source);
    let hook_targets = canonicalize_hook_targets(&data, target_source);
    let mut caps = wiring::weave_capabilities(
        &data.config,
        args.merge_backend,
        DashMode::Weave,
        args.invoked_as,
        args.output,
        args.verbosity,
        args.color,
        plan.actions.len(),
        args.exec.jobs,
        needs_verifier,
        world_targets,
        Vec::new(),
    )
    .map_err(|e| e.to_string())?;

    let tracker = if args.exec.dry_run {
        None
    } else {
        let eroot = data.config.eroot();
        match resume_ctx {
            WeaveResumeContext::Fresh => ResumeTracker::begin_fresh(&eroot, &data, &plan, &args),
            WeaveResumeContext::Resumed(resumed) => ResumeTracker::begin_resumed(
                &eroot,
                resumed.db,
                &plan,
                resumed.favorites,
                resumed.original_myopts,
                resumed.preserved_binpkgs,
                &args,
            ),
        }
    };
    if let Some(ref tracker) = tracker {
        let inner = caps.optional::<Arc<dyn ExecEventSink>>().cloned();
        let wrapped = tracker.observer_sink(inner, args.color);
        caps = replace_exec_sink(&caps, wrapped);
    }

    let oneshot = args.exec.oneshot;
    let (base_exit, report) = run_scheduler_inner(
        &data,
        &plan,
        args.exec,
        args.output,
        args.invoked_as,
        args.verbosity,
        args.tree,
        args.color,
        &caps,
    )?;
    if report.dry_run {
        return Ok(base_exit);
    }
    if let Some(ref tracker) = tracker {
        tracker.finalize(&report, args.color);
    }
    let payload = PostWeavePayload::from_report(&report, oneshot, hook_targets);
    Ok(finish_post_hook_result(
        hook_exec::run_post_weave(&discovery, &hook_ctx, &payload, args.color),
        args.output,
        base_exit,
    ))
}

fn copy_cap<T: 'static + Send + Sync + Clone>(src: &Capabilities, dst: &mut Capabilities) {
    if let Some(val) = src.optional::<T>() {
        let _ = dst.provide(val.clone());
    }
}

/// Clones all scheduler/dashboard capabilities from `src` into a fresh
/// [`Capabilities`] container with `sink` installed as the active
/// `Arc<dyn ExecEventSink>`.
fn replace_exec_sink(src: &Capabilities, sink: Arc<dyn ExecEventSink>) -> Capabilities {
    let mut dst = Capabilities::default();
    copy_cap::<Arc<dyn BuildRunner>>(src, &mut dst);
    copy_cap::<Arc<dyn MergeProvider>>(src, &mut dst);
    copy_cap::<Arc<dyn ActionFetcher>>(src, &mut dst);
    copy_cap::<Arc<dyn SignatureVerifier>>(src, &mut dst);
    copy_cap::<Arc<dyn HostProbe>>(src, &mut dst);
    copy_cap::<Arc<EmergeLog>>(src, &mut dst);
    copy_cap::<WorldTargets>(src, &mut dst);
    copy_cap::<WorldDeselect>(src, &mut dst);
    copy_cap::<AdmissionConfig>(src, &mut dst);
    copy_cap::<FetchManifest>(src, &mut dst);
    copy_cap::<weave_out::LiveDashboard>(src, &mut dst);
    let _ = dst.provide(sink);
    dst
}

/// Runs the async execution scheduler with live dashboard & signal handling,
/// renders the final report, and returns `(base_exit, ExecReport)` so callers
/// can run `post-weave` / `post-prune` hooks after `weave_out::finish`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_scheduler(
    data: &SolverData,
    plan: &ResolvePlan,
    exec: ExecOptions,
    output: Output,
    invoked_as: CommandKind,
    verbosity: Verbosity,
    color: ColorChoice,
    caps: &Capabilities,
) -> Result<(u8, ExecReport), String> {
    run_scheduler_inner(
        data, plan, exec, output, invoked_as, verbosity, false, color, caps,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_scheduler_inner(
    data: &SolverData,
    plan: &ResolvePlan,
    exec: ExecOptions,
    output: Output,
    invoked_as: CommandKind,
    verbosity: Verbosity,
    tree: bool,
    color: ColorChoice,
    caps: &Capabilities,
) -> Result<(u8, ExecReport), String> {
    let dashboard = caps.optional::<weave_out::LiveDashboard>().cloned();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("tokio runtime: {e}"))?;
    let cancel = Arc::new(AtomicBool::new(false));
    let dry_run = exec.dry_run;
    let scheduler = Scheduler::new(exec, Arc::clone(&cancel));
    let ticker = if dry_run {
        None
    } else {
        dashboard
            .as_ref()
            .map(weave_out::LiveDashboard::start_ticker)
    };
    let report = runtime
        .block_on(async {
            let sigs = register_term_signals();
            let c = Arc::clone(&cancel);
            let d = dashboard.clone();
            let sig_task = tokio::spawn(async move {
                let sig = wait_term_signal(sigs).await;
                if !c.swap(true, Ordering::SeqCst) {
                    emit_signal_notice(&d, invoked_as, color, sig);
                }
            });
            let res = scheduler.run(data, plan, caps).await;
            sig_task.abort();
            res
        })
        .map_err(|e| e.to_string());
    drop(ticker);
    if let Some(dash) = &dashboard {
        dash.close();
    }
    let report = report?;
    if output == Output::Human && report.dry_run {
        resolve_out::render_dry_run(plan, &report, invoked_as, verbosity, tree, color)?;
    } else {
        weave_out::finish(output, &report, invoked_as, verbosity, color)?;
    }
    let code = if report.is_success() { 0 } else { 1 };
    Ok((code, report))
}

/// Canonicalizes explicit non-set CLI targets against `data` so bare targets
/// (`ripgrep`, `python:3.13`, `mortis-bin::locez`) record canonical `cat/pkg`
/// entries in `@world`, excluding unslotted `@system` packages without explicit
/// `:slot` or `::repo` qualifiers (matching Portage `_emerge/create_world_atom.py`).
fn explicit_world_targets(data: &SolverData, targets: &[String]) -> Vec<String> {
    canonicalize_hook_targets(data, targets)
        .into_iter()
        .filter(|t| !t.starts_with('@') && !is_excluded_system_world_target(data, t))
        .collect()
}

fn is_excluded_system_world_target(data: &SolverData, target: &str) -> bool {
    let Some((cat, pkg)) = parse_unqualified_world_cpn(target) else {
        return false;
    };
    in_system_set(data, cat, pkg) && !is_slotted_cpn(data, cat, pkg)
}

/// Parses a canonical target into `(category, package)` iff it has NO explicit
/// `::repo` suffix, NO explicit `:slot` suffix, is NOT a blocker, and is NOT
/// in category `virtual`.
fn parse_unqualified_world_cpn(target: &str) -> Option<(&str, &str)> {
    let trimmed = target.trim();
    let (op, rest) = split_atom_op(trimmed);
    if matches!(op, "!" | "!!") {
        return None;
    }
    let before_use = rest.split('[').next().unwrap_or(rest);
    if before_use.contains(':') {
        return None;
    }
    let (cat, pkg_or_pf) = before_use.split_once('/')?;
    if cat.is_empty() || pkg_or_pf.is_empty() || pkg_or_pf.contains('/') || cat == "virtual" {
        return None;
    }
    if !op.is_empty() {
        let stripped = pkg_or_pf.trim_end_matches('*');
        let (pn, _) = split_pf(stripped)?;
        return Some((cat, pn));
    }
    Some((cat, pkg_or_pf))
}

fn in_system_set(data: &SolverData, cat: &str, pkg: &str) -> bool {
    for raw in &data.config.sets.system {
        if system_atom_matches_cpn(raw, cat, pkg) {
            return true;
        }
    }
    false
}

fn system_atom_matches_cpn(raw: &str, cat: &str, pkg: &str) -> bool {
    let (op, rest) = split_atom_op(raw.trim());
    if matches!(op, "!" | "!!") {
        return false;
    }
    let rest = rest.split('[').next().unwrap_or(rest);
    let rest = rest.split("::").next().unwrap_or(rest);
    let rest = rest.split(':').next().unwrap_or(rest);
    let Some((sys_cat, sys_tail)) = rest.split_once('/') else {
        return false;
    };
    if sys_cat.is_empty() || sys_tail.is_empty() || sys_cat == "virtual" {
        return false;
    }
    let sys_pkg = if !op.is_empty() {
        if sys_tail.contains("-*") {
            sys_tail.rsplit_once('-').map_or(sys_tail, |(p, _)| p)
        } else {
            let stripped = sys_tail.trim_end_matches('*');
            split_pf(stripped).map_or(stripped, |(p, _)| p)
        }
    } else {
        sys_tail
    };
    glob_match(sys_cat, cat, false, false) && glob_match(sys_pkg, pkg, false, false)
}

/// Returns `true` when `cat/pkg` is slotted across `data.repos`, `data.vdb`, or
/// `data.binpkgs` (`distinct base slots > 1 || (distinct == 1 && !contains("0"))`,
/// matching Portage `_emerge/create_world_atom.py:42-55`).
fn is_slotted_cpn(data: &SolverData, cat: &str, pkg: &str) -> bool {
    let Ok(cpn) = format!("{cat}/{pkg}").parse() else {
        return false;
    };
    slots_indicate_slotted(data.repos.get(&cpn).map(|p| p.slot.slot.as_str()))
        || slots_indicate_slotted(data.vdb.get(&cpn).map(|p| p.slot.slot.as_str()))
        || slots_indicate_slotted(data.binpkgs.get(&cpn).map(|p| p.slot.slot.as_str()))
}

fn slots_indicate_slotted<'a>(slots: impl Iterator<Item = &'a str>) -> bool {
    let mut first: Option<&'a str> = None;
    for slot in slots {
        match first {
            None => first = Some(slot),
            Some(prev) if prev == slot => {}
            Some(_) => return true,
        }
    }
    matches!(first, Some(s) if s != "0")
}

#[cfg(test)]
mod tests {
    use mortis_store::cache::{RepoIndex, RepoPkg};
    use mortis_store::packages::BinpkgIndex;
    use mortis_store::vdb::{VdbIndex, VdbPkg};

    use super::*;

    fn cpn_from_cpv_str(cpv: &str) -> String {
        let (cat, pf) = cpv.split_once('/').unwrap();
        let (pn, _) = split_pf(pf).unwrap();
        format!("{cat}/{pn}")
    }

    fn repo_pkg(cpv: &str, slot: &str, repo: &str) -> RepoPkg {
        RepoPkg {
            cpn: cpn_from_cpv_str(cpv).parse().unwrap(),
            cpv: cpv.parse().unwrap(),
            repo: repo.to_owned(),
            eapi: "8".to_owned(),
            slot: slot.parse().unwrap(),
            keywords: Vec::new(),
            iuse: Vec::new(),
            depend: String::new(),
            rdepend: String::new(),
            bdepend: String::new(),
            idepend: String::new(),
            pdepend: String::new(),
            src_uri: String::new(),
            license: String::new(),
            description: String::new(),
            homepage: String::new(),
            required_use: String::new(),
            restrict: String::new(),
            properties: String::new(),
            defined_phases: Vec::new(),
        }
    }

    fn vdb_pkg(cpv: &str, slot: &str, repo: &str) -> VdbPkg {
        VdbPkg {
            cpn: cpn_from_cpv_str(cpv).parse().unwrap(),
            cpv: cpv.parse().unwrap(),
            slot: slot.parse().unwrap(),
            eapi: "8".to_owned(),
            repo: repo.to_owned(),
            depend: String::new(),
            rdepend: String::new(),
            bdepend: String::new(),
            idepend: String::new(),
            pdepend: String::new(),
            license: String::new(),
            description: String::new(),
            homepage: String::new(),
            keywords: Vec::new(),
            use_enabled: Default::default(),
            iuse: Vec::new(),
            iuse_effective: None,
            counter: 0,
            build_time: 0,
            build_id: None,
            binpkg_md5: None,
            size: 0,
            defined_phases: Vec::new(),
            restrict: String::new(),
            properties: String::new(),
        }
    }

    fn sample_solver_data() -> SolverData {
        let mut config = PortageConfig::default();
        config.sets.system = vec![
            "sys-apps/coreutils".to_owned(),
            ">=sys-libs/ncurses-6.0".to_owned(),
            "sys-devel/gcc".to_owned(),
            "sys-devel/llvm".to_owned(),
            "sys-apps/multislot-tool".to_owned(),
            "virtual/libc".to_owned(),
        ];

        let repos = RepoIndex::from_packages(vec![
            repo_pkg("sys-apps/coreutils-9.5", "0", "gentoo"),
            repo_pkg("sys-libs/ncurses-6.5", "0/6", "gentoo"),
            repo_pkg("sys-devel/gcc-14.2.0", "14", "gentoo"),
            repo_pkg("sys-devel/gcc-15.1.0", "15", "gentoo"),
            repo_pkg("sys-devel/llvm-19.1.0", "19", "gentoo"),
            repo_pkg("sys-apps/multislot-tool-1.0", "0", "gentoo"),
            repo_pkg("virtual/libc-1-r1", "0", "gentoo"),
            repo_pkg("app-misc/ripgrep-14.1.1", "0", "gentoo"),
        ]);
        let vdb =
            VdbIndex::from_packages(vec![vdb_pkg("sys-apps/multislot-tool-1.0", "1", "gentoo")]);

        SolverData {
            config,
            repos,
            vdb,
            binpkgs: BinpkgIndex::default(),
        }
    }

    #[test]
    fn explicit_world_targets_excludes_unslotted_system_and_keeps_exceptions() {
        let data = sample_solver_data();

        // Unslotted @system packages (plain, bare, versioned, and subslot 0/6) -> excluded.
        assert!(
            explicit_world_targets(
                &data,
                &[
                    "sys-apps/coreutils".into(),
                    "coreutils".into(),
                    "=sys-apps/coreutils-9.5".into(),
                    "sys-libs/ncurses".into(),
                    "@world".into(),
                ]
            )
            .is_empty()
        );

        // Slotted @system packages (multiple slots OR single non-"0" slot OR VDB multislot) -> kept.
        assert_eq!(
            explicit_world_targets(
                &data,
                &[
                    "sys-devel/gcc".into(),
                    "sys-devel/llvm".into(),
                    "sys-apps/multislot-tool".into(),
                ]
            ),
            vec!["sys-devel/gcc", "sys-devel/llvm", "sys-apps/multislot-tool"]
        );

        // ::repo-pinned, :slot-pinned, virtual/* @system, and non-@system packages -> kept.
        assert_eq!(
            explicit_world_targets(
                &data,
                &[
                    "sys-apps/coreutils::gentoo".into(),
                    "sys-apps/coreutils:0".into(),
                    "virtual/libc".into(),
                    "app-misc/ripgrep".into(),
                    "ripgrep".into(),
                ]
            ),
            vec![
                "sys-apps/coreutils::gentoo",
                "sys-apps/coreutils:0",
                "virtual/libc",
                "app-misc/ripgrep",
                "app-misc/ripgrep",
            ]
        );
    }
}
