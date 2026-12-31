//! `mortis prune` (`-c` / `--depclean`) and standalone `mortis --deselect`
//! command handlers with cold-start recovery, `pre-resolve`, `post-prune`,
//! and `post-deselect` lifecycle hook integration.

use std::fs;
use std::time::Instant;

use mortis_plan::ExecOptions;
use mortis_solver::{Engine as SolverEngine, SolverData};
use mortis_store::cache::RepoIndex;
use mortis_store::config::PortageConfig;
use mortis_store::packages::BinpkgIndex;
use mortis_store::sys::root_path::resolve_in_root_path;
use mortis_store::sys::safe_fs::is_effective_root;
use mortis_store::vdb::load_vdb;

use crate::args::{CommandKind, DeselectArgs, Output, PruneArgs};
use crate::cmd_weave::run_scheduler;
use crate::hook_exec::{HookContext, PostPrunePayload};
use crate::output::{ColorChoice, format_plan_error};
use crate::startup::{
    ColdStartOutcome, WritableStartupArgs, canonicalize_hook_targets, cold_start_writable,
    empty_exec_report, finish_post_hook_result, solver_config,
};
use crate::weave_dash::DashMode;
use crate::{cmd_replay, default_opts, hook_exec, prompt, prune_out, weave_out, wiring};

impl WritableStartupArgs for PruneArgs {
    fn command_label(&self) -> &'static str {
        CommandKind::Prune.label()
    }
    fn targets(&self) -> &[String] {
        &self.request.targets
    }
    fn no_hooks(&self) -> bool {
        self.no_hooks
    }
    fn is_read_only(&self) -> bool {
        self.dry_run
    }
    fn preflight_fields(&mut self) -> (&mut bool, &mut bool, Output, bool, ColorChoice) {
        (
            &mut self.dry_run,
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
        default_opts::replay_prune_defaults(baseline, config, preflight_downgraded_pretend)
    }
}

/// Runs `mortis prune` (`-c` / `--depclean`): cold-start `pre-resolve`, fast
/// VDB-only safe reverse-dep analysis, optional `--ask` preview, serialized
/// unmerge, `@world` deselect, and `post-prune` hooks.
pub(crate) fn prune_cmd(args: PruneArgs) -> Result<u8, String> {
    let cfg = solver_config(&args.paths);

    let (config, args, discovery, hook_ctx) = match cold_start_writable(&cfg, args, |_| Ok(None))? {
        ColdStartOutcome::Ready(ready) => (ready.config, ready.args, ready.discovery, ready.ctx),
        ColdStartOutcome::Stop(code) => return Ok(code),
    };

    let t0 = Instant::now();
    let vdb = load_vdb(&config.eroot()).map_err(|e| format!("vdb: {e}"))?;
    let mut plan = if let Some(dump_path) = &args.dump_snapshot {
        let solver = SolverEngine::new(cfg.clone());
        cmd_replay::prune_with_snapshot_dump(
            &solver,
            &config,
            &vdb,
            &args.request,
            dump_path,
            args.raw_paths,
            args.verbosity,
            args.color,
        )?
    } else {
        SolverEngine::depclean_loaded(&config, &vdb, &args.request).map_err(format_plan_error)?
    };
    plan.elapsed_ms = t0.elapsed().as_millis() as u64;

    if args.dry_run {
        match args.output {
            Output::Human => prune_out::render(&plan, false, args.verbosity, args.color)?,
            Output::Json => prune_out::render(&plan, true, args.verbosity, args.color)?,
            Output::Ndjson => prune_out::plan_ndjson(&plan),
        }
        return Ok(0);
    }
    if plan.remove.is_empty() {
        match args.output {
            Output::Human => prune_out::render(&plan, false, args.verbosity, args.color)?,
            Output::Json => prune_out::render(&plan, true, args.verbosity, args.color)?,
            Output::Ndjson => {
                prune_out::plan_ndjson(&plan);
                let report = empty_exec_report(false);
                weave_out::finish(
                    Output::Ndjson,
                    &report,
                    CommandKind::Prune,
                    args.verbosity,
                    args.color,
                )?;
            }
        }
        return Ok(if plan.protected.is_empty() { 0 } else { 1 });
    }
    if args.output == Output::Human {
        if args.ask {
            prune_out::render(&plan, false, args.verbosity, args.color)?;
            if !prompt::confirm("Would you like to unmerge these packages?", args.color)? {
                eprintln!("Quitting.");
                return Ok(0);
            }
        } else if !plan.protected.is_empty() {
            prune_out::print_protected_stderr(&plan.protected, args.verbosity, args.color);
        }
    } else if args.output == Output::Ndjson {
        prune_out::plan_ndjson(&plan);
    }

    let resolve_plan = plan.to_uninstall_resolve_plan();
    let caps = wiring::weave_capabilities(
        &config,
        args.merge_backend,
        DashMode::Prune,
        CommandKind::Prune,
        args.output,
        args.verbosity,
        args.color,
        resolve_plan.actions.len(),
        1,
        false,
        Vec::new(),
        plan.deselect_atoms,
    )
    .map_err(|e| e.to_string())?;
    let data = SolverData {
        config,
        repos: RepoIndex::default(),
        vdb,
        binpkgs: BinpkgIndex::default(),
    };
    let hook_targets = canonicalize_hook_targets(&data, &args.request.targets);
    let exec = ExecOptions {
        dry_run: false,
        keep_going: args.keep_going,
        oneshot: true,
        ..ExecOptions::default()
    };
    let (base_exit, report) = run_scheduler(
        &data,
        &resolve_plan,
        exec,
        args.output,
        CommandKind::Prune,
        args.verbosity,
        args.color,
        &caps,
    )?;
    let payload = PostPrunePayload::from_report(&report, hook_targets);
    Ok(finish_post_hook_result(
        hook_exec::run_post_prune(&discovery, &hook_ctx, &payload, args.color),
        args.output,
        base_exit,
    ))
}

/// Runs standalone `mortis --deselect [OPTIONS] <atoms...>`: skips
/// `pre-resolve`, validates hook manifests fail-closed BEFORE editing `@world`,
/// removes matched atoms, renders output, and runs `post-deselect`.
pub(crate) fn deselect_cmd(mut args: DeselectArgs) -> Result<u8, String> {
    let cfg = solver_config(&args.paths);
    let config = wiring::load_portage_config(&cfg)?;
    default_opts::apply_deselect_defaults(&config, &mut args);
    let root = &config.root;
    let eroot = config.eroot();
    let var_portage = resolve_in_root_path(root, &eroot.join("var/lib/portage"), true)
        .map_err(|e| format!("resolve var/lib/portage: {e}"))?;
    let world_file = var_portage.join("world");
    let world_sets_file = var_portage.join("world_sets");
    if !args.dry_run {
        let wants_set = args.targets.iter().any(|t| t.trim().starts_with('@'));
        let resolved_world_sets = resolve_in_root_path(root, &world_sets_file, true)
            .map_err(|e| format!("resolve {}: {e}", world_sets_file.display()))?;
        let resolved_world = resolve_in_root_path(root, &world_file, true)
            .map_err(|e| format!("resolve {}: {e}", world_file.display()))?;
        let check_target = if wants_set && fs::symlink_metadata(&resolved_world_sets).is_ok() {
            resolved_world_sets
        } else if fs::symlink_metadata(&resolved_world).is_ok() {
            resolved_world
        } else {
            var_portage.clone()
        };
        if !prompt::preflight_writable(
            &check_target,
            &mut args.dry_run,
            &mut args.ask,
            !args.json,
            args.explicit.ask,
            args.color,
        )? {
            return Ok(1);
        }
    }
    // Discover hooks BEFORE mutating `@world` so broken manifests fail closed
    // before touching disk (`docs/HOOKS.md` §2.1 & §2.4).
    let fail_closed = is_effective_root() || !args.dry_run;
    let discovery =
        hook_exec::discover_for_command(&cfg.config_root, args.no_hooks, fail_closed, args.color)?;

    let (matched, warnings) = prune_out::match_deselect_targets(
        &config.sets.selected_packages,
        &config.sets.world_sets,
        &args.targets,
    )?;
    if args.dry_run || matched.is_empty() {
        prune_out::render_deselect(
            args.dry_run,
            &matched,
            &warnings,
            &[],
            args.json,
            args.color,
        )?;
        return Ok(0);
    }
    if !args.json && args.ask {
        prune_out::render_deselect(true, &matched, &warnings, &[], false, args.color)?;
        if !prompt::confirm(
            "Would you like to deselect these atoms from @world?",
            args.color,
        )? {
            eprintln!("Quitting.");
            return Ok(0);
        }
    }
    let (pkg_targets, set_targets): (Vec<String>, Vec<String>) =
        matched.iter().cloned().partition(|t| !t.starts_with('@'));
    let mut removed = prune_out::deselect_world_file(root, &world_file, &pkg_targets)?;
    removed.extend(prune_out::deselect_world_file(
        root,
        &world_sets_file,
        &set_targets,
    )?);
    let notices: Vec<String> = removed
        .iter()
        .map(|a| format!("deselected {a} from @world"))
        .collect();
    prune_out::render_deselect(false, &removed, &warnings, &notices, args.json, args.color)?;
    if removed.is_empty() {
        return Ok(0);
    }
    let hook_ctx = HookContext::new("deselect", &config.root, &config.config_root);
    let out_mode = if args.json {
        Output::Json
    } else {
        Output::Human
    };
    Ok(finish_post_hook_result(
        hook_exec::run_post_deselect(&discovery, &hook_ctx, &removed, args.color),
        out_mode,
        0,
    ))
}
