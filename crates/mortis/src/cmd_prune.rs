//! `mortis prune` (`-c` / `--depclean`) and standalone `mortis --deselect`
//! command handlers with cold-start recovery, `pre-resolve`, `post-prune`,
//! and `post-deselect` lifecycle hook integration.

use std::path::PathBuf;
use std::time::Instant;

use mortis_plan::{DepcleanRequest, ExecOptions};
use mortis_solver::{Engine as SolverEngine, SolverData};
use mortis_store::cache::RepoIndex;
use mortis_store::hooks::is_effective_root;
use mortis_store::packages::BinpkgIndex;
use mortis_store::vdb::load_vdb;

use crate::args::{CommandKind, DeselectArgs, Output, PruneArgs};
use crate::cmd_weave::run_scheduler;
use crate::hook_exec::{HookContext, HookRunError, PostPrunePayload};
use crate::output::format_plan_error;
use crate::startup::{
    PreResolvePhase, canonicalize_hook_targets, effective_eroot, empty_exec_report,
    run_pre_resolve_phase, solver_config,
};
use crate::weave_dash::DashMode;
use crate::{default_opts, hook_exec, prompt, prune_out, weave_out, wiring};

/// Runs `mortis prune` (`-c` / `--depclean`): cold-start `pre-resolve`, fast
/// VDB-only safe reverse-dep analysis, optional `--ask` preview, serialized
/// unmerge, `@world` deselect, and `post-prune` hooks.
pub(crate) fn prune_cmd(mut args: PruneArgs) -> Result<u8, String> {
    let t0 = Instant::now();
    let baseline = args.clone();
    let cfg = solver_config(&args.paths);

    let initial_config = wiring::load_portage_config(&cfg);
    let initial_config_ok = initial_config.is_ok();
    let mut preflight_downgraded_pretend = false;
    let mut checked_eroot: Option<PathBuf> = None;

    if let Ok(ref config) = initial_config {
        args = default_opts::replay_prune_defaults(&baseline, config, false);
        if !args.dry_run {
            let eroot = effective_eroot(config);
            if !prompt::preflight_writable(
                &eroot.join("var/db/pkg"),
                &mut args.dry_run,
                &mut args.ask,
                args.output == Output::Human,
                args.explicit.ask,
                args.color,
            )? {
                return Ok(1);
            }
            if args.dry_run {
                preflight_downgraded_pretend = true;
            }
            checked_eroot = Some(eroot);
        }
    } else if !args.dry_run {
        if !prompt::preflight_writable(
            &cfg.root.join("var/db/pkg"),
            &mut args.dry_run,
            &mut args.ask,
            args.output == Output::Human,
            args.explicit.ask,
            args.color,
        )? {
            return Ok(1);
        }
        if args.dry_run {
            preflight_downgraded_pretend = true;
        }
        checked_eroot = Some(cfg.root.clone());
    }

    let read_only = args.dry_run;
    let (discovery, hook_ctx, pre_outcome) = match run_pre_resolve_phase(
        CommandKind::Prune.label(),
        &cfg,
        args.no_hooks,
        read_only,
        &baseline.request.targets,
        initial_config_ok,
        args.output,
        args.color,
    )? {
        PreResolvePhase::Continue {
            discovery,
            ctx,
            outcome,
        } => (discovery, ctx, outcome),
        PreResolvePhase::Stop(code) => return Ok(code),
    };

    let config = if pre_outcome.any_changed || !initial_config_ok {
        let reloaded = wiring::load_portage_config(&cfg)?;
        args =
            default_opts::replay_prune_defaults(&baseline, &reloaded, preflight_downgraded_pretend);
        if !args.dry_run {
            let eroot = effective_eroot(&reloaded);
            if checked_eroot.as_ref() != Some(&eroot)
                && !prompt::preflight_writable(
                    &eroot.join("var/db/pkg"),
                    &mut args.dry_run,
                    &mut args.ask,
                    args.output == Output::Human,
                    args.explicit.ask,
                    args.color,
                )?
            {
                return Ok(1);
            }
        }
        reloaded
    } else {
        initial_config.expect("initial_config_ok was true")
    };

    let vdb = load_vdb(&config.root).map_err(|e| format!("vdb: {e}"))?;
    let mut plan =
        SolverEngine::depclean_loaded(&config, &vdb, &args.request).map_err(format_plan_error)?;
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
    match hook_exec::run_post_prune(&discovery, &hook_ctx, &payload, args.color) {
        Ok(outcome) => Ok(hook_exec::finish_post_hooks(
            &outcome,
            args.output,
            base_exit,
        )),
        Err(HookRunError::Cancelled { exit_code, .. }) => Ok(exit_code),
        Err(HookRunError::Aborted { .. }) => Ok(if base_exit == 0 { 1 } else { base_exit }),
    }
}

/// Runs standalone `mortis --deselect [OPTIONS] <atoms...>`: skips
/// `pre-resolve`, validates hook manifests fail-closed BEFORE editing `@world`,
/// removes matched atoms, renders output, and runs `post-deselect`.
pub(crate) fn deselect_cmd(mut args: DeselectArgs) -> Result<u8, String> {
    let cfg = solver_config(&args.paths);
    let config = wiring::load_portage_config(&cfg)?;
    if !args.explicit.ignore_default_opts {
        let mut dummy_req = DepcleanRequest::default();
        let mut dummy_kg = false;
        let out_mode = if args.json {
            Output::Json
        } else {
            Output::Human
        };
        default_opts::apply_prune_defaults(
            &config,
            &mut dummy_req,
            args.dry_run,
            &mut dummy_kg,
            &mut args.ask,
            &mut args.verbosity,
            &mut args.color,
            out_mode,
            &args.explicit,
        );
    }
    let eroot = effective_eroot(&config);
    let world_file = eroot.join("var/lib/portage/world");
    if !args.dry_run {
        let check_target = if world_file.exists() {
            world_file.clone()
        } else {
            eroot.join("var/lib/portage")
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

    let (matched, warnings) =
        prune_out::match_deselect_targets(&config.sets.selected, &args.targets)?;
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
    let removed = prune_out::deselect_world_file(&world_file, &matched)?;
    let notices: Vec<String> = removed
        .iter()
        .map(|a| format!("deselected {a} from @world"))
        .collect();
    prune_out::render_deselect(false, &removed, &warnings, &notices, args.json, args.color)?;
    if removed.is_empty() {
        return Ok(0);
    }
    let hook_ctx = HookContext::new("deselect", &cfg.root, &cfg.config_root);
    let out_mode = if args.json {
        Output::Json
    } else {
        Output::Human
    };
    match hook_exec::run_post_deselect(&discovery, &hook_ctx, &removed, args.color) {
        Ok(outcome) => Ok(hook_exec::finish_post_hooks(&outcome, out_mode, 0)),
        Err(HookRunError::Cancelled { exit_code, .. }) => Ok(exit_code),
        Err(HookRunError::Aborted { .. }) => Ok(1),
    }
}
