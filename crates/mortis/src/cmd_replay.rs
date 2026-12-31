//! Offline `mortis replay <snapshot>` subcommand and `--dump-snapshot`
//! Phase-0 -> Phase-1 bundle capture helpers for `mortis resolve` and
//! `mortis prune`.
//!
//! `mortis replay` executes strictly in memory over a saved
//! [`ResolveSnapshot`] bundle: it NEVER reads host `/etc/portage`,
//! `/var/db/pkg`, `EMERGE_DEFAULT_OPTS`, or lifecycle hooks, NEVER performs
//! network I/O, NEVER writes to disk, and NEVER invokes
//! `enrich_plan_download_sizes`.

use std::collections::BTreeSet;
use std::fmt::Display;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use lexopt::prelude::*;
use mortis_plan::{
    ConflictReason, ConflictReport, DepcleanPlan, DepcleanRequest, ResolvePlan, ResolveRequest,
    ResolveStats, ResolveStatus, SCHEMA_VERSION,
};
use mortis_solver::{
    Engine as SolverEngine, ResolveOutcome, SolveIntent, SolverData, enrich_plan_download_sizes,
};
use mortis_store::config::PortageConfig;
use mortis_store::snapshot::{
    ResolveSnapshot, SnapshotSanitizeOptions, read_snapshot_bundle, write_snapshot_bundle,
};
use mortis_store::vdb::VdbIndex;

use crate::args::{
    Command, Verbosity, apply_verbosity_token, match_verbosity_token, opt_yes_no, parse_color,
};
use crate::flag_spec::HelpTopic;
use crate::output::{ColorChoice, Style, format_plan_error};
use crate::{prune_out, resolve_out};

/// Maximum Phase-0 hydration rounds when capturing a `--dump-snapshot` bundle.
const MAX_SNAPSHOT_HYDRATE_ROUNDS: usize = 4;

/// `mortis replay [OPTIONS] <snapshot>` options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReplayArgs {
    /// Path to a saved `.json.zst` [`ResolveSnapshot`] bundle.
    pub(crate) path: PathBuf,
    /// Emit structured JSON on stdout.
    pub(crate) json: bool,
    /// Human output verbosity (`-q` / normal / `-v`).
    pub(crate) verbosity: Verbosity,
    /// Display dependency plan as an indented tree (`-t` / `--tree[=y|n]`).
    pub(crate) tree: bool,
    /// Terminal color preference.
    pub(crate) color: ColorChoice,
    /// Enable expanded conflict and skipped-update details on replay.
    pub(crate) verbose_conflicts: bool,
}

/// Parses `mortis replay [OPTIONS] <snapshot>` arguments.
pub(crate) fn parse_replay(mut parser: lexopt::Parser) -> Result<Command, lexopt::Error> {
    let mut path: Option<PathBuf> = None;
    let mut json = false;
    let mut verbosity = Verbosity::Normal;
    let mut tree = false;
    let mut color = ColorChoice::Auto;
    let mut verbose_conflicts = false;
    let mut unused_explicit = false;

    while let Some(arg) = parser.next()? {
        match arg {
            Short('h') | Long("help") => return Ok(Command::Help(Some(HelpTopic::Replay), color)),
            Short('V') | Long("version") => return Ok(Command::Version),
            Long("json") => json = true,
            Short('t') => tree = true,
            Long("tree") => tree = opt_yes_no(&mut parser, "tree")?,
            Long("color") => color = parse_color(&parser.value()?)?,
            Long("verbose-conflicts") => verbose_conflicts = true,
            Value(val) => {
                if path.is_some() {
                    return Err("replay accepts exactly one snapshot bundle path".into());
                }
                path = Some(PathBuf::from(val));
            }
            other => match match_verbosity_token(&other) {
                Some(tok) => {
                    apply_verbosity_token(tok, &mut parser, &mut verbosity, &mut unused_explicit)?;
                }
                None => return Err(other.unexpected()),
            },
        }
    }

    let path = path.ok_or("nothing to replay: give a snapshot bundle path (.json.zst)")?;
    Ok(Command::Replay(ReplayArgs {
        path,
        json,
        verbosity,
        tree,
        color,
        verbose_conflicts,
    }))
}

/// Runs `mortis replay <path>` purely in memory (zero host config/VDB/env/hook
/// reads, zero network I/O, zero disk writes, zero `Manifest` enrichment).
pub(crate) fn replay_cmd(args: ReplayArgs) -> Result<u8, String> {
    let (snap, intent) = read_snapshot_bundle::<SolveIntent>(&args.path).map_err(|e| {
        format!(
            "failed to read snapshot bundle {}: {e}",
            args.path.display()
        )
    })?;

    match intent {
        SolveIntent::Resolve(mut req) => {
            if args.verbose_conflicts {
                req.verbose_conflicts = true;
            }
            let t0 = Instant::now();
            match mortis_solver::resolve(&snap, &req) {
                ResolveOutcome::Ready(plan) => {
                    resolve_out::render(&plan, args.json, args.verbosity, args.tree, args.color)?;
                    Ok(0)
                }
                ResolveOutcome::Conflict(conflict) => {
                    let solve_ms = t0.elapsed().as_millis() as u64;
                    let mut plan = conflict_to_unsat_plan(&snap, *conflict, 0, solve_ms);
                    resolve_out::append_autounmask_hint(&mut plan);
                    resolve_out::render(&plan, args.json, args.verbosity, args.tree, args.color)?;
                    Ok(1)
                }
                ResolveOutcome::NeedsHydration(cpns) => {
                    render_needs_hydration(&cpns, args.json, args.color)?;
                    Ok(1)
                }
            }
        }
        SolveIntent::Depclean(req) => {
            let t0 = Instant::now();
            let mut plan = mortis_solver::depclean(&snap, &req).map_err(format_plan_error)?;
            plan.elapsed_ms = t0.elapsed().as_millis() as u64;
            prune_out::render(&plan, args.json, args.verbosity, args.color)?;
            Ok(0)
        }
    }
}

/// Assembles a Phase-0 [`ResolveSnapshot`] for `mortis resolve --dump-snapshot`,
/// writes the sanitized bundle to `dump_path` before Phase 1, executes pure
/// Phase-1 [`mortis_solver::resolve`] (hydrating Stage-2 overlay misses if
/// needed and refreshing the bundle), and enriches ebuild download sizes
/// post-Phase-1 for the live run.
#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_with_snapshot_dump(
    solver: &SolverEngine,
    data: &mut SolverData,
    request: &ResolveRequest,
    load_ms: u64,
    dump_path: &Path,
    raw_paths: bool,
    verbosity: Verbosity,
    color: ColorChoice,
) -> Result<ResolvePlan, String> {
    let intent = SolveIntent::Resolve(request.clone());
    let sanitize_opts = SnapshotSanitizeOptions { raw_paths };
    let mut total_load_ms = load_ms;

    for pass in 0..=MAX_SNAPSHOT_HYDRATE_ROUNDS {
        let snap = solver
            .assemble_snapshot(data, &intent)
            .map_err(format_plan_error)?;
        write_snapshot_bundle(dump_path, &snap, &intent, &sanitize_opts).map_err(|e| {
            format!(
                "failed to write snapshot bundle {}: {e}",
                dump_path.display()
            )
        })?;

        let t0 = Instant::now();
        match mortis_solver::resolve(&snap, request) {
            ResolveOutcome::NeedsHydration(cpns) if pass < MAX_SNAPSHOT_HYDRATE_ROUNDS => {
                let t_hyd = Instant::now();
                let updated = solver.hydrate_cpns(data, cpns.clone());
                total_load_ms = total_load_ms.saturating_add(t_hyd.elapsed().as_millis() as u64);
                if updated == 0 {
                    emit_snapshot_written_note(dump_path, verbosity, color);
                    return Ok(needs_hydration_unsat_plan(
                        &snap,
                        &cpns,
                        total_load_ms,
                        t0.elapsed().as_millis() as u64,
                    ));
                }
            }
            ResolveOutcome::NeedsHydration(cpns) => {
                emit_snapshot_written_note(dump_path, verbosity, color);
                return Ok(needs_hydration_unsat_plan(
                    &snap,
                    &cpns,
                    total_load_ms,
                    t0.elapsed().as_millis() as u64,
                ));
            }
            ResolveOutcome::Ready(mut plan) => {
                emit_snapshot_written_note(dump_path, verbosity, color);
                plan.stats.load_ms = total_load_ms;
                enrich_plan_download_sizes(&mut plan, &data.config, &data.repos);
                return Ok(*plan);
            }
            ResolveOutcome::Conflict(conflict) => {
                emit_snapshot_written_note(dump_path, verbosity, color);
                let solve_ms = t0.elapsed().as_millis() as u64;
                return Ok(conflict_to_unsat_plan(
                    &snap,
                    *conflict,
                    total_load_ms,
                    solve_ms,
                ));
            }
        }
    }
    unreachable!("snapshot hydrate loop terminates on final pass")
}

/// Assembles a Phase-0 [`ResolveSnapshot`] for `mortis prune --dump-snapshot`,
/// writes the sanitized bundle to `dump_path` before Phase 1, and executes pure
/// Phase-1 [`mortis_solver::depclean`].
#[allow(clippy::too_many_arguments)]
pub(crate) fn prune_with_snapshot_dump(
    solver: &SolverEngine,
    config: &PortageConfig,
    vdb: &VdbIndex,
    request: &DepcleanRequest,
    dump_path: &Path,
    raw_paths: bool,
    verbosity: Verbosity,
    color: ColorChoice,
) -> Result<DepcleanPlan, String> {
    let intent = SolveIntent::Depclean(request.clone());
    let snap = solver.assemble_depclean_snapshot(config, vdb, request);
    let sanitize_opts = SnapshotSanitizeOptions { raw_paths };
    write_snapshot_bundle(dump_path, &snap, &intent, &sanitize_opts).map_err(|e| {
        format!(
            "failed to write snapshot bundle {}: {e}",
            dump_path.display()
        )
    })?;
    emit_snapshot_written_note(dump_path, verbosity, color);
    mortis_solver::depclean(&snap, request).map_err(format_plan_error)
}

fn emit_snapshot_written_note(path: &Path, verbosity: Verbosity, color: ColorChoice) {
    if verbosity != Verbosity::Quiet {
        let note = Style::for_stderr(color).paint("36;1", "snapshot:");
        eprintln!("mortis: {note} wrote {}", path.display());
    }
}

fn render_needs_hydration<T: Display>(
    cpns: &BTreeSet<T>,
    json: bool,
    color: ColorChoice,
) -> Result<(), String> {
    let list: Vec<String> = cpns.iter().map(ToString::to_string).collect();
    let msg = format!(
        "snapshot requires overlay metadata hydration for {} uncached package(s): {}",
        list.len(),
        list.join(", ")
    );
    if json {
        let doc = serde_json::json!({
            "schema_version": SCHEMA_VERSION,
            "status": "needs_hydration",
            "needs_hydration": list,
            "error": { "message": msg },
        });
        let text = serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?;
        let _ = writeln!(io::stdout().lock(), "{text}");
    } else {
        let style = Style::for_stderr(color);
        let mut err = io::stderr().lock();
        let _ = writeln!(err, "{} {msg}", style.paint("31;1", "!!!"));
        let _ = writeln!(
            err,
            "{} re-capture this bundle on a host with Portage metadata hydration enabled (`mortis resolve --dump-snapshot <file>`)",
            style.paint("36;1", "hint:")
        );
    }
    Ok(())
}

fn needs_hydration_unsat_plan<T: Display>(
    snap: &ResolveSnapshot,
    cpns: &BTreeSet<T>,
    load_ms: u64,
    solve_ms: u64,
) -> ResolvePlan {
    let list: Vec<String> = cpns.iter().map(ToString::to_string).collect();
    let conflict = ConflictReport {
        reason: ConflictReason::Missing,
        summary: format!(
            "uncached overlay metadata could not be hydrated for: {}",
            list.join(", ")
        ),
        explanation: String::new(),
        hints: vec![
            "ensure Portage ebuild metadata hydration is available for uncached overlays"
                .to_owned(),
        ],
        config_fixes: Vec::new(),
        config_changes: Vec::new(),
        has_unfixable_conjunctive: true,
        withheld_license_conflict: false,
        license_alternatives: Vec::new(),
    };
    conflict_to_unsat_plan(snap, conflict, load_ms, solve_ms)
}

fn conflict_to_unsat_plan(
    snap: &ResolveSnapshot,
    conflict: ConflictReport,
    load_ms: u64,
    solve_ms: u64,
) -> ResolvePlan {
    let mut warnings = snap.config.warnings.clone();
    warnings.extend(snap.repos.warnings.iter().cloned());
    warnings.extend(snap.vdb.warnings.iter().cloned());
    warnings.extend(snap.binpkgs.warnings.iter().cloned());

    ResolvePlan {
        schema_version: SCHEMA_VERSION,
        status: ResolveStatus::Unsat,
        actions: Vec::new(),
        nomerge_nodes: Vec::new(),
        blockers: Vec::new(),
        warnings,
        conflict: Some(conflict),
        stats: ResolveStats {
            load_ms,
            solve_ms,
            order_ms: 0,
            vdb_pkgs: snap.vdb.len(),
            repo_pkgs: snap.repos.len() + snap.binpkgs.len(),
        },
        skipped_updates: Vec::new(),
        rebuild_causes: Vec::new(),
        use_expand: split_config_tokens(&snap.config, "USE_EXPAND"),
        use_expand_hidden: split_config_tokens(&snap.config, "USE_EXPAND_HIDDEN"),
        autounmask_applied: false,
        applied_changes: Vec::new(),
    }
}

fn split_config_tokens(config: &PortageConfig, key: &str) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    if let Some(raw) = config.var(key) {
        for tok in raw.split_whitespace() {
            if seen.insert(tok) {
                out.push(tok.to_owned());
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    use super::*;
    use crate::args::parse;

    fn parse_line(line: &str) -> Result<Command, String> {
        parse(line.split_whitespace().map(OsString::from)).map_err(|e| e.to_string())
    }

    #[test]
    fn replay_parses_display_flags_and_rejects_host_io_flags() {
        let Command::Replay(args) =
            parse_line("replay --json -t -v --color=n --verbose-conflicts snap.json.zst").unwrap()
        else {
            panic!("expected Command::Replay");
        };
        assert_eq!(args.path, PathBuf::from("snap.json.zst"));
        assert!(args.json && args.tree && args.verbose_conflicts);
        assert_eq!(args.verbosity, Verbosity::Verbose);
        assert_eq!(args.color, ColorChoice::Never);

        assert!(parse_line("replay").is_err());
        assert!(parse_line("replay a.zst b.zst").is_err());
        assert!(parse_line("replay --root /tmp a.zst").is_err());
        assert!(parse_line("replay --config-root /tmp a.zst").is_err());
        assert!(parse_line("replay --no-hooks a.zst").is_err());
    }

    #[test]
    fn dump_snapshot_and_raw_paths_parse_on_resolve_and_prune_only() {
        let Command::Resolve(res) =
            parse_line("resolve --dump-snapshot /tmp/out.zst --raw-paths @world").unwrap()
        else {
            panic!("expected Command::Resolve");
        };
        assert_eq!(res.dump_snapshot, Some(PathBuf::from("/tmp/out.zst")));
        assert!(res.raw_paths);

        let Command::Prune(pr) =
            parse_line("prune -p --dump-snapshot=/tmp/dep.zst --raw-paths").unwrap()
        else {
            panic!("expected Command::Prune");
        };
        assert_eq!(pr.dump_snapshot, Some(PathBuf::from("/tmp/dep.zst")));
        assert!(pr.raw_paths);

        assert!(parse_line("weave --dump-snapshot /tmp/out.zst @world").is_err());
        assert!(parse_line("--deselect --dump-snapshot /tmp/out.zst app-misc/foo").is_err());
    }
}
