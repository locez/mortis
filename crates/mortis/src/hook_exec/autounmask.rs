//! Bounded `--autounmask-write` re-solve loop, proposed-change rendering,
//! license-terms/disjunction warnings, resilient `[Yes/No]` confirmation
//! prompt, stagnation detection, and warm-index `PortageConfig` reload
//! (`docs/HOOKS.md` §4.1, §4.2, §4.4).

use std::collections::BTreeSet;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};

use mortis_plan::{
    ConfigChange, ConflictReport, ResolvePlan, ResolveRequest, normalize_config_changes,
};
use mortis_solver::{Engine as SolverEngine, SolverData};
#[cfg(test)]
use mortis_store::config::{LoadOptions, PortageConfig};
use mortis_store::hooks::HookDiscovery;
use serde_json::json;

use crate::args::{Output, Verbosity};
use crate::output::{ColorChoice, Style};
use crate::{prompt, resolve_out};

use super::HookContext;
use super::config_writer::{
    ConfigWriteOutcome, apply_config_changes_with, config_writer_target_label, display_target_path,
};
use super::events::emit_pre_hook_abort_to;
use super::runner::{CancelSource, ExecLimits};

/// Maximum bounded `--autounmask-write` re-solve rounds per invocation
/// (`docs/HOOKS.md` §4.4).
pub(crate) const MAX_AUTOUNMASK_ROUNDS: usize = 8;

/// `--autounmask-continue[=y|n]` mode (`docs/HOOKS.md` §4.1).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum AutounmaskContinue {
    /// Safe Portage-aligned default: `y` when `--ask` is active, `n` otherwise.
    #[default]
    Auto,
    /// Explicitly continue after writing changes (`--autounmask-continue=y`).
    Yes,
    /// Explicitly stop after writing changes (`--autounmask-continue=n`).
    No,
}

impl AutounmaskContinue {
    /// Resolves the effective continuation flag given whether `--ask` is active.
    pub(crate) const fn effective(self, ask_active: bool) -> bool {
        match self {
            Self::Auto => ask_active,
            Self::Yes => true,
            Self::No => false,
        }
    }
}

/// `--autounmask-*` options for live `weave` / `upgrade` resolution
/// (`docs/HOOKS.md` §4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AutounmaskOptions {
    /// `--autounmask-write[=y|n]` (default `false`).
    pub(crate) write: bool,
    /// `--autounmask-continue[=y|n]` (default `Auto`).
    pub(crate) continue_mode: AutounmaskContinue,
    /// `--autounmask-license[=y|n]` (default `true`).
    pub(crate) license: bool,
    /// `--autounmask-only[=y|n]` (default `false`): perform autounmask only
    /// without building or merging packages (`_emerge/actions.py:337-340`).
    pub(crate) only: bool,
}

impl Default for AutounmaskOptions {
    fn default() -> Self {
        Self {
            write: false,
            continue_mode: AutounmaskContinue::Auto,
            license: true,
            only: false,
        }
    }
}

/// Final outcome of resolution + bounded `--autounmask-write` orchestration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AutounmaskOutcome {
    /// Resolution succeeded (initially or after 1..=8 autounmask rounds).
    /// `plan.autounmask_applied` and `plan.applied_changes` capture any writes.
    Resolved(Box<ResolvePlan>),
    /// Resolution stopped without a runnable merge plan (UNSAT,
    /// `--autounmask-continue=n`, `--ask` declined, `config-writer` failure,
    /// stagnation, round limit reached, or external `SIGINT`/`SIGTERM`).
    /// All stdout/stderr diagnostics for this path have already been emitted.
    Stop {
        /// Exit code (`1`, `130`, or `143`).
        exit_code: u8,
    },
}

/// Injectable I/O and TTY seam for deterministic unit testing of the full
/// `--autounmask-write` orchestration loop.
pub(crate) struct AutounmaskIo<'a> {
    pub(crate) is_tty: bool,
    pub(crate) stdin: &'a mut dyn BufRead,
    pub(crate) stdout: &'a mut dyn Write,
    pub(crate) stderr: &'a mut dyn Write,
    pub(crate) err_style: Style,
    pub(crate) limits: ExecLimits,
    #[cfg(test)]
    pub(crate) reload_load_opts: Option<LoadOptions>,
}

/// Semantic unit key for stagnation detection across re-solve rounds (ignoring
/// human-readable `reason` strings and decomposing multi-flag/license sets).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum ChangeUnit {
    Unmask(String),
    Keyword(String, String),
    License(String, String),
    Use(String, String),
}

fn expand_units(changes: &[ConfigChange]) -> Vec<ChangeUnit> {
    let mut out = Vec::new();
    for change in changes {
        match change {
            ConfigChange::Unmask { atom, .. } => out.push(ChangeUnit::Unmask(atom.clone())),
            ConfigChange::Keyword { atom, keyword, .. } => {
                out.push(ChangeUnit::Keyword(atom.clone(), keyword.clone()));
            }
            ConfigChange::License { atom, licenses, .. } => {
                for lic in licenses {
                    out.push(ChangeUnit::License(atom.clone(), lic.clone()));
                }
            }
            ConfigChange::Use { atom, flags, .. } => {
                for flag in flags {
                    out.push(ChangeUnit::Use(atom.clone(), flag.clone()));
                }
            }
        }
    }
    out
}

/// Resolves `request` against warm `data`, executing the full §4.2 & §4.4
/// bounded `--autounmask-write` matrix when enabled on a live run.
///
/// - Never triggers when `!options.write` or `read_only == true`.
/// - Keeps `data.repos`, `data.vdb`, and `data.binpkgs` warm in memory and
///   calls `solver.reload_config(data)` between rounds (never re-running
///   `pre-resolve` inside the loop).
/// - Fails immediately with `"--ask requires an interactive terminal"` before
///   writing anything when `ask_active && !stdin.is_terminal()`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_with_autounmask(
    solver: &SolverEngine,
    data: &mut SolverData,
    request: &ResolveRequest,
    load_ms: u64,
    options: AutounmaskOptions,
    discovery: &HookDiscovery,
    ctx: &HookContext,
    read_only: bool,
    ask_active: bool,
    output: Output,
    verbosity: Verbosity,
    color: ColorChoice,
) -> Result<AutounmaskOutcome, String> {
    let is_tty = io::stdin().is_terminal();
    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    let mut io_ctx = AutounmaskIo {
        is_tty,
        stdin: &mut stdin,
        stdout: &mut stdout,
        stderr: &mut stderr,
        err_style: Style::for_stderr(color),
        limits: ExecLimits::DEFAULT,
        #[cfg(test)]
        reload_load_opts: None,
    };
    resolve_with_autounmask_io(
        solver,
        data,
        request,
        load_ms,
        options,
        discovery,
        ctx,
        read_only,
        ask_active,
        output,
        verbosity,
        &mut io_ctx,
        || CancelSource::OsSignals,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_with_autounmask_io(
    solver: &SolverEngine,
    data: &mut SolverData,
    request: &ResolveRequest,
    load_ms: u64,
    options: AutounmaskOptions,
    discovery: &HookDiscovery,
    ctx: &HookContext,
    read_only: bool,
    ask_active: bool,
    output: Output,
    verbosity: Verbosity,
    io_ctx: &mut AutounmaskIo<'_>,
    mut make_cancel: impl FnMut() -> CancelSource,
) -> Result<AutounmaskOutcome, String> {
    let mut effective_req = request.clone();
    effective_req.autounmask_license = Some(options.license);
    effective_req.autounmask.allow_license = Some(options.license);
    let stop_exit = u8::from(!options.only);

    let mut total_load_ms = load_ms;
    let mut plan = solver.resolve_with_hydration(data, &effective_req, total_load_ms);
    if plan.is_resolved() {
        return Ok(AutounmaskOutcome::Resolved(Box::new(plan)));
    }

    // Read-only runs and runs without `--autounmask-write` NEVER write config.
    if !options.write || read_only {
        if !options.write {
            resolve_out::append_autounmask_hint(&mut plan);
        }
        emit_unsat(&plan, output, verbosity, io_ctx)?;
        return Ok(AutounmaskOutcome::Stop {
            exit_code: stop_exit,
        });
    }

    let effective_continue = options.continue_mode.effective(ask_active);
    let target_label = config_writer_target_label(discovery);
    let mut cumulative_changes: Vec<ConfigChange> = Vec::new();
    let mut applied_units: BTreeSet<ChangeUnit> = BTreeSet::new();

    for round in 1..=MAX_AUTOUNMASK_ROUNDS {
        let Some(conflict) = plan.conflict.as_ref() else {
            attach_applied(&mut plan, &cumulative_changes);
            emit_unsat(&plan, output, verbosity, io_ctx)?;
            return Ok(AutounmaskOutcome::Stop {
                exit_code: stop_exit,
            });
        };

        if !conflict.is_purely_fixable() {
            attach_applied(&mut plan, &cumulative_changes);
            emit_unsat(&plan, output, verbosity, io_ctx)?;
            return Ok(AutounmaskOutcome::Stop {
                exit_code: stop_exit,
            });
        }

        let normalized = match normalize_config_changes(conflict.config_changes.clone()) {
            Ok(list) if !list.is_empty() => list,
            Ok(_) => {
                if !cumulative_changes.is_empty() {
                    emit_stagnation_notice(
                        round.saturating_sub(1),
                        &ctx.config_root_str(),
                        io_ctx.err_style,
                        io_ctx.stderr,
                    );
                }
                attach_applied(&mut plan, &cumulative_changes);
                emit_unsat(&plan, output, verbosity, io_ctx)?;
                return Ok(AutounmaskOutcome::Stop {
                    exit_code: stop_exit,
                });
            }
            Err(contradiction) => {
                let _ = writeln!(
                    io_ctx.stderr,
                    "{} {contradiction}",
                    io_ctx.err_style.paint("31;1", "!!!")
                );
                attach_applied(&mut plan, &cumulative_changes);
                emit_unsat(&plan, output, verbosity, io_ctx)?;
                return Ok(AutounmaskOutcome::Stop {
                    exit_code: stop_exit,
                });
            }
        };

        // Stagnation guard (§4.4): abort immediately if a subsequent round yields
        // only changes already applied in an earlier round.
        let round_units = expand_units(&normalized);
        if !cumulative_changes.is_empty()
            && (round_units.is_empty() || round_units.iter().all(|u| applied_units.contains(u)))
        {
            emit_stagnation_notice(
                round - 1,
                &ctx.config_root_str(),
                io_ctx.err_style,
                io_ctx.stderr,
            );
            attach_applied(&mut plan, &cumulative_changes);
            emit_unsat(&plan, output, verbosity, io_ctx)?;
            return Ok(AutounmaskOutcome::Stop {
                exit_code: stop_exit,
            });
        }

        // Interactive `--ask` TTY check MUST fail before writing anything (§4.2).
        if ask_active {
            if !io_ctx.is_tty {
                return Err("--ask requires an interactive terminal".into());
            }
            render_proposed_changes(
                &ctx.config_root,
                &normalized,
                conflict,
                io_ctx.err_style,
                io_ctx.stderr,
            );
            let question =
                format_apply_question(normalized.len(), &target_label, effective_continue);
            if !prompt::confirm_io(&question, io_ctx.stdin, io_ctx.stderr, io_ctx.err_style)? {
                let _ = writeln!(io_ctx.stderr, "Quitting.");
                let _ = io_ctx.stderr.flush();
                return Ok(AutounmaskOutcome::Stop { exit_code: 1 });
            }
        } else if output == Output::Human {
            render_proposed_changes(
                &ctx.config_root,
                &normalized,
                conflict,
                io_ctx.err_style,
                io_ctx.stderr,
            );
        }

        // Dispatch to configured `config-writer` hook or built-in `zz-mortis`.
        let write_outcome = apply_config_changes_with(
            discovery,
            ctx,
            &normalized,
            io_ctx.err_style,
            io_ctx.stderr,
            io_ctx.limits,
            make_cancel(),
        );
        match write_outcome {
            ConfigWriteOutcome::Applied {
                target_label: applied_via,
                message,
            } => {
                for u in round_units {
                    applied_units.insert(u);
                }
                cumulative_changes = merge_applied_changes(cumulative_changes, &normalized);

                if !effective_continue {
                    attach_applied(&mut plan, &cumulative_changes);
                    emit_stopped_after_apply(
                        &plan,
                        &normalized,
                        &applied_via,
                        message.as_deref(),
                        output,
                        io_ctx,
                    )?;
                    return Ok(AutounmaskOutcome::Stop {
                        exit_code: stop_exit,
                    });
                }

                // Continuing to re-solve with warm index reuse.
                match output {
                    Output::Human => {
                        let noun = if normalized.len() == 1 {
                            "change"
                        } else {
                            "changes"
                        };
                        let detail = message
                            .as_deref()
                            .filter(|m| !m.is_empty())
                            .map(|m| format!(" ({m})"))
                            .unwrap_or_default();
                        let _ = writeln!(
                            io_ctx.stderr,
                            "{} Applied {} {noun} via {applied_via}{detail}; reloading configuration and re-solving...",
                            io_ctx.err_style.paint("32;1", ">>>"),
                            normalized.len(),
                        );
                    }
                    Output::Json => {}
                    Output::Ndjson => {
                        let line = json!({
                            "event": "autounmask_applied",
                            "changes": normalized,
                            "continued": true,
                        });
                        let _ = writeln!(io_ctx.stdout, "{line}");
                    }
                }

                let reload_ms = reload_autounmask_config(solver, data, io_ctx)?;
                total_load_ms = total_load_ms.saturating_add(reload_ms);
                plan = solver.resolve_with_hydration(data, &effective_req, total_load_ms);

                if plan.is_resolved() {
                    attach_applied(&mut plan, &cumulative_changes);
                    return Ok(AutounmaskOutcome::Resolved(Box::new(plan)));
                }
            }
            ConfigWriteOutcome::Aborted { target, message } => {
                emit_pre_hook_abort_to(output, &target, &message, io_ctx.stdout);
                return Ok(AutounmaskOutcome::Stop { exit_code: 1 });
            }
            ConfigWriteOutcome::WarnedNoFallback => {
                // §2.2 & §4.3: fall through to rendering original ConflictReport without
                // retrying or falling back to `zz-mortis`.
                attach_applied(&mut plan, &cumulative_changes);
                emit_unsat(&plan, output, verbosity, io_ctx)?;
                return Ok(AutounmaskOutcome::Stop {
                    exit_code: stop_exit,
                });
            }
            ConfigWriteOutcome::Cancelled(sig) => {
                return Ok(AutounmaskOutcome::Stop {
                    exit_code: sig.exit_code(),
                });
            }
        }
    }

    // Round limit exhausted (still UNSAT after round MAX_AUTOUNMASK_ROUNDS).
    let _ = writeln!(
        io_ctx.stderr,
        "{} --autounmask-write reached the maximum limit of {MAX_AUTOUNMASK_ROUNDS} rounds; resolution is still unsatisfiable.",
        io_ctx.err_style.paint("31;1", "!!!")
    );
    attach_applied(&mut plan, &cumulative_changes);
    emit_unsat(&plan, output, verbosity, io_ctx)?;
    Ok(AutounmaskOutcome::Stop {
        exit_code: stop_exit,
    })
}

fn reload_autounmask_config(
    solver: &SolverEngine,
    data: &mut SolverData,
    io_ctx: &AutounmaskIo<'_>,
) -> Result<u64, String> {
    #[cfg(test)]
    if let Some(ref load_opts) = io_ctx.reload_load_opts {
        let t0 = std::time::Instant::now();
        data.config = PortageConfig::load(load_opts)
            .map_err(|e| format!("reload config after autounmask: {e}"))?;
        return Ok(t0.elapsed().as_millis() as u64);
    }
    #[cfg(not(test))]
    let _ = io_ctx;
    solver
        .reload_config(data)
        .map_err(|e| format!("reload config after autounmask: {e}"))
}

fn attach_applied(plan: &mut ResolvePlan, cumulative: &[ConfigChange]) {
    if !cumulative.is_empty() {
        plan.autounmask_applied = true;
        plan.applied_changes = cumulative.to_vec();
    }
}

fn merge_applied_changes(
    mut existing: Vec<ConfigChange>,
    added: &[ConfigChange],
) -> Vec<ConfigChange> {
    existing.extend(added.iter().cloned());
    match normalize_config_changes(existing.clone()) {
        Ok(merged) => merged,
        Err(_) => {
            existing.sort();
            existing.dedup();
            existing
        }
    }
}

/// Formats the exact `[Yes/No]` confirmation question per `docs/HOOKS.md` §4.2.
pub(crate) fn format_apply_question(
    count: usize,
    target_label: &str,
    effective_continue: bool,
) -> String {
    let noun = if count == 1 { "change" } else { "changes" };
    let cont = if effective_continue {
        " and continue"
    } else {
        ""
    };
    format!("Apply {count} {noun} via {target_label}{cont}?")
}

/// Renders proposed configuration changes to `stderr`, including explicit
/// legal-terms notice for `License` entries and prominent warnings for any
/// `|| ( ... )` license disjunction alternatives (`docs/HOOKS.md` §4.1 & §4.2).
pub(crate) fn render_proposed_changes(
    config_root: &Path,
    changes: &[ConfigChange],
    conflict: &ConflictReport,
    style: Style,
    out: &mut (impl Write + ?Sized),
) {
    let _ = writeln!(
        out,
        "{}",
        style.paint(
            "36;1",
            "The following Portage configuration changes are necessary to proceed:"
        )
    );

    let mut current_header: Option<PathBuf> = None;
    let mut has_license = false;

    for change in changes {
        let header = display_target_path(config_root, change);
        let (line, reason) = match change {
            ConfigChange::Unmask { atom, reason } => (atom.clone(), reason.as_deref()),
            ConfigChange::Keyword {
                atom,
                keyword,
                reason,
            } => (format!("{atom} {keyword}"), reason.as_deref()),
            ConfigChange::License {
                atom,
                licenses,
                reason,
            } => {
                has_license = true;
                (format!("{atom} {}", licenses.join(" ")), reason.as_deref())
            }
            ConfigChange::Use {
                atom,
                flags,
                reason,
            } => (format!("{atom} {}", flags.join(" ")), reason.as_deref()),
        };
        if current_header.as_ref() != Some(&header) {
            let _ = writeln!(
                out,
                "  {}",
                style.paint("33;1", &format!("# {}", header.display()))
            );
            current_header = Some(header);
        }
        match reason {
            Some(r) if !r.is_empty() => {
                let _ = writeln!(
                    out,
                    "  {}  {}",
                    style.paint("32;1", &line),
                    style.paint("2", &format!("# {r}"))
                );
            }
            _ => {
                let _ = writeln!(out, "  {}", style.paint("32;1", &line));
            }
        }
    }

    if has_license {
        let _ = writeln!(
            out,
            "{} {}",
            style.paint("33;1", "!!!"),
            style.paint(
                "33;1",
                "LICENSE NOTICE: Accepting the license(s) above agrees to their legal terms (pass --autounmask-license=n to require manual configuration)."
            )
        );
    }

    for alt in &conflict.license_alternatives {
        let _ = writeln!(
            out,
            "{}",
            resolve_out::format_license_alternative(alt, style)
        );
    }
}

fn emit_stagnation_notice(
    after_round: usize,
    config_root: &str,
    style: Style,
    out: &mut dyn Write,
) {
    let etc_portage = if config_root == "/" {
        "/etc/portage".to_owned()
    } else {
        format!("{config_root}/etc/portage")
    };
    let _ = writeln!(
        out,
        "{} --autounmask-write stagnated after round {after_round}: proposed configuration changes were already applied in an earlier round.\n  Common causes:\n    1. A config-writer hook returned {{\"ok\": true}} without materializing changes under {etc_portage}.\n    2. Environment variables (USE, ACCEPT_KEYWORDS, ACCEPT_LICENSE) are shadowing /etc/portage/package.*.\n    3. A lexicographically later file in /etc/portage/package.<type>/ is overriding zz-mortis.",
        style.paint("31;1", "!!!")
    );
}

fn emit_stopped_after_apply(
    plan: &ResolvePlan,
    round_changes: &[ConfigChange],
    applied_via: &str,
    message: Option<&str>,
    output: Output,
    io_ctx: &mut AutounmaskIo<'_>,
) -> Result<(), String> {
    match output {
        Output::Human => {
            let noun = if round_changes.len() == 1 {
                "change"
            } else {
                "changes"
            };
            let detail = message
                .filter(|m| !m.is_empty())
                .map(|m| format!(" ({m})"))
                .unwrap_or_default();
            let _ = writeln!(
                io_ctx.stderr,
                "{} Applied {} {noun} via {applied_via}{detail}.",
                io_ctx.err_style.paint("32;1", ">>>"),
                round_changes.len(),
            );
            let _ = writeln!(
                io_ctx.stderr,
                "{} re-run the command to resolve with the updated configuration (or pass --autounmask-continue=y).",
                io_ctx.err_style.paint("36;1", "hint:")
            );
        }
        Output::Json => {
            let text = serde_json::to_string_pretty(plan).map_err(|e| e.to_string())?;
            let _ = writeln!(io_ctx.stdout, "{text}");
        }
        Output::Ndjson => {
            let line = json!({
                "event": "autounmask_applied",
                "changes": round_changes,
                "continued": false,
                "plan": plan,
            });
            let _ = writeln!(io_ctx.stdout, "{line}");
        }
    }
    Ok(())
}

fn emit_unsat(
    plan: &ResolvePlan,
    output: Output,
    verbosity: Verbosity,
    io_ctx: &mut AutounmaskIo<'_>,
) -> Result<(), String> {
    match output {
        Output::Human => {
            resolve_out::write_unsat_human(plan, verbosity, io_ctx.err_style, io_ctx.stderr);
        }
        Output::Json => {
            let text = serde_json::to_string_pretty(plan).map_err(|e| e.to_string())?;
            let _ = writeln!(io_ctx.stdout, "{text}");
        }
        Output::Ndjson => {
            let line = json!({"event": "unsat", "plan": plan});
            let _ = writeln!(io_ctx.stdout, "{line}");
        }
    }
    Ok(())
}
