//! Resilient interactive confirmation prompts (`-a` / `--ask`) and non-root
//! `--pretend` fallback preflight.
//!
//! Preserves Gentoo `emerge` muscle memory (`[Yes/No]`, Enter/`y`/`yes` = Yes,
//! `n`/`no`/EOF = No), re-prompts on unrecognized input instead of silently
//! aborting, offers the classic `emerge` interactive `--pretend` fallback when
//! a live mutating command lacks write permissions on a TTY, and on
//! `weave`/`upgrade` prompts supports non-intrusive inline inspect keys (`v`
//! toggle verbose USE, `t` show dependency tree, `?` help).

use std::collections::HashSet;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::Path;

use mortis_plan::{ActionKind, DepEdgeKind, ResolvePlan};
use mortis_store::lock::is_path_writable;

use crate::args::Verbosity;
use crate::output::{ColorChoice, Style};
use crate::resolve_out;

const SUPERUSER_NOTICE: &str = "This action requires superuser access...";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WritePreflight {
    Writable,
    Pretend,
    Aborted,
}

#[derive(Clone, Copy)]
struct PreflightCtx {
    writable: bool,
    is_tty: bool,
    human_output: bool,
    explicit_no_ask: bool,
}

/// Checks upfront write permissions for `target` before a live mutating
/// command (`weave`/`upgrade`, `prune`, `--deselect`).
///
/// - If `target` is writable, returns `Ok(true)`.
/// - If `target` is read-only and an interactive TTY prompt is eligible
///   (`stdin` & `stderr` are terminals, `human_output` is `true`, and neither
///   `-y`/`--yes` nor `--ask=n` was passed), prompts to add `--pretend`:
///   - `Yes` enables `*pretend`, disables `*ask`, and returns `Ok(true)`.
///   - `No` / EOF prints `Quitting.` to stderr and returns `Ok(false)`.
/// - Otherwise returns the permission error immediately.
pub(crate) fn preflight_writable(
    target: &Path,
    pretend: &mut bool,
    ask: &mut bool,
    human_output: bool,
    explicit_ask: bool,
    color: ColorChoice,
) -> Result<bool, String> {
    preflight_writable_with_flag(
        target,
        "--pretend",
        pretend,
        ask,
        human_output,
        explicit_ask,
        color,
    )
}

/// Checks upfront write permissions for `target` and offers `preview_flag`
/// (e.g. `"--pretend"` or `"--dry-run"`) interactively on a TTY.
pub(crate) fn preflight_writable_with_flag(
    target: &Path,
    preview_flag: &str,
    pretend: &mut bool,
    ask: &mut bool,
    human_output: bool,
    explicit_ask: bool,
    color: ColorChoice,
) -> Result<bool, String> {
    if is_path_writable(target) {
        return Ok(true);
    }
    let ctx = PreflightCtx {
        writable: false,
        is_tty: io::stdin().is_terminal() && io::stderr().is_terminal(),
        human_output,
        explicit_no_ask: explicit_ask && !*ask,
    };
    let mut stdin = io::stdin().lock();
    let mut stderr = io::stderr().lock();
    match run_write_preflight(
        target,
        preview_flag,
        ctx,
        &mut stdin,
        &mut stderr,
        Style::for_stderr(color),
    )? {
        WritePreflight::Writable => Ok(true),
        WritePreflight::Pretend => {
            *pretend = true;
            *ask = false;
            Ok(true)
        }
        WritePreflight::Aborted => Ok(false),
    }
}

fn run_write_preflight(
    target: &Path,
    preview_flag: &str,
    ctx: PreflightCtx,
    input: &mut impl BufRead,
    err_out: &mut impl Write,
    err_style: Style,
) -> Result<WritePreflight, String> {
    if ctx.writable {
        return Ok(WritePreflight::Writable);
    }
    if !ctx.is_tty || !ctx.human_output || ctx.explicit_no_ask {
        return Err(format!(
            "insufficient permissions to modify {} (try running with sudo or {preview_flag})",
            target.display()
        ));
    }
    let _ = writeln!(err_out, "{}", err_style.paint("33;1", SUPERUSER_NOTICE));
    let question = format!("Would you like to add {preview_flag} to options?");
    let mut sink = io::sink();
    if run_confirm(
        &question,
        false,
        None,
        input,
        err_out,
        &mut sink,
        err_style,
        Style::new(false),
    )? {
        Ok(WritePreflight::Pretend)
    } else {
        let _ = writeln!(err_out, "Quitting.");
        let _ = err_out.flush();
        Ok(WritePreflight::Aborted)
    }
}

/// Interactive confirmation prompt for operations without a merge plan
/// (`prune`, `--deselect`).
///
/// Enter/`y`/`yes` -> `Ok(true)`, `n`/`no`/EOF -> `Ok(false)`. Unrecognized
/// input prints a hint and re-prompts.
pub(crate) fn confirm(question: &str, color: ColorChoice) -> Result<bool, String> {
    if !io::stdin().is_terminal() {
        return Err("--ask requires an interactive terminal".into());
    }
    let mut stdin = io::stdin().lock();
    let mut stderr = io::stderr().lock();
    confirm_io(question, &mut stdin, &mut stderr, Style::for_stderr(color))
}

/// Testable `[Yes/No]` confirmation prompt over injectable `BufRead`/`Write`
/// streams (Enter/`y`/`yes` = Yes, `n`/`no`/EOF = No, re-prompts on typos).
pub(crate) fn confirm_io(
    question: &str,
    input: &mut (impl BufRead + ?Sized),
    err_out: &mut (impl Write + ?Sized),
    style: Style,
) -> Result<bool, String> {
    let mut sink = io::sink();
    run_confirm(
        question,
        true,
        None,
        input,
        err_out,
        &mut sink,
        style,
        Style::new(false),
    )
}

/// Interactive confirmation prompt for `weave` / `upgrade` with inline inspect
/// keys (`v` toggle verbose USE details, `t` compact plan dependency tree,
/// `?` 1-line key legend) before deciding.
pub(crate) fn confirm_plan(
    question: &str,
    plan: &ResolvePlan,
    initial_verbosity: Verbosity,
    color: ColorChoice,
) -> Result<bool, String> {
    if !io::stdin().is_terminal() {
        return Err("--ask requires an interactive terminal".into());
    }
    let mut stdin = io::stdin().lock();
    let mut stderr = io::stderr().lock();
    let mut stdout = io::stdout().lock();
    run_confirm(
        question,
        true,
        Some((plan, initial_verbosity)),
        &mut stdin,
        &mut stderr,
        &mut stdout,
        Style::for_stderr(color),
        Style::for_stdout(color),
    )
}

fn format_prompt_line(question: &str, leading_newline: bool, style: Style) -> String {
    let lead = if leading_newline { "\n" } else { "" };
    format!(
        "{lead}{} [{}/{}] ",
        style.paint("1", question),
        style.paint("32;1", "Yes"),
        style.paint("31;1", "No"),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParsedInput {
    Yes,
    No,
    ToggleVerbose,
    ShowTree,
    ShowHelp,
    Unknown,
}

fn classify_input(raw: &str, allow_inspect: bool) -> ParsedInput {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "y" | "yes" => ParsedInput::Yes,
        "n" | "no" => ParsedInput::No,
        "v" if allow_inspect => ParsedInput::ToggleVerbose,
        "t" if allow_inspect => ParsedInput::ShowTree,
        "?" if allow_inspect => ParsedInput::ShowHelp,
        _ => ParsedInput::Unknown,
    }
}

#[allow(clippy::too_many_arguments)]
fn run_confirm(
    question: &str,
    leading_newline: bool,
    plan_ctx: Option<(&ResolvePlan, Verbosity)>,
    input: &mut (impl BufRead + ?Sized),
    err_out: &mut (impl Write + ?Sized),
    std_out: &mut (impl Write + ?Sized),
    err_style: Style,
    out_style: Style,
) -> Result<bool, String> {
    let prompt = format_prompt_line(question, leading_newline, err_style);
    let allow_inspect = plan_ctx.is_some();
    let mut verbosity = plan_ctx.map_or(Verbosity::Normal, |(_, v)| v);
    let mut line = String::new();

    loop {
        let _ = write!(err_out, "{prompt}");
        let _ = err_out.flush();
        line.clear();
        if input.read_line(&mut line).map_err(|e| e.to_string())? == 0 {
            return Ok(false);
        }
        match classify_input(&line, allow_inspect) {
            ParsedInput::Yes => return Ok(true),
            ParsedInput::No => return Ok(false),
            ParsedInput::ShowHelp => {
                let _ = writeln!(
                    err_out,
                    "{}",
                    err_style.paint(
                        "2",
                        "Keys: [Enter/y] yes, [n] no, [v] toggle verbose USE, [t] show dependency tree, [?] help",
                    )
                );
            }
            ParsedInput::ToggleVerbose => {
                verbosity = match verbosity {
                    Verbosity::Verbose => Verbosity::Normal,
                    Verbosity::Normal | Verbosity::Quiet => Verbosity::Verbose,
                };
                if let Some((plan, _)) = plan_ctx {
                    let _ = write!(
                        std_out,
                        "\n{}",
                        resolve_out::format_plan_with(plan, verbosity, out_style)
                    );
                    let _ = std_out.flush();
                }
            }
            ParsedInput::ShowTree => {
                if let Some((plan, _)) = plan_ctx {
                    let _ = write!(std_out, "\n{}", format_plan_tree(plan, out_style));
                    let _ = std_out.flush();
                }
            }
            ParsedInput::Unknown => {
                let trimmed = line.trim();
                let hint = if allow_inspect {
                    "Enter Yes/No (or v/t/?)."
                } else {
                    "Please enter 'Yes' or 'No'."
                };
                let _ = writeln!(
                    err_out,
                    "{} Sorry, response '{trimmed}' not understood. {hint}",
                    err_style.paint("33;1", "!!!")
                );
            }
        }
    }
}

fn dep_kind_label(kind: DepEdgeKind) -> &'static str {
    match kind {
        DepEdgeKind::Bdepend => "BDEPEND",
        DepEdgeKind::Depend => "DEPEND",
        DepEdgeKind::Idepend => "IDEPEND",
        DepEdgeKind::Rdepend => "RDEPEND",
        DepEdgeKind::Pdepend => "PDEPEND",
        DepEdgeKind::HardBlocker => "HARD-BLOCKER",
        DepEdgeKind::SoftBlocker => "SOFT-BLOCKER",
    }
}

/// Renders a compact dependency tree from `plan.actions[*].deps`.
pub(crate) fn format_plan_tree(plan: &ResolvePlan, style: Style) -> String {
    let n = plan.actions.len();
    if n == 0 {
        return "Dependency tree: (empty plan)\n".to_owned();
    }
    let mut has_parent = vec![false; n];
    for a in &plan.actions {
        for dep in &a.deps {
            if dep.target_index < n {
                has_parent[dep.target_index] = true;
            }
        }
    }
    let mut roots: Vec<usize> = (0..n).filter(|&i| !has_parent[i]).collect();
    if roots.is_empty() {
        roots = (0..n).filter(|&i| plan.actions[i].in_world).collect();
    }
    if roots.is_empty() {
        roots = (0..n).collect();
    }
    // Show explicit/world roots first, then remaining top-level nodes.
    roots.sort_by_key(|&i| (!plan.actions[i].in_world, i));

    let mut out = format!(
        "{} ({} package{}):\n",
        style.paint("1", "Dependency tree"),
        n,
        if n == 1 { "" } else { "s" }
    );
    let mut expanded = HashSet::new();
    for root in roots {
        let mut stack = HashSet::new();
        render_tree_node(
            plan,
            root,
            "",
            None,
            true,
            true,
            &mut stack,
            &mut expanded,
            style,
            &mut out,
        );
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn render_tree_node(
    plan: &ResolvePlan,
    idx: usize,
    prefix: &str,
    edge_kind: Option<DepEdgeKind>,
    is_root: bool,
    is_last: bool,
    stack: &mut HashSet<usize>,
    expanded: &mut HashSet<usize>,
    style: Style,
    out: &mut String,
) {
    let action = &plan.actions[idx];
    let color = match action.kind {
        ActionKind::Binpkg => "35",
        ActionKind::Uninstall => "31",
        ActionKind::Ebuild => {
            if action.in_world {
                "32;1"
            } else {
                "32"
            }
        }
    };
    let branch = if is_root {
        String::new()
    } else if is_last {
        style.paint("2", "└─ ")
    } else {
        style.paint("2", "├─ ")
    };
    let kind_suffix = edge_kind
        .map(|k| format!(" {}", style.paint("2", &format!("({})", dep_kind_label(k)))))
        .unwrap_or_default();

    let in_cycle = !stack.insert(idx);
    let already = !in_cycle && !expanded.insert(idx);
    let marker = if in_cycle {
        format!(" {}", style.paint("33", "[cycle]"))
    } else if already && !action.deps.is_empty() {
        format!(" {}", style.paint("2", "(already shown)"))
    } else {
        String::new()
    };
    out.push_str(&format!(
        "{prefix}{branch}{}{kind_suffix}{marker}\n",
        style.paint(color, &action.cpv)
    ));
    if in_cycle || already {
        if !in_cycle {
            stack.remove(&idx);
        }
        return;
    }

    // Deduplicate multiple edge kinds to the same child target for readability.
    let mut children: Vec<(usize, DepEdgeKind)> = Vec::new();
    let mut seen_child: HashSet<usize> = HashSet::new();
    for dep in &action.deps {
        if dep.target_index >= plan.actions.len() || dep.target_index == idx {
            continue;
        }
        if seen_child.insert(dep.target_index) {
            children.push((dep.target_index, dep.kind));
        }
    }

    let child_prefix = if is_root {
        "  ".to_owned()
    } else if is_last {
        format!("{prefix}   ")
    } else {
        format!("{prefix}{}", style.paint("2", "│  "))
    };
    let len = children.len();
    for (pos, (child_idx, kind)) in children.into_iter().enumerate() {
        render_tree_node(
            plan,
            child_idx,
            &child_prefix,
            Some(kind),
            false,
            pos + 1 == len,
            stack,
            expanded,
            style,
            out,
        );
    }
    stack.remove(&idx);
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use mortis_plan::{
        ChangeKind, PlannedAction, PlannedDep, ResolveStats, ResolveStatus, SCHEMA_VERSION,
        UseFlagState,
    };

    use super::*;

    const PLAIN: Style = Style::new(false);
    const ANSI: Style = Style::new(true);

    fn sample_plan() -> ResolvePlan {
        let action = |cpv: &str, in_world: bool, deps: Vec<PlannedDep>| PlannedAction {
            kind: ActionKind::Ebuild,
            change: ChangeKind::New,
            cpv: cpv.into(),
            old_cpv: None,
            old_repo: None,
            slot: "0".into(),
            subslot: None,
            repo: Some("gentoo".into()),
            binhost: None,
            is_remote_binpkg: false,
            build_id: None,
            use_flags: vec![UseFlagState {
                name: "ssl".into(),
                enabled: true,
                changed: false,
                added: false,
                removed: false,
                forced: false,
                masked: false,
            }],
            download_size: 0,
            keyword_tag: None,
            in_world,
            in_system: false,
            defined_phases: Vec::new(),
            ebuild_path: None,
            deps,
        };
        ResolvePlan {
            schema_version: SCHEMA_VERSION,
            status: ResolveStatus::Resolved,
            actions: vec![
                action("dev-libs/gamma-1.0", false, Vec::new()),
                action(
                    "dev-libs/beta-2.0",
                    false,
                    vec![PlannedDep {
                        target_index: 0,
                        kind: DepEdgeKind::Depend,
                        satisfied_by_vdb: false,
                    }],
                ),
                action(
                    "app-misc/alpha-1.0",
                    true,
                    vec![PlannedDep {
                        target_index: 1,
                        kind: DepEdgeKind::Rdepend,
                        satisfied_by_vdb: false,
                    }],
                ),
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
        }
    }

    #[test]
    fn confirm_prompt_matches_emerge_defaults_and_reprompts_on_typos() {
        let plain = format_prompt_line("Would you like to merge these packages?", true, PLAIN);
        assert_eq!(plain, "\nWould you like to merge these packages? [Yes/No] ");
        assert!(!plain.contains('\x1b'));
        let ansi = format_prompt_line("Would you like to unmerge these packages?", true, ANSI);
        assert!(ansi.contains("\x1b[32;1mYes\x1b[0m"), "{ansi}");
        assert!(ansi.contains("\x1b[31;1mNo\x1b[0m"), "{ansi}");

        for yes in ["\n", "y\n", "Y\n", "yes\n", "YES\n"] {
            let mut input = Cursor::new(yes);
            let mut err = Vec::new();
            let mut out = Vec::new();
            assert!(
                run_confirm(
                    "Proceed?", true, None, &mut input, &mut err, &mut out, PLAIN, PLAIN
                )
                .unwrap(),
                "{yes:?}"
            );
        }
        for no in ["", "n\n", "no\n", "NO\n"] {
            let mut input = Cursor::new(no);
            let mut err = Vec::new();
            let mut out = Vec::new();
            assert!(
                !run_confirm(
                    "Proceed?", true, None, &mut input, &mut err, &mut out, PLAIN, PLAIN
                )
                .unwrap(),
                "{no:?}"
            );
        }

        // Unrecognized input re-prompts instead of aborting silently.
        let mut input = Cursor::new("ye\nmaybe\ny\n");
        let mut err = Vec::new();
        let mut out = Vec::new();
        let ok = run_confirm(
            "Proceed?", true, None, &mut input, &mut err, &mut out, PLAIN, PLAIN,
        )
        .unwrap();
        assert!(ok);
        let err_s = String::from_utf8(err).unwrap();
        assert!(err_s.contains("response 'ye' not understood"), "{err_s}");
        assert!(err_s.contains("response 'maybe' not understood"), "{err_s}");
        assert_eq!(err_s.matches("[Yes/No]").count(), 3, "{err_s}");
    }

    #[test]
    fn plan_prompt_supports_inline_inspect_keys_and_reprompts() {
        let plan = sample_plan();
        let mut input = Cursor::new("?\nv\nt\nfoo\nn\n");
        let mut err = Vec::new();
        let mut out = Vec::new();
        let ok = run_confirm(
            "Would you like to merge these packages?",
            true,
            Some((&plan, Verbosity::Normal)),
            &mut input,
            &mut err,
            &mut out,
            PLAIN,
            PLAIN,
        )
        .unwrap();
        assert!(!ok);
        let err_s = String::from_utf8(err).unwrap();
        let out_s = String::from_utf8(out).unwrap();
        assert!(err_s.contains("[v] toggle verbose USE"), "{err_s}");
        assert!(err_s.contains("response 'foo' not understood"), "{err_s}");
        assert_eq!(err_s.matches("[Yes/No]").count(), 5, "{err_s}");
        // `v` toggled from Normal -> Verbose and rendered full USE="ssl".
        assert!(out_s.contains("USE=\"ssl\""), "{out_s}");
        // `t` rendered the compact dependency tree.
        assert!(out_s.contains("Dependency tree (3 packages):"), "{out_s}");
        assert!(out_s.contains("app-misc/alpha-1.0"), "{out_s}");
        assert!(out_s.contains("dev-libs/beta-2.0 (RDEPEND)"), "{out_s}");
        assert!(out_s.contains("dev-libs/gamma-1.0 (DEPEND)"), "{out_s}");
    }

    #[test]
    fn write_preflight_offers_pretend_on_interactive_tty_and_honors_styling() {
        let target = Path::new("/var/db/pkg");
        let tty_ctx = PreflightCtx {
            writable: false,
            is_tty: true,
            human_output: true,
            explicit_no_ask: false,
        };

        // Writable path skips prompting and emits nothing.
        let mut err = Vec::new();
        let writable_ctx = PreflightCtx {
            writable: true,
            ..tty_ctx
        };
        assert_eq!(
            run_write_preflight(
                target,
                "--pretend",
                writable_ctx,
                &mut Cursor::new(""),
                &mut err,
                PLAIN
            )
            .unwrap(),
            WritePreflight::Writable
        );
        assert!(err.is_empty());

        // Enter / y / yes switch to Pretend with exact emerge wording and zero ANSI under PLAIN.
        for reply in ["\n", "y\n", "yes\n", "YES\n"] {
            let mut err = Vec::new();
            let res = run_write_preflight(
                target,
                "--pretend",
                tty_ctx,
                &mut Cursor::new(reply),
                &mut err,
                PLAIN,
            )
            .unwrap();
            assert_eq!(res, WritePreflight::Pretend, "reply={reply:?}");
            let s = String::from_utf8(err).unwrap();
            assert_eq!(
                s,
                "This action requires superuser access...\nWould you like to add --pretend to options? [Yes/No] "
            );
            assert!(!s.contains('\x1b'));
        }

        // Custom preview flag (`--dry-run` for `mortis sync`).
        let mut err_dry = Vec::new();
        assert_eq!(
            run_write_preflight(
                target,
                "--dry-run",
                tty_ctx,
                &mut Cursor::new("y\n"),
                &mut err_dry,
                PLAIN
            )
            .unwrap(),
            WritePreflight::Pretend
        );
        assert_eq!(
            String::from_utf8(err_dry).unwrap(),
            "This action requires superuser access...\nWould you like to add --dry-run to options? [Yes/No] "
        );

        // ANSI style colors the notice and [Yes/No] choices cleanly.
        let mut err_ansi = Vec::new();
        assert_eq!(
            run_write_preflight(
                target,
                "--pretend",
                tty_ctx,
                &mut Cursor::new("y\n"),
                &mut err_ansi,
                ANSI
            )
            .unwrap(),
            WritePreflight::Pretend
        );
        let ansi_s = String::from_utf8(err_ansi).unwrap();
        assert!(
            ansi_s.contains("\x1b[33;1mThis action requires superuser access...\x1b[0m\n"),
            "{ansi_s:?}"
        );
        assert!(ansi_s.contains("\x1b[32;1mYes\x1b[0m"), "{ansi_s:?}");
        assert!(ansi_s.contains("\x1b[31;1mNo\x1b[0m"), "{ansi_s:?}");

        // Invalid input re-prompts without extra blank lines before accepting Yes.
        let mut err_reprompt = Vec::new();
        assert_eq!(
            run_write_preflight(
                target,
                "--pretend",
                tty_ctx,
                &mut Cursor::new("bogus\ny\n"),
                &mut err_reprompt,
                PLAIN
            )
            .unwrap(),
            WritePreflight::Pretend
        );
        let rep = String::from_utf8(err_reprompt).unwrap();
        assert!(rep.contains("response 'bogus' not understood"), "{rep}");
        assert_eq!(rep.matches("[Yes/No]").count(), 2, "{rep}");

        // n / no / EOF abort cleanly with Quitting.
        for reply in ["n\n", "no\n", ""] {
            let mut err_no = Vec::new();
            let res = run_write_preflight(
                target,
                "--pretend",
                tty_ctx,
                &mut Cursor::new(reply),
                &mut err_no,
                PLAIN,
            )
            .unwrap();
            assert_eq!(res, WritePreflight::Aborted, "reply={reply:?}");
            let s = String::from_utf8(err_no).unwrap();
            assert!(s.ends_with("Quitting.\n"), "{s:?}");
        }
    }

    #[test]
    fn write_preflight_fails_fast_when_non_tty_json_or_explicit_no_ask() {
        let target = Path::new("/var/db/pkg");
        for ctx in [
            PreflightCtx {
                writable: false,
                is_tty: false,
                human_output: true,
                explicit_no_ask: false,
            },
            PreflightCtx {
                writable: false,
                is_tty: true,
                human_output: false,
                explicit_no_ask: false,
            },
            PreflightCtx {
                writable: false,
                is_tty: true,
                human_output: true,
                explicit_no_ask: true,
            },
        ] {
            let mut err = Vec::new();
            let msg = run_write_preflight(
                target,
                "--pretend",
                ctx,
                &mut Cursor::new("y\n"),
                &mut err,
                PLAIN,
            )
            .unwrap_err();
            assert!(
                msg.contains("insufficient permissions to modify /var/db/pkg"),
                "{msg}"
            );
            assert!(err.is_empty(), "must not print prompt when suppressed");
        }
        let mut err_dry = Vec::new();
        let dry_msg = run_write_preflight(
            Path::new("/var/db/repos/gentoo"),
            "--dry-run",
            PreflightCtx {
                writable: false,
                is_tty: false,
                human_output: true,
                explicit_no_ask: false,
            },
            &mut Cursor::new(""),
            &mut err_dry,
            PLAIN,
        )
        .unwrap_err();
        assert!(
            dry_msg.contains("insufficient permissions to modify /var/db/repos/gentoo")
                && dry_msg.contains("--dry-run"),
            "{dry_msg}"
        );
    }
}
