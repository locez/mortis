//! Resilient interactive confirmation prompts (`-a` / `--ask`).
//!
//! Preserves Gentoo `emerge` muscle memory (`[Yes/No]`, Enter/`y`/`yes` = Yes,
//! `n`/`no`/EOF = No), re-prompts on unrecognized input instead of silently
//! aborting, and on `weave`/`upgrade` prompts supports non-intrusive inline
//! inspect keys (`v` toggle verbose USE, `t` show dependency tree, `?` help).

use std::collections::HashSet;
use std::io::{self, BufRead, IsTerminal, Write};

use mortis_plan::{ActionKind, DepEdgeKind, ResolvePlan};

use crate::args::Verbosity;
use crate::output::{ColorChoice, Style};
use crate::resolve_out;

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
    let mut stdout = io::stdout().lock();
    run_confirm(
        question,
        None,
        &mut stdin,
        &mut stderr,
        &mut stdout,
        Style::for_stderr(color),
        Style::for_stdout(color),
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
        Some((plan, initial_verbosity)),
        &mut stdin,
        &mut stderr,
        &mut stdout,
        Style::for_stderr(color),
        Style::for_stdout(color),
    )
}

fn format_prompt_line(question: &str, style: Style) -> String {
    format!(
        "\n{} [{}/{}] ",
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

fn run_confirm(
    question: &str,
    plan_ctx: Option<(&ResolvePlan, Verbosity)>,
    input: &mut impl BufRead,
    err_out: &mut impl Write,
    std_out: &mut impl Write,
    err_style: Style,
    out_style: Style,
) -> Result<bool, String> {
    let prompt = format_prompt_line(question, err_style);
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
        }
    }

    #[test]
    fn confirm_prompt_matches_emerge_defaults_and_reprompts_on_typos() {
        let plain = format_prompt_line("Would you like to merge these packages?", PLAIN);
        assert_eq!(plain, "\nWould you like to merge these packages? [Yes/No] ");
        assert!(!plain.contains('\x1b'));
        let ansi = format_prompt_line("Would you like to unmerge these packages?", ANSI);
        assert!(ansi.contains("\x1b[32;1mYes\x1b[0m"), "{ansi}");
        assert!(ansi.contains("\x1b[31;1mNo\x1b[0m"), "{ansi}");

        for yes in ["\n", "y\n", "Y\n", "yes\n", "YES\n"] {
            let mut input = Cursor::new(yes);
            let mut err = Vec::new();
            let mut out = Vec::new();
            assert!(
                run_confirm(
                    "Proceed?", None, &mut input, &mut err, &mut out, PLAIN, PLAIN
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
                    "Proceed?", None, &mut input, &mut err, &mut out, PLAIN, PLAIN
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
            "Proceed?", None, &mut input, &mut err, &mut out, PLAIN, PLAIN,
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
}
