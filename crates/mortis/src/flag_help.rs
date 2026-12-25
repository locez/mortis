//! Help text renderer generated strictly from `flag_spec::{SUBCOMMANDS, FLAGS}`.

use std::fmt::Write as _;

use crate::flag_spec::{FLAGS, FlagSpec, HelpTopic, SHELL_VALUES, SUBCOMMANDS, Section};

/// Renders aligned help text for top-level `mortis --help` (`None`) or a
/// specific subcommand (`Some(topic)`), strictly from `SUBCOMMANDS` & `FLAGS`.
pub(crate) fn render_help(topic: Option<HelpTopic>) -> String {
    let mut out = String::new();
    match topic {
        None => {
            for (i, sub) in SUBCOMMANDS.iter().enumerate() {
                let pfx = if i == 0 {
                    "Usage: mortis "
                } else {
                    "       mortis "
                };
                let _ = writeln!(out, "{pfx}{}", sub.usage);
                if sub.topic == HelpTopic::Fetch {
                    let _ = writeln!(out, "       mortis fetch [OPTIONS] --plan <file.json|->");
                }
            }
            let _ = writeln!(
                out,
                "       mortis -pvuDN <targets...>    (emerge shorthand -> weave)"
            );
            let _ = writeln!(
                out,
                "       mortis -pc / -ac [targets...] (emerge shorthand -> prune)"
            );
            let _ = writeln!(
                out,
                "       mortis --deselect <atoms...>  (remove atoms from @world)\n"
            );
            let _ = writeln!(out, "Subcommands:");
            for sub in SUBCOMMANDS {
                let _ = writeln!(out, "  {:<20}  {}", sub.name, sub.help);
            }
            render_section(
                &mut out,
                "Solver options (inherits EMERGE_DEFAULT_OPTS unless --ignore-default-opts):",
                Section::Solver,
                u8::MAX,
            );
            render_section(
                &mut out,
                "Weave / Upgrade / Prune execution options:",
                Section::Weave,
                u8::MAX,
            );
            render_section(
                &mut out,
                "Prune (-c/--depclean) options:",
                Section::Prune,
                u8::MAX,
            );
            render_section(&mut out, "Fetch options:", Section::Fetch, u8::MAX);
            render_section(&mut out, "Common:", Section::Common, u8::MAX);
            out.push_str(
                "\nExit status: 0 ok, 1 error/unsat, 2 usage, 3 manual fetch required\n\
                 (RESTRICT=fetch), 4 verification failure.",
            );
        }
        Some(HelpTopic::Deselect) => {
            let _ = writeln!(out, "Usage: mortis --deselect [OPTIONS] <atoms...>");
            let _ = writeln!(
                out,
                "\nRemove matching atoms from @world (/var/lib/portage/world) without unmerging"
            );
            let scope = HelpTopic::Deselect.scope();
            render_section(&mut out, "Execution options:", Section::Weave, scope);
            render_section(
                &mut out,
                "Root / output options (inherits EMERGE_DEFAULT_OPTS unless --ignore-default-opts):",
                Section::Solver,
                scope,
            );
            render_section(&mut out, "Common:", Section::Common, scope);
        }
        Some(t) => {
            let sub = SUBCOMMANDS.iter().find(|s| s.topic == t).unwrap();
            let _ = writeln!(out, "Usage: mortis {}", sub.usage);
            if t == HelpTopic::Fetch {
                let _ = writeln!(out, "       mortis fetch [OPTIONS] --plan <file.json|->");
            }
            let _ = writeln!(out, "\n{}", sub.help);
            let scope = t.scope();
            match t {
                HelpTopic::Upgrade | HelpTopic::Weave => {
                    render_section(&mut out, "Execution options:", Section::Weave, scope);
                    render_section(
                        &mut out,
                        "Solver options (inherits EMERGE_DEFAULT_OPTS unless --ignore-default-opts):",
                        Section::Solver,
                        scope,
                    );
                }
                HelpTopic::Prune => {
                    render_section(&mut out, "Prune options:", Section::Prune, scope);
                    render_section(&mut out, "Execution options:", Section::Weave, scope);
                    render_section(
                        &mut out,
                        "Root / output options (inherits EMERGE_DEFAULT_OPTS unless --ignore-default-opts):",
                        Section::Solver,
                        scope,
                    );
                }
                HelpTopic::Resolve => {
                    render_section(
                        &mut out,
                        "Solver options (inherits EMERGE_DEFAULT_OPTS unless --ignore-default-opts):",
                        Section::Solver,
                        scope,
                    );
                }
                HelpTopic::Fetch => {
                    render_section(&mut out, "Fetch options:", Section::Fetch, scope);
                    render_section(
                        &mut out,
                        "Solver options (inherits EMERGE_DEFAULT_OPTS unless --ignore-default-opts):",
                        Section::Solver,
                        scope,
                    );
                }
                HelpTopic::Deselect => unreachable!("handled above"),
                HelpTopic::Completions => {
                    let _ = writeln!(out, "\nShells:");
                    for &(name, desc) in SHELL_VALUES {
                        let _ = writeln!(out, "  {name:<20}  {desc}");
                    }
                }
            }
            render_section(&mut out, "Common:", Section::Common, scope);
        }
    }
    out.trim_end().to_owned()
}

fn format_flag_col(f: &FlagSpec) -> String {
    let hint = f.value_hint.unwrap_or("");
    match f.short {
        Some(s) => format!("  -{s}, --{}{hint}", f.long),
        None => format!("      --{}{hint}", f.long),
    }
}

fn render_section(out: &mut String, title: &str, section: Section, scope: u8) {
    let items: Vec<&FlagSpec> = FLAGS
        .iter()
        .filter(|f| f.section == section && (f.scopes & scope) != 0)
        .collect();
    if items.is_empty() {
        return;
    }
    let _ = writeln!(out, "\n{title}");
    let cols: Vec<String> = items.iter().map(|f| format_flag_col(f)).collect();
    let width = cols
        .iter()
        .map(String::len)
        .max()
        .unwrap_or(28)
        .clamp(28, 34);
    for (col, f) in cols.into_iter().zip(items) {
        if col.len() >= width {
            let _ = writeln!(out, "{col}  {}", f.help);
        } else {
            let pad = " ".repeat(width - col.len());
            let _ = writeln!(out, "{col}{pad}  {}", f.help);
        }
    }
}
