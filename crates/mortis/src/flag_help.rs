//! Help text renderer generated strictly from `flag_spec::{SUBCOMMANDS, FLAGS}`.

use std::fmt::Write as _;

use crate::flag_spec::{FLAGS, FlagSpec, FlagTier, HelpTopic, SHELL_VALUES, SUBCOMMANDS};

/// Compact common flags shown in top-level `mortis --help`.
const TOP_COMMON_FLAGS: &[&str] = &[
    "pretend", "ask", "yes", "verbose", "quiet", "color", "json", "help", "version",
];

/// Renders aligned help text for top-level `mortis --help` (`None`, compact
/// ~30 lines) or a specific subcommand (`Some(topic)`, split into Common vs
/// Advanced / Plumbing), strictly from `SUBCOMMANDS` & `FLAGS`.
pub(crate) fn render_help(topic: Option<HelpTopic>) -> String {
    let mut out = String::new();
    match topic {
        None => render_top_level(&mut out),
        Some(HelpTopic::Deselect) => {
            let _ = writeln!(out, "Usage: mortis --deselect [OPTIONS] <atoms...>");
            let _ = writeln!(
                out,
                "\nRemove matching atoms from @world (/var/lib/portage/world) without unmerging"
            );
            render_subcommand_tiers(&mut out, HelpTopic::Deselect.scope());
        }
        Some(t) => {
            let sub = SUBCOMMANDS.iter().find(|s| s.topic == t).unwrap();
            let _ = writeln!(out, "Usage: mortis {}", sub.usage);
            if t == HelpTopic::Fetch {
                let _ = writeln!(out, "       mortis fetch [OPTIONS] --plan <file.json|->");
            }
            if t == HelpTopic::Search {
                let _ = writeln!(out, "       mortis -s / -S [OPTIONS] <query...>");
            }
            let _ = writeln!(out, "\n{}", sub.help);
            if t == HelpTopic::Completions {
                let _ = writeln!(out, "\nShells:");
                for &(name, desc) in SHELL_VALUES {
                    let _ = writeln!(out, "  {name:<20}  {desc}");
                }
            }
            render_subcommand_tiers(&mut out, t.scope());
        }
    }
    out.trim_end().to_owned()
}

fn render_top_level(out: &mut String) {
    let _ = writeln!(out, "Usage: mortis <command> [OPTIONS] [targets...]");
    let _ = writeln!(out, "\nSubcommands:");
    for sub in SUBCOMMANDS {
        let _ = writeln!(out, "  {:<14}  {}", sub.name, sub.help);
    }
    let _ = writeln!(out, "\nEmerge shorthands:");
    let _ = writeln!(
        out,
        "  -pvuDN <targets...>    Preview world/package update (-> weave)"
    );
    let _ = writeln!(
        out,
        "  -auDNG <targets...>    Interactive binpkg update (-> weave)"
    );
    let _ = writeln!(
        out,
        "  -pc / -ac [targets]    Preview / interactive depclean (-> prune)"
    );
    let _ = writeln!(
        out,
        "  --deselect <atoms...>  Remove atoms from @world without unmerging"
    );
    let _ = writeln!(
        out,
        "  -s / -S <query...>     Search package names / names + descriptions"
    );
    let _ = writeln!(
        out,
        "\nCommon flags (inherits EMERGE_DEFAULT_OPTS unless --ignore-default-opts):"
    );
    let items: Vec<&FlagSpec> = TOP_COMMON_FLAGS
        .iter()
        .filter_map(|&name| FLAGS.iter().find(|f| f.long == name))
        .collect();
    render_flag_rows(out, &items);
    let _ = writeln!(
        out,
        "\nRun `mortis <command> --help` for full per-command options."
    );
    out.push_str(
        "Exit status: 0 ok, 1 error/unsat, 2 usage, 3 manual fetch (RESTRICT=fetch), 4 verify failed.",
    );
}

fn render_subcommand_tiers(out: &mut String, scope: u16) {
    let common: Vec<&FlagSpec> = FLAGS
        .iter()
        .filter(|f| (f.scopes & scope) != 0 && f.tier == FlagTier::Common)
        .collect();
    let advanced: Vec<&FlagSpec> = FLAGS
        .iter()
        .filter(|f| (f.scopes & scope) != 0 && f.tier == FlagTier::Advanced)
        .collect();
    if !common.is_empty() {
        let _ = writeln!(out, "\nCommon options:");
        render_flag_rows(out, &common);
    }
    if !advanced.is_empty() {
        let _ = writeln!(
            out,
            "\nAdvanced / Plumbing (inherits EMERGE_DEFAULT_OPTS unless --ignore-default-opts):"
        );
        render_flag_rows(out, &advanced);
    }
}

fn format_flag_col(f: &FlagSpec) -> String {
    let hint = f.value_hint.unwrap_or("");
    match f.short {
        Some(s) => format!("  -{s}, --{}{hint}", f.long),
        None => format!("      --{}{hint}", f.long),
    }
}

fn render_flag_rows(out: &mut String, items: &[&FlagSpec]) {
    let cols: Vec<String> = items.iter().map(|f| format_flag_col(f)).collect();
    let width = cols
        .iter()
        .map(String::len)
        .max()
        .unwrap_or(26)
        .clamp(26, 32);
    for (col, f) in cols.into_iter().zip(items) {
        if col.len() >= width {
            let _ = writeln!(out, "{col}  {}", f.help);
        } else {
            let pad = " ".repeat(width - col.len());
            let _ = writeln!(out, "{col}{pad}  {}", f.help);
        }
    }
}
