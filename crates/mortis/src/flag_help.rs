//! Help text renderer generated strictly from `flag_spec::{SUBCOMMANDS, FLAGS}`.

use std::fmt::Write as _;

use crate::flag_spec::{FLAGS, FlagSpec, FlagTier, HelpTopic, SHELL_VALUES, SUBCOMMANDS};
use crate::output::Style;

/// Compact common flags shown in top-level `mortis --help`.
const TOP_COMMON_FLAGS: &[&str] = &[
    "pretend", "ask", "yes", "verbose", "quiet", "color", "json", "help", "version",
];

/// Renders plain (uncolored) aligned help text for top-level `mortis --help`
/// (`None`, compact ~30 lines) or a specific subcommand (`Some(topic)`, split
/// into Common vs Advanced / Plumbing), strictly from `SUBCOMMANDS` & `FLAGS`.
#[cfg(test)]
pub(crate) fn render_help(topic: Option<HelpTopic>) -> String {
    render_help_with(topic, Style::new(false))
}

/// Renders aligned help text styled with `style` (bold/colored headers,
/// section titles, subcommands, and flags when ANSI is enabled).
pub(crate) fn render_help_with(topic: Option<HelpTopic>, style: Style) -> String {
    let mut out = String::new();
    match topic {
        None => render_top_level(&mut out, style),
        Some(HelpTopic::Deselect) => {
            let _ = writeln!(
                out,
                "{} {} --deselect [OPTIONS] <atoms...>",
                style.paint("33;1", "Usage:"),
                style.paint("1", "mortis")
            );
            let _ = writeln!(
                out,
                "\nRemove matching atoms from @world (/var/lib/portage/world) without unmerging"
            );
            render_subcommand_tiers(&mut out, HelpTopic::Deselect.scope(), style);
        }
        Some(t) => {
            let sub = SUBCOMMANDS.iter().find(|s| s.topic == t).unwrap();
            let _ = writeln!(
                out,
                "{} {} {}",
                style.paint("33;1", "Usage:"),
                style.paint("1", "mortis"),
                sub.usage
            );
            if t == HelpTopic::Fetch {
                let _ = writeln!(
                    out,
                    "       {} fetch [OPTIONS] --plan <file.json|->\n       {} -f [OPTIONS] <targets...>",
                    style.paint("1", "mortis"),
                    style.paint("1", "mortis")
                );
            }
            if t == HelpTopic::Config {
                let _ = writeln!(
                    out,
                    "       {} --config [OPTIONS] <atom>",
                    style.paint("1", "mortis")
                );
            }
            if t == HelpTopic::Sync {
                let _ = writeln!(
                    out,
                    "       {} --sync [OPTIONS] [repos...]",
                    style.paint("1", "mortis")
                );
            }
            if t == HelpTopic::Search {
                let _ = writeln!(
                    out,
                    "       {} -s / -S / -I [OPTIONS] [query...]",
                    style.paint("1", "mortis")
                );
            }
            let _ = writeln!(out, "\n{}", sub.help);
            if t == HelpTopic::Completions {
                let _ = writeln!(out, "\n{}", style.paint("33;1", "Shells:"));
                for &(name, desc) in SHELL_VALUES {
                    let pad = " ".repeat(20usize.saturating_sub(name.len()));
                    let _ = writeln!(out, "  {}{pad}  {desc}", style.paint("32;1", name));
                }
            }
            render_subcommand_tiers(&mut out, t.scope(), style);
        }
    }
    out.trim_end().to_owned()
}

fn render_top_level(out: &mut String, style: Style) {
    let _ = writeln!(
        out,
        "{} {} <command> [OPTIONS] [targets...]",
        style.paint("33;1", "Usage:"),
        style.paint("1", "mortis")
    );
    let _ = writeln!(out, "\n{}", style.paint("33;1", "Subcommands:"));
    for sub in SUBCOMMANDS {
        let pad = " ".repeat(14usize.saturating_sub(sub.name.len()));
        let _ = writeln!(
            out,
            "  {}{pad}  {}",
            style.paint("32;1", sub.name),
            sub.help
        );
    }
    let _ = writeln!(out, "\n{}", style.paint("33;1", "Emerge shorthands:"));
    for (cmd, desc) in [
        (
            "-pvuDN <targets...>",
            "Preview world/package update (-> weave)",
        ),
        (
            "-auDNG <targets...>",
            "Interactive binpkg update (-> weave)",
        ),
        (
            "-pc / -ac [targets]",
            "Preview / interactive depclean (-> prune)",
        ),
        (
            "--config <atom>",
            "Configure an installed package (-> config)",
        ),
        (
            "--deselect <atoms...>",
            "Remove atoms from @world without unmerging",
        ),
        (
            "--sync [repos...]",
            "Synchronize configured repositories (-> sync)",
        ),
        (
            "-f / -fuDN <targets>",
            "Prefetch distfiles and binpkgs only (-> fetch)",
        ),
        (
            "-s / -S / -I <query>",
            "Search names / descriptions / installed VDB",
        ),
        (
            "--resume [--skipfirst]",
            "Resume last interrupted weave/upgrade",
        ),
    ] {
        let pad = " ".repeat(22usize.saturating_sub(cmd.len()));
        let _ = writeln!(out, "  {}{pad}  {desc}", style.paint("36", cmd));
    }
    let _ = writeln!(
        out,
        "\n{}",
        style.paint(
            "33;1",
            "Common flags (inherits EMERGE_DEFAULT_OPTS unless --ignore-default-opts):"
        )
    );
    let items: Vec<&FlagSpec> = TOP_COMMON_FLAGS
        .iter()
        .filter_map(|&name| FLAGS.iter().find(|f| f.long == name))
        .collect();
    render_flag_rows(out, &items, style);
    let _ = writeln!(
        out,
        "\nRun `mortis <command> --help` for full per-command options."
    );
    out.push_str(&style.paint(
        "2",
        "Exit status: 0 ok, 1 error/unsat, 2 usage, 3 manual fetch (RESTRICT=fetch), 4 verify failed.",
    ));
}

fn render_subcommand_tiers(out: &mut String, scope: u32, style: Style) {
    let common: Vec<&FlagSpec> = FLAGS
        .iter()
        .filter(|f| (f.scopes & scope) != 0 && f.tier == FlagTier::Common)
        .collect();
    let advanced: Vec<&FlagSpec> = FLAGS
        .iter()
        .filter(|f| (f.scopes & scope) != 0 && f.tier == FlagTier::Advanced)
        .collect();
    if !common.is_empty() {
        let _ = writeln!(out, "\n{}", style.paint("33;1", "Common options:"));
        render_flag_rows(out, &common, style);
    }
    if !advanced.is_empty() {
        let heading = if FLAGS
            .iter()
            .any(|f| (f.scopes & scope) != 0 && f.long == "ignore-default-opts")
        {
            "Advanced / Plumbing (inherits EMERGE_DEFAULT_OPTS unless --ignore-default-opts):"
        } else {
            "Advanced / Plumbing:"
        };
        let _ = writeln!(out, "\n{}", style.paint("33;1", heading));
        render_flag_rows(out, &advanced, style);
    }
}

fn format_flag_col_plain(f: &FlagSpec) -> String {
    let hint = f.value_hint.unwrap_or("");
    match f.short {
        Some(s) => format!("  -{s}, --{}{hint}", f.long),
        None => format!("      --{}{hint}", f.long),
    }
}

fn format_flag_col_styled(f: &FlagSpec, style: Style) -> String {
    let flag_part = match f.short {
        Some(s) => format!("-{s}, --{}", f.long),
        None => format!("    --{}", f.long),
    };
    let hint_part = f
        .value_hint
        .map(|h| style.paint("2", h))
        .unwrap_or_default();
    format!("  {}{hint_part}", style.paint("36", &flag_part))
}

fn render_flag_rows(out: &mut String, items: &[&FlagSpec], style: Style) {
    let widths: Vec<usize> = items
        .iter()
        .map(|f| format_flag_col_plain(f).len())
        .collect();
    let width = widths.iter().copied().max().unwrap_or(26).clamp(26, 32);
    for (col_len, f) in widths.into_iter().zip(items) {
        let col = format_flag_col_styled(f, style);
        if col_len >= width {
            let _ = writeln!(out, "{col}  {}", f.help);
        } else {
            let pad = " ".repeat(width - col_len);
            let _ = writeln!(out, "{col}{pad}  {}", f.help);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::term::visible_len;

    #[test]
    fn styled_help_adds_ansi_without_changing_plain_layout() {
        let plain = render_help(None);
        assert!(!plain.contains('\x1b'));
        let styled = render_help_with(None, Style::new(true));
        assert!(styled.contains("\x1b[33;1mUsage:\x1b[0m"), "{styled}");
        assert!(styled.contains("\x1b[33;1mSubcommands:\x1b[0m"), "{styled}");
        assert!(styled.contains("\x1b[32;1mupgrade\x1b[0m"), "{styled}");
        assert!(styled.contains("\x1b[36m-p, --pretend\x1b[0m"), "{styled}");

        // Every styled line has the exact same visible column width as plain.
        let p_lines: Vec<&str> = plain.lines().collect();
        let s_lines: Vec<&str> = styled.lines().collect();
        assert_eq!(p_lines.len(), s_lines.len());
        for (p, s) in p_lines.iter().zip(&s_lines) {
            assert_eq!(visible_len(s), visible_len(p), "mismatch:\n  {p}\n  {s}");
        }
    }

    #[test]
    fn replay_help_omits_emerge_default_opts_inheritance_claims() {
        let replay = render_help(Some(HelpTopic::Replay));
        assert!(
            !replay.contains("EMERGE_DEFAULT_OPTS"),
            "offline `mortis replay --help` must not claim EMERGE_DEFAULT_OPTS inheritance:\n{replay}"
        );
        assert!(replay.contains("--color=y|n|auto"), "{replay}");
        assert!(replay.contains("Advanced / Plumbing:\n"), "{replay}");
        assert!(replay.contains("--verbose-conflicts"), "{replay}");

        // Commands that do inherit EMERGE_DEFAULT_OPTS keep the annotation.
        let resolve = render_help(Some(HelpTopic::Resolve));
        assert!(
            resolve
                .contains("Color output (auto, y/always, n/never) [inherits EMERGE_DEFAULT_OPTS]"),
            "{resolve}"
        );
        assert!(
            resolve.contains(
                "Advanced / Plumbing (inherits EMERGE_DEFAULT_OPTS unless --ignore-default-opts):"
            ),
            "{resolve}"
        );
    }
}
