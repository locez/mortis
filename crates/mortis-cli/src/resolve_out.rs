//! Output rendering for `mortis resolve`: `-pv`-style human merge lists
//! (ANSI-colored on TTY unless `NO_COLOR` is set), UNSAT `ConflictReport`
//! diagnostics, and `--json` wire serialization.

use std::collections::BTreeMap;
use std::io::{self, IsTerminal, Write};

use mortis_plan::{
    ActionKind, BlockerKind, ChangeKind, ConflictReason, ConflictReport, PlannedAction,
    PlannedBlocker, ResolvePlan, ResolveStats, ResolveStatus, UseFlagState,
};

use crate::output::human_bytes;

/// ANSI style helper (disabled when `color == false`).
#[derive(Debug, Clone, Copy)]
struct Style {
    color: bool,
}

impl Style {
    fn detect() -> Self {
        Self {
            color: io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none(),
        }
    }

    fn paint(&self, code: &str, text: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_owned()
        }
    }
}

/// Prints `plan` in JSON (stdout) or human `-pv` format (stdout + conflict
/// details on stderr).
pub(crate) fn render(plan: &ResolvePlan, json: bool) -> Result<(), String> {
    if json {
        let text = serde_json::to_string_pretty(plan).map_err(|e| e.to_string())?;
        let _ = writeln!(io::stdout().lock(), "{text}");
        return Ok(());
    }
    let style = Style::detect();
    if plan.status == ResolveStatus::Unsat {
        let mut err = io::stderr().lock();
        if let Some(conflict) = &plan.conflict {
            let _ = writeln!(err, "{}", format_conflict(conflict, style));
        } else {
            let _ = writeln!(err, "!!! Dependency resolution failed (unsatisfiable).");
        }
        let _ = writeln!(err, "{}", format_timing(&plan.stats));
        return Ok(());
    }
    let mut out = io::stdout().lock();
    let _ = write!(out, "{}", format_plan(plan, style));
    Ok(())
}

/// Formats a resolved plan in `-pv`-style text (pure function for testing).
fn format_plan(plan: &ResolvePlan, style: Style) -> String {
    let mut buf = String::new();
    for w in &plan.warnings {
        buf.push_str(&format!("{} {w}\n", style.paint("33;1", "!!!")));
    }
    if plan.actions.is_empty() && plan.blockers.is_empty() {
        buf.push_str("Nothing to merge.\n");
        buf.push_str(&format!("{}\n", format_timing(&plan.stats)));
        return buf;
    }
    for b in &plan.blockers {
        buf.push_str(&format_blocker(b, style));
        buf.push('\n');
    }
    for a in &plan.actions {
        buf.push_str(&format_action(a, style));
        buf.push('\n');
    }
    buf.push('\n');
    buf.push_str(&format_totals(&plan.actions));
    buf.push('\n');
    buf.push_str(&format_timing(&plan.stats));
    buf.push('\n');
    buf
}

fn action_badge(kind: ActionKind, change: ChangeKind, style: Style) -> String {
    let (label, code) = match kind {
        ActionKind::Ebuild => ("ebuild", "32"),
        ActionKind::Binpkg => ("binary", "35;1"),
        ActionKind::Uninstall => ("uninstall", "31;1"),
    };
    let flag = match change {
        ChangeKind::New => " N   ",
        ChangeKind::Upgrade => " U   ",
        ChangeKind::Downgrade => " UD  ",
        ChangeKind::Reinstall => "  R  ",
        ChangeKind::NewSlot => " NS  ",
        ChangeKind::SlotRebuild => " rR  ",
        ChangeKind::Uninstall => "     ",
    };
    let inner = if kind == ActionKind::Uninstall {
        format!("{label:<11}")
    } else {
        format!("{label}{flag}")
    };
    format!("[{}]", style.paint(code, &inner))
}

fn format_action(a: &PlannedAction, style: Style) -> String {
    let badge = action_badge(a.kind, a.change, style);
    let mut line = format!("{badge} {}", style.paint("32;1", &a.cpv));
    if let Some(bid) = a.build_id {
        line.push_str(&format!("-{bid}"));
    }
    if !a.slot.is_empty() {
        line.push(':');
        line.push_str(&a.slot);
        if let Some(sub) = &a.subslot {
            line.push('/');
            line.push_str(sub);
        }
    }
    if let Some(repo) = &a.repo {
        line.push_str("::");
        line.push_str(repo);
    }
    if a.kind != ActionKind::Uninstall
        && let Some(old) = &a.old_cpv
    {
        line.push_str(&format!(" [{}]", style.paint("34", old)));
    }
    if !a.use_flags.is_empty() {
        let flags: Vec<String> = a
            .use_flags
            .iter()
            .map(|f| format_use_flag(f, style))
            .collect();
        line.push_str(&format!(" USE=\"{}\"", flags.join(" ")));
    }
    if a.download_size > 0 {
        line.push_str(&format!(" {}", human_bytes(a.download_size)));
    }
    line
}

fn format_use_flag(f: &UseFlagState, style: Style) -> String {
    let prefix = if f.enabled {
        if f.changed || f.added { "+" } else { "" }
    } else {
        "-"
    };
    let suffix = match (f.added || f.removed, f.changed) {
        (true, true) => "%*",
        (true, false) => "%",
        (false, true) => "*",
        (false, false) => "",
    };
    let raw = format!("{prefix}{}{suffix}", f.name);
    let wrapped = if f.forced || f.masked {
        format!("({raw})")
    } else {
        raw
    };
    let code = if f.changed {
        "32;1"
    } else if f.added || f.removed {
        "33;1"
    } else if f.enabled {
        "31;1"
    } else {
        "34"
    };
    style.paint(code, &wrapped)
}

fn format_blocker(b: &PlannedBlocker, style: Style) -> String {
    let (flag, code) = match b.kind {
        BlockerKind::Soft => ("b", "33;1"),
        BlockerKind::Hard => ("B", "31;1"),
    };
    let tag = format!("[{}]", style.paint(code, &format!("blocks {flag}   ")));
    let blocked = if b.blocked.is_empty() {
        String::new()
    } else {
        format!(" (is blocking {})", b.blocked.join(", "))
    };
    let state = if b.resolved { "" } else { " [UNRESOLVED]" };
    format!("{tag} {} (from {}){blocked}{state}", b.atom, b.owner)
}

fn change_label(c: ChangeKind, count: usize) -> &'static str {
    match (c, count == 1) {
        (ChangeKind::New, _) => "new",
        (ChangeKind::Upgrade, true) => "upgrade",
        (ChangeKind::Upgrade, false) => "upgrades",
        (ChangeKind::Downgrade, true) => "downgrade",
        (ChangeKind::Downgrade, false) => "downgrades",
        (ChangeKind::Reinstall, true) => "reinstall",
        (ChangeKind::Reinstall, false) => "reinstalls",
        (ChangeKind::NewSlot, true) => "in new slot",
        (ChangeKind::NewSlot, false) => "in new slots",
        (ChangeKind::SlotRebuild, true) => "slot rebuild",
        (ChangeKind::SlotRebuild, false) => "slot rebuilds",
        (ChangeKind::Uninstall, true) => "uninstall",
        (ChangeKind::Uninstall, false) => "uninstalls",
    }
}

fn format_totals(actions: &[PlannedAction]) -> String {
    let mut counts: BTreeMap<u8, (ChangeKind, usize)> = BTreeMap::new();
    let mut binaries = 0usize;
    let mut bytes = 0u64;
    for a in actions {
        let key = match a.change {
            ChangeKind::Upgrade => 0,
            ChangeKind::Downgrade => 1,
            ChangeKind::New => 2,
            ChangeKind::NewSlot => 3,
            ChangeKind::SlotRebuild => 4,
            ChangeKind::Reinstall => 5,
            ChangeKind::Uninstall => 6,
        };
        counts.entry(key).or_insert((a.change, 0)).1 += 1;
        if a.kind == ActionKind::Binpkg {
            binaries += 1;
        }
        bytes = bytes.saturating_add(a.download_size);
    }
    let mut parts: Vec<String> = counts
        .values()
        .map(|&(kind, n)| format!("{n} {}", change_label(kind, n)))
        .collect();
    if binaries > 0 {
        parts.push(format!("{binaries} binary"));
    }
    let noun = if actions.len() == 1 {
        "package"
    } else {
        "packages"
    };
    format!(
        "Total: {} {noun} ({}), Size of downloads: {}",
        actions.len(),
        parts.join(", "),
        human_bytes(bytes)
    )
}

fn format_timing(stats: &ResolveStats) -> String {
    let total = stats.load_ms + stats.solve_ms + stats.order_ms;
    format!(
        "Resolved in {total} ms (load: {} ms, solve: {} ms, order: {} ms; {} VDB, {} repo)",
        stats.load_ms, stats.solve_ms, stats.order_ms, stats.vdb_pkgs, stats.repo_pkgs
    )
}

fn reason_label(r: ConflictReason) -> &'static str {
    match r {
        ConflictReason::Missing => "missing",
        ConflictReason::Masked => "masked",
        ConflictReason::Keyword => "keyword",
        ConflictReason::License => "license",
        ConflictReason::UseConflict => "use-conflict",
        ConflictReason::SlotConflict => "slot-conflict",
        ConflictReason::Blocker => "blocker",
        ConflictReason::Cycle => "cycle",
        ConflictReason::Unsatisfiable => "unsatisfiable",
    }
}

/// Formats an UNSAT `ConflictReport` cleanly for stderr.
fn format_conflict(c: &ConflictReport, style: Style) -> String {
    let mut buf = format!(
        "{} [{}] {}",
        style.paint("31;1", "!!!"),
        reason_label(c.reason),
        c.summary
    );
    if !c.explanation.trim().is_empty() {
        buf.push('\n');
        for line in c.explanation.lines() {
            buf.push_str("  ");
            buf.push_str(line);
            buf.push('\n');
        }
    } else {
        buf.push('\n');
    }
    for hint in &c.hints {
        buf.push_str(&format!("{} {hint}\n", style.paint("33;1", "hint:")));
    }
    buf.trim_end().to_owned()
}

#[cfg(test)]
mod tests {
    use mortis_plan::SCHEMA_VERSION;

    use super::*;

    const PLAIN: Style = Style { color: false };

    #[test]
    fn renders_actions_blockers_use_diffs_totals_and_timing() {
        let plan = ResolvePlan {
            schema_version: SCHEMA_VERSION,
            status: ResolveStatus::Resolved,
            actions: vec![
                PlannedAction {
                    kind: ActionKind::Ebuild,
                    change: ChangeKind::Upgrade,
                    cpv: "dev-libs/openssl-3.4.0".into(),
                    old_cpv: Some("dev-libs/openssl-3.3.2".into()),
                    old_repo: None,
                    slot: "0".into(),
                    subslot: Some("3".into()),
                    repo: Some("gentoo".into()),
                    build_id: None,
                    use_flags: vec![
                        UseFlagState {
                            name: "asm".into(),
                            enabled: true,
                            changed: false,
                            added: false,
                            removed: false,
                            forced: false,
                            masked: false,
                        },
                        UseFlagState {
                            name: "quic".into(),
                            enabled: true,
                            changed: true,
                            added: false,
                            removed: false,
                            forced: false,
                            masked: false,
                        },
                        UseFlagState {
                            name: "sslv3".into(),
                            enabled: false,
                            changed: false,
                            added: false,
                            removed: false,
                            forced: false,
                            masked: true,
                        },
                        UseFlagState {
                            name: "zstd".into(),
                            enabled: true,
                            changed: true,
                            added: true,
                            removed: false,
                            forced: false,
                            masked: false,
                        },
                    ],
                    download_size: 2 * 1024 * 1024,
                    keyword_tag: None,
                    in_world: false,
                    in_system: false,
                    defined_phases: Vec::new(),
                    ebuild_path: None,
                    deps: Vec::new(),
                },
                PlannedAction {
                    kind: ActionKind::Binpkg,
                    change: ChangeKind::SlotRebuild,
                    cpv: "net-misc/curl-8.11.0".into(),
                    old_cpv: Some("net-misc/curl-8.11.0".into()),
                    old_repo: None,
                    slot: "0".into(),
                    subslot: None,
                    repo: Some("binhost".into()),
                    build_id: Some(2),
                    use_flags: Vec::new(),
                    download_size: 1024 * 1024,
                    keyword_tag: None,
                    in_world: false,
                    in_system: false,
                    defined_phases: Vec::new(),
                    ebuild_path: None,
                    deps: Vec::new(),
                },
                PlannedAction {
                    kind: ActionKind::Uninstall,
                    change: ChangeKind::Uninstall,
                    cpv: "dev-libs/old-0.9".into(),
                    old_cpv: Some("dev-libs/old-0.9".into()),
                    old_repo: None,
                    slot: "0".into(),
                    subslot: None,
                    repo: None,
                    build_id: None,
                    use_flags: Vec::new(),
                    download_size: 0,
                    keyword_tag: None,
                    in_world: false,
                    in_system: false,
                    defined_phases: Vec::new(),
                    ebuild_path: None,
                    deps: Vec::new(),
                },
            ],
            blockers: vec![PlannedBlocker {
                kind: BlockerKind::Soft,
                atom: "!<dev-libs/old-1".into(),
                owner: "dev-libs/openssl-3.4.0".into(),
                blocked: vec!["dev-libs/old-0.9".into()],
                resolved: true,
            }],
            warnings: vec!["overlay foo missing md5-cache".into()],
            conflict: None,
            stats: ResolveStats {
                load_ms: 120,
                solve_ms: 45,
                order_ms: 15,
                vdb_pkgs: 1373,
                repo_pkgs: 33590,
            },
            skipped_updates: Vec::new(),
            rebuild_causes: Vec::new(),
            use_expand: Vec::new(),
            use_expand_hidden: Vec::new(),
        };
        let text = format_plan(&plan, PLAIN);
        assert!(text.contains("!!! overlay foo missing md5-cache"), "{text}");
        assert!(
            text.contains(
                "[blocks b   ] !<dev-libs/old-1 (from dev-libs/openssl-3.4.0) (is blocking dev-libs/old-0.9)"
            ),
            "{text}"
        );
        assert!(
            text.contains(
                "[ebuild U   ] dev-libs/openssl-3.4.0:0/3::gentoo [dev-libs/openssl-3.3.2] USE=\"asm +quic* (-sslv3) +zstd%*\" 2.0 MiB"
            ),
            "{text}"
        );
        assert!(
            text.contains(
                "[binary rR  ] net-misc/curl-8.11.0-2:0::binhost [net-misc/curl-8.11.0] 1.0 MiB"
            ),
            "{text}"
        );
        assert!(
            text.contains("[uninstall  ] dev-libs/old-0.9:0\n"),
            "{text}"
        );
        assert!(
            text.contains(
                "Total: 3 packages (1 upgrade, 1 slot rebuild, 1 uninstall, 1 binary), Size of downloads: 3.0 MiB"
            ),
            "{text}"
        );
        assert!(
            text.contains("Resolved in 180 ms (load: 120 ms, solve: 45 ms, order: 15 ms; 1373 VDB, 33590 repo)"),
            "{text}"
        );
    }

    #[test]
    fn renders_empty_plan_and_unsat_conflict() {
        let empty = ResolvePlan {
            schema_version: SCHEMA_VERSION,
            status: ResolveStatus::Resolved,
            actions: Vec::new(),
            blockers: Vec::new(),
            warnings: Vec::new(),
            conflict: None,
            stats: ResolveStats::default(),
            skipped_updates: Vec::new(),
            rebuild_causes: Vec::new(),
            use_expand: Vec::new(),
            use_expand_hidden: Vec::new(),
        };
        assert!(format_plan(&empty, PLAIN).starts_with("Nothing to merge.\n"));

        let conflict = ConflictReport {
            reason: ConflictReason::Keyword,
            summary: "app-misc/foo-2.0 is missing ~amd64 keyword".into(),
            explanation: "root requires app-misc/foo >= 2.0\n  app-misc/foo-2.0 excluded (keyword)"
                .into(),
            hints: vec!["add `app-misc/foo ~amd64` to /etc/portage/package.accept_keywords".into()],
        };
        let text = format_conflict(&conflict, PLAIN);
        assert!(text.contains("!!! [keyword] app-misc/foo-2.0"), "{text}");
        assert!(
            text.contains("  root requires app-misc/foo >= 2.0"),
            "{text}"
        );
        assert!(text.contains("hint: add `app-misc/foo ~amd64`"), "{text}");
    }
}
