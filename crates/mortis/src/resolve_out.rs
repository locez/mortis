//! Output rendering for `mortis resolve`: Portage `-pv`-style human merge
//! lists (ANSI-colored on TTY unless `NO_COLOR` is set, `[ebuild  U  ~]`
//! keyword tags, bold `@world`/`@system`, grouped & enabled-first `USE` +
//! `USE_EXPAND`, `rebuild_causes`, `skipped_updates`), UNSAT `ConflictReport`
//! diagnostics, and `--json` wire serialization.

use std::collections::{BTreeMap, HashSet};
use std::io::{self, Write};

use mortis_plan::{
    ActionKind, BlockerKind, ChangeKind, ConflictReason, ConflictReport, KeywordTag, PlannedAction,
    PlannedBlocker, RebuildCause, ResolvePlan, ResolveStats, ResolveStatus, SkippedUpdate,
    UseFlagState,
};

use crate::args::Verbosity;
use crate::output::{ColorChoice, Style, human_bytes};

/// Prints `plan` in JSON (stdout) or human `-pv` format (stdout + conflict
/// details on stderr).
pub(crate) fn render(
    plan: &ResolvePlan,
    json: bool,
    verbosity: Verbosity,
    color: ColorChoice,
) -> Result<(), String> {
    if json {
        let text = serde_json::to_string_pretty(plan).map_err(|e| e.to_string())?;
        let _ = writeln!(io::stdout().lock(), "{text}");
        return Ok(());
    }
    if plan.status == ResolveStatus::Unsat {
        let style = Style::for_stderr(color);
        let mut err = io::stderr().lock();
        if let Some(conflict) = &plan.conflict {
            let _ = writeln!(err, "{}", format_conflict(conflict, style));
        } else {
            let _ = writeln!(
                err,
                "{} Dependency resolution failed (unsatisfiable).",
                style.paint("31;1", "!!!")
            );
        }
        let _ = writeln!(err, "{}", format_timing(&plan.stats, style));
        return Ok(());
    }
    let style = Style::for_stdout(color);
    let mut out = io::stdout().lock();
    let _ = write!(out, "{}", format_plan_with(plan, verbosity, style));
    Ok(())
}

/// Formats a resolved plan in `-pv`-style text using `verbosity` (shared with `prompt`).
pub(crate) fn format_plan_with(plan: &ResolvePlan, verbosity: Verbosity, style: Style) -> String {
    let mut buf = String::new();
    for w in &plan.warnings {
        buf.push_str(&format!("{} {w}\n", style.paint("33;1", "!!!")));
    }
    let expand = ExpandLayout::new(&plan.use_expand, &plan.use_expand_hidden);
    if plan.actions.is_empty() && plan.blockers.is_empty() {
        buf.push_str("Nothing to merge.\n");
        append_notices(&mut buf, plan, style);
        buf.push_str(&format!("{}\n", format_timing(&plan.stats, style)));
        return buf;
    }
    for b in &plan.blockers {
        buf.push_str(&format_blocker(b, style));
        buf.push('\n');
    }
    for a in &plan.actions {
        buf.push_str(&format_action(a, &expand, verbosity, style));
        buf.push('\n');
    }
    buf.push('\n');
    buf.push_str(&format_totals(&plan.actions, style));
    buf.push('\n');
    append_notices(&mut buf, plan, style);
    buf.push_str(&format_timing(&plan.stats, style));
    buf.push('\n');
    buf
}

#[cfg(test)]
fn format_plan(plan: &ResolvePlan, style: Style) -> String {
    format_plan_with(plan, Verbosity::Verbose, style)
}

fn append_notices(buf: &mut String, plan: &ResolvePlan, style: Style) {
    if !plan.rebuild_causes.is_empty() {
        buf.push('\n');
        buf.push_str(&format_rebuild_causes(&plan.rebuild_causes, style));
    }
    if !plan.skipped_updates.is_empty() {
        buf.push('\n');
        buf.push_str(&format_skipped_updates(&plan.skipped_updates, style));
    }
}

/// Precomputed `USE_EXPAND` prefixes (longest first) and hidden set.
struct ExpandLayout {
    /// `(lowercase_prefix_with_underscore, UPPERCASE_VAR_NAME)`.
    prefixes: Vec<(String, String)>,
    /// Uppercased `USE_EXPAND_HIDDEN` variable names.
    hidden: HashSet<String>,
}

impl ExpandLayout {
    fn new(use_expand: &[String], use_expand_hidden: &[String]) -> Self {
        let mut prefixes: Vec<(String, String)> = use_expand
            .iter()
            .filter(|v| !v.is_empty())
            .map(|v| {
                let upper = v.to_ascii_uppercase();
                let mut pfx = v.to_ascii_lowercase();
                pfx.push('_');
                (pfx, upper)
            })
            .collect();
        // Longest prefix wins (e.g. `python_single_target_` before `python_`).
        prefixes.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
        prefixes.dedup_by(|a, b| a.0 == b.0);
        let hidden = use_expand_hidden
            .iter()
            .map(|v| v.to_ascii_uppercase())
            .collect();
        Self { prefixes, hidden }
    }

    fn split<'a>(&self, flag: &'a str) -> Option<(&str, &'a str)> {
        self.prefixes.iter().find_map(|(pfx, var)| {
            flag.strip_prefix(pfx.as_str())
                .map(|rest| (var.as_str(), rest))
        })
    }
}

fn pkg_color(a: &PlannedAction) -> &'static str {
    match a.kind {
        ActionKind::Uninstall => "31;1",
        ActionKind::Binpkg => {
            if a.in_system {
                "36;1"
            } else if a.in_world {
                "35;1"
            } else {
                "35"
            }
        }
        ActionKind::Ebuild => {
            if a.in_system {
                "36;1"
            } else if a.in_world {
                "32;1"
            } else {
                "32"
            }
        }
    }
}

fn format_change(change: ChangeKind, style: Style) -> String {
    match change {
        ChangeKind::New => format!(" {} ", style.paint("32;1", "N")),
        ChangeKind::Upgrade => format!(" {} ", style.paint("34;1", "U")),
        ChangeKind::Downgrade => format!(" {}", style.paint("33;1", "UD")),
        ChangeKind::Reinstall => format!("  {}", style.paint("33;1", "R")),
        ChangeKind::NewSlot => format!(" {}", style.paint("32;1", "NS")),
        ChangeKind::SlotRebuild => format!(" {}", style.paint("33;1", "rR")),
        ChangeKind::Uninstall => "   ".to_owned(),
    }
}

fn action_badge(a: &PlannedAction, style: Style) -> String {
    let color = pkg_color(a);
    if a.kind == ActionKind::Uninstall {
        return format!("[{}]", style.paint(color, "uninstall   "));
    }
    let label = match a.kind {
        ActionKind::Ebuild => "ebuild",
        ActionKind::Binpkg => "binary",
        ActionKind::Uninstall => unreachable!(),
    };
    let change = format_change(a.change, style);
    let kw = match a.keyword_tag {
        Some(KeywordTag::Testing) => style.paint("33;1", "~"),
        Some(KeywordTag::Unmasked) => style.paint("31;1", "#"),
        Some(KeywordTag::MissingKeyword) => style.paint("31;1", "*"),
        None => " ".to_owned(),
    };
    format!("[{} {change} {kw}]", style.paint(color, label))
}

/// Splits `cat/pn-ver[-rN]` into `(cat/pn, ver[-rN])` per PMS version boundary.
fn split_cp_ver(cpv: &str) -> Option<(&str, &str)> {
    let slash = cpv.find('/')?;
    let pf = &cpv[slash + 1..];
    let head = match pf.rsplit_once("-r") {
        Some((prefix, rev)) if !rev.is_empty() && rev.bytes().all(|b| b.is_ascii_digit()) => prefix,
        _ => pf,
    };
    let dash = head.rfind('-')?;
    let ver_start = slash + 1 + dash + 1;
    if !cpv
        .as_bytes()
        .get(ver_start)
        .is_some_and(u8::is_ascii_digit)
    {
        return None;
    }
    Some((&cpv[..slash + 1 + dash], &cpv[ver_start..]))
}

fn format_old_ref(a: &PlannedAction) -> Option<String> {
    if a.kind == ActionKind::Uninstall {
        return None;
    }
    let old = a.old_cpv.as_deref()?;
    let base = match (split_cp_ver(&a.cpv), split_cp_ver(old)) {
        (Some((cur_cp, _)), Some((old_cp, old_ver))) if cur_cp == old_cp => old_ver,
        _ => old,
    };
    Some(match a.old_repo.as_deref() {
        Some(repo) => format!("{base}::{repo}"),
        None => base.to_owned(),
    })
}

fn format_action(
    a: &PlannedAction,
    expand: &ExpandLayout,
    verbosity: Verbosity,
    style: Style,
) -> String {
    let badge = action_badge(a, style);
    let mut name = a.cpv.clone();
    if let Some(bid) = a.build_id {
        name.push_str(&format!("-{bid}"));
    }
    let mut line = format!("{badge} {}", style.paint(pkg_color(a), &name));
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
    if let Some(old_ref) = format_old_ref(a) {
        line.push_str(&format!(" [{}]", style.paint("34;1", &old_ref)));
    }
    let use_str = format_use_groups_with(&a.use_flags, expand, verbosity, style);
    if !use_str.is_empty() {
        line.push(' ');
        line.push_str(&use_str);
    }
    if a.download_size > 0 {
        line.push_str(&format!(" {}", human_bytes(a.download_size)));
    }
    line
}

#[cfg(test)]
fn format_use_groups(flags: &[UseFlagState], expand: &ExpandLayout, style: Style) -> String {
    format_use_groups_with(flags, expand, Verbosity::Verbose, style)
}

fn format_use_groups_with(
    flags: &[UseFlagState],
    expand: &ExpandLayout,
    verbosity: Verbosity,
    style: Style,
) -> String {
    if flags.is_empty() || verbosity == Verbosity::Quiet {
        return String::new();
    }
    let diff_only = verbosity == Verbosity::Normal;
    let mut plain: Vec<(&UseFlagState, &str)> = Vec::new();
    let mut groups: BTreeMap<&str, Vec<(&UseFlagState, &str)>> = BTreeMap::new();
    for f in flags {
        if diff_only && !f.changed && !f.added && !f.removed {
            continue;
        }
        match expand.split(&f.name) {
            Some((var, rest)) => groups.entry(var).or_default().push((f, rest)),
            None => plain.push((f, f.name.as_str())),
        }
    }
    let mut out = Vec::new();
    if !plain.is_empty() {
        out.push(format_one_group("USE", &mut plain, style));
    }
    for (var, mut entries) in groups {
        if expand.hidden.contains(var) && !entries.iter().any(|(f, _)| f.changed) {
            continue;
        }
        out.push(format_one_group(var, &mut entries, style));
    }
    out.join(" ")
}

fn format_one_group(var: &str, entries: &mut [(&UseFlagState, &str)], style: Style) -> String {
    // Enabled first (A-Z), then disabled (A-Z), then removed (A-Z).
    entries.sort_by(|(fa, na), (fb, nb)| {
        let bucket = |f: &UseFlagState| {
            if f.removed {
                2u8
            } else if f.enabled {
                0u8
            } else {
                1u8
            }
        };
        bucket(fa).cmp(&bucket(fb)).then_with(|| na.cmp(nb))
    });
    let rendered: Vec<String> = entries
        .iter()
        .map(|(f, name)| format_use_flag(f, name, style))
        .collect();
    format!("{var}=\"{}\"", rendered.join(" "))
}

fn format_use_flag(f: &UseFlagState, name: &str, style: Style) -> String {
    let prefix = if f.enabled && !f.removed {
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
    let raw = format!("{prefix}{name}{suffix}");
    let wrapped = if f.forced || f.masked || f.removed {
        format!("({raw})")
    } else {
        raw
    };
    let code = if f.added || f.removed {
        "33;1"
    } else if f.changed {
        "32;1"
    } else if f.enabled {
        "31;1"
    } else {
        "34;1"
    };
    style.paint(code, &wrapped)
}

fn format_blocker(b: &PlannedBlocker, style: Style) -> String {
    let (flag, code) = match b.kind {
        BlockerKind::Soft => ("b", "33;1"),
        BlockerKind::Hard => ("B", "31;1"),
    };
    let tag = format!("[{}]", style.paint(code, &format!("blocks  {flag}   ")));
    let blocked = if b.blocked.is_empty() {
        String::new()
    } else {
        format!(" (is blocking {})", b.blocked.join(", "))
    };
    let state = if b.resolved {
        String::new()
    } else {
        format!(" {}", style.paint("31;1", "[UNRESOLVED]"))
    };
    format!(
        "{tag} {} (from {}){blocked}{state}",
        style.paint(code, &b.atom),
        b.owner
    )
}

fn format_rebuild_causes(causes: &[RebuildCause], style: Style) -> String {
    let mut buf = format!(
        "{}\n\n",
        style.paint("1", "The following packages are causing rebuilds:")
    );
    for c in causes {
        let trigger = format!("{}:{}", c.trigger_cpv, c.trigger_slot);
        buf.push_str(&format!(
            "  {} causes rebuilds for:\n",
            style.paint("36;1", &trigger)
        ));
        for consumer in &c.rebuilt {
            buf.push_str(&format!("    {}\n", style.paint("32", consumer)));
        }
    }
    buf
}

fn format_candidate(cand: &str, style: Style) -> String {
    if let Some((pkg, rest)) = cand.split_once(" (masked by: ")
        && let Some(mask) = rest.strip_suffix(')')
    {
        return format!(
            "{} ({} {})",
            style.paint("32", pkg),
            style.paint("31;1", "masked by:"),
            style.paint("33;1", mask)
        );
    }
    if let Some(pkg) = cand.strip_prefix("required by installed ") {
        return format!("required by installed {}", style.paint("35", pkg));
    }
    if cand.starts_with("All ebuilds") {
        return style.paint("31;1", cand);
    }
    cand.to_owned()
}

fn format_skipped_updates(skipped: &[SkippedUpdate], style: Style) -> String {
    let header = if skipped.len() == 1 {
        "The following update has been skipped due to unsatisfied dependencies:"
    } else {
        "The following updates have been skipped due to unsatisfied dependencies:"
    };
    let mut buf = format!(
        "{} {}\n\n",
        style.paint("31;1", "!!!"),
        style.paint("33;1", header)
    );
    for s in skipped {
        buf.push_str(&format!("{}\n", style.paint("1", &s.cp_slot)));
        buf.push_str(&format!(
            "  selected: {}\n",
            style.paint("35;1", &s.selected)
        ));
        buf.push_str(&format!(
            "  skipped:  {} ({})\n",
            style.paint("32;1", &s.skipped),
            style.paint("33", &s.reason)
        ));
        if let Some(atom) = &s.required_atom {
            buf.push_str(&format!("  required: {}\n", style.paint("33;1", atom)));
        }
        for cand in &s.candidates {
            buf.push_str(&format!("    - {}\n", format_candidate(cand, style)));
        }
        buf.push('\n');
    }
    buf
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

fn format_totals(actions: &[PlannedAction], style: Style) -> String {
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
        "{} {} {noun} ({}), Size of downloads: {}",
        style.paint("1", "Total:"),
        actions.len(),
        parts.join(", "),
        style.paint("36;1", &human_bytes(bytes))
    )
}

fn format_timing(stats: &ResolveStats, style: Style) -> String {
    let total = stats.load_ms + stats.solve_ms + stats.order_ms;
    style.paint(
        "2",
        &format!(
            "Resolved in {total} ms (load: {} ms, solve: {} ms, order: {} ms; {} VDB, {} repo)",
            stats.load_ms, stats.solve_ms, stats.order_ms, stats.vdb_pkgs, stats.repo_pkgs
        ),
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

fn format_conflict_line(line: &str, style: Style) -> String {
    let trimmed = line.trim_start();
    let indent = &line[..line.len() - trimmed.len()];
    if trimmed.starts_with("All ebuilds") || trimmed.starts_with("!!!") {
        return format!("{indent}{}", style.paint("31;1", trimmed));
    }
    if trimmed.contains(" (masked by: ") {
        return format!("{indent}{}", format_candidate(trimmed, style));
    }
    line.to_owned()
}

/// Formats an UNSAT `ConflictReport` cleanly for stderr.
fn format_conflict(c: &ConflictReport, style: Style) -> String {
    let mut buf = format!(
        "{} [{}] {}",
        style.paint("31;1", "!!!"),
        style.paint("33;1", reason_label(c.reason)),
        style.paint("1", &c.summary)
    );
    if !c.explanation.trim().is_empty() {
        buf.push('\n');
        for line in c.explanation.lines() {
            buf.push_str("  ");
            buf.push_str(&format_conflict_line(line, style));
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
#[path = "resolve_out_tests.rs"]
mod tests;
