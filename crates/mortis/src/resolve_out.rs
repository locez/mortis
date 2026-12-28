//! Output rendering for `mortis resolve` (and unified `weave --dry-run` preview):
//! Portage `-pv`-style human merge lists (preserving `[ebuild  U  ~]` badges,
//! bottom-up topological order, and Gentoo red/blue/green/yellow USE colors),
//! honest `-v`/`-q` verbosity, scanability polish (`:slot` cyan, `::repo` dim,
//! deduped `::old_repo`, clear `binary`/`ebuild` breakdown below notices),
//! UNSAT `ConflictReport` diagnostics + `ConfigFixHint` blocks, and `--json`.

use std::collections::{BTreeMap, HashSet};
use std::io::{self, Write};

use mortis_plan::{
    ActionKind, BlockerKind, ChangeKind, ConfigFixHint, ConflictReason, ConflictReport, ExecReport,
    KeywordTag, LicenseAlternative, PlannedAction, PlannedBlocker, RebuildCause, ResolvePlan,
    ResolveStats, ResolveStatus, SkippedUpdate, UseFlagState,
};

use crate::args::{CommandKind, Verbosity};
use crate::output::{ColorChoice, Style, human_bytes};
use crate::resolve_tree;

/// Prints `plan` in JSON (stdout) or human `-pv` / `-pvt` format (stdout +
/// conflict details on stderr).
pub(crate) fn render(
    plan: &ResolvePlan,
    json: bool,
    verbosity: Verbosity,
    tree: bool,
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
        write_unsat_human(plan, verbosity, style, &mut err);
        return Ok(());
    }
    let style = Style::for_stdout(color);
    let mut out = io::stdout().lock();
    let _ = write!(
        out,
        "{}",
        format_plan_inner(plan, None, verbosity, tree, style)
    );
    Ok(())
}

/// Prints a single unified `weave --dry-run` preview on stdout with inline
/// `[barrier]` tags on barrier items and a concise barrier summary line.
pub(crate) fn render_dry_run(
    plan: &ResolvePlan,
    report: &ExecReport,
    invoked_as: CommandKind,
    verbosity: Verbosity,
    tree: bool,
    color: ColorChoice,
) -> Result<(), String> {
    let style = Style::for_stdout(color);
    let mut out = io::stdout().lock();
    let _ = write!(
        out,
        "{}",
        format_plan_dry_run(plan, report, invoked_as, verbosity, tree, style)
    );
    Ok(())
}

/// Formats a resolved plan in flat `-pv`-style text using `verbosity` (shared with `prompt`).
pub(crate) fn format_plan_with(plan: &ResolvePlan, verbosity: Verbosity, style: Style) -> String {
    format_plan_inner(plan, None, verbosity, false, style)
}

/// Formats a unified `weave --dry-run` plan with inline `[barrier]` tags and a
/// barrier summary line (pure function for testing).
pub(crate) fn format_plan_dry_run(
    plan: &ResolvePlan,
    report: &ExecReport,
    invoked_as: CommandKind,
    verbosity: Verbosity,
    tree: bool,
    style: Style,
) -> String {
    format_plan_inner(plan, Some((report, invoked_as)), verbosity, tree, style)
}

pub(crate) fn action_kind_tag(kind: ActionKind) -> u8 {
    match kind {
        ActionKind::Ebuild => 0,
        ActionKind::Binpkg => 1,
        ActionKind::Uninstall => 2,
    }
}

pub(crate) fn format_plan_inner(
    plan: &ResolvePlan,
    dry_run: Option<(&ExecReport, CommandKind)>,
    verbosity: Verbosity,
    tree: bool,
    style: Style,
) -> String {
    let mut buf = String::new();
    for w in &plan.warnings {
        buf.push_str(&format!("{} {w}\n", style.paint("33;1", "!!!")));
    }
    let expand = ExpandLayout::new(&plan.use_expand, &plan.use_expand_hidden);
    if plan.actions.is_empty() && plan.blockers.is_empty() {
        buf.push_str("Nothing to merge.\n");
        append_notices(&mut buf, plan, style);
        if verbosity != Verbosity::Quiet {
            buf.push_str(&format!(
                "{}\n",
                format_timing(&plan.stats, verbosity, style)
            ));
        }
        return buf;
    }
    let barrier_keys: HashSet<(&str, u8)> = dry_run
        .map(|(rep, _)| {
            rep.items
                .iter()
                .filter(|i| i.barrier)
                .map(|i| (i.cpv.as_str(), action_kind_tag(i.kind)))
                .collect()
        })
        .unwrap_or_default();

    for b in &plan.blockers {
        buf.push_str(&format_blocker(b, style));
        buf.push('\n');
    }
    if tree {
        resolve_tree::write_action_tree(&mut buf, plan, &expand, &barrier_keys, verbosity, style);
    } else {
        for a in &plan.actions {
            let is_barrier = barrier_keys.contains(&(a.cpv.as_str(), action_kind_tag(a.kind)));
            buf.push_str(&format_action(a, &expand, is_barrier, verbosity, style));
            buf.push('\n');
        }
    }
    append_notices(&mut buf, plan, style);
    if !buf.ends_with("\n\n") {
        buf.push('\n');
    }
    buf.push_str(&format_totals(&plan.actions, style));
    buf.push('\n');
    if let Some((rep, invoked_as)) = dry_run {
        buf.push_str(&format_dry_run_summary(rep, invoked_as, style));
        buf.push('\n');
    }
    if verbosity != Verbosity::Quiet {
        buf.push_str(&format_timing(&plan.stats, verbosity, style));
        buf.push('\n');
    }
    buf
}

fn format_dry_run_summary(report: &ExecReport, invoked_as: CommandKind, style: Style) -> String {
    let barriers = report.items.iter().filter(|i| i.barrier).count();
    let noun = if report.summary.planned == 1 {
        "action"
    } else {
        "actions"
    };
    let b_noun = if barriers == 1 { "barrier" } else { "barriers" };
    let ms = report.summary.elapsed_ms;
    let time_str = if ms < 1000 {
        format!("{ms} ms")
    } else {
        format!("{:.1} s", ms as f64 / 1000.0)
    };
    let label = format!("mortis {} (dry-run):", invoked_as.label());
    format!(
        "{} {} {noun} planned, {} merge-wait {b_noun} {}",
        style.paint("1", &label),
        style.paint("32;1", &report.summary.planned.to_string()),
        style.paint(
            if barriers > 0 { "33;1" } else { "2" },
            &barriers.to_string()
        ),
        style.paint("2", &format!("({time_str})"))
    )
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
pub(crate) struct ExpandLayout {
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

pub(crate) fn action_badge(a: &PlannedAction, style: Style) -> String {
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
    // Q3(a): omit redundant `::old_repo` when repository did not change.
    Some(match a.old_repo.as_deref() {
        Some(old_repo) if a.repo.as_deref() != Some(old_repo) => format!("{base}::{old_repo}"),
        _ => base.to_owned(),
    })
}

/// Formats an action's colored CPV (with optional `-build_id`), `:slot[/subslot]`,
/// `::repo`, and `[old_ver]` reference (shared with [`crate::resolve_tree`]).
pub(crate) fn format_action_identity(a: &PlannedAction, style: Style) -> String {
    let mut name = a.cpv.clone();
    if let Some(bid) = a.build_id {
        name.push_str(&format!("-{bid}"));
    }
    let mut line = style.paint(pkg_color(a), &name);
    if !a.slot.is_empty() {
        let mut slot_str = format!(":{}", a.slot);
        if let Some(sub) = &a.subslot {
            slot_str.push('/');
            slot_str.push_str(sub);
        }
        line.push_str(&style.paint("36", &slot_str));
    }
    if let Some(repo) = &a.repo {
        line.push_str(&style.paint("2", &format!("::{repo}")));
    }
    if let Some(old_ref) = format_old_ref(a) {
        line.push_str(&format!(" [{}]", style.paint("34;1", &old_ref)));
    }
    line
}

/// Formats an action's trailing `[barrier]` tag, grouped USE flags, and
/// download size (prefixed with spaces when non-empty; shared with
/// [`crate::resolve_tree`]).
pub(crate) fn format_action_tail(
    a: &PlannedAction,
    expand: &ExpandLayout,
    is_barrier: bool,
    verbosity: Verbosity,
    style: Style,
) -> String {
    let mut tail = String::new();
    if is_barrier {
        tail.push_str(&format!(" {}", style.paint("33;1", "[barrier]")));
    }
    let use_str = format_use_groups_with(&a.use_flags, expand, verbosity, style);
    if !use_str.is_empty() {
        tail.push(' ');
        tail.push_str(&use_str);
    }
    if a.download_size > 0 {
        tail.push_str(&format!(" {}", human_bytes(a.download_size)));
    }
    tail
}

fn format_action(
    a: &PlannedAction,
    expand: &ExpandLayout,
    is_barrier: bool,
    verbosity: Verbosity,
    style: Style,
) -> String {
    let badge = action_badge(a, style);
    let identity = format_action_identity(a, style);
    let tail = format_action_tail(a, expand, is_barrier, verbosity, style);
    format!("{badge} {identity}{tail}")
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
    // Gentoo Portage USE color palette: red=enabled, blue=disabled, green=changed, yellow=added/removed.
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
    if cand.starts_with("... ") {
        return style.paint("2", cand);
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
    for (idx, s) in skipped.iter().enumerate() {
        if idx > 0 {
            buf.push('\n');
        }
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
    let mut ebuilds = 0usize;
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
        match a.kind {
            ActionKind::Binpkg => binaries += 1,
            ActionKind::Ebuild => ebuilds += 1,
            ActionKind::Uninstall => {}
        }
        bytes = bytes.saturating_add(a.download_size);
    }
    let change_parts: Vec<String> = counts
        .values()
        .map(|&(kind, n)| format!("{n} {}", change_label(kind, n)))
        .collect();
    let mut source_parts = Vec::new();
    if binaries > 0 || ebuilds > 0 {
        if binaries > 0 {
            source_parts.push(style.paint("35", &format!("{binaries} binary")));
        }
        if ebuilds > 0 {
            source_parts.push(style.paint("32", &format!("{ebuilds} ebuild")));
        }
    }
    let breakdown = if source_parts.is_empty() {
        change_parts.join(", ")
    } else {
        format!("{}; {}", change_parts.join(", "), source_parts.join(", "))
    };
    let noun = if actions.len() == 1 {
        "package"
    } else {
        "packages"
    };
    format!(
        "{} {} {noun} ({breakdown}), Size of downloads: {}",
        style.paint("1", "Total:"),
        actions.len(),
        style.paint("36;1", &human_bytes(bytes))
    )
}

fn format_timing(stats: &ResolveStats, verbosity: Verbosity, style: Style) -> String {
    let total = stats.load_ms + stats.solve_ms + stats.order_ms;
    let text = if verbosity == Verbosity::Verbose {
        format!(
            "Resolved in {total} ms (load: {} ms, solve: {} ms, order: {} ms; {} VDB, {} repo)",
            stats.load_ms, stats.solve_ms, stats.order_ms, stats.vdb_pkgs, stats.repo_pkgs
        )
    } else {
        format!("Resolved in {total} ms")
    };
    style.paint("2", &text)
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

fn highlight_first(text: &str, needle: &str, code: &str, style: Style) -> Option<String> {
    let idx = text.find(needle)?;
    let (before, rest) = text.split_at(idx);
    let (matched, after) = rest.split_at(needle.len());
    Some(format!("{before}{}{after}", style.paint(code, matched)))
}

fn format_conflict_line(line: &str, style: Style) -> String {
    let trimmed = line.trim_start();
    let indent = &line[..line.len() - trimmed.len()];
    if trimmed == "Detailed conflict candidates:" {
        return format!("{indent}{}", style.paint("36;1", trimmed));
    }
    if let Some(rest) = trimmed.strip_prefix("required by:") {
        return format!("{indent}{}{rest}", style.paint("36", "required by:"));
    }
    if trimmed.starts_with("All ebuilds") || trimmed.starts_with("!!!") {
        return format!("{indent}{}", style.paint("31;1", trimmed));
    }
    if trimmed.contains(" (masked by: ") {
        return format!("{indent}{}", format_candidate(trimmed, style));
    }
    if let Some((before, after)) = trimmed.split_once("did you mean:") {
        return format!(
            "{indent}{before}{}{}",
            style.paint("36;1", "did you mean:"),
            style.paint("1", after)
        );
    }
    for (needle, code) in [
        ("masked by package.mask", "31;1"),
        ("REQUIRED_USE unsatisfied", "31;1"),
        ("missing keyword", "33;1"),
        ("unaccepted license", "33;1"),
    ] {
        if let Some(highlighted) = highlight_first(trimmed, needle, code, style) {
            return format!("{indent}{highlighted}");
        }
    }
    line.to_owned()
}

fn hint_covered_by_config_fix(hint: &str, fixes: &[ConfigFixHint]) -> bool {
    fixes
        .iter()
        .any(|fix| hint.contains(&fix.line) && hint.contains(&fix.file))
}

/// Appends the standard `pass --autounmask-write to apply` hint onto a purely
/// fixable UNSAT `ResolvePlan` when `--autounmask-write` is disabled.
pub(crate) fn append_autounmask_hint(plan: &mut ResolvePlan) {
    const HINT: &str = "pass --autounmask-write to apply";
    if let Some(conflict) = plan.conflict.as_mut()
        && conflict.is_purely_fixable()
        && !conflict
            .hints
            .iter()
            .any(|h| h.contains("--autounmask-write"))
    {
        conflict.hints.push(HINT.to_owned());
    }
}

/// Writes a human-readable UNSAT conflict diagnostic and timing line to `err`.
pub(crate) fn write_unsat_human(
    plan: &ResolvePlan,
    verbosity: Verbosity,
    style: Style,
    err: &mut (impl Write + ?Sized),
) {
    if let Some(conflict) = &plan.conflict {
        let _ = writeln!(err, "{}", format_conflict(conflict, style));
    } else {
        let _ = writeln!(
            err,
            "{} Dependency resolution failed (unsatisfiable).",
            style.paint("31;1", "!!!")
        );
    }
    if verbosity != Verbosity::Quiet {
        let _ = writeln!(err, "{}", format_timing(&plan.stats, verbosity, style));
    }
}

/// Formats one `|| ( ... )` license-alternatives warning line for stderr.
pub(crate) fn format_license_alternative(alt: &LicenseAlternative, style: Style) -> String {
    let chosen = alt.chosen.join(" ");
    let branches: Vec<String> = alt.alternatives.iter().map(|b| b.join(" ")).collect();
    format!(
        "{} {} for {}: selected '{}' from || ( {} ); inspect alternatives or pass --autounmask-license=n to select manually.",
        style.paint("33;1", "!!!"),
        style.paint("33;1", "LICENSE ALTERNATIVES"),
        style.paint("1", &alt.atom),
        style.paint("32;1", &chosen),
        branches.join(" | "),
    )
}

/// Formats an UNSAT `ConflictReport` cleanly for stderr (including copy-pasteable
/// `/etc/portage/...` `config_fixes`, `license_alternatives` warnings, and
/// deduplicated `hints`).
pub(crate) fn format_conflict(c: &ConflictReport, style: Style) -> String {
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
    if !c.config_fixes.is_empty() {
        let mut by_file: BTreeMap<&str, Vec<&ConfigFixHint>> = BTreeMap::new();
        for fix in &c.config_fixes {
            by_file.entry(fix.file.as_str()).or_default().push(fix);
        }
        buf.push_str(&format!(
            "{}\n",
            style.paint("36;1", "Suggested Portage configuration:")
        ));
        for (file, entries) in by_file {
            buf.push_str(&format!(
                "  {}\n",
                style.paint("33;1", &format!("# {file}"))
            ));
            for fix in entries {
                match &fix.note {
                    Some(note) => buf.push_str(&format!(
                        "  {}  {}\n",
                        style.paint("32;1", &fix.line),
                        style.paint("2", &format!("# {note}"))
                    )),
                    None => buf.push_str(&format!("  {}\n", style.paint("32;1", &fix.line))),
                }
            }
        }
    }
    for alt in &c.license_alternatives {
        buf.push_str(&format_license_alternative(alt, style));
        buf.push('\n');
    }
    for hint in &c.hints {
        if hint_covered_by_config_fix(hint, &c.config_fixes) {
            continue;
        }
        buf.push_str(&format!("{} {hint}\n", style.paint("36;1", "hint:")));
    }
    buf.trim_end().to_owned()
}

#[cfg(test)]
#[path = "resolve_out_tests.rs"]
mod tests;
