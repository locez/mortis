//! Output rendering for `mortis resolve`: Portage `-pv`-style human merge
//! lists (ANSI-colored on TTY unless `NO_COLOR` is set, `[ebuild  U  ~]`
//! keyword tags, bold `@world`/`@system`, grouped & enabled-first `USE` +
//! `USE_EXPAND`, `rebuild_causes`, `skipped_updates`), UNSAT `ConflictReport`
//! diagnostics, and `--json` wire serialization.

use std::collections::{BTreeMap, HashSet};
use std::io::{self, IsTerminal, Write};

use mortis_plan::{
    ActionKind, BlockerKind, ChangeKind, ConflictReason, ConflictReport, KeywordTag, PlannedAction,
    PlannedBlocker, RebuildCause, ResolvePlan, ResolveStats, ResolveStatus, SkippedUpdate,
    UseFlagState,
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
    let expand = ExpandLayout::new(&plan.use_expand, &plan.use_expand_hidden);
    if plan.actions.is_empty() && plan.blockers.is_empty() {
        buf.push_str("Nothing to merge.\n");
        append_notices(&mut buf, plan, style);
        buf.push_str(&format!("{}\n", format_timing(&plan.stats)));
        return buf;
    }
    for b in &plan.blockers {
        buf.push_str(&format_blocker(b, style));
        buf.push('\n');
    }
    for a in &plan.actions {
        buf.push_str(&format_action(a, &expand, style));
        buf.push('\n');
    }
    buf.push('\n');
    buf.push_str(&format_totals(&plan.actions));
    buf.push('\n');
    append_notices(&mut buf, plan, style);
    buf.push_str(&format_timing(&plan.stats));
    buf.push('\n');
    buf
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
    let change = match a.change {
        ChangeKind::New => " N ",
        ChangeKind::Upgrade => " U ",
        ChangeKind::Downgrade => " UD",
        ChangeKind::Reinstall => "  R",
        ChangeKind::NewSlot => " NS",
        ChangeKind::SlotRebuild => " rR",
        ChangeKind::Uninstall => "   ",
    };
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

fn format_action(a: &PlannedAction, expand: &ExpandLayout, style: Style) -> String {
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
        line.push_str(&format!(" [{}]", style.paint("34", &old_ref)));
    }
    let use_str = format_use_groups(&a.use_flags, expand, style);
    if !use_str.is_empty() {
        line.push(' ');
        line.push_str(&use_str);
    }
    if a.download_size > 0 {
        line.push_str(&format!(" {}", human_bytes(a.download_size)));
    }
    line
}

fn format_use_groups(flags: &[UseFlagState], expand: &ExpandLayout, style: Style) -> String {
    if flags.is_empty() {
        return String::new();
    }
    let mut plain: Vec<(&UseFlagState, &str)> = Vec::new();
    let mut groups: BTreeMap<&str, Vec<(&UseFlagState, &str)>> = BTreeMap::new();
    for f in flags {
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
        "34"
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
    let state = if b.resolved { "" } else { " [UNRESOLVED]" };
    format!("{tag} {} (from {}){blocked}{state}", b.atom, b.owner)
}

fn format_rebuild_causes(causes: &[RebuildCause], style: Style) -> String {
    let mut buf = format!(
        "{}\n\n",
        style.paint("1", "The following packages are causing rebuilds:")
    );
    for c in causes {
        buf.push_str(&format!(
            "  {}:{} causes rebuilds for:\n",
            style.paint("32;1", &c.trigger_cpv),
            c.trigger_slot
        ));
        for consumer in &c.rebuilt {
            buf.push_str(&format!("    {consumer}\n"));
        }
    }
    buf
}

fn format_skipped_updates(skipped: &[SkippedUpdate], style: Style) -> String {
    let header = if skipped.len() == 1 {
        "The following update has been skipped due to unsatisfied dependencies:"
    } else {
        "The following updates have been skipped due to unsatisfied dependencies:"
    };
    let mut buf = format!("{} {header}\n\n", style.paint("33;1", "!!!"));
    for s in skipped {
        buf.push_str(&format!("{}\n", style.paint("1", &s.cp_slot)));
        buf.push_str(&format!("  selected: {}\n", s.selected));
        buf.push_str(&format!("  skipped:  {} ({})\n", s.skipped, s.reason));
        if let Some(atom) = &s.required_atom {
            buf.push_str(&format!("  required: {atom}\n"));
        }
        for cand in &s.candidates {
            buf.push_str(&format!("    - {cand}\n"));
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
    const ANSI: Style = Style { color: true };

    fn flag(name: &str, enabled: bool) -> UseFlagState {
        UseFlagState {
            name: name.into(),
            enabled,
            changed: false,
            added: false,
            removed: false,
            forced: false,
            masked: false,
        }
    }

    #[test]
    fn renders_actions_use_expand_keyword_tags_causes_and_skipped_updates() {
        let mut quic = flag("quic", true);
        quic.changed = true;
        let mut sslv3 = flag("sslv3", false);
        sslv3.masked = true;
        let mut zstd = flag("zstd", true);
        zstd.changed = true;
        zstd.added = true;
        let mut abi_mips = flag("abi_mips_n32", false);
        abi_mips.masked = true;

        let plan = ResolvePlan {
            schema_version: SCHEMA_VERSION,
            status: ResolveStatus::Resolved,
            actions: vec![
                PlannedAction {
                    kind: ActionKind::Ebuild,
                    change: ChangeKind::Upgrade,
                    cpv: "dev-libs/openssl-3.4.0".into(),
                    old_cpv: Some("dev-libs/openssl-3.3.2".into()),
                    old_repo: Some("gentoo".into()),
                    slot: "0".into(),
                    subslot: Some("3".into()),
                    repo: Some("gentoo".into()),
                    build_id: None,
                    use_flags: vec![
                        sslv3,
                        flag("l10n_zh-CN", true),
                        flag("l10n_ach", false),
                        abi_mips,
                        flag("abi_x86_64", true),
                        flag("abi_x86_32", false),
                        flag("asm", true),
                        quic,
                        zstd,
                    ],
                    download_size: 2 * 1024 * 1024,
                    keyword_tag: Some(KeywordTag::Testing),
                    in_world: true,
                    in_system: true,
                    defined_phases: Vec::new(),
                    ebuild_path: None,
                    deps: Vec::new(),
                },
                PlannedAction {
                    kind: ActionKind::Binpkg,
                    change: ChangeKind::SlotRebuild,
                    cpv: "net-misc/curl-8.11.0".into(),
                    old_cpv: Some("net-misc/curl-8.11.0".into()),
                    old_repo: Some("gentoo".into()),
                    slot: "0".into(),
                    subslot: None,
                    repo: Some("binhost".into()),
                    build_id: Some(2),
                    use_flags: Vec::new(),
                    download_size: 1024 * 1024,
                    keyword_tag: Some(KeywordTag::Unmasked),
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
            skipped_updates: vec![SkippedUpdate {
                cp_slot: "app-i18n/librime-lua:0".into(),
                selected: "app-i18n/librime-lua-20250707183812".into(),
                skipped: "app-i18n/librime-lua-20261129110132".into(),
                reason: "unsatisfied dependencies".into(),
                required_atom: Some(">=app-i18n/librime-1.18:0=".into()),
                candidates: vec![
                    "app-i18n/librime-1.18.0::gentoo (masked by: ~amd64 keyword)".into(),
                ],
            }],
            rebuild_causes: vec![RebuildCause {
                trigger_cpv: "app-i18n/opencc-1.4.2".into(),
                trigger_slot: "0/1.4".into(),
                rebuilt: vec!["app-i18n/librime-1.16.1-r1".into()],
            }],
            use_expand: vec!["ABI_MIPS".into(), "ABI_X86".into(), "L10N".into()],
            use_expand_hidden: vec!["ABI_MIPS".into()],
        };

        let text = format_plan(&plan, PLAIN);
        assert!(text.contains("!!! overlay foo missing md5-cache"), "{text}");
        assert!(
            text.contains(
                "[blocks  b   ] !<dev-libs/old-1 (from dev-libs/openssl-3.4.0) (is blocking dev-libs/old-0.9)"
            ),
            "{text}"
        );
        // Compact [old_ver::old_repo], enabled-first USE, USE_EXPAND grouped, ABI_MIPS hidden.
        assert!(
            text.contains(
                "[ebuild  U  ~] dev-libs/openssl-3.4.0:0/3::gentoo [3.3.2::gentoo] \
                 USE=\"asm +quic* +zstd%* (-sslv3)\" ABI_X86=\"64 -32\" L10N=\"zh-CN -ach\" 2.0 MiB"
            ),
            "{text}"
        );
        assert!(!text.contains("ABI_MIPS"), "{text}");
        assert!(
            text.contains(
                "[binary  rR #] net-misc/curl-8.11.0-2:0::binhost [8.11.0::gentoo] 1.0 MiB"
            ),
            "{text}"
        );
        assert!(
            text.contains("[uninstall   ] dev-libs/old-0.9:0\n"),
            "{text}"
        );
        assert!(
            text.contains(
                "Total: 3 packages (1 upgrade, 1 slot rebuild, 1 uninstall, 1 binary), Size of downloads: 3.0 MiB"
            ),
            "{text}"
        );
        assert!(
            text.contains(
                "app-i18n/opencc-1.4.2:0/1.4 causes rebuilds for:\n    app-i18n/librime-1.16.1-r1"
            ),
            "{text}"
        );
        assert!(
            text.contains(
                "!!! The following update has been skipped due to unsatisfied dependencies:"
            ),
            "{text}"
        );
        assert!(
            text.contains("required: >=app-i18n/librime-1.18:0="),
            "{text}"
        );

        // Bold system/world vs normal transitive dep coloring on TTY.
        let colored = format_plan(&plan, ANSI);
        assert!(
            colored.contains("\x1b[36;1mdev-libs/openssl-3.4.0\x1b[0m"),
            "{colored}"
        );
        assert!(
            colored.contains("\x1b[35mnet-misc/curl-8.11.0-2\x1b[0m"),
            "{colored}"
        );
    }

    #[test]
    fn hidden_use_expand_shown_when_flag_changed() {
        let mut changed_hidden = flag("abi_mips_n32", true);
        changed_hidden.changed = true;
        let expand = ExpandLayout::new(&["ABI_MIPS".into()], &["ABI_MIPS".into()]);
        assert_eq!(
            format_use_groups(&[changed_hidden], &expand, PLAIN),
            "ABI_MIPS=\"+n32*\""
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
