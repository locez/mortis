//! JSON, human (Normal / Verbose), and Quiet output renderers for
//! `mortis doctor`.

use serde_json::{Value, json};

use crate::args::Verbosity;
use crate::output::Style;

use super::{
    DoctorReport, ObsoleteRule, OrphanPackage, PreservedLibFinding, StaleInstalledFinding,
};

/// Maximum `CONFIG_PROTECT` files printed in Normal verbosity before
/// suggesting `-v`.
const MAX_CFG_PROTECT_NORMAL: usize = 10;

/// Maximum findings printed per list section (`obsolete_rules`,
/// `orphan_packages`, `stale_installed`, `world_missing`, `preserved_libs`) in
/// Normal verbosity before suggesting `-v`.
const MAX_SECTION_NORMAL: usize = 25;

/// Serializes `report` into the `mortis doctor --json` schema.
pub(super) fn report_json(report: &DoctorReport) -> Value {
    let obsolete_rules: Vec<Value> = report
        .obsolete_rules
        .iter()
        .map(|r| {
            let mut obj = json!({
                "kind": r.kind.as_str(),
                "category": r.category,
                "file": r.file,
                "line": r.line,
                "atom": r.atom,
                "zz_mortis": r.zz_mortis,
                "reason": r.reason,
            });
            if !r.stale_flags.is_empty()
                && let Some(map) = obj.as_object_mut()
            {
                map.insert("stale_flags".to_owned(), json!(r.stale_flags));
            }
            obj
        })
        .collect();

    let orphan_packages: Vec<Value> = report
        .orphan_packages
        .iter()
        .map(|o| json!({ "cpv": o.cpv, "slot": o.slot, "repo": o.repo }))
        .collect();

    let stale_installed: Vec<Value> = report
        .stale_installed
        .iter()
        .map(|s| {
            json!({
                "cpv": s.cpv,
                "slot": s.slot,
                "repo": s.repo,
                "reason": s.reason.as_str(),
                "detail": s.detail,
                "latest_available": s.latest_available,
            })
        })
        .collect();

    let preserved_libs: Vec<Value> = report
        .preserved_libs
        .iter()
        .map(|p| json!({ "cpv": p.cpv, "paths": p.paths }))
        .collect();

    let mut doc = json!({
        "healthy": report.is_healthy(),
        "issue_count": report.issue_count(),
        "obsolete_rules": obsolete_rules,
        "orphan_packages": orphan_packages,
        "stale_installed": stale_installed,
        "world_missing": report.world_missing,
        "preserved_libs": preserved_libs,
        "config_protect": report.config_protect,
        "vdb_remnants": report.vdb_remnants,
        "warnings": report.warnings,
        "elapsed_ms": report.elapsed_ms,
    });
    if !report.skipped_checks.is_empty()
        && let Some(map) = doc.as_object_mut()
    {
        map.insert(
            "skipped_checks".to_owned(),
            Value::Array(
                report
                    .skipped_checks
                    .iter()
                    .map(|s| json!({ "check": s.check, "reason": s.reason }))
                    .collect(),
            ),
        );
    }
    doc
}

/// Renders `report` for Normal, Verbose, or Quiet verbosity.
pub(super) fn format_report(report: &DoctorReport, verbosity: Verbosity, style: Style) -> String {
    if verbosity == Verbosity::Quiet {
        return format_quiet(report);
    }

    let mut out = String::new();
    for w in &report.warnings {
        out.push_str(&format!("{} {w}\n", style.paint("33;1", "!!!")));
    }

    if report.is_healthy() {
        out.push_str(&format!(
            "{} {} {}\n",
            style.paint("32;1", "*"),
            style.paint("32;1", "System healthy: no issues found"),
            style.paint("2", &format!("(checked in {} ms).", report.elapsed_ms)),
        ));
    } else if report.issue_count() == 0 {
        let summary = if !report.warnings.is_empty() {
            let n = report.warnings.len();
            let noun = if n == 1 { "warning" } else { "warnings" };
            format!("Audit incomplete: {n} {noun} encountered")
        } else {
            "Audit incomplete: no issues found in completed checks".to_owned()
        };
        out.push_str(&format!(
            "{} {} {}\n",
            style.paint("33;1", "*"),
            style.paint("33;1", &summary),
            style.paint("2", &format!("(checked in {} ms).", report.elapsed_ms)),
        ));
    } else {
        let mut sections: Vec<String> = Vec::new();
        if !report.obsolete_rules.is_empty() {
            sections.push(format_obsolete_section(
                &report.obsolete_rules,
                verbosity,
                style,
            ));
        }
        if !report.orphan_packages.is_empty() {
            sections.push(format_orphan_section(
                &report.orphan_packages,
                verbosity,
                style,
            ));
        }
        if !report.stale_installed.is_empty() {
            sections.push(format_stale_installed_section(
                &report.stale_installed,
                verbosity,
                style,
            ));
        }
        if !report.world_missing.is_empty() {
            sections.push(format_world_section(
                &report.world_missing,
                verbosity,
                style,
            ));
        }
        if !report.preserved_libs.is_empty() {
            sections.push(format_preserved_section(
                &report.preserved_libs,
                verbosity,
                style,
            ));
        }
        if !report.config_protect.is_empty() {
            sections.push(format_cfg_protect_section(
                &report.config_protect,
                verbosity,
                style,
            ));
        }
        if !report.vdb_remnants.is_empty() {
            sections.push(format_vdb_remnants_section(
                &report.vdb_remnants,
                verbosity,
                style,
            ));
        }

        let section_count = sections.len();
        out.push_str(&sections.join("\n"));

        let issue_count = report.issue_count();
        let issue_noun = if issue_count == 1 { "issue" } else { "issues" };
        let check_noun = if section_count == 1 {
            "check"
        } else {
            "checks"
        };
        out.push_str(&format!(
            "\n{}\n",
            style.paint(
                "2",
                &format!(
                    "Found {issue_count} {issue_noun} across {section_count} {check_noun} in {} ms.",
                    report.elapsed_ms
                ),
            )
        ));
    }

    for s in &report.skipped_checks {
        let note = format!("note: skipped {} check ({})", s.label, s.reason);
        out.push_str(&format!("{}\n", style.paint("2", &note)));
    }
    out
}

fn format_quiet(report: &DoctorReport) -> String {
    let mut out = String::new();
    for r in &report.obsolete_rules {
        let tag = if r.zz_mortis { " [zz-mortis]" } else { "" };
        out.push_str(&format!(
            "{}:{}: {}{tag}: {}\n",
            r.file, r.line, r.atom, r.reason
        ));
    }
    for o in &report.orphan_packages {
        if o.repo.is_empty() {
            out.push_str(&format!("orphan: {}:{}\n", o.cpv, o.slot));
        } else {
            out.push_str(&format!("orphan: {}:{}::{}\n", o.cpv, o.slot, o.repo));
        }
    }
    for s in &report.stale_installed {
        out.push_str(&format!("stale: {}:{} ({})\n", s.cpv, s.slot, s.detail));
    }
    for atom in &report.world_missing {
        out.push_str(&format!("world: {atom} (not installed)\n"));
    }
    for p in &report.preserved_libs {
        out.push_str(&format!(
            "preserved-lib: {} ({})\n",
            p.cpv,
            p.paths.join(", ")
        ));
    }
    for path in &report.config_protect {
        out.push_str(&format!("config-protect: {path}\n"));
    }
    for path in &report.vdb_remnants {
        out.push_str(&format!("vdb-remnant: {path}\n"));
    }
    for warning in &report.warnings {
        out.push_str(&format!("warning: {warning}\n"));
    }
    for s in &report.skipped_checks {
        out.push_str(&format!("skipped: {} ({})\n", s.check, s.reason));
    }
    out
}

fn section_header(title: &str, count: usize, style: Style) -> String {
    format!(
        "{} {} {}\n",
        style.paint("33;1", ">>>"),
        style.paint("1", title),
        style.paint("33;1", &format!("({count}):")),
    )
}

fn section_visible_len(total: usize, max_normal: usize, verbosity: Verbosity) -> usize {
    if verbosity == Verbosity::Verbose {
        total
    } else {
        total.min(max_normal)
    }
}

fn push_more_line(out: &mut String, shown: usize, total: usize, style: Style) {
    if shown < total {
        out.push_str(&format!(
            "  {}\n",
            style.paint(
                "2",
                &format!("... and {} more (use -v to show all)", total - shown),
            )
        ));
    }
}

fn format_pkg_line(cpv: &str, slot: &str, repo: &str, style: Style) -> String {
    let mut line = format!("  {}", style.paint("32;1", cpv));
    if !slot.is_empty() {
        line.push_str(&style.paint("2", &format!(":{slot}")));
    }
    if !repo.is_empty() {
        line.push_str(&style.paint("2", &format!("::{repo}")));
    }
    line
}

fn format_obsolete_section(rules: &[ObsoleteRule], verbosity: Verbosity, style: Style) -> String {
    let mut out = section_header(
        "Obsolete / redundant /etc/portage rules",
        rules.len(),
        style,
    );
    let shown = section_visible_len(rules.len(), MAX_SECTION_NORMAL, verbosity);
    for r in &rules[..shown] {
        let loc = style.paint("36", &format!("{}:{}", r.file, r.line));
        let atom = style.paint("32;1", &r.atom);
        let tag = if r.zz_mortis {
            format!(" {}", style.paint("35;1", "[zz-mortis]"))
        } else {
            String::new()
        };
        let reason = style.paint("33", &r.reason);
        out.push_str(&format!("  {loc}  {atom}{tag}\n    {reason}\n"));
    }
    push_more_line(&mut out, shown, rules.len(), style);
    out
}

fn format_orphan_section(orphans: &[OrphanPackage], verbosity: Verbosity, style: Style) -> String {
    let mut out = section_header("Installed orphan packages", orphans.len(), style);
    let shown = section_visible_len(orphans.len(), MAX_SECTION_NORMAL, verbosity);
    for o in &orphans[..shown] {
        out.push_str(&format_pkg_line(&o.cpv, &o.slot, &o.repo, style));
        out.push('\n');
    }
    push_more_line(&mut out, shown, orphans.len(), style);
    out
}

fn format_stale_installed_section(
    stale: &[StaleInstalledFinding],
    verbosity: Verbosity,
    style: Style,
) -> String {
    let mut out = section_header(
        "Installed versions removed from repos or masked",
        stale.len(),
        style,
    );
    let shown = section_visible_len(stale.len(), MAX_SECTION_NORMAL, verbosity);
    for s in &stale[..shown] {
        let head = format_pkg_line(&s.cpv, &s.slot, &s.repo, style);
        out.push_str(&format!("{head}\n    {}\n", style.paint("33", &s.detail)));
    }
    push_more_line(&mut out, shown, stale.len(), style);
    out
}

fn format_world_section(entries: &[String], verbosity: Verbosity, style: Style) -> String {
    let mut out = section_header("Uninstalled @world entries", entries.len(), style);
    let shown = section_visible_len(entries.len(), MAX_SECTION_NORMAL, verbosity);
    for atom in &entries[..shown] {
        out.push_str(&format!("  {}\n", style.paint("33;1", atom)));
    }
    push_more_line(&mut out, shown, entries.len(), style);
    out.push_str(&format!(
        "  {} remove stale entries with {}\n",
        style.paint("36;1", "hint:"),
        style.paint("1", "'mortis --deselect <atom>'"),
    ));
    out
}

fn format_preserved_section(
    libs: &[PreservedLibFinding],
    verbosity: Verbosity,
    style: Style,
) -> String {
    let mut out = section_header("Pending @preserved-rebuild", libs.len(), style);
    let shown = section_visible_len(libs.len(), MAX_SECTION_NORMAL, verbosity);
    for p in &libs[..shown] {
        out.push_str(&format!(
            "  {}: {}\n",
            style.paint("35;1", &p.cpv),
            style.paint("36", &p.paths.join(", "))
        ));
    }
    push_more_line(&mut out, shown, libs.len(), style);
    out.push_str(&format!(
        "  {} run {}\n",
        style.paint("36;1", "hint:"),
        style.paint("1", "'mortis weave @preserved-rebuild'"),
    ));
    out
}

fn format_cfg_protect_section(paths: &[String], verbosity: Verbosity, style: Style) -> String {
    let mut out = section_header("Pending CONFIG_PROTECT updates", paths.len(), style);
    let shown = section_visible_len(paths.len(), MAX_CFG_PROTECT_NORMAL, verbosity);
    for path in &paths[..shown] {
        out.push_str(&format!("  {}\n", style.paint("36", path)));
    }
    push_more_line(&mut out, shown, paths.len(), style);
    out.push_str(&format!(
        "  {} run {} or {}\n",
        style.paint("36;1", "hint:"),
        style.paint("1", "'dispatch-conf'"),
        style.paint("1", "'etc-update'"),
    ));
    out
}

fn format_vdb_remnants_section(paths: &[String], verbosity: Verbosity, style: Style) -> String {
    let mut out = section_header("Stale VDB merge remnants", paths.len(), style);
    let shown = section_visible_len(paths.len(), MAX_SECTION_NORMAL, verbosity);
    for path in &paths[..shown] {
        out.push_str(&format!("  {}\n", style.paint("33", path)));
    }
    push_more_line(&mut out, shown, paths.len(), style);
    out.push_str(&format!(
        "  {} inspect and clean stale interrupted-merge directories under {}\n",
        style.paint("36;1", "hint:"),
        style.paint("1", "/var/db/pkg"),
    ));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cmd_doctor::{
        ObsoleteRuleKind, StaleInstalledReason, record_preserved_rebuild_error,
    };

    const PLAIN: Style = Style::new(false);
    const ANSI: Style = Style::new(true);

    #[test]
    fn healthy_report_renders_concise_human_empty_quiet_and_valid_json() {
        let report = DoctorReport {
            elapsed_ms: 14,
            ..Default::default()
        };
        assert!(report.is_healthy());
        assert_eq!(report.issue_count(), 0);
        assert_eq!(
            format_report(&report, Verbosity::Normal, PLAIN),
            "* System healthy: no issues found (checked in 14 ms).\n"
        );
        assert_eq!(format_report(&report, Verbosity::Quiet, PLAIN), "");
        assert!(format_report(&report, Verbosity::Normal, ANSI).contains('\x1b'));

        let doc = report_json(&report);
        assert_eq!(doc["healthy"], true);
        assert_eq!(doc["issue_count"], 0);
        assert_eq!(doc["stale_installed"], json!([]));
        assert_eq!(doc["elapsed_ms"], 14);
        assert!(doc.get("skipped_checks").is_none());
    }

    #[test]
    fn preserved_rebuild_error_distinguishes_permission_denied_from_warnings() {
        const NOTE: &str =
            "note: skipped @preserved-rebuild check (requires root or 'portage' group)";
        let (mut warnings, mut skipped) = (Vec::new(), Vec::new());
        record_preserved_rebuild_error(
            "cannot read /var/lib/portage/preserved_libs_registry: Permission denied (os error 13)",
            &mut warnings,
            &mut skipped,
        );
        assert!(warnings.is_empty() && skipped.len() == 1);
        record_preserved_rebuild_error(
            "invalid preserved_libs_registry JSON: expected '{'",
            &mut warnings,
            &mut skipped,
        );
        assert_eq!((warnings.len(), skipped.len()), (1, 1));

        let mut report = DoctorReport {
            skipped_checks: skipped,
            elapsed_ms: 9,
            ..Default::default()
        };
        assert!(!report.is_healthy());
        assert_eq!(
            format_report(&report, Verbosity::Normal, PLAIN),
            format!(
                "* Audit incomplete: no issues found in completed checks (checked in 9 ms).\n{NOTE}\n"
            )
        );
        let ansi = format_report(&report, Verbosity::Normal, ANSI);
        assert!(ansi.contains(&format!("\x1b[2m{NOTE}\x1b[0m\n")));
        assert_eq!(
            format_report(&report, Verbosity::Quiet, PLAIN),
            "skipped: preserved_libs (requires root or 'portage' group)\n"
        );
        assert_eq!(report_json(&report)["healthy"], false);
        assert_eq!(
            report_json(&report)["skipped_checks"],
            json!([{ "check": "preserved_libs", "reason": "requires root or 'portage' group" }])
        );
        report.warnings = warnings;
        assert!(format_report(&report, Verbosity::Normal, PLAIN).starts_with("!!! invalid "));
        assert_eq!(
            report_json(&report)["warnings"],
            json!(["invalid preserved_libs_registry JSON: expected '{'"])
        );
        assert!(
            format_report(&report, Verbosity::Quiet, PLAIN)
                .contains("warning: invalid preserved_libs_registry JSON: expected '{'\n")
        );
    }

    #[test]
    fn unhealthy_report_caps_all_sections_including_stale_installed() {
        let report = DoctorReport {
            obsolete_rules: (0..28)
                .map(|i| ObsoleteRule {
                    kind: ObsoleteRuleKind::RedundantAcceptKeywords,
                    category: "package.accept_keywords",
                    file: "/etc/portage/package.accept_keywords/zz-mortis".into(),
                    line: i + 1,
                    atom: format!("sys-apps/stable-{i:02}"),
                    zz_mortis: i == 0,
                    reason: "already accepted".into(),
                    stale_flags: Vec::new(),
                })
                .collect(),
            orphan_packages: (0..27)
                .map(|i| OrphanPackage {
                    cpv: format!("dev-util/orphan-{i:02}-1.0"),
                    slot: "0".into(),
                    repo: "old".into(),
                })
                .collect(),
            stale_installed: (0..26)
                .map(|i| StaleInstalledFinding {
                    cpv: format!("net-im/stale-{i:02}-1.0"),
                    slot: "0".into(),
                    repo: "gentoo".into(),
                    reason: StaleInstalledReason::VersionRemoved,
                    detail: "installed version no longer in repos (latest visible: 1.1)".into(),
                    latest_available: Some("1.1".into()),
                })
                .collect(),
            world_missing: (0..26).map(|i| format!("app-misc/gone-{i:02}")).collect(),
            preserved_libs: (0..29)
                .map(|i| PreservedLibFinding {
                    cpv: format!("dev-libs/foo-{i:02}-1.0"),
                    paths: vec![format!("/usr/lib64/libfoo{i:02}.so.1")],
                })
                .collect(),
            config_protect: (0..12)
                .map(|i| format!("/etc/._cfg00{i:02}_f{i}.conf"))
                .collect(),
            elapsed_ms: 25,
            ..Default::default()
        };
        assert_eq!(report.issue_count(), 148);

        let normal = format_report(&report, Verbosity::Normal, PLAIN);
        assert!(normal.contains("[zz-mortis]") && !normal.contains('\x1b'));
        assert!(normal.contains(">>> Installed versions removed from repos or masked (26):"));
        for (more, hidden) in [
            ("... and 3 more (use -v to show all)", "sys-apps/stable-27"),
            (
                "... and 2 more (use -v to show all)",
                "dev-util/orphan-26-1.0",
            ),
            ("... and 1 more (use -v to show all)", "net-im/stale-25-1.0"),
            ("... and 1 more (use -v to show all)", "app-misc/gone-25"),
            ("... and 4 more (use -v to show all)", "dev-libs/foo-28-1.0"),
            ("... and 2 more (use -v to show all)", "._cfg0011_f11.conf"),
        ] {
            assert!(normal.contains(more) && !normal.contains(hidden));
        }

        let verbose = format_report(&report, Verbosity::Verbose, PLAIN);
        assert!(!verbose.contains("use -v to show all"));
        for item in [
            "sys-apps/stable-27",
            "dev-util/orphan-26-1.0",
            "net-im/stale-25-1.0",
            "app-misc/gone-25",
            "dev-libs/foo-28-1.0",
            "._cfg0011_f11.conf",
        ] {
            assert!(verbose.contains(item));
        }

        let quiet = format_report(&report, Verbosity::Quiet, PLAIN);
        assert_eq!(quiet.lines().count(), report.issue_count());
        assert!(quiet.contains(
            "stale: net-im/stale-00-1.0:0 (installed version no longer in repos (latest visible: 1.1))"
        ));

        let doc = report_json(&report);
        assert_eq!(doc["issue_count"], 148);
        assert_eq!(doc["stale_installed"].as_array().unwrap().len(), 26);
        assert_eq!(doc["stale_installed"][0]["reason"], "version_removed");
        assert_eq!(doc["stale_installed"][0]["latest_available"], "1.1");
    }
}
