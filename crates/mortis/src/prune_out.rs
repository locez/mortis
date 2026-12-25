//! Output rendering for `mortis prune` (`-c` / `--depclean`): Portage-style
//! safe removal preview, reverse-dependency `pulled in by:` explanations for
//! protected targets, `@world` deselect summary, and JSON/NDJSON serialization.

use std::io::{self, Write};

use mortis_plan::{DepcleanEntry, DepcleanPlan, ProtectedTarget};
use serde_json::json;

use crate::output::Style;

/// Prints `plan` as pretty JSON (stdout) or Portage-style human preview (stdout).
pub(crate) fn render(plan: &DepcleanPlan, json_mode: bool) -> Result<(), String> {
    if json_mode {
        let text = serde_json::to_string_pretty(plan).map_err(|e| e.to_string())?;
        let _ = writeln!(io::stdout().lock(), "{text}");
        return Ok(());
    }
    let style = Style::stdout();
    let _ = write!(io::stdout().lock(), "{}", format_plan(plan, style));
    Ok(())
}

/// Prints protected-target explanations to stderr (used on non-`--ask` live
/// runs that remove some targets while keeping others due to reverse deps).
pub(crate) fn print_protected_stderr(protected: &[ProtectedTarget]) {
    if protected.is_empty() {
        return;
    }
    let style = Style::stderr();
    let _ = write!(
        io::stderr().lock(),
        "{}",
        format_protected(protected, style)
    );
}

/// Emits one NDJSON `depclean_plan` event on stdout.
pub(crate) fn plan_ndjson(plan: &DepcleanPlan) {
    let val = json!({"event": "depclean_plan", "plan": plan});
    let _ = writeln!(io::stdout().lock(), "{val}");
}

/// Formats a `DepcleanPlan` for human output (pure function for testing).
pub(crate) fn format_plan(plan: &DepcleanPlan, style: Style) -> String {
    let mut buf = String::new();
    for w in &plan.warnings {
        buf.push_str(&format!("{} {w}\n", style.paint("33;1", "!!!")));
    }
    if !plan.protected.is_empty() {
        buf.push_str(&format_protected(&plan.protected, style));
    }
    if plan.remove.is_empty() {
        let msg = if plan.protected.is_empty() {
            "Nothing to clean."
        } else {
            "No packages selected for removal."
        };
        buf.push_str(&format!("{msg}\n"));
    } else {
        for entry in &plan.remove {
            buf.push_str(&format_entry(entry, style));
            buf.push('\n');
        }
        if !plan.deselect_atoms.is_empty() {
            buf.push_str(&format!(
                "\n{} {} {}\n",
                style.paint("32;1", ">>>"),
                style.paint("1", "Will deselect from @world:"),
                style.paint("36", &plan.deselect_atoms.join(" ")),
            ));
        }
        buf.push('\n');
    }
    buf.push_str(&format_summary(plan, style));
    buf.push('\n');
    buf
}

fn format_protected(protected: &[ProtectedTarget], style: Style) -> String {
    let mut buf = String::new();
    for target in protected {
        buf.push_str(&format!(
            "{} Not unmerging {} {} — {}:\n",
            style.paint("33;1", ">>>"),
            style.paint("32;1", &target.cpv),
            style.paint("2", &format!("(slot {})", target.slot)),
            style.paint("1", "pulled in by"),
        ));
        for rev in &target.pulled_by {
            buf.push_str(&format!(
                "    {} requires {}\n",
                style.paint("36;1", &rev.parent),
                style.paint("33", &rev.atom),
            ));
        }
    }
    buf
}

fn format_entry(entry: &DepcleanEntry, style: Style) -> String {
    let mut line = format!(
        "[{}] {}{}",
        style.paint("31;1", "uninstall"),
        style.paint("31;1", &entry.cpv),
        style.paint("36", &format!(":{}", entry.slot)),
    );
    if !entry.repo.is_empty() {
        line.push_str(&style.paint("2", &format!("::{}", entry.repo)));
    }
    let mut notes = Vec::new();
    if !entry.protected_versions.is_empty() {
        notes.push(format!(
            "protected: {}",
            entry.protected_versions.join(", ")
        ));
    }
    if !entry.omitted_versions.is_empty() {
        notes.push(format!("omitted: {}", entry.omitted_versions.join(", ")));
    }
    if !notes.is_empty() {
        line.push(' ');
        line.push_str(&style.paint("2", &format!("({})", notes.join("; "))));
    }
    line
}

fn format_summary(plan: &DepcleanPlan, style: Style) -> String {
    let count = plan.remove.len();
    let noun = if count == 1 { "package" } else { "packages" };
    let count_str = if count > 0 {
        style.paint("31;1", &format!("{count} {noun} to remove"))
    } else {
        style.paint("32;1", "0 packages to remove")
    };
    let timing = if plan.elapsed_ms < 1000 {
        format!("{} ms", plan.elapsed_ms)
    } else {
        format!("{:.1} s", plan.elapsed_ms as f64 / 1000.0)
    };
    format!(
        "{} {count_str} ({} installed, {} required; {} world, {} system, {} profile)\n{}",
        style.paint("1", "Total:"),
        plan.installed_count,
        plan.required_count,
        plan.world_count,
        plan.system_count,
        plan.profile_count,
        style.paint("2", &format!("Calculated in {timing}")),
    )
}

#[cfg(test)]
mod tests {
    use mortis_plan::{ReverseDep, SCHEMA_VERSION};

    use super::*;

    const PLAIN: Style = Style::new(false);
    const ANSI: Style = Style::new(true);

    #[test]
    fn formats_removed_entries_protected_targets_deselect_and_summary() {
        let plan = DepcleanPlan {
            schema_version: SCHEMA_VERSION,
            remove: vec![
                DepcleanEntry {
                    cpv: "dev-build/autoconf-2.72-r7".into(),
                    slot: "2.72".into(),
                    repo: "gentoo".into(),
                    protected_versions: Vec::new(),
                    omitted_versions: vec!["2.73-r2".into()],
                },
                DepcleanEntry {
                    cpv: "dev-util/orphan-1.0".into(),
                    slot: "0".into(),
                    repo: String::new(),
                    protected_versions: vec!["2.0".into()],
                    omitted_versions: Vec::new(),
                },
            ],
            protected: vec![ProtectedTarget {
                cpv: "sys-libs/zlib-1.3.1".into(),
                slot: "0/1".into(),
                pulled_by: vec![
                    ReverseDep {
                        parent: "@system".into(),
                        atom: "sys-libs/zlib".into(),
                    },
                    ReverseDep {
                        parent: "net-misc/curl-8.11.0".into(),
                        atom: "sys-libs/zlib:0/1=".into(),
                    },
                ],
            }],
            deselect_atoms: vec!["dev-util/orphan".into()],
            installed_count: 1381,
            world_count: 5,
            system_count: 50,
            profile_count: 122,
            required_count: 1379,
            warnings: vec!["target 'app-misc/missing' is not installed".into()],
            elapsed_ms: 26,
        };

        let plain = format_plan(&plan, PLAIN);
        assert!(!plain.contains('\x1b'), "{plain}");
        assert!(
            plain.contains("!!! target 'app-misc/missing' is not installed"),
            "{plain}"
        );
        assert!(
            plain.contains(">>> Not unmerging sys-libs/zlib-1.3.1 (slot 0/1) — pulled in by:"),
            "{plain}"
        );
        assert!(plain.contains("@system requires sys-libs/zlib"), "{plain}");
        assert!(
            plain.contains("net-misc/curl-8.11.0 requires sys-libs/zlib:0/1="),
            "{plain}"
        );
        assert!(
            plain
                .contains("[uninstall] dev-build/autoconf-2.72-r7:2.72::gentoo (omitted: 2.73-r2)"),
            "{plain}"
        );
        assert!(
            plain.contains("[uninstall] dev-util/orphan-1.0:0 (protected: 2.0)"),
            "{plain}"
        );
        assert!(
            plain.contains(">>> Will deselect from @world: dev-util/orphan"),
            "{plain}"
        );
        assert!(
            plain.contains("Total: 2 packages to remove (1381 installed, 1379 required; 5 world, 50 system, 122 profile)"),
            "{plain}"
        );
        assert!(plain.contains("Calculated in 26 ms"), "{plain}");

        let colored = format_plan(&plan, ANSI);
        assert!(colored.contains("\x1b[31;1muninstall\x1b[0m"), "{colored}");
        assert!(colored.contains("\x1b[36;1m@system\x1b[0m"), "{colored}");
        assert!(colored.contains("\x1b[33;1m>>>\x1b[0m"), "{colored}");
    }

    #[test]
    fn formats_empty_clean_and_blocked_only_plans() {
        let empty = DepcleanPlan {
            schema_version: SCHEMA_VERSION,
            remove: Vec::new(),
            protected: Vec::new(),
            deselect_atoms: Vec::new(),
            installed_count: 100,
            world_count: 3,
            system_count: 20,
            profile_count: 10,
            required_count: 100,
            warnings: Vec::new(),
            elapsed_ms: 12,
        };
        let p = format_plan(&empty, PLAIN);
        assert!(p.contains("Nothing to clean."), "{p}");
        assert!(p.contains("Total: 0 packages to remove"), "{p}");

        let mut blocked = empty;
        blocked.protected.push(ProtectedTarget {
            cpv: "sys-apps/baselayout-2.17".into(),
            slot: "0".into(),
            pulled_by: vec![ReverseDep {
                parent: "@system".into(),
                atom: "sys-apps/baselayout".into(),
            }],
        });
        let b = format_plan(&blocked, PLAIN);
        assert!(b.contains("No packages selected for removal."), "{b}");
        assert!(b.contains("pulled in by:"), "{b}");
    }
}
