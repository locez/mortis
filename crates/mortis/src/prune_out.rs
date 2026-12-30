//! Output rendering for `mortis prune` (`-c` / `--depclean`): Portage-style
//! safe removal preview, reverse-dependency `pulled in by:` explanations for
//! protected targets, `@world` deselect summary, and JSON/NDJSON serialization.

use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::io::{self, ErrorKind, Write};
use std::path::Path;

use mortis_plan::{DepcleanEntry, DepcleanPlan, ProtectedTarget};
use mortis_store::lock::LockGuard;
use mortis_store::sys::root_path::resolve_in_root_path;
use serde_json::json;

use crate::args::Verbosity;
use crate::completions::{split_atom_op, split_pf};
use crate::output::{ColorChoice, Style, human_bytes};
use crate::startup::atomic_write_safe;
use crate::term::format_ms;

/// Maximum `pulled in by:` reverse-dependency entries shown under `Normal`/`Quiet`.
const MAX_PULLED_BY: usize = 10;

/// Prints `plan` as pretty JSON (stdout) or Portage-style human preview (stdout).
pub(crate) fn render(
    plan: &DepcleanPlan,
    json_mode: bool,
    verbosity: Verbosity,
    color: ColorChoice,
) -> Result<(), String> {
    if json_mode {
        let text = serde_json::to_string_pretty(plan).map_err(|e| e.to_string())?;
        let _ = writeln!(io::stdout().lock(), "{text}");
        return Ok(());
    }
    let style = Style::for_stdout(color);
    let _ = write!(
        io::stdout().lock(),
        "{}",
        format_plan(plan, verbosity, style)
    );
    Ok(())
}

/// Prints protected-target explanations to stderr (used on non-`--ask` live
/// runs that remove some targets while keeping others due to reverse deps).
pub(crate) fn print_protected_stderr(
    protected: &[ProtectedTarget],
    verbosity: Verbosity,
    color: ColorChoice,
) {
    if protected.is_empty() {
        return;
    }
    let style = Style::for_stderr(color);
    let _ = write!(
        io::stderr().lock(),
        "{}",
        format_protected(protected, verbosity, style)
    );
}

/// Matches standalone `--deselect` target specs (exact raw string, qualified
/// `DepAtom`, unambiguous bare package name, or `@set` in `world_sets`) against
/// `@world` (`selected_packages` + `world_sets`).
/// Returns `(deduped_matched_raw_atoms, warnings)` or an ambiguity error.
pub(crate) fn match_deselect_targets(
    selected: &[String],
    selected_sets: &[String],
    targets: &[String],
) -> Result<(Vec<String>, Vec<String>), String> {
    let mut matched = Vec::new();
    let mut seen = HashSet::new();
    let mut warnings = Vec::new();
    let parsed_sel: Vec<(&String, ParsedAtom<'_>)> = selected
        .iter()
        .map(|raw| (raw, parse_simple_atom(raw)))
        .collect();

    for target in targets {
        let trimmed = target.trim();
        if let Some(set_name) = trimmed.strip_prefix('@') {
            if !set_name.is_empty()
                && selected_sets
                    .iter()
                    .any(|s| s.trim().trim_start_matches('@') == set_name)
            {
                let canonical = format!("@{set_name}");
                if seen.insert(canonical.clone()) {
                    matched.push(canonical);
                }
            } else {
                warnings.push(format!("target '{target}' is not in @world_sets"));
            }
            continue;
        }
        let mut hits: Vec<&str> = Vec::new();
        for raw in selected {
            if raw == target {
                hits.push(raw.as_str());
            }
        }
        if hits.is_empty() {
            let t = parse_simple_atom(target);
            if let Some(t_cat) = t.cat {
                for (raw, s) in &parsed_sel {
                    if s.cat == Some(t_cat)
                        && s.pn == t.pn
                        && (t.slot.is_none() || s.slot == t.slot)
                        && (t.repo.is_none() || s.repo == t.repo)
                    {
                        hits.push(raw.as_str());
                    }
                }
            } else {
                let mut distinct_cpns = BTreeSet::new();
                for (raw, s) in &parsed_sel {
                    if s.pn == t.pn {
                        if let Some(cat) = s.cat {
                            distinct_cpns.insert(format!("{cat}/{}", s.pn));
                        }
                        hits.push(raw.as_str());
                    }
                }
                if distinct_cpns.len() > 1 {
                    let list: Vec<String> = distinct_cpns.into_iter().collect();
                    return Err(format!(
                        "ambiguous bare package name '{target}' in @world; specify one of: {}",
                        list.join(", ")
                    ));
                }
            }
        }
        if hits.is_empty() {
            warnings.push(format!("target '{target}' is not in @world"));
        } else {
            for atom in hits {
                if seen.insert(atom.to_owned()) {
                    matched.push(atom.to_owned());
                }
            }
        }
    }
    Ok((matched, warnings))
}

struct ParsedAtom<'a> {
    cat: Option<&'a str>,
    pn: &'a str,
    slot: Option<&'a str>,
    repo: Option<&'a str>,
}

fn parse_simple_atom(raw: &str) -> ParsedAtom<'_> {
    let (_, rest) = split_atom_op(raw.trim());
    let rest = rest.split('[').next().unwrap_or(rest);
    let (rest, repo) = match rest.split_once("::") {
        Some((head, r)) if !r.is_empty() => (head, Some(r)),
        _ => (rest, None),
    };
    let (core, slot) = match rest.split_once(':') {
        Some((head, s)) if !s.is_empty() => (head, Some(s.trim_end_matches(['=', '*']))),
        _ => (rest, None),
    };
    match core.split_once('/') {
        Some((cat, pkg)) => {
            let pn = split_pf(pkg).map_or(pkg, |(p, _)| p);
            ParsedAtom {
                cat: Some(cat),
                pn,
                slot,
                repo,
            }
        }
        None => ParsedAtom {
            cat: None,
            pn: split_pf(core).map_or(core, |(p, _)| p),
            slot,
            repo,
        },
    }
}

/// Atomically removes `remove_atoms` from a Portage `@world` file (`world_path`)
/// under a Portage-compatible advisory lock (`LockGuard`), confining all
/// intermediate and leaf symlink traversal strictly inside `root` (`ROOT == "/"`
/// preserves host dotfile symlinks; `ROOT != "/"` jails resolution inside `root`),
/// while preserving comments, file permissions, remaining line order, and
/// trailing newline when non-empty.
/// Returns the deduplicated list of atoms actually removed from disk.
pub(crate) fn deselect_world_file(
    root: &Path,
    world_path: &Path,
    remove_atoms: &[String],
) -> Result<Vec<String>, String> {
    let targets: HashSet<&str> = remove_atoms
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    if targets.is_empty() {
        return Ok(Vec::new());
    }
    let lock_target = resolve_in_root_path(root, world_path, false)
        .map_err(|e| format!("resolve {}: {e}", world_path.display()))?;
    let parent = lock_target.parent().unwrap_or_else(|| Path::new("."));
    if !fs::symlink_metadata(parent).is_ok_and(|m| m.file_type().is_dir()) {
        return Ok(Vec::new());
    }
    let _guard = LockGuard::acquire(&lock_target)
        .map_err(|e| format!("lock {}: {e}", lock_target.display()))?;
    let lmeta = match fs::symlink_metadata(&lock_target) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("inspect {}: {e}", lock_target.display())),
    };
    let target_path = if lmeta.file_type().is_symlink() {
        let resolved = resolve_in_root_path(root, &lock_target, true)
            .map_err(|e| format!("resolve symlink {}: {e}", world_path.display()))?;
        let tmeta = fs::symlink_metadata(&resolved)
            .map_err(|e| format!("resolve symlink {}: {e}", world_path.display()))?;
        if !tmeta.file_type().is_file() {
            return Err(format!(
                "symlink {} does not point to a regular file",
                world_path.display()
            ));
        }
        resolved
    } else {
        lock_target
    };
    let raw = match fs::read_to_string(&target_path) {
        Ok(text) => text,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("read {}: {e}", target_path.display())),
    };

    let mut kept = Vec::new();
    let mut removed = Vec::new();
    let mut seen_removed = HashSet::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        let matched_set_bare = !trimmed.is_empty()
            && !trimmed.starts_with('@')
            && targets.iter().any(|t| t.strip_prefix('@') == Some(trimmed));
        if !trimmed.is_empty() && (targets.contains(trimmed) || matched_set_bare) {
            let canonical = if matched_set_bare {
                format!("@{trimmed}")
            } else {
                trimmed.to_owned()
            };
            if seen_removed.insert(canonical.clone()) {
                removed.push(canonical);
            }
        } else {
            kept.push(line);
        }
    }
    if removed.is_empty() {
        return Ok(Vec::new());
    }

    let updated = if kept.is_empty() {
        String::new()
    } else {
        format!("{}\n", kept.join("\n"))
    };
    atomic_write_safe(&target_path, updated.as_bytes(), 0o644, None, None)
        .map_err(|e| format!("update {}: {e}", target_path.display()))?;
    Ok(removed)
}

/// Renders standalone `--deselect` preview or final outcome (JSON or human).
pub(crate) fn render_deselect(
    dry_run: bool,
    matched: &[String],
    warnings: &[String],
    notices: &[String],
    json_mode: bool,
    color: ColorChoice,
) -> Result<(), String> {
    if json_mode {
        let doc = json!({
            "dry_run": dry_run,
            "deselected": matched,
            "warnings": warnings,
            "notices": notices,
        });
        let text = serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?;
        let _ = writeln!(io::stdout().lock(), "{text}");
        return Ok(());
    }
    let style = Style::for_stdout(color);
    let mut out = io::stdout().lock();
    for w in warnings {
        let _ = writeln!(out, "{} {w}", style.paint("33;1", "!!!"));
    }
    if matched.is_empty() {
        let _ = writeln!(out, "Nothing to deselect from @world.");
        return Ok(());
    }
    if dry_run {
        let _ = writeln!(
            out,
            "{} {} {}",
            style.paint("32;1", ">>>"),
            style.paint("1", "Would deselect from @world:"),
            style.paint("36", &matched.join(" ")),
        );
    } else if notices.is_empty() {
        for atom in matched {
            let _ = writeln!(
                out,
                "{} {}",
                style.paint("32;1", ">>>"),
                style.paint("32", &format!("deselected {atom} from @world")),
            );
        }
    } else {
        for n in notices {
            let _ = writeln!(
                out,
                "{} {}",
                style.paint("32;1", ">>>"),
                style.paint("32", n),
            );
        }
    }
    Ok(())
}

/// Emits one NDJSON `depclean_plan` event on stdout.
pub(crate) fn plan_ndjson(plan: &DepcleanPlan) {
    let val = json!({"event": "depclean_plan", "plan": plan});
    let _ = writeln!(io::stdout().lock(), "{val}");
}

/// Formats a `DepcleanPlan` for human output (pure function for testing).
pub(crate) fn format_plan(plan: &DepcleanPlan, verbosity: Verbosity, style: Style) -> String {
    let mut buf = String::new();
    for w in &plan.warnings {
        buf.push_str(&format!("{} {w}\n", style.paint("33;1", "!!!")));
    }
    if !plan.protected.is_empty() {
        buf.push_str(&format_protected(&plan.protected, verbosity, style));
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

fn format_protected(protected: &[ProtectedTarget], verbosity: Verbosity, style: Style) -> String {
    let mut buf = String::new();
    for target in protected {
        buf.push_str(&format!(
            "{} Not unmerging {} {} — {}:\n",
            style.paint("33;1", ">>>"),
            style.paint("32;1", &target.cpv),
            style.paint("2", &format!("(slot {})", target.slot)),
            style.paint("1", "pulled in by"),
        ));
        let limit = if verbosity == Verbosity::Verbose {
            target.pulled_by.len()
        } else {
            MAX_PULLED_BY
        };
        for rev in target.pulled_by.iter().take(limit) {
            buf.push_str(&format!(
                "    {} requires {}\n",
                style.paint("36;1", &rev.parent),
                style.paint("33", &rev.atom),
            ));
        }
        let extra = target.pulled_by.len().saturating_sub(limit);
        if extra > 0 {
            buf.push_str(&format!(
                "    {}\n",
                style.paint("2", &format!("... and {extra} more (pass -v to show all)"))
            ));
        }
    }
    buf
}

fn format_entry(entry: &DepcleanEntry, style: Style) -> String {
    let mut line = format!(
        "[{}] {}{}",
        style.paint("31;1", "unmerge"),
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
    if entry.size_bytes > 0 {
        line.push_str("  ");
        line.push_str(&style.paint("2", &human_bytes(entry.size_bytes)));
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
    let freed_str = if plan.total_size_bytes > 0 {
        format!(
            ", {}",
            style.paint(
                "32;1",
                &format!("{} freed", human_bytes(plan.total_size_bytes)),
            )
        )
    } else {
        String::new()
    };
    let timing = format_ms(plan.elapsed_ms);
    format!(
        "{} {count_str}{freed_str} ({} installed, {} required; {} world, {} system, {} profile)\n{}",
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
                    subslot: None,
                    repo: "gentoo".into(),
                    protected_versions: Vec::new(),
                    omitted_versions: vec!["2.73-r2".into()],
                    size_bytes: 2 * 1024 * 1024,
                    defined_phases: Vec::new(),
                    deps: None,
                },
                DepcleanEntry {
                    cpv: "dev-util/orphan-1.0".into(),
                    slot: "0".into(),
                    subslot: None,
                    repo: String::new(),
                    protected_versions: vec!["2.0".into()],
                    omitted_versions: Vec::new(),
                    size_bytes: 512 * 1024,
                    defined_phases: Vec::new(),
                    deps: None,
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
            total_size_bytes: 2 * 1024 * 1024 + 512 * 1024,
            warnings: vec!["target 'app-misc/missing' is not installed".into()],
            elapsed_ms: 26,
        };

        let plain = format_plan(&plan, Verbosity::Normal, PLAIN);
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
            plain.contains(
                "[unmerge] dev-build/autoconf-2.72-r7:2.72::gentoo (omitted: 2.73-r2)  2.0 MiB"
            ),
            "{plain}"
        );
        assert!(
            plain.contains("[unmerge] dev-util/orphan-1.0:0 (protected: 2.0)  512.0 KiB"),
            "{plain}"
        );
        assert!(
            plain.contains(">>> Will deselect from @world: dev-util/orphan"),
            "{plain}"
        );
        assert!(
            plain.contains("Total: 2 packages to remove, 2.5 MiB freed (1381 installed, 1379 required; 5 world, 50 system, 122 profile)"),
            "{plain}"
        );
        assert!(plain.contains("Calculated in 26 ms"), "{plain}");

        let colored = format_plan(&plan, Verbosity::Normal, ANSI);
        assert!(colored.contains("\x1b[31;1munmerge\x1b[0m"), "{colored}");
        assert!(
            colored.contains("\x1b[32;1m2.5 MiB freed\x1b[0m"),
            "{colored}"
        );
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
            total_size_bytes: 0,
            warnings: Vec::new(),
            elapsed_ms: 12,
        };
        let p = format_plan(&empty, Verbosity::Normal, PLAIN);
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
        let b = format_plan(&blocked, Verbosity::Normal, PLAIN);
        assert!(b.contains("No packages selected for removal."), "{b}");
        assert!(b.contains("pulled in by:"), "{b}");

        // Q3(c): > 10 reverse deps capped under Normal/Quiet, all shown under Verbose.
        let many = DepcleanPlan {
            protected: vec![ProtectedTarget {
                cpv: "sys-libs/glibc-2.41".into(),
                slot: "2.2".into(),
                pulled_by: (0..14)
                    .map(|i| ReverseDep {
                        parent: format!("app-misc/pkg-{i:02}-1.0"),
                        atom: "sys-libs/glibc".into(),
                    })
                    .collect(),
            }],
            ..blocked
        };
        for v in [Verbosity::Normal, Verbosity::Quiet] {
            let capped = format_plan(&many, v, PLAIN);
            assert!(capped.contains("pulled in by:"), "{capped}");
            assert!(capped.contains("app-misc/pkg-09-1.0"), "{capped}");
            assert!(!capped.contains("app-misc/pkg-10-1.0"), "{capped}");
            assert!(
                capped.contains("... and 4 more (pass -v to show all)"),
                "{capped}"
            );
        }
        let full = format_plan(&many, Verbosity::Verbose, PLAIN);
        assert!(full.contains("app-misc/pkg-13-1.0"), "{full}");
        assert!(!full.contains("pass -v to show all"), "{full}");
    }

    #[test]
    fn matches_deselect_targets_by_exact_qualified_slot_or_unambiguous_bare_name() {
        let world: Vec<String> = [
            "dev-util/magpie-bin",
            "dev-build/autoconf:2.72",
            "app-misc/foo",
            "dev-libs/foo",
            "app-portage/mortis-bin::locez",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();

        let (matched, warns) = match_deselect_targets(
            &world,
            &["my-tools".into()],
            &[
                "magpie-bin".into(),
                "dev-build/autoconf:2.72".into(),
                "=app-portage/mortis-bin-0.2.1".into(),
                "@my-tools".into(),
                "@missing-set".into(),
                "app-misc/absent".into(),
            ],
        )
        .unwrap();
        assert_eq!(
            matched,
            [
                "dev-util/magpie-bin",
                "dev-build/autoconf:2.72",
                "app-portage/mortis-bin::locez",
                "@my-tools",
            ]
        );
        assert_eq!(
            warns,
            [
                "target '@missing-set' is not in @world_sets",
                "target 'app-misc/absent' is not in @world",
            ]
        );

        let err = match_deselect_targets(&world, &[], &["foo".into()]).unwrap_err();
        assert!(
            err.contains("ambiguous") && err.contains("app-misc/foo"),
            "{err}"
        );
    }

    #[test]
    fn deselect_world_file_updates_atomically_preserves_mode_and_handles_missing() {
        use std::os::unix::fs::PermissionsExt;

        let dir =
            std::env::temp_dir().join(format!("mortis-world-deselect-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let world = dir.join("world");

        // Missing file is a clean no-op.
        assert!(
            deselect_world_file(&dir, &world, &["app-misc/foo".into()])
                .unwrap()
                .is_empty()
        );

        fs::write(&world, "app-misc/alpha\ndev-libs/beta:2\nsys-apps/gamma\n").unwrap();
        fs::set_permissions(&world, fs::Permissions::from_mode(0o640)).unwrap();

        let removed = deselect_world_file(
            &dir,
            &world,
            &["dev-libs/beta:2".into(), "app-misc/missing".into()],
        )
        .unwrap();
        assert_eq!(removed, ["dev-libs/beta:2"]);
        assert_eq!(
            fs::read_to_string(&world).unwrap(),
            "app-misc/alpha\nsys-apps/gamma\n"
        );
        assert_eq!(
            fs::metadata(&world).unwrap().permissions().mode() & 0o777,
            0o640
        );
        // Lockfile & temp files are cleaned up.
        let entries: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(entries, ["world"]);

        // Removing the remaining atoms yields an empty file (no stray newline).
        let rest = deselect_world_file(
            &dir,
            &world,
            &["app-misc/alpha".into(), "sys-apps/gamma".into()],
        )
        .unwrap();
        assert_eq!(rest, ["app-misc/alpha", "sys-apps/gamma"]);
        assert_eq!(fs::read_to_string(&world).unwrap(), "");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn deselect_world_file_preserves_symlink_target_mode_and_resists_tmp_trap() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = std::env::temp_dir().join(format!("mortis-world-symlink-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let portage_dir = dir.join("var/lib/portage");
        let dot_dir = dir.join("dotfiles");
        fs::create_dir_all(&portage_dir).unwrap();
        fs::create_dir_all(&dot_dir).unwrap();

        let real_world = dot_dir.join("world");
        fs::write(&real_world, "app-misc/keep\napp-misc/drop\n").unwrap();
        fs::set_permissions(&real_world, fs::Permissions::from_mode(0o640)).unwrap();

        let link_world = portage_dir.join("world");
        symlink(&real_world, &link_world).unwrap();

        // Plant legacy predictable temp-file symlink trap next to the real target.
        let trap_victim = dir.join("trap-victim");
        fs::write(&trap_victim, b"untouched").unwrap();
        symlink(
            &trap_victim,
            dot_dir.join(format!(".world.mortis.{}.tmp", std::process::id())),
        )
        .unwrap();

        // ROOT == "/" preserves host dotfile symlinks pointing anywhere on `/`.
        let removed =
            deselect_world_file(Path::new("/"), &link_world, &["app-misc/drop".into()]).unwrap();
        assert_eq!(removed, ["app-misc/drop"]);
        assert!(
            fs::symlink_metadata(&link_world)
                .unwrap()
                .file_type()
                .is_symlink(),
            "world symlink must remain a symlink"
        );
        assert_eq!(fs::read_to_string(&real_world).unwrap(), "app-misc/keep\n");
        assert_eq!(
            fs::metadata(&real_world).unwrap().permissions().mode() & 0o777,
            0o640
        );
        assert_eq!(fs::read(&trap_victim).unwrap(), b"untouched");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn deselect_world_file_confines_symlinks_inside_non_slash_root() {
        use std::os::unix::fs::symlink;

        let base =
            std::env::temp_dir().join(format!("mortis-world-root-jail-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let root = base.join("root");
        let outside = base.join("outside");
        let portage_dir = root.join("var/lib/portage");
        let in_root_dots = root.join("dotfiles");
        fs::create_dir_all(&portage_dir).unwrap();
        fs::create_dir_all(&in_root_dots).unwrap();
        fs::create_dir_all(&outside).unwrap();

        // Host files outside ROOT must NEVER be modified when symlinks attempt to escape.
        let host_world = outside.join("world");
        let host_sets = outside.join("world_sets");
        fs::write(&host_world, "app-misc/drop\napp-misc/keep\n").unwrap();
        fs::write(&host_sets, "@drop-set\n@keep-set\n").unwrap();

        let esc_world = portage_dir.join("world");
        let esc_sets = portage_dir.join("world_sets");
        symlink(&host_world, &esc_world).unwrap();
        symlink("../../../../outside/world_sets", &esc_sets).unwrap();

        let err_w = deselect_world_file(&root, &esc_world, &["app-misc/drop".into()]).unwrap_err();
        assert!(err_w.contains("resolve symlink"), "{err_w}");
        let err_s = deselect_world_file(&root, &esc_sets, &["@drop-set".into()]).unwrap_err();
        assert!(err_s.contains("resolve symlink"), "{err_s}");
        assert_eq!(
            fs::read_to_string(&host_world).unwrap(),
            "app-misc/drop\napp-misc/keep\n",
            "host world outside ROOT must remain untouched"
        );
        assert_eq!(
            fs::read_to_string(&host_sets).unwrap(),
            "@drop-set\n@keep-set\n",
            "host world_sets outside ROOT must remain untouched"
        );

        // Symlinks targeting files INSIDE ROOT (absolute root-relative or relative) work cleanly.
        fs::remove_file(&esc_world).unwrap();
        fs::remove_file(&esc_sets).unwrap();
        let inner_world = in_root_dots.join("world");
        let inner_sets = in_root_dots.join("world_sets");
        fs::write(&inner_world, "# comment\napp-misc/drop\napp-misc/keep\n").unwrap();
        fs::write(&inner_sets, "# sets\ndrop-set\n@keep-set\n").unwrap();
        symlink("/dotfiles/world", &esc_world).unwrap();
        symlink("../../../dotfiles/world_sets", &esc_sets).unwrap();

        assert_eq!(
            deselect_world_file(&root, &esc_world, &["app-misc/drop".into()]).unwrap(),
            ["app-misc/drop"]
        );
        assert_eq!(
            deselect_world_file(&root, &esc_sets, &["@drop-set".into()]).unwrap(),
            ["@drop-set"]
        );
        assert_eq!(
            fs::read_to_string(&inner_world).unwrap(),
            "# comment\napp-misc/keep\n"
        );
        assert_eq!(
            fs::read_to_string(&inner_sets).unwrap(),
            "# sets\n@keep-set\n"
        );
        assert!(
            fs::symlink_metadata(&esc_world)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(
            fs::symlink_metadata(&esc_sets)
                .unwrap()
                .file_type()
                .is_symlink()
        );

        let _ = fs::remove_dir_all(&base);
    }
}
