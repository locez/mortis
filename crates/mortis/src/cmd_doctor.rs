//! Pure-Rust read-only `mortis doctor` system and configuration health audit
//! (replacing `eix-test-obsolete` + Gentoo Portage health checks).

#[path = "doctor_checks.rs"]
mod checks;

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::time::Instant;

use mortis_solver::SolverConfig;
use mortis_store::cache::load_repos;
use mortis_store::config::PortageConfig;
use mortis_store::vdb::load_vdb;
use serde_json::{Value, json};

use crate::args::{DoctorArgs, Verbosity};
use crate::default_opts;
use crate::output::Style;
use crate::spinner::Spinner;
use crate::wiring::load_portage_config;

use checks::{DoctorEvaluators, check_orphan_packages, check_package_rules, check_world_missing};

/// Maximum `CONFIG_PROTECT` files printed in Normal verbosity before
/// suggesting `-v`.
const MAX_CFG_PROTECT_NORMAL: usize = 10;

/// Maximum findings printed per list section (`obsolete_rules`,
/// `orphan_packages`, `world_missing`, `preserved_libs`) in Normal verbosity
/// before suggesting `-v`.
const MAX_SECTION_NORMAL: usize = 25;

/// Classification of an obsolete or redundant `/etc/portage/package.*` rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ObsoleteRuleKind {
    MissingPackage,
    NoMatchingVersion,
    RedundantAcceptKeywords,
    RedundantUnmask,
    StaleUseFlag,
}

impl ObsoleteRuleKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::MissingPackage => "missing_package",
            Self::NoMatchingVersion => "no_matching_version",
            Self::RedundantAcceptKeywords => "redundant_accept_keywords",
            Self::RedundantUnmask => "redundant_unmask",
            Self::StaleUseFlag => "stale_use_flag",
        }
    }
}

/// Single obsolete or redundant rule finding under `/etc/portage/package.*`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ObsoleteRule {
    kind: ObsoleteRuleKind,
    category: &'static str,
    file: String,
    line: usize,
    atom: String,
    zz_mortis: bool,
    reason: String,
    stale_flags: Vec<String>,
}

/// Installed VDB package whose CPN does not exist in any configured repository.
#[derive(Debug, Clone, PartialEq, Eq)]
struct OrphanPackage {
    cpv: String,
    slot: String,
    repo: String,
}

/// Pending `@preserved-rebuild` library entry grouped by owning CPV.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PreservedLibFinding {
    cpv: String,
    paths: Vec<String>,
}

/// Health check skipped due to insufficient privileges (e.g. unreadable root-only file).
#[derive(Debug, Clone, PartialEq, Eq)]
struct SkippedCheck {
    check: &'static str,
    label: &'static str,
    reason: String,
}

/// Aggregated health audit report produced by `mortis doctor`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct DoctorReport {
    obsolete_rules: Vec<ObsoleteRule>,
    orphan_packages: Vec<OrphanPackage>,
    world_missing: Vec<String>,
    preserved_libs: Vec<PreservedLibFinding>,
    config_protect: Vec<String>,
    warnings: Vec<String>,
    skipped_checks: Vec<SkippedCheck>,
    elapsed_ms: u64,
}

impl DoctorReport {
    fn issue_count(&self) -> usize {
        self.obsolete_rules.len()
            + self.orphan_packages.len()
            + self.world_missing.len()
            + self.preserved_libs.len()
            + self.config_protect.len()
    }

    fn is_healthy(&self) -> bool {
        self.issue_count() == 0
    }
}

/// Runs `mortis doctor [OPTIONS]`: strictly read-only audit returning exit `0`
/// when healthy and `1` when findings exist.
pub(crate) fn run_doctor(mut args: DoctorArgs, cfg: SolverConfig) -> Result<u8, String> {
    let t0 = Instant::now();
    let config = load_portage_config(&cfg)?;
    default_opts::apply_display_defaults(
        &config,
        &mut args.verbosity,
        &mut args.color,
        &args.explicit,
    );

    let mut spin = Spinner::start(
        "Checking system health...",
        !args.json && args.verbosity != Verbosity::Quiet,
        args.color,
    );

    let (repos_res, vdb_res, evals, config_protect) = std::thread::scope(|s| {
        let hr = s.spawn(|| load_repos(&config));
        let hv = s.spawn(|| load_vdb(&config.root));
        let he = s.spawn(|| DoctorEvaluators::new(&config));
        let hc = s.spawn(|| check_config_protect(&config));
        (
            hr.join().expect("repo loader thread panicked"),
            hv.join().expect("vdb loader thread panicked"),
            he.join().expect("evaluator thread panicked"),
            hc.join().expect("config-protect thread panicked"),
        )
    });

    let repos = repos_res.map_err(|e| format!("repos: {e}"))?;
    let vdb = vdb_res.map_err(|e| format!("vdb: {e}"))?;

    let (obsolete_rules, mut warnings) = check_package_rules(&config, &repos, &vdb, &evals);
    let mut skipped_checks = Vec::new();
    if let Some(err) = &config.sets.preserved_rebuild_error {
        record_preserved_rebuild_error(err, &mut warnings, &mut skipped_checks);
    }
    let orphan_packages = check_orphan_packages(&repos, &vdb);
    let (world_missing, world_warn) = check_world_missing(&config, &vdb);
    if let Some(err) = world_warn {
        warnings.push(err);
    }
    let preserved_libs = check_preserved_libs(&config);

    spin.stop();

    let report = DoctorReport {
        obsolete_rules,
        orphan_packages,
        world_missing,
        preserved_libs,
        config_protect,
        warnings,
        skipped_checks,
        elapsed_ms: t0.elapsed().as_millis() as u64,
    };

    if args.json {
        let doc = report_json(&report);
        let text = serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?;
        let _ = writeln!(io::stdout().lock(), "{text}");
    } else {
        let style = Style::for_stdout(args.color);
        let rendered = format_report(&report, args.verbosity, style);
        if !rendered.is_empty() {
            let _ = write!(io::stdout().lock(), "{rendered}");
        }
    }

    Ok(if report.is_healthy() { 0 } else { 1 })
}

// ---------------------------------------------------------------------------
// Check 4: Pending @preserved-rebuild libraries
// ---------------------------------------------------------------------------

/// Routes `preserved_libs_registry` `PermissionDenied` errors to
/// `skipped_checks`, preserving real corruption/I/O errors in `warnings`.
fn record_preserved_rebuild_error(
    err: &str,
    warnings: &mut Vec<String>,
    skipped_checks: &mut Vec<SkippedCheck>,
) {
    let lower = err.to_ascii_lowercase();
    let is_perm = err.contains("preserved_libs_registry")
        && (lower.contains("permission denied")
            || lower.contains("operation not permitted")
            || lower.contains("os error 13")
            || lower.contains("join the 'portage' group"));
    if is_perm {
        skipped_checks.push(SkippedCheck {
            check: "preserved_libs",
            label: "@preserved-rebuild",
            reason: "requires root or 'portage' group".to_owned(),
        });
    } else {
        warnings.push(err.to_owned());
    }
}

/// Summarizes live preserved shared libraries from
/// `<root>/var/lib/portage/preserved_libs_registry`, pruning paths absent from
/// disk and grouping sorted deduplicated paths by owning CPV.
fn check_preserved_libs(config: &PortageConfig) -> Vec<PreservedLibFinding> {
    let mut by_cpv: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for entry in &config.sets.preserved_rebuild {
        let mut hardlinks: HashSet<String> = HashSet::new();
        let mut symlinks: Vec<(String, String)> = Vec::new();
        let mut live: Vec<String> = Vec::new();

        for raw in &entry.paths {
            let trimmed = raw.trim().trim_start_matches('/');
            if trimmed.is_empty() {
                continue;
            }
            let norm = format!("/{trimmed}");
            let abs = join_under(&config.root, trimmed);
            let Ok(meta) = fs::symlink_metadata(&abs) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                if let Ok(target) = fs::read_link(&abs) {
                    symlinks.push((norm, target.to_string_lossy().into_owned()));
                }
            } else if meta.is_file() {
                hardlinks.insert(norm.clone());
                live.push(norm);
            }
        }
        for (sym_path, target) in symlinks {
            if hardlinks.contains(&resolve_symlink_rel(&sym_path, &target)) {
                live.push(sym_path);
            }
        }
        if !live.is_empty() {
            by_cpv.entry(entry.cpv.clone()).or_default().extend(live);
        }
    }

    by_cpv
        .into_iter()
        .map(|(cpv, paths)| PreservedLibFinding {
            cpv,
            paths: paths.into_iter().collect(),
        })
        .collect()
}

fn resolve_symlink_rel(sym_path: &str, target: &str) -> String {
    let combined = if target.starts_with('/') {
        PathBuf::from(target)
    } else {
        Path::new(sym_path)
            .parent()
            .unwrap_or_else(|| Path::new("/"))
            .join(target)
    };
    let norm = normalize_lexical(&combined);
    let s = norm.to_string_lossy();
    if s.starts_with('/') {
        s.into_owned()
    } else {
        format!("/{s}")
    }
}

// ---------------------------------------------------------------------------
// Check 5: Pending CONFIG_PROTECT updates (._cfgNNNN_*)
// ---------------------------------------------------------------------------

/// Scans `CONFIG_PROTECT` targets under `config.root` for pending `._cfgNNNN_*`
/// updates, honoring `CONFIG_PROTECT_MASK`, `-*`, and `-<dir>` exclusions.
fn check_config_protect(config: &PortageConfig) -> Vec<String> {
    let protect = match config.vars.get("CONFIG_PROTECT") {
        Some(raw) => effective_protect_tokens(raw),
        None => vec!["/etc".to_owned()],
    };
    if protect.is_empty() {
        return Vec::new();
    }
    let mask = config
        .vars
        .get("CONFIG_PROTECT_MASK")
        .map(|raw| effective_protect_tokens(raw))
        .unwrap_or_default();

    let eroot = &config.root;
    let protect_rules = compile_protect_rules(eroot, &protect);
    let mask_rules = compile_protect_rules(eroot, &mask);

    let mut found = BTreeSet::new();
    let mut seen_dirs = HashSet::new();

    for rel in &protect {
        let target = join_under(eroot, rel);
        if target.is_dir() {
            let real = fs::canonicalize(&target).unwrap_or_else(|_| normalize_lexical(&target));
            if seen_dirs.insert(real.clone()) {
                walk_cfg_dir(&real, &protect_rules, &mask_rules, &mut found);
            }
            continue;
        }
        let trimmed = target.to_string_lossy();
        let trimmed_path = Path::new(trimmed.trim_end_matches('/'));
        let (Some(parent), Some(base)) = (
            trimmed_path.parent(),
            trimmed_path.file_name().and_then(|s| s.to_str()),
        ) else {
            continue;
        };
        if base.is_empty() || !parent.is_dir() {
            continue;
        }
        let real_parent = fs::canonicalize(parent).unwrap_or_else(|_| normalize_lexical(parent));
        if is_path_masked(&real_parent.join(base), &protect_rules, &mask_rules) {
            continue;
        }
        let suffix = format!("_{base}");
        if let Ok(rd) = fs::read_dir(&real_parent) {
            for entry in rd.flatten() {
                let name = entry.file_name();
                if let Some(fname) = name.to_str()
                    && is_cfg_update_file(fname)
                    && fname.as_bytes()[9..] == *suffix.as_bytes()
                {
                    found.insert(real_parent.join(fname).to_string_lossy().into_owned());
                }
            }
        }
    }

    found.into_iter().collect()
}

fn compile_protect_rules(eroot: &Path, tokens: &[String]) -> Vec<(PathBuf, bool)> {
    tokens
        .iter()
        .map(|rel| {
            let resolved = resolve_rooted_realpath(eroot, rel);
            let is_dir = fs::metadata(&resolved).is_ok_and(|m| m.is_dir());
            (resolved, is_dir)
        })
        .collect()
}

fn walk_cfg_dir(
    root_dir: &Path,
    protect_rules: &[(PathBuf, bool)],
    mask_rules: &[(PathBuf, bool)],
    found: &mut BTreeSet<String>,
) {
    let mut stack = vec![root_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if is_path_masked(&dir, protect_rules, mask_rules) {
            continue;
        }
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            let name = entry.file_name();
            let Some(fname) = name.to_str() else {
                continue;
            };
            let ft = meta.file_type();
            if ft.is_dir() {
                if !fname.starts_with('.') {
                    stack.push(path);
                }
            } else if (ft.is_file()
                || (ft.is_symlink() && !fs::metadata(&path).is_ok_and(|m| m.is_dir())))
                && is_cfg_update_file(fname)
                && !is_path_masked(&dir.join(&fname[10..]), protect_rules, mask_rules)
            {
                found.insert(path.to_string_lossy().into_owned());
            }
        }
    }
}

fn effective_protect_tokens(raw: &str) -> Vec<String> {
    fn norm(tok: &str) -> &str {
        let t = tok.trim_end_matches('/');
        if t.is_empty() { "/" } else { t }
    }
    let mut active = Vec::new();
    for tok in raw.split_whitespace() {
        if tok == "-*" {
            active.clear();
        } else if let Some(neg) = tok.strip_prefix('-') {
            if !neg.is_empty() {
                let target = norm(neg);
                active.retain(|p: &String| norm(p) != target);
            }
        } else {
            active.push(tok.to_owned());
        }
    }
    active
}

fn is_cfg_update_file(fname: &str) -> bool {
    let bytes = fname.as_bytes();
    bytes.len() > 10
        && bytes.starts_with(b"._cfg")
        && bytes[5..9].iter().all(u8::is_ascii_digit)
        && bytes[9] == b'_'
        && !fname.ends_with('~')
        && !fname.to_ascii_lowercase().ends_with(".bak")
}

fn is_path_masked(
    target: &Path,
    protect_rules: &[(PathBuf, bool)],
    mask_rules: &[(PathBuf, bool)],
) -> bool {
    if mask_rules.is_empty() {
        return false;
    }
    let best = |rules: &[(PathBuf, bool)]| {
        rules
            .iter()
            .filter(|(p, is_dir)| target == p || (*is_dir && target.starts_with(p)))
            .map(|(p, _)| p.as_os_str().len())
            .max()
            .unwrap_or(0)
    };
    let best_mask = best(mask_rules);
    best_mask > 0 && best_mask >= best(protect_rules)
}

fn resolve_rooted_realpath(eroot: &Path, rel: &str) -> PathBuf {
    let joined = join_under(eroot, rel);
    if let Ok(canon) = fs::canonicalize(&joined) {
        return canon;
    }
    let mut tail = Vec::new();
    let mut cur = joined.as_path();
    while let Some(parent) = cur.parent() {
        if let Some(name) = cur.file_name() {
            tail.push(name.to_os_string());
        }
        if let Ok(mut canon) = fs::canonicalize(parent) {
            for comp in tail.into_iter().rev() {
                canon.push(comp);
            }
            return canon;
        }
        cur = parent;
    }
    normalize_lexical(&joined)
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push("/"),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(s) => out.push(s),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

fn join_under(root: &Path, rel: &str) -> PathBuf {
    root.join(rel.trim_start_matches('/'))
}

// ---------------------------------------------------------------------------
// JSON & human / quiet / verbose output renderers
// ---------------------------------------------------------------------------

fn report_json(report: &DoctorReport) -> Value {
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
        "world_missing": report.world_missing,
        "preserved_libs": preserved_libs,
        "config_protect": report.config_protect,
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

fn format_report(report: &DoctorReport, verbosity: Verbosity, style: Style) -> String {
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
        let mut line = format!("  {}", style.paint("32;1", &o.cpv));
        if !o.slot.is_empty() {
            line.push_str(&style.paint("2", &format!(":{}", o.slot)));
        }
        if !o.repo.is_empty() {
            line.push_str(&style.paint("2", &format!("::{}", o.repo)));
        }
        out.push_str(&line);
        out.push('\n');
    }
    push_more_line(&mut out, shown, orphans.len(), style);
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

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(
            format_report(&report, Verbosity::Normal, PLAIN),
            format!("* System healthy: no issues found (checked in 9 ms).\n{NOTE}\n")
        );
        let ansi = format_report(&report, Verbosity::Normal, ANSI);
        assert!(ansi.contains(&format!("\x1b[2m{NOTE}\x1b[0m\n")));
        assert_eq!(format_report(&report, Verbosity::Quiet, PLAIN), "");
        assert_eq!(
            report_json(&report)["skipped_checks"],
            json!([{ "check": "preserved_libs", "reason": "requires root or 'portage' group" }])
        );
        report.warnings = warnings;
        assert!(format_report(&report, Verbosity::Normal, PLAIN).starts_with("!!! invalid "));
    }

    #[test]
    fn unhealthy_report_caps_sections_in_normal_and_validates_cfg_names() {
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
        assert_eq!(report.issue_count(), 122);

        let normal = format_report(&report, Verbosity::Normal, PLAIN);
        assert!(normal.contains("[zz-mortis]") && !normal.contains('\x1b'));
        for (more, hidden) in [
            ("... and 3 more (use -v to show all)", "sys-apps/stable-27"),
            (
                "... and 2 more (use -v to show all)",
                "dev-util/orphan-26-1.0",
            ),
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
            "app-misc/gone-25",
            "dev-libs/foo-28-1.0",
            "._cfg0011_f11.conf",
        ] {
            assert!(verbose.contains(item));
        }
        assert_eq!(
            format_report(&report, Verbosity::Quiet, PLAIN)
                .lines()
                .count(),
            report.issue_count()
        );
        assert_eq!(report_json(&report)["issue_count"], 122);

        assert!(is_cfg_update_file("._cfg0000_foo.conf"));
        assert!(!is_cfg_update_file("._cfg000_short.conf"));
        assert!(!is_cfg_update_file("._cfgabcd_bad.conf"));
        assert!(!is_cfg_update_file("._cfg0000_foo.conf~"));
        assert!(!is_cfg_update_file("._cfg0000_foo.conf.BAK"));
    }
}
