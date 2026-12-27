//! Pure-Rust read-only `mortis doctor` system and configuration health audit
//! (replacing `eix-test-obsolete` + Gentoo Portage health checks).

#[path = "doctor_checks.rs"]
mod checks;
#[path = "doctor_out.rs"]
mod out;

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::time::Instant;

use mortis_solver::SolverConfig;
use mortis_store::cache::load_repos;
use mortis_store::config::PortageConfig;
use mortis_store::vdb::load_vdb;

use crate::args::{DoctorArgs, Verbosity};
use crate::default_opts;
use crate::output::Style;
use crate::spinner::Spinner;
use crate::wiring::load_portage_config;

use checks::{
    DoctorEvaluators, check_orphan_packages, check_package_rules, check_stale_installed,
    check_world_missing,
};

/// Classification of an obsolete or redundant `/etc/portage/package.*` rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ObsoleteRuleKind {
    MissingPackage,
    NoMatchingVersion,
    RedundantAcceptKeywords,
    RedundantUnmask,
    StaleUseFlag,
    MissingEnvFile,
    UninstalledPackage,
}

impl ObsoleteRuleKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::MissingPackage => "missing_package",
            Self::NoMatchingVersion => "no_matching_version",
            Self::RedundantAcceptKeywords => "redundant_accept_keywords",
            Self::RedundantUnmask => "redundant_unmask",
            Self::StaleUseFlag => "stale_use_flag",
            Self::MissingEnvFile => "missing_env_file",
            Self::UninstalledPackage => "uninstalled_package",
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

/// Classification of a stale installed VDB package whose CPN still exists in a
/// configured repository.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StaleInstalledReason {
    VersionRemoved,
    Masked,
}

impl StaleInstalledReason {
    const fn as_str(self) -> &'static str {
        match self {
            Self::VersionRemoved => "version_removed",
            Self::Masked => "masked",
        }
    }
}

/// Installed VDB package whose exact version was removed from all configured
/// repositories or is currently masked by `package.mask`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct StaleInstalledFinding {
    cpv: String,
    slot: String,
    repo: String,
    reason: StaleInstalledReason,
    detail: String,
    latest_available: Option<String>,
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
    stale_installed: Vec<StaleInstalledFinding>,
    world_missing: Vec<String>,
    preserved_libs: Vec<PreservedLibFinding>,
    config_protect: Vec<String>,
    vdb_remnants: Vec<String>,
    warnings: Vec<String>,
    skipped_checks: Vec<SkippedCheck>,
    elapsed_ms: u64,
}

impl DoctorReport {
    fn issue_count(&self) -> usize {
        self.obsolete_rules.len()
            + self.orphan_packages.len()
            + self.stale_installed.len()
            + self.world_missing.len()
            + self.preserved_libs.len()
            + self.config_protect.len()
            + self.vdb_remnants.len()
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

    let eroot = config.eroot();
    let (repos_res, vdb_res, evals, config_protect, vdb_remnants) = std::thread::scope(|s| {
        let hr = s.spawn(|| load_repos(&config));
        let hv = s.spawn(|| load_vdb(&eroot));
        let he = s.spawn(|| DoctorEvaluators::new(&config));
        let hc = s.spawn(|| check_config_protect(&config));
        let hm = s.spawn(|| check_vdb_remnants(&eroot));
        (
            hr.join().expect("repo loader thread panicked"),
            hv.join().expect("vdb loader thread panicked"),
            he.join().expect("evaluator thread panicked"),
            hc.join().expect("config-protect thread panicked"),
            hm.join().expect("vdb-remnants thread panicked"),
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
    let stale_installed = check_stale_installed(&repos, &vdb, &evals);
    let (world_missing, world_warn) = check_world_missing(&config, &vdb);
    if let Some(err) = world_warn {
        warnings.push(err);
    }
    let preserved_libs = check_preserved_libs(&config);

    spin.stop();

    let report = DoctorReport {
        obsolete_rules,
        orphan_packages,
        stale_installed,
        world_missing,
        preserved_libs,
        config_protect,
        vdb_remnants,
        warnings,
        skipped_checks,
        elapsed_ms: t0.elapsed().as_millis() as u64,
    };

    if args.json {
        let doc = out::report_json(&report);
        let text = serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?;
        let _ = writeln!(io::stdout().lock(), "{text}");
    } else {
        let style = Style::for_stdout(args.color);
        let rendered = out::format_report(&report, args.verbosity, style);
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
/// `<eroot>/var/lib/portage/preserved_libs_registry`, pruning paths absent from
/// disk and grouping sorted deduplicated paths by owning CPV.
fn check_preserved_libs(config: &PortageConfig) -> Vec<PreservedLibFinding> {
    let eroot = config.eroot();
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
            let abs = join_under(&eroot, trimmed);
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

/// Scans `CONFIG_PROTECT` targets under `config.eroot()` for pending
/// `._cfgNNNN_*` updates, honoring `CONFIG_PROTECT_MASK`, `-*`, and `-<dir>`.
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

    let eroot = config.eroot();
    let protect_rules = compile_protect_rules(&eroot, &protect);
    let mask_rules = compile_protect_rules(&eroot, &mask);

    let mut found = BTreeSet::new();
    let mut seen_dirs = HashSet::new();

    for rel in &protect {
        let target = join_under(&eroot, rel);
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
// Check 6: Stale VDB crash remnants (`-MERGING-*` / `.mortis-old-*`)
// ---------------------------------------------------------------------------

/// Scans `<eroot>/var/db/pkg/<category>/*` for stale interrupted-merge
/// directories (`-MERGING-*` and `.mortis-old-*`).
fn check_vdb_remnants(eroot: &Path) -> Vec<String> {
    let vdb_root = join_under(eroot, "var/db/pkg");
    let Ok(cats) = fs::read_dir(&vdb_root) else {
        return Vec::new();
    };
    let mut found = BTreeSet::new();
    for cat_entry in cats.flatten() {
        let cat_path = cat_entry.path();
        if !cat_entry.file_type().is_ok_and(|ft| ft.is_dir()) {
            continue;
        }
        let Ok(pkgs) = fs::read_dir(&cat_path) else {
            continue;
        };
        for pkg_entry in pkgs.flatten() {
            let name = pkg_entry.file_name();
            let Some(fname) = name.to_str() else {
                continue;
            };
            if fname.starts_with("-MERGING-") || fname.starts_with(".mortis-old-") {
                found.insert(pkg_entry.path().to_string_lossy().into_owned());
            }
        }
    }
    found.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::is_cfg_update_file;

    #[test]
    fn validates_cfg_update_filenames() {
        assert!(is_cfg_update_file("._cfg0000_foo.conf"));
        assert!(!is_cfg_update_file("._cfg000_short.conf"));
        assert!(!is_cfg_update_file("._cfgabcd_bad.conf"));
        assert!(!is_cfg_update_file("._cfg0000_foo.conf~"));
        assert!(!is_cfg_update_file("._cfg0000_foo.conf.BAK"));
    }
}
