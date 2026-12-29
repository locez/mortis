//! Pure-Rust read-only `mortis doctor` system and configuration health audit
//! (replacing `eix-test-obsolete` + Gentoo Portage health checks).

#[path = "doctor_checks.rs"]
mod checks;
#[path = "doctor_out.rs"]
mod out;

use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use mortis_merge::finalize::{find_cfg_updates_in_root, read_preserved_libs_summary_in_root};
use mortis_solver::SolverConfig;
use mortis_store::cache::load_repos;
use mortis_store::config::PortageConfig;
use mortis_store::vdb::load_vdb;

use crate::args::{DoctorArgs, Verbosity};
use crate::default_opts;
use crate::output::Style;
use crate::spinner::Spinner;
use crate::startup::join_loader;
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
        self.issue_count() == 0 && self.warnings.is_empty() && self.skipped_checks.is_empty()
    }
}

/// Runs `mortis doctor [OPTIONS]`: strictly read-only audit returning exit `0`
/// when healthy and `1` when findings, warnings, or skipped checks exist.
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
    let (repos_res, vdb_res, evals, config_protect, preserved_res, vdb_remnants) =
        std::thread::scope(|s| -> Result<_, String> {
            let hr = s.spawn(|| load_repos(&config));
            let hv = s.spawn(|| load_vdb(&eroot));
            let he = s.spawn(|| DoctorEvaluators::new(&config));
            let hc = s.spawn(|| check_config_protect(&config));
            let hp = s.spawn(|| check_preserved_libs(&config));
            let hm = s.spawn(|| check_vdb_remnants(&eroot));
            Ok((
                join_loader(hr, "repo")?,
                join_loader(hv, "vdb")?,
                join_loader(he, "evaluator")?,
                join_loader(hc, "config-protect")?,
                join_loader(hp, "preserved-libs")?,
                join_loader(hm, "vdb-remnants")?,
            ))
        })?;

    let repos = repos_res.map_err(|e| format!("repos: {e}"))?;
    let vdb = vdb_res.map_err(|e| format!("vdb: {e}"))?;

    let (obsolete_rules, mut warnings) = check_package_rules(&config, &repos, &vdb, &evals);
    let mut skipped_checks = Vec::new();
    let preserved_libs = match preserved_res {
        Ok(libs) => libs,
        Err(err) => {
            record_preserved_rebuild_error(&err, &mut warnings, &mut skipped_checks);
            Vec::new()
        }
    };
    if skipped_checks.is_empty()
        && let Some(err) = &config.sets.preserved_rebuild_error
        && !warnings
            .iter()
            .any(|w| w.contains("preserved_libs_registry"))
    {
        record_preserved_rebuild_error(err, &mut warnings, &mut skipped_checks);
    }
    let orphan_packages = check_orphan_packages(&repos, &vdb);
    let stale_installed = check_stale_installed(&repos, &vdb, &evals);
    let (world_missing, world_warns) = check_world_missing(&config, &vdb);
    warnings.extend(world_warns);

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
/// `<eroot>/var/lib/portage/preserved_libs_registry` via `mortis-merge`'s
/// `ROOT`-confined implementation (`X-01`).
fn check_preserved_libs(config: &PortageConfig) -> Result<Vec<PreservedLibFinding>, String> {
    read_preserved_libs_summary_in_root(&config.root, &config.eroot())
        .map(|pairs| {
            pairs
                .into_iter()
                .map(|(cpv, paths)| PreservedLibFinding { cpv, paths })
                .collect()
        })
        .map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// Check 5: Pending CONFIG_PROTECT updates (._cfgNNNN_*)
// ---------------------------------------------------------------------------

/// Scans `CONFIG_PROTECT` targets under `config.eroot()` for pending
/// `._cfgNNNN_*` updates via `mortis-merge`'s `ROOT`-confined walker (`X-01`).
fn check_config_protect(config: &PortageConfig) -> Vec<String> {
    let protect: Vec<String> = match config.vars.get("CONFIG_PROTECT") {
        Some(raw) => raw.split_whitespace().map(str::to_owned).collect(),
        None => vec!["/etc".to_owned()],
    };
    if protect.is_empty() {
        return Vec::new();
    }
    let mask: Vec<String> = config
        .vars
        .get("CONFIG_PROTECT_MASK")
        .map(|raw| raw.split_whitespace().map(str::to_owned).collect())
        .unwrap_or_default();
    find_cfg_updates_in_root(&config.root, &config.eroot(), &protect, &mask)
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
    use std::os::unix::fs::symlink;

    use super::*;

    #[test]
    fn x01_config_protect_and_preserved_libs_confine_symlinks_inside_root() {
        let base = std::env::temp_dir().join(format!("mortis-doctor-x01-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let root = base.join("root");
        let outside = base.join("outside");
        fs::create_dir_all(root.join("etc")).unwrap();
        fs::create_dir_all(root.join("var/lib/portage")).unwrap();
        fs::create_dir_all(&outside).unwrap();

        // Plant a host file outside `root` and an absolute symlink inside `root/etc`.
        fs::write(outside.join("._cfg0000_host.conf"), "secret\n").unwrap();
        fs::write(root.join("etc/._cfg0000_local.conf"), "local\n").unwrap();
        symlink(&outside, root.join("etc/escape")).unwrap();

        let mut cfg = PortageConfig {
            root: root.clone(),
            ..PortageConfig::default()
        };
        cfg.vars
            .insert("CONFIG_PROTECT".into(), "/etc /etc/escape".into());

        let found = check_config_protect(&cfg);
        assert!(
            found.iter().any(|p| p.ends_with("._cfg0000_local.conf")),
            "expected local cfg update: {found:?}"
        );
        assert!(
            !found.iter().any(|p| p.contains("host.conf")),
            "symlink escaped ROOT: {found:?}"
        );

        // Preserved-libs registry confining symlinked lib strictly inside ROOT.
        fs::create_dir_all(root.join("usr/lib64")).unwrap();
        fs::write(root.join("usr/lib64/libok.so.1.0"), "elf").unwrap();
        symlink("libok.so.1.0", root.join("usr/lib64/libok.so.1")).unwrap();
        fs::write(
            root.join("var/lib/portage/preserved_libs_registry"),
            r#"{"dev-libs/ok:0":["dev-libs/ok-1.0","1",["/usr/lib64/libok.so.1","/usr/lib64/libok.so.1.0","/usr/lib64/libgone.so.9"]]}"#,
        )
        .unwrap();
        let libs = check_preserved_libs(&cfg).unwrap();
        assert_eq!(libs.len(), 1);
        assert_eq!(libs[0].cpv, "dev-libs/ok-1.0");
        assert_eq!(
            libs[0].paths,
            vec!["/usr/lib64/libok.so.1", "/usr/lib64/libok.so.1.0"]
        );

        let _ = fs::remove_dir_all(&base);
    }
}
