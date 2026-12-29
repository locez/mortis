//! Installed VDB and `@world` health checks for `mortis doctor`:
//! - Check 2: installed orphan VDB packages absent from all configured repos
//! - Check 2B: installed VDB versions removed from repos or currently masked
//! - Check 3: uninstalled `@world` entries

use std::collections::HashSet;
use std::fs;
use std::io::ErrorKind;

use mortis_store::cache::{RepoIndex, RepoPkg};
use mortis_store::config::{PortageConfig, parse_logical_lines};
use mortis_store::use_eval::PkgMeta;
use mortis_store::vdb::{VdbIndex, VdbPkg};

use super::super::{OrphanPackage, StaleInstalledFinding, StaleInstalledReason, join_under};
use super::{AtomMatcherCache, DoctorEvaluators, parse_rule_atom};

/// Check 2: installed VDB packages whose CPN is absent from all configured
/// repositories (`repos.by_cpn` and `repos.uncached_by_cpn`).
pub(in super::super) fn check_orphan_packages(
    repos: &RepoIndex,
    vdb: &VdbIndex,
) -> Vec<OrphanPackage> {
    vdb.packages
        .iter()
        .filter(|pkg| {
            !repos.by_cpn.contains_key(&pkg.cpn) && !repos.uncached_by_cpn.contains_key(&pkg.cpn)
        })
        .map(|pkg| OrphanPackage {
            cpv: pkg.cpv.to_string(),
            slot: pkg.slot.to_string(),
            repo: pkg.repo.clone(),
        })
        .collect()
}

/// Check 2B: installed VDB packages whose CPN still exists in a configured
/// repository, but whose exact installed version was removed from all repos
/// or is currently masked by `package.mask`.
pub(in super::super) fn check_stale_installed(
    repos: &RepoIndex,
    vdb: &VdbIndex,
    evals: &DoctorEvaluators,
) -> Vec<StaleInstalledFinding> {
    let mut findings = Vec::new();
    for pkg in &vdb.packages {
        if !repos.by_cpn.contains_key(&pkg.cpn) && !repos.uncached_by_cpn.contains_key(&pkg.cpn) {
            continue;
        }
        let exact_cached: Vec<&RepoPkg> =
            repos.get(&pkg.cpn).filter(|rp| rp.cpv == pkg.cpv).collect();
        let uncached = repos
            .uncached_by_cpn
            .get(&pkg.cpn)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let exact_uncached = uncached.iter().any(|u| u.cpv == pkg.cpv);

        let (reason, base_detail) = if !exact_cached.is_empty() || exact_uncached {
            let same_uncached = uncached
                .iter()
                .any(|u| u.cpv == pkg.cpv && u.repo == pkg.repo);
            let mask = if let Some(rp) = exact_cached.iter().find(|rp| rp.repo == pkg.repo) {
                evals.full.check_mask(&PkgMeta::from(*rp))
            } else if same_uncached || exact_cached.is_empty() {
                evals.full.check_mask(&PkgMeta::from(pkg))
            } else {
                exact_cached
                    .iter()
                    .map(|rp| evals.full.check_mask(&PkgMeta::from(*rp)))
                    .collect::<Option<Vec<_>>>()
                    .and_then(|mut masks| masks.drain(..).next())
            };
            let Some(mask) = mask else {
                continue;
            };
            (
                StaleInstalledReason::Masked,
                format!("masked by '{}'", mask.atom),
            )
        } else {
            (
                StaleInstalledReason::VersionRemoved,
                "installed version no longer in repos".to_owned(),
            )
        };

        let latest = latest_visible_version(repos, pkg, evals);
        let detail = match &latest {
            Some(ver) => format!("{base_detail} (latest visible: {ver})"),
            None => base_detail,
        };
        findings.push(StaleInstalledFinding {
            cpv: pkg.cpv.to_string(),
            slot: pkg.slot.to_string(),
            repo: pkg.repo.clone(),
            reason,
            detail,
            latest_available: latest,
        });
    }
    findings
}

fn latest_visible_version(
    repos: &RepoIndex,
    pkg: &VdbPkg,
    evals: &DoctorEvaluators,
) -> Option<String> {
    repos
        .get(&pkg.cpn)
        .filter(|rp| rp.slot.slot == pkg.slot.slot)
        .filter(|rp| {
            let meta = PkgMeta::from(*rp);
            evals.full.check_mask(&meta).is_none() && evals.full.check_keywords(&meta).is_ok()
        })
        .max_by(|a, b| a.cpv.version.cmp(&b.cpv.version))
        .map(|rp| rp.cpv.version.as_str().to_owned())
}

/// Check 3: reads `<eroot>/var/lib/portage/world` and `world_sets` and reports
/// entries that are not currently installed in `vdb` (or undefined `@sets`).
pub(in super::super) fn check_world_missing(
    config: &PortageConfig,
    vdb: &VdbIndex,
) -> (Vec<String>, Vec<String>) {
    let mut missing = Vec::new();
    let mut warnings = Vec::new();
    let mut seen = HashSet::new();
    let mut matchers = AtomMatcherCache::default();

    let world_path = join_under(&config.eroot(), "var/lib/portage/world");
    match fs::read_to_string(&world_path) {
        Ok(text) => {
            for tokens in parse_logical_lines(&text) {
                let Some(atom) = tokens.first() else {
                    continue;
                };
                if atom.starts_with('@') || !seen.insert(atom.clone()) {
                    continue;
                }
                if !world_atom_installed(atom, vdb, &mut matchers) {
                    missing.push(atom.clone());
                }
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(err) => warnings.push(format!("cannot read {}: {err}", world_path.display())),
    }

    let world_sets_path = join_under(&config.eroot(), "var/lib/portage/world_sets");
    match fs::read_to_string(&world_sets_path) {
        Ok(text) => {
            let mut audit = WorldAudit {
                config,
                vdb,
                matchers: &mut matchers,
                visited_sets: HashSet::new(),
                seen_missing: &mut seen,
                missing: &mut missing,
            };
            for tokens in parse_logical_lines(&text) {
                if let Some(raw) = tokens.first() {
                    let set_name = raw.trim().trim_start_matches('@');
                    if !set_name.is_empty() {
                        audit.visit_set(set_name);
                    }
                }
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(err) => warnings.push(format!("cannot read {}: {err}", world_sets_path.display())),
    }

    (missing, warnings)
}

struct WorldAudit<'a> {
    config: &'a PortageConfig,
    vdb: &'a VdbIndex,
    matchers: &'a mut AtomMatcherCache,
    visited_sets: HashSet<String>,
    seen_missing: &'a mut HashSet<String>,
    missing: &'a mut Vec<String>,
}

/// Built-in Portage package sets recognized even when global
/// `/usr/share/portage/config/sets/portage.conf` is absent.
const BUILTIN_PORTAGE_SETS: &[&str] = &[
    "system",
    "profile",
    "selected",
    "selected-packages",
    "selected-sets",
    "installed",
    "preserved-rebuild",
    "module-rebuild",
    "live-rebuild",
    "x11-module-rebuild",
    "golang-rebuild",
    "rust-rebuild",
];

impl WorldAudit<'_> {
    fn visit_set(&mut self, set_name: &str) {
        if !self.visited_sets.insert(set_name.to_owned()) {
            return;
        }
        if let Some(entries) = self.config.sets.custom.get(set_name) {
            for raw in entries {
                let tok = raw.trim();
                if let Some(nested) = tok.strip_prefix('@') {
                    if !nested.is_empty() {
                        self.visit_set(nested);
                    }
                } else if !tok.is_empty()
                    && self.seen_missing.insert(tok.to_owned())
                    && !world_atom_installed(tok, self.vdb, self.matchers)
                {
                    self.missing.push(tok.to_owned());
                }
            }
            return;
        }
        if self.config.sets.configured_sets.contains_key(set_name)
            || BUILTIN_PORTAGE_SETS.contains(&set_name)
        {
            return;
        }
        let display = format!("@{set_name}");
        if self.seen_missing.insert(display.clone()) {
            self.missing.push(display);
        }
    }
}

fn world_atom_installed(atom: &str, vdb: &VdbIndex, matchers: &mut AtomMatcherCache) -> bool {
    let Some(parsed) = parse_rule_atom(atom) else {
        return vdb
            .packages
            .iter()
            .any(|p| p.cpn.to_string() == atom || p.cpv.to_string() == atom);
    };
    let Ok(cpn) = parsed.cpn_str.parse() else {
        return false;
    };
    if parsed.is_plain_cpn {
        return vdb.by_cpn.contains_key(&cpn);
    }
    let matcher = matchers.get_or_build(atom);
    vdb.get(&cpn)
        .any(|vp| matcher.check_mask(&PkgMeta::from(vp)).is_some())
}
