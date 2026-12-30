//! Single-pass fast-path classifier and eclass-directory resolver for ebuild
//! repositories, eliminating duplicate `list_subdirs`, `md5-cache/<cat>`, and
//! `eclass/` directory walks across snapshot loading and lazy freshness checks.

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::StoreError;
use crate::config::{PortageConfig, RepoConfig};

use super::super::snapshot::{self, RepoFingerprint};
use super::{is_entry_file, list_subdirs, pregen_md5_cache_dir};

fn cat_has_ebuild(cat_dir: &Path) -> bool {
    let Ok(pkgs) = list_subdirs(cat_dir, false) else {
        return false;
    };
    for (_, pkg_dir) in pkgs {
        let Ok(rd) = fs::read_dir(&pkg_dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let name = entry.file_name();
            if name
                .to_str()
                .is_some_and(|n| !n.starts_with('.') && n.ends_with(".ebuild"))
                && is_entry_file(&entry)
            {
                return true;
            }
        }
    }
    false
}

pub(in crate::cache) fn meta_mtime_ns(meta: &fs::Metadata) -> i128 {
    i128::from(meta.mtime()) * 1_000_000_000 + i128::from(meta.mtime_nsec())
}

fn timestamp_chk_mtime_ns(repo_location: &Path) -> Option<i128> {
    fs::metadata(repo_location.join("metadata/timestamp.chk"))
        .ok()
        .map(|m| meta_mtime_ns(&m))
}

fn eclass_dir_newer_than_ns(eclass_dir: &Path, ref_mtime_ns: i128) -> bool {
    let Ok(dir_meta) = fs::metadata(eclass_dir) else {
        return false;
    };
    if !dir_meta.is_dir() {
        return false;
    }
    if meta_mtime_ns(&dir_meta) > ref_mtime_ns {
        return true;
    }
    let Ok(rd) = fs::read_dir(eclass_dir) else {
        return false;
    };
    for entry in rd.flatten() {
        let name = entry.file_name();
        if name.to_str().is_some_and(|n| n.starts_with('.')) {
            continue;
        }
        if fs::metadata(entry.path())
            .ok()
            .is_some_and(|m| meta_mtime_ns(&m) > ref_mtime_ns)
        {
            return true;
        }
    }
    false
}

/// Cached per-repository disk-tree & timestamp facts captured once during
/// [`inspect_repo_fast_path`] and reused by lazy `validate_stale_inner` with
/// zero duplicate directory or `eclass/` walks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::cache) struct RepoFreshnessMeta {
    pub(in crate::cache) has_cat_dirs: bool,
    pub(in crate::cache) has_any_ebuild: bool,
    pub(in crate::cache) is_fast_tree: bool,
    pub(in crate::cache) ts_mtime_ns: Option<i128>,
}

/// Unified single-pass fast-path decision for a repository (eliminating
/// duplicate `list_subdirs`, `md5-cache/<cat>.is_dir()`, and `eclass/` walks).
pub(in crate::cache) enum RepoFastDecision {
    Fast {
        md5_cache: PathBuf,
        fp: Option<Box<RepoFingerprint>>,
        meta: RepoFreshnessMeta,
    },
    OverlayTree {
        repo_cats: Vec<(String, PathBuf)>,
    },
    Missing,
}

/// Single-pass fast-path classifier and optional snapshot fingerprinter.
///
/// Inspects `repo.location` with at most ONE `list_subdirs` call; when
/// `need_fingerprint` is `true` for a clean main repository, computes the v2
/// snapshot fingerprint ONCE and reuses its `md5_cache_categories`,
/// `timestamp_chk`, and `eclass_max_mtime_ns` for missing-category and
/// `eclass/` freshness checks (zero duplicate `md5-cache` / `eclass/` stats).
pub(in crate::cache) fn inspect_repo_fast_path(
    config: &PortageConfig,
    repo: &RepoConfig,
    allowed_categories: Option<&BTreeSet<String>>,
    need_fingerprint: bool,
) -> Result<RepoFastDecision, StoreError> {
    let Some(md5_cache) = pregen_md5_cache_dir(repo) else {
        if !repo.location.is_dir() {
            return Ok(RepoFastDecision::Missing);
        }
        return Ok(RepoFastDecision::OverlayTree {
            repo_cats: list_subdirs(&repo.location, true)?,
        });
    };
    let repo_cats = list_subdirs(&repo.location, true).unwrap_or_default();
    let has_cat_dirs = !repo_cats.is_empty();
    let allowed_cats: Vec<&(String, PathBuf)> = match allowed_categories {
        Some(allowed) => repo_cats
            .iter()
            .filter(|(cat, _)| allowed.contains(cat))
            .collect(),
        None => repo_cats.iter().collect(),
    };
    if allowed_cats.is_empty() {
        let fp = if need_fingerprint {
            Some(Box::new(
                snapshot::compute_fingerprint_scan(repo, &md5_cache)?.fp,
            ))
        } else {
            None
        };
        let ts_mtime_ns = fp
            .as_deref()
            .and_then(RepoFingerprint::timestamp_chk_mtime_ns)
            .or_else(|| timestamp_chk_mtime_ns(&repo.location));
        return Ok(RepoFastDecision::Fast {
            md5_cache,
            fp,
            meta: RepoFreshnessMeta {
                has_cat_dirs,
                has_any_ebuild: false,
                is_fast_tree: false,
                ts_mtime_ns,
            },
        });
    }

    let is_clean_main = repo.volatile != Some(true)
        && repo.eclass_overrides.is_empty()
        && ((!config.main_repo.is_empty() && repo.name == config.main_repo) || repo.priority < 0);
    if !is_clean_main {
        if allowed_cats.iter().any(|(_, dir)| cat_has_ebuild(dir)) {
            return Ok(RepoFastDecision::OverlayTree { repo_cats });
        }
        let fp = if need_fingerprint {
            Some(Box::new(
                snapshot::compute_fingerprint_scan(repo, &md5_cache)?.fp,
            ))
        } else {
            None
        };
        return Ok(RepoFastDecision::Fast {
            md5_cache,
            fp,
            meta: RepoFreshnessMeta {
                has_cat_dirs,
                has_any_ebuild: false,
                is_fast_tree: false,
                ts_mtime_ns: None,
            },
        });
    }

    if need_fingerprint {
        let scan = snapshot::compute_fingerprint_scan(repo, &md5_cache)?;
        for (cat, dir) in &allowed_cats {
            let in_md5 = scan
                .fp
                .md5_cache_categories
                .binary_search_by(|(c, _)| c.as_str().cmp(cat.as_str()))
                .is_ok();
            if !in_md5 && cat_has_ebuild(dir) {
                return Ok(RepoFastDecision::OverlayTree { repo_cats });
            }
        }
        let ts_mtime_ns = scan.fp.timestamp_chk_mtime_ns();
        if let Some(ts_ns) = ts_mtime_ns {
            if scan.eclass_max_mtime_ns.is_some_and(|m| m > ts_ns) {
                return Ok(RepoFastDecision::OverlayTree { repo_cats });
            }
            if !repo.masters.is_empty() {
                let self_eclass = repo.location.join("eclass");
                for ec_dir in resolve_eclass_dirs(repo, &config.repos) {
                    if ec_dir != self_eclass && eclass_dir_newer_than_ns(&ec_dir, ts_ns) {
                        return Ok(RepoFastDecision::OverlayTree { repo_cats });
                    }
                }
            }
        }
        let has_any_ebuild = allowed_cats.iter().any(|(_, dir)| cat_has_ebuild(dir));
        return Ok(RepoFastDecision::Fast {
            md5_cache,
            fp: Some(Box::new(scan.fp)),
            meta: RepoFreshnessMeta {
                has_cat_dirs,
                has_any_ebuild,
                is_fast_tree: has_any_ebuild,
                ts_mtime_ns,
            },
        });
    }

    for (cat, dir) in &allowed_cats {
        if !md5_cache.join(cat).is_dir() && cat_has_ebuild(dir) {
            return Ok(RepoFastDecision::OverlayTree { repo_cats });
        }
    }
    let ts_mtime_ns = timestamp_chk_mtime_ns(&repo.location);
    if let Some(ts_ns) = ts_mtime_ns {
        for ec_dir in resolve_eclass_dirs(repo, &config.repos) {
            if eclass_dir_newer_than_ns(&ec_dir, ts_ns) {
                return Ok(RepoFastDecision::OverlayTree { repo_cats });
            }
        }
    }
    let has_any_ebuild = allowed_cats.iter().any(|(_, dir)| cat_has_ebuild(dir));
    Ok(RepoFastDecision::Fast {
        md5_cache,
        fp: None,
        meta: RepoFreshnessMeta {
            has_cat_dirs,
            has_any_ebuild,
            is_fast_tree: has_any_ebuild,
            ts_mtime_ns,
        },
    })
}

fn find_repo_by_name<'a>(all_repos: &'a [RepoConfig], name: &str) -> Option<&'a RepoConfig> {
    all_repos
        .iter()
        .find(|r| r.name == name || r.aliases.iter().any(|a| a == name))
}

/// Resolves the ordered list of `eclass/` directories for `repo` matching
/// Portage `RepoConfigLoader` (`repository/config.py:1249-1296`):
/// direct `masters` only (non-transitive), then `repo` itself (unless already
/// listed in `masters`), then `eclass-overrides` — reversed so highest
/// precedence (`eclass-overrides` -> `repo` -> direct `masters`) is searched first.
pub(in crate::cache) fn resolve_eclass_dirs(
    repo: &RepoConfig,
    all_repos: &[RepoConfig],
) -> Vec<PathBuf> {
    let mut locations: Vec<&Path> = Vec::new();
    for master_name in &repo.masters {
        if let Some(master) = find_repo_by_name(all_repos, master_name) {
            locations.push(master.location.as_path());
        }
    }
    if !locations.contains(&repo.location.as_path()) {
        locations.push(repo.location.as_path());
    }
    for override_name in &repo.eclass_overrides {
        if let Some(ov) = find_repo_by_name(all_repos, override_name) {
            locations.push(ov.location.as_path());
        }
    }

    let mut out = Vec::new();
    for loc in locations.into_iter().rev() {
        let dir = loc.join("eclass");
        if dir.is_dir() && !out.contains(&dir) {
            out.push(dir);
        }
    }
    out
}
