//! Deterministic package-catalog diffing between [`RepoIndex`] snapshots,
//! read-only cached-baseline loading for `mortis sync`, and targeted CPN
//! metadata hydration for `mortis search`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use mortis_pms::{Cpn, Cpv};

use crate::StoreError;
use crate::config::PortageConfig;

use super::categories::{filter_packages_by_categories, load_configured_categories};
use super::freshness::{DepOverlayFilter, overlay_dep_cache_for_repos};
use super::scan::{
    CategoryWork, RepoFastDecision, RepoFreshnessMeta, ScanMode, inspect_repo_fast_path,
    parse_md5_cache_entry, pregen_md5_cache_dir, resolve_dep_cache_roots, resolve_eclass_dirs,
    run_parallel_scan,
};
use super::{RepoIndex, RepoPkg, UncachedEbuild, snapshot};

/// Package catalog differences between two [`RepoIndex`] snapshots.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RepoTreeDiff {
    /// Sorted `Cpn`s present in `after` that did not exist in `before`.
    pub added_cpns: Vec<Cpn>,
    /// Sorted `Cpn`s present in `before` that no longer exist in `after`.
    pub removed_cpns: Vec<Cpn>,
    /// Sorted `Cpn`s present in both snapshots whose `(cpv, repo)` version
    /// set changed (added, removed, or moved versions/repositories).
    pub updated_cpns: Vec<Cpn>,
}

impl RepoTreeDiff {
    /// Returns `true` when no packages were added, removed, or updated.
    pub fn is_empty(&self) -> bool {
        self.added_cpns.is_empty() && self.removed_cpns.is_empty() && self.updated_cpns.is_empty()
    }
}

fn has_cached_cpn(index: &RepoIndex, cpn: &Cpn) -> bool {
    index.by_cpn.get(cpn).is_some_and(|idxs| !idxs.is_empty())
}

fn has_cpn(index: &RepoIndex, cpn: &Cpn) -> bool {
    has_cached_cpn(index, cpn)
        || index
            .uncached_by_cpn
            .get(cpn)
            .is_some_and(|items| !items.is_empty())
}

fn fill_version_set<'a>(index: &'a RepoIndex, cpn: &Cpn, out: &mut Vec<(&'a str, &'a str)>) {
    out.clear();
    if let Some(idxs) = index.by_cpn.get(cpn) {
        for &i in idxs {
            let pkg = &index.packages[i];
            out.push((pkg.cpv.version.as_str(), pkg.repo.as_str()));
        }
    }
    if let Some(items) = index.uncached_by_cpn.get(cpn) {
        for item in items {
            out.push((item.cpv.version.as_str(), item.repo.as_str()));
        }
    }
    out.sort_unstable();
    out.dedup();
}

/// Computes the deterministic catalog diff between `before` and `after`.
///
/// Compares all known `Cpn`s across both cached packages (`by_cpn`) and
/// uncached overlay ebuilds (`uncached_by_cpn`), classifying each `Cpn` as:
/// - `added_cpns`: present only in `after`
/// - `removed_cpns`: present only in `before`
/// - `updated_cpns`: present in both with a differing `(cpv, repo)` set
///
/// All output vectors are sorted ascending by `Cpn`.
pub fn diff_repo_indexes(before: &RepoIndex, after: &RepoIndex) -> RepoTreeDiff {
    let mut added_cpns = Vec::new();
    let mut removed_cpns = Vec::new();
    let mut updated_cpns = Vec::new();

    let mut before_set: Vec<(&str, &str)> = Vec::new();
    let mut after_set: Vec<(&str, &str)> = Vec::new();

    let mut inspect_before = |cpn: &Cpn| {
        if !has_cpn(after, cpn) {
            removed_cpns.push(cpn.clone());
        } else {
            fill_version_set(before, cpn, &mut before_set);
            fill_version_set(after, cpn, &mut after_set);
            if before_set != after_set {
                updated_cpns.push(cpn.clone());
            }
        }
    };

    for (cpn, idxs) in &before.by_cpn {
        if !idxs.is_empty() {
            inspect_before(cpn);
        }
    }
    for (cpn, items) in &before.uncached_by_cpn {
        if !items.is_empty() && !has_cached_cpn(before, cpn) {
            inspect_before(cpn);
        }
    }

    for (cpn, idxs) in &after.by_cpn {
        if !idxs.is_empty() && !has_cpn(before, cpn) {
            added_cpns.push(cpn.clone());
        }
    }
    for (cpn, items) in &after.uncached_by_cpn {
        if !items.is_empty() && !has_cached_cpn(after, cpn) && !has_cpn(before, cpn) {
            added_cpns.push(cpn.clone());
        }
    }

    added_cpns.sort();
    removed_cpns.sort();
    updated_cpns.sort();

    RepoTreeDiff {
        added_cpns,
        removed_cpns,
        updated_cpns,
    }
}

/// Fast read-only load of summary repository metadata from existing valid
/// repository snapshot file(s) ONLY, without ever scanning `metadata/md5-cache`
/// or writing any disk files.
///
/// Returns `None` when:
/// - snapshotting is disabled (`MORTIS_NO_REPO_CACHE=1`) or `config.config_root`
///   is empty;
/// - no configured repository has a valid fresh repository snapshot;
/// - any `metadata/md5-cache` repository's snapshot is missing, unreadable,
///   corrupt, or stale (fingerprint mismatch).
///
/// Overlays without `metadata/md5-cache` are scanned read-only alongside
/// cached `md5-cache` repositories so the returned baseline matches
/// [`super::load_repos_summary`] across the full configured repository set
/// (including [`RepoIndex::uncached_by_cpn`]) and never produces false catalog
/// diffs.
pub fn load_repos_cached_summary(config: &PortageConfig) -> Option<RepoIndex> {
    if snapshot::repo_cache_disabled()
        || config.config_root.as_os_str().is_empty()
        || config.repos.is_empty()
    {
        return None;
    }

    let allowed_categories = load_configured_categories(config).ok()?;
    let mut cached_repos: Vec<Option<snapshot::SnapshotPayload>> =
        (0..config.repos.len()).map(|_| None).collect();
    let mut overlay_work = Vec::new();
    let mut warnings = Vec::new();
    let mut loaded_snapshot = false;
    let mut fast_repo_orders = Vec::new();
    let mut fast_tree_repos = Vec::new();
    let mut repo_freshness_meta: HashMap<String, RepoFreshnessMeta> = HashMap::new();
    let mut needs_cat_filter = false;

    for (repo_order, repo) in config.repos.iter().enumerate() {
        match inspect_repo_fast_path(config, repo, allowed_categories.as_ref(), true).ok()? {
            RepoFastDecision::Fast { fp, meta, .. } => {
                fast_repo_orders.push(repo_order);
                if meta.is_fast_tree {
                    fast_tree_repos.push(repo.name.clone());
                }
                repo_freshness_meta.insert(repo.name.clone(), meta);
                let fp = fp?;
                if let Some(allowed) = allowed_categories.as_ref()
                    && !fp
                        .md5_cache_categories
                        .iter()
                        .all(|(cat, _)| allowed.contains(cat))
                {
                    needs_cat_filter = true;
                }
                let payload =
                    snapshot::read_snapshot_summary(&config.config_root, &fp, &repo.location)?;
                cached_repos[repo_order] = Some(payload);
                loaded_snapshot = true;
            }
            RepoFastDecision::Missing => {
                warnings.push(format!(
                    "repository '{}' location '{}' not found",
                    repo.name,
                    repo.location.display()
                ));
            }
            RepoFastDecision::OverlayTree { repo_cats } => {
                repo_freshness_meta.insert(
                    repo.name.clone(),
                    RepoFreshnessMeta {
                        has_cat_dirs: !repo_cats.is_empty(),
                        has_any_ebuild: true,
                        is_fast_tree: false,
                        ts_mtime_ns: None,
                    },
                );
                let dep_cache_roots = resolve_dep_cache_roots(config, repo);
                let pregen_md5_cache = pregen_md5_cache_dir(repo);
                let eclass_dirs = resolve_eclass_dirs(repo, &config.repos);
                for (category, cat_dir) in repo_cats {
                    if allowed_categories
                        .as_ref()
                        .is_some_and(|allowed| !allowed.contains(&category))
                    {
                        continue;
                    }
                    overlay_work.push(CategoryWork {
                        repo_order,
                        repo_name: repo.name.clone(),
                        category,
                        mode: ScanMode::OverlayTree {
                            repo_location: repo.location.clone(),
                            cat_dir,
                            dep_cache_roots: dep_cache_roots.clone(),
                            pregen_md5_cache: pregen_md5_cache.clone(),
                            eclass_dirs: eclass_dirs.clone(),
                        },
                    });
                }
            }
        }
    }

    if !loaded_snapshot {
        return None;
    }

    let collected = run_parallel_scan(&overlay_work);
    let est_pkgs: usize = cached_repos
        .iter()
        .flatten()
        .map(|p| p.packages.len())
        .sum::<usize>()
        + collected.iter().map(|c| c.packages.len()).sum::<usize>();
    let mut packages = Vec::with_capacity(est_pkgs);
    let mut uncached_by_cpn: HashMap<Cpn, Vec<UncachedEbuild>> = HashMap::new();
    let mut chunks_iter = collected.into_iter().peekable();

    for (repo_order, _) in config.repos.iter().enumerate() {
        if let Some(mut payload) = cached_repos[repo_order].take() {
            packages.append(&mut payload.packages);
            warnings.extend(payload.warnings);
            continue;
        }
        while let Some(mut chunk) = chunks_iter.next_if(|c| c.repo_order == repo_order) {
            packages.append(&mut chunk.packages);
            for item in chunk.uncached {
                uncached_by_cpn
                    .entry(item.cpv.cpn())
                    .or_default()
                    .push(item);
            }
            warnings.extend(chunk.warnings);
        }
    }

    if needs_cat_filter {
        filter_packages_by_categories(&mut packages, allowed_categories.as_ref());
    }
    let mut index = RepoIndex::from_packages(packages);
    index.uncached_by_cpn = uncached_by_cpn;
    index.warnings = warnings;
    index.fast_tree_repos = fast_tree_repos;
    index.repo_freshness_meta = repo_freshness_meta;
    index.allowed_categories = Some(allowed_categories.clone());
    if !fast_repo_orders.is_empty() {
        overlay_dep_cache_for_repos(
            config,
            &fast_repo_orders,
            DepOverlayFilter::All,
            allowed_categories.as_ref(),
            &mut index,
            None,
        );
    }
    Some(index)
}

/// Loads full [`RepoPkg`] metadata ONLY for the requested `cpns` across all
/// configured repositories without scanning unrelated packages.
///
/// On a snapshot hit, reads ONLY the header, metadata, TOCs, and the
/// specific hot + cold chunk(s) containing `cpns`. On a snapshot miss, when
/// caching is disabled, or for overlays without `metadata/md5-cache`, performs
/// a targeted read-only scan of ONLY the categories matching `cpns`.
pub fn load_repos_for_cpns(
    config: &PortageConfig,
    cpns: &HashSet<Cpn>,
) -> Result<RepoIndex, StoreError> {
    if cpns.is_empty() || config.repos.is_empty() {
        return Ok(RepoIndex::default());
    }

    let allowed_categories = load_configured_categories(config)?;
    let filtered_cpns_owned: Option<HashSet<Cpn>> = allowed_categories.as_ref().map(|allowed| {
        cpns.iter()
            .filter(|c| allowed.contains(&c.category))
            .cloned()
            .collect()
    });
    let cpns = filtered_cpns_owned.as_ref().unwrap_or(cpns);
    if cpns.is_empty() {
        return Ok(RepoIndex::default());
    }

    let mut cpns_by_cat: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for cpn in cpns {
        cpns_by_cat
            .entry(cpn.category.as_str())
            .or_default()
            .push(cpn.package.as_str());
    }
    for pns in cpns_by_cat.values_mut() {
        pns.sort_unstable();
        pns.dedup();
    }

    let cache_enabled =
        !snapshot::repo_cache_disabled() && !config.config_root.as_os_str().is_empty();
    let mut cached_repos: Vec<Option<snapshot::SnapshotPayload>> =
        (0..config.repos.len()).map(|_| None).collect();
    let mut fallback_md5: Vec<Option<PathBuf>> = vec![None; config.repos.len()];
    let mut overlay_work = Vec::new();
    let mut warnings = Vec::new();
    let mut fast_repo_orders = Vec::new();
    let mut fast_tree_repos = Vec::new();
    let mut repo_freshness_meta: HashMap<String, RepoFreshnessMeta> = HashMap::new();

    for (repo_order, repo) in config.repos.iter().enumerate() {
        match inspect_repo_fast_path(config, repo, allowed_categories.as_ref(), cache_enabled)? {
            RepoFastDecision::Fast {
                md5_cache,
                fp,
                meta,
            } => {
                fast_repo_orders.push(repo_order);
                if meta.is_fast_tree {
                    fast_tree_repos.push(repo.name.clone());
                }
                repo_freshness_meta.insert(repo.name.clone(), meta);
                if let Some(fp) = fp
                    && let Some(payload) = snapshot::read_snapshot_for_cpns(
                        &config.config_root,
                        &fp,
                        &repo.location,
                        cpns,
                    )
                {
                    cached_repos[repo_order] = Some(payload);
                    continue;
                }
                fallback_md5[repo_order] = Some(md5_cache);
            }
            RepoFastDecision::Missing => {
                warnings.push(format!(
                    "repository '{}' location '{}' not found",
                    repo.name,
                    repo.location.display()
                ));
            }
            RepoFastDecision::OverlayTree { repo_cats } => {
                repo_freshness_meta.insert(
                    repo.name.clone(),
                    RepoFreshnessMeta {
                        has_cat_dirs: !repo_cats.is_empty(),
                        has_any_ebuild: true,
                        is_fast_tree: false,
                        ts_mtime_ns: None,
                    },
                );
                let dep_cache_roots = resolve_dep_cache_roots(config, repo);
                let pregen_md5_cache = pregen_md5_cache_dir(repo);
                let eclass_dirs = resolve_eclass_dirs(repo, &config.repos);
                for &category in cpns_by_cat.keys() {
                    let cat_dir = repo.location.join(category);
                    if cat_dir.is_dir() {
                        overlay_work.push(CategoryWork {
                            repo_order,
                            repo_name: repo.name.clone(),
                            category: category.to_owned(),
                            mode: ScanMode::OverlayTree {
                                repo_location: repo.location.clone(),
                                cat_dir,
                                dep_cache_roots: dep_cache_roots.clone(),
                                pregen_md5_cache: pregen_md5_cache.clone(),
                                eclass_dirs: eclass_dirs.clone(),
                            },
                        });
                    }
                }
            }
        }
    }

    let collected = run_parallel_scan(&overlay_work);
    let mut packages = Vec::new();
    let mut uncached_by_cpn: HashMap<Cpn, Vec<UncachedEbuild>> = HashMap::new();
    let mut chunks_iter = collected.into_iter().peekable();

    for (repo_order, repo) in config.repos.iter().enumerate() {
        if let Some(mut payload) = cached_repos[repo_order].take() {
            packages.append(&mut payload.packages);
            warnings.extend(payload.warnings);
            continue;
        }
        if let Some(md5_cache) = fallback_md5[repo_order].take() {
            let (mut repo_pkgs, repo_warns) =
                scan_md5_cache_for_cpns(&md5_cache, &repo.name, &cpns_by_cat, cpns)?;
            packages.append(&mut repo_pkgs);
            warnings.extend(repo_warns);
            continue;
        }
        while let Some(chunk) = chunks_iter.next_if(|c| c.repo_order == repo_order) {
            for pkg in chunk.packages {
                if cpns.contains(&pkg.cpn) {
                    packages.push(pkg);
                }
            }
            for item in chunk.uncached {
                let cpn = item.cpv.cpn();
                if cpns.contains(&cpn) {
                    uncached_by_cpn.entry(cpn).or_default().push(item);
                }
            }
            warnings.extend(chunk.warnings);
        }
    }

    let mut index = RepoIndex::from_packages(packages);
    index.uncached_by_cpn = uncached_by_cpn;
    index.warnings = warnings;
    index.fast_tree_repos = fast_tree_repos;
    index.repo_freshness_meta = repo_freshness_meta;
    index.allowed_categories = Some(allowed_categories.clone());
    if !fast_repo_orders.is_empty() {
        overlay_dep_cache_for_repos(
            config,
            &fast_repo_orders,
            DepOverlayFilter::Cpns(cpns),
            allowed_categories.as_ref(),
            &mut index,
            None,
        );
    }
    Ok(index)
}

fn scan_md5_cache_for_cpns(
    md5_cache: &Path,
    repo_name: &str,
    cpns_by_cat: &BTreeMap<&str, Vec<&str>>,
    cpns: &HashSet<Cpn>,
) -> Result<(Vec<RepoPkg>, Vec<String>), StoreError> {
    let mut packages = Vec::new();
    let mut warnings = Vec::new();

    for (&category, pns) in cpns_by_cat {
        let cat_dir = md5_cache.join(category);
        let rd = match fs::read_dir(&cat_dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(source) => {
                return Err(StoreError::Io {
                    path: cat_dir,
                    source,
                });
            }
        };

        let mut cat_pkgs = Vec::new();
        for entry in rd.flatten() {
            let name = entry.file_name();
            let Some(pf) = name.to_str() else {
                continue;
            };
            if pf.starts_with('.') {
                continue;
            }
            if !pns
                .iter()
                .any(|pn| pf.as_bytes().get(pn.len()) == Some(&b'-') && pf.starts_with(pn))
            {
                continue;
            }
            let path = entry.path();
            let is_file = entry
                .file_type()
                .is_ok_and(|t| t.is_file() || (t.is_symlink() && path.is_file()));
            if !is_file {
                continue;
            }
            let Ok(cpv) = format!("{category}/{pf}").parse::<Cpv>() else {
                continue;
            };
            if !cpns.contains(&cpv.cpn()) {
                continue;
            }
            let Ok(bytes) = fs::read(&path) else {
                warnings.push(format!("failed to read cache file {}", path.display()));
                continue;
            };
            let text = String::from_utf8_lossy(&bytes);
            match parse_md5_cache_entry(&cpv, repo_name, &text) {
                Ok(pkg) => cat_pkgs.push(pkg),
                Err(reason) => warnings.push(format!("skipping {}: {reason}", path.display())),
            }
        }
        cat_pkgs.sort_by(|a, b| {
            a.cpn
                .cmp(&b.cpn)
                .then_with(|| a.cpv.cmp(&b.cpv))
                .then_with(|| a.cpv.version.as_str().cmp(b.cpv.version.as_str()))
        });
        packages.append(&mut cat_pkgs);
    }

    Ok((packages, warnings))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_pkg(cpv: &str, repo: &str) -> RepoPkg {
        let cpv: Cpv = cpv.parse().unwrap();
        parse_md5_cache_entry(&cpv, repo, "EAPI=8\nSLOT=0\nKEYWORDS=amd64\n").unwrap()
    }

    fn make_uncached(cpv: &str, repo: &str) -> UncachedEbuild {
        let cpv: Cpv = cpv.parse().unwrap();
        let loc = PathBuf::from(format!("/repos/{repo}"));
        let ebuild_path = loc
            .join(&cpv.category)
            .join(&cpv.package)
            .join(format!("{}.ebuild", cpv.pf()));
        UncachedEbuild {
            repo: repo.to_owned(),
            repo_location: loc,
            cpv,
            ebuild_path,
        }
    }

    fn cpn(s: &str) -> Cpn {
        s.parse().unwrap()
    }

    fn build_index(pkgs: &[(&str, &str)], uncached: &[(&str, &str)]) -> RepoIndex {
        let mut idx = RepoIndex::from_packages(
            pkgs.iter()
                .map(|&(cpv, repo)| make_pkg(cpv, repo))
                .collect(),
        );
        for &(cpv, repo) in uncached {
            let item = make_uncached(cpv, repo);
            idx.uncached_by_cpn
                .entry(item.cpv.cpn())
                .or_default()
                .push(item);
        }
        idx
    }

    #[test]
    fn identical_indexes_including_reordered_and_hydrated_entries_yield_empty_diff() {
        let before = build_index(
            &[
                ("dev-libs/alpha-1.0", "gentoo"),
                ("dev-libs/alpha-2.0", "gentoo"),
                ("app-misc/same-1.0", "gentoo"),
            ],
            &[("app-misc/overlay-1.0", "local")],
        );
        let after = build_index(
            &[
                ("app-misc/overlay-1.0", "local"),
                ("app-misc/same-1.0", "gentoo"),
                ("dev-libs/alpha-2.0", "gentoo"),
                ("dev-libs/alpha-1.0", "gentoo"),
            ],
            &[],
        );

        let diff = diff_repo_indexes(&before, &after);
        assert!(diff.is_empty());
        assert_eq!(diff, RepoTreeDiff::default());
    }

    #[test]
    fn classifies_added_removed_and_updated_across_cached_and_uncached() {
        let before = build_index(
            &[
                ("dev-libs/kept-1.0", "gentoo"),
                ("dev-libs/bumped-1.0", "gentoo"),
                ("dev-libs/trimmed-1.0", "gentoo"),
                ("dev-libs/trimmed-2.0", "gentoo"),
                ("dev-libs/moved-1.0", "overlay-a"),
                ("app-misc/deleted-1.0", "gentoo"),
            ],
            &[
                ("sys-apps/ov-deleted-1.0", "local"),
                ("sys-apps/ov-updated-1.0", "local"),
                ("dev-libs/kept-1.0", "gentoo"),
            ],
        );
        let after = build_index(
            &[
                ("dev-libs/kept-1.0", "gentoo"),
                ("dev-libs/bumped-1.0", "gentoo"),
                ("dev-libs/bumped-1.1", "gentoo"),
                ("dev-libs/trimmed-2.0", "gentoo"),
                ("dev-libs/moved-1.0", "overlay-b"),
                ("app-misc/new-cached-1.0", "gentoo"),
            ],
            &[
                ("sys-apps/ov-added-1.0", "local"),
                ("sys-apps/ov-updated-1.0", "local"),
                ("sys-apps/ov-updated-2.0", "local"),
            ],
        );

        let diff = diff_repo_indexes(&before, &after);
        assert!(!diff.is_empty());
        assert_eq!(
            diff.added_cpns,
            vec![cpn("app-misc/new-cached"), cpn("sys-apps/ov-added")]
        );
        assert_eq!(
            diff.removed_cpns,
            vec![cpn("app-misc/deleted"), cpn("sys-apps/ov-deleted")]
        );
        assert_eq!(
            diff.updated_cpns,
            vec![
                cpn("dev-libs/bumped"),
                cpn("dev-libs/moved"),
                cpn("dev-libs/trimmed"),
                cpn("sys-apps/ov-updated"),
            ]
        );
    }

    #[test]
    fn ignores_empty_map_entries_and_detects_raw_revision_changes() {
        let mut before = build_index(&[("app-misc/rev-1.0", "gentoo")], &[]);
        before.by_cpn.insert(cpn("app-misc/phantom"), Vec::new());
        before
            .uncached_by_cpn
            .insert(cpn("app-misc/phantom-ov"), Vec::new());

        let mut after = build_index(&[("app-misc/rev-1.0-r0", "gentoo")], &[]);
        after
            .uncached_by_cpn
            .insert(cpn("app-misc/phantom-after"), Vec::new());

        let diff = diff_repo_indexes(&before, &after);
        assert!(diff.added_cpns.is_empty());
        assert!(diff.removed_cpns.is_empty());
        assert_eq!(diff.updated_cpns, vec![cpn("app-misc/rev")]);
    }
}
