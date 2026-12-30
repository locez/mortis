//! Fresh `/var/cache/edb/dep` overlaying for fast `md5-cache` repositories,
//! lazy per-CPN `_md5_` freshness validation matching Portage `_pull_valid_cache`,
//! and targeted VDB live-repository lookups with optional batched hydration.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::RwLock;

use mortis_pms::{Cpn, Cpv};

use crate::config::{PortageConfig, RepoConfig};
use crate::digest::md5_digest;
use crate::read_file_capped;

use super::categories::load_configured_categories;
use super::hydrate::EbuildHydrator;
use super::scan::{
    EclassMeta, MAX_CACHE_FILE_BYTES, RepoFastDecision, compute_eclass_meta,
    extract_md5_and_eclasses_bytes, inspect_repo_fast_path, is_cache_fresh, is_entry_file,
    list_subdirs, lookup_eclass_meta, meta_mtime_ns, parse_md5_cache_entry, pregen_md5_cache_dir,
    resolve_dep_cache_roots, resolve_eclass_dirs, validate_eclasses_raw,
};
use super::{RepoIndex, RepoPkg, UncachedEbuild, matches_query};

/// Minimum number of on-disk `.ebuild` files to hash before spawning worker
/// threads during [`validate_stale_ebuilds_for_cpns`].
const PARALLEL_HASH_THRESHOLD: usize = 16;

/// Summary of lazy `_md5_`/`_eclasses_` freshness validation, ghost deletion,
/// and newly added `.ebuild` discovery across a batch of `Cpn`s.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct StaleValidationSummary {
    /// Entries refreshed in place (or newly discovered and loaded) from a
    /// fresh `/var/cache/edb/dep` file (zero subprocesses).
    pub refreshed_from_dep_cache: usize,
    /// Stale or newly added entries enqueued into [`RepoIndex::uncached_by_cpn`]
    /// (or sent to [`EbuildHydrator`] by [`RepoIndex::refresh_stale_ebuilds_for_cpns`]).
    pub enqueued_for_hydration: usize,
    /// Entries successfully hydrated and replaced/inserted in place by
    /// [`RepoIndex::refresh_stale_ebuilds_for_cpns`].
    pub hydrated: usize,
    /// Ghost `md5-cache` entries whose on-disk `.ebuild` file was deleted and
    /// removed from [`RepoIndex`].
    pub removed_ghosts: usize,
}

impl StaleValidationSummary {
    /// Returns `true` when at least one cached entry in the index was updated,
    /// added, or removed in place.
    pub const fn any_updated(self) -> bool {
        self.refreshed_from_dep_cache > 0 || self.hydrated > 0 || self.removed_ghosts > 0
    }

    /// Returns `true` when at least one stale, deleted, or newly added entry
    /// was detected.
    pub const fn any_stale(self) -> bool {
        self.refreshed_from_dep_cache > 0
            || self.enqueued_for_hydration > 0
            || self.hydrated > 0
            || self.removed_ghosts > 0
    }
}

/// Optional filter limiting which `/var/cache/edb/dep` entries are parsed
/// during fast-path repository overlaying.
#[derive(Clone, Copy)]
pub(super) enum DepOverlayFilter<'a> {
    All,
    Query {
        exact_cpn: Option<&'a Cpn>,
        bare_name: Option<&'a str>,
    },
    Cpns(&'a HashSet<Cpn>),
}

/// Overlays fresh `/var/cache/edb/dep/<repo>` entries onto `index` for every
/// fast-path repository in `fast_repo_orders` (regardless of
/// `metadata/timestamp.chk` mtime), replacing matching `(cpv, repo)` entries in
/// place while leaving on-disk `repo-index-*.bin` snapshots pure `md5-cache`.
pub(super) fn overlay_dep_cache_for_repos(
    config: &PortageConfig,
    fast_repo_orders: &[usize],
    filter: DepOverlayFilter<'_>,
    allowed_categories: Option<&BTreeSet<String>>,
    index: &mut RepoIndex,
    mut extra_cpns: Option<&mut Vec<Cpn>>,
) {
    for &repo_order in fast_repo_orders {
        let Some(repo) = config.repos.get(repo_order) else {
            continue;
        };
        let overlaid = collect_fresh_dep_cache_overrides(
            config,
            repo,
            filter,
            allowed_categories,
            &mut index.warnings,
            extra_cpns.as_deref_mut(),
        );
        if !overlaid.is_empty() {
            index.insert_packages(overlaid);
        }
    }
}

fn collect_fresh_dep_cache_overrides(
    config: &PortageConfig,
    repo: &RepoConfig,
    filter: DepOverlayFilter<'_>,
    allowed_categories: Option<&BTreeSet<String>>,
    warnings: &mut Vec<String>,
    mut extra_cpns: Option<&mut Vec<Cpn>>,
) -> Vec<RepoPkg> {
    if !repo.location.is_dir() {
        return Vec::new();
    }
    let dep_roots = resolve_dep_cache_roots(config, repo);
    if dep_roots.is_empty() {
        return Vec::new();
    }

    let filter_cats: Option<BTreeSet<&str>> = match filter {
        DepOverlayFilter::Cpns(cpns) => Some(cpns.iter().map(|c| c.category.as_str()).collect()),
        DepOverlayFilter::All | DepOverlayFilter::Query { .. } => None,
    };

    let mut eclass_dirs: Option<Vec<PathBuf>> = None;
    let mut eclass_cache: HashMap<String, Option<EclassMeta>> = HashMap::new();
    let mut overlaid_cpvs: HashSet<Cpv> = HashSet::new();
    let mut out = Vec::new();

    for dep_root in &dep_roots {
        let mut cat_dirs: Vec<(String, PathBuf)> = match &filter_cats {
            Some(wanted) => wanted
                .iter()
                .filter_map(|&cat| {
                    let dir = dep_root.join(cat);
                    dir.is_dir().then(|| (cat.to_owned(), dir))
                })
                .collect(),
            None => match list_subdirs(dep_root, false) {
                Ok(dirs) => dirs,
                Err(_) => continue,
            },
        };
        if let Some(allowed) = allowed_categories {
            cat_dirs.retain(|(cat, _)| allowed.contains(cat));
        }

        for (category, cat_dep_dir) in cat_dirs {
            let Ok(entries) = fs::read_dir(&cat_dep_dir) else {
                continue;
            };
            let mut files: Vec<(String, PathBuf)> = entries
                .flatten()
                .filter_map(|e| {
                    let name = e.file_name().to_string_lossy().into_owned();
                    (!name.starts_with('.') && is_entry_file(&e)).then(|| (name, e.path()))
                })
                .collect();
            files.sort_by(|a, b| a.0.cmp(&b.0));

            for (pf, cache_path) in files {
                let Ok(cpv) = format!("{category}/{pf}").parse::<Cpv>() else {
                    continue;
                };
                if overlaid_cpvs.contains(&cpv) {
                    continue;
                }
                let cpn = cpv.cpn();
                let ebuild_path = repo
                    .location
                    .join(&cpv.category)
                    .join(&cpv.package)
                    .join(format!("{pf}.ebuild"));

                match filter {
                    DepOverlayFilter::All => {}
                    DepOverlayFilter::Cpns(wanted) => {
                        if !wanted.contains(&cpn) {
                            continue;
                        }
                    }
                    DepOverlayFilter::Query {
                        exact_cpn,
                        bare_name,
                    } => {
                        if !matches_query(&cpn, exact_cpn, bare_name) {
                            if let Some(all_cpns) = extra_cpns.as_deref_mut()
                                && ebuild_path.is_file()
                            {
                                all_cpns.push(cpn);
                            }
                            continue;
                        }
                    }
                }

                if !ebuild_path.is_file() {
                    continue;
                }
                let Ok(bytes) = read_file_capped(&cache_path, MAX_CACHE_FILE_BYTES, "dep-cache")
                else {
                    continue;
                };
                let text = String::from_utf8_lossy(&bytes);
                let ec_dirs =
                    eclass_dirs.get_or_insert_with(|| resolve_eclass_dirs(repo, &config.repos));
                if !is_cache_fresh(&cache_path, &text, &ebuild_path, ec_dirs, |name| {
                    lookup_eclass_meta(&mut eclass_cache, name.to_owned(), name, ec_dirs)
                }) {
                    continue;
                }
                match parse_md5_cache_entry(&cpv, &repo.name, &text) {
                    Ok(pkg) => {
                        overlaid_cpvs.insert(cpv);
                        if let Some(all_cpns) = extra_cpns.as_deref_mut() {
                            all_cpns.push(pkg.cpn.clone());
                        }
                        out.push(pkg);
                    }
                    Err(reason) => {
                        warnings.push(format!("skipping {}: {reason}", cache_path.display()));
                    }
                }
            }
        }
    }

    out
}

struct RepoCheckInfo {
    name: String,
    location: PathBuf,
    md5_cache: Option<PathBuf>,
    dep_roots: Vec<PathBuf>,
    eclass_dirs: Vec<PathBuf>,
    has_cat_dirs: bool,
    has_any_ebuild: bool,
    is_fast_tree: bool,
    ts_mtime_ns: Option<i128>,
}

impl RepoCheckInfo {
    fn treats_missing_as_ghost(&self, expected_md5: Option<[u8; 16]>) -> bool {
        self.has_any_ebuild || (self.has_cat_dirs && expected_md5.is_some())
    }
}

struct CheckWork {
    pkg_idx: usize,
    repo_idx: usize,
    expected_md5: Option<[u8; 16]>,
    category: String,
    pf: String,
    ebuild_path: PathBuf,
}

enum CheckOutcome {
    Stale(usize, usize, PathBuf),
    Ghost(usize),
}

type LocalEclassCache = Vec<HashMap<String, Option<EclassMeta>>>;
type SharedEclassCache = RwLock<HashMap<(usize, String), Option<EclassMeta>>>;

fn read_file_into_buf(path: &Path, max_bytes: u64, buf: &mut Vec<u8>) -> Result<(), ErrorKind> {
    use std::io::Read;
    let file = fs::File::open(path).map_err(|e| e.kind())?;
    let meta = file.metadata().map_err(|e| e.kind())?;
    if !meta.is_file() || meta.len() > max_bytes {
        return Err(ErrorKind::InvalidData);
    }
    buf.clear();
    let mut limited = file.take(max_bytes.saturating_add(1));
    limited.read_to_end(buf).map_err(|e| e.kind())?;
    if buf.len() as u64 > max_bytes {
        buf.clear();
        return Err(ErrorKind::InvalidData);
    }
    Ok(())
}

fn lookup_eclass_two_level(
    local: &mut LocalEclassCache,
    shared: Option<&SharedEclassCache>,
    repo_idx: usize,
    name: &str,
    eclass_dirs: &[PathBuf],
) -> Option<EclassMeta> {
    if let Some(&hit) = local[repo_idx].get(name) {
        return hit;
    }
    if let Some(shared) = shared {
        let key = (repo_idx, name.to_owned());
        if let Ok(guard) = shared.read()
            && let Some(&hit) = guard.get(&key)
        {
            local[repo_idx].insert(key.1, hit);
            return hit;
        }
        let computed = compute_eclass_meta(name, eclass_dirs);
        if let Ok(mut guard) = shared.write() {
            guard.insert(key.clone(), computed);
        }
        local[repo_idx].insert(key.1, computed);
        return computed;
    }
    let computed = compute_eclass_meta(name, eclass_dirs);
    local[repo_idx].insert(name.to_owned(), computed);
    computed
}

fn eclasses_fresh_for_cached(
    item: &CheckWork,
    info: &RepoCheckInfo,
    mc_buf: &mut Vec<u8>,
    local_cache: &mut LocalEclassCache,
    shared_cache: Option<&SharedEclassCache>,
) -> bool {
    let mut validate_bytes = |bytes: &[u8]| -> Option<bool> {
        let (file_md5, raw_eclasses) = extract_md5_and_eclasses_bytes(bytes);
        if let Some(expected) = item.expected_md5
            && file_md5 != Some(expected)
        {
            return None;
        }
        let Some(raw) = raw_eclasses else {
            return Some(true);
        };
        Some(validate_eclasses_raw(raw, &info.eclass_dirs, |name| {
            lookup_eclass_two_level(
                local_cache,
                shared_cache,
                item.repo_idx,
                name,
                &info.eclass_dirs,
            )
        }))
    };

    if let Some(ref md5_cache) = info.md5_cache {
        let mc_path = md5_cache.join(&item.category).join(&item.pf);
        if read_file_into_buf(&mc_path, MAX_CACHE_FILE_BYTES, mc_buf).is_ok()
            && let Some(fresh) = validate_bytes(mc_buf)
        {
            return fresh;
        }
    }
    for dep_root in &info.dep_roots {
        let dep_path = dep_root.join(&item.category).join(&item.pf);
        if read_file_into_buf(&dep_path, MAX_CACHE_FILE_BYTES, mc_buf).is_ok()
            && let Some(fresh) = validate_bytes(mc_buf)
        {
            return fresh;
        }
    }
    true
}

fn check_work_batch(work: &[CheckWork], repo_infos: &[RepoCheckInfo]) -> Vec<CheckOutcome> {
    let n_repos = repo_infos.len();
    let check_one = |item: &CheckWork,
                     eb_buf: &mut Vec<u8>,
                     mc_buf: &mut Vec<u8>,
                     local_cache: &mut LocalEclassCache,
                     shared_cache: Option<&SharedEclassCache>| {
        let info = &repo_infos[item.repo_idx];
        match read_file_into_buf(&item.ebuild_path, MAX_CACHE_FILE_BYTES, eb_buf) {
            Ok(()) => {}
            Err(ErrorKind::NotFound) => {
                // Remove ghost entries on real on-disk trees while preserving
                // synthetic `md5-cache`-only / `Manifest`-only test fixtures.
                return info
                    .treats_missing_as_ghost(item.expected_md5)
                    .then_some(CheckOutcome::Ghost(item.pkg_idx));
            }
            Err(_) => return None,
        }
        if let Some(expected_md5) = item.expected_md5
            && md5_digest(eb_buf) != expected_md5
        {
            return Some(CheckOutcome::Stale(
                item.pkg_idx,
                item.repo_idx,
                item.ebuild_path.clone(),
            ));
        }
        if !eclasses_fresh_for_cached(item, info, mc_buf, local_cache, shared_cache) {
            return Some(CheckOutcome::Stale(
                item.pkg_idx,
                item.repo_idx,
                item.ebuild_path.clone(),
            ));
        }
        None
    };

    if work.len() < PARALLEL_HASH_THRESHOLD {
        let mut local_cache: LocalEclassCache = (0..n_repos).map(|_| HashMap::new()).collect();
        let mut eb_buf = Vec::with_capacity(8192);
        let mut mc_buf = Vec::with_capacity(4096);
        return work
            .iter()
            .filter_map(|item| check_one(item, &mut eb_buf, &mut mc_buf, &mut local_cache, None))
            .collect();
    }

    let threads = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1)
        .min(work.len());
    if threads <= 1 {
        let mut local_cache: LocalEclassCache = (0..n_repos).map(|_| HashMap::new()).collect();
        let mut eb_buf = Vec::with_capacity(8192);
        let mut mc_buf = Vec::with_capacity(4096);
        return work
            .iter()
            .filter_map(|item| check_one(item, &mut eb_buf, &mut mc_buf, &mut local_cache, None))
            .collect();
    }

    let shared_cache: SharedEclassCache = RwLock::new(HashMap::new());
    let chunk_size = work.len().div_ceil(threads);
    let mut parts: Vec<Vec<CheckOutcome>> = (0..threads).map(|_| Vec::new()).collect();
    std::thread::scope(|s| {
        let shared = &shared_cache;
        for (slot, slice) in parts.iter_mut().zip(work.chunks(chunk_size)) {
            s.spawn(move || {
                let mut local_cache: LocalEclassCache =
                    (0..n_repos).map(|_| HashMap::new()).collect();
                let mut eb_buf = Vec::with_capacity(8192);
                let mut mc_buf = Vec::with_capacity(4096);
                for item in slice {
                    if let Some(hit) = check_one(
                        item,
                        &mut eb_buf,
                        &mut mc_buf,
                        &mut local_cache,
                        Some(shared),
                    ) {
                        slot.push(hit);
                    }
                }
            });
        }
    });
    let mut outcomes: Vec<CheckOutcome> = parts.into_iter().flatten().collect();
    outcomes.sort_by_key(|o| match o {
        CheckOutcome::Stale(idx, _, _) | CheckOutcome::Ghost(idx) => *idx,
    });
    outcomes
}

fn cpv_matches_pf(cpv: &Cpv, pf: &str) -> bool {
    let Some(ver_part) = pf
        .strip_prefix(cpv.package.as_str())
        .and_then(|rest| rest.strip_prefix('-'))
    else {
        return false;
    };
    ver_part == cpv.version.as_str()
}

fn discover_new_ebuilds_for_cpns(
    index: &RepoIndex,
    cpns: &[Cpn],
    repo_infos: &[RepoCheckInfo],
    allowed_categories: Option<&BTreeSet<String>>,
) -> Vec<(usize, Cpv, PathBuf)> {
    let fast_indices: Vec<usize> = repo_infos
        .iter()
        .enumerate()
        .filter_map(|(i, info)| info.is_fast_tree.then_some(i))
        .collect();
    if fast_indices.is_empty() || cpns.is_empty() {
        return Vec::new();
    }

    let scan_one_cpn = |cpn: &Cpn, out: &mut Vec<(usize, Cpv, PathBuf)>| {
        if allowed_categories.is_some_and(|allowed| !allowed.contains(&cpn.category)) {
            return;
        }
        let existing_idxs = index.by_cpn.get(cpn).map(Vec::as_slice).unwrap_or(&[]);
        for &repo_idx in &fast_indices {
            let info = &repo_infos[repo_idx];
            let pkg_dir = info.location.join(&cpn.category).join(&cpn.package);
            // POSIX directory mtime fast-path: adding/renaming any `.ebuild`
            // inside `pkg_dir` updates `pkg_dir`'s mtime above `timestamp.chk`,
            // so when `pkg_dir` is not newer than `timestamp.chk` and already
            // has indexed packages we can skip `read_dir` completely.
            if let Some(ts_ns) = info.ts_mtime_ns
                && existing_idxs
                    .iter()
                    .any(|&i| index.packages[i].repo == info.name)
                && let Ok(dir_meta) = fs::metadata(&pkg_dir)
                && meta_mtime_ns(&dir_meta) <= ts_ns
            {
                continue;
            }
            let Ok(rd) = fs::read_dir(&pkg_dir) else {
                continue;
            };
            for entry in rd.flatten() {
                let fname = entry.file_name();
                let Some(name) = fname.to_str() else {
                    continue;
                };
                if name.starts_with('.') || !is_entry_file(&entry) {
                    continue;
                }
                let Some(pf) = name.strip_suffix(".ebuild") else {
                    continue;
                };
                // Zero-allocation short-circuit against already-indexed CPVs
                // BEFORE formatting/parsing `Cpv`.
                let known_pkg = existing_idxs.iter().any(|&i| {
                    let p = &index.packages[i];
                    p.repo == info.name && cpv_matches_pf(&p.cpv, pf)
                });
                if known_pkg {
                    continue;
                }
                let Ok(cpv) = format!("{}/{pf}", cpn.category).parse::<Cpv>() else {
                    continue;
                };
                if cpv.package != cpn.package {
                    continue;
                }
                let known_uncached = index
                    .uncached_by_cpn
                    .get(cpn)
                    .is_some_and(|items| items.iter().any(|u| u.repo == info.name && u.cpv == cpv));
                if !known_uncached {
                    out.push((repo_idx, cpv, entry.path()));
                }
            }
        }
    };

    let mut discovered = if cpns.len() < PARALLEL_HASH_THRESHOLD {
        let mut out = Vec::new();
        for cpn in cpns {
            scan_one_cpn(cpn, &mut out);
        }
        out
    } else {
        let threads = std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(1)
            .min(cpns.len());
        let chunk_size = cpns.len().div_ceil(threads);
        let mut parts: Vec<Vec<(usize, Cpv, PathBuf)>> = vec![Vec::new(); threads];
        std::thread::scope(|s| {
            for (slot, slice) in parts.iter_mut().zip(cpns.chunks(chunk_size)) {
                s.spawn(move || {
                    for cpn in slice {
                        scan_one_cpn(cpn, slot);
                    }
                });
            }
        });
        parts.into_iter().flatten().collect()
    };
    discovered.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    discovered
}

pub(super) fn try_fresh_from_roots<'a>(
    roots: impl IntoIterator<Item = &'a Path>,
    cpv: &Cpv,
    repo_name: &str,
    ebuild_path: &Path,
    eclass_dirs: &[PathBuf],
    mut get_eclass: impl FnMut(&str) -> Option<EclassMeta>,
) -> Option<RepoPkg> {
    let pf = cpv.pf();
    for root in roots {
        let cache_path = root.join(&cpv.category).join(&pf);
        let Ok(bytes) = read_file_capped(&cache_path, MAX_CACHE_FILE_BYTES, "dep-cache") else {
            continue;
        };
        let text = String::from_utf8_lossy(&bytes);
        if is_cache_fresh(&cache_path, &text, ebuild_path, eclass_dirs, |name| {
            get_eclass(name)
        }) && let Ok(pkg) = parse_md5_cache_entry(cpv, repo_name, &text)
        {
            return Some(pkg);
        }
    }
    None
}

/// Core lazy `_md5_`/`_eclasses_` validator, deleted-`.ebuild` ghost remover,
/// and per-CPN newly added `.ebuild` discoverer returning
/// `(summary, newly_stale_or_added_uncached)`.
fn validate_stale_inner(
    index: &mut RepoIndex,
    config: &PortageConfig,
    cpns: &[Cpn],
) -> (StaleValidationSummary, Vec<UncachedEbuild>) {
    let mut summary = StaleValidationSummary::default();
    if cpns.is_empty()
        || config.repos.is_empty()
        || (!index.has_md5_entries && index.fast_tree_repos.is_empty())
    {
        return (summary, Vec::new());
    }

    let allowed_categories = match &index.allowed_categories {
        Some(cached) => cached.clone(),
        None => load_configured_categories(config).ok().flatten(),
    };
    let mut repo_infos = Vec::new();
    let mut repo_idx_by_name: HashMap<&str, usize> = HashMap::new();
    for repo in &config.repos {
        if !repo.location.is_dir() {
            continue;
        }
        let (has_cat_dirs, has_any_ebuild, is_fast_tree, ts_mtime_ns) =
            if let Some(&meta) = index.repo_freshness_meta.get(&repo.name) {
                (
                    meta.has_cat_dirs,
                    meta.has_any_ebuild,
                    meta.is_fast_tree,
                    meta.ts_mtime_ns,
                )
            } else {
                match inspect_repo_fast_path(config, repo, allowed_categories.as_ref(), false) {
                    Ok(RepoFastDecision::Fast { meta, .. }) => (
                        meta.has_cat_dirs,
                        meta.has_any_ebuild,
                        meta.is_fast_tree,
                        meta.ts_mtime_ns,
                    ),
                    Ok(RepoFastDecision::OverlayTree { repo_cats }) => {
                        (!repo_cats.is_empty(), true, false, None)
                    }
                    _ => (false, false, false, None),
                }
            };
        let idx = repo_infos.len();
        repo_idx_by_name.insert(repo.name.as_str(), idx);
        repo_infos.push(RepoCheckInfo {
            name: repo.name.clone(),
            location: repo.location.clone(),
            md5_cache: pregen_md5_cache_dir(repo),
            dep_roots: resolve_dep_cache_roots(config, repo),
            eclass_dirs: resolve_eclass_dirs(repo, &config.repos),
            has_cat_dirs,
            has_any_ebuild,
            is_fast_tree,
            ts_mtime_ns,
        });
    }
    if repo_infos.is_empty() {
        return (summary, Vec::new());
    }

    let mut unvalidated_cpns = Vec::new();
    let mut work = Vec::new();
    for cpn in cpns {
        if !index.validated_cpns.insert(cpn.clone()) {
            continue;
        }
        unvalidated_cpns.push(cpn.clone());
        let Some(idxs) = index.by_cpn.get(cpn) else {
            continue;
        };
        for &pkg_idx in idxs {
            let pkg = &index.packages[pkg_idx];
            let Some(&repo_idx) = repo_idx_by_name.get(pkg.repo.as_str()) else {
                continue;
            };
            let info = &repo_infos[repo_idx];
            if pkg.ebuild_md5.is_none() && !info.has_any_ebuild {
                continue;
            }
            let pf = pkg.cpv.pf();
            let ebuild_path = info
                .location
                .join(&pkg.cpv.category)
                .join(&pkg.cpv.package)
                .join(format!("{pf}.ebuild"));
            work.push(CheckWork {
                pkg_idx,
                repo_idx,
                expected_md5: pkg.ebuild_md5,
                category: pkg.cpv.category.clone(),
                pf,
                ebuild_path,
            });
        }
    }
    if unvalidated_cpns.is_empty() {
        return (summary, Vec::new());
    }

    let outcomes = check_work_batch(&work, &repo_infos);
    let discovered = discover_new_ebuilds_for_cpns(
        index,
        &unvalidated_cpns,
        &repo_infos,
        allowed_categories.as_ref(),
    );

    if outcomes.is_empty() && discovered.is_empty() {
        return (summary, Vec::new());
    }

    let mut eclass_cache: HashMap<(usize, String), Option<EclassMeta>> = HashMap::new();
    let mut ghost_indices: HashSet<usize> = HashSet::new();
    let mut need_hydrate = Vec::new();

    // 1. Apply in-place replacements for stale entries while `pkg_idx` is still valid.
    for outcome in outcomes {
        match outcome {
            CheckOutcome::Ghost(pkg_idx) => {
                ghost_indices.insert(pkg_idx);
            }
            CheckOutcome::Stale(pkg_idx, repo_idx, ebuild_path) => {
                let info = &repo_infos[repo_idx];
                let cpv = index.packages[pkg_idx].cpv.clone();
                if let Some(fresh_pkg) = try_fresh_from_roots(
                    info.dep_roots.iter().map(PathBuf::as_path),
                    &cpv,
                    &info.name,
                    &ebuild_path,
                    &info.eclass_dirs,
                    |name| {
                        lookup_eclass_meta(
                            &mut eclass_cache,
                            (repo_idx, name.to_owned()),
                            name,
                            &info.eclass_dirs,
                        )
                    },
                ) {
                    if fresh_pkg.ebuild_md5.is_some() {
                        index.has_md5_entries = true;
                    }
                    index.packages[pkg_idx] = fresh_pkg;
                    summary.refreshed_from_dep_cache += 1;
                    continue;
                }
                need_hydrate.push(UncachedEbuild {
                    repo: info.name.clone(),
                    repo_location: info.location.clone(),
                    cpv,
                    ebuild_path,
                });
            }
        }
    }

    // 2. Remove deleted `.ebuild` ghosts and rebuild `by_cpn` cleanly.
    if !ghost_indices.is_empty() {
        summary.removed_ghosts = ghost_indices.len();
        index.remove_indices(&ghost_indices);
    }

    // 3. Load fresh `/var/cache/edb/dep` entries or enqueue newly discovered `.ebuild`s.
    let mut newly_fresh = Vec::new();
    for (repo_idx, cpv, ebuild_path) in discovered {
        let info = &repo_infos[repo_idx];
        if let Some(fresh_pkg) = try_fresh_from_roots(
            info.dep_roots.iter().map(PathBuf::as_path),
            &cpv,
            &info.name,
            &ebuild_path,
            &info.eclass_dirs,
            |name| {
                lookup_eclass_meta(
                    &mut eclass_cache,
                    (repo_idx, name.to_owned()),
                    name,
                    &info.eclass_dirs,
                )
            },
        ) {
            newly_fresh.push(fresh_pkg);
            summary.refreshed_from_dep_cache += 1;
            continue;
        }
        need_hydrate.push(UncachedEbuild {
            repo: info.name.clone(),
            repo_location: info.location.clone(),
            cpv,
            ebuild_path,
        });
    }
    if !newly_fresh.is_empty() {
        index.insert_packages(newly_fresh);
    }

    summary.enqueued_for_hydration = need_hydrate.len();
    (summary, need_hydrate)
}

/// Validates `_md5_` freshness for `cpns`, replacing stale entries in place
/// from fresh `/var/cache/edb/dep` or enqueuing them into
/// [`RepoIndex::uncached_by_cpn`] for lazy hydration.
pub(super) fn validate_stale_ebuilds_for_cpns(
    index: &mut RepoIndex,
    config: &PortageConfig,
    cpns: &[Cpn],
) -> StaleValidationSummary {
    let (summary, need_hydrate) = validate_stale_inner(index, config, cpns);
    for item in need_hydrate {
        let entry = index.uncached_by_cpn.entry(item.cpv.cpn()).or_default();
        if !entry
            .iter()
            .any(|u| u.repo == item.repo && u.cpv == item.cpv)
        {
            entry.push(item);
        }
    }
    summary
}

/// Validates `_md5_` freshness for `cpns`, immediately hydrating ONLY newly
/// detected stale entries via `hydrator` and replacing them in place without
/// disturbing pre-existing uncached overlay entries in
/// [`RepoIndex::uncached_by_cpn`].
pub(super) fn refresh_stale_ebuilds_for_cpns(
    index: &mut RepoIndex,
    config: &PortageConfig,
    cpns: &[Cpn],
    hydrator: &dyn EbuildHydrator,
) -> StaleValidationSummary {
    let (mut summary, need_hydrate) = validate_stale_inner(index, config, cpns);
    if need_hydrate.is_empty() {
        return summary;
    }
    match hydrator.hydrate(config, &need_hydrate) {
        Ok(out) => {
            index.warnings.extend(out.warnings);
            summary.hydrated = out.packages.len();
            index.insert_packages(out.packages);
        }
        Err(err) => {
            index
                .warnings
                .push(format!("stale ebuild metadata hydration failed: {err}"));
        }
    }
    summary
}

#[cfg(test)]
#[path = "freshness_tests.rs"]
mod tests;
