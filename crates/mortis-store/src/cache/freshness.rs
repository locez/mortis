//! Fresh `/var/cache/edb/dep` overlaying for fast `md5-cache` repositories,
//! lazy per-CPN `_md5_` freshness validation matching Portage `_pull_valid_cache`,
//! and targeted VDB live-repository lookups with optional batched hydration.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use mortis_pms::{Cpn, Cpv};

use crate::config::{PortageConfig, RepoConfig};
use crate::digest::md5_digest;
use crate::{StoreError, read_file_capped};

use super::hydrate::EbuildHydrator;
use super::scan::{
    EclassMeta, MAX_CACHE_FILE_BYTES, is_cache_fresh, is_entry_file, list_subdirs,
    lookup_eclass_meta, parse_md5_cache_entry, pregen_md5_cache_dir, resolve_dep_cache_roots,
    resolve_eclass_dirs, use_fast_md5_cache,
};
use super::{RepoIndex, RepoPkg, UncachedEbuild, matches_query};

/// Minimum number of on-disk `.ebuild` files to hash before spawning worker
/// threads during [`validate_stale_ebuilds_for_cpns`].
const PARALLEL_HASH_THRESHOLD: usize = 16;

/// Summary of lazy `_md5_` freshness validation across a batch of `Cpn`s.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct StaleValidationSummary {
    /// Entries refreshed in place from a fresh `/var/cache/edb/dep` file
    /// (zero subprocesses).
    pub refreshed_from_dep_cache: usize,
    /// Stale entries enqueued into [`RepoIndex::uncached_by_cpn`] (or sent to
    /// [`EbuildHydrator`] by [`RepoIndex::refresh_stale_ebuilds_for_cpns`]).
    pub enqueued_for_hydration: usize,
    /// Entries successfully hydrated and replaced in place by
    /// [`RepoIndex::refresh_stale_ebuilds_for_cpns`].
    pub hydrated: usize,
}

impl StaleValidationSummary {
    /// Returns `true` when at least one cached entry in the index was replaced
    /// in place (from `/var/cache/edb/dep` or hydration).
    pub const fn any_updated(self) -> bool {
        self.refreshed_from_dep_cache > 0 || self.hydrated > 0
    }

    /// Returns `true` when at least one stale entry was detected.
    pub const fn any_stale(self) -> bool {
        self.refreshed_from_dep_cache > 0 || self.enqueued_for_hydration > 0 || self.hydrated > 0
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
    warnings: &mut Vec<String>,
    mut extra_cpns: Option<&mut Vec<Cpn>>,
) -> Vec<RepoPkg> {
    if !repo.location.is_dir() {
        return Vec::new();
    }
    let dep_roots = resolve_dep_cache_roots(&config.eroot(), repo);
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
        let cat_dirs: Vec<(String, PathBuf)> = match &filter_cats {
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

struct CheckWork {
    pkg_idx: usize,
    expected_md5: [u8; 16],
    ebuild_path: PathBuf,
}

fn check_work_batch(work: &[CheckWork]) -> Vec<(usize, PathBuf)> {
    let check_one = |item: &CheckWork| -> Option<(usize, PathBuf)> {
        let bytes = match read_file_capped(&item.ebuild_path, MAX_CACHE_FILE_BYTES, "ebuild") {
            Ok(b) => b,
            Err(StoreError::Io { source, .. }) if source.kind() == ErrorKind::NotFound => {
                // Preserve synthetic md5-cache-only test repositories (no `.ebuild` files on disk).
                return None;
            }
            Err(_) => return None,
        };
        (md5_digest(&bytes) != item.expected_md5).then(|| (item.pkg_idx, item.ebuild_path.clone()))
    };

    if work.len() < PARALLEL_HASH_THRESHOLD {
        return work.iter().filter_map(check_one).collect();
    }

    let threads = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1)
        .min(work.len());
    if threads <= 1 {
        return work.iter().filter_map(check_one).collect();
    }

    let chunk_size = work.len().div_ceil(threads);
    let mut parts: Vec<Vec<(usize, PathBuf)>> = vec![Vec::new(); threads];
    std::thread::scope(|s| {
        for (slot, slice) in parts.iter_mut().zip(work.chunks(chunk_size)) {
            s.spawn(move || {
                for item in slice {
                    if let Some(hit) = check_one(item) {
                        slot.push(hit);
                    }
                }
            });
        }
    });
    let mut stale: Vec<(usize, PathBuf)> = parts.into_iter().flatten().collect();
    stale.sort_by_key(|(pkg_idx, _)| *pkg_idx);
    stale
}

struct RepoFreshnessCtx {
    dep_roots: Vec<PathBuf>,
    eclass_dirs: Vec<PathBuf>,
    eclass_cache: HashMap<String, Option<EclassMeta>>,
}

fn try_fresh_from_roots<'a>(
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

/// Core lazy `_md5_` validator returning `(summary, newly_stale_uncached)`.
fn validate_stale_inner(
    index: &mut RepoIndex,
    config: &PortageConfig,
    cpns: &[Cpn],
) -> (StaleValidationSummary, Vec<UncachedEbuild>) {
    let mut summary = StaleValidationSummary::default();
    if cpns.is_empty() || config.repos.is_empty() || !index.has_md5_entries {
        return (summary, Vec::new());
    }

    let repo_by_name: HashMap<&str, &RepoConfig> = config
        .repos
        .iter()
        .filter(|r| r.location.is_dir())
        .map(|r| (r.name.as_str(), r))
        .collect();
    if repo_by_name.is_empty() {
        return (summary, Vec::new());
    }

    let mut work = Vec::new();
    for cpn in cpns {
        if !index.validated_cpns.insert(cpn.clone()) {
            continue;
        }
        let Some(idxs) = index.by_cpn.get(cpn) else {
            continue;
        };
        for &pkg_idx in idxs {
            let pkg = &index.packages[pkg_idx];
            let Some(expected_md5) = pkg.ebuild_md5 else {
                continue;
            };
            let Some(&repo) = repo_by_name.get(pkg.repo.as_str()) else {
                continue;
            };
            let ebuild_path = repo
                .location
                .join(&pkg.cpv.category)
                .join(&pkg.cpv.package)
                .join(format!("{}.ebuild", pkg.cpv.pf()));
            work.push(CheckWork {
                pkg_idx,
                expected_md5,
                ebuild_path,
            });
        }
    }

    if work.is_empty() {
        return (summary, Vec::new());
    }

    let stale = check_work_batch(&work);
    if stale.is_empty() {
        return (summary, Vec::new());
    }

    let eroot = config.eroot();
    let mut repo_ctx: HashMap<String, RepoFreshnessCtx> = HashMap::new();
    let mut need_hydrate = Vec::new();

    for (pkg_idx, ebuild_path) in stale {
        let repo_name = index.packages[pkg_idx].repo.clone();
        let cpv = index.packages[pkg_idx].cpv.clone();
        let Some(&repo_cfg) = repo_by_name.get(repo_name.as_str()) else {
            continue;
        };
        let ctx = repo_ctx
            .entry(repo_name.clone())
            .or_insert_with(|| RepoFreshnessCtx {
                dep_roots: resolve_dep_cache_roots(&eroot, repo_cfg),
                eclass_dirs: resolve_eclass_dirs(repo_cfg, &config.repos),
                eclass_cache: HashMap::new(),
            });
        if let Some(fresh_pkg) = try_fresh_from_roots(
            ctx.dep_roots.iter().map(PathBuf::as_path),
            &cpv,
            &repo_name,
            &ebuild_path,
            &ctx.eclass_dirs,
            |name| {
                lookup_eclass_meta(
                    &mut ctx.eclass_cache,
                    name.to_owned(),
                    name,
                    &ctx.eclass_dirs,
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
            repo: repo_name,
            repo_location: repo_cfg.location.clone(),
            cpv,
            ebuild_path,
        });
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

enum VdbRepoRoot {
    FastMd5Cache {
        md5_cache: PathBuf,
        dep_roots: Vec<PathBuf>,
        eclass_dirs: Vec<PathBuf>,
    },
    Overlay {
        dep_roots: Vec<PathBuf>,
        pregen_md5_cache: Option<PathBuf>,
        eclass_dirs: Vec<PathBuf>,
    },
}

enum VdbLookupOutcome {
    Fresh(Box<RepoPkg>),
    Stale(UncachedEbuild),
    Missing,
}

fn lookup_vdb_query(
    repo_map: &HashMap<&str, (&RepoConfig, VdbRepoRoot)>,
    cpv: &Cpv,
    repo_name: &str,
    eclass_cache: &mut HashMap<(String, String), Option<EclassMeta>>,
) -> VdbLookupOutcome {
    if repo_name.is_empty() {
        return VdbLookupOutcome::Missing;
    }
    let Some(&(repo, ref root)) = repo_map.get(repo_name) else {
        return VdbLookupOutcome::Missing;
    };
    let pf = cpv.pf();
    let ebuild_path = repo
        .location
        .join(&cpv.category)
        .join(&cpv.package)
        .join(format!("{pf}.ebuild"));

    match root {
        VdbRepoRoot::FastMd5Cache {
            md5_cache,
            dep_roots,
            eclass_dirs,
        } => {
            if !dep_roots.is_empty()
                && ebuild_path.is_file()
                && let Some(pkg) = try_fresh_from_roots(
                    dep_roots.iter().map(PathBuf::as_path),
                    cpv,
                    repo_name,
                    &ebuild_path,
                    eclass_dirs,
                    |name| {
                        lookup_eclass_meta(
                            eclass_cache,
                            (repo_name.to_owned(), name.to_owned()),
                            name,
                            eclass_dirs,
                        )
                    },
                )
            {
                return VdbLookupOutcome::Fresh(Box::new(pkg));
            }

            let cache_path = md5_cache.join(&cpv.category).join(&pf);
            if let Ok(bytes) = read_file_capped(&cache_path, MAX_CACHE_FILE_BYTES, "md5-cache")
                && let Ok(pkg) =
                    parse_md5_cache_entry(cpv, repo_name, &String::from_utf8_lossy(&bytes))
            {
                let Some(expected_md5) = pkg.ebuild_md5 else {
                    return VdbLookupOutcome::Fresh(Box::new(pkg));
                };
                return match read_file_capped(&ebuild_path, MAX_CACHE_FILE_BYTES, "ebuild") {
                    Ok(eb_bytes) if md5_digest(&eb_bytes) == expected_md5 => {
                        VdbLookupOutcome::Fresh(Box::new(pkg))
                    }
                    Ok(_) => VdbLookupOutcome::Stale(UncachedEbuild {
                        repo: repo_name.to_owned(),
                        repo_location: repo.location.clone(),
                        cpv: cpv.clone(),
                        ebuild_path,
                    }),
                    // Synthetic md5-cache-only repo or unreadable file: preserve cached metadata.
                    Err(_) => VdbLookupOutcome::Fresh(Box::new(pkg)),
                };
            }

            if ebuild_path.is_file() {
                VdbLookupOutcome::Stale(UncachedEbuild {
                    repo: repo_name.to_owned(),
                    repo_location: repo.location.clone(),
                    cpv: cpv.clone(),
                    ebuild_path,
                })
            } else {
                VdbLookupOutcome::Missing
            }
        }
        VdbRepoRoot::Overlay {
            dep_roots,
            pregen_md5_cache,
            eclass_dirs,
        } => {
            if !ebuild_path.is_file() {
                return VdbLookupOutcome::Missing;
            }
            if let Some(pkg) = try_fresh_from_roots(
                dep_roots
                    .iter()
                    .map(PathBuf::as_path)
                    .chain(pregen_md5_cache.as_deref()),
                cpv,
                repo_name,
                &ebuild_path,
                eclass_dirs,
                |name| {
                    lookup_eclass_meta(
                        eclass_cache,
                        (repo_name.to_owned(), name.to_owned()),
                        name,
                        eclass_dirs,
                    )
                },
            ) {
                return VdbLookupOutcome::Fresh(Box::new(pkg));
            }
            VdbLookupOutcome::Stale(UncachedEbuild {
                repo: repo_name.to_owned(),
                repo_location: repo.location.clone(),
                cpv: cpv.clone(),
                ebuild_path,
            })
        }
    }
}

/// Loads live repository metadata only for the specific `(cpv, repo_name)`
/// queries (e.g. installed VDB packages for `depclean --dynamic-deps=y`) in
/// parallel without walking full repository trees.
///
/// Validates `_md5_` freshness on fast `md5-cache` repositories (checking
/// `/var/cache/edb/dep` first), and when `hydrator` is `Some`, hydrates any
/// stale or uncached on-disk `.ebuild`s in a single batched call.
pub(super) fn load_repo_pkgs_for_vdb(
    config: &PortageConfig,
    queries: &[(Cpv, String)],
    hydrator: Option<&dyn EbuildHydrator>,
) -> HashMap<usize, RepoPkg> {
    if queries.is_empty() || config.repos.is_empty() {
        return HashMap::new();
    }

    let eroot = config.eroot();
    let repo_map: HashMap<&str, (&RepoConfig, VdbRepoRoot)> = config
        .repos
        .iter()
        .filter_map(|repo| {
            let root = if use_fast_md5_cache(config, repo) {
                VdbRepoRoot::FastMd5Cache {
                    md5_cache: repo.location.join("metadata/md5-cache"),
                    dep_roots: resolve_dep_cache_roots(&eroot, repo),
                    eclass_dirs: resolve_eclass_dirs(repo, &config.repos),
                }
            } else if repo.location.is_dir() {
                let dep_roots = resolve_dep_cache_roots(&eroot, repo);
                let pregen_md5_cache = pregen_md5_cache_dir(repo);
                if dep_roots.is_empty() && pregen_md5_cache.is_none() && hydrator.is_none() {
                    return None;
                }
                VdbRepoRoot::Overlay {
                    dep_roots,
                    pregen_md5_cache,
                    eclass_dirs: resolve_eclass_dirs(repo, &config.repos),
                }
            } else {
                return None;
            };
            Some((repo.name.as_str(), (repo, root)))
        })
        .collect();
    if repo_map.is_empty() {
        return HashMap::new();
    }

    let threads = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1)
        .min(queries.len());
    let chunk_size = queries.len().div_ceil(threads);
    let mut fresh_parts: Vec<Vec<(usize, RepoPkg)>> = vec![Vec::new(); threads];
    let mut stale_parts: Vec<Vec<(usize, UncachedEbuild)>> = vec![Vec::new(); threads];

    std::thread::scope(|s| {
        for (chunk_idx, ((fresh_slot, stale_slot), slice)) in fresh_parts
            .iter_mut()
            .zip(stale_parts.iter_mut())
            .zip(queries.chunks(chunk_size))
            .enumerate()
        {
            let base = chunk_idx * chunk_size;
            let repo_map = &repo_map;
            s.spawn(move || {
                let mut eclass_md5_cache = HashMap::new();
                for (offset, (cpv, repo_name)) in slice.iter().enumerate() {
                    match lookup_vdb_query(repo_map, cpv, repo_name, &mut eclass_md5_cache) {
                        VdbLookupOutcome::Fresh(pkg) => fresh_slot.push((base + offset, *pkg)),
                        VdbLookupOutcome::Stale(item) => stale_slot.push((base + offset, item)),
                        VdbLookupOutcome::Missing => {}
                    }
                }
            });
        }
    });

    let mut hits: HashMap<usize, RepoPkg> = fresh_parts.into_iter().flatten().collect();
    let stale_items: Vec<(usize, UncachedEbuild)> = stale_parts.into_iter().flatten().collect();
    if stale_items.is_empty() {
        return hits;
    }

    if let Some(hydrator) = hydrator {
        let mut seen = HashSet::new();
        let batch: Vec<UncachedEbuild> = stale_items
            .iter()
            .filter(|(_, item)| seen.insert((item.repo.clone(), item.cpv.clone())))
            .map(|(_, item)| item.clone())
            .collect();
        if let Ok(out) = hydrator.hydrate(config, &batch) {
            let hydrated_map: HashMap<(String, Cpv), RepoPkg> = out
                .packages
                .into_iter()
                .map(|p| ((p.repo.clone(), p.cpv.clone()), p))
                .collect();
            for (q_idx, item) in stale_items {
                if let Some(pkg) = hydrated_map.get(&(item.repo, item.cpv)) {
                    hits.insert(q_idx, pkg.clone());
                }
            }
        }
    }

    hits
}
