//! Targeted parallel live-repository metadata lookup for installed VDB
//! packages (`depclean --dynamic-deps=y`) with `_md5_`/`_eclasses_` validation,
//! deleted `.ebuild` ghost filtering, and optional batched hydration.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::ErrorKind;
use std::path::PathBuf;

use mortis_pms::Cpv;

use crate::config::{PortageConfig, RepoConfig};
use crate::digest::md5_digest;
use crate::{StoreError, read_file_capped};

use super::categories::load_configured_categories;
use super::freshness::try_fresh_from_roots;
use super::hydrate::EbuildHydrator;
use super::scan::{
    EclassMeta, MAX_CACHE_FILE_BYTES, RepoFastDecision, extract_md5_and_eclasses_bytes,
    inspect_repo_fast_path, lookup_eclass_meta, parse_md5_cache_entry, pregen_md5_cache_dir,
    resolve_dep_cache_roots, resolve_eclass_dirs, validate_eclasses_raw,
};
use super::{RepoPkg, UncachedEbuild};

enum VdbRepoRoot {
    FastMd5Cache {
        md5_cache: PathBuf,
        dep_roots: Vec<PathBuf>,
        eclass_dirs: Vec<PathBuf>,
        has_cat_dirs: bool,
        has_any_ebuild: bool,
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
    allowed_categories: Option<&BTreeSet<String>>,
    cpv: &Cpv,
    repo_name: &str,
    eclass_cache: &mut HashMap<(String, String), Option<EclassMeta>>,
) -> VdbLookupOutcome {
    if repo_name.is_empty() {
        return VdbLookupOutcome::Missing;
    }
    if allowed_categories.is_some_and(|allowed| !allowed.contains(&cpv.category)) {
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
            has_cat_dirs,
            has_any_ebuild,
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
            if let Ok(bytes) = read_file_capped(&cache_path, MAX_CACHE_FILE_BYTES, "md5-cache") {
                let text = String::from_utf8_lossy(&bytes);
                if let Ok(pkg) = parse_md5_cache_entry(cpv, repo_name, &text) {
                    let treats_missing_as_ghost =
                        *has_any_ebuild || (*has_cat_dirs && pkg.ebuild_md5.is_some());
                    if !treats_missing_as_ghost && pkg.ebuild_md5.is_none() {
                        return VdbLookupOutcome::Fresh(Box::new(pkg));
                    }
                    let (_, raw_eclasses) = extract_md5_and_eclasses_bytes(&bytes);
                    return match read_file_capped(&ebuild_path, MAX_CACHE_FILE_BYTES, "ebuild") {
                        Ok(eb_bytes) => {
                            let md5_ok = pkg
                                .ebuild_md5
                                .is_none_or(|expected| md5_digest(&eb_bytes) == expected);
                            let eclasses_ok = raw_eclasses.is_none_or(|raw| {
                                validate_eclasses_raw(raw, eclass_dirs, |name| {
                                    lookup_eclass_meta(
                                        eclass_cache,
                                        (repo_name.to_owned(), name.to_owned()),
                                        name,
                                        eclass_dirs,
                                    )
                                })
                            });
                            if md5_ok && eclasses_ok {
                                VdbLookupOutcome::Fresh(Box::new(pkg))
                            } else {
                                VdbLookupOutcome::Stale(UncachedEbuild {
                                    repo: repo_name.to_owned(),
                                    repo_location: repo.location.clone(),
                                    cpv: cpv.clone(),
                                    ebuild_path,
                                })
                            }
                        }
                        Err(StoreError::Io { source, .. })
                            if source.kind() == ErrorKind::NotFound =>
                        {
                            if treats_missing_as_ghost {
                                VdbLookupOutcome::Missing
                            } else {
                                VdbLookupOutcome::Fresh(Box::new(pkg))
                            }
                        }
                        Err(_) => VdbLookupOutcome::Fresh(Box::new(pkg)),
                    };
                }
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
/// Validates `_md5_` and `_eclasses_` freshness on fast `md5-cache`
/// repositories (checking `/var/cache/edb/dep` first), filters deleted
/// `.ebuild` ghosts, respects configured categories, and when `hydrator` is
/// `Some`, hydrates any stale or uncached on-disk `.ebuild`s in a single
/// batched call.
pub(super) fn load_repo_pkgs_for_vdb(
    config: &PortageConfig,
    queries: &[(Cpv, String)],
    hydrator: Option<&dyn EbuildHydrator>,
) -> HashMap<usize, RepoPkg> {
    if queries.is_empty() || config.repos.is_empty() {
        return HashMap::new();
    }

    let allowed_categories = load_configured_categories(config).ok().flatten();
    let repo_map: HashMap<&str, (&RepoConfig, VdbRepoRoot)> = config
        .repos
        .iter()
        .filter_map(|repo| {
            let root =
                match inspect_repo_fast_path(config, repo, allowed_categories.as_ref(), false) {
                    Ok(RepoFastDecision::Fast {
                        md5_cache, meta, ..
                    }) => VdbRepoRoot::FastMd5Cache {
                        md5_cache,
                        dep_roots: resolve_dep_cache_roots(config, repo),
                        eclass_dirs: resolve_eclass_dirs(repo, &config.repos),
                        has_cat_dirs: meta.has_cat_dirs,
                        has_any_ebuild: meta.has_any_ebuild,
                    },
                    Ok(RepoFastDecision::OverlayTree { .. }) => {
                        let dep_roots = resolve_dep_cache_roots(config, repo);
                        let pregen_md5_cache = pregen_md5_cache_dir(repo);
                        if dep_roots.is_empty() && pregen_md5_cache.is_none() && hydrator.is_none()
                        {
                            return None;
                        }
                        VdbRepoRoot::Overlay {
                            dep_roots,
                            pregen_md5_cache,
                            eclass_dirs: resolve_eclass_dirs(repo, &config.repos),
                        }
                    }
                    _ => return None,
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
            let allowed_ref = allowed_categories.as_ref();
            s.spawn(move || {
                let mut eclass_md5_cache = HashMap::new();
                for (offset, (cpv, repo_name)) in slice.iter().enumerate() {
                    match lookup_vdb_query(
                        repo_map,
                        allowed_ref,
                        cpv,
                        repo_name,
                        &mut eclass_md5_cache,
                    ) {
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
