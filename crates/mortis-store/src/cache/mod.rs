//! Parallel ebuild repository metadata loader (`metadata/md5-cache` with
//! `/var/cache/edb/dep` freshness checking and lazy overlay hydration).

pub mod hydrate;
mod snapshot;
mod snapshot_codec;

use std::collections::HashMap;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use mortis_pms::{
    Cpn, Cpv, DepAtom, DepExpr, IuseEntry, Keyword, ParseError, RequiredUseExpr, Slot, SrcUriEntry,
    parse_dep_expr, parse_iuse, parse_keywords, parse_license, parse_required_use, parse_src_uri,
};

use crate::StoreError;
use crate::config::{PortageConfig, RepoConfig, join_under};
use crate::digest::HashAlgo;

pub use hydrate::{EbuildHydrator, HydrateOutput, PortageHydrator};

const NON_CATEGORY_DIRS: [&str; 5] = ["metadata", "profiles", "eclass", "licenses", "scripts"];

/// Metadata of a single ebuild loaded from `md5-cache`, `/var/cache/edb/dep`,
/// or an [`EbuildHydrator`].
///
/// Header fields (`cpv`, `cpn`, `slot`, `keywords`, `iuse`, `eapi`) are parsed
/// eagerly; dependency/license/URI expressions are kept as raw strings and
/// parsed on demand via the `parse_*` methods so loading 34,000+ ebuilds stays
/// sub-200ms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoPkg {
    /// Category/package-version.
    pub cpv: Cpv,
    /// Category/package name.
    pub cpn: Cpn,
    /// Owning repository name.
    pub repo: String,
    /// EAPI string (default `"0"`).
    pub eapi: String,
    /// `SLOT[/SUBSLOT]` (default `"0"`).
    pub slot: Slot,
    /// Parsed `KEYWORDS`.
    pub keywords: Vec<Keyword>,
    /// Parsed explicit `IUSE` entries (with `+`/`-` defaults).
    pub iuse: Vec<IuseEntry>,
    /// Raw `DEPEND` string.
    pub depend: String,
    /// Raw `RDEPEND` string.
    pub rdepend: String,
    /// Raw `BDEPEND` string.
    pub bdepend: String,
    /// Raw `IDEPEND` string.
    pub idepend: String,
    /// Raw `PDEPEND` string.
    pub pdepend: String,
    /// Raw `SRC_URI` string.
    pub src_uri: String,
    /// Raw `LICENSE` string.
    pub license: String,
    /// One-line package summary (`DESCRIPTION`).
    pub description: String,
    /// Upstream project URL(s) (`HOMEPAGE`).
    pub homepage: String,
    /// Raw `REQUIRED_USE` string.
    pub required_use: String,
    /// Raw `RESTRICT` string.
    pub restrict: String,
    /// Raw `PROPERTIES` string.
    pub properties: String,
    /// `DEFINED_PHASES` tokens.
    pub defined_phases: Vec<String>,
}

impl RepoPkg {
    /// Parses `DEPEND`.
    pub fn parse_depend(&self) -> Result<DepExpr<DepAtom>, ParseError> {
        parse_dep_expr(&self.depend)
    }

    /// Parses `RDEPEND`.
    pub fn parse_rdepend(&self) -> Result<DepExpr<DepAtom>, ParseError> {
        parse_dep_expr(&self.rdepend)
    }

    /// Parses `BDEPEND`.
    pub fn parse_bdepend(&self) -> Result<DepExpr<DepAtom>, ParseError> {
        parse_dep_expr(&self.bdepend)
    }

    /// Parses `IDEPEND`.
    pub fn parse_idepend(&self) -> Result<DepExpr<DepAtom>, ParseError> {
        parse_dep_expr(&self.idepend)
    }

    /// Parses `PDEPEND`.
    pub fn parse_pdepend(&self) -> Result<DepExpr<DepAtom>, ParseError> {
        parse_dep_expr(&self.pdepend)
    }

    /// Parses `SRC_URI`.
    pub fn parse_src_uri(&self) -> Result<DepExpr<SrcUriEntry>, ParseError> {
        parse_src_uri(&self.src_uri)
    }

    /// Parses `LICENSE`.
    pub fn parse_license(&self) -> Result<DepExpr<String>, ParseError> {
        parse_license(&self.license)
    }

    /// Parses `REQUIRED_USE`.
    pub fn parse_required_use(&self) -> Result<RequiredUseExpr, ParseError> {
        parse_required_use(&self.required_use)
    }
}

/// An overlay `.ebuild` file whose metadata cache entry is missing or stale
/// and requires lazy hydration via [`EbuildHydrator`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UncachedEbuild {
    /// Owning repository name (matching `PortageConfig::repos`).
    pub repo: String,
    /// Root directory of the owning repository.
    pub repo_location: PathBuf,
    /// Category/package-version of the ebuild.
    pub cpv: Cpv,
    /// Full path to `<repo_location>/<cat>/<pn>/<pf>.ebuild`.
    pub ebuild_path: PathBuf,
}

/// Indexed metadata of all ebuilds across configured repositories.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RepoIndex {
    /// All loaded ebuilds in deterministic `(repo_order, category, pf)` order.
    pub packages: Vec<RepoPkg>,
    /// Fast `Cpn -> indices into packages` lookup.
    pub by_cpn: HashMap<Cpn, Vec<usize>>,
    /// Uncached or stale overlay ebuilds discovered on disk awaiting hydration.
    pub uncached_by_cpn: HashMap<Cpn, Vec<UncachedEbuild>>,
    /// Non-fatal warnings encountered while scanning caches.
    pub warnings: Vec<String>,
}

impl RepoIndex {
    /// Builds an index from an explicit package vector (useful in tests).
    pub fn from_packages(packages: Vec<RepoPkg>) -> Self {
        let mut by_cpn: HashMap<Cpn, Vec<usize>> = HashMap::with_capacity(packages.len() / 2);
        for (idx, pkg) in packages.iter().enumerate() {
            by_cpn.entry(pkg.cpn.clone()).or_default().push(idx);
        }
        Self {
            packages,
            by_cpn,
            uncached_by_cpn: HashMap::new(),
            warnings: Vec::new(),
        }
    }

    /// Iterates over all repository packages matching `cpn`.
    pub fn get(&self, cpn: &Cpn) -> impl Iterator<Item = &RepoPkg> {
        self.by_cpn
            .get(cpn)
            .into_iter()
            .flat_map(|idxs| idxs.iter().map(|&i| &self.packages[i]))
    }

    /// Looks up a specific `(cpv, optional repo)`.
    pub fn find(&self, cpv: &Cpv, repo: Option<&str>) -> Option<&RepoPkg> {
        self.get(&cpv.cpn())
            .find(|p| p.cpv == *cpv && repo.is_none_or(|r| p.repo == r))
    }

    /// Returns `<repo.location>/<cat>/<pn>/<pf>.ebuild` when `pkg.repo` is
    /// present in `config`.
    pub fn ebuild_path(&self, config: &PortageConfig, pkg: &RepoPkg) -> Option<PathBuf> {
        let repo = config.repo(&pkg.repo)?;
        Some(
            repo.location
                .join(&pkg.cpv.category)
                .join(&pkg.cpv.package)
                .join(format!("{}.ebuild", pkg.cpv.pf())),
        )
    }

    /// Number of loaded ebuilds.
    pub fn len(&self) -> usize {
        self.packages.len()
    }

    /// Whether no ebuilds were loaded.
    pub fn is_empty(&self) -> bool {
        self.packages.is_empty()
    }

    /// Total number of uncached or stale overlay ebuilds awaiting hydration.
    pub fn uncached_len(&self) -> usize {
        self.uncached_by_cpn.values().map(Vec::len).sum()
    }

    /// Whether `cpn` has any uncached or stale overlay ebuilds awaiting hydration.
    pub fn has_uncached(&self, cpn: &Cpn) -> bool {
        self.uncached_by_cpn
            .get(cpn)
            .is_some_and(|items| !items.is_empty())
    }

    /// Removes and returns all pending [`UncachedEbuild`] entries for `cpns`.
    pub fn take_uncached(&mut self, cpns: &[Cpn]) -> Vec<UncachedEbuild> {
        let mut out = Vec::new();
        for cpn in cpns {
            if let Some(items) = self.uncached_by_cpn.remove(cpn) {
                out.extend(items);
            }
        }
        out
    }

    /// Inserts hydrated or refreshed packages into the index, replacing any
    /// duplicate `(cpv, repo)` entry in place and keeping `by_cpn` up to date.
    pub fn insert_packages(&mut self, pkgs: Vec<RepoPkg>) {
        for pkg in pkgs {
            if let Some(existing_idx) = self.by_cpn.get(&pkg.cpn).and_then(|idxs| {
                idxs.iter()
                    .copied()
                    .find(|&i| self.packages[i].cpv == pkg.cpv && self.packages[i].repo == pkg.repo)
            }) {
                self.packages[existing_idx] = pkg;
            } else {
                let idx = self.packages.len();
                self.by_cpn.entry(pkg.cpn.clone()).or_default().push(idx);
                self.packages.push(pkg);
            }
        }
    }
}

enum ScanMode {
    /// Fast path: `<repo>/metadata/md5-cache/<cat>/<pf>` (zero `.ebuild` walks).
    Md5Cache { cat_cache_dir: PathBuf },
    /// Overlay path without `metadata/md5-cache`: walk `<repo>/<cat>/<pn>/<pf>.ebuild`
    /// and check `/var/cache/edb/dep` freshness (`_md5_` or mtime fallback).
    OverlayTree {
        repo_location: PathBuf,
        cat_dir: PathBuf,
        dep_cache_roots: Vec<PathBuf>,
    },
}

struct CategoryWork {
    repo_order: usize,
    repo_name: String,
    category: String,
    mode: ScanMode,
}

struct CatChunk {
    repo_order: usize,
    category: String,
    packages: Vec<RepoPkg>,
    uncached: Vec<UncachedEbuild>,
    warnings: Vec<String>,
    had_io_error: bool,
}

fn run_parallel_scan(work: &[CategoryWork]) -> Vec<CatChunk> {
    if work.is_empty() {
        return Vec::new();
    }
    let threads = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1)
        .min(work.len());
    let next_idx = AtomicUsize::new(0);
    let mut chunks: Vec<Vec<CatChunk>> = (0..threads).map(|_| Vec::new()).collect();

    std::thread::scope(|s| {
        for slot in &mut chunks {
            let next_idx = &next_idx;
            s.spawn(move || {
                loop {
                    let i = next_idx.fetch_add(1, Ordering::Relaxed);
                    let Some(job) = work.get(i) else {
                        break;
                    };
                    let (packages, uncached, warnings, had_io_error) = scan_category(job);
                    slot.push(CatChunk {
                        repo_order: job.repo_order,
                        category: job.category.clone(),
                        packages,
                        uncached,
                        warnings,
                        had_io_error,
                    });
                }
            });
        }
    });

    let mut collected: Vec<CatChunk> = chunks.into_iter().flatten().collect();
    collected.sort_by(|a, b| {
        a.repo_order
            .cmp(&b.repo_order)
            .then_with(|| a.category.cmp(&b.category))
    });
    collected
}

/// Loads ebuild metadata for every repository in `config` in parallel using
/// `std::thread::scope`.
///
/// Repositories providing `<repo>/metadata/md5-cache` use the fast cache-only
/// path with zero `.ebuild` disk walks, backed by a transparent self-invalidating
/// binary snapshot under `<config_root>/var/cache/mortis/` (bypassed when
/// `MORTIS_NO_REPO_CACHE=1`). Repositories without `md5-cache` (common on
/// overlays) walk `<repo>/<cat>/<pn>/<pf>.ebuild`, load fresh
/// `/var/cache/edb/dep/<repo_location>` entries (verified by `_md5_` or mtime
/// fallback), and record missing or stale ebuilds in
/// [`RepoIndex::uncached_by_cpn`] for lazy hydration via [`EbuildHydrator`].
pub fn load_repos(config: &PortageConfig) -> Result<RepoIndex, StoreError> {
    let cache_enabled =
        !snapshot::repo_cache_disabled() && !config.config_root.as_os_str().is_empty();
    let mut work = Vec::new();
    let mut warnings = Vec::new();
    let mut cached_repos: Vec<Option<snapshot::SnapshotPayload>> = vec![None; config.repos.len()];
    let mut pending_snapshots: Vec<Option<snapshot::RepoFingerprint>> =
        vec![None; config.repos.len()];

    for (repo_order, repo) in config.repos.iter().enumerate() {
        let md5_cache = repo.location.join("metadata/md5-cache");
        if md5_cache.is_dir() {
            if cache_enabled {
                let fp = snapshot::compute_fingerprint(repo, &md5_cache)?;
                if let Some(payload) =
                    snapshot::read_snapshot(&config.config_root, &fp, &repo.location)
                {
                    cached_repos[repo_order] = Some(payload);
                    continue;
                }
                for (category, _) in &fp.md5_cache_categories {
                    work.push(CategoryWork {
                        repo_order,
                        repo_name: repo.name.clone(),
                        category: category.clone(),
                        mode: ScanMode::Md5Cache {
                            cat_cache_dir: md5_cache.join(category),
                        },
                    });
                }
                pending_snapshots[repo_order] = Some(fp);
            } else {
                let cats = list_subdirs(&md5_cache, false)?;
                for (category, cat_cache_dir) in cats {
                    work.push(CategoryWork {
                        repo_order,
                        repo_name: repo.name.clone(),
                        category,
                        mode: ScanMode::Md5Cache { cat_cache_dir },
                    });
                }
            }
            continue;
        }
        if !repo.location.is_dir() {
            warnings.push(format!(
                "repository '{}' location '{}' not found",
                repo.name,
                repo.location.display()
            ));
            continue;
        }
        let dep_cache_roots = resolve_dep_cache_roots(&config.root, repo);
        let cats = list_subdirs(&repo.location, true)?;
        for (category, cat_dir) in cats {
            work.push(CategoryWork {
                repo_order,
                repo_name: repo.name.clone(),
                category,
                mode: ScanMode::OverlayTree {
                    repo_location: repo.location.clone(),
                    cat_dir,
                    dep_cache_roots: dep_cache_roots.clone(),
                },
            });
        }
    }

    let collected = run_parallel_scan(&work);

    let total_pkgs: usize = cached_repos
        .iter()
        .flatten()
        .map(|p| p.packages.len())
        .sum::<usize>()
        + collected.iter().map(|c| c.packages.len()).sum::<usize>();
    let mut packages = Vec::with_capacity(total_pkgs);
    let mut uncached_by_cpn: HashMap<Cpn, Vec<UncachedEbuild>> = HashMap::new();
    let mut chunks_iter = collected.into_iter().peekable();

    for (repo_order, repo) in config.repos.iter().enumerate() {
        if let Some(mut payload) = cached_repos[repo_order].take() {
            packages.append(&mut payload.packages);
            warnings.extend(payload.warnings);
            continue;
        }

        let pkg_start = packages.len();
        let warn_start = warnings.len();
        let mut repo_had_uncached = false;
        let mut repo_had_io_error = false;

        while let Some(mut chunk) = chunks_iter.next_if(|c| c.repo_order == repo_order) {
            if !chunk.uncached.is_empty() {
                repo_had_uncached = true;
            }
            if chunk.had_io_error {
                repo_had_io_error = true;
            }
            packages.append(&mut chunk.packages);
            for item in chunk.uncached {
                uncached_by_cpn
                    .entry(item.cpv.cpn())
                    .or_default()
                    .push(item);
            }
            warnings.extend(chunk.warnings);
        }

        if let Some(fp) = pending_snapshots[repo_order].take()
            && !repo_had_uncached
            && !repo_had_io_error
        {
            let _ = snapshot::write_snapshot(
                &config.config_root,
                &fp,
                &repo.location,
                &packages[pkg_start..],
                &warnings[warn_start..],
            );
        }
    }

    let mut index = RepoIndex::from_packages(packages);
    index.uncached_by_cpn = uncached_by_cpn;
    index.warnings = warnings;
    Ok(index)
}

/// Scans a single repository's `metadata/md5-cache` directory and writes or
/// refreshes its compact binary snapshot under `<config_root>/var/cache/mortis/`.
///
/// Returns `Ok(true)` when the snapshot was written cleanly, or `Ok(false)`
/// when snapshotting is disabled (`MORTIS_NO_REPO_CACHE=1`), `config_root` is
/// empty, the repository has no `metadata/md5-cache` directory, a read error
/// prevented producing a complete snapshot, or the cache directory is
/// unwritable / fails root safety verification.
pub fn warm_repo_snapshot(config_root: &Path, repo: &RepoConfig) -> Result<bool, StoreError> {
    if snapshot::repo_cache_disabled() || config_root.as_os_str().is_empty() {
        return Ok(false);
    }
    let md5_cache = repo.location.join("metadata/md5-cache");
    if !md5_cache.is_dir() {
        return Ok(false);
    }
    if !snapshot::can_write_snapshot_root(config_root) {
        return Ok(false);
    }

    let fp = snapshot::compute_fingerprint(repo, &md5_cache)?;
    let work: Vec<CategoryWork> = fp
        .md5_cache_categories
        .iter()
        .map(|(category, _)| CategoryWork {
            repo_order: 0,
            repo_name: repo.name.clone(),
            category: category.clone(),
            mode: ScanMode::Md5Cache {
                cat_cache_dir: md5_cache.join(category),
            },
        })
        .collect();
    let collected = run_parallel_scan(&work);

    let total_pkgs: usize = collected.iter().map(|c| c.packages.len()).sum();
    let mut packages = Vec::with_capacity(total_pkgs);
    let mut warnings = Vec::new();
    let mut incomplete = false;

    for mut chunk in collected {
        if !chunk.uncached.is_empty() || chunk.had_io_error {
            incomplete = true;
        }
        packages.append(&mut chunk.packages);
        warnings.extend(chunk.warnings);
    }
    if incomplete {
        return Ok(false);
    }

    Ok(snapshot::write_snapshot(
        config_root,
        &fp,
        &repo.location,
        &packages,
        &warnings,
    ))
}

enum RepoCacheRoot {
    Md5Cache(PathBuf),
    DepCache(Vec<PathBuf>),
}

/// Loads live repository metadata only for the specific `(cpv, repo_name)`
/// queries (e.g. installed VDB packages for `depclean --dynamic-deps=y`) in
/// parallel without walking full repository trees.
pub fn load_repo_pkgs_for_vdb(
    config: &PortageConfig,
    queries: &[(Cpv, String)],
) -> HashMap<usize, RepoPkg> {
    if queries.is_empty() || config.repos.is_empty() {
        return HashMap::new();
    }

    let repo_map: HashMap<&str, (&RepoConfig, RepoCacheRoot)> = config
        .repos
        .iter()
        .filter_map(|repo| {
            let md5 = repo.location.join("metadata/md5-cache");
            let root = if md5.is_dir() {
                RepoCacheRoot::Md5Cache(md5)
            } else if repo.location.is_dir() {
                let dep = resolve_dep_cache_roots(&config.root, repo);
                (!dep.is_empty()).then_some(RepoCacheRoot::DepCache(dep))?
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
    let mut parts: Vec<Vec<(usize, RepoPkg)>> = vec![Vec::new(); threads];

    std::thread::scope(|s| {
        for (chunk_idx, (slot, slice)) in
            parts.iter_mut().zip(queries.chunks(chunk_size)).enumerate()
        {
            let base = chunk_idx * chunk_size;
            let repo_map = &repo_map;
            s.spawn(move || {
                for (offset, (cpv, repo_name)) in slice.iter().enumerate() {
                    if let Some(pkg) = lookup_vdb_query(repo_map, cpv, repo_name) {
                        slot.push((base + offset, pkg));
                    }
                }
            });
        }
    });

    parts.into_iter().flatten().collect()
}

fn lookup_vdb_query(
    repo_map: &HashMap<&str, (&RepoConfig, RepoCacheRoot)>,
    cpv: &Cpv,
    repo_name: &str,
) -> Option<RepoPkg> {
    if repo_name.is_empty() {
        return None;
    }
    let &(repo, ref cache_root) = repo_map.get(repo_name)?;
    let pf = cpv.pf();
    match cache_root {
        RepoCacheRoot::Md5Cache(dir) => {
            let bytes = fs::read(dir.join(&cpv.category).join(&pf)).ok()?;
            parse_md5_cache_entry(cpv, repo_name, &String::from_utf8_lossy(&bytes)).ok()
        }
        RepoCacheRoot::DepCache(roots) => {
            let ebuild = repo
                .location
                .join(&cpv.category)
                .join(&cpv.package)
                .join(format!("{pf}.ebuild"));
            if !ebuild.is_file() {
                return None;
            }
            let (cache_path, bytes) = roots.iter().find_map(|r| {
                let p = r.join(&cpv.category).join(&pf);
                fs::read(&p).ok().map(|b| (p, b))
            })?;
            let text = String::from_utf8_lossy(&bytes);
            is_cache_fresh(&cache_path, &text, &ebuild)
                .then(|| parse_md5_cache_entry(cpv, repo_name, &text).ok())
                .flatten()
        }
    }
}

fn list_subdirs(
    dir: &Path,
    skip_non_categories: bool,
) -> Result<Vec<(String, PathBuf)>, StoreError> {
    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => {
            return Err(StoreError::Io {
                path: dir.to_path_buf(),
                source,
            });
        }
    };
    let mut dirs: Vec<(String, PathBuf)> = entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.starts_with('.') {
                return None;
            }
            if skip_non_categories && NON_CATEGORY_DIRS.contains(&name.as_str()) {
                return None;
            }
            is_entry_dir(&e).then(|| (name, e.path()))
        })
        .collect();
    dirs.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(dirs)
}

fn is_entry_dir(e: &fs::DirEntry) -> bool {
    e.file_type()
        .is_ok_and(|t| t.is_dir() || (t.is_symlink() && e.path().is_dir()))
}

fn is_entry_file(e: &fs::DirEntry) -> bool {
    e.file_type()
        .is_ok_and(|t| t.is_file() || (t.is_symlink() && e.path().is_file()))
}

fn resolve_dep_cache_roots(root: &Path, repo: &RepoConfig) -> Vec<PathBuf> {
    let dep_base = join_under(root, "var/cache/edb/dep");
    let mut out = Vec::new();
    let orig_rel = repo.location.to_string_lossy();
    let orig_candidate = dep_base.join(orig_rel.trim_start_matches('/'));
    if orig_candidate.is_dir() {
        out.push(orig_candidate);
    }
    if let Ok(canon) = fs::canonicalize(&repo.location) {
        let canon_rel = canon.to_string_lossy();
        let canon_candidate = dep_base.join(canon_rel.trim_start_matches('/'));
        if canon_candidate.is_dir() && !out.contains(&canon_candidate) {
            out.push(canon_candidate);
        }
    }
    out
}

fn scan_category(job: &CategoryWork) -> (Vec<RepoPkg>, Vec<UncachedEbuild>, Vec<String>, bool) {
    match &job.mode {
        ScanMode::Md5Cache { cat_cache_dir } => {
            let (pkgs, warns, had_io_error) = scan_md5_cache_category(job, cat_cache_dir);
            (pkgs, Vec::new(), warns, had_io_error)
        }
        ScanMode::OverlayTree {
            repo_location,
            cat_dir,
            dep_cache_roots,
        } => {
            let (pkgs, uncached, warns) =
                scan_overlay_category(job, repo_location, cat_dir, dep_cache_roots);
            (pkgs, uncached, warns, false)
        }
    }
}

fn scan_md5_cache_category(
    job: &CategoryWork,
    cat_cache_dir: &Path,
) -> (Vec<RepoPkg>, Vec<String>, bool) {
    let mut pkgs = Vec::new();
    let mut warnings = Vec::new();
    let Ok(entries) = fs::read_dir(cat_cache_dir) else {
        return (pkgs, warnings, true);
    };
    let mut files: Vec<(String, PathBuf)> = entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            (!name.starts_with('.') && is_entry_file(&e)).then(|| (name, e.path()))
        })
        .collect();
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut had_io_error = false;
    for (pf, path) in files {
        let cpv_str = format!("{}/{pf}", job.category);
        let Ok(cpv) = cpv_str.parse::<Cpv>() else {
            continue;
        };
        let Ok(bytes) = fs::read(&path) else {
            had_io_error = true;
            warnings.push(format!("failed to read cache file {}", path.display()));
            continue;
        };
        let text = String::from_utf8_lossy(&bytes);
        match parse_md5_cache_entry(&cpv, &job.repo_name, &text) {
            Ok(pkg) => pkgs.push(pkg),
            Err(reason) => warnings.push(format!("skipping {}: {reason}", path.display())),
        }
    }
    (pkgs, warnings, had_io_error)
}

fn scan_overlay_category(
    job: &CategoryWork,
    repo_location: &Path,
    cat_dir: &Path,
    dep_cache_roots: &[PathBuf],
) -> (Vec<RepoPkg>, Vec<UncachedEbuild>, Vec<String>) {
    let mut pkgs = Vec::new();
    let mut uncached = Vec::new();
    let mut warnings = Vec::new();

    let Ok(pkg_dirs) = list_subdirs(cat_dir, false) else {
        return (pkgs, uncached, warnings);
    };
    for (pn, pkg_dir) in pkg_dirs {
        let Ok(entries) = fs::read_dir(&pkg_dir) else {
            continue;
        };
        let mut ebuilds: Vec<(String, PathBuf)> = entries
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                if name.starts_with('.') || !is_entry_file(&e) {
                    return None;
                }
                let pf = name.strip_suffix(".ebuild")?;
                Some((pf.to_owned(), e.path()))
            })
            .collect();
        ebuilds.sort_by(|a, b| a.0.cmp(&b.0));

        for (pf, ebuild_path) in ebuilds {
            let cpv_str = format!("{}/{pf}", job.category);
            let Ok(cpv) = cpv_str.parse::<Cpv>() else {
                continue;
            };
            if cpv.package != pn {
                continue;
            }
            let cache_path = dep_cache_roots
                .iter()
                .map(|root| root.join(&job.category).join(&pf))
                .find(|p| p.is_file());

            if let Some(cache_path) = cache_path
                && let Ok(cache_bytes) = fs::read(&cache_path)
            {
                let text = String::from_utf8_lossy(&cache_bytes);
                if is_cache_fresh(&cache_path, &text, &ebuild_path) {
                    match parse_md5_cache_entry(&cpv, &job.repo_name, &text) {
                        Ok(pkg) => pkgs.push(pkg),
                        Err(reason) => {
                            warnings.push(format!("skipping {}: {reason}", cache_path.display()));
                        }
                    }
                    continue;
                }
            }

            uncached.push(UncachedEbuild {
                repo: job.repo_name.clone(),
                repo_location: repo_location.to_path_buf(),
                cpv,
                ebuild_path,
            });
        }
    }
    (pkgs, uncached, warnings)
}

fn is_cache_fresh(cache_path: &Path, cache_text: &str, ebuild_path: &Path) -> bool {
    if let Some(cached_md5) = cache_text
        .lines()
        .find_map(|line| line.strip_prefix("_md5_="))
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return fs::read(ebuild_path).ok().is_some_and(|bytes| {
            cached_md5.eq_ignore_ascii_case(&HashAlgo::Md5.hex_digest(&bytes))
        });
    }
    let Ok(eb_mtime) = fs::metadata(ebuild_path).and_then(|m| m.modified()) else {
        return false;
    };
    let Ok(cache_mtime) = fs::metadata(cache_path).and_then(|m| m.modified()) else {
        return false;
    };
    eb_mtime <= cache_mtime
}

/// Parses one `KEY=VALUE` `md5-cache` / `/var/cache/edb/dep` file into a [`RepoPkg`].
pub fn parse_md5_cache_entry(cpv: &Cpv, repo: &str, text: &str) -> Result<RepoPkg, String> {
    let mut eapi = String::new();
    let mut slot_raw = "";
    let mut keywords_raw = "";
    let mut iuse_raw = "";
    let mut depend = String::new();
    let mut rdepend = String::new();
    let mut bdepend = String::new();
    let mut idepend = String::new();
    let mut pdepend = String::new();
    let mut src_uri = String::new();
    let mut license = String::new();
    let mut description = String::new();
    let mut homepage = String::new();
    let mut required_use = String::new();
    let mut restrict = String::new();
    let mut properties = String::new();
    let mut defined_phases = Vec::new();

    for line in text.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        match k {
            "EAPI" => eapi = v.trim().to_owned(),
            "SLOT" => slot_raw = v.trim(),
            "KEYWORDS" => keywords_raw = v,
            "IUSE" => iuse_raw = v,
            "DEPEND" => depend = v.to_owned(),
            "RDEPEND" => rdepend = v.to_owned(),
            "BDEPEND" => bdepend = v.to_owned(),
            "IDEPEND" => idepend = v.to_owned(),
            "PDEPEND" => pdepend = v.to_owned(),
            "SRC_URI" => src_uri = v.to_owned(),
            "LICENSE" => license = v.to_owned(),
            "DESCRIPTION" => description = v.trim().to_owned(),
            "HOMEPAGE" => homepage = v.trim().to_owned(),
            "REQUIRED_USE" => required_use = v.to_owned(),
            "RESTRICT" => restrict = v.to_owned(),
            "PROPERTIES" => properties = v.to_owned(),
            "DEFINED_PHASES" => {
                defined_phases = v
                    .split_whitespace()
                    .filter(|&p| p != "-")
                    .map(str::to_owned)
                    .collect();
            }
            _ => {}
        }
    }

    if eapi.is_empty() {
        eapi = "0".to_owned();
    }
    let slot: Slot = if slot_raw.is_empty() {
        "0".parse().expect("slot 0 is valid")
    } else {
        slot_raw.parse().map_err(|e| format!("bad SLOT: {e}"))?
    };
    let keywords = parse_keywords(keywords_raw).map_err(|e| format!("bad KEYWORDS: {e}"))?;
    let iuse = parse_iuse(iuse_raw).map_err(|e| format!("bad IUSE: {e}"))?;

    Ok(RepoPkg {
        cpn: cpv.cpn(),
        cpv: cpv.clone(),
        repo: repo.to_owned(),
        eapi,
        slot,
        keywords,
        iuse,
        depend,
        rdepend,
        bdepend,
        idepend,
        pdepend,
        src_uri,
        license,
        description,
        homepage,
        required_use,
        restrict,
        properties,
        defined_phases,
    })
}
