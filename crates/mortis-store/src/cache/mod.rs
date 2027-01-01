//! Parallel ebuild repository metadata loader (`metadata/md5-cache` with
//! `/var/cache/edb/dep` freshness checking and lazy overlay hydration).

pub mod categories;
pub mod diff;
mod freshness;
pub mod hydrate;
mod scan;
mod snapshot;
mod snapshot_bin;
mod snapshot_codec;
mod vdb_lookup;

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

use mortis_pms::{
    Cpn, Cpv, DepAtom, DepExpr, IuseEntry, Keyword, ParseError, RequiredUseExpr, Slot, SrcUriEntry,
    parse_dep_expr, parse_license, parse_required_use, parse_src_uri,
};

use crate::StoreError;
use crate::config::{PortageConfig, RepoConfig};

pub use categories::load_configured_categories;
pub use diff::{RepoTreeDiff, diff_repo_indexes, load_repos_cached_summary, load_repos_for_cpns};
pub use freshness::StaleValidationSummary;
pub use hydrate::{EbuildHydrator, HydrateOutput, PortageHydrator};
pub use scan::parse_md5_cache_entry;

use categories::{filter_cpns_by_categories, filter_packages_by_categories};
use freshness::{DepOverlayFilter, overlay_dep_cache_for_repos};
use scan::{
    CategoryWork, RepoFastDecision, RepoFreshnessMeta, ScanMode, inspect_repo_fast_path,
    list_subdirs, pregen_md5_cache_dir, resolve_dep_cache_roots, resolve_eclass_dirs,
    run_parallel_scan,
};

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
    /// Source `.ebuild` MD5 digest recorded by `_md5_=` in `metadata/md5-cache`
    /// or `/var/cache/edb/dep`, if present.
    pub ebuild_md5: Option<[u8; 16]>,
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
#[derive(Debug, Clone, Default)]
pub struct RepoIndex {
    /// All loaded ebuilds in deterministic `(repo_order, cpn, cpv)` order.
    pub packages: Vec<RepoPkg>,
    /// Fast `Cpn -> indices into packages` lookup.
    pub by_cpn: HashMap<Cpn, Vec<usize>>,
    /// Uncached or stale overlay ebuilds discovered on disk awaiting hydration.
    pub uncached_by_cpn: HashMap<Cpn, Vec<UncachedEbuild>>,
    /// Non-fatal warnings encountered while scanning caches.
    pub warnings: Vec<String>,
    /// CPNs whose cached `_md5_`/`_eclasses_` freshness, ghost deletions, and
    /// newly added `.ebuild` files have already been verified against disk.
    validated_cpns: HashSet<Cpn>,
    /// Monotone hint: `true` if at least one entry carries `ebuild_md5: Some(_)`.
    has_md5_entries: bool,
    /// Fast-path `md5-cache` repositories that have an on-disk `.ebuild` tree
    /// (not synthetic `md5-cache`-only fixtures), enabling lazy per-CPN
    /// discovery of newly added `.ebuild` files and ghost removal.
    pub(super) fast_tree_repos: Vec<String>,
    /// Per-repository tree/timestamp metadata cached from initial load so lazy
    /// `validate_stale_inner` never re-walks `repo.location` or `eclass/`.
    pub(in crate::cache) repo_freshness_meta: HashMap<String, RepoFreshnessMeta>,
    /// Cached `load_configured_categories` result (`None` = not populated yet,
    /// `Some(cats)` = populated during `load_repos*`).
    pub(in crate::cache) allowed_categories: Option<Option<BTreeSet<String>>>,
}

impl PartialEq for RepoIndex {
    fn eq(&self, other: &Self) -> bool {
        self.packages == other.packages
            && self.by_cpn == other.by_cpn
            && self.uncached_by_cpn == other.uncached_by_cpn
            && self.warnings == other.warnings
    }
}

impl Eq for RepoIndex {}

/// Result of a targeted single-package repository load (e.g. `mortis show`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ShowRepoLoad {
    /// Index containing full [`RepoPkg`] metadata for packages matching the
    /// query (plus any matching uncached overlay ebuilds and non-fatal
    /// warnings).
    pub index: RepoIndex,
    /// Complete sorted, deduplicated list of all known [`Cpn`] identifiers
    /// across all configured repositories (including uncached overlays), used
    /// for fuzzy "did you mean?" suggestions when [`Self::index`] is empty.
    pub all_cpns: Vec<Cpn>,
}

impl RepoIndex {
    /// Builds an index from an explicit package vector (useful in tests).
    pub fn from_packages(packages: Vec<RepoPkg>) -> Self {
        let est_cpns = (packages.len() * 3).div_ceil(5);
        let mut by_cpn: HashMap<Cpn, Vec<usize>> = HashMap::with_capacity(est_cpns);
        let mut i = 0;
        while i < packages.len() {
            let cpn = &packages[i].cpn;
            let start = i;
            i += 1;
            while i < packages.len() && packages[i].cpn == *cpn {
                i += 1;
            }
            if let Some(list) = by_cpn.get_mut(cpn) {
                list.extend(start..i);
            } else {
                by_cpn.insert(cpn.clone(), (start..i).collect());
            }
        }
        let has_md5_entries = packages.iter().any(|p| p.ebuild_md5.is_some());
        Self {
            packages,
            by_cpn,
            uncached_by_cpn: HashMap::new(),
            warnings: Vec::new(),
            validated_cpns: HashSet::new(),
            has_md5_entries,
            fast_tree_repos: Vec::new(),
            repo_freshness_meta: HashMap::new(),
            allowed_categories: None,
        }
    }

    /// Exhaustively destructures every field of [`RepoIndex`] for snapshot
    /// sanitization so adding any new field causes a compile error here until
    /// it is explicitly sanitized or audited as transient in-memory state.
    pub(crate) fn sanitize_with(
        &mut self,
        f: impl FnOnce(&mut Vec<RepoPkg>, &mut HashMap<Cpn, Vec<UncachedEbuild>>, &mut Vec<String>),
    ) {
        let Self {
            packages,
            // Derived lookup map (`Cpn -> indices`), no secrets or host paths:
            by_cpn: _,
            uncached_by_cpn,
            warnings,
            // Transient in-memory cache/freshness state (omitted from SnapshotWireDto):
            validated_cpns: _,
            has_md5_entries: _,
            fast_tree_repos: _,
            repo_freshness_meta: _,
            allowed_categories: _,
        } = self;
        f(packages, uncached_by_cpn, warnings);
    }

    /// Returns the stacked category allowlist cached during [`load_repos`]
    /// (and its summary/query variants), if category manifests existed on disk.
    pub fn configured_categories(&self) -> Option<&BTreeSet<String>> {
        self.allowed_categories.as_ref().and_then(Option::as_ref)
    }

    /// Removes packages at `to_remove` indices and rebuilds `by_cpn` cleanly.
    pub(super) fn remove_indices(&mut self, to_remove: &HashSet<usize>) {
        if to_remove.is_empty() {
            return;
        }
        let mut idx = 0usize;
        self.packages.retain(|_| {
            let keep = !to_remove.contains(&idx);
            idx += 1;
            keep
        });
        let est_cpns = (self.packages.len() * 3).div_ceil(5);
        let mut by_cpn: HashMap<Cpn, Vec<usize>> = HashMap::with_capacity(est_cpns);
        for (i, pkg) in self.packages.iter().enumerate() {
            by_cpn.entry(pkg.cpn.clone()).or_default().push(i);
        }
        self.by_cpn = by_cpn;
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

    /// Whether at least one loaded entry carries a recorded `_md5_=` digest or
    /// a fast-path repository has an on-disk tree eligible for lazy freshness
    /// verification and newly added `.ebuild` discovery.
    pub fn has_md5_entries(&self) -> bool {
        self.has_md5_entries || !self.fast_tree_repos.is_empty()
    }

    /// Whether `cpn` has cached packages or fast-path on-disk repositories
    /// that have not yet been validated against disk.
    pub fn has_unvalidated_md5(&self, cpn: &Cpn) -> bool {
        if self.validated_cpns.contains(cpn) {
            return false;
        }
        if !self.fast_tree_repos.is_empty() {
            return true;
        }
        self.has_md5_entries
            && self
                .by_cpn
                .get(cpn)
                .is_some_and(|idxs| idxs.iter().any(|&i| self.packages[i].ebuild_md5.is_some()))
    }

    /// Lazily checks `_md5_` freshness against on-disk `.ebuild` files for
    /// unvalidated `cpns`, replacing stale entries in place from fresh
    /// `/var/cache/edb/dep` or enqueuing them into [`Self::uncached_by_cpn`]
    /// for hydration via [`EbuildHydrator`].
    pub fn validate_stale_ebuilds_for_cpns(
        &mut self,
        config: &PortageConfig,
        cpns: &[Cpn],
    ) -> StaleValidationSummary {
        freshness::validate_stale_ebuilds_for_cpns(self, config, cpns)
    }

    /// Lazily checks `_md5_` freshness for unvalidated `cpns` and immediately
    /// hydrates ONLY newly detected stale entries via `hydrator` in place,
    /// without disturbing pre-existing uncached overlay entries.
    pub fn refresh_stale_ebuilds_for_cpns(
        &mut self,
        config: &PortageConfig,
        cpns: &[Cpn],
        hydrator: &dyn EbuildHydrator,
    ) -> StaleValidationSummary {
        freshness::refresh_stale_ebuilds_for_cpns(self, config, cpns, hydrator)
    }

    /// Inserts hydrated or refreshed packages into the index, replacing any
    /// duplicate `(cpv, repo)` entry in place and keeping `by_cpn` up to date.
    pub fn insert_packages(&mut self, pkgs: Vec<RepoPkg>) {
        for pkg in pkgs {
            if pkg.ebuild_md5.is_some() {
                self.has_md5_entries = true;
            }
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

    /// Lazily hydrates pending [`UncachedEbuild`] entries for installed
    /// packages whose uncached version exceeds the lowest installed version for
    /// that CPN (so newly synced uncached overlay upgrades appear in
    /// `mortis sync` diffs and `mortis search --upgradable`).
    ///
    /// Returns immediately with zero subprocesses when no installed package has
    /// a newer uncached ebuild. Hydration errors degrade gracefully without
    /// discarding uncached entries.
    pub fn hydrate_newer_than_vdb(
        &mut self,
        config: &PortageConfig,
        vdb: &crate::vdb::VdbIndex,
        hydrator: &dyn EbuildHydrator,
    ) {
        if self.uncached_by_cpn.is_empty() || vdb.packages.is_empty() {
            return;
        }
        let mut min_installed: HashMap<&Cpn, &mortis_pms::Version> = HashMap::new();
        for pkg in &vdb.packages {
            min_installed
                .entry(&pkg.cpn)
                .and_modify(|cur| {
                    if pkg.cpv.version < **cur {
                        *cur = &pkg.cpv.version;
                    }
                })
                .or_insert(&pkg.cpv.version);
        }
        let mut pending = Vec::new();
        for (cpn, items) in &self.uncached_by_cpn {
            let Some(min_ver) = min_installed.get(cpn) else {
                continue;
            };
            for item in items {
                if item.cpv.version > **min_ver {
                    pending.push(item.clone());
                }
            }
        }
        if pending.is_empty() {
            return;
        }
        let Ok(out) = hydrator.hydrate(config, &pending) else {
            return;
        };
        if out.packages.is_empty() {
            return;
        }
        let hydrated: std::collections::HashSet<(Cpv, String)> = out
            .packages
            .iter()
            .map(|p| (p.cpv.clone(), p.repo.clone()))
            .collect();
        self.uncached_by_cpn.retain(|_, items| {
            items.retain(|u| !hydrated.contains(&(u.cpv.clone(), u.repo.clone())));
            !items.is_empty()
        });
        self.insert_packages(out.packages);
    }
}

enum LoadMode<'a> {
    Full,
    Summary,
    Query {
        exact_cpn: Option<&'a Cpn>,
        bare_name: Option<&'a str>,
    },
}

enum CachedRepoHit {
    Payload(snapshot::SnapshotPayload),
    Query(snapshot::SnapshotQueryPayload),
}

fn matches_query(cpn: &Cpn, exact_cpn: Option<&Cpn>, bare_name: Option<&str>) -> bool {
    if let Some(target) = exact_cpn {
        cpn == target
    } else if let Some(name) = bare_name {
        cpn.package == name
    } else {
        false
    }
}

/// Loads ebuild metadata for every repository in `config` in parallel using
/// `std::thread::scope`.
///
/// **Strictly read-only:** never creates or mutates `repo-index-*.bin` or
/// `<config_root>/var/cache/mortis/`. Repositories providing
/// `<repo>/metadata/md5-cache` hit any valid pre-warmed columnar binary
/// snapshot created by [`warm_repo_cache`] or [`warm_repo_snapshot`] (bypassed
/// when `MORTIS_NO_REPO_CACHE=1`), falling back to a parallel `md5-cache` scan
/// on miss. Repositories without `md5-cache` (common on overlays) walk
/// `<repo>/<cat>/<pn>/<pf>.ebuild`, load fresh
/// `/var/cache/edb/dep/<repo_location>` entries (verified by `_md5_` or mtime
/// fallback), and record missing or stale ebuilds in
/// [`RepoIndex::uncached_by_cpn`] for lazy hydration via [`EbuildHydrator`].
pub fn load_repos(config: &PortageConfig) -> Result<RepoIndex, StoreError> {
    load_repos_inner(config, LoadMode::Full).map(|(index, _)| index)
}

/// Loads summary ebuild metadata (`cpv`, `cpn`, `repo`, `slot`, `keywords`,
/// `description`) across all repositories for fast search queries.
///
/// **Strictly read-only:** on a pre-warmed snapshot hit, reads ONLY the
/// header, metadata, and hot summary chunks in parallel (skipping cold detail
/// chunks completely), leaving cold fields (`eapi`, `iuse`, dependency strings,
/// `homepage`, `license`, etc.) empty. On a snapshot miss or for uncached
/// overlays, falls back seamlessly to a read-only parallel scan without
/// writing any snapshot files.
pub fn load_repos_summary(config: &PortageConfig) -> Result<RepoIndex, StoreError> {
    load_repos_inner(config, LoadMode::Summary).map(|(index, _)| index)
}

/// Loads full [`RepoPkg`] metadata only for packages matching `exact_cpn` (when
/// `Some`) or `bare_name` (when `exact_cpn` is `None` and `bare_name` is
/// `Some`), while also returning all repository CPNs in
/// [`ShowRepoLoad::all_cpns`] for fuzzy suggestions.
///
/// **Strictly read-only:** on a pre-warmed snapshot hit, reads ONLY the
/// header, metadata, TOCs, and the specific hot + cold chunk(s) containing
/// matching packages. On a snapshot miss or for uncached overlays, falls back
/// seamlessly to a read-only scan without writing any snapshot files.
pub fn load_repos_for_query(
    config: &PortageConfig,
    exact_cpn: Option<&Cpn>,
    bare_name: Option<&str>,
) -> Result<ShowRepoLoad, StoreError> {
    let (index, all_cpns) = load_repos_inner(
        config,
        LoadMode::Query {
            exact_cpn,
            bare_name,
        },
    )?;
    Ok(ShowRepoLoad { index, all_cpns })
}

fn load_repos_inner(
    config: &PortageConfig,
    mode: LoadMode<'_>,
) -> Result<(RepoIndex, Vec<Cpn>), StoreError> {
    let allowed_categories: Option<BTreeSet<String>> = load_configured_categories(config)?;
    let cache_enabled =
        !snapshot::repo_cache_disabled() && !config.config_root.as_os_str().is_empty();
    let mut work = Vec::new();
    let mut warnings = Vec::new();
    let mut cached_repos: Vec<Option<CachedRepoHit>> =
        (0..config.repos.len()).map(|_| None).collect();
    let mut fast_repo_orders: Vec<usize> = Vec::new();
    let mut fast_tree_repos: Vec<String> = Vec::new();
    let mut repo_freshness_meta: HashMap<String, RepoFreshnessMeta> = HashMap::new();
    let mut needs_cat_filter = false;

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
                if let Some(fp) = fp {
                    if let Some(allowed) = allowed_categories.as_ref()
                        && !fp
                            .md5_cache_categories
                            .iter()
                            .all(|(cat, _)| allowed.contains(cat))
                    {
                        needs_cat_filter = true;
                    }
                    let hit = match mode {
                        LoadMode::Full => {
                            snapshot::read_snapshot(&config.config_root, &fp, &repo.location)
                                .map(CachedRepoHit::Payload)
                        }
                        LoadMode::Summary => snapshot::read_snapshot_summary(
                            &config.config_root,
                            &fp,
                            &repo.location,
                        )
                        .map(CachedRepoHit::Payload),
                        LoadMode::Query {
                            exact_cpn,
                            bare_name,
                        } => snapshot::read_snapshot_for_query(
                            &config.config_root,
                            &fp,
                            &repo.location,
                            exact_cpn,
                            bare_name,
                        )
                        .map(CachedRepoHit::Query),
                    };
                    if let Some(hit) = hit {
                        cached_repos[repo_order] = Some(hit);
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
                } else {
                    let cats = list_subdirs(&md5_cache, false)?;
                    for (category, cat_cache_dir) in cats {
                        if allowed_categories
                            .as_ref()
                            .is_some_and(|allowed| !allowed.contains(&category))
                        {
                            continue;
                        }
                        work.push(CategoryWork {
                            repo_order,
                            repo_name: repo.name.clone(),
                            category,
                            mode: ScanMode::Md5Cache { cat_cache_dir },
                        });
                    }
                }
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
                    work.push(CategoryWork {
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

    let collected = run_parallel_scan(&work);

    let est_pkgs: usize = if matches!(mode, LoadMode::Query { .. }) {
        cached_repos
            .iter()
            .flatten()
            .map(|h| match h {
                CachedRepoHit::Payload(p) => p.packages.len(),
                CachedRepoHit::Query(q) => q.packages.len(),
            })
            .sum()
    } else {
        cached_repos
            .iter()
            .flatten()
            .map(|h| match h {
                CachedRepoHit::Payload(p) => p.packages.len(),
                CachedRepoHit::Query(q) => q.packages.len(),
            })
            .sum::<usize>()
            + collected.iter().map(|c| c.packages.len()).sum::<usize>()
    };
    let mut packages = Vec::with_capacity(est_pkgs);
    let mut all_cpns = Vec::new();
    let mut uncached_by_cpn: HashMap<Cpn, Vec<UncachedEbuild>> = HashMap::new();
    let mut chunks_iter = collected.into_iter().peekable();

    for (repo_order, _repo) in config.repos.iter().enumerate() {
        if let Some(hit) = cached_repos[repo_order].take() {
            match hit {
                CachedRepoHit::Payload(mut payload) => {
                    packages.append(&mut payload.packages);
                    warnings.extend(payload.warnings);
                }
                CachedRepoHit::Query(mut payload) => {
                    packages.append(&mut payload.packages);
                    all_cpns.extend(payload.all_cpns);
                    warnings.extend(payload.warnings);
                }
            }
            continue;
        }

        if let LoadMode::Query {
            exact_cpn,
            bare_name,
        } = mode
        {
            while let Some(chunk) = chunks_iter.next_if(|c| c.repo_order == repo_order) {
                for pkg in chunk.packages {
                    all_cpns.push(pkg.cpn.clone());
                    if matches_query(&pkg.cpn, exact_cpn, bare_name) {
                        packages.push(pkg);
                    }
                }
                for item in chunk.uncached {
                    let cpn = item.cpv.cpn();
                    all_cpns.push(cpn.clone());
                    if matches_query(&cpn, exact_cpn, bare_name) {
                        uncached_by_cpn.entry(cpn).or_default().push(item);
                    }
                }
                warnings.extend(chunk.warnings);
            }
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
        if matches!(mode, LoadMode::Query { .. }) {
            filter_cpns_by_categories(&mut all_cpns, allowed_categories.as_ref());
        }
    }

    let mut index = RepoIndex::from_packages(packages);
    index.uncached_by_cpn = uncached_by_cpn;
    index.warnings = warnings;
    index.fast_tree_repos = fast_tree_repos;
    index.repo_freshness_meta = repo_freshness_meta;
    index.allowed_categories = Some(allowed_categories.clone());

    if !fast_repo_orders.is_empty() {
        let (filter, extra_cpns) = match mode {
            LoadMode::Full | LoadMode::Summary => (DepOverlayFilter::All, None),
            LoadMode::Query {
                exact_cpn,
                bare_name,
            } => (
                DepOverlayFilter::Query {
                    exact_cpn,
                    bare_name,
                },
                Some(&mut all_cpns),
            ),
        };
        overlay_dep_cache_for_repos(
            config,
            &fast_repo_orders,
            filter,
            allowed_categories.as_ref(),
            &mut index,
            extra_cpns,
        );
    }

    if matches!(mode, LoadMode::Query { .. }) {
        all_cpns.sort();
        all_cpns.dedup();
    }

    Ok((index, all_cpns))
}

/// Explicitly warms (writes or refreshes) compact columnar binary snapshots
/// under `<config.config_root>/var/cache/mortis/` for every configured
/// repository eligible for the fast `md5-cache` path (skipping volatile
/// overlays and non-`md5-dict` repos).
///
/// This is the Phase-0 counterpart to the strictly read-only [`load_repos`],
/// [`load_repos_summary`], and [`load_repos_for_query`] loaders. Returns the
/// number of repositories whose binary snapshot was written cleanly.
pub fn warm_repo_cache(config: &PortageConfig) -> Result<usize, StoreError> {
    warm_repo_caches_for(config, None)
}

/// Like [`warm_repo_cache`], optionally restricting warming to repository names
/// in `only_repos` (skipping unrelated repositories BEFORE inspecting their
/// filesystem state or computing fingerprints).
pub fn warm_repo_caches_for(
    config: &PortageConfig,
    only_repos: Option<&HashSet<String>>,
) -> Result<usize, StoreError> {
    if snapshot::repo_cache_disabled() || config.config_root.as_os_str().is_empty() {
        return Ok(0);
    }
    if only_repos.is_some_and(HashSet::is_empty) {
        return Ok(0);
    }
    if !snapshot::can_write_snapshot_root(&config.config_root) {
        return Ok(0);
    }
    let allowed_categories = load_configured_categories(config)?;
    let mut warmed = 0usize;
    for repo in &config.repos {
        if let Some(filter) = only_repos
            && !filter.contains(&repo.name)
        {
            continue;
        }
        if let RepoFastDecision::Fast {
            md5_cache,
            fp: Some(fp),
            ..
        } = inspect_repo_fast_path(config, repo, allowed_categories.as_ref(), true)?
            && warm_repo_snapshot_from_fp(&config.config_root, repo, &md5_cache, &fp)
        {
            warmed += 1;
        }
    }
    Ok(warmed)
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
    let Some(md5_cache) = pregen_md5_cache_dir(repo) else {
        return Ok(false);
    };
    if !snapshot::can_write_snapshot_root(config_root) {
        return Ok(false);
    }

    let fp = snapshot::compute_fingerprint(repo, &md5_cache)?;
    Ok(warm_repo_snapshot_from_fp(
        config_root,
        repo,
        &md5_cache,
        &fp,
    ))
}

fn warm_repo_snapshot_from_fp(
    config_root: &Path,
    repo: &RepoConfig,
    md5_cache: &Path,
    fp: &snapshot::RepoFingerprint,
) -> bool {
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
        return false;
    }

    snapshot::write_snapshot(config_root, fp, &repo.location, &packages, &warnings)
}

/// Loads live repository metadata only for the specific `(cpv, repo_name)`
/// queries (e.g. installed VDB packages for `depclean --dynamic-deps=y`) in
/// parallel without walking full repository trees.
///
/// Validates `_md5_` freshness on fast `md5-cache` repositories (checking
/// `/var/cache/edb/dep` first), and when `hydrator` is `Some`, hydrates any
/// stale or uncached on-disk `.ebuild`s in a single batched call.
pub fn load_repo_pkgs_for_vdb(
    config: &PortageConfig,
    queries: &[(Cpv, String)],
    hydrator: Option<&dyn EbuildHydrator>,
) -> HashMap<usize, RepoPkg> {
    vdb_lookup::load_repo_pkgs_for_vdb(config, queries, hydrator)
}
