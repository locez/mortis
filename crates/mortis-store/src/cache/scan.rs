//! Disk scanners and `KEY=VALUE` parsers for `metadata/md5-cache` and
//! `/var/cache/edb/dep` overlay trees.

use std::collections::{BTreeSet, HashMap};
use std::ffi::CString;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::SystemTime;

use mortis_pms::{Cpv, Slot, parse_iuse, parse_keywords};

use crate::config::{PortageConfig, RepoConfig, join_under};
use crate::digest::HashAlgo;
use crate::hooks::is_effective_root;
use crate::{StoreError, read_file_capped};

use super::{RepoPkg, UncachedEbuild};

const NON_CATEGORY_DIRS: [&str; 5] = ["metadata", "profiles", "eclass", "licenses", "scripts"];
/// Upper bound for individual `md5-cache`, `/var/cache/edb/dep`, `.ebuild`, and
/// `.eclass` files read into memory (16 MiB).
pub(super) const MAX_CACHE_FILE_BYTES: u64 = 16 * 1024 * 1024;

pub(super) enum ScanMode {
    /// Fast path: `<repo>/metadata/md5-cache/<cat>/<pf>` (zero `.ebuild` walks).
    Md5Cache { cat_cache_dir: PathBuf },
    /// Validated tree walk: `<repo>/<cat>/<pn>/<pf>.ebuild`, checking
    /// `/var/cache/edb/dep` and optional pre-generated `metadata/md5-cache`
    /// with `_md5_` + `_eclasses_` (or mtime fallback) freshness verification.
    OverlayTree {
        repo_location: PathBuf,
        cat_dir: PathBuf,
        dep_cache_roots: Vec<PathBuf>,
        pregen_md5_cache: Option<PathBuf>,
        eclass_dirs: Vec<PathBuf>,
    },
}

pub(super) struct CategoryWork {
    pub(super) repo_order: usize,
    pub(super) repo_name: String,
    pub(super) category: String,
    pub(super) mode: ScanMode,
}

pub(super) struct CatChunk {
    pub(super) repo_order: usize,
    pub(super) category: String,
    pub(super) packages: Vec<RepoPkg>,
    pub(super) uncached: Vec<UncachedEbuild>,
    pub(super) warnings: Vec<String>,
    pub(super) had_io_error: bool,
}

/// Returns `true` when `repo`'s `cache-formats` permits reading `md5-dict`
/// (`metadata/md5-cache`).
pub(super) fn md5_dict_allowed(repo: &RepoConfig) -> bool {
    repo.cache_formats.is_empty() || repo.cache_formats.iter().any(|f| f == "md5-dict")
}

/// Returns `<repo>/metadata/md5-cache` when `md5-dict` is allowed and the
/// directory exists on disk.
pub(super) fn pregen_md5_cache_dir(repo: &RepoConfig) -> Option<PathBuf> {
    if !md5_dict_allowed(repo) {
        return None;
    }
    let dir = repo.location.join("metadata/md5-cache");
    dir.is_dir().then_some(dir)
}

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

fn eclass_dir_newer_than(eclass_dir: &Path, ref_mtime: SystemTime) -> bool {
    let Ok(dir_meta) = fs::metadata(eclass_dir) else {
        return false;
    };
    if !dir_meta.is_dir() {
        return false;
    }
    if dir_meta.modified().is_ok_and(|m| m > ref_mtime) {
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
            .and_then(|m| m.modified())
            .is_ok_and(|m| m > ref_mtime)
        {
            return true;
        }
    }
    false
}

/// Returns `(has_cat_dirs, has_any_ebuild)` for `repo.location`:
/// - `has_cat_dirs`: at least one non-metadata category subdirectory exists.
/// - `has_any_ebuild`: at least one on-disk `.ebuild` file exists (short-circuits
///   on the very first `.ebuild` found, ~10µs on real trees; `false` on synthetic
///   `md5-cache`-only or `Manifest`-only test fixtures).
pub(super) fn repo_tree_presence(repo: &RepoConfig) -> (bool, bool) {
    let Ok(cats) = list_subdirs(&repo.location, true) else {
        return (false, false);
    };
    if cats.is_empty() {
        return (false, false);
    }
    let has_ebuild = cats.iter().any(|(_, dir)| cat_has_ebuild(dir));
    (true, has_ebuild)
}

/// Returns `true` when `repo.location` has at least one on-disk `.ebuild` file
/// (distinguishing real ebuild trees from synthetic `md5-cache`-only or
/// `Manifest`-only test fixtures).
pub(super) fn repo_has_on_disk_tree(repo: &RepoConfig) -> bool {
    repo_tree_presence(repo).1
}

/// Decides whether `repo` can safely use the fast snapshot / `md5-cache`-only
/// path without walking `.ebuild` files.
///
/// Preserves the fast snapshot path for:
/// - synthetic `md5-cache`-only repos with zero on-disk `.ebuild` files, and
/// - clean non-volatile main repositories (`::gentoo`) without
///   `eclass-overrides`, missing `md5-cache` categories, or newer `eclass/`
///   edits across the repository or its direct masters (fresh `/var/cache/edb/dep`
///   overrides are overlaid directly after snapshot read/write and per-CPN
///   `_md5_` + `_eclasses_` staleness, ghost deletion, and newly added `.ebuild`
///   discovery run lazily on touched CPNs).
///
/// Overlays, explicitly `volatile = yes` repositories, repositories with
/// `eclass-overrides`, and repositories with partial/stale `md5-cache` or
/// disallowed `cache-formats` walk `.ebuild` files via [`ScanMode::OverlayTree`]
/// and validate `_md5_` + `_eclasses_` against `/var/cache/edb/dep` and
/// `metadata/md5-cache`.
pub(super) fn use_fast_md5_cache(
    config: &PortageConfig,
    repo: &RepoConfig,
    allowed_categories: Option<&BTreeSet<String>>,
) -> bool {
    let Some(md5_cache) = pregen_md5_cache_dir(repo) else {
        return false;
    };
    let Ok(mut repo_cats) = list_subdirs(&repo.location, true) else {
        return true;
    };
    if let Some(allowed) = allowed_categories {
        repo_cats.retain(|(cat, _)| allowed.contains(cat));
    }
    if repo_cats.is_empty() {
        return true;
    }

    let is_clean_main = repo.volatile != Some(true)
        && repo.eclass_overrides.is_empty()
        && ((!config.main_repo.is_empty() && repo.name == config.main_repo) || repo.priority < 0);
    if !is_clean_main {
        return !repo_cats.iter().any(|(_, dir)| cat_has_ebuild(dir));
    }

    // Partial `md5-cache`: any on-disk category with ebuilds absent from `md5-cache`
    // forces `.ebuild` walk + freshness validation.
    for (cat, dir) in &repo_cats {
        if !md5_cache.join(cat).is_dir() && cat_has_ebuild(dir) {
            return false;
        }
    }

    let ts_mtime = fs::metadata(repo.location.join("metadata/timestamp.chk"))
        .and_then(|m| m.modified())
        .ok();
    // If any `eclass/` directory in `[repo, direct masters...]` (or any
    // `.eclass` file inside it) was modified after `metadata/timestamp.chk`,
    // fall back to `OverlayTree` so `_eclasses_` freshness validation catches
    // stale `md5-cache` entries immediately.
    if let Some(ts_t) = ts_mtime {
        for ec_dir in resolve_eclass_dirs(repo, &config.repos) {
            if eclass_dir_newer_than(&ec_dir, ts_t) {
                return false;
            }
        }
    }

    true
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
pub(super) fn resolve_eclass_dirs(repo: &RepoConfig, all_repos: &[RepoConfig]) -> Vec<PathBuf> {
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

#[derive(Debug, Clone)]
pub(super) struct EclassMeta {
    md5: String,
    mtime: i64,
}

pub(super) fn run_parallel_scan(work: &[CategoryWork]) -> Vec<CatChunk> {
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
                let mut eclass_cache: HashMap<(usize, String), Option<EclassMeta>> = HashMap::new();
                loop {
                    let i = next_idx.fetch_add(1, Ordering::Relaxed);
                    let Some(job) = work.get(i) else {
                        break;
                    };
                    let (packages, uncached, warnings, had_io_error) =
                        scan_category(job, &mut eclass_cache);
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

pub(super) fn list_subdirs(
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

pub(super) fn is_entry_file(e: &fs::DirEntry) -> bool {
    e.file_type()
        .is_ok_and(|t| t.is_file() || (t.is_symlink() && e.path().is_file()))
}

#[allow(unsafe_code)]
fn first_existing_writable(path: &Path) -> bool {
    let mut cur = Some(path);
    while let Some(p) = cur {
        if p.exists() {
            let Ok(c) = CString::new(p.as_os_str().as_bytes()) else {
                return false;
            };
            // SAFETY: `c` is a valid NUL-terminated path pointer.
            return unsafe { libc::access(c.as_ptr(), libc::W_OK) } == 0;
        }
        cur = p.parent();
    }
    false
}

/// Resolves the ordered list of `/var/cache/edb/dep` base directories matching
/// Portage `portage/package/ebuild/config.py:1114-1129`:
/// - When `PORTAGE_DEPCACHEDIR` is explicitly set (in `env_overrides` or
///   `vars`), searches ONLY that directory.
/// - Otherwise defaults to host `<host_eprefix>/var/cache/edb/dep` (using
///   `PORTAGE_OVERRIDE_EPREFIX` when set, else `/`), while also consulting
///   `<eroot>/var/cache/edb/dep` (prioritized first in unprivileged `ROOT != /`
///   mode when host dep-cache is not writable, matching Portage's unprivileged
///   fallback, and as a read-only fallback otherwise).
pub(super) fn resolve_dep_cache_bases(config: &PortageConfig) -> Vec<PathBuf> {
    if let Some(explicit) = config
        .env_overrides
        .get("PORTAGE_DEPCACHEDIR")
        .or_else(|| config.vars.get("PORTAGE_DEPCACHEDIR"))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        return vec![PathBuf::from(explicit)];
    }

    let host_dep_base = match config
        .env_overrides
        .get("PORTAGE_OVERRIDE_EPREFIX")
        .map(|s| s.trim().trim_matches('/'))
        .filter(|s| !s.is_empty())
    {
        Some(pfx) => PathBuf::from(format!("/{pfx}/var/cache/edb/dep")),
        None => PathBuf::from("/var/cache/edb/dep"),
    };

    let eroot = config.eroot();
    let eroot_dep_base = (!eroot.as_os_str().is_empty())
        .then(|| join_under(&eroot, "var/cache/edb/dep"))
        .filter(|p| p != &host_dep_base);

    let mut bases = Vec::with_capacity(2);
    let prefer_eroot = eroot_dep_base.is_some()
        && !is_effective_root()
        && config.root != Path::new("/")
        && !first_existing_writable(&host_dep_base);
    if prefer_eroot {
        if let Some(eroot_base) = eroot_dep_base {
            bases.push(eroot_base);
        }
        bases.push(host_dep_base);
    } else {
        bases.push(host_dep_base);
        if let Some(eroot_base) = eroot_dep_base {
            bases.push(eroot_base);
        }
    }
    bases
}

pub(super) fn resolve_dep_cache_roots(config: &PortageConfig, repo: &RepoConfig) -> Vec<PathBuf> {
    let orig_rel = repo.location.to_string_lossy();
    let orig_trimmed = orig_rel.trim_start_matches('/');
    let canon = fs::canonicalize(&repo.location).ok();
    let canon_rel = canon.as_ref().map(|p| p.to_string_lossy().into_owned());

    let mut out = Vec::new();
    for dep_base in resolve_dep_cache_bases(config) {
        let orig_candidate = dep_base.join(orig_trimmed);
        if orig_candidate.is_dir() && !out.contains(&orig_candidate) {
            out.push(orig_candidate);
        }
        if let Some(ref c_rel) = canon_rel {
            let canon_candidate = dep_base.join(c_rel.trim_start_matches('/'));
            if canon_candidate.is_dir() && !out.contains(&canon_candidate) {
                out.push(canon_candidate);
            }
        }
    }
    out
}

fn scan_category(
    job: &CategoryWork,
    eclass_cache: &mut HashMap<(usize, String), Option<EclassMeta>>,
) -> (Vec<RepoPkg>, Vec<UncachedEbuild>, Vec<String>, bool) {
    match &job.mode {
        ScanMode::Md5Cache { cat_cache_dir } => {
            let (pkgs, warns, had_io_error) = scan_md5_cache_category(job, cat_cache_dir);
            (pkgs, Vec::new(), warns, had_io_error)
        }
        ScanMode::OverlayTree {
            repo_location,
            cat_dir,
            dep_cache_roots,
            pregen_md5_cache,
            eclass_dirs,
        } => {
            let (pkgs, uncached, warns) = scan_overlay_category(
                job,
                repo_location,
                cat_dir,
                dep_cache_roots,
                pregen_md5_cache.as_deref(),
                eclass_dirs,
                eclass_cache,
            );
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
        let bytes = match read_file_capped(&path, MAX_CACHE_FILE_BYTES, "md5-cache") {
            Ok(b) => b,
            Err(e) => {
                had_io_error = true;
                warnings.push(format!("failed to read cache file {}: {e}", path.display()));
                continue;
            }
        };
        let text = String::from_utf8_lossy(&bytes);
        match parse_md5_cache_entry(&cpv, &job.repo_name, &text) {
            Ok(pkg) => pkgs.push(pkg),
            Err(reason) => warnings.push(format!("skipping {}: {reason}", path.display())),
        }
    }
    pkgs.sort_by(|a, b| {
        a.cpn
            .cmp(&b.cpn)
            .then_with(|| a.cpv.cmp(&b.cpv))
            .then_with(|| a.cpv.version.as_str().cmp(b.cpv.version.as_str()))
    });
    (pkgs, warnings, had_io_error)
}

fn scan_overlay_category(
    job: &CategoryWork,
    repo_location: &Path,
    cat_dir: &Path,
    dep_cache_roots: &[PathBuf],
    pregen_md5_cache: Option<&Path>,
    eclass_dirs: &[PathBuf],
    eclass_cache: &mut HashMap<(usize, String), Option<EclassMeta>>,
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
            let repo_order = job.repo_order;
            let mut loaded_fresh = false;
            for cache_root in dep_cache_roots
                .iter()
                .map(PathBuf::as_path)
                .chain(pregen_md5_cache)
            {
                let cache_path = cache_root.join(&job.category).join(&pf);
                let Ok(cache_bytes) =
                    read_file_capped(&cache_path, MAX_CACHE_FILE_BYTES, "dep-cache")
                else {
                    continue;
                };
                let text = String::from_utf8_lossy(&cache_bytes);
                if is_cache_fresh(&cache_path, &text, &ebuild_path, eclass_dirs, |name| {
                    lookup_eclass_meta(
                        eclass_cache,
                        (repo_order, name.to_owned()),
                        name,
                        eclass_dirs,
                    )
                }) {
                    match parse_md5_cache_entry(&cpv, &job.repo_name, &text) {
                        Ok(pkg) => pkgs.push(pkg),
                        Err(reason) => {
                            warnings.push(format!("skipping {}: {reason}", cache_path.display()));
                        }
                    }
                    loaded_fresh = true;
                    break;
                }
            }
            if loaded_fresh {
                continue;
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

fn is_valid_eclass_name(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains(['/', '\\', '\0'])
}

pub(super) fn lookup_eclass_meta<K: Eq + std::hash::Hash>(
    cache: &mut HashMap<K, Option<EclassMeta>>,
    key: K,
    name: &str,
    eclass_dirs: &[PathBuf],
) -> Option<EclassMeta> {
    if !is_valid_eclass_name(name) {
        return None;
    }
    if let Some(cached) = cache.get(&key) {
        return cached.clone();
    }
    let fname = format!("{name}.eclass");
    let computed = eclass_dirs.iter().find_map(|dir| {
        let p = dir.join(&fname);
        let bytes = read_file_capped(&p, MAX_CACHE_FILE_BYTES, "eclass").ok()?;
        let meta = fs::metadata(&p).ok()?;
        Some(EclassMeta {
            md5: HashAlgo::Md5.hex_digest(&bytes),
            mtime: meta.mtime(),
        })
    });
    cache.insert(key, computed.clone());
    computed
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EclassCheck<'a> {
    Md5(&'a str),
    Mtime(i64),
}

/// Extracts `_md5_` (decoded 16-byte digest) and raw `_eclasses_` value from
/// a `md5-cache` or `/var/cache/edb/dep` text blob without parsing full ebuild
/// metadata fields.
pub(super) fn extract_md5_and_eclasses(cache_text: &str) -> (Option<[u8; 16]>, Option<&str>) {
    let mut md5 = None;
    let mut eclasses = None;
    for line in cache_text.lines() {
        if let Some(v) = line.strip_prefix("_md5_=") {
            let v = v.trim();
            if !v.is_empty() {
                md5 = parse_md5_hex(v);
            }
        } else if let Some(v) = line.strip_prefix("_eclasses_=") {
            let v = v.trim();
            if !v.is_empty() {
                eclasses = Some(v);
            }
        }
    }
    (md5, eclasses)
}

/// Validates a raw `_eclasses_=` value against on-disk `.eclass` files across
/// `eclass_dirs` (highest precedence first: `[eclass-overrides..., repo, direct masters...]`).
pub(super) fn validate_eclasses_raw(
    raw_eclasses: &str,
    eclass_dirs: &[PathBuf],
    mut get_eclass_meta: impl FnMut(&str) -> Option<EclassMeta>,
) -> bool {
    let Some(entries) = parse_eclasses_entries(raw_eclasses) else {
        return false;
    };
    for (name, check) in entries {
        if eclass_dirs.is_empty() {
            return false;
        }
        let Some(actual) = get_eclass_meta(name) else {
            return false;
        };
        let matched = match check {
            EclassCheck::Md5(expected_md5) => expected_md5.eq_ignore_ascii_case(&actual.md5),
            EclassCheck::Mtime(expected_mtime) => actual.mtime == expected_mtime,
        };
        if !matched {
            return false;
        }
    }
    true
}

pub(super) fn is_cache_fresh(
    cache_path: &Path,
    cache_text: &str,
    ebuild_path: &Path,
    eclass_dirs: &[PathBuf],
    get_eclass_meta: impl FnMut(&str) -> Option<EclassMeta>,
) -> bool {
    let mut cached_md5: Option<&str> = None;
    let mut cached_mtime: Option<Result<i64, ()>> = None;
    let mut cached_eclasses: Option<&str> = None;
    for line in cache_text.lines() {
        if let Some(v) = line.strip_prefix("_md5_=") {
            let v = v.trim();
            if !v.is_empty() {
                cached_md5 = Some(v);
            }
        } else if let Some(v) = line.strip_prefix("_mtime_=") {
            let v = v.trim();
            if !v.is_empty() {
                cached_mtime = Some(v.parse::<i64>().map_err(|_| ()));
            }
        } else if let Some(v) = line.strip_prefix("_eclasses_=") {
            let v = v.trim();
            if !v.is_empty() {
                cached_eclasses = Some(v);
            }
        }
    }

    let ebuild_fresh = if let Some(expected) = cached_md5 {
        read_file_capped(ebuild_path, MAX_CACHE_FILE_BYTES, "ebuild")
            .ok()
            .is_some_and(|bytes| expected.eq_ignore_ascii_case(&HashAlgo::Md5.hex_digest(&bytes)))
    } else if let Some(recorded) = cached_mtime {
        let Ok(recorded_mtime) = recorded else {
            return false;
        };
        fs::metadata(ebuild_path)
            .ok()
            .is_some_and(|m| m.mtime() == recorded_mtime)
    } else {
        let Ok(eb_mtime) = fs::metadata(ebuild_path).and_then(|m| m.modified()) else {
            return false;
        };
        let Ok(cache_mtime) = fs::metadata(cache_path).and_then(|m| m.modified()) else {
            return false;
        };
        eb_mtime <= cache_mtime
    };
    if !ebuild_fresh {
        return false;
    }

    if let Some(raw_eclasses) = cached_eclasses
        && !validate_eclasses_raw(raw_eclasses, eclass_dirs, get_eclass_meta)
    {
        return false;
    }
    true
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Parses a 32-hex-character MD5 digest (case-insensitive) into 16 raw bytes.
pub(super) fn parse_md5_hex(s: &str) -> Option<[u8; 16]> {
    let (pairs, rem) = s.as_bytes().as_chunks::<2>();
    if pairs.len() != 16 || !rem.is_empty() {
        return None;
    }
    let mut out = [0u8; 16];
    for (slot, &[hi, lo]) in out.iter_mut().zip(pairs) {
        *slot = (hex_nibble(hi)? << 4) | hex_nibble(lo)?;
    }
    Some(out)
}

fn is_md5_hex(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn parse_eclass_check(s: &str) -> Option<EclassCheck<'_>> {
    if is_md5_hex(s) {
        Some(EclassCheck::Md5(s))
    } else if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) {
        s.parse::<i64>().ok().map(EclassCheck::Mtime)
    } else {
        None
    }
}

/// Parses Portage `_eclasses_` entries supporting both 3-tuple `flat_hash`
/// (`/var/cache/edb/dep`: `name \t eclass_dir \t md5_or_mtime`) and 2-tuple
/// `md5-dict` (`metadata/md5-cache`: `name \t md5_or_mtime`) layouts per
/// `portage.cache.template`.
fn parse_eclasses_entries(raw: &str) -> Option<Vec<(&str, EclassCheck<'_>)>> {
    let tokens: Vec<&str> = if raw.contains('\t') {
        raw.split('\t').collect()
    } else {
        raw.split_ascii_whitespace().collect()
    };
    if tokens.is_empty() {
        return Some(Vec::new());
    }
    let (triples, rem3) = tokens.as_chunks::<3>();
    if rem3.is_empty() {
        let mut parsed = Vec::with_capacity(triples.len());
        let mut ok = true;
        for &[name, mid, val] in triples {
            if parse_eclass_check(mid).is_some() {
                ok = false;
                break;
            }
            let Some(check) = parse_eclass_check(val) else {
                ok = false;
                break;
            };
            parsed.push((name, check));
        }
        if ok {
            return Some(parsed);
        }
    }
    let (pairs, rem2) = tokens.as_chunks::<2>();
    if rem2.is_empty() {
        let mut parsed = Vec::with_capacity(pairs.len());
        for &[name, val] in pairs {
            let check = parse_eclass_check(val)?;
            parsed.push((name, check));
        }
        return Some(parsed);
    }
    None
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
    let mut ebuild_md5 = None;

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
            "_md5_" => ebuild_md5 = parse_md5_hex(v.trim()),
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
        ebuild_md5,
    })
}
