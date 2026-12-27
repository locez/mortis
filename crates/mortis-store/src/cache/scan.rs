//! Disk scanners and `KEY=VALUE` parsers for `metadata/md5-cache` and
//! `/var/cache/edb/dep` overlay trees.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use mortis_pms::{Cpv, Slot, parse_iuse, parse_keywords};

use crate::StoreError;
use crate::config::{RepoConfig, join_under};
use crate::digest::HashAlgo;

use super::{RepoPkg, UncachedEbuild};

const NON_CATEGORY_DIRS: [&str; 5] = ["metadata", "profiles", "eclass", "licenses", "scripts"];

pub(super) enum ScanMode {
    /// Fast path: `<repo>/metadata/md5-cache/<cat>/<pf>` (zero `.ebuild` walks).
    Md5Cache { cat_cache_dir: PathBuf },
    /// Overlay path without `metadata/md5-cache`: walk `<repo>/<cat>/<pn>/<pf>.ebuild`
    /// and check `/var/cache/edb/dep` freshness (`_md5_` + `_eclasses_` or mtime fallback).
    OverlayTree {
        repo_location: PathBuf,
        cat_dir: PathBuf,
        dep_cache_roots: Vec<PathBuf>,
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

pub(super) enum RepoCacheRoot {
    Md5Cache(PathBuf),
    DepCache {
        roots: Vec<PathBuf>,
        eclass_dirs: Vec<PathBuf>,
    },
}

/// Resolves the ordered list of `eclass/` directories for `repo` and its
/// transitive `masters` (highest precedence first: `repo/eclass`, then
/// masters in reverse declaration order so later masters override earlier ones).
pub(super) fn resolve_eclass_dirs(repo: &RepoConfig, all_repos: &[RepoConfig]) -> Vec<PathBuf> {
    fn visit(
        repo: &RepoConfig,
        all_repos: &[RepoConfig],
        visited: &mut HashSet<String>,
        out: &mut Vec<PathBuf>,
    ) {
        if !visited.insert(repo.name.clone()) {
            return;
        }
        let dir = repo.location.join("eclass");
        if dir.is_dir() && !out.contains(&dir) {
            out.push(dir);
        }
        for master_name in repo.masters.iter().rev() {
            if let Some(master) = all_repos.iter().find(|r| &r.name == master_name) {
                visit(master, all_repos, visited, out);
            }
        }
    }

    let mut visited = HashSet::new();
    let mut out = Vec::new();
    visit(repo, all_repos, &mut visited, &mut out);
    out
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
                let mut eclass_md5_cache: HashMap<(usize, String), Option<String>> = HashMap::new();
                loop {
                    let i = next_idx.fetch_add(1, Ordering::Relaxed);
                    let Some(job) = work.get(i) else {
                        break;
                    };
                    let (packages, uncached, warnings, had_io_error) =
                        scan_category(job, &mut eclass_md5_cache);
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

pub(super) fn lookup_vdb_query(
    repo_map: &HashMap<&str, (&RepoConfig, RepoCacheRoot)>,
    cpv: &Cpv,
    repo_name: &str,
    eclass_md5_cache: &mut HashMap<(String, String), Option<String>>,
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
        RepoCacheRoot::DepCache { roots, eclass_dirs } => {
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
            is_cache_fresh(&cache_path, &text, &ebuild, eclass_dirs, |name| {
                lookup_eclass_md5(
                    eclass_md5_cache,
                    (repo_name.to_owned(), name.to_owned()),
                    name,
                    eclass_dirs,
                )
            })
            .then(|| parse_md5_cache_entry(cpv, repo_name, &text).ok())
            .flatten()
        }
    }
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

fn is_entry_file(e: &fs::DirEntry) -> bool {
    e.file_type()
        .is_ok_and(|t| t.is_file() || (t.is_symlink() && e.path().is_file()))
}

pub(super) fn resolve_dep_cache_roots(root: &Path, repo: &RepoConfig) -> Vec<PathBuf> {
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

fn scan_category(
    job: &CategoryWork,
    eclass_md5_cache: &mut HashMap<(usize, String), Option<String>>,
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
            eclass_dirs,
        } => {
            let (pkgs, uncached, warns) = scan_overlay_category(
                job,
                repo_location,
                cat_dir,
                dep_cache_roots,
                eclass_dirs,
                eclass_md5_cache,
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
    eclass_dirs: &[PathBuf],
    eclass_md5_cache: &mut HashMap<(usize, String), Option<String>>,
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
                let repo_order = job.repo_order;
                if is_cache_fresh(&cache_path, &text, &ebuild_path, eclass_dirs, |name| {
                    lookup_eclass_md5(
                        eclass_md5_cache,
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

fn lookup_eclass_md5<K: Eq + std::hash::Hash>(
    cache: &mut HashMap<K, Option<String>>,
    key: K,
    name: &str,
    eclass_dirs: &[PathBuf],
) -> Option<String> {
    if let Some(cached) = cache.get(&key) {
        return cached.clone();
    }
    let fname = format!("{name}.eclass");
    let computed = eclass_dirs.iter().find_map(|dir| {
        let p = dir.join(&fname);
        let bytes = fs::read(p).ok()?;
        Some(HashAlgo::Md5.hex_digest(&bytes))
    });
    cache.insert(key, computed.clone());
    computed
}

fn is_cache_fresh(
    cache_path: &Path,
    cache_text: &str,
    ebuild_path: &Path,
    eclass_dirs: &[PathBuf],
    mut get_eclass_md5: impl FnMut(&str) -> Option<String>,
) -> bool {
    let mut cached_md5: Option<&str> = None;
    let mut cached_eclasses: Option<&str> = None;
    for line in cache_text.lines() {
        if let Some(v) = line.strip_prefix("_md5_=") {
            let v = v.trim();
            if !v.is_empty() {
                cached_md5 = Some(v);
            }
        } else if let Some(v) = line.strip_prefix("_eclasses_=") {
            let v = v.trim();
            if !v.is_empty() {
                cached_eclasses = Some(v);
            }
        }
    }

    let ebuild_fresh = if let Some(expected) = cached_md5 {
        fs::read(ebuild_path)
            .ok()
            .is_some_and(|bytes| expected.eq_ignore_ascii_case(&HashAlgo::Md5.hex_digest(&bytes)))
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

    if let Some(raw_eclasses) = cached_eclasses {
        let Some(entries) = parse_eclasses_entries(raw_eclasses) else {
            return false;
        };
        for (name, expected_md5) in entries {
            if eclass_dirs.is_empty() {
                return false;
            }
            let Some(actual_md5) = get_eclass_md5(name) else {
                return false;
            };
            if !expected_md5.eq_ignore_ascii_case(&actual_md5) {
                return false;
            }
        }
    }
    true
}

fn is_md5_hex(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Parses Portage `_eclasses_` entries supporting both 3-tuple `flat_hash`
/// (`/var/cache/edb/dep`: `name \t eclass_dir \t md5`) and 2-tuple `md5-dict`
/// (`metadata/md5-cache`: `name \t md5`) layouts per `portage.cache.template`.
fn parse_eclasses_entries(raw: &str) -> Option<Vec<(&str, &str)>> {
    let tokens: Vec<&str> = if raw.contains('\t') {
        raw.split('\t').collect()
    } else {
        raw.split_ascii_whitespace().collect()
    };
    if tokens.is_empty() {
        return Some(Vec::new());
    }
    let (triples, rem3) = tokens.as_chunks::<3>();
    if rem3.is_empty()
        && triples
            .iter()
            .all(|[_, mid, md5]| !is_md5_hex(mid) && is_md5_hex(md5))
    {
        return Some(triples.iter().map(|&[name, _, md5]| (name, md5)).collect());
    }
    let (pairs, rem2) = tokens.as_chunks::<2>();
    if rem2.is_empty() && pairs.iter().all(|[_, md5]| is_md5_hex(md5)) {
        return Some(pairs.iter().map(|&[name, md5]| (name, md5)).collect());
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
