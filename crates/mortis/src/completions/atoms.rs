//! Fast parallel repository & VDB atom completion with 5-tier case-insensitive
//! fuzzy ranking (exact -> prefix -> segment -> substring -> subsequence).

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use mortis_store::fuzzy::{MatchTier, match_tier};

use super::Candidate;
use super::spec::{
    complete_repo_slot, complete_repo_version, complete_vdb_slot, complete_vdb_version,
};

/// Maximum dynamic atom completions emitted per invocation.
pub(super) const MAX_ATOMS: usize = 256;

/// Non-category top-level directories present in Gentoo ebuild repositories.
const IGNORED_REPO_DIRS: &[&str] = &[
    "distfiles",
    "eclass",
    "licenses",
    "metadata",
    "profiles",
    "scripts",
];

struct RankedHit {
    pkg_tier: u8,
    installed_rank: u8,
    cat_tier: u8,
    len_key: usize,
    cat: String,
    pkg: String,
    desc: String,
}

impl RankedHit {
    fn sort_key(&self) -> (u8, u8, u8, usize, &str, &str) {
        (
            self.pkg_tier,
            self.installed_rank,
            self.cat_tier,
            self.len_key,
            &self.cat,
            &self.pkg,
        )
    }

    fn into_candidate(self, op: &str) -> Candidate {
        Candidate::new(format!("{op}{}/{}", self.cat, self.pkg), self.desc)
    }
}

fn emit_ranked(op: &str, hits: Vec<RankedHit>) -> Vec<Candidate> {
    let (mut t03, mut t4): (Vec<_>, Vec<_>) = hits.into_iter().partition(|h| h.pkg_tier < 4);
    t03.sort_by(|a, b| a.sort_key().cmp(&b.sort_key()));
    let mut out: Vec<Candidate> = t03
        .into_iter()
        .take(MAX_ATOMS)
        .map(|h| h.into_candidate(op))
        .collect();
    if out.len() < MAX_ATOMS {
        t4.sort_by(|a, b| a.sort_key().cmp(&b.sort_key()));
        out.extend(
            t4.into_iter()
                .take(MAX_ATOMS - out.len())
                .map(|h| h.into_candidate(op)),
        );
    }
    out
}

fn emit_bare(
    op: &str,
    mut t01: Vec<RankedHit>,
    mid: Vec<Candidate>,
    mut t23: Vec<RankedHit>,
    mut t4: Vec<RankedHit>,
) -> Vec<Candidate> {
    t01.sort_by(|a, b| a.sort_key().cmp(&b.sort_key()));
    t23.sort_by(|a, b| a.sort_key().cmp(&b.sort_key()));
    let mut out: Vec<Candidate> = t01.into_iter().map(|h| h.into_candidate(op)).collect();
    out.extend(mid);
    out.extend(t23.into_iter().map(|h| h.into_candidate(op)));
    if out.len() < MAX_ATOMS {
        t4.sort_by(|a, b| a.sort_key().cmp(&b.sort_key()));
        out.extend(
            t4.into_iter()
                .take(MAX_ATOMS - out.len())
                .map(|h| h.into_candidate(op)),
        );
    }
    out.truncate(MAX_ATOMS);
    out
}

pub(super) fn valid_slash_parts(cat_part: &str, pkg_part: &str) -> bool {
    !cat_part.is_empty()
        && cat_part != "."
        && cat_part != ".."
        && !cat_part.contains('/')
        && !pkg_part.contains('/')
}

/// Splits a leading Gentoo version/blocker operator (`>=`, `=`, `~`, etc.).
pub(crate) fn split_atom_op(cur: &str) -> (&str, &str) {
    for op in ["!!", ">=", "<=", "=", ">", "<", "~", "!"] {
        if let Some(rest) = cur.strip_prefix(op) {
            return (op, rest);
        }
    }
    ("", cur)
}

/// Thin wrapper over [`mortis_store::fuzzy::match_tier`] returning `u8` rank (`0..=4`).
pub(super) fn fuzzy_tier(haystack: &str, query: &str) -> Option<u8> {
    match_tier(haystack, query).map(MatchTier::as_u8)
}

/// Splits a VDB `<pf>` directory name into `(pn, version)` per PMS 3.2.
pub(crate) fn split_pf(pf: &str) -> Option<(&str, &str)> {
    for (idx, _) in pf.match_indices('-') {
        if idx > 0 && is_pms_version(&pf[idx + 1..]) {
            return Some((&pf[..idx], &pf[idx + 1..]));
        }
    }
    None
}

fn is_pms_version(s: &str) -> bool {
    let core = match s.rsplit_once("-r") {
        Some((head, rev)) if !rev.is_empty() && rev.bytes().all(|b| b.is_ascii_digit()) => head,
        _ => s,
    };
    let b = core.as_bytes();
    let mut i = 0;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    if i == 0 {
        return false;
    }
    while i < b.len() && b[i] == b'.' {
        i += 1;
        let seg = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        if i == seg {
            return false;
        }
    }
    if i < b.len() && b[i].is_ascii_lowercase() {
        i += 1;
    }
    while i < b.len() && b[i] == b'_' {
        let rest = &core[i + 1..];
        let Some(klen) = ["alpha", "beta", "pre", "rc", "p"]
            .iter()
            .find(|&&kw| rest.starts_with(kw))
            .map(|kw| kw.len())
        else {
            return false;
        };
        i += 1 + klen;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
    }
    i == b.len()
}

/// Iterates non-hidden direct subdirectories of `dir` as `(name, path)`.
pub(super) fn dir_subdirs(dir: &Path) -> impl Iterator<Item = (String, PathBuf)> {
    fs::read_dir(dir)
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            if !e.file_type().is_ok_and(|ft| ft.is_dir()) {
                return None;
            }
            let name = e.file_name().to_str()?.to_owned();
            (!name.is_empty() && !name.starts_with('.')).then(|| (name, e.path()))
        })
}

/// Scans `<root>/var/db/pkg/<cat>/<pf>` into `(cat, pn) -> sorted versions` (`< 2 ms`).
fn scan_vdb_packages(root: &Path) -> BTreeMap<(String, String), Vec<String>> {
    let mut out: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
    for (cat, cat_path) in dir_subdirs(&root.join("var/db/pkg")) {
        for (pf, _) in dir_subdirs(&cat_path) {
            if pf.contains("-MERGING-") {
                continue;
            }
            if let Some((pn, ver)) = split_pf(&pf) {
                out.entry((cat.clone(), pn.to_owned()))
                    .or_default()
                    .insert(ver.to_owned());
            }
        }
    }
    out.into_iter()
        .map(|(k, vers)| (k, vers.into_iter().collect()))
        .collect()
}

fn vdb_desc(versions: &[String]) -> String {
    format!("installed: {}", versions.join(", "))
}

/// Fast `< 2 ms` VDB-only completion for `mortis prune` / `-c` / `--depclean`.
pub(super) fn complete_vdb_atoms(root: &Path, cur: &str) -> Vec<Candidate> {
    let (op, atom) = split_atom_op(cur);
    if let Some((cp, slot_pfx)) = atom.split_once(':')
        && cp.contains('/')
    {
        return complete_vdb_slot(root, op, cp, slot_pfx);
    }
    if let Some((cat_part, pkg_part)) = atom.split_once('/')
        && valid_slash_parts(cat_part, pkg_part)
        && pkg_part.contains('-')
    {
        let vers = complete_vdb_version(root, op, cat_part, pkg_part);
        if !vers.is_empty() {
            return vers;
        }
    }
    let pkgs = scan_vdb_packages(root);
    if pkgs.is_empty() {
        return Vec::new();
    }
    if atom.is_empty() {
        return pkgs
            .into_iter()
            .take(MAX_ATOMS)
            .map(|((cat, pn), vers)| Candidate::new(format!("{op}{cat}/{pn}"), vdb_desc(&vers)))
            .collect();
    }
    if let Some((cat_part, pkg_part)) = atom.split_once('/') {
        if !valid_slash_parts(cat_part, pkg_part) {
            return Vec::new();
        }
        let exact_cat = pkgs.keys().any(|(c, _)| c == cat_part);
        let mut hits = Vec::new();
        for ((cat, pn), vers) in &pkgs {
            let cat_tier = if exact_cat {
                if cat == cat_part { 0 } else { continue }
            } else if let Some(t) = fuzzy_tier(cat, cat_part) {
                t
            } else {
                continue;
            };
            let Some(pkg_tier) = (if pkg_part.is_empty() {
                Some(0)
            } else {
                fuzzy_tier(pn, pkg_part)
            }) else {
                continue;
            };
            hits.push(RankedHit {
                pkg_tier,
                installed_rank: 0,
                cat_tier,
                len_key: if pkg_part.is_empty() { 0 } else { pn.len() },
                cat: cat.clone(),
                pkg: pn.clone(),
                desc: vdb_desc(vers),
            });
        }
        return emit_ranked(op, hits);
    }

    let q = atom.to_ascii_lowercase();
    let (mut t01, mut mid, mut t23, mut t4) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for ((cat, pn), vers) in &pkgs {
        let make = |pkg_tier| RankedHit {
            pkg_tier,
            installed_rank: 0,
            cat_tier: 0,
            len_key: pn.len(),
            cat: cat.clone(),
            pkg: pn.clone(),
            desc: vdb_desc(vers),
        };
        match fuzzy_tier(pn, atom) {
            Some(t @ (0 | 1)) => t01.push(make(t)),
            Some(t @ (2 | 3)) => t23.push(make(t)),
            Some(4) => t4.push(make(4)),
            _ if cat.to_ascii_lowercase().starts_with(&q) => {
                mid.push(Candidate::new(format!("{op}{cat}/{pn}"), vdb_desc(vers)));
            }
            _ => {}
        }
    }
    emit_bare(op, t01, mid, t23, t4)
}

/// Smart parallel repository atom completion for `weave`/`upgrade`/`resolve`/`fetch`/`show`/`search`.
/// When `prioritize_installed` is true (`upgrade`, `show`), VDB-installed packages rank ahead
/// of uninstalled packages of the same match tier.
pub(super) fn complete_repo_atoms(
    config_root: &Path,
    root: &Path,
    overrides: &[(String, PathBuf)],
    cur: &str,
    prioritize_installed: bool,
) -> Vec<Candidate> {
    let (op, atom) = split_atom_op(cur);
    let repos = discover_repos(config_root, root, overrides);
    if repos.is_empty() {
        return Vec::new();
    }
    if let Some((cp, slot_pfx)) = atom.split_once(':')
        && cp.contains('/')
    {
        return complete_repo_slot(&repos, root, op, cp, slot_pfx);
    }
    if atom.is_empty() {
        let cats: BTreeSet<String> = collect_category_dirs(&repos)
            .into_iter()
            .map(|(_, cat, _)| cat)
            .collect();
        return cats
            .into_iter()
            .take(MAX_ATOMS)
            .map(|cat| Candidate::new(format!("{op}{cat}/"), "category"))
            .collect();
    }

    if let Some((cat_part, pkg_part)) = atom.split_once('/') {
        if valid_slash_parts(cat_part, pkg_part) && pkg_part.contains('-') {
            let vers = complete_repo_version(&repos, root, op, cat_part, pkg_part);
            if !vers.is_empty() {
                return vers;
            }
        }
        let installed: HashSet<(String, String)> = scan_vdb_packages(root).into_keys().collect();
        return complete_repo_with_slash(
            &repos,
            &installed,
            op,
            cat_part,
            pkg_part,
            prioritize_installed,
        );
    }
    let installed: HashSet<(String, String)> = scan_vdb_packages(root).into_keys().collect();

    let q = atom.to_ascii_lowercase();
    let cat_dirs = collect_category_dirs(&repos);
    let matching_cats: BTreeSet<String> = cat_dirs
        .iter()
        .filter(|(_, cat, _)| cat.to_ascii_lowercase().starts_with(&q))
        .map(|(_, cat, _)| cat.clone())
        .collect();
    let mid: Vec<Candidate> = matching_cats
        .into_iter()
        .map(|cat| Candidate::new(format!("{op}{cat}/"), "category"))
        .collect();

    let hits = parallel_scan_categories(&cat_dirs, |pkg| fuzzy_tier(pkg, atom));
    let (mut t01, mut t23, mut t4) = (Vec::new(), Vec::new(), Vec::new());
    for ((cat, pkg), (pkg_tier, repo)) in hits {
        let is_inst = installed.contains(&(cat.clone(), pkg.clone()));
        let desc = if is_inst {
            format!("{repo} [installed]")
        } else {
            repo
        };
        let hit = RankedHit {
            pkg_tier,
            installed_rank: u8::from(!(prioritize_installed && is_inst)),
            cat_tier: 0,
            len_key: pkg.len(),
            cat,
            pkg,
            desc,
        };
        match pkg_tier {
            0 | 1 => t01.push(hit),
            2 | 3 => t23.push(hit),
            _ => t4.push(hit),
        }
    }
    emit_bare(op, t01, mid, t23, t4)
}

fn complete_repo_with_slash(
    repos: &[(String, PathBuf)],
    installed: &HashSet<(String, String)>,
    op: &str,
    cat_part: &str,
    pkg_part: &str,
    prioritize_installed: bool,
) -> Vec<Candidate> {
    if !valid_slash_parts(cat_part, pkg_part) {
        return Vec::new();
    }
    let exact_dirs: Vec<(String, String, PathBuf)> = repos
        .iter()
        .filter_map(|(name, loc)| {
            let dir = loc.join(cat_part);
            dir.is_dir()
                .then(|| (name.clone(), cat_part.to_owned(), dir))
        })
        .collect();

    let mut cat_tiers: BTreeMap<String, u8> = BTreeMap::new();
    let dirs = if !exact_dirs.is_empty() {
        exact_dirs
    } else {
        let mut matched = Vec::new();
        for (repo, cat, path) in collect_category_dirs(repos) {
            if let Some(ct) = fuzzy_tier(&cat, cat_part) {
                cat_tiers
                    .entry(cat.clone())
                    .and_modify(|e| *e = (*e).min(ct))
                    .or_insert(ct);
                matched.push((repo, cat, path));
            }
        }
        matched
    };
    if dirs.is_empty() {
        return Vec::new();
    }

    let hits = parallel_scan_categories(&dirs, |pkg| {
        if pkg_part.is_empty() {
            Some(0)
        } else {
            fuzzy_tier(pkg, pkg_part)
        }
    });
    let ranked = hits
        .into_iter()
        .map(|((cat, pkg), (pkg_tier, repo))| {
            let cat_tier = cat_tiers.get(&cat).copied().unwrap_or(0);
            let is_inst = installed.contains(&(cat.clone(), pkg.clone()));
            let desc = if is_inst {
                format!("{repo} [installed]")
            } else {
                repo
            };
            RankedHit {
                pkg_tier,
                installed_rank: u8::from(!(prioritize_installed && is_inst)),
                cat_tier,
                len_key: if pkg_part.is_empty() { 0 } else { pkg.len() },
                cat,
                pkg,
                desc,
            }
        })
        .collect();
    emit_ranked(op, ranked)
}

fn collect_category_dirs(repos: &[(String, PathBuf)]) -> Vec<(String, String, PathBuf)> {
    let mut out = Vec::new();
    for (repo_name, repo_path) in repos {
        for (cat, path) in dir_subdirs(repo_path) {
            if !IGNORED_REPO_DIRS.contains(&cat.as_str()) {
                out.push((repo_name.clone(), cat, path));
            }
        }
    }
    out
}

/// Scans `cat_dirs` in parallel (`std::thread::scope`) returning `(cat, pkg) -> (tier, repo)`.
fn parallel_scan_categories<F>(
    cat_dirs: &[(String, String, PathBuf)],
    matcher: F,
) -> BTreeMap<(String, String), (u8, String)>
where
    F: Fn(&str) -> Option<u8> + Sync,
{
    let workers = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1)
        .min(8)
        .min(cat_dirs.len().max(1));
    let scan_slice = |slice: &[(String, String, PathBuf)]| {
        let mut local = Vec::new();
        for (repo, cat, dir) in slice {
            for (pkg, _) in dir_subdirs(dir) {
                if let Some(tier) = matcher(&pkg) {
                    local.push((cat.clone(), pkg, tier, repo.clone()));
                }
            }
        }
        local
    };

    let all_hits = if workers <= 1 || cat_dirs.len() < 8 {
        vec![scan_slice(cat_dirs)]
    } else {
        let chunk_size = cat_dirs.len().div_ceil(workers);
        std::thread::scope(|s| {
            let handles: Vec<_> = cat_dirs
                .chunks(chunk_size)
                .map(|chunk| s.spawn(|| scan_slice(chunk)))
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().unwrap_or_default())
                .collect()
        })
    };

    let mut merged: BTreeMap<(String, String), (u8, String)> = BTreeMap::new();
    for batch in all_hits {
        for (cat, pkg, tier, repo) in batch {
            merged
                .entry((cat, pkg))
                .and_modify(|cur| {
                    if tier < cur.0 {
                        *cur = (tier, repo.clone());
                    }
                })
                .or_insert((tier, repo));
        }
    }
    merged
}

/// Repository discovery reusing `mortis_store::config::load_sync_repos`
/// (reading `/usr/share/portage/config/repos.conf`, `etc/portage/repos.conf`,
/// and `--repo-override`), while suppressing host `/var/db/repos/gentoo`
/// fallback whenever `config_root != "/"`.
pub(super) fn discover_repo_configs(
    config_root: &Path,
    root: &Path,
    overrides: &[(String, PathBuf)],
) -> (String, Vec<mortis_store::config::RepoConfig>) {
    let is_host_root = config_root == Path::new("/");
    let local_etc = config_root.join("etc/portage/repos.conf");
    let local_global = config_root.join("usr/share/portage/config/repos.conf");
    let has_local_etc = local_etc.exists();
    let has_local_global = local_global.exists();

    if !is_host_root && !has_local_etc && !has_local_global {
        let repos: Vec<mortis_store::config::RepoConfig> = overrides
            .iter()
            .filter(|(_, p)| p.is_dir())
            .map(|(name, loc)| mortis_store::config::RepoConfig {
                name: name.clone(),
                location: loc.clone(),
                ..Default::default()
            })
            .collect();
        let main_repo = repos
            .first()
            .map(|r| r.name.clone())
            .unwrap_or_else(|| "gentoo".to_owned());
        return (main_repo, repos);
    }

    let opts = mortis_store::config::LoadOptions {
        config_root: config_root.to_path_buf(),
        root: root.to_path_buf(),
        repo_overrides: overrides.to_vec(),
        env_overrides: BTreeMap::new(),
    };
    let (main_repo, mut repos) = match mortis_store::config::load_sync_repos(&opts) {
        Ok((main, repos, _)) => (main, repos),
        Err(_) => ("gentoo".to_owned(), Vec::new()),
    };

    // Suppress implicit host `/usr/share/portage/config/repos.conf` fallback
    // to `/var/db/repos/gentoo` when `config_root != "/"` and the alternate
    // config root did not configure `gentoo` itself.
    if !is_host_root && !has_local_global {
        let override_has_gentoo = overrides.iter().any(|(n, _)| n == "gentoo");
        if !override_has_gentoo && !local_repos_conf_mentions_section(&local_etc, "gentoo") {
            repos.retain(|r| {
                !(r.name == "gentoo" && r.location == Path::new("/var/db/repos/gentoo"))
            });
        }
    }

    if repos.is_empty() && is_host_root {
        let fallback = PathBuf::from("/var/db/repos/gentoo");
        if fallback.is_dir() {
            repos.push(mortis_store::config::RepoConfig {
                name: "gentoo".to_owned(),
                location: fallback,
                ..Default::default()
            });
        }
    }

    (main_repo, repos)
}

pub(super) fn discover_repos(
    config_root: &Path,
    root: &Path,
    overrides: &[(String, PathBuf)],
) -> Vec<(String, PathBuf)> {
    let (_, repos) = discover_repo_configs(config_root, root, overrides);
    let mut seen_paths = HashSet::new();
    repos
        .into_iter()
        .filter(|r| r.location.is_dir() && seen_paths.insert(r.location.clone()))
        .map(|r| (r.name, r.location))
        .collect()
}

fn local_repos_conf_mentions_section(path: &Path, want: &str) -> bool {
    let check_file = |f: &Path| -> bool {
        fs::read_to_string(f).is_ok_and(|text| {
            text.lines().any(|raw| {
                let line = raw.trim();
                line.strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                    .is_some_and(|sec| sec.trim() == want)
            })
        })
    };
    if path.is_file() {
        return check_file(path);
    }
    if path.is_dir()
        && let Ok(rd) = fs::read_dir(path)
    {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_file() && check_file(&p) {
                return true;
            }
        }
    }
    false
}
