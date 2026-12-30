//! Pure-Rust VDB `CONTENTS` file-list parser and parallel reverse-owner finder
//! (`mortis files` & `mortis belongs`) with merged-usr alias detection and
//! symlink resolution.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use mortis_pms::Cpv;

use crate::config::join_under;
use crate::{StoreError, read_file_capped};

/// Upper bound for individual VDB `CONTENTS` files read into memory (64 MiB).
pub(crate) const MAX_CONTENTS_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// Canonical top-level system directories checked for merged-usr / merged-sbin
/// symlink equivalence when matching paths against VDB `CONTENTS`.
pub(crate) const MERGED_USR_DIRS: [&[&str]; 10] = [
    &["lib"],
    &["usr", "lib"],
    &["lib64"],
    &["usr", "lib64"],
    &["lib32"],
    &["usr", "lib32"],
    &["bin"],
    &["usr", "bin"],
    &["sbin"],
    &["usr", "sbin"],
];

const MERGED_USR_DEFAULT_PAIRS: [(usize, usize); 5] = [
    (0, 1), // /lib <-> /usr/lib
    (2, 3), // /lib64 <-> /usr/lib64
    (4, 5), // /lib32 <-> /usr/lib32
    (6, 7), // /bin <-> /usr/bin
    (8, 9), // /sbin <-> /usr/sbin
];

/// Precomputed bitmask of equivalent top-level system directories under `root`.
/// Bit `j` in `equiv[i]` is set iff `MERGED_USR_DIRS[j]` aliases `MERGED_USR_DIRS[i]`.
pub(crate) struct OwnerAliases {
    pub(crate) equiv: [u16; 10],
}

impl OwnerAliases {
    pub(crate) fn detect(root: &Path) -> Self {
        let mut equiv = [0u16; 10];
        let mut ids: [Option<(u64, u64)>; 10] = [None; 10];
        let mut real_dir: [bool; 10] = [false; 10];

        for (i, segs) in MERGED_USR_DIRS.iter().enumerate() {
            equiv[i] = 1 << i;
            let mut p = root.to_path_buf();
            for seg in *segs {
                p.push(seg);
            }
            if let Ok(lst) = fs::symlink_metadata(&p) {
                real_dir[i] = !lst.file_type().is_symlink() && lst.is_dir();
            }
            if let Ok(st) = fs::metadata(&p) {
                ids[i] = Some((st.dev(), st.ino()));
            }
        }

        // Group any directories resolving to the exact same `(dev, ino)` on disk
        // (covers `/lib -> /usr/lib`, `/sbin -> /usr/bin`, `/usr/sbin -> bin`, etc.).
        for i in 0..MERGED_USR_DIRS.len() {
            let Some(id_i) = ids[i] else { continue };
            for j in (i + 1)..MERGED_USR_DIRS.len() {
                if ids[j] == Some(id_i) {
                    equiv[i] |= 1 << j;
                    equiv[j] |= 1 << i;
                }
            }
        }

        // For synthetic test roots or merged-usr systems where at least one side
        // is absent or a symlink (i.e. NOT a true split-usr pair of two distinct
        // non-symlink directories), pair each standard merged-usr directory pair.
        for (a, b) in MERGED_USR_DEFAULT_PAIRS {
            if !(real_dir[a] && real_dir[b] && ids[a] != ids[b]) {
                equiv[a] |= 1 << b;
                equiv[b] |= 1 << a;
            }
        }

        Self { equiv }
    }

    pub(crate) fn prefix_index(first: &str, second: Option<&str>) -> Option<(usize, usize)> {
        match (first, second) {
            ("usr", Some("lib")) => Some((1, 2)),
            ("usr", Some("lib64")) => Some((3, 2)),
            ("usr", Some("lib32")) => Some((5, 2)),
            ("usr", Some("bin")) => Some((7, 2)),
            ("usr", Some("sbin")) => Some((9, 2)),
            ("lib", _) => Some((0, 1)),
            ("lib64", _) => Some((2, 1)),
            ("lib32", _) => Some((4, 1)),
            ("bin", _) => Some((6, 1)),
            ("sbin", _) => Some((8, 1)),
            _ => None,
        }
    }

    fn expand_path_aliases(&self, abs_path: &str, eprefix: &str, out: &mut HashSet<String>) {
        out.insert(abs_path.to_owned());
        let ep_clean = eprefix.trim_matches('/');
        let (prefix_str, rel_body) = if !ep_clean.is_empty() {
            let trimmed = abs_path.trim_start_matches('/');
            if let Some(rest) = trimmed.strip_prefix(ep_clean)
                && (rest.is_empty() || rest.starts_with('/'))
            {
                (format!("/{ep_clean}"), rest)
            } else {
                (String::new(), abs_path)
            }
        } else {
            (String::new(), abs_path)
        };

        let mut segs = rel_body.split('/').filter(|s| !s.is_empty());
        let Some(first) = segs.next() else {
            return;
        };
        let second = segs.next();
        let Some((prefix_idx, consumed)) = Self::prefix_index(first, second) else {
            return;
        };
        let mask = self.equiv[prefix_idx] & !(1u16 << prefix_idx);
        if mask == 0 {
            return;
        }

        let tail: Vec<&str> = rel_body
            .split('/')
            .filter(|s| !s.is_empty())
            .skip(consumed)
            .collect();
        for (alt_idx, alt_prefix) in MERGED_USR_DIRS.iter().enumerate() {
            if (mask & (1u16 << alt_idx)) == 0 {
                continue;
            }
            let mut alt = prefix_str.clone();
            for seg in *alt_prefix {
                alt.push('/');
                alt.push_str(seg);
            }
            for seg in &tail {
                alt.push('/');
                alt.push_str(seg);
            }
            out.insert(alt);
        }
    }
}

/// Entry kind recorded in a VDB `CONTENTS` file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ContentsKind {
    /// Directory (`dir <path>`).
    Dir,
    /// Regular file (`obj <path> <md5> <mtime>`).
    Obj,
    /// Symbolic link (`sym <path> -> <target> <mtime>`).
    Sym,
    /// Named pipe / FIFO (`fif <path>`).
    Fif,
    /// Block or character device node (`dev <path>`).
    Dev,
}

/// One parsed line from `/var/db/pkg/<cat>/<pf>/CONTENTS`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentsEntry {
    /// Entry kind (`dir`, `obj`, `sym`, `fif`, or `dev`).
    pub kind: ContentsKind,
    /// Absolute image path (starting with `/`).
    pub path: String,
    /// Lowercase 32-hex MD5 digest for [`ContentsKind::Obj`] entries.
    pub md5: Option<String>,
    /// Symbolic link target for [`ContentsKind::Sym`] entries.
    pub target: Option<String>,
    /// Modification time in Unix seconds for `obj` and `sym` entries.
    pub mtime: Option<u64>,
}

/// One installed package entry matched by [`find_file_owners`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileOwnerMatch {
    /// Owning installed package CPV.
    pub cpv: Cpv,
    /// Matching `CONTENTS` entry.
    pub entry: ContentsEntry,
}

/// Parses a single line of a Portage VDB `CONTENTS` file, accurately handling
/// spaces in paths and symlink targets:
/// - `dir <path>`
/// - `obj <path> <32-hex-md5> <mtime>` (parsed right-to-left)
/// - `sym <path> -> <target> <mtime>` (mtime parsed right-to-left, split on `" -> "`)
///
/// Returns `None` for blank, malformed, or unsupported lines.
pub fn parse_contents_line(line: &str) -> Option<ContentsEntry> {
    let line = line.trim_end_matches('\r');
    if line.is_empty() || line.contains('\0') {
        return None;
    }

    if let Some(path) = line.strip_prefix("dir ") {
        if path.is_empty() {
            return None;
        }
        return Some(ContentsEntry {
            kind: ContentsKind::Dir,
            path: path.to_owned(),
            md5: None,
            target: None,
            mtime: None,
        });
    }

    if let Some(path) = line.strip_prefix("fif ") {
        if path.is_empty() {
            return None;
        }
        return Some(ContentsEntry {
            kind: ContentsKind::Fif,
            path: path.to_owned(),
            md5: None,
            target: None,
            mtime: None,
        });
    }

    if let Some(path) = line.strip_prefix("dev ") {
        if path.is_empty() {
            return None;
        }
        return Some(ContentsEntry {
            kind: ContentsKind::Dev,
            path: path.to_owned(),
            md5: None,
            target: None,
            mtime: None,
        });
    }

    if let Some(rest) = line.strip_prefix("obj ") {
        let (before_mtime, mtime_str) = rest.rsplit_once(' ')?;
        let (path, md5) = before_mtime.rsplit_once(' ')?;
        if path.is_empty() || !is_md5_hex(md5) {
            return None;
        }
        let mtime = mtime_str.parse::<u64>().ok()?;
        return Some(ContentsEntry {
            kind: ContentsKind::Obj,
            path: path.to_owned(),
            md5: Some(md5.to_ascii_lowercase()),
            target: None,
            mtime: Some(mtime),
        });
    }

    if let Some(rest) = line.strip_prefix("sym ") {
        let (before_mtime, mtime_str) = rest.rsplit_once(' ')?;
        let mtime = mtime_str.parse::<u64>().ok()?;
        let (path, target) = before_mtime.rsplit_once(" -> ")?;
        if path.is_empty() || target.is_empty() {
            return None;
        }
        return Some(ContentsEntry {
            kind: ContentsKind::Sym,
            path: path.to_owned(),
            md5: None,
            target: Some(target.to_owned()),
            mtime: Some(mtime),
        });
    }

    None
}

/// Reads and parses `<root>/var/db/pkg/<cat>/<pf>/CONTENTS` for `cpv`.
///
/// Returns an empty `Vec` if the `CONTENTS` file does not exist.
pub fn read_vdb_contents(root: &Path, cpv: &Cpv) -> Result<Vec<ContentsEntry>, StoreError> {
    let path = join_under(root, "var/db/pkg")
        .join(&cpv.category)
        .join(cpv.pf())
        .join("CONTENTS");
    let bytes = match read_file_capped(&path, MAX_CONTENTS_FILE_BYTES, "VDB CONTENTS") {
        Ok(b) => b,
        Err(StoreError::Io { source, .. }) if source.kind() == ErrorKind::NotFound => {
            return Ok(Vec::new());
        }
        Err(err) => return Err(err),
    };
    let text = String::from_utf8_lossy(&bytes);
    Ok(text.lines().filter_map(parse_contents_line).collect())
}

/// Finds installed packages under `<root>/var/db/pkg` owning each queried path
/// or bare filename in `queries`, scanning `CONTENTS` files in parallel.
///
/// Matching rules per query `q`:
/// - Path query (`q` contains `/`): normalizes `.`, `..`, duplicate/trailing
///   `/`, strips a non-`/` `root` prefix, resolves symlinks on disk (via
///   [`fs::canonicalize`] on `/` or root-confined resolution under a custom
///   `root`), and expands merged-usr equivalents (`/bin` <-> `/usr/bin`,
///   `/sbin` <-> `/usr/sbin`, `/lib` <-> `/usr/lib`, `/lib64` <-> `/usr/lib64`,
///   `/lib32` <-> `/usr/lib32`).
/// - Bare filename (`q` has no `/`): matches exact path basename across all
///   `CONTENTS` entries.
///
/// Skips `-MERGING-*` and hidden VDB directories and returns one
/// `(query, matches)` pair per input query in original query order, with each
/// query's matches deterministically sorted by `(cpv, entry.path)`.
pub fn find_file_owners(
    root: &Path,
    queries: &[String],
) -> Result<Vec<(String, Vec<FileOwnerMatch>)>, StoreError> {
    find_file_owners_in_eroot(root, root, queries)
}

/// Prefix-aware [`find_file_owners`] separating `root` (`ROOT`, where
/// `CONTENTS` paths are rooted) from `eroot` (`EROOT = ROOT + EPREFIX`, where
/// `var/db/pkg` lives).
///
/// Handles both standard `ROOT=/` + `EPREFIX=/opt/gentoo` and cross-root
/// `ROOT=/mnt/sys` + `EPREFIX=/opt/gentoo` layouts without stripping `EPREFIX`
/// from queried paths or breaking merged-usr alias expansion inside `EROOT`.
pub fn find_file_owners_in_eroot(
    root: &Path,
    eroot: &Path,
    queries: &[String],
) -> Result<Vec<(String, Vec<FileOwnerMatch>)>, StoreError> {
    if queries.is_empty() {
        return Ok(Vec::new());
    }

    let vdb_root = join_under(eroot, "var/db/pkg");
    let categories = match fs::read_dir(&vdb_root) {
        Ok(rd) => {
            let mut cats: Vec<(String, PathBuf)> = rd
                .flatten()
                .filter_map(|ent| {
                    let name = ent.file_name().to_string_lossy().into_owned();
                    (!name.starts_with('.') && ent.file_type().is_ok_and(|t| t.is_dir()))
                        .then(|| (name, ent.path()))
                })
                .collect();
            cats.sort_by(|a, b| a.0.cmp(&b.0));
            cats
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return Ok(queries.iter().map(|q| (q.clone(), Vec::new())).collect());
        }
        Err(source) => {
            return Err(StoreError::Io {
                path: vdb_root,
                source,
            });
        }
    };

    let matcher = QueryMatcher::compile(root, eroot, queries);
    if matcher.is_empty() || categories.is_empty() {
        return Ok(queries.iter().map(|q| (q.clone(), Vec::new())).collect());
    }

    let threads = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1)
        .min(8)
        .min(categories.len().max(1));

    let mut per_query: Vec<Vec<FileOwnerMatch>> = (0..queries.len()).map(|_| Vec::new()).collect();

    if threads <= 1 || categories.len() <= 2 {
        for (cat, cat_dir) in &categories {
            scan_category_owners(cat, cat_dir, &matcher, &mut per_query);
        }
    } else {
        let next_idx = AtomicUsize::new(0);
        let mut worker_hits: Vec<Vec<(usize, FileOwnerMatch)>> =
            (0..threads).map(|_| Vec::new()).collect();

        std::thread::scope(|s| {
            for slot in &mut worker_hits {
                let categories = &categories;
                let matcher = &matcher;
                let next_idx = &next_idx;
                s.spawn(move || {
                    let mut local_bins: Vec<Vec<FileOwnerMatch>> =
                        (0..queries.len()).map(|_| Vec::new()).collect();
                    loop {
                        let i = next_idx.fetch_add(1, Ordering::Relaxed);
                        let Some((cat, cat_dir)) = categories.get(i) else {
                            break;
                        };
                        scan_category_owners(cat, cat_dir, matcher, &mut local_bins);
                    }
                    for (qi, bin) in local_bins.into_iter().enumerate() {
                        for m in bin {
                            slot.push((qi, m));
                        }
                    }
                });
            }
        });

        for chunk in worker_hits {
            for (qi, m) in chunk {
                per_query[qi].push(m);
            }
        }
    }

    for matches in &mut per_query {
        matches.sort_by(|a, b| {
            a.cpv
                .cmp(&b.cpv)
                .then_with(|| a.cpv.version.as_str().cmp(b.cpv.version.as_str()))
                .then_with(|| a.entry.path.cmp(&b.entry.path))
                .then_with(|| a.entry.kind.cmp(&b.entry.kind))
        });
    }

    Ok(queries.iter().cloned().zip(per_query).collect())
}

struct QueryMatcher {
    /// Exact normalized absolute path -> query indices expecting that path.
    by_path: HashMap<String, Vec<usize>>,
    /// Exact path basename -> query indices expecting that filename.
    by_basename: HashMap<String, Vec<usize>>,
}

impl QueryMatcher {
    fn compile(root: &Path, eroot: &Path, queries: &[String]) -> Self {
        let aliases = OwnerAliases::detect(eroot);
        let eprefix = derive_eprefix(root, eroot);
        let root_norms = normalized_root_prefixes(root);
        let cwd = std::env::current_dir().ok();

        let mut by_path: HashMap<String, Vec<usize>> = HashMap::new();
        let mut by_basename: HashMap<String, Vec<usize>> = HashMap::new();

        for (qi, raw) in queries.iter().enumerate() {
            if raw.is_empty() {
                continue;
            }
            if !raw.contains('/') {
                by_basename.entry(raw.clone()).or_default().push(qi);
                continue;
            }

            let expanded =
                expand_path_query(root, &eprefix, raw, &root_norms, cwd.as_deref(), &aliases);
            for path in expanded {
                by_path.entry(path).or_default().push(qi);
            }
        }

        Self {
            by_path,
            by_basename,
        }
    }

    fn is_empty(&self) -> bool {
        self.by_path.is_empty() && self.by_basename.is_empty()
    }
}

fn scan_category_owners(
    category: &str,
    cat_dir: &Path,
    matcher: &QueryMatcher,
    out: &mut [Vec<FileOwnerMatch>],
) {
    let Ok(rd) = fs::read_dir(cat_dir) else {
        return;
    };
    for ent in rd.flatten() {
        if !ent.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        let name = ent.file_name();
        let Some(pf) = name.to_str() else {
            continue;
        };
        if pf.starts_with('.') || pf.starts_with("-MERGING-") {
            continue;
        }
        let Ok(cpv) = format!("{category}/{pf}").parse::<Cpv>() else {
            continue;
        };
        let contents_path = ent.path().join("CONTENTS");
        let Ok(bytes) = read_file_capped(&contents_path, MAX_CONTENTS_FILE_BYTES, "VDB CONTENTS")
        else {
            continue;
        };
        let text = String::from_utf8_lossy(&bytes);
        scan_contents_text(&cpv, &text, matcher, out);
    }
}

fn scan_contents_text(
    cpv: &Cpv,
    text: &str,
    matcher: &QueryMatcher,
    out: &mut [Vec<FileOwnerMatch>],
) {
    let check_path = !matcher.by_path.is_empty();
    let check_base = !matcher.by_basename.is_empty();

    for raw_line in text.lines() {
        let Some(raw_path) = extract_contents_path(raw_line) else {
            continue;
        };
        let trimmed = if raw_path.len() > 1 {
            raw_path.trim_end_matches('/')
        } else {
            raw_path
        };

        let path_hits = if check_path {
            if trimmed.contains("//") {
                let norm = normalize_str_abs(trimmed);
                matcher.by_path.get(&norm)
            } else {
                matcher.by_path.get(trimmed)
            }
        } else {
            None
        };

        let base_hits = if check_base {
            let base = trimmed.rsplit('/').next().unwrap_or("");
            if !base.is_empty() {
                matcher.by_basename.get(base)
            } else {
                None
            }
        } else {
            None
        };

        if path_hits.is_none() && base_hits.is_none() {
            continue;
        }
        let Some(entry) = parse_contents_line(raw_line) else {
            continue;
        };

        if let Some(qis) = path_hits {
            for &qi in qis {
                out[qi].push(FileOwnerMatch {
                    cpv: cpv.clone(),
                    entry: entry.clone(),
                });
            }
        }
        if let Some(qis) = base_hits {
            for &qi in qis {
                out[qi].push(FileOwnerMatch {
                    cpv: cpv.clone(),
                    entry: entry.clone(),
                });
            }
        }
    }
}

/// Zero-allocation fast-path extractor for Portage `CONTENTS` entry paths
/// (`dir`, `fif`, `dev`, `obj`, `sym`) shared with VDB `OwnerSet` scanning.
pub(crate) fn extract_contents_path(raw_line: &str) -> Option<&str> {
    let line = raw_line.trim_end_matches('\r');
    if let Some(rest) = line
        .strip_prefix("dir ")
        .or_else(|| line.strip_prefix("fif "))
        .or_else(|| line.strip_prefix("dev "))
    {
        return (!rest.is_empty()).then_some(rest);
    }
    if let Some(rest) = line.strip_prefix("obj ") {
        let (before_mtime, _) = rest.rsplit_once(' ')?;
        let (path, _) = before_mtime.rsplit_once(' ')?;
        return (!path.is_empty()).then_some(path);
    }
    if let Some(rest) = line.strip_prefix("sym ") {
        let (before_mtime, _) = rest.rsplit_once(' ')?;
        let (path, _) = before_mtime.rsplit_once(" -> ")?;
        return (!path.is_empty()).then_some(path);
    }
    None
}

fn derive_eprefix(root: &Path, eroot: &Path) -> String {
    let root_norm = normalize_abs_path(root);
    let eroot_norm = normalize_abs_path(eroot);
    if eroot_norm == root_norm {
        return String::new();
    }
    let rel = if root_norm == "/" {
        eroot_norm.trim_start_matches('/')
    } else if let Some(rest) = eroot_norm.strip_prefix(root_norm.as_str()) {
        rest.trim_start_matches('/')
    } else {
        ""
    };
    if rel.is_empty() {
        String::new()
    } else {
        format!("/{}", rel.trim_matches('/'))
    }
}

fn expand_path_query(
    root: &Path,
    eprefix: &str,
    raw: &str,
    root_norms: &[String],
    cwd: Option<&Path>,
    aliases: &OwnerAliases,
) -> HashSet<String> {
    let mut seeds: HashSet<String> = HashSet::new();
    let q_path = Path::new(raw);
    let is_host_root = root == Path::new("/");

    let add_image_path = |seeds: &mut HashSet<String>, path: String| {
        if let Some(resolved) = resolve_in_root(root, &path) {
            seeds.insert(resolved);
        }
        seeds.insert(path);
    };

    if q_path.is_absolute() {
        let norm_q = normalize_str_abs(raw);
        if !is_host_root && let Some(stripped) = strip_root_prefix(&norm_q, root_norms) {
            add_image_path(&mut seeds, stripped);
            if let Ok(canon) = fs::canonicalize(q_path)
                && let Some(c_stripped) = strip_root_prefix(&normalize_abs_path(&canon), root_norms)
            {
                seeds.insert(c_stripped);
            }
            // When called via single-arg `find_file_owners(&eroot, ...)` on a
            // host-Prefix setup (`ROOT=/`, `EPREFIX=<eroot>`), `CONTENTS` paths
            // carry the prefix verbatim, so keep the unstripped absolute form too.
            if eprefix.is_empty() {
                seeds.insert(norm_q.clone());
                if let Ok(canon) = fs::canonicalize(q_path) {
                    seeds.insert(normalize_abs_path(&canon));
                }
            }
        } else {
            add_image_path(&mut seeds, norm_q.clone());
            if !eprefix.is_empty()
                && norm_q != eprefix
                && !norm_q
                    .strip_prefix(eprefix)
                    .is_some_and(|rest| rest.starts_with('/'))
            {
                let prefixed = if norm_q == "/" {
                    eprefix.to_owned()
                } else {
                    format!("{eprefix}{norm_q}")
                };
                add_image_path(&mut seeds, prefixed);
            }
        }
    } else {
        // Relative path containing `/`: first check relative to `cwd` if it
        // points to an existing entry (or a path under a custom `root`).
        if let Some(cwd_dir) = cwd {
            let joined = cwd_dir.join(q_path);
            let norm_joined = normalize_abs_path(&joined);
            if !is_host_root && let Some(stripped) = strip_root_prefix(&norm_joined, root_norms) {
                add_image_path(&mut seeds, stripped);
                if eprefix.is_empty() {
                    seeds.insert(norm_joined);
                }
            } else if fs::symlink_metadata(&joined).is_ok() {
                if is_host_root {
                    seeds.insert(norm_joined);
                    if let Ok(canon) = fs::canonicalize(&joined) {
                        seeds.insert(normalize_abs_path(&canon));
                    }
                } else if let Ok(canon) = fs::canonicalize(&joined)
                    && let Some(stripped) =
                        strip_root_prefix(&normalize_abs_path(&canon), root_norms)
                {
                    seeds.insert(stripped);
                }
            } else if is_host_root {
                seeds.insert(norm_joined);
            }
        }

        // Fallback for image-relative queries such as `./usr/bin/foo` or
        // `usr/bin/../bin/foo` queried against a synthetic or chroot `root`.
        if seeds.is_empty() {
            let norm_rel = normalize_str_abs(raw);
            add_image_path(&mut seeds, norm_rel.clone());
            if !eprefix.is_empty()
                && !norm_rel
                    .strip_prefix(eprefix)
                    .is_some_and(|rest| rest.starts_with('/'))
            {
                let prefixed = if norm_rel == "/" {
                    eprefix.to_owned()
                } else {
                    format!("{eprefix}{norm_rel}")
                };
                add_image_path(&mut seeds, prefixed);
            }
        }
    }

    // For single-arg `find_file_owners(&eroot, ...)` on host-Prefix, detect
    // any leading `root` prefix as an effective `eprefix` for alias expansion.
    let alias_eprefix = if !eprefix.is_empty() {
        eprefix.to_owned()
    } else if !is_host_root {
        root_norms.first().cloned().unwrap_or_default()
    } else {
        String::new()
    };
    let mut expanded = HashSet::with_capacity(seeds.len() * 2);
    for seed in seeds {
        aliases.expand_path_aliases(&seed, &alias_eprefix, &mut expanded);
    }
    expanded
}

/// Resolves symlinks for `norm_image_path` under `root`.
///
/// For `/`, delegates directly to [`fs::canonicalize`]. For a non-`/` `root`,
/// traverses components under `root` so both relative symlinks (`../usr/bin/foo`)
/// and absolute symlinks (`/usr/bin/foo`) stay confined inside `root`.
fn resolve_in_root(root: &Path, norm_image_path: &str) -> Option<String> {
    if root == Path::new("/") {
        let canon = fs::canonicalize(norm_image_path).ok()?;
        return Some(normalize_abs_path(&canon));
    }

    let mut pending: Vec<String> = norm_image_path
        .split('/')
        .filter(|s| !s.is_empty())
        .rev()
        .map(str::to_owned)
        .collect();
    let mut resolved: Vec<String> = Vec::new();
    let mut hops = 0usize;
    let mut saw_symlink = false;

    while let Some(comp) = pending.pop() {
        match comp.as_str() {
            "" | "." => continue,
            ".." => {
                resolved.pop();
                continue;
            }
            _ => {}
        }
        resolved.push(comp);

        let mut disk = root.to_path_buf();
        for seg in &resolved {
            disk.push(seg);
        }

        match fs::symlink_metadata(&disk) {
            Ok(meta) if meta.file_type().is_symlink() => {
                hops += 1;
                if hops > 40 {
                    return None;
                }
                saw_symlink = true;
                let target = fs::read_link(&disk).ok()?;
                let target_str = target.to_string_lossy();
                if target_str.starts_with('/') {
                    resolved.clear();
                } else {
                    resolved.pop();
                }
                for seg in target_str.split('/').filter(|s| !s.is_empty()).rev() {
                    pending.push(seg.to_owned());
                }
            }
            Ok(_) => {}
            Err(_) => {
                if !saw_symlink {
                    return None;
                }
                // Preserve remaining unresolved suffix after a dangling symlink.
                while let Some(tail) = pending.pop() {
                    match tail.as_str() {
                        "" | "." => continue,
                        ".." => {
                            resolved.pop();
                        }
                        _ => resolved.push(tail),
                    }
                }
                break;
            }
        }
    }

    Some(format!("/{}", resolved.join("/")))
}

fn normalized_root_prefixes(root: &Path) -> Vec<String> {
    if root == Path::new("/") {
        return Vec::new();
    }
    let mut prefixes = Vec::new();
    let abs = if root.is_absolute() {
        root.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(root)
    } else {
        root.to_path_buf()
    };
    let norm = normalize_abs_path(&abs);
    if norm != "/" {
        prefixes.push(norm);
    }
    if let Ok(canon) = fs::canonicalize(root) {
        let c_norm = normalize_abs_path(&canon);
        if c_norm != "/" && !prefixes.contains(&c_norm) {
            prefixes.push(c_norm);
        }
    }
    prefixes
}

fn strip_root_prefix(abs_path: &str, root_norms: &[String]) -> Option<String> {
    for prefix in root_norms {
        if abs_path == prefix {
            return Some("/".to_owned());
        }
        if let Some(rest) = abs_path.strip_prefix(prefix.as_str())
            && rest.starts_with('/')
        {
            return Some(rest.to_owned());
        }
    }
    None
}

fn normalize_abs_path(path: &Path) -> String {
    normalize_str_abs(&path.to_string_lossy())
}

fn normalize_str_abs(raw: &str) -> String {
    let mut stack: Vec<&str> = Vec::new();
    for seg in raw.split('/') {
        match seg {
            "" | "." => continue,
            ".." => {
                stack.pop();
            }
            s => stack.push(s),
        }
    }
    if stack.is_empty() {
        "/".to_owned()
    } else {
        format!("/{}", stack.join("/"))
    }
}

fn is_md5_hex(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit())
}
