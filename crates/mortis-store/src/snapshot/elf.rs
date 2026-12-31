//! Pure-snapshot ELF shared-library linkage metadata collected once in Phase 0
//! so both `depclean-lib-check` and `@preserved-rebuild` run in Phase 1 with
//! zero disk I/O and zero raw host `(dev, ino)` leaks on wire serialization.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::config::PortageConfig;
use crate::elf::{
    NeededEntry, approx_multilib_category, normalize_elf_path, parse_needed_elf_2_lenient,
    scan_elf_file,
};
use crate::sys::root_path::{
    resolve_in_root_non_symlink, resolve_in_root_path, resolve_in_root_rel,
};
use crate::sys::safe_fs::read_regular_to_string_nofollow;
use crate::vdb::{MAX_VDB_FILE_BYTES, VdbIndex, read_vdb_field_in_root};

/// Maximum `include` nesting depth when walking `<eroot>/etc/ld.so.conf`.
const MAX_LD_SO_CONF_DEPTH: usize = 16;

/// Maximum distinct files read while walking `<eroot>/etc/ld.so.conf`.
const MAX_LD_SO_CONF_FILES: usize = 256;

/// Per-installed-package ELF metadata aligned 1:1 with [`VdbIndex::packages`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PkgElfSnapshot {
    /// Structured `NEEDED.ELF.2` entries with paths and `DT_RUNPATH`s when present.
    pub needed_entries: Vec<NeededEntry>,
    /// Legacy `(abi, soname)` `PROVIDES` fallback when `NEEDED.ELF.2` is absent.
    pub fallback_provides: BTreeSet<(String, String)>,
    /// Legacy `(abi, soname)` `REQUIRES` fallback when `NEEDED.ELF.2` is absent.
    pub fallback_needs: BTreeSet<(String, String)>,
}

/// One active, unshadowed preserved shared library target collected from
/// `preserved_libs_registry` on disk during Phase 0.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct PreservedLibTarget {
    /// Multilib ABI category (e.g. `x86_64`).
    pub abi: String,
    /// Shared library `DT_SONAME` (e.g. `libfoo.so.1`).
    pub soname: String,
    /// Canonical logical directory path containing the preserved library.
    pub dir: String,
}

/// Read-only, serializable ELF linkage snapshot for Phase-1 `depclean-lib-check`
/// and `@preserved-rebuild` evaluation without touching host disks or leaking
/// raw `(dev, ino)` pairs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ElfLinkageSnapshot {
    /// Per-VDB-package ELF entries aligned 1:1 with `vdb.packages`.
    pub packages: Vec<PkgElfSnapshot>,
    /// Canonical logical default library search directories derived from
    /// `LD_LIBRARY_PATH`, `<eroot>/etc/ld.so.conf`, and standard `/usr/lib`
    /// fallback paths.
    pub default_lib_dirs: Vec<String>,
    /// Logical directory equivalence map (`normalized_dir -> canonical_logical_dir`)
    /// capturing merged-`/usr` symlinks and shared-inode directories without
    /// serializing host `(dev, ino)` values. Non-identity entries only.
    pub canonical_dirs: BTreeMap<String, String>,
    /// Pre-scanned active, unshadowed preserved shared libraries.
    pub preserved_libs: Vec<PreservedLibTarget>,
    /// Normalized logical paths of active preserved library files plus any VDB
    /// `NEEDED.ELF.2` filenames whose on-disk inode matched an active preserved
    /// library (so Phase-1 preserved-object exclusion needs zero `stat` calls).
    pub preserved_obj_paths: BTreeSet<String>,
}

impl ElfLinkageSnapshot {
    /// Resolves `rel_dir` to its canonical logical directory key using
    /// [`Self::canonical_dirs`], falling back to its normalized path.
    pub fn canonical_dir(&self, rel_dir: &str) -> String {
        let norm = normalize_elf_path(rel_dir);
        self.canonical_dirs.get(&norm).cloned().unwrap_or(norm)
    }

    /// Resolves the parent directory of `rel_file` to its canonical logical
    /// directory key.
    pub fn parent_canonical_dir(&self, rel_file: &str) -> String {
        let norm = normalize_elf_path(rel_file);
        let parent = Path::new(&norm)
            .parent()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| "/".to_owned());
        self.canonical_dir(&parent)
    }

    /// Returns `true` when `raw_filename` refers to a preserved library object.
    pub fn is_preserved_obj(&self, raw_filename: &str) -> bool {
        self.preserved_obj_paths
            .contains(&normalize_elf_path(raw_filename))
    }
}

/// Computes the effective multilib ABI label for a [`NeededEntry`], matching
/// Portage `LinkageMapELF` and normalizing legacy 5-field `NEEDED.ELF.2` arch
/// descriptions.
pub fn entry_abi(entry: &NeededEntry) -> String {
    if let Some(cat) = entry.multilib_category.as_deref().filter(|s| !s.is_empty()) {
        return cat.to_owned();
    }
    let approx = approx_multilib_category(&entry.arch);
    if approx != entry.arch {
        return approx.to_owned();
    }
    normalize_elf_arch(&entry.arch)
}

/// Collects an [`ElfLinkageSnapshot`] from disk under `config`'s confined
/// `ROOT` / `EROOT` for all installed packages in `vdb`.
pub fn collect_elf_linkage(config: &PortageConfig, vdb: &VdbIndex) -> ElfLinkageSnapshot {
    let root = if config.root.as_os_str().is_empty() {
        Path::new("/")
    } else {
        config.root.as_path()
    };
    let mut resolver = DirResolver::new(root);

    let default_lib_dirs = collect_default_lib_dirs(config, root, &mut resolver);

    let vdb_root = confined_vdb_root(root, &config.eroot());
    let packages: Vec<PkgElfSnapshot> = match vdb_root.as_deref() {
        Some(vdb_dir) => vdb
            .packages
            .iter()
            .map(|pkg| {
                let raw_pkg_dir = vdb_dir.join(&pkg.cpv.category).join(pkg.cpv.pf());
                match resolve_in_root_path(root, &raw_pkg_dir, true) {
                    Ok(pkg_dir) => read_pkg_elf_objects(root, &pkg_dir),
                    Err(_) => PkgElfSnapshot::default(),
                }
            })
            .collect(),
        None => vec![PkgElfSnapshot::default(); vdb.packages.len()],
    };

    // Pre-register every provider parent directory and consumer expanded RUNPATH
    // into `resolver` so symlink/inode equivalences are captured completely.
    for pkg in &packages {
        for entry in &pkg.needed_entries {
            let norm = normalize_elf_path(&entry.filename);
            let origin = parent_str(&norm);
            resolver.record(&origin);
            for rp in &entry.runpaths {
                let expanded = rp.replace("${ORIGIN}", &origin).replace("$ORIGIN", &origin);
                let resolved = if expanded.starts_with('/') {
                    normalize_elf_path(&expanded)
                } else {
                    normalize_elf_path(&format!("{origin}/{expanded}"))
                };
                resolver.record(&resolved);
            }
        }
    }

    // Scan active preserved shared libraries from `preserved_libs_registry`.
    let mut preserved_obj_paths = BTreeSet::new();
    let mut preserved_inodes: HashSet<(u64, u64)> = HashSet::new();
    let mut preserved_targets: BTreeSet<PreservedLibTarget> = BTreeSet::new();

    for entry in &config.sets.preserved_rebuild {
        for (norm, disk_path, dev_ino) in active_preserved_entry_paths(root, &entry.paths) {
            preserved_obj_paths.insert(norm.clone());
            preserved_inodes.insert(dev_ino);
            let Ok(Some(ne)) = scan_elf_file(&disk_path, &norm) else {
                continue;
            };
            if ne.soname.is_empty() {
                continue;
            }
            // Shadow check (`LinkageMapELF.findConsumers`): if `<dirname>/<soname>`
            // resolves to a different inode, this preserved library is shadowed.
            let parent = parent_str(&norm);
            let soname_rel = normalize_elf_path(&format!("{parent}/{}", ne.soname));
            if let Ok(soname_disk) = resolve_in_root_rel(root, &soname_rel, true)
                && let Ok(soname_meta) = fs::metadata(&soname_disk)
                && (soname_meta.dev(), soname_meta.ino()) != dev_ino
            {
                continue;
            }
            let abi = entry_abi(&ne);
            if abi.is_empty() {
                continue;
            }
            let dir = resolver.record(&parent);
            preserved_targets.insert(PreservedLibTarget {
                abi,
                soname: ne.soname,
                dir,
            });
        }
    }

    // Record any VDB ELF object filenames that alias an active preserved file
    // by `(dev, ino)` so Phase 1 never needs host inode numbers.
    if !preserved_inodes.is_empty() {
        for pkg in &packages {
            for obj in &pkg.needed_entries {
                let norm = normalize_elf_path(&obj.filename);
                if preserved_obj_paths.contains(&norm) {
                    continue;
                }
                if let Ok(abs) = resolve_in_root_rel(root, &norm, true)
                    && let Ok(meta) = fs::metadata(&abs)
                    && preserved_inodes.contains(&(meta.dev(), meta.ino()))
                {
                    preserved_obj_paths.insert(norm);
                }
            }
        }
    }

    ElfLinkageSnapshot {
        packages,
        default_lib_dirs,
        canonical_dirs: resolver.into_non_identity_map(),
        preserved_libs: preserved_targets.into_iter().collect(),
        preserved_obj_paths,
    }
}

struct DirResolver<'a> {
    root: &'a Path,
    confined_root: PathBuf,
    inode_to_logical: HashMap<(u64, u64), String>,
    dir_to_canonical: BTreeMap<String, String>,
}

impl<'a> DirResolver<'a> {
    fn new(root: &'a Path) -> Self {
        let confined_root = resolve_in_root_rel(root, "/", true).unwrap_or_else(|_| root.into());
        Self {
            root,
            confined_root,
            inode_to_logical: HashMap::new(),
            dir_to_canonical: BTreeMap::new(),
        }
    }

    fn record(&mut self, rel_dir: &str) -> String {
        let norm = normalize_elf_path(rel_dir);
        if let Some(existing) = self.dir_to_canonical.get(&norm) {
            return existing.clone();
        }
        let canonical = if let Ok(abs) = resolve_in_root_rel(self.root, &norm, true)
            && let Ok(meta) = fs::metadata(&abs)
            && meta.is_dir()
        {
            let key = (meta.dev(), meta.ino());
            if let Some(logical) = self.inode_to_logical.get(&key) {
                logical.clone()
            } else {
                let logical = strip_root_to_logical(&abs, &self.confined_root, &norm);
                self.inode_to_logical.insert(key, logical.clone());
                logical
            }
        } else {
            norm.clone()
        };
        self.dir_to_canonical.insert(norm, canonical.clone());
        canonical
    }

    fn into_non_identity_map(self) -> BTreeMap<String, String> {
        self.dir_to_canonical
            .into_iter()
            .filter(|(k, v)| k != v)
            .collect()
    }
}

fn strip_root_to_logical(abs: &Path, confined_root: &Path, fallback: &str) -> String {
    if let Ok(rel) = abs.strip_prefix(confined_root) {
        let s = rel.to_string_lossy();
        if s.is_empty() {
            return "/".to_owned();
        }
        return normalize_elf_path(&format!("/{s}"));
    }
    fallback.to_owned()
}

fn parent_str(norm_file: &str) -> String {
    Path::new(norm_file)
        .parent()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| "/".to_owned())
}

fn active_preserved_entry_paths(
    root: &Path,
    raw_paths: &[String],
) -> Vec<(String, PathBuf, (u64, u64))> {
    let mut regulars: HashMap<String, (PathBuf, (u64, u64))> = HashMap::new();
    let mut ordered_regulars: Vec<String> = Vec::new();
    let mut symlinks: Vec<(String, String)> = Vec::new();
    let mut symlink_targets: HashMap<String, String> = HashMap::new();

    for raw_path in raw_paths {
        let norm = normalize_elf_path(raw_path);
        let Ok(leaf_disk) = resolve_in_root_rel(root, &norm, false) else {
            continue;
        };
        let Ok(lst) = fs::symlink_metadata(&leaf_disk) else {
            continue;
        };
        if lst.file_type().is_file() {
            let dev_ino = (lst.dev(), lst.ino());
            if regulars
                .insert(norm.clone(), (leaf_disk, dev_ino))
                .is_none()
            {
                ordered_regulars.push(norm);
            }
        } else if lst.file_type().is_symlink()
            && let Ok(target) = fs::read_link(&leaf_disk)
        {
            let target_str = target.to_string_lossy();
            let resolved = if target_str.starts_with('/') {
                normalize_elf_path(&target_str)
            } else {
                let parent = parent_str(&norm);
                normalize_elf_path(&format!("{parent}/{target_str}"))
            };
            symlink_targets.insert(norm.clone(), resolved.clone());
            symlinks.push((norm, resolved));
        }
    }

    let mut out = Vec::with_capacity(ordered_regulars.len() + symlinks.len());
    for norm in &ordered_regulars {
        if let Some((disk_path, dev_ino)) = regulars.get(norm) {
            out.push((norm.clone(), disk_path.clone(), *dev_ino));
        }
    }
    for (link_norm, mut cur) in symlinks {
        for _ in 0..8 {
            if let Some((disk_path, dev_ino)) = regulars.get(&cur) {
                out.push((link_norm, disk_path.clone(), *dev_ino));
                break;
            }
            let Some(next) = symlink_targets.get(&cur) else {
                break;
            };
            cur = next.clone();
        }
    }
    out
}

fn collect_default_lib_dirs(
    config: &PortageConfig,
    root: &Path,
    resolver: &mut DirResolver<'_>,
) -> Vec<String> {
    let eprefix = config.eprefix.trim().trim_matches('/');
    let with_ep = |rel: &str| -> String {
        if eprefix.is_empty() {
            rel.to_owned()
        } else {
            format!("/{eprefix}/{}", rel.trim_start_matches('/'))
        }
    };

    let mut dirs: Vec<String> = Vec::new();
    if let Some(ld_path) = config.var("LD_LIBRARY_PATH") {
        for part in ld_path.split(':') {
            if !part.trim().is_empty() {
                dirs.push(normalize_elf_path(part));
            }
        }
    }

    let eroot = config.eroot();
    let raw_ld_conf = eroot.join("etc/ld.so.conf");
    if let Ok(ld_conf) = resolve_in_root_path(root, &raw_ld_conf, true)
        && ld_conf.is_file()
    {
        let mut visited = HashSet::new();
        let mut files_read = 0usize;
        read_ld_so_conf(
            root,
            &eroot,
            &ld_conf,
            &mut visited,
            0,
            &mut files_read,
            &mut dirs,
        );
        dirs.push(with_ep("/usr/lib"));
        dirs.push(with_ep("/lib"));
    } else {
        for d in ["/usr/lib", "/lib", "/usr/lib64", "/lib64"] {
            dirs.push(with_ep(d));
        }
    }
    if !eprefix.is_empty() {
        dirs.push("/usr/lib".into());
        dirs.push("/lib".into());
    }

    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for d in dirs {
        let canon = resolver.record(&d);
        if seen.insert(canon.clone()) {
            out.push(canon);
        }
    }
    out
}

fn read_ld_so_conf(
    root: &Path,
    eroot: &Path,
    path: &Path,
    visited: &mut HashSet<PathBuf>,
    depth: usize,
    files_read: &mut usize,
    out: &mut Vec<String>,
) {
    if depth > MAX_LD_SO_CONF_DEPTH || *files_read >= MAX_LD_SO_CONF_FILES {
        return;
    }
    let Ok(canon) = resolve_in_root_path(root, path, true) else {
        return;
    };
    if !visited.insert(canon.clone()) {
        return;
    }
    *files_read += 1;
    let Ok(text) = read_regular_to_string_nofollow(&canon, MAX_VDB_FILE_BYTES) else {
        return;
    };
    let base_dir = canon.parent().unwrap_or(eroot);
    for raw in text.lines() {
        if *files_read >= MAX_LD_SO_CONF_FILES {
            break;
        }
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line
            .strip_prefix("include")
            .filter(|r| r.starts_with(char::is_whitespace))
        {
            if depth >= MAX_LD_SO_CONF_DEPTH {
                continue;
            }
            for pat in rest.split_whitespace() {
                for matched in expand_simple_include(root, eroot, base_dir, pat) {
                    if *files_read >= MAX_LD_SO_CONF_FILES {
                        break;
                    }
                    read_ld_so_conf(root, eroot, &matched, visited, depth + 1, files_read, out);
                }
            }
        } else {
            out.push(normalize_elf_path(line));
        }
    }
}

fn expand_simple_include(
    root: &Path,
    eroot: &Path,
    base_dir: &Path,
    pattern: &str,
) -> Vec<PathBuf> {
    let full = if let Some(stripped) = pattern.strip_prefix('/') {
        eroot.join(stripped)
    } else {
        base_dir.join(pattern)
    };
    let Some(file_pat) = full.file_name().and_then(|s| s.to_str()) else {
        return Vec::new();
    };
    if !file_pat.contains('*') && !file_pat.contains('?') {
        return resolve_in_root_path(root, &full, true)
            .ok()
            .filter(|p| p.is_file())
            .into_iter()
            .collect();
    }
    let Some(raw_parent) = full.parent() else {
        return Vec::new();
    };
    let Ok(parent) = resolve_in_root_path(root, raw_parent, true) else {
        return Vec::new();
    };
    let Ok(rd) = fs::read_dir(&parent) else {
        return Vec::new();
    };
    let mut found: Vec<PathBuf> = rd
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| wildcard_match(file_pat, n))
        })
        .filter_map(|e| resolve_in_root_path(root, &e.path(), true).ok())
        .filter(|p| p.is_file())
        .collect();
    found.sort();
    found
}

fn wildcard_match(pat: &str, text: &str) -> bool {
    let (p, t) = (pat.as_bytes(), text.as_bytes());
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_p = Some(pi);
            pi += 1;
            star_t = ti;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

fn confined_vdb_root(root: &Path, eroot: &Path) -> Option<PathBuf> {
    let vdb_root = resolve_in_root_path(root, &eroot.join("var/db/pkg"), true).ok()?;
    fs::symlink_metadata(&vdb_root)
        .is_ok_and(|m| m.file_type().is_dir())
        .then_some(vdb_root)
}

fn read_confined_needed_elf_2(root: &Path, pkg_dir: &Path) -> Option<String> {
    let path = resolve_in_root_non_symlink(root, &pkg_dir.join("NEEDED.ELF.2")).ok()?;
    read_regular_to_string_nofollow(&path, MAX_VDB_FILE_BYTES).ok()
}

fn read_pkg_elf_objects(root: &Path, pkg_dir: &Path) -> PkgElfSnapshot {
    let mut info = PkgElfSnapshot::default();
    if let Some(raw) = read_confined_needed_elf_2(root, pkg_dir) {
        info.needed_entries = parse_needed_elf_2_lenient(&raw);
        return info;
    }
    if let Some(raw) = read_vdb_field_in_root(root, pkg_dir, "PROVIDES") {
        parse_soname_map(&raw, &mut info.fallback_provides);
    }
    if let Some(raw) = read_vdb_field_in_root(root, pkg_dir, "REQUIRES") {
        parse_soname_map(&raw, &mut info.fallback_needs);
    }
    info
}

fn normalize_elf_arch(raw: &str) -> String {
    let s = raw.trim();
    let bits = if s.contains("64-bit") {
        "64"
    } else if s.contains("32-bit") {
        "32"
    } else {
        ""
    };
    if let Some((_, arch)) = s.rsplit_once(',') {
        let arch = arch.trim();
        if !bits.is_empty() && !arch.is_empty() {
            return format!("{bits}:{arch}");
        }
    }
    s.to_owned()
}

fn parse_soname_map(raw: &str, out: &mut BTreeSet<(String, String)>) {
    let mut cur_abi: Option<&str> = None;
    for tok in raw.split_whitespace() {
        if let Some(abi) = tok.strip_suffix(':') {
            if !abi.is_empty() {
                cur_abi = Some(abi);
            }
        } else if let Some(abi) = cur_abi {
            out.insert((abi.to_owned(), tok.to_owned()));
        }
    }
}
