//! ELF shared-library linkage checks matching Portage 3.0.83:
//!
//! 1. `depclean-lib-check` (`_emerge/actions.py:1643-1780`): when `FEATURES`
//!    does not include `preserve-libs`, OR when a removal candidate declares
//!    `RESTRICT="preserve-libs"`, scans on-disk VDB `NEEDED.ELF.2` (falling
//!    back to `PROVIDES`/`REQUIRES`) and protects any sole provider needed by a
//!    kept installed package.
//! 2. `@preserved-rebuild` (`portage/_sets/libs.py:PreservedLibraryConsumerSet`
//!    and `LinkageMapELF.findConsumers(lib, greedy=False)`): scans on-disk
//!    preserved shared libraries from `preserved_libs_registry` via
//!    [`mortis_store::elf::scan_elf_file`] and returns installed VDB packages
//!    that link an unsatisfied preserved `(abi, soname)` (excluding shadowed
//!    libraries, live-provider-satisfied consumers, and preserved libraries
//!    consuming other preserved libraries).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use mortis_store::config::PortageConfig;
use mortis_store::elf::{
    NeededEntry, approx_multilib_category, normalize_elf_path, parse_needed_elf_2_lenient,
    scan_elf_file,
};
use mortis_store::sys::root_path::{resolve_in_root_path, resolve_in_root_rel};
use mortis_store::vdb::{VdbIndex, read_vdb_field};

use crate::depclean::{DepcleanCtx, RevSource};
use crate::model::{DepClass, eval_token_expr};

#[derive(Default)]
struct PkgElfObjects {
    /// Structured `NEEDED.ELF.2` entries with paths & `DT_RUNPATH`s when present.
    needed_entries: Vec<NeededEntry>,
    /// Legacy `PROVIDES`/`REQUIRES` fallback used only when `NEEDED.ELF.2` is absent.
    fallback_provides: BTreeSet<(String, String)>,
    fallback_needs: BTreeSet<(String, String)>,
}

/// Inspects `clean_set` for sole ELF library providers required by kept
/// installed packages, marking any such candidates kept in `ctx` and
/// returning `true` if at least one package was newly protected.
///
/// D-10: reuses `default_lib_dir_keys`, `parent_dir_key`, and
/// `consumer_search_keys` so private bundled `.so` libraries in non-search
/// directories can neither mask missing system libraries nor spuriously protect
/// unrelated packages.
pub(crate) fn protect_elf_lib_consumers(
    config: &PortageConfig,
    ctx: &mut DepcleanCtx<'_>,
    clean_set: &HashSet<usize>,
    warnings: &mut Vec<String>,
) -> bool {
    if clean_set.is_empty() {
        return false;
    }

    let preserve_libs = config.features.contains("preserve-libs");
    let mut checked_candidates: Vec<usize> = clean_set
        .iter()
        .copied()
        .filter(|&idx| {
            !preserve_libs
                || eval_token_expr(&ctx.vdb_pkg(idx).restrict, ctx.enabled_use(idx))
                    .contains("preserve-libs")
        })
        .collect();
    if checked_candidates.is_empty() {
        return false;
    }

    let root = if config.root.as_os_str().is_empty() {
        Path::new("/")
    } else {
        config.root.as_path()
    };
    let Some(vdb_root) = confined_vdb_root(root, &config.eroot()) else {
        return false;
    };
    let defpaths = default_lib_dir_keys(config, root);

    let n = ctx.vdb_len();
    let infos: Vec<PkgElfObjects> = (0..n)
        .map(|idx| {
            let pkg = ctx.vdb_pkg(idx);
            let raw_pkg_dir = vdb_root.join(&pkg.cpv.category).join(pkg.cpv.pf());
            match resolve_in_root_path(root, &raw_pkg_dir, true) {
                Ok(pkg_dir) => read_pkg_elf_objects(root, &pkg_dir),
                Err(_) => PkgElfObjects::default(),
            }
        })
        .collect();

    // Map each `(abi, soname)` to `(provider_idx, Option<DirKey>)`.
    // `Some(dir)` comes from `NEEDED.ELF.2`; `None` is legacy `PROVIDES` fallback.
    type LibKey = (String, String);
    type ProviderList = Vec<(usize, Option<DirKey>)>;
    type ConsumerList = Vec<(usize, HashSet<DirKey>)>;
    let mut providers: HashMap<LibKey, ProviderList> = HashMap::new();
    let mut pkg_provides: Vec<Vec<(String, String, Option<DirKey>)>> = vec![Vec::new(); n];
    for (idx, info) in infos.iter().enumerate() {
        if !info.needed_entries.is_empty() {
            let mut seen = HashSet::new();
            for entry in &info.needed_entries {
                if entry.soname.is_empty() {
                    continue;
                }
                let abi = entry_abi(entry);
                if abi.is_empty() {
                    continue;
                }
                let dir = parent_dir_key(root, &entry.filename);
                if seen.insert((abi.clone(), entry.soname.clone(), dir.clone())) {
                    providers
                        .entry((abi.clone(), entry.soname.clone()))
                        .or_default()
                        .push((idx, Some(dir.clone())));
                    pkg_provides[idx].push((abi, entry.soname.clone(), Some(dir)));
                }
            }
        } else {
            for (abi, soname) in &info.fallback_provides {
                providers
                    .entry((abi.clone(), soname.clone()))
                    .or_default()
                    .push((idx, None));
                pkg_provides[idx].push((abi.clone(), soname.clone(), None));
            }
        }
    }
    if providers.is_empty() {
        return false;
    }

    // Map each `(abi, soname)` to kept installed consumers paired with each
    // consumer object's effective ELF search directory set.
    let mut kept_consumers: HashMap<LibKey, ConsumerList> = HashMap::new();
    for (idx, info) in infos.iter().enumerate() {
        if !ctx.is_kept(idx) || clean_set.contains(&idx) {
            continue;
        }
        if !info.needed_entries.is_empty() {
            let mut same_pkg: HashMap<(String, String), Vec<DirKey>> = HashMap::new();
            for e in &info.needed_entries {
                if !e.soname.is_empty() {
                    let abi = entry_abi(e);
                    if !abi.is_empty() {
                        same_pkg
                            .entry((abi, e.soname.clone()))
                            .or_default()
                            .push(parent_dir_key(root, &e.filename));
                    }
                }
            }
            for obj in &info.needed_entries {
                if obj.needed.is_empty() {
                    continue;
                }
                let abi = entry_abi(obj);
                if abi.is_empty() {
                    continue;
                }
                let keys = consumer_search_keys(root, obj, &defpaths, &same_pkg);
                for req in &obj.needed {
                    kept_consumers
                        .entry((abi.clone(), req.clone()))
                        .or_default()
                        .push((idx, keys.clone()));
                }
            }
        } else {
            for key in &info.fallback_needs {
                kept_consumers
                    .entry(key.clone())
                    .or_default()
                    .push((idx, defpaths.clone()));
            }
        }
    }
    if kept_consumers.is_empty() {
        return false;
    }

    // Prefer protecting highest-version candidate first if multiple unkept
    // packages happen to provide the same needed SONAME.
    checked_candidates.sort_by(|&a, &b| {
        let pa = ctx.vdb_pkg(a);
        let pb = ctx.vdb_pkg(b);
        pb.cpv
            .version
            .cmp(&pa.cpv.version)
            .then_with(|| pb.counter.cmp(&pa.counter))
            .then_with(|| pa.cpv.cmp(&pb.cpv))
    });

    let mut protected_any = false;
    for cand_idx in checked_candidates {
        let mut needed_hits: Vec<(usize, String, String)> = Vec::new();
        for (abi, soname, cand_dir_opt) in &pkg_provides[cand_idx] {
            let key = (abi.clone(), soname.clone());
            let Some(consumers) = kept_consumers.get(&key) else {
                continue;
            };
            for (consumer_idx, search_keys) in consumers {
                if *consumer_idx == cand_idx {
                    continue;
                }
                // Candidate must actually lie in this consumer's library search path.
                if let Some(cand_dir) = cand_dir_opt
                    && !search_keys.contains(cand_dir)
                {
                    continue;
                }
                // Only count another kept provider if IT is also reachable by this consumer!
                let has_other_kept_provider = providers.get(&key).is_some_and(|ps| {
                    ps.iter().any(|(p, p_dir_opt)| {
                        *p != cand_idx
                            && ctx.is_kept(*p)
                            && p_dir_opt.as_ref().is_none_or(|d| search_keys.contains(d))
                    })
                });
                if !has_other_kept_provider {
                    needed_hits.push((*consumer_idx, abi.clone(), soname.clone()));
                }
            }
        }
        if needed_hits.is_empty() {
            continue;
        }

        ctx.mark_kept(cand_idx);
        protected_any = true;
        let cand_cpv = ctx.vdb_pkg(cand_idx).cpv.to_string();
        let mut sonames = BTreeSet::new();
        let mut consumer_cpvs = BTreeSet::new();
        for (consumer_idx, abi, soname) in needed_hits {
            ctx.record_rdep(
                cand_idx,
                RevSource::Pkg {
                    idx: consumer_idx,
                    class: DepClass::Rdepend,
                },
                format!("needed-elf:{abi}:{soname}"),
            );
            sonames.insert(soname);
            consumer_cpvs.insert(ctx.vdb_pkg(consumer_idx).cpv.to_string());
        }
        warnings.push(format!(
            "depclean-lib-check: keeping {cand_cpv} because {} requires shared library {}",
            consumer_cpvs.into_iter().collect::<Vec<_>>().join(", "),
            sonames.into_iter().collect::<Vec<_>>().join(", "),
        ));
    }

    protected_any
}

/// Resolves installed VDB package indices that consume any preserved shared
/// library registered in `config.sets.preserved_rebuild` (matching Portage
/// 3.0.83 `PreservedLibraryConsumerSet.load` + `LinkageMapELF.findConsumers`).
pub(crate) fn preserved_rebuild_consumers(config: &PortageConfig, vdb: &VdbIndex) -> Vec<usize> {
    if config.sets.preserved_rebuild.is_empty() {
        return Vec::new();
    }
    let root = if config.root.as_os_str().is_empty() {
        Path::new("/")
    } else {
        config.root.as_path()
    };
    let Some(vdb_root) = confined_vdb_root(root, &config.eroot()) else {
        return Vec::new();
    };

    // 1. Scan preserved libraries on disk (they are no longer in VDB NEEDED.ELF.2).
    let mut preserved_paths: HashSet<String> = HashSet::new();
    let mut preserved_inodes: HashSet<(u64, u64)> = HashSet::new();
    let mut target_dirs: HashMap<(String, String), HashSet<DirKey>> = HashMap::new();

    for entry in &config.sets.preserved_rebuild {
        // Match Portage `PreservedLibsRegistry.pruneNonExisting` (bug #406837):
        // classify preserved paths with `lstat` and only count symlinks whose
        // target still resolves to a preserved regular file in this same entry,
        // so symlinks redirected elsewhere (e.g. by eselect) never masquerade
        // as preserved libraries or hide live providers.
        for (norm, disk_path, dev_ino) in active_preserved_entry_paths(root, &entry.paths) {
            preserved_paths.insert(norm.clone());
            preserved_inodes.insert(dev_ino);
            let Ok(Some(ne)) = scan_elf_file(&disk_path, &norm) else {
                continue;
            };
            if ne.soname.is_empty() {
                continue;
            }
            // Shadow check (`LinkageMapELF.findConsumers:872-887`): if
            // `<dirname>/<soname>` exists and points to a different inode,
            // this preserved library is shadowed and has no consumers.
            if let Some(parent) = Path::new(&norm).parent() {
                let soname_rel =
                    normalize_elf_path(&format!("{}/{}", parent.to_string_lossy(), ne.soname));
                if let Ok(soname_disk) = resolve_in_root_rel(root, &soname_rel, true)
                    && let Ok(soname_meta) = fs::metadata(&soname_disk)
                    && (soname_meta.dev(), soname_meta.ino()) != dev_ino
                {
                    continue;
                }
            }
            let abi = entry_abi(&ne);
            if abi.is_empty() {
                continue;
            }
            let dir = parent_dir_key(root, &norm);
            target_dirs.entry((abi, ne.soname)).or_default().insert(dir);
        }
    }
    if target_dirs.is_empty() {
        return Vec::new();
    }

    // 2. Load installed VDB `NEEDED.ELF.2` entries and index live (non-preserved)
    //    providers for `greedy=False` satisfaction checks.
    let pkg_entries: Vec<Vec<NeededEntry>> = vdb
        .packages
        .iter()
        .map(|pkg| {
            let raw_pkg_dir = vdb_root.join(&pkg.cpv.category).join(pkg.cpv.pf());
            resolve_in_root_path(root, &raw_pkg_dir, true)
                .ok()
                .and_then(|pkg_dir| read_confined_needed_elf_2(root, &pkg_dir))
                .map(|raw| parse_needed_elf_2_lenient(&raw))
                .unwrap_or_default()
        })
        .collect();

    let mut live_providers: HashMap<(String, String), HashSet<DirKey>> = HashMap::new();
    for entries in &pkg_entries {
        for obj in entries {
            if obj.soname.is_empty()
                || is_preserved_obj(root, &obj.filename, &preserved_paths, &preserved_inodes)
            {
                continue;
            }
            let abi = entry_abi(obj);
            if !abi.is_empty() {
                live_providers
                    .entry((abi, obj.soname.clone()))
                    .or_default()
                    .insert(parent_dir_key(root, &obj.filename));
            }
        }
    }

    // 3. Match non-preserved consumer ELF objects whose search paths include a
    //    preserved provider directory and are NOT satisfied by a live provider.
    let defpaths = default_lib_dir_keys(config, root);
    let mut matched = Vec::new();
    for (idx, entries) in pkg_entries.iter().enumerate() {
        if entries.is_empty() {
            continue;
        }
        let mut same_pkg: HashMap<(String, String), Vec<DirKey>> = HashMap::new();
        for e in entries {
            if !e.soname.is_empty() {
                let abi = entry_abi(e);
                if !abi.is_empty() {
                    same_pkg
                        .entry((abi, e.soname.clone()))
                        .or_default()
                        .push(parent_dir_key(root, &e.filename));
                }
            }
        }

        let mut is_consumer = false;
        'pkg_objs: for obj in entries {
            if obj.needed.is_empty()
                || is_preserved_obj(root, &obj.filename, &preserved_paths, &preserved_inodes)
            {
                continue;
            }
            let abi = entry_abi(obj);
            if abi.is_empty() {
                continue;
            }
            let mut search_keys: Option<HashSet<DirKey>> = None;
            for req in &obj.needed {
                let key = (abi.clone(), req.clone());
                let Some(plib_dirs) = target_dirs.get(&key) else {
                    continue;
                };
                let keys = search_keys
                    .get_or_insert_with(|| consumer_search_keys(root, obj, &defpaths, &same_pkg));
                if !plib_dirs.iter().any(|d| keys.contains(d)) {
                    continue;
                }
                let satisfied_by_live = live_providers
                    .get(&key)
                    .is_some_and(|dirs| dirs.iter().any(|d| keys.contains(d)));
                if !satisfied_by_live {
                    is_consumer = true;
                    break 'pkg_objs;
                }
            }
        }
        if is_consumer {
            matched.push(idx);
        }
    }
    matched
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum DirKey {
    Inode(u64, u64),
    Path(String),
}

/// Classifies `entry_paths` with `lstat` and returns `(norm_path, disk_path,
/// (dev, ino))` for preserved regular files plus symlinks whose target still
/// resolves to a preserved regular file in the same entry (matching Portage
/// `PreservedLibsRegistry.pruneNonExisting`, bug #406837).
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
                let parent = Path::new(&norm)
                    .parent()
                    .map(|p| p.to_string_lossy())
                    .unwrap_or(std::borrow::Cow::Borrowed("/"));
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

fn dir_key(root: &Path, rel_dir: &str) -> DirKey {
    let norm = normalize_elf_path(rel_dir);
    if let Ok(abs) = resolve_in_root_rel(root, &norm, true)
        && let Ok(meta) = fs::metadata(&abs)
        && meta.is_dir()
    {
        DirKey::Inode(meta.dev(), meta.ino())
    } else {
        DirKey::Path(norm)
    }
}

fn parent_dir_key(root: &Path, rel_file: &str) -> DirKey {
    let norm = normalize_elf_path(rel_file);
    let parent = Path::new(&norm)
        .parent()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| "/".to_owned());
    dir_key(root, &parent)
}

fn is_preserved_obj(
    root: &Path,
    raw_filename: &str,
    preserved_paths: &HashSet<String>,
    preserved_inodes: &HashSet<(u64, u64)>,
) -> bool {
    let norm = normalize_elf_path(raw_filename);
    if preserved_paths.contains(&norm) {
        return true;
    }
    resolve_in_root_rel(root, &norm, true)
        .ok()
        .and_then(|abs| fs::metadata(&abs).ok())
        .is_some_and(|m| preserved_inodes.contains(&(m.dev(), m.ino())))
}

fn default_lib_dir_keys(config: &PortageConfig, root: &Path) -> HashSet<DirKey> {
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
        read_ld_so_conf(root, &eroot, &ld_conf, &mut visited, &mut dirs);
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
    dirs.into_iter().map(|d| dir_key(root, &d)).collect()
}

fn read_ld_so_conf(
    root: &Path,
    eroot: &Path,
    path: &Path,
    visited: &mut HashSet<PathBuf>,
    out: &mut Vec<String>,
) {
    let Ok(canon) = resolve_in_root_path(root, path, true) else {
        return;
    };
    if !visited.insert(canon.clone()) {
        return;
    }
    let Ok(text) = fs::read_to_string(&canon) else {
        return;
    };
    let base_dir = canon.parent().unwrap_or(eroot);
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line
            .strip_prefix("include")
            .filter(|r| r.starts_with(char::is_whitespace))
        {
            for pat in rest.split_whitespace() {
                for matched in expand_simple_include(root, eroot, base_dir, pat) {
                    read_ld_so_conf(root, eroot, &matched, visited, out);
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

fn consumer_search_keys(
    root: &Path,
    entry: &NeededEntry,
    defpaths: &HashSet<DirKey>,
    same_pkg: &HashMap<(String, String), Vec<DirKey>>,
) -> HashSet<DirKey> {
    let mut keys = defpaths.clone();
    let norm = normalize_elf_path(&entry.filename);
    let origin = Path::new(&norm)
        .parent()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| "/".to_owned());

    for rp in &entry.runpaths {
        let s = rp.replace("${ORIGIN}", &origin).replace("$ORIGIN", &origin);
        let resolved = if s.starts_with('/') {
            normalize_elf_path(&s)
        } else {
            normalize_elf_path(&format!("{origin}/{s}"))
        };
        keys.insert(dir_key(root, &resolved));
    }

    let abi = entry_abi(entry);
    for req in &entry.needed {
        if let Some(pdirs) = same_pkg.get(&(abi.clone(), req.clone())) {
            keys.extend(pdirs.iter().cloned());
        }
    }
    keys
}

fn confined_vdb_root(root: &Path, eroot: &Path) -> Option<PathBuf> {
    let vdb_root = resolve_in_root_path(root, &eroot.join("var/db/pkg"), true).ok()?;
    fs::symlink_metadata(&vdb_root)
        .is_ok_and(|m| m.file_type().is_dir())
        .then_some(vdb_root)
}

fn read_confined_needed_elf_2(root: &Path, pkg_dir: &Path) -> Option<String> {
    let path = resolve_in_root_path(root, &pkg_dir.join("NEEDED.ELF.2"), true).ok()?;
    fs::read_to_string(path).ok()
}

fn read_confined_vdb_field(root: &Path, pkg_dir: &Path, key: &str) -> Option<String> {
    // Reject symlinks escaping `root` on consolidated `metadata` or individual `key`.
    let meta_path = pkg_dir.join("metadata");
    let key_path = pkg_dir.join(key);
    let meta_confined = resolve_in_root_path(root, &meta_path, true).ok();
    let key_confined = resolve_in_root_path(root, &key_path, true).ok();
    let meta_ok = meta_confined
        .as_deref()
        .is_some_and(|p| p == meta_path || fs::symlink_metadata(&meta_path).is_err());
    let key_ok = key_confined
        .as_deref()
        .is_some_and(|p| p == key_path || fs::symlink_metadata(&key_path).is_err());
    if meta_ok && key_ok {
        return read_vdb_field(pkg_dir, key);
    }
    // If an entry is an in-root symlink (confined under `root`), read the
    // confined key file directly without letting `read_vdb_field` follow any
    // host-escaping symlink.
    key_confined.and_then(|p| {
        let s = fs::read_to_string(p).ok()?;
        let trimmed = s.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_owned())
    })
}

fn read_pkg_elf_objects(root: &Path, pkg_dir: &Path) -> PkgElfObjects {
    let mut info = PkgElfObjects::default();
    if let Some(raw) = read_confined_needed_elf_2(root, pkg_dir) {
        info.needed_entries = parse_needed_elf_2_lenient(&raw);
        return info;
    }
    // Lazily read `PROVIDES`/`REQUIRES` via `read_confined_vdb_field` (honoring both
    // Portage 3.0.83 `#format=1` consolidated `metadata` and legacy individual
    // files without escaping `ROOT`) only on the rare fallback when `NEEDED.ELF.2`
    // is absent.
    if let Some(raw) = read_confined_vdb_field(root, pkg_dir, "PROVIDES") {
        parse_soname_map(&raw, &mut info.fallback_provides);
    }
    if let Some(raw) = read_confined_vdb_field(root, pkg_dir, "REQUIRES") {
        parse_soname_map(&raw, &mut info.fallback_needs);
    }
    info
}

fn entry_abi(entry: &NeededEntry) -> String {
    if let Some(cat) = entry.multilib_category.as_deref().filter(|s| !s.is_empty()) {
        return cat.to_owned();
    }
    let approx = approx_multilib_category(&entry.arch);
    if approx != entry.arch {
        return approx.to_owned();
    }
    normalize_elf_arch(&entry.arch)
}

/// Normalizes legacy 5-field `NEEDED.ELF.2` column 0 (e.g.
/// `"ELF 64-bit LSB pie executable, x86-64"` and
/// `"ELF 64-bit LSB shared object, x86-64"`) to a consistent ABI key so
/// executables match shared libraries when `multilib_category` is omitted.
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

/// Parses Portage `PROVIDES` / `REQUIRES` lines of the form
/// `"x86_64: libfoo.so.1 libbar.so.2 x86_32: libfoo.so.1"`.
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

#[cfg(test)]
#[path = "depclean_libs_tests.rs"]
mod tests;
