//! Pure-Rust ELF32/ELF64 `PT_DYNAMIC` scanner (`NEEDED.ELF.2`), dynamic
//! linkage map, and Portage `preserved_libs_registry` JSON manager.

mod parser;
mod registry;
mod search;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::MergeError;
use crate::root_path::{
    ParentKey, normalize_rel_path, parent_key_confined, parent_key_in_root, resolve_in_root_rel,
};
use crate::vdb_write::ContentsEntry;

use parser::approx_multilib_category;
pub use parser::{scan_elf_file, scan_image_elfs};
use registry::{MAX_SYMLINK_CHAIN_HOPS, resolve_live_symlink_in_root, resolve_symlink_rel};
pub use registry::{PreservedLibEntry, PreservedLibRegistry};
use search::{
    DirKey, consumer_search_keys, default_lib_dir_keys, parent_dir_key, same_pkg_provider_dirs,
};

/// One parsed entry of Portage `NEEDED.ELF.2` (`NeededEntry.py`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeededEntry {
    /// ELF machine label (e.g. `X86_64`, `AARCH64`, `386`).
    pub arch: String,
    /// Absolute image path (e.g. `/usr/lib64/libfoo.so.1`).
    pub filename: String,
    /// `DT_SONAME` (empty if none).
    pub soname: String,
    /// `DT_RUNPATH` / `DT_RPATH` directories.
    pub runpaths: Vec<String>,
    /// `DT_NEEDED` sonames.
    pub needed: Vec<String>,
    /// Multilib category (e.g. `Some("x86_64")`).
    pub multilib_category: Option<String>,
}

impl NeededEntry {
    /// Returns the effective multilib category, falling back to Portage's
    /// approximate `e_machine` map when column 6 is absent.
    pub fn effective_category(&self) -> &str {
        self.multilib_category
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| approx_multilib_category(&self.arch))
    }
}

/// Dynamic linkage graph built from VDB `NEEDED.ELF.2` records.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LinkageMap {
    /// Entries indexed by owning package CPV.
    pub by_cpv: BTreeMap<String, Vec<NeededEntry>>,
}

impl LinkageMap {
    /// Scans all installed VDB entries under `vdb_dir` into a [`LinkageMap`].
    pub fn from_vdb(vdb_dir: &Path) -> Result<Self, MergeError> {
        let mut by_cpv = BTreeMap::new();
        let cats = match fs::read_dir(vdb_dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Self { by_cpv }),
            Err(source) => {
                return Err(MergeError::Io {
                    path: vdb_dir.to_path_buf(),
                    source,
                });
            }
        };

        for cat_ent in cats.flatten() {
            let cat_name = cat_ent.file_name().to_string_lossy().into_owned();
            if cat_name.starts_with('.') || !cat_ent.file_type().is_ok_and(|t| t.is_dir()) {
                continue;
            }
            let Ok(pkgs) = fs::read_dir(cat_ent.path()) else {
                continue;
            };
            for pkg_ent in pkgs.flatten() {
                let pf = pkg_ent.file_name().to_string_lossy().into_owned();
                if pf.starts_with('.')
                    || pf.starts_with("-MERGING-")
                    || !pkg_ent.file_type().is_ok_and(|t| t.is_dir())
                {
                    continue;
                }
                let needed_path = pkg_ent.path().join("NEEDED.ELF.2");
                let bytes = match fs::read(&needed_path) {
                    Ok(b) => b,
                    Err(e) if e.kind() == ErrorKind::NotFound => continue,
                    Err(source) => {
                        return Err(MergeError::Io {
                            path: needed_path,
                            source,
                        });
                    }
                };
                let text = String::from_utf8_lossy(&bytes);
                let entries = parse_needed_elf_2_lenient(&text);
                if !entries.is_empty() {
                    by_cpv.insert(format!("{cat_name}/{pf}"), entries);
                }
            }
        }
        Ok(Self { by_cpv })
    }

    /// Identifies old shared libraries (and strictly their `basename == soname`
    /// symlink chains, matching Portage `vartree.py:3672-3701`) disappearing from
    /// `replacing_cpvs` that are still needed by another installed VDB package
    /// whose library search paths (`ld.so.conf` + `DT_RUNPATH`/`DT_RPATH`)
    /// include the library's directory.
    pub fn find_preserved_libs(
        &self,
        root: &Path,
        replacing_cpvs: &[String],
        old_contents: &[ContentsEntry],
        new_contents: &[ContentsEntry],
    ) -> Vec<String> {
        self.find_preserved_libs_with_context(
            root,
            replacing_cpvs,
            old_contents,
            new_contents,
            &[],
            &[],
        )
    }

    /// Context-aware preserved-library discovery used by merge/unmerge
    /// transactions:
    /// - Seeds candidate libraries from BOTH old `NEEDED.ELF.2` AND any
    ///   `prior_preserved_paths` already tracked for the slot in
    ///   `preserved_libs_registry` (preventing upgrade 2 from deleting
    ///   previously preserved `.so` files still needed by active consumers).
    /// - Uses `new_elfs` (and disk ELF inspection) to key incoming replacement
    ///   providers by `(multilib_category, soname)` so `USE="-abi_x86_32"`
    ///   never matches 64-bit `/usr/lib64/libfoo.so.1` against removed 32-bit
    ///   `/usr/lib/libfoo.so.1`.
    pub fn find_preserved_libs_with_context(
        &self,
        root: &Path,
        replacing_cpvs: &[String],
        old_contents: &[ContentsEntry],
        new_contents: &[ContentsEntry],
        prior_preserved_paths: &[String],
        new_elfs: &[NeededEntry],
    ) -> Vec<String> {
        self.find_preserved_libs_in_eroot(
            root,
            root,
            replacing_cpvs,
            old_contents,
            new_contents,
            prior_preserved_paths,
            new_elfs,
            None,
        )
    }

    /// Full Prefix-aware and transitive-preserved-lib-aware discovery used by
    /// merge/unmerge transactions:
    /// - Reads default library search paths from `<eroot>/etc/ld.so.conf` (and
    ///   `<eprefix>/usr/lib`, `<eprefix>/lib`).
    /// - Includes existing preserved libraries owned by OTHER packages in
    ///   `registry` as both ELF consumers and providers (preserving transitive
    ///   cross-package dependencies such as `app -> preserved libfoo -> libbar`).
    /// - Preserves all hardlinked SONAME aliases sharing `(dev, ino)` with any
    ///   preserved library (`vartree.py:3683-3701`).
    #[allow(clippy::too_many_arguments)]
    pub fn find_preserved_libs_in_eroot(
        &self,
        root: &Path,
        eroot: &Path,
        replacing_cpvs: &[String],
        old_contents: &[ContentsEntry],
        new_contents: &[ContentsEntry],
        prior_preserved_paths: &[String],
        new_elfs: &[NeededEntry],
        registry: Option<&PreservedLibRegistry>,
    ) -> Vec<String> {
        let replacing: HashSet<&str> = replacing_cpvs.iter().map(String::as_str).collect();
        let defpaths = default_lib_dir_keys(root, eroot);

        let (new_paths, new_parent_keys, new_typed_dirs, new_untyped_dirs) =
            index_new_providers(root, new_contents, new_elfs);

        let mut other_providers: HashMap<(String, String), HashSet<DirKey>> = HashMap::new();
        let mut other_consumers: HashMap<(String, String), Vec<HashSet<DirKey>>> = HashMap::new();
        for (cpv, entries) in &self.by_cpv {
            if replacing.contains(cpv.as_str()) {
                continue;
            }
            let same_pkg = same_pkg_provider_dirs(root, entries);
            for e in entries {
                let cat = e.effective_category().to_owned();
                if !e.soname.is_empty() {
                    other_providers
                        .entry((cat.clone(), e.soname.clone()))
                        .or_default()
                        .insert(parent_dir_key(root, &e.filename));
                }
                if !e.needed.is_empty() {
                    let c_dirs = consumer_search_keys(root, e, &defpaths, &same_pkg);
                    for req in &e.needed {
                        other_consumers
                            .entry((cat.clone(), req.clone()))
                            .or_default()
                            .push(c_dirs.clone());
                    }
                }
            }
        }

        // Include existing preserved libraries owned by OTHER packages in
        // `preserved_libs_registry` as live ELF providers & consumers so
        // transitive preserved chains across packages (`app -> libfoo -> libbar`)
        // never delete `libbar` while `libfoo` is still preserved.
        let empty_same = HashMap::new();
        if let Some(reg) = registry {
            for entry in reg.entries.values() {
                if replacing.contains(entry.cpv.as_str()) {
                    continue;
                }
                for raw in &entry.paths {
                    let p = normalize_rel_path(raw);
                    let abs = resolve_in_root_rel(root, &p, false);
                    let Ok(meta) = fs::symlink_metadata(&abs) else {
                        continue;
                    };
                    if !meta.file_type().is_file() {
                        continue;
                    }
                    let Some(ne) = scan_elf_file(&abs, &p).ok().flatten() else {
                        continue;
                    };
                    let cat = ne.effective_category().to_owned();
                    if !ne.soname.is_empty() {
                        other_providers
                            .entry((cat.clone(), ne.soname.clone()))
                            .or_default()
                            .insert(parent_dir_key(root, &p));
                    }
                    if !ne.needed.is_empty() {
                        let c_dirs = consumer_search_keys(root, &ne, &defpaths, &empty_same);
                        for req in &ne.needed {
                            other_consumers
                                .entry((cat.clone(), req.clone()))
                                .or_default()
                                .push(c_dirs.clone());
                        }
                    }
                }
            }
        }

        struct ReplLib {
            category: String,
            soname: String,
            needed: Vec<String>,
            path: String,
            prov_dir: DirKey,
            search_keys: HashSet<DirKey>,
        }
        let mut repl_libs: Vec<ReplLib> = Vec::new();
        let mut seen_repl_paths: HashSet<String> = HashSet::new();

        for cpv in replacing_cpvs {
            let Some(entries) = self.by_cpv.get(cpv) else {
                continue;
            };
            let same_pkg = same_pkg_provider_dirs(root, entries);
            for e in entries {
                if e.soname.is_empty() {
                    continue;
                }
                let path = normalize_rel_path(&e.filename);
                let abs = resolve_in_root_rel(root, &path, false);
                if is_replaced_in_new(&path, &abs, &new_paths, &new_parent_keys) {
                    continue;
                }
                if !seen_repl_paths.insert(path.clone()) {
                    continue;
                }
                repl_libs.push(ReplLib {
                    category: e.effective_category().to_owned(),
                    soname: e.soname.clone(),
                    needed: e.needed.clone(),
                    prov_dir: parent_dir_key(root, &path),
                    search_keys: consumer_search_keys(root, e, &defpaths, &same_pkg),
                    path,
                });
            }
        }

        // Seed previously preserved `.so` files tracked in `preserved_libs_registry`
        // for this `cp:slot` so upgrade 2 (`A-2.0 -> A-3.0`) or rebuilds never drop
        // libraries still needed by live consumers.
        for raw in prior_preserved_paths {
            let path = normalize_rel_path(raw);
            let abs = resolve_in_root_rel(root, &path, false);
            if is_replaced_in_new(&path, &abs, &new_paths, &new_parent_keys) {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&abs) else {
                continue;
            };
            if !meta.file_type().is_file() {
                continue;
            }
            if !seen_repl_paths.insert(path.clone()) {
                continue;
            }
            let Some(ne) = scan_elf_file(&abs, &path).ok().flatten() else {
                continue;
            };
            if ne.soname.is_empty() {
                continue;
            }
            let search_keys = consumer_search_keys(root, &ne, &defpaths, &empty_same);
            repl_libs.push(ReplLib {
                category: ne.effective_category().to_owned(),
                soname: ne.soname,
                needed: ne.needed,
                prov_dir: parent_dir_key(root, &path),
                search_keys,
                path,
            });
        }

        let mut repl_by_key: HashMap<(String, String), Vec<usize>> = HashMap::new();
        for (idx, lib) in repl_libs.iter().enumerate() {
            repl_by_key
                .entry((lib.category.clone(), lib.soname.clone()))
                .or_default()
                .push(idx);
        }

        let mut keep_flags = vec![false; repl_libs.len()];
        let mut queue = VecDeque::new();
        for (idx, lib) in repl_libs.iter().enumerate() {
            let key = (lib.category.clone(), lib.soname.clone());
            let Some(consumers) = other_consumers.get(&key) else {
                continue;
            };
            let alt_vdb = other_providers.get(&key);
            let alt_new = new_typed_dirs.get(&key);
            let untyped_same_dir = new_untyped_dirs
                .get(&lib.soname)
                .is_some_and(|dirs| dirs.contains(&lib.prov_dir));
            if consumers.iter().any(|c_dirs| {
                c_dirs.contains(&lib.prov_dir)
                    && !alt_vdb.is_some_and(|dirs| dirs.iter().any(|d| c_dirs.contains(d)))
                    && !alt_new.is_some_and(|dirs| dirs.iter().any(|d| c_dirs.contains(d)))
                    && !untyped_same_dir
            }) {
                keep_flags[idx] = true;
                queue.push_back(idx);
            }
        }
        // Transitively preserve intra-package dependencies of preserved libs (`vartree.py:3654-3669`).
        while let Some(idx) = queue.pop_front() {
            let cat = repl_libs[idx].category.clone();
            let reqs = repl_libs[idx].needed.clone();
            let c_dirs = repl_libs[idx].search_keys.clone();
            for req in reqs {
                let key = (cat.clone(), req.clone());
                if other_providers
                    .get(&key)
                    .is_some_and(|dirs| dirs.iter().any(|d| c_dirs.contains(d)))
                    || new_typed_dirs
                        .get(&key)
                        .is_some_and(|dirs| dirs.iter().any(|d| c_dirs.contains(d)))
                {
                    continue;
                }
                if let Some(deps) = repl_by_key.get(&key) {
                    for &dep_idx in deps {
                        let untyped_same_dir = new_untyped_dirs
                            .get(&req)
                            .is_some_and(|dirs| dirs.contains(&repl_libs[dep_idx].prov_dir));
                        if !keep_flags[dep_idx]
                            && !untyped_same_dir
                            && c_dirs.contains(&repl_libs[dep_idx].prov_dir)
                        {
                            keep_flags[dep_idx] = true;
                            queue.push_back(dep_idx);
                        }
                    }
                }
            }
        }

        let mut preserved_objs: BTreeMap<String, String> = BTreeMap::new();
        let mut preserved_canon: HashMap<PathBuf, String> = HashMap::new();
        let mut preserved_inodes: HashMap<(u64, u64), String> = HashMap::new();
        for (idx, lib) in repl_libs.into_iter().enumerate() {
            if !keep_flags[idx] {
                continue;
            }
            let abs = resolve_in_root_rel(root, &lib.path, true);
            if let Ok(st) = fs::symlink_metadata(&abs) {
                preserved_inodes.insert((st.dev(), st.ino()), lib.soname.clone());
            }
            preserved_canon.insert(abs, lib.soname.clone());
            preserved_objs.insert(lib.path, lib.soname);
        }

        if preserved_objs.is_empty() {
            return Vec::new();
        }

        // Preserve ONLY symlinks whose basename equals the preserved library's SONAME
        // (matching `vartree.py:3672-3701`; never preserve unversioned `.so` linker links),
        // plus any intermediate hops along multi-hop SONAME symlink chains.
        let mut old_syms: HashMap<String, String> = old_contents
            .iter()
            .filter_map(|e| match e {
                ContentsEntry::Sym { path, target, .. } => {
                    Some((normalize_rel_path(path), target.clone()))
                }
                _ => None,
            })
            .collect();
        for raw in prior_preserved_paths {
            let p = normalize_rel_path(raw);
            if old_syms.contains_key(&p) {
                continue;
            }
            let abs = resolve_in_root_rel(root, &p, false);
            if fs::symlink_metadata(&abs).is_ok_and(|m| m.file_type().is_symlink())
                && let Ok(tgt) = fs::read_link(&abs)
            {
                old_syms.insert(p, tgt.to_string_lossy().into_owned());
            }
        }

        let mut out: BTreeSet<String> = preserved_objs.keys().cloned().collect();
        // Preserve ALL hardlinked regular-file aliases sharing `(dev, ino)` with
        // any preserved object (matching Portage `vartree.py:3683-3701`, e.g.
        // hardlinked SONAME aliases like `libfoo.so.1` hardlinked to `libfoo.so.1.2`).
        if !preserved_inodes.is_empty() {
            for entry in old_contents {
                if let ContentsEntry::Obj { path, .. } = entry {
                    let norm = normalize_rel_path(path);
                    let abs = resolve_in_root_rel(root, &norm, false);
                    if !is_replaced_in_new(&norm, &abs, &new_paths, &new_parent_keys)
                        && let Ok(st) = fs::symlink_metadata(&abs)
                        && st.file_type().is_file()
                        && preserved_inodes.contains_key(&(st.dev(), st.ino()))
                    {
                        out.insert(norm);
                    }
                }
            }
        }
        for sym_path in old_syms.keys() {
            let Some(base) = Path::new(sym_path).file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            let sym_abs = resolve_in_root_rel(root, sym_path, false);
            if is_replaced_in_new(sym_path, &sym_abs, &new_paths, &new_parent_keys) {
                continue;
            }
            let Some((resolved_rel, hops)) = resolve_symlink_chain_hops(root, sym_path, &old_syms)
            else {
                continue;
            };
            let resolved_abs = resolve_in_root_rel(root, &resolved_rel, true);
            let target_soname = preserved_objs
                .get(&resolved_rel)
                .or_else(|| preserved_canon.get(&resolved_abs))
                .or_else(|| {
                    fs::symlink_metadata(&resolved_abs)
                        .ok()
                        .and_then(|st| preserved_inodes.get(&(st.dev(), st.ino())))
                });
            if target_soname.is_some_and(|sn| sn == base) {
                for hop in hops {
                    let hop_abs = resolve_in_root_rel(root, &hop, false);
                    if !is_replaced_in_new(&hop, &hop_abs, &new_paths, &new_parent_keys) {
                        out.insert(hop);
                    }
                }
            }
        }
        out.into_iter().collect()
    }

    /// Identifies tracked preserved libraries in `registry` that no longer have
    /// any live consumer in VDB (matching `vartree.py:3758` + `LinkageMapELF.py`),
    /// returning a map of `owner_cpv -> unused_paths` ready to unlink and prune.
    pub fn find_unused_preserved_libs(
        &self,
        registry: &PreservedLibRegistry,
        root: &Path,
        excluding_cpvs: &[String],
    ) -> BTreeMap<String, Vec<String>> {
        self.find_unused_preserved_libs_in_eroot(registry, root, root, excluding_cpvs)
    }

    /// Prefix-aware [`Self::find_unused_preserved_libs`] reading default
    /// library search paths from `<eroot>/etc/ld.so.conf`.
    pub fn find_unused_preserved_libs_in_eroot(
        &self,
        registry: &PreservedLibRegistry,
        root: &Path,
        eroot: &Path,
        excluding_cpvs: &[String],
    ) -> BTreeMap<String, Vec<String>> {
        if registry.entries.is_empty() {
            return BTreeMap::new();
        }
        let excluded: HashSet<&str> = excluding_cpvs.iter().map(String::as_str).collect();
        let defpaths = default_lib_dir_keys(root, eroot);

        struct PlibInfo {
            cpv: String,
            path: String,
            prov_dir: DirKey,
            category: String,
            soname: String,
            needed: Vec<String>,
            search_keys: HashSet<DirKey>,
        }
        let mut plib_objs: Vec<PlibInfo> = Vec::new();
        let mut symlinks_by_target: HashMap<String, Vec<(String, String)>> = HashMap::new();
        let mut missing_by_cpv: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let empty_same = HashMap::new();

        for entry in registry.entries.values() {
            let mut reg_by_path: HashMap<String, String> = HashMap::new();
            let mut reg_by_canon: HashMap<PathBuf, String> = HashMap::new();
            let mut reg_by_inode: HashMap<(u64, u64), String> = HashMap::new();
            let mut syms: Vec<String> = Vec::new();

            for raw in &entry.paths {
                let p = normalize_rel_path(raw);
                let abs = resolve_in_root_rel(root, &p, false);
                let Ok(meta) = fs::symlink_metadata(&abs) else {
                    missing_by_cpv
                        .entry(entry.cpv.clone())
                        .or_default()
                        .insert(p);
                    continue;
                };
                if meta.file_type().is_symlink() {
                    syms.push(p);
                } else if meta.is_file() {
                    let canon = resolve_in_root_rel(root, &p, true);
                    reg_by_path.insert(p.clone(), p.clone());
                    reg_by_canon.insert(canon, p.clone());
                    reg_by_inode.insert((meta.dev(), meta.ino()), p.clone());
                    let basename = Path::new(&p)
                        .file_name()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    let prov_dir = parent_dir_key(root, &p);
                    let (category, soname, needed, search_keys) =
                        match scan_elf_file(&abs, &p).ok().flatten() {
                            Some(ne) => {
                                let cat = ne.effective_category().to_owned();
                                let sn = if ne.soname.is_empty() {
                                    basename
                                } else {
                                    ne.soname.clone()
                                };
                                let sk = consumer_search_keys(root, &ne, &defpaths, &empty_same);
                                (cat, sn, ne.needed, sk)
                            }
                            None => (String::new(), basename, Vec::new(), defpaths.clone()),
                        };
                    plib_objs.push(PlibInfo {
                        cpv: entry.cpv.clone(),
                        path: p,
                        prov_dir,
                        category,
                        soname,
                        needed,
                        search_keys,
                    });
                }
            }
            for sym_path in syms {
                let target_owner = resolve_live_symlink_in_root(root, &sym_path).and_then(
                    |(rel_target, abs_target, ino)| {
                        reg_by_path
                            .get(&rel_target)
                            .or_else(|| reg_by_canon.get(&abs_target))
                            .or_else(|| ino.and_then(|k| reg_by_inode.get(&k)))
                            .cloned()
                    },
                );
                if let Some(target_path) = target_owner {
                    symlinks_by_target
                        .entry(target_path)
                        .or_default()
                        .push((entry.cpv.clone(), sym_path));
                } else {
                    missing_by_cpv
                        .entry(entry.cpv.clone())
                        .or_default()
                        .insert(sym_path);
                }
            }
        }

        let mut live_providers: HashMap<(String, String), HashSet<DirKey>> = HashMap::new();
        let mut live_consumers: HashMap<(String, String), Vec<HashSet<DirKey>>> = HashMap::new();
        for (cpv, entries) in &self.by_cpv {
            if excluded.contains(cpv.as_str()) {
                continue;
            }
            let same_pkg = same_pkg_provider_dirs(root, entries);
            for e in entries {
                if fs::symlink_metadata(resolve_in_root_rel(root, &e.filename, false)).is_err() {
                    continue;
                }
                let cat = e.effective_category().to_owned();
                if !e.soname.is_empty() {
                    live_providers
                        .entry((cat.clone(), e.soname.clone()))
                        .or_default()
                        .insert(parent_dir_key(root, &e.filename));
                }
                if !e.needed.is_empty() {
                    let c_dirs = consumer_search_keys(root, e, &defpaths, &same_pkg);
                    for req in &e.needed {
                        live_consumers
                            .entry((cat.clone(), req.clone()))
                            .or_default()
                            .push(c_dirs.clone());
                    }
                }
            }
        }

        let mut by_soname: HashMap<(String, String), Vec<usize>> = HashMap::new();
        for (idx, info) in plib_objs.iter().enumerate() {
            if !info.soname.is_empty() {
                by_soname
                    .entry((info.category.clone(), info.soname.clone()))
                    .or_default()
                    .push(idx);
            }
        }

        let mut needed_flags = vec![false; plib_objs.len()];
        let mut queue = VecDeque::new();
        for (idx, info) in plib_objs.iter().enumerate() {
            if info.soname.is_empty() {
                continue;
            }
            let key = (info.category.clone(), info.soname.clone());
            let Some(consumers) = live_consumers.get(&key) else {
                continue;
            };
            let alt = live_providers.get(&key);
            let needed = consumers.iter().any(|c_dirs| {
                c_dirs.contains(&info.prov_dir)
                    && !alt.is_some_and(|dirs| dirs.iter().any(|d| c_dirs.contains(d)))
            });
            if needed {
                needed_flags[idx] = true;
                queue.push_back(idx);
            }
        }
        while let Some(idx) = queue.pop_front() {
            let cat = plib_objs[idx].category.clone();
            let reqs = plib_objs[idx].needed.clone();
            let cur_dirs = plib_objs[idx].search_keys.clone();
            for req in reqs {
                let key = (cat.clone(), req);
                if live_providers
                    .get(&key)
                    .is_some_and(|dirs| dirs.iter().any(|d| cur_dirs.contains(d)))
                {
                    continue;
                }
                if let Some(dep_idxs) = by_soname.get(&key) {
                    for &dep_idx in dep_idxs {
                        if !needed_flags[dep_idx] && cur_dirs.contains(&plib_objs[dep_idx].prov_dir)
                        {
                            needed_flags[dep_idx] = true;
                            queue.push_back(dep_idx);
                        }
                    }
                }
            }
        }

        let mut unused: BTreeMap<String, BTreeSet<String>> = missing_by_cpv;
        for (idx, info) in plib_objs.into_iter().enumerate() {
            if !needed_flags[idx] {
                if let Some(syms) = symlinks_by_target.get(&info.path) {
                    for (sym_cpv, sym_path) in syms {
                        unused
                            .entry(sym_cpv.clone())
                            .or_default()
                            .insert(sym_path.clone());
                    }
                }
                unused.entry(info.cpv).or_default().insert(info.path);
            }
        }
        unused
            .into_iter()
            .map(|(k, v)| (k, v.into_iter().collect()))
            .collect()
    }
}

/// Parses a `NEEDED.ELF.2` file into [`NeededEntry`] records.
pub fn parse_needed_elf_2(text: &str) -> Result<Vec<NeededEntry>, MergeError> {
    let mut out = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        out.push(parse_needed_elf_2_line(line)?);
    }
    Ok(out)
}

/// Lenient `NEEDED.ELF.2` parser used when scanning unrelated installed VDB
/// packages (`LinkageMapELF.py:349-362`): skips malformed or NUL-corrupted
/// lines instead of aborting every merge/unmerge on the system.
pub(crate) fn parse_needed_elf_2_lenient(text: &str) -> Vec<NeededEntry> {
    let mut out = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.trim().is_empty() || line.contains('\0') {
            continue;
        }
        if let Ok(entry) = parse_needed_elf_2_line(line) {
            out.push(entry);
        }
    }
    out
}

fn parse_needed_elf_2_line(line: &str) -> Result<NeededEntry, MergeError> {
    if line.contains('\0') {
        return Err(MergeError::Vdb(format!(
            "NUL byte in NEEDED.ELF.2 line: {line:?}"
        )));
    }
    let fields: Vec<&str> = line.split(';').collect();
    if fields.len() < 5 {
        return Err(MergeError::Vdb(format!(
            "wrong number of fields in NEEDED.ELF.2 line: {line}"
        )));
    }
    let multilib_category = fields
        .get(5)
        .copied()
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let rpath_raw = if fields[3] == "  -  " { "" } else { fields[3] };
    let runpaths = rpath_raw
        .split(':')
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    let needed = fields[4]
        .split(',')
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    Ok(NeededEntry {
        arch: fields[0].to_owned(),
        filename: fields[1].to_owned(),
        soname: fields[2].to_owned(),
        runpaths,
        needed,
        multilib_category,
    })
}

/// Formats [`NeededEntry`] records in exact Portage `NEEDED.ELF.2` format.
pub fn format_needed_elf_2(entries: &[NeededEntry]) -> String {
    let mut out = String::new();
    for e in entries {
        out.push_str(&e.arch);
        out.push(';');
        out.push_str(&e.filename);
        out.push(';');
        out.push_str(&e.soname);
        out.push(';');
        out.push_str(&e.runpaths.join(":"));
        out.push(';');
        out.push_str(&e.needed.join(","));
        out.push(';');
        if let Some(cat) = &e.multilib_category {
            out.push_str(cat);
        }
        out.push('\n');
    }
    out
}

#[allow(clippy::type_complexity)]
fn index_new_providers(
    root: &Path,
    new_contents: &[ContentsEntry],
    new_elfs: &[NeededEntry],
) -> (
    HashSet<String>,
    HashSet<ParentKey>,
    HashMap<(String, String), HashSet<DirKey>>,
    HashMap<String, HashSet<DirKey>>,
) {
    let mut new_paths: HashSet<String> = HashSet::new();
    let mut new_parent_keys: HashSet<ParentKey> = HashSet::new();
    let mut new_typed_dirs: HashMap<(String, String), HashSet<DirKey>> = HashMap::new();
    let mut new_untyped_dirs: HashMap<String, HashSet<DirKey>> = HashMap::new();

    let mut elf_by_path: HashMap<String, (String, String)> = HashMap::new();
    let mut elf_by_canon: HashMap<PathBuf, (String, String)> = HashMap::new();
    for e in new_elfs {
        if e.soname.is_empty() {
            continue;
        }
        let p = normalize_rel_path(&e.filename);
        let cat = e.effective_category().to_owned();
        let pdir = parent_dir_key(root, &p);
        new_typed_dirs
            .entry((cat.clone(), e.soname.clone()))
            .or_default()
            .insert(pdir.clone());
        if let Some(name) = Path::new(&p).file_name().and_then(|s| s.to_str()) {
            new_typed_dirs
                .entry((cat.clone(), name.to_owned()))
                .or_default()
                .insert(pdir);
        }
        elf_by_canon.insert(
            resolve_in_root_rel(root, &p, true),
            (cat.clone(), e.soname.clone()),
        );
        elf_by_path.insert(p, (cat, e.soname.clone()));
    }

    let new_syms: HashMap<String, String> = new_contents
        .iter()
        .filter_map(|e| match e {
            ContentsEntry::Sym { path, target, .. } => {
                Some((normalize_rel_path(path), target.clone()))
            }
            _ => None,
        })
        .collect();

    for entry in new_contents {
        let p = normalize_rel_path(entry.path());
        if let Some(key) = parent_key_in_root(root, &p) {
            new_parent_keys.insert(key);
        }
        new_paths.insert(p.clone());

        if matches!(entry, ContentsEntry::Dir { .. }) {
            continue;
        }
        let pdir = parent_dir_key(root, &p);
        let Some(name) = Path::new(&p).file_name().and_then(|s| s.to_str()) else {
            continue;
        };

        let resolved_elf = if let Some(info) = elf_by_path.get(&p) {
            Some(info.clone())
        } else if let ContentsEntry::Sym { .. } = entry {
            resolve_symlink_chain_hops(root, &p, &new_syms).and_then(|(tgt, _)| {
                elf_by_path
                    .get(&tgt)
                    .cloned()
                    .or_else(|| {
                        elf_by_canon
                            .get(&resolve_in_root_rel(root, &tgt, true))
                            .cloned()
                    })
                    .or_else(|| scan_elf_cat_soname(root, &tgt))
            })
        } else {
            scan_elf_cat_soname(root, &p)
        };

        if let Some((cat, soname)) = resolved_elf {
            new_typed_dirs
                .entry((cat.clone(), soname))
                .or_default()
                .insert(pdir.clone());
            new_typed_dirs
                .entry((cat, name.to_owned()))
                .or_default()
                .insert(pdir);
        } else if new_elfs.is_empty()
            && fs::symlink_metadata(resolve_in_root_rel(root, &p, false)).is_err()
        {
            // Purely synthetic `ContentsEntry` unit tests (where replacement files
            // were not materialized on disk and no `new_elfs` were provided):
            // allow same-directory fallback only (never across `/usr/lib` vs `/usr/lib64`).
            new_untyped_dirs
                .entry(name.to_owned())
                .or_default()
                .insert(pdir);
        }
    }

    (new_paths, new_parent_keys, new_typed_dirs, new_untyped_dirs)
}

fn scan_elf_cat_soname(root: &Path, rel: &str) -> Option<(String, String)> {
    let abs = resolve_in_root_rel(root, rel, true);
    if !fs::symlink_metadata(&abs).is_ok_and(|m| m.file_type().is_file()) {
        return None;
    }
    let ne = scan_elf_file(&abs, rel).ok().flatten()?;
    if ne.soname.is_empty() {
        return None;
    }
    Some((ne.effective_category().to_owned(), ne.soname))
}

fn is_replaced_in_new(
    norm_path: &str,
    abs_confined: &Path,
    new_paths: &HashSet<String>,
    new_parent_keys: &HashSet<ParentKey>,
) -> bool {
    new_paths.contains(norm_path)
        || parent_key_confined(abs_confined).is_some_and(|k| new_parent_keys.contains(&k))
}

/// Follows a symlink chain starting at `start` (up to [`MAX_SYMLINK_CHAIN_HOPS`]
/// with cycle detection), returning `(final_target_rel, visited_owned_hops)`.
fn resolve_symlink_chain_hops(
    root: &Path,
    start: &str,
    syms: &HashMap<String, String>,
) -> Option<(String, Vec<String>)> {
    let mut cur = normalize_rel_path(start);
    let mut visited: HashSet<String> = HashSet::new();
    let mut hops: Vec<String> = Vec::new();

    for _ in 0..=MAX_SYMLINK_CHAIN_HOPS {
        if !visited.insert(cur.clone()) {
            return None;
        }
        let target = if let Some(t) = syms.get(&cur) {
            hops.push(cur.clone());
            t.clone()
        } else {
            let abs = resolve_in_root_rel(root, &cur, false);
            if fs::symlink_metadata(&abs).is_ok_and(|m| m.file_type().is_symlink())
                && let Ok(t) = fs::read_link(&abs)
            {
                t.to_string_lossy().into_owned()
            } else {
                return (!hops.is_empty()).then_some((cur, hops));
            }
        };
        let next = resolve_symlink_rel(&cur, &target);
        cur = next;
    }
    None
}
