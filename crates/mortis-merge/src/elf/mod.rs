//! Pure-Rust ELF32/ELF64 `PT_DYNAMIC` scanner (`NEEDED.ELF.2`), dynamic
//! linkage map, and Portage `preserved_libs_registry` JSON manager.

mod parser;
mod registry;
mod search;
mod unused;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use mortis_store::sys::root_path::{
    ParentKey, normalize_rel_path, parent_key_confined, parent_key_in_root, resolve_in_root_rel,
};

use crate::MergeError;
use crate::vdb_write::ContentsEntry;

pub use mortis_store::elf::{NeededEntry, parse_needed_elf_2_lenient};
pub(crate) use parser::refresh_needed_elf_2;
pub use parser::{scan_elf_file, scan_image_elfs};
pub(crate) use registry::PlibGuard;
use registry::resolve_symlink_chain_hops;
pub use registry::{PreservedLibEntry, PreservedLibRegistry};
use search::{
    DirKey, collect_obj_provider_dirs, consumer_search_keys, default_lib_dir_keys, parent_dir_key,
    parse_vdb_contents_symlinks, same_pkg_provider_dirs,
};
use unused::is_shadowed_by_soname;

/// Dynamic linkage graph built from VDB `NEEDED.ELF.2` records.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LinkageMap {
    /// Entries indexed by owning package CPV.
    pub by_cpv: BTreeMap<String, Vec<NeededEntry>>,
    /// Installed `CONTENTS` symlinks per CPV for cross-dir SONAME provider lookup (`M-03`).
    syms_by_cpv: BTreeMap<String, HashMap<String, String>>,
}

impl LinkageMap {
    /// Scans all installed VDB entries under `vdb_dir` into a [`LinkageMap`].
    pub fn from_vdb(vdb_dir: &Path) -> Result<Self, MergeError> {
        let mut by_cpv = BTreeMap::new();
        let mut syms_by_cpv = BTreeMap::new();
        let cats = match fs::read_dir(vdb_dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return Ok(Self {
                    by_cpv,
                    syms_by_cpv,
                });
            }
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
                    let cpv = format!("{cat_name}/{pf}");
                    if entries.iter().any(|e| !e.soname.is_empty())
                        && let Ok(contents_txt) =
                            fs::read_to_string(pkg_ent.path().join("CONTENTS"))
                    {
                        let syms = parse_vdb_contents_symlinks(&contents_txt);
                        if !syms.is_empty() {
                            syms_by_cpv.insert(cpv.clone(), syms);
                        }
                    }
                    by_cpv.insert(cpv, entries);
                }
            }
        }
        Ok(Self {
            by_cpv,
            syms_by_cpv,
        })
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
        cp_slot: Option<&str>,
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
            let pkg_syms = self.syms_by_cpv.get(cpv);
            let same_pkg = same_pkg_provider_dirs(root, entries, pkg_syms);
            for ((cat, soname), dirs) in &same_pkg {
                other_providers
                    .entry((cat.clone(), soname.clone()))
                    .or_default()
                    .extend(dirs.iter().cloned());
            }
            for e in entries {
                if !e.needed.is_empty() {
                    let cat = e.effective_category().to_owned();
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
        // never delete `libbar` while `libfoo` is still preserved. Group by
        // owner `cpv` for implicit same-package provider runpaths (`MERGE-2`).
        if let Some(reg) = registry {
            for (slot_key, entry) in &reg.entries {
                if Some(slot_key.as_str()) == cp_slot || replacing.contains(entry.cpv.as_str()) {
                    continue;
                }
                let mut reg_objs: Vec<(String, String, String)> = Vec::new();
                let mut reg_consumers: Vec<(String, NeededEntry)> = Vec::new();
                let mut reg_syms: HashMap<String, String> = HashMap::new();
                for raw in &entry.paths {
                    let p = normalize_rel_path(raw);
                    let Ok(abs) = resolve_in_root_rel(root, &p, false) else {
                        continue;
                    };
                    let Ok(meta) = fs::symlink_metadata(&abs) else {
                        continue;
                    };
                    if meta.file_type().is_symlink() {
                        if let Ok(tgt) = fs::read_link(&abs) {
                            reg_syms.insert(p, tgt.to_string_lossy().into_owned());
                        }
                        continue;
                    }
                    if !meta.file_type().is_file() {
                        continue;
                    }
                    let Some(ne) = scan_elf_file(&abs, &p).ok().flatten() else {
                        continue;
                    };
                    let cat = ne.effective_category().to_owned();
                    if !ne.soname.is_empty() {
                        reg_objs.push((cat.clone(), p, ne.soname.clone()));
                    }
                    if !ne.needed.is_empty() {
                        reg_consumers.push((cat, ne));
                    }
                }
                let obj_pairs: Vec<(String, String)> = reg_objs
                    .iter()
                    .map(|(_, p, sn)| (p.clone(), sn.clone()))
                    .collect();
                let sym_opt = (!reg_syms.is_empty()).then_some(&reg_syms);
                let mut reg_same_pkg: HashMap<(String, String), Vec<DirKey>> = HashMap::new();
                if let Some(vdb_entries) = self.by_cpv.get(&entry.cpv) {
                    reg_same_pkg =
                        same_pkg_provider_dirs(root, vdb_entries, self.syms_by_cpv.get(&entry.cpv));
                }
                for ((cat, _, sn), dirs) in reg_objs
                    .into_iter()
                    .zip(collect_obj_provider_dirs(root, &obj_pairs, sym_opt, false))
                {
                    reg_same_pkg
                        .entry((cat.clone(), sn.clone()))
                        .or_default()
                        .extend(dirs.iter().cloned());
                    other_providers.entry((cat, sn)).or_default().extend(dirs);
                }
                for (cat, ne) in reg_consumers {
                    let c_dirs = consumer_search_keys(root, &ne, &defpaths, &reg_same_pkg);
                    for req in &ne.needed {
                        other_consumers
                            .entry((cat.clone(), req.clone()))
                            .or_default()
                            .push(c_dirs.clone());
                    }
                }
            }
        }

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
            if let Ok(abs) = resolve_in_root_rel(root, &p, false)
                && fs::symlink_metadata(&abs).is_ok_and(|m| m.file_type().is_symlink())
                && let Ok(tgt) = fs::read_link(&abs)
            {
                old_syms.insert(p, tgt.to_string_lossy().into_owned());
            }
        }
        let old_syms_opt = (!old_syms.is_empty()).then_some(&old_syms);

        struct ReplLib {
            owner: String,
            category: String,
            soname: String,
            needed: Vec<String>,
            path: String,
            prov_dirs: HashSet<DirKey>,
            search_keys: HashSet<DirKey>,
            deferred_ne: Option<NeededEntry>,
            shadowed: bool,
        }
        let mut repl_libs: Vec<ReplLib> = Vec::new();
        let mut seen_repl_paths: HashSet<String> = HashSet::new();

        for cpv in replacing_cpvs {
            let Some(entries) = self.by_cpv.get(cpv) else {
                continue;
            };
            let pkg_syms = self.syms_by_cpv.get(cpv).or(old_syms_opt);
            let same_pkg = same_pkg_provider_dirs(root, entries, pkg_syms);
            for e in entries {
                if e.soname.is_empty() {
                    continue;
                }
                let path = normalize_rel_path(&e.filename);
                let Ok(abs) = resolve_in_root_rel(root, &path, false) else {
                    continue;
                };
                if is_replaced_in_new(&path, &abs, &new_paths, &new_parent_keys) {
                    continue;
                }
                if !seen_repl_paths.insert(path.clone()) {
                    continue;
                }
                let shadowed = is_shadowed_by_soname(root, &path, &e.soname);
                repl_libs.push(ReplLib {
                    owner: cpv.clone(),
                    category: e.effective_category().to_owned(),
                    soname: e.soname.clone(),
                    needed: e.needed.clone(),
                    prov_dirs: HashSet::from([parent_dir_key(root, &path)]),
                    search_keys: consumer_search_keys(root, e, &defpaths, &same_pkg),
                    deferred_ne: None,
                    shadowed,
                    path,
                });
            }
        }

        // Map each prior preserved path to its owner CPV from `registry` when
        // available so implicit same-owner runpaths match `LinkageMapELF.py:386-412`.
        let mut prior_owner_by_path: HashMap<String, String> = HashMap::new();
        if let Some(reg) = registry {
            for (slot_key, entry) in &reg.entries {
                if Some(slot_key.as_str()) == cp_slot || replacing.contains(entry.cpv.as_str()) {
                    for p in &entry.paths {
                        prior_owner_by_path
                            .entry(normalize_rel_path(p))
                            .or_insert_with(|| entry.cpv.clone());
                    }
                }
            }
        }
        let default_prior_owner = cp_slot
            .map(str::to_owned)
            .or_else(|| replacing_cpvs.first().cloned())
            .unwrap_or_default();

        // Seed previously preserved `.so` files tracked in `preserved_libs_registry`
        // for this `cp:slot` so upgrade 2 (`A-2.0 -> A-3.0`) or rebuilds never drop
        // libraries still needed by live consumers.
        for raw in prior_preserved_paths {
            let path = normalize_rel_path(raw);
            let Ok(abs) = resolve_in_root_rel(root, &path, false) else {
                continue;
            };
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
            let owner = prior_owner_by_path
                .get(&path)
                .cloned()
                .unwrap_or_else(|| default_prior_owner.clone());
            let shadowed = is_shadowed_by_soname(root, &path, &ne.soname);
            repl_libs.push(ReplLib {
                owner,
                category: ne.effective_category().to_owned(),
                soname: ne.soname.clone(),
                needed: ne.needed.clone(),
                prov_dirs: HashSet::from([parent_dir_key(root, &path)]),
                search_keys: HashSet::new(),
                deferred_ne: Some(ne),
                shadowed,
                path,
            });
        }

        // Merge parent directories of cross-dir SONAME symlinks (and hardlinked
        // SONAME aliases) resolving to each candidate object (`M-03`).
        let repl_pairs: Vec<(String, String)> = repl_libs
            .iter()
            .map(|lib| (lib.path.clone(), lib.soname.clone()))
            .collect();
        for (lib, extra_dirs) in repl_libs.iter_mut().zip(collect_obj_provider_dirs(
            root,
            &repl_pairs,
            old_syms_opt,
            false,
        )) {
            lib.prov_dirs.extend(extra_dirs);
        }

        // Group candidate libraries by owner `cpv` so `prior_preserved_paths`
        // (and replacing entries sharing the same owner) receive implicit
        // same-owner provider directories (`MERGE-2`, `LinkageMapELF.py:386-412`).
        let mut repl_owner_providers: HashMap<String, HashMap<(String, String), Vec<DirKey>>> =
            HashMap::new();
        for lib in &repl_libs {
            repl_owner_providers
                .entry(lib.owner.clone())
                .or_default()
                .entry((lib.category.clone(), lib.soname.clone()))
                .or_default()
                .extend(lib.prov_dirs.iter().cloned());
        }
        let empty_same = HashMap::new();
        for lib in &mut repl_libs {
            if let Some(ne) = lib.deferred_ne.take() {
                let same = repl_owner_providers.get(&lib.owner).unwrap_or(&empty_same);
                lib.search_keys = consumer_search_keys(root, &ne, &defpaths, same);
            } else if let Some(same) = repl_owner_providers.get(&lib.owner) {
                for req in &lib.needed {
                    if let Some(dirs) = same.get(&(lib.category.clone(), req.clone())) {
                        lib.search_keys.extend(dirs.iter().cloned());
                    }
                }
            }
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
            if lib.shadowed {
                continue;
            }
            let key = (lib.category.clone(), lib.soname.clone());
            let Some(consumers) = other_consumers.get(&key) else {
                continue;
            };
            let alt_vdb = other_providers.get(&key);
            let alt_new = new_typed_dirs.get(&key);
            let alt_untyped = new_untyped_dirs.get(&lib.soname);
            if consumers.iter().any(|c_dirs| {
                lib.prov_dirs.iter().any(|pd| c_dirs.contains(pd))
                    && !alt_vdb.is_some_and(|dirs| dirs.iter().any(|d| c_dirs.contains(d)))
                    && !alt_new.is_some_and(|dirs| dirs.iter().any(|d| c_dirs.contains(d)))
                    && !alt_untyped.is_some_and(|dirs| dirs.iter().any(|d| c_dirs.contains(d)))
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
                    let alt_untyped = new_untyped_dirs.get(&req);
                    for &dep_idx in deps {
                        let untyped_covered =
                            alt_untyped.is_some_and(|dirs| dirs.iter().any(|d| c_dirs.contains(d)));
                        if !keep_flags[dep_idx]
                            && !repl_libs[dep_idx].shadowed
                            && !untyped_covered
                            && repl_libs[dep_idx]
                                .prov_dirs
                                .iter()
                                .any(|pd| c_dirs.contains(pd))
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
            if let Ok(abs) = resolve_in_root_rel(root, &lib.path, true) {
                if let Ok(st) = fs::symlink_metadata(&abs) {
                    preserved_inodes.insert((st.dev(), st.ino()), lib.soname.clone());
                }
                preserved_canon.insert(abs, lib.soname.clone());
            }
            preserved_objs.insert(lib.path, lib.soname);
        }

        if preserved_objs.is_empty() {
            return Vec::new();
        }

        let mut out: BTreeSet<String> = preserved_objs.keys().cloned().collect();
        // Preserve ALL hardlinked regular-file aliases sharing `(dev, ino)` with
        // any preserved object (matching Portage `vartree.py:3683-3701`, e.g.
        // hardlinked SONAME aliases like `libfoo.so.1` hardlinked to `libfoo.so.1.2`).
        if !preserved_inodes.is_empty() {
            for entry in old_contents {
                if let ContentsEntry::Obj { path, .. } = entry {
                    let norm = normalize_rel_path(path);
                    let Ok(abs) = resolve_in_root_rel(root, &norm, false) else {
                        continue;
                    };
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
        // Preserve ONLY symlinks whose basename equals the preserved library's SONAME
        // (matching `vartree.py:3672-3701`; never preserve unversioned `.so` linker links),
        // plus any intermediate hops along multi-hop SONAME symlink chains.
        for sym_path in old_syms.keys() {
            let Some(base) = Path::new(sym_path).file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            let Ok(sym_abs) = resolve_in_root_rel(root, sym_path, false) else {
                continue;
            };
            if is_replaced_in_new(sym_path, &sym_abs, &new_paths, &new_parent_keys) {
                continue;
            }
            let Some((resolved_rel, hops)) = resolve_symlink_chain_hops(root, sym_path, &old_syms)
            else {
                continue;
            };
            let resolved_abs = resolve_in_root_rel(root, &resolved_rel, true).ok();
            let target_soname = preserved_objs
                .get(&resolved_rel)
                .or_else(|| resolved_abs.as_ref().and_then(|a| preserved_canon.get(a)))
                .or_else(|| {
                    resolved_abs
                        .as_deref()
                        .and_then(|a| fs::symlink_metadata(a).ok())
                        .and_then(|st| preserved_inodes.get(&(st.dev(), st.ino())))
                });
            if target_soname.is_some_and(|sn| sn == base) {
                for hop in hops {
                    if let Ok(hop_abs) = resolve_in_root_rel(root, &hop, false)
                        && !is_replaced_in_new(&hop, &hop_abs, &new_paths, &new_parent_keys)
                    {
                        out.insert(hop);
                    }
                }
            }
        }
        out.into_iter().collect()
    }
}

/// Parses a `NEEDED.ELF.2` file into [`NeededEntry`] records.
pub fn parse_needed_elf_2(text: &str) -> Result<Vec<NeededEntry>, MergeError> {
    mortis_store::elf::parse_needed_elf_2(text).map_err(|e| MergeError::Vdb(e.to_string()))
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
    let mut new_non_dir_paths: HashSet<String> = HashSet::new();
    let mut new_non_dir_keys: HashSet<ParentKey> = HashSet::new();
    let mut new_typed_dirs: HashMap<(String, String), HashSet<DirKey>> = HashMap::new();
    let mut new_untyped_dirs: HashMap<String, HashSet<DirKey>> = HashMap::new();

    for entry in new_contents {
        let p = normalize_rel_path(entry.path());
        let key = parent_key_in_root(root, &p);
        if !matches!(entry, ContentsEntry::Dir { .. }) {
            if let Some(ref k) = key {
                new_non_dir_keys.insert(k.clone());
            }
            new_non_dir_paths.insert(p.clone());
        }
        if let Some(k) = key {
            new_parent_keys.insert(k);
        }
        new_paths.insert(p);
    }

    let mut elf_by_path: HashMap<String, (String, String)> = HashMap::new();
    let mut elf_by_canon: HashMap<PathBuf, (String, String)> = HashMap::new();
    for e in new_elfs {
        if e.soname.is_empty() {
            continue;
        }
        let p = normalize_rel_path(&e.filename);
        // Never index stale/ghost `new_elfs` entries absent from `new_contents` (`M-04`).
        if !new_non_dir_paths.contains(&p)
            && !parent_key_in_root(root, &p).is_some_and(|k| new_non_dir_keys.contains(&k))
        {
            continue;
        }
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
        if let Ok(canon) = resolve_in_root_rel(root, &p, true) {
            elf_by_canon.insert(canon, (cat.clone(), e.soname.clone()));
        }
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
        if matches!(entry, ContentsEntry::Dir { .. }) {
            continue;
        }
        let p = normalize_rel_path(entry.path());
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
                        resolve_in_root_rel(root, &tgt, true)
                            .ok()
                            .and_then(|c| elf_by_canon.get(&c).cloned())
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
            && resolve_in_root_rel(root, &p, false)
                .is_ok_and(|abs| fs::symlink_metadata(&abs).is_err())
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
    let abs = resolve_in_root_rel(root, rel, true).ok()?;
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
