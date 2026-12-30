//! Unused preserved-library detection (`LinkageMap::find_unused_preserved_libs*`)
//! and Portage `LinkageMapELF.py:884-903` shadowed-SONAME detection.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use mortis_store::sys::root_path::{normalize_rel_path, resolve_in_root_rel};

use super::registry::resolve_live_symlink_in_root;
use super::search::{
    DirKey, collect_obj_provider_dirs, consumer_search_keys, default_lib_dir_keys, parent_dir_key,
    same_pkg_provider_dirs,
};
use super::{LinkageMap, NeededEntry, PreservedLibRegistry, scan_elf_file};

/// Returns `true` when `<dirname(rel_obj)>/<soname>` exists under `root` and
/// resolves (strictly confined inside `root`) to a different `(st_dev, st_ino)`
/// than `rel_obj`, meaning `rel_obj` is shadowed at runtime and has no
/// consumers (`LinkageMapELF.py:884-898`, Gentoo bug #406837).
pub(super) fn is_shadowed_by_soname(root: &Path, rel_obj: &str, soname: &str) -> bool {
    if soname.is_empty() || soname.contains('/') {
        return false;
    }
    let norm_obj = normalize_rel_path(rel_obj);
    let dir = Path::new(&norm_obj)
        .parent()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| "/".to_owned());
    let soname_rel = if dir == "/" {
        format!("/{soname}")
    } else {
        format!("{dir}/{soname}")
    };
    let Ok(soname_abs) = resolve_in_root_rel(root, &soname_rel, true) else {
        return false;
    };
    let Ok(soname_st) = fs::symlink_metadata(&soname_abs) else {
        return false;
    };
    let Ok(obj_abs) = resolve_in_root_rel(root, &norm_obj, true) else {
        return false;
    };
    let Ok(obj_st) = fs::symlink_metadata(&obj_abs) else {
        return false;
    };
    (obj_st.dev(), obj_st.ino()) != (soname_st.dev(), soname_st.ino())
}

impl LinkageMap {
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
    /// library search paths from `<eroot>/etc/ld.so.conf`, grouping preserved
    /// libraries by owner `cpv` for implicit same-package provider runpaths
    /// (`LinkageMapELF.py:251-258, 386-412`), and treating SONAME-shadowed
    /// libraries as unused (`LinkageMapELF.py:884-903`).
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
            prov_dirs: HashSet<DirKey>,
            category: String,
            soname: String,
            needed: Vec<String>,
            scanned_ne: Option<NeededEntry>,
            search_keys: HashSet<DirKey>,
            shadowed: bool,
        }
        let mut plib_objs: Vec<PlibInfo> = Vec::new();
        let mut symlinks_by_target: HashMap<String, Vec<(String, String)>> = HashMap::new();
        let mut missing_by_cpv: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

        for entry in registry.entries.values() {
            let mut reg_by_path: HashMap<String, String> = HashMap::new();
            let mut reg_by_canon: HashMap<PathBuf, String> = HashMap::new();
            let mut reg_by_inode: HashMap<(u64, u64), String> = HashMap::new();
            let mut syms: Vec<String> = Vec::new();

            for raw in &entry.paths {
                let p = normalize_rel_path(raw);
                let Ok(abs) = resolve_in_root_rel(root, &p, false) else {
                    missing_by_cpv
                        .entry(entry.cpv.clone())
                        .or_default()
                        .insert(p);
                    continue;
                };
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
                    if let Ok(canon) = resolve_in_root_rel(root, &p, true) {
                        reg_by_canon.insert(canon, p.clone());
                    }
                    reg_by_path.insert(p.clone(), p.clone());
                    reg_by_inode.insert((meta.dev(), meta.ino()), p.clone());
                    let basename = Path::new(&p)
                        .file_name()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    let prov_dirs = HashSet::from([parent_dir_key(root, &p)]);
                    let scanned_ne = scan_elf_file(&abs, &p).ok().flatten();
                    let (category, soname, needed) = match scanned_ne.as_ref() {
                        Some(ne) => {
                            let cat = ne.effective_category().to_owned();
                            let sn = if ne.soname.is_empty() {
                                basename
                            } else {
                                ne.soname.clone()
                            };
                            (cat, sn, ne.needed.clone())
                        }
                        None => (String::new(), basename, Vec::new()),
                    };
                    let shadowed = is_shadowed_by_soname(root, &p, &soname);
                    plib_objs.push(PlibInfo {
                        cpv: entry.cpv.clone(),
                        path: p,
                        prov_dirs,
                        category,
                        soname,
                        needed,
                        scanned_ne,
                        search_keys: HashSet::new(),
                        shadowed,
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

        // Include parent directories of preserved SONAME symlinks targeting each
        // preserved object (`M-03`, e.g. `/usr/lib64/libfoo.so.1 -> pkg/libfoo.so.1.0.0`).
        for info in &mut plib_objs {
            if let Some(syms) = symlinks_by_target.get(&info.path) {
                for (_, sym_path) in syms {
                    if Path::new(sym_path)
                        .file_name()
                        .and_then(|s| s.to_str())
                        .is_some_and(|base| base == info.soname)
                    {
                        info.prov_dirs.insert(parent_dir_key(root, sym_path));
                    }
                }
            }
        }

        // Group preserved libraries by owner `cpv` and inject same-owner provider
        // directories into `consumer_search_keys` (`LinkageMapELF.py:251-258, 386-412`)
        // so transitive private-directory preserved libraries remain reachable.
        let mut owner_providers: HashMap<String, HashMap<(String, String), Vec<DirKey>>> =
            HashMap::new();
        for info in &plib_objs {
            if !info.soname.is_empty() {
                owner_providers
                    .entry(info.cpv.clone())
                    .or_default()
                    .entry((info.category.clone(), info.soname.clone()))
                    .or_default()
                    .extend(info.prov_dirs.iter().cloned());
            }
        }
        for (cpv, prov_map) in &mut owner_providers {
            if !excluded.contains(cpv.as_str())
                && let Some(entries) = self.by_cpv.get(cpv)
            {
                let vdb_same = same_pkg_provider_dirs(root, entries, self.syms_by_cpv.get(cpv));
                for (k, dirs) in vdb_same {
                    prov_map.entry(k).or_default().extend(dirs);
                }
            }
        }
        let empty_same = HashMap::new();
        for info in &mut plib_objs {
            let same = owner_providers.get(&info.cpv).unwrap_or(&empty_same);
            info.search_keys = match info.scanned_ne.as_ref() {
                Some(ne) => consumer_search_keys(root, ne, &defpaths, same),
                None => defpaths.clone(),
            };
        }

        let mut live_providers: HashMap<(String, String), HashSet<DirKey>> = HashMap::new();
        let mut live_consumers: HashMap<(String, String), Vec<HashSet<DirKey>>> = HashMap::new();
        for (cpv, entries) in &self.by_cpv {
            if excluded.contains(cpv.as_str()) {
                continue;
            }
            let pkg_syms = self.syms_by_cpv.get(cpv);
            let mut same_pkg = same_pkg_provider_dirs(root, entries, pkg_syms);
            if let Some(plib_same) = owner_providers.get(cpv) {
                for (k, dirs) in plib_same {
                    same_pkg
                        .entry(k.clone())
                        .or_default()
                        .extend(dirs.iter().cloned());
                }
            }
            let mut live_objs: Vec<(String, String, String)> = Vec::new();
            for e in entries {
                if !resolve_in_root_rel(root, &e.filename, false)
                    .is_ok_and(|p| fs::symlink_metadata(&p).is_ok())
                {
                    continue;
                }
                let cat = e.effective_category().to_owned();
                if !e.soname.is_empty() {
                    live_objs.push((
                        cat.clone(),
                        normalize_rel_path(&e.filename),
                        e.soname.clone(),
                    ));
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
            let obj_pairs: Vec<(String, String)> = live_objs
                .iter()
                .map(|(_, p, sn)| (p.clone(), sn.clone()))
                .collect();
            for ((cat, _, sn), dirs) in live_objs
                .into_iter()
                .zip(collect_obj_provider_dirs(root, &obj_pairs, pkg_syms, true))
            {
                live_providers.entry((cat, sn)).or_default().extend(dirs);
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
            if info.soname.is_empty() || info.shadowed {
                continue;
            }
            let key = (info.category.clone(), info.soname.clone());
            let Some(consumers) = live_consumers.get(&key) else {
                continue;
            };
            let alt = live_providers.get(&key);
            let needed = consumers.iter().any(|c_dirs| {
                info.prov_dirs.iter().any(|pd| c_dirs.contains(pd))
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
                        if !needed_flags[dep_idx]
                            && !plib_objs[dep_idx].shadowed
                            && plib_objs[dep_idx]
                                .prov_dirs
                                .iter()
                                .any(|pd| cur_dirs.contains(pd))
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
