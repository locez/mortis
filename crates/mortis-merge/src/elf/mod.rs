//! Pure-Rust ELF32/ELF64 `PT_DYNAMIC` scanner (`NEEDED.ELF.2`), dynamic
//! linkage map, and Portage `preserved_libs_registry` JSON manager.

mod parser;
mod search;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use mortis_store::lock::LockGuard;
use serde::Serialize;
use serde_json::ser::PrettyFormatter;

use crate::MergeError;
use crate::collision::canonical_parent_key;
use crate::vdb_write::ContentsEntry;

use parser::{approx_multilib_category, normalize_rel_path};
pub use parser::{scan_elf_file, scan_image_elfs};
use search::{
    DirKey, consumer_search_keys, default_lib_dir_keys, parent_dir_key, same_pkg_provider_dirs,
};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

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
                let text = match fs::read_to_string(&needed_path) {
                    Ok(t) => t,
                    Err(e) if e.kind() == ErrorKind::NotFound => continue,
                    Err(source) => {
                        return Err(MergeError::Io {
                            path: needed_path,
                            source,
                        });
                    }
                };
                let entries = parse_needed_elf_2(&text)?;
                if !entries.is_empty() {
                    by_cpv.insert(format!("{cat_name}/{pf}"), entries);
                }
            }
        }
        Ok(Self { by_cpv })
    }

    /// Identifies old shared libraries (and strictly their `basename == soname`
    /// symlinks, matching Portage `vartree.py:3672-3701`) disappearing from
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
        let replacing: HashSet<&str> = replacing_cpvs.iter().map(String::as_str).collect();
        let defpaths = default_lib_dir_keys(root);

        let mut new_paths: HashSet<String> = HashSet::new();
        let mut new_parent_keys = HashSet::new();
        let mut new_name_dirs: HashMap<String, HashSet<DirKey>> = HashMap::new();
        for entry in new_contents {
            let p = normalize_rel_path(entry.path());
            if let Some(name) = Path::new(&p).file_name().and_then(|s| s.to_str()) {
                new_name_dirs
                    .entry(name.to_owned())
                    .or_default()
                    .insert(parent_dir_key(root, &p));
            }
            if let Ok(Some(key)) = canonical_parent_key(&join_rooted(root, &p)) {
                new_parent_keys.insert(key);
            }
            new_paths.insert(p);
        }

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

        struct ReplLib<'a> {
            entry: &'a NeededEntry,
            path: String,
            prov_dir: DirKey,
            search_keys: HashSet<DirKey>,
        }
        let mut repl_libs: Vec<ReplLib<'_>> = Vec::new();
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
                let abs = join_rooted(root, &path);
                let still_present = new_paths.contains(&path)
                    || canonical_parent_key(&abs)
                        .ok()
                        .flatten()
                        .is_some_and(|k| new_parent_keys.contains(&k));
                if still_present {
                    continue;
                }
                repl_libs.push(ReplLib {
                    entry: e,
                    prov_dir: parent_dir_key(root, &path),
                    search_keys: consumer_search_keys(root, e, &defpaths, &same_pkg),
                    path,
                });
            }
        }

        let mut repl_by_key: HashMap<(String, String), Vec<usize>> = HashMap::new();
        for (idx, lib) in repl_libs.iter().enumerate() {
            repl_by_key
                .entry((
                    lib.entry.effective_category().to_owned(),
                    lib.entry.soname.clone(),
                ))
                .or_default()
                .push(idx);
        }

        let mut keep_flags = vec![false; repl_libs.len()];
        let mut queue = VecDeque::new();
        for (idx, lib) in repl_libs.iter().enumerate() {
            let key = (
                lib.entry.effective_category().to_owned(),
                lib.entry.soname.clone(),
            );
            let Some(consumers) = other_consumers.get(&key) else {
                continue;
            };
            let alt_vdb = other_providers.get(&key);
            let alt_new = new_name_dirs.get(&lib.entry.soname);
            if consumers.iter().any(|c_dirs| {
                c_dirs.contains(&lib.prov_dir)
                    && !alt_vdb.is_some_and(|dirs| dirs.iter().any(|d| c_dirs.contains(d)))
                    && !alt_new.is_some_and(|dirs| dirs.iter().any(|d| c_dirs.contains(d)))
            }) {
                keep_flags[idx] = true;
                queue.push_back(idx);
            }
        }
        // Transitively preserve intra-package dependencies of preserved libs (`vartree.py:3654-3669`).
        while let Some(idx) = queue.pop_front() {
            let cat = repl_libs[idx].entry.effective_category().to_owned();
            let c_dirs = &repl_libs[idx].search_keys;
            for req in &repl_libs[idx].entry.needed {
                let key = (cat.clone(), req.clone());
                if other_providers
                    .get(&key)
                    .is_some_and(|dirs| dirs.iter().any(|d| c_dirs.contains(d)))
                    || new_name_dirs
                        .get(req)
                        .is_some_and(|dirs| dirs.iter().any(|d| c_dirs.contains(d)))
                {
                    continue;
                }
                if let Some(deps) = repl_by_key.get(&key) {
                    for &dep_idx in deps {
                        if !keep_flags[dep_idx] && c_dirs.contains(&repl_libs[dep_idx].prov_dir) {
                            keep_flags[dep_idx] = true;
                            queue.push_back(dep_idx);
                        }
                    }
                }
            }
        }

        let mut preserved_objs: BTreeMap<String, String> = BTreeMap::new();
        let mut preserved_inodes: HashMap<(u64, u64), String> = HashMap::new();
        for (idx, lib) in repl_libs.into_iter().enumerate() {
            if !keep_flags[idx] {
                continue;
            }
            if let Ok(st) = fs::symlink_metadata(join_rooted(root, &lib.path)) {
                preserved_inodes.insert((st.dev(), st.ino()), lib.entry.soname.clone());
            }
            preserved_objs.insert(lib.path, lib.entry.soname.clone());
        }

        if preserved_objs.is_empty() {
            return Vec::new();
        }

        // Preserve ONLY symlinks whose basename equals the preserved library's SONAME
        // (matching `vartree.py:3672-3701`; never preserve unversioned `.so` linker links).
        let old_syms: HashMap<String, String> = old_contents
            .iter()
            .filter_map(|e| match e {
                ContentsEntry::Sym { path, target, .. } => {
                    Some((normalize_rel_path(path), target.clone()))
                }
                _ => None,
            })
            .collect();

        let mut out: BTreeSet<String> = preserved_objs.keys().cloned().collect();
        for sym_path in old_syms.keys() {
            let Some(base) = Path::new(sym_path).file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            let sym_abs = join_rooted(root, sym_path);
            let replaced = new_paths.contains(sym_path)
                || canonical_parent_key(&sym_abs)
                    .ok()
                    .flatten()
                    .is_some_and(|k| new_parent_keys.contains(&k));
            if replaced {
                continue;
            }
            let target_soname = resolve_symlink_chain(sym_path, &old_syms)
                .and_then(|res| preserved_objs.get(&res))
                .or_else(|| {
                    fs::metadata(&sym_abs)
                        .ok()
                        .and_then(|st| preserved_inodes.get(&(st.dev(), st.ino())))
                });
            if target_soname.is_some_and(|sn| sn == base) {
                out.insert(sym_path.clone());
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
        if registry.entries.is_empty() {
            return BTreeMap::new();
        }
        let excluded: HashSet<&str> = excluding_cpvs.iter().map(String::as_str).collect();
        let defpaths = default_lib_dir_keys(root);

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
            let mut reg_set: HashSet<String> = HashSet::new();
            let mut syms: Vec<(String, String)> = Vec::new();
            for raw in &entry.paths {
                let p = normalize_rel_path(raw);
                let abs = join_rooted(root, &p);
                let Ok(meta) = fs::symlink_metadata(&abs) else {
                    missing_by_cpv
                        .entry(entry.cpv.clone())
                        .or_default()
                        .insert(p);
                    continue;
                };
                if meta.file_type().is_symlink() {
                    if let Ok(tgt) = fs::read_link(&abs) {
                        syms.push((p, tgt.to_string_lossy().into_owned()));
                    }
                } else if meta.is_file() {
                    reg_set.insert(p.clone());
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
            for (sym_path, target) in syms {
                let resolved = resolve_symlink_rel(&sym_path, &target);
                if reg_set.contains(&resolved) {
                    symlinks_by_target
                        .entry(resolved)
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
                if fs::symlink_metadata(join_rooted(root, &e.filename)).is_err() {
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

/// One package slot's preserved library record in `preserved_libs_registry`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreservedLibEntry {
    /// Owning package CPV.
    pub cpv: String,
    /// Owning package VDB `COUNTER`.
    pub counter: u64,
    /// Preserved shared-library paths.
    pub paths: Vec<String>,
}

/// Portage `<EROOT>/var/lib/portage/preserved_libs_registry` JSON store.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PreservedLibRegistry {
    /// Map of `"cat/pkg:slot"` to its preserved library record.
    pub entries: BTreeMap<String, PreservedLibEntry>,
}

impl PreservedLibRegistry {
    /// Loads and prunes non-existing paths from `registry_path` under `root`.
    pub fn load(root: &Path, registry_path: &Path) -> Result<Self, MergeError> {
        let raw = match fs::read_to_string(registry_path) {
            Ok(s) => s,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Self::default()),
            Err(source) => {
                return Err(MergeError::Io {
                    path: registry_path.to_path_buf(),
                    source,
                });
            }
        };
        if raw.trim().is_empty() {
            return Ok(Self::default());
        }
        let parsed: BTreeMap<String, serde_json::Value> = serde_json::from_str(&raw)
            .map_err(|e| MergeError::Vdb(format!("invalid preserved_libs_registry JSON: {e}")))?;

        let mut entries = BTreeMap::new();
        for (cp_slot, val) in parsed {
            let Some(arr) = val.as_array() else { continue };
            if arr.len() < 3 {
                continue;
            }
            let Some(cpv) = arr[0].as_str().map(str::to_owned) else {
                continue;
            };
            let counter = match &arr[1] {
                serde_json::Value::String(s) => s.trim().parse::<u64>().unwrap_or(0),
                serde_json::Value::Number(n) => n.as_u64().unwrap_or(0),
                _ => 0,
            };
            let paths: Vec<String> = arr[2]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default();
            if !paths.is_empty() {
                entries.insert(
                    cp_slot,
                    PreservedLibEntry {
                        cpv,
                        counter,
                        paths,
                    },
                );
            }
        }
        let mut reg = Self { entries };
        reg.prune_non_existing(root);
        Ok(reg)
    }

    /// Removes records for objects no longer present under `root`, matching
    /// `PreservedLibsRegistry.py::pruneNonExisting`.
    pub fn prune_non_existing(&mut self, root: &Path) {
        self.entries.retain(|_, entry| {
            let mut reg_paths: Vec<String> = Vec::new();
            let mut hardlinks: HashSet<String> = HashSet::new();
            let mut symlinks: Vec<(String, String)> = Vec::new();

            for raw in &entry.paths {
                let p = normalize_rel_path(raw);
                let abs = join_rooted(root, &p);
                let Ok(meta) = fs::symlink_metadata(&abs) else {
                    continue;
                };
                if meta.file_type().is_symlink() {
                    if let Ok(target) = fs::read_link(&abs) {
                        symlinks.push((p, target.to_string_lossy().into_owned()));
                    }
                } else if meta.is_file() {
                    hardlinks.insert(p.clone());
                    reg_paths.push(p);
                }
            }
            for (sym_path, target) in symlinks {
                if hardlinks.contains(&resolve_symlink_rel(&sym_path, &target)) {
                    reg_paths.push(sym_path);
                }
            }
            entry.paths = reg_paths;
            !entry.paths.is_empty()
        });
    }

    /// Atomically writes tab-indented sorted JSON matching `PreservedLibsRegistry.py`.
    pub fn store(&self, registry_path: &Path) -> Result<(), MergeError> {
        let parent = registry_path.parent().unwrap_or_else(|| Path::new("/"));
        fs::create_dir_all(parent).map_err(|source| MergeError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
        let _guard = LockGuard::acquire(registry_path)?;

        let serializable: BTreeMap<&str, (&str, String, &[String])> = self
            .entries
            .iter()
            .map(|(k, v)| {
                (
                    k.as_str(),
                    (v.cpv.as_str(), v.counter.to_string(), v.paths.as_slice()),
                )
            })
            .collect();
        let mut buf = Vec::new();
        let mut ser =
            serde_json::Serializer::with_formatter(&mut buf, PrettyFormatter::with_indent(b"\t"));
        serializable.serialize(&mut ser).map_err(|e| {
            MergeError::Vdb(format!("failed to serialize preserved_libs_registry: {e}"))
        })?;

        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let name = registry_path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy();
        let tmp = parent.join(format!(".{name}.mortis-tmp.{}.{seq}", std::process::id()));
        let write_res = (|| -> std::io::Result<()> {
            let mut f = File::create(&tmp)?;
            f.write_all(&buf)?;
            f.sync_all()?;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644));
            fs::rename(&tmp, registry_path)?;
            Ok(())
        })();
        if let Err(source) = write_res {
            let _ = fs::remove_file(&tmp);
            return Err(MergeError::Io {
                path: registry_path.to_path_buf(),
                source,
            });
        }
        Ok(())
    }

    /// Registers or replaces preserved library paths for `cp_slot`.
    pub fn register(&mut self, cp_slot: String, entry: PreservedLibEntry) {
        if entry.paths.is_empty() {
            self.entries.remove(&cp_slot);
        } else {
            self.entries.insert(cp_slot, entry);
        }
    }

    /// Removes overwritten `paths` from any existing preserved-lib owner.
    pub fn unregister_paths(&mut self, paths: &[String]) {
        self.entries.retain(|_, entry| {
            entry.paths.retain(|p| !paths.iter().any(|rm| rm == p));
            !entry.paths.is_empty()
        });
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
        out.push(NeededEntry {
            arch: fields[0].to_owned(),
            filename: fields[1].to_owned(),
            soname: fields[2].to_owned(),
            runpaths,
            needed,
            multilib_category,
        });
    }
    Ok(out)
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

fn resolve_symlink_chain(start: &str, syms: &HashMap<String, String>) -> Option<String> {
    let mut cur = start.to_owned();
    for _ in 0..8 {
        let target = syms.get(&cur)?;
        let next = resolve_symlink_rel(&cur, target);
        if !syms.contains_key(&next) {
            return Some(next);
        }
        cur = next;
    }
    None
}

fn resolve_symlink_rel(sym_path: &str, target: &str) -> String {
    if target.starts_with('/') {
        normalize_rel_path(target)
    } else {
        let parent = Path::new(sym_path)
            .parent()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| "/".to_owned());
        normalize_rel_path(&format!("{parent}/{target}"))
    }
}

fn join_rooted(root: &Path, rel: &str) -> PathBuf {
    root.join(rel.trim_start_matches('/'))
}
