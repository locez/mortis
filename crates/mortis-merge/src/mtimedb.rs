//! Portage 3.0.83-compatible `<EROOT>/var/cache/edb/mtimedb` JSON reader and
//! writer for bidirectional `--resume` / `--skipfirst` interoperability with
//! `emerge`.
//!
//! Reference: Portage 3.0.83 `portage/util/mtimedb.py`, `_emerge/actions.py`,
//! `_emerge/Scheduler.py` (`_save_resume_list`), and `_emerge/depgraph.py`
//! (`_loadResumeCommand`).

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::fs::{self, OpenOptions, Permissions};
use std::io::{self, ErrorKind, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, fchown};
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};

use mortis_store::StoreError;
use mortis_store::lock::LockGuard;
use mortis_store::sys::safe_fs::{random_u64, read_regular_file_capped};
use serde::Serialize;
use serde_json::ser::PrettyFormatter;
use serde_json::{Map, Value};

use crate::MergeError;
use crate::root_path::resolve_state_path_in_root;
use crate::sys_unix::{fsync_dir, portage_gid};

/// Preserved non-resume top-level keys in Portage's `_MTIMEDBKEYS`.
const PRESERVED_KEYS: [&str; 5] = ["info", "ldpath", "starttime", "updates", "version"];

/// Hard upper bound for `mtimedb` file reads (`SEC-9` OOM DoS guard).
const MAX_MTIMEDB_BYTES: u64 = 32 * 1024 * 1024;

/// Monotonic suffix so sibling atomic temp files never collide within a process.
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Preserved Portage `["installed", root, cpv, action]` or cross-root
/// foreign-root 4-tuple paired with its original index inside
/// `resume["mergelist"]`.
type IndexedInstalledTuple = (usize, [String; 4]);

type DecodedResume = (
    ResumeList,
    Vec<IndexedInstalledTuple>,
    BTreeMap<String, Value>,
);

/// Package source kind recorded in a Portage `mtimedb` resume `mergelist`
/// 4-tuple (`[pkg_type, root, cpv, action]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ResumePkgType {
    /// Source ebuild merge (`"ebuild"`).
    Ebuild,
    /// Binary package merge (`"binary"`).
    Binary,
}

impl ResumePkgType {
    /// Returns the exact Portage wire string (`"ebuild"` or `"binary"`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ebuild => "ebuild",
            Self::Binary => "binary",
        }
    }
}

impl fmt::Display for ResumePkgType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ResumePkgType {
    type Err = StoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "ebuild" => Ok(Self::Ebuild),
            "binary" => Ok(Self::Binary),
            other => Err(StoreError::Parse {
                what: "mtimedb".to_owned(),
                line: None,
                reason: format!("unknown resume package type: {other:?}"),
            }),
        }
    }
}

/// A single 4-element entry `[pkg_type, root, cpv, action]` in Portage's
/// `mtimedb["resume"]["mergelist"]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResumeEntry {
    /// Package source kind (`"ebuild"` or `"binary"`).
    pub pkg_type: ResumePkgType,
    /// Normalized target `EROOT` (always ends with `/`, e.g. `"/"`).
    pub root: String,
    /// Package `category/package-version` string.
    pub cpv: String,
    /// Portage task action (typically `"merge"`).
    pub action: String,
}

impl ResumeEntry {
    /// Serializes this entry to Portage's 4-element JSON string array.
    fn to_json_value(&self) -> Value {
        Value::Array(vec![
            Value::String(self.pkg_type.as_str().to_owned()),
            Value::String(self.root.clone()),
            Value::String(self.cpv.clone()),
            Value::String(self.action.clone()),
        ])
    }
}

/// Portage `mtimedb["resume"]` or `mtimedb["resume_backup"]` payload.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResumeList {
    /// Remaining package merge entries in execution order.
    pub mergelist: Vec<ResumeEntry>,
    /// Recorded target atoms and sets (e.g. `"@world"`, `"dev-libs/foo"`).
    pub favorites: Vec<String>,
    /// Recorded CLI options (`{"--update": true, ...}`); legacy JSON array
    /// format (`["--update"]`) is normalized to `option -> true` on load.
    pub myopts: BTreeMap<String, Value>,
    /// Optional binary package metadata objects (`CPV`, `BUILD_ID`,
    /// `BUILD_TIME`, `MTIME`, `SIZE`, `EROOT`), preserved verbatim when present.
    pub binpkgs: Option<Vec<Value>>,
}

impl ResumeList {
    /// Validates and decodes a Portage resume dict against `expected_eroot`
    /// (normalized with trailing `/`), matching `_emerge/actions.py`.
    /// Preserves Portage `["installed", root, cpv, action]` tuples, foreign-root
    /// 4-tuples in mixed cross-root waves (e.g. host `"/"` `BDEPEND` entries
    /// alongside target `expected_eroot` entries), and unknown sub-keys inside
    /// `resume`/`resume_backup` verbatim across load/save round-trips.
    fn from_json_value(
        value: &Value,
        expected_eroot: &str,
        allowed_roots: &[String],
    ) -> Option<DecodedResume> {
        let obj = value.as_object()?;

        let raw_mergelist = obj.get("mergelist")?.as_array()?;
        let mut mergelist = Vec::with_capacity(raw_mergelist.len());
        let mut preserved_tuples = Vec::new();
        for item in raw_mergelist {
            let Some(tuple) = item.as_array() else {
                continue;
            };
            if tuple.len() != 4 {
                continue;
            }
            let pkg_root = tuple[1].as_str()?;
            let (Some(raw_type), Some(cpv), Some(action)) =
                (tuple[0].as_str(), tuple[2].as_str(), tuple[3].as_str())
            else {
                continue;
            };
            if cpv.is_empty() || action.is_empty() {
                continue;
            }
            if pkg_root != expected_eroot {
                // Match Portage `_emerge/actions.py:504`: allow cross-root
                // `trees` entries (such as running host `"/"` BDEPEND entries
                // or explicit `allowed_roots`) while rejecting unrelated stale
                // roots (e.g. `"/other/root/"`).
                let is_allowed_foreign =
                    pkg_root == "/" || allowed_roots.iter().any(|r| r == pkg_root);
                if !is_allowed_foreign {
                    return None;
                }
                preserved_tuples.push((
                    mergelist.len(),
                    [
                        raw_type.to_owned(),
                        pkg_root.to_owned(),
                        cpv.to_owned(),
                        action.to_owned(),
                    ],
                ));
                continue;
            }
            if raw_type == "installed" {
                preserved_tuples.push((
                    mergelist.len(),
                    [
                        raw_type.to_owned(),
                        pkg_root.to_owned(),
                        cpv.to_owned(),
                        action.to_owned(),
                    ],
                ));
                continue;
            }
            let Ok(pkg_type) = raw_type.parse::<ResumePkgType>() else {
                continue;
            };
            mergelist.push(ResumeEntry {
                pkg_type,
                root: pkg_root.to_owned(),
                cpv: cpv.to_owned(),
                action: action.to_owned(),
            });
        }
        // Match Portage `_emerge/actions.py:504-511` (`MERGE-12`): preserve
        // cross-root resume lists even when only host `"/"` BDEPEND entries
        // (or `allowed_roots` entries) remain.
        if mergelist.is_empty() && preserved_tuples.is_empty() {
            return None;
        }

        let myopts = match obj.get("myopts")? {
            Value::Object(map) => map.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
            Value::Array(items) => {
                let mut opts = BTreeMap::new();
                for item in items {
                    let key = item.as_str()?;
                    opts.insert(key.to_owned(), Value::Bool(true));
                }
                opts
            }
            _ => return None,
        };

        let raw_favorites = obj.get("favorites")?.as_array()?;
        let mut favorites = Vec::with_capacity(raw_favorites.len());
        for item in raw_favorites {
            favorites.push(item.as_str()?.to_owned());
        }

        let binpkgs = match obj.get("binpkgs") {
            None | Some(Value::Null) => None,
            Some(Value::Array(items)) => {
                if items.iter().any(|item| !item.is_object()) {
                    return None;
                }
                Some(items.clone())
            }
            Some(_) => return None,
        };

        let mut extra = BTreeMap::new();
        for (k, v) in obj {
            if !matches!(k.as_str(), "binpkgs" | "favorites" | "mergelist" | "myopts") {
                extra.insert(k.clone(), v.clone());
            }
        }

        Some((
            Self {
                mergelist,
                favorites,
                myopts,
                binpkgs,
            },
            preserved_tuples,
            extra,
        ))
    }

    /// Serializes this resume list to a Portage-compatible JSON object,
    /// re-interleaving any preserved tuples and unknown sub-keys.
    fn to_json_value(
        &self,
        installed_entries: &[IndexedInstalledTuple],
        extra: &BTreeMap<String, Value>,
    ) -> Value {
        let mut map = Map::new();
        for (k, v) in extra {
            map.insert(k.clone(), v.clone());
        }
        if let Some(ref binpkgs) = self.binpkgs {
            map.insert("binpkgs".to_owned(), Value::Array(binpkgs.clone()));
        }
        map.insert(
            "favorites".to_owned(),
            Value::Array(
                self.favorites
                    .iter()
                    .map(|f| Value::String(f.clone()))
                    .collect(),
            ),
        );
        let mut merged_json = Vec::with_capacity(self.mergelist.len() + installed_entries.len());
        let mut inst_idx = 0usize;
        for (pos, entry) in self.mergelist.iter().enumerate() {
            while inst_idx < installed_entries.len() && installed_entries[inst_idx].0 <= pos {
                merged_json.push(installed_tuple_to_json(&installed_entries[inst_idx].1));
                inst_idx += 1;
            }
            merged_json.push(entry.to_json_value());
        }
        while inst_idx < installed_entries.len() {
            merged_json.push(installed_tuple_to_json(&installed_entries[inst_idx].1));
            inst_idx += 1;
        }
        map.insert("mergelist".to_owned(), Value::Array(merged_json));
        map.insert(
            "myopts".to_owned(),
            Value::Object(
                self.myopts
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
            ),
        );
        Value::Object(map)
    }
}

fn installed_tuple_to_json(tuple: &[String; 4]) -> Value {
    Value::Array(tuple.iter().cloned().map(Value::String).collect())
}

/// Portage-compatible `<EROOT>/var/cache/edb/mtimedb` state.
///
/// Preserves Portage's non-resume top-level metadata keys (`info`, `ldpath`,
/// `starttime`, `updates`, `version`) and Portage `["installed", root, cpv, "uninstall"]`
/// resume tuples verbatim so `mortis` never clobbers Portage caches when
/// updating `resume` / `resume_backup`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MtimeDb {
    /// Preserved Portage top-level metadata keys (`info`, `ldpath`,
    /// `starttime`, `updates`, `version`).
    pub preserved: BTreeMap<String, Value>,
    /// Unknown top-level JSON keys written by newer Portage versions, preserved
    /// verbatim across load/save round-trips.
    pub extra: BTreeMap<String, Value>,
    /// Active resume list (`mtimedb["resume"]`).
    pub resume: Option<ResumeList>,
    /// Previous resume list backup (`mtimedb["resume_backup"]`).
    pub resume_backup: Option<ResumeList>,
    /// Preserved Portage `["installed", ...]` and foreign-root tuples for `resume`.
    resume_installed: Vec<IndexedInstalledTuple>,
    /// Preserved Portage `["installed", ...]` and foreign-root tuples for `resume_backup`.
    resume_backup_installed: Vec<IndexedInstalledTuple>,
    /// Unknown JSON sub-keys inside `mtimedb["resume"]`.
    resume_extra: BTreeMap<String, Value>,
    /// Unknown JSON sub-keys inside `mtimedb["resume_backup"]`.
    resume_backup_extra: BTreeMap<String, Value>,
}

impl Default for MtimeDb {
    fn default() -> Self {
        Self {
            preserved: default_preserved_keys(),
            extra: BTreeMap::new(),
            resume: None,
            resume_backup: None,
            resume_installed: Vec::new(),
            resume_backup_installed: Vec::new(),
            resume_extra: BTreeMap::new(),
            resume_backup_extra: BTreeMap::new(),
        }
    }
}

impl MtimeDb {
    /// Returns `<eroot>/var/cache/edb/mtimedb`.
    pub fn path_for(eroot: &Path) -> PathBuf {
        eroot.join("var/cache/edb/mtimedb")
    }

    /// Normalizes `eroot` to match Portage `settings["EROOT"]`: lexically
    /// collapsed separators and always ending with `/` (e.g. `"/"` or
    /// `"/tmp/foo/"`).
    pub fn normalize_root_str(eroot: &Path) -> String {
        let mut is_abs = false;
        let mut parts: Vec<String> = Vec::new();
        for comp in eroot.components() {
            match comp {
                Component::RootDir => is_abs = true,
                Component::CurDir => {}
                Component::ParentDir => {
                    if let Some(last) = parts.last()
                        && last != ".."
                    {
                        parts.pop();
                    } else if !is_abs {
                        parts.push("..".to_owned());
                    }
                }
                Component::Normal(seg) => parts.push(seg.to_string_lossy().into_owned()),
                Component::Prefix(prefix) => {
                    parts.push(prefix.as_os_str().to_string_lossy().into_owned());
                }
            }
        }
        if parts.is_empty() {
            return "/".to_owned();
        }
        let joined = parts.join("/");
        if is_abs {
            format!("/{joined}/")
        } else {
            format!("{joined}/")
        }
    }

    /// Loads `<eroot>/var/cache/edb/mtimedb`, returning Portage defaults when
    /// the file is missing or contains corrupt JSON.
    ///
    /// Both `resume` and `resume_backup` are validated against `eroot` (plus
    /// running host `"/"` in mixed cross-root waves), dropping stale lists
    /// targeting unrelated roots.
    pub fn load(eroot: &Path) -> Result<Self, StoreError> {
        Self::load_lenient(eroot).map(|(db, _)| db)
    }

    /// Like [`Self::load`], allowing additional cross-root `BROOT` / `EROOT`
    /// paths in `allowed_roots` (matching Portage `_emerge/actions.py:504`
    /// `pkg_root in trees`).
    pub fn load_for_roots(eroot: &Path, allowed_roots: &[&Path]) -> Result<Self, StoreError> {
        let path = resolve_mtimedb_path(eroot)?;
        let _lock = acquire_best_effort_read_lock(&path)?;
        let extra_roots: Vec<String> = allowed_roots
            .iter()
            .map(|p| Self::normalize_root_str(p))
            .collect();
        Self::load_lenient_unlocked(eroot, &extra_roots).map(|(db, _)| db)
    }

    /// Like [`Self::load`], additionally returning a human-readable warning
    /// when a corrupt `mtimedb` file was recovered with Portage defaults.
    pub fn load_lenient(eroot: &Path) -> Result<(Self, Option<String>), StoreError> {
        let path = resolve_mtimedb_path(eroot)?;
        let _lock = acquire_best_effort_read_lock(&path)?;
        Self::load_lenient_unlocked(eroot, &[])
    }

    fn load_lenient_unlocked(
        eroot: &Path,
        allowed_roots: &[String],
    ) -> Result<(Self, Option<String>), StoreError> {
        let path = resolve_mtimedb_path(eroot)?;
        let bytes = match read_regular_file_capped(&path, MAX_MTIMEDB_BYTES) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Ok((Self::default(), None));
            }
            Err(source) => return Err(StoreError::Io { path, source }),
        };
        if bytes.is_empty() {
            return Ok((Self::default(), None));
        }

        let text = match std::str::from_utf8(&bytes) {
            Ok(text) => text,
            Err(err) => {
                return Ok((
                    Self::default(),
                    Some(format!(
                        "{}: invalid UTF-8 in mtimedb ({err}); ignoring damaged file",
                        path.display()
                    )),
                ));
            }
        };

        let raw: Value = match serde_json::from_str(text) {
            Ok(val) => val,
            Err(err) => {
                return Ok((
                    Self::default(),
                    Some(format!(
                        "{}: corrupt JSON in mtimedb ({err}); ignoring damaged file",
                        path.display()
                    )),
                ));
            }
        };

        let Some(mut obj) = raw.as_object().cloned() else {
            return Ok((
                Self::default(),
                Some(format!(
                    "{}: expected JSON object in mtimedb; ignoring damaged file",
                    path.display()
                )),
            ));
        };

        // Match Portage `MtimeDB._load` legacy key migration (`old` -> `updates`,
        // drop deprecated `cur`). Preserve any other unknown top-level keys in
        // `extra` so future Portage fields round-trip losslessly.
        if let Some(old) = obj.remove("old") {
            obj.insert("updates".to_owned(), old);
        }
        obj.remove("cur");

        let mut preserved = default_preserved_keys();
        for key in PRESERVED_KEYS {
            if let Some(val) = obj.remove(key) {
                preserved.insert(key.to_owned(), val);
            }
        }

        let expected_eroot = Self::normalize_root_str(eroot);
        let raw_resume = obj.remove("resume");
        let raw_resume_backup = obj.remove("resume_backup");
        let extra: BTreeMap<String, Value> = obj.into_iter().collect();

        let (resume, resume_installed, resume_extra) = match raw_resume
            .as_ref()
            .and_then(|val| ResumeList::from_json_value(val, &expected_eroot, allowed_roots))
        {
            Some((r, inst, ex)) => (Some(r), inst, ex),
            None => (None, Vec::new(), BTreeMap::new()),
        };
        let (resume_backup, resume_backup_installed, resume_backup_extra) = match raw_resume_backup
            .as_ref()
            .and_then(|val| ResumeList::from_json_value(val, &expected_eroot, allowed_roots))
        {
            Some((r, inst, ex)) => (Some(r), inst, ex),
            None => (None, Vec::new(), BTreeMap::new()),
        };

        Ok((
            Self {
                preserved,
                extra,
                resume,
                resume_backup,
                resume_installed,
                resume_backup_installed,
                resume_extra,
                resume_backup_extra,
            },
            None,
        ))
    }

    /// Atomically writes `<eroot>/var/cache/edb/mtimedb` under Portage's OFD
    /// advisory lock using Portage's exact tab-indented, sorted-key JSON
    /// format, `0644` permissions, best-effort `portage` group ownership, and
    /// parent-directory `fsync`.
    pub fn save(&self, eroot: &Path) -> Result<(), StoreError> {
        let path = resolve_mtimedb_path(eroot)?;
        let parent = path.parent().unwrap_or_else(|| Path::new("/"));
        fs::create_dir_all(parent).map_err(|source| StoreError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
        let _lock = acquire_write_lock(&path)?;
        let path = resolve_mtimedb_path(eroot)?;
        self.save_unlocked(&path)
    }

    /// Performs an atomic Portage-locked load-modify-save on
    /// `<eroot>/var/cache/edb/mtimedb`, eliminating lost-update races with
    /// concurrent `emerge`/`env-update` processes and skipping disk rewrites
    /// when serialized state is unchanged.
    pub fn update_locked<F, R>(eroot: &Path, f: F) -> Result<R, StoreError>
    where
        F: FnOnce(&mut Self) -> R,
    {
        Self::update_locked_for_roots(eroot, &[], f).map(|(res, _)| res)
    }

    /// Like [`Self::update_locked`], additionally preserving cross-root
    /// `mergelist` entries whose root matches `allowed_roots` (like
    /// [`Self::load_for_roots`]), skipping disk rewrites when serialized state
    /// is unchanged, and returning any lenient-load warning alongside the
    /// closure result.
    pub fn update_locked_for_roots<F, R>(
        eroot: &Path,
        allowed_roots: &[&Path],
        f: F,
    ) -> Result<(R, Option<String>), StoreError>
    where
        F: FnOnce(&mut Self) -> R,
    {
        let path = resolve_mtimedb_path(eroot)?;
        let parent = path.parent().unwrap_or_else(|| Path::new("/"));
        fs::create_dir_all(parent).map_err(|source| StoreError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
        let _lock = acquire_write_lock(&path)?;
        let path = resolve_mtimedb_path(eroot)?;
        let extra_roots: Vec<String> = allowed_roots
            .iter()
            .map(|p| Self::normalize_root_str(p))
            .collect();
        let (mut db, warning) = Self::load_lenient_unlocked(eroot, &extra_roots)?;
        let before = db.to_pretty_json_bytes()?;
        let res = f(&mut db);
        let after = db.to_pretty_json_bytes()?;
        if after != before {
            write_atomic_mtimedb(&path, &after)?;
        }
        Ok((res, warning))
    }

    fn save_unlocked(&self, path: &Path) -> Result<(), StoreError> {
        let bytes = self.to_pretty_json_bytes()?;
        write_atomic_mtimedb(path, &bytes)
    }

    /// Returns preserved Portage `["installed", root, cpv, action]` tuples
    /// associated with the active resume list.
    pub fn resume_installed_entries(&self) -> Vec<[String; 4]> {
        self.resume_installed
            .iter()
            .map(|(_, tuple)| tuple.clone())
            .collect()
    }

    /// Rotates any existing multi-entry `resume` (`len(mergelist) > 1`,
    /// matching Portage `_emerge/actions.py:902`) into `resume_backup` so a
    /// single-package wave never rotates into or clobbers `resume_backup`,
    /// then sets `resume = Some(list)` when `list.mergelist` is non-empty.
    pub fn begin_resume(&mut self, list: ResumeList) {
        let prev_installed = std::mem::take(&mut self.resume_installed);
        let prev_extra = std::mem::take(&mut self.resume_extra);
        if let Some(prev) = self.resume.take() {
            let prev_len = prev.mergelist.len() + prev_installed.len();
            if prev_len > 1 {
                self.resume_backup = Some(prev);
                self.resume_backup_installed = prev_installed;
                self.resume_backup_extra = prev_extra;
            }
        }
        if !list.mergelist.is_empty() {
            self.resume = Some(list);
        }
    }

    /// Replaces the active `resume` list in place (for `--resume` waves)
    /// without rotating or modifying `resume_backup`, clearing any stale
    /// `resume_installed` tuples and `resume_extra` keys carried over from a
    /// prior `emerge` resume list.
    pub fn replace_resume(&mut self, list: ResumeList) {
        self.resume_installed.clear();
        self.resume_extra.clear();
        if list.mergelist.is_empty() {
            self.resume = None;
        } else {
            self.resume = Some(list);
        }
    }

    /// Removes `cpv` from `self.resume.mergelist`. If `mergelist` (and any
    /// preserved `installed` entries) become empty, clears `self.resume = None`
    /// while keeping `self.resume_backup` intact.
    ///
    /// Returns `true` if `self.resume` changed.
    pub fn mark_merged(&mut self, cpv: &str) -> bool {
        let Some(resume) = self.resume.as_mut() else {
            return false;
        };
        let mut removed_positions = Vec::new();
        let mut idx = 0usize;
        resume.mergelist.retain(|entry| {
            let keep = entry.cpv != cpv;
            if !keep {
                removed_positions.push(idx);
            }
            idx += 1;
            keep
        });
        let changed = !removed_positions.is_empty();
        if changed {
            for (slot, _) in &mut self.resume_installed {
                let shift = removed_positions.iter().filter(|&&p| p < *slot).count();
                *slot = slot.saturating_sub(shift);
            }
        }
        if changed && resume.mergelist.is_empty() && self.resume_installed.is_empty() {
            self.resume = None;
        }
        changed
    }

    /// Moves any entries in `self.resume.mergelist` whose `cpv` appears in
    /// `failed_cpvs` to the front of `mergelist`, preserving their relative
    /// order followed by the remaining non-failed entries.
    ///
    /// Ensures `--resume --skipfirst` skips the actual failing package even
    /// after parallel builds. Returns `true` if `mergelist` order changed.
    pub fn promote_failed_first(&mut self, failed_cpvs: &[String]) -> bool {
        if failed_cpvs.is_empty() {
            return false;
        }
        let Some(resume) = self.resume.as_mut() else {
            return false;
        };
        let failed_set: HashSet<&str> = failed_cpvs.iter().map(String::as_str).collect();
        let orig_len = resume.mergelist.len();
        let mut failed_indices = Vec::new();
        let mut rest_indices = Vec::new();
        for (idx, entry) in resume.mergelist.iter().enumerate() {
            if failed_set.contains(entry.cpv.as_str()) {
                failed_indices.push(idx);
            } else {
                rest_indices.push(idx);
            }
        }
        if failed_indices.is_empty() {
            return false;
        }
        let mut new_order = failed_indices;
        new_order.extend(rest_indices);
        if new_order
            .iter()
            .enumerate()
            .all(|(new_i, &old_i)| new_i == old_i)
        {
            return false;
        }

        let mut old_to_new = vec![0usize; orig_len];
        for (new_i, &old_i) in new_order.iter().enumerate() {
            old_to_new[old_i] = new_i;
        }
        resume.mergelist = new_order
            .into_iter()
            .map(|old_i| resume.mergelist[old_i].clone())
            .collect();

        if !self.resume_installed.is_empty() {
            for (slot, _) in &mut self.resume_installed {
                if *slot < orig_len {
                    *slot = old_to_new[*slot];
                }
            }
            self.resume_installed.sort_by_key(|(slot, _)| *slot);
        }
        true
    }

    /// Promotes `resume_backup` into `resume` when `resume` is absent (or empty)
    /// and `resume_backup` is non-empty, matching Portage `_emerge/actions.py`.
    ///
    /// Returns `true` if `resume_backup` was promoted.
    pub fn promote_backup_if_needed(&mut self) -> bool {
        let has_active = self
            .resume
            .as_ref()
            .is_some_and(|r| !r.mergelist.is_empty() || !self.resume_installed.is_empty());
        if has_active {
            return false;
        }
        if let Some(backup) = self.resume_backup.take()
            && (!backup.mergelist.is_empty() || !self.resume_backup_installed.is_empty())
        {
            self.resume = Some(backup);
            self.resume_installed = std::mem::take(&mut self.resume_backup_installed);
            self.resume_extra = std::mem::take(&mut self.resume_backup_extra);
            return true;
        }
        false
    }

    /// Promotes `resume_backup` if `resume` is absent, then returns the active
    /// [`ResumeList`] if non-empty.
    pub fn active_or_backup(&mut self) -> Option<&ResumeList> {
        self.promote_backup_if_needed();
        self.resume.as_ref().filter(|r| !r.mergelist.is_empty())
    }

    /// Drops and returns the first `"merge"` entry from `self.resume.mergelist`
    /// (`emerge --resume --skipfirst`), clearing `self.resume` when the list
    /// becomes empty while leaving `self.resume_backup` intact.
    pub fn skip_first(&mut self) -> Option<ResumeEntry> {
        let resume = self.resume.as_mut()?;
        let idx = resume
            .mergelist
            .iter()
            .position(|entry| entry.action == "merge")?;
        let removed = resume.mergelist.remove(idx);
        for (slot, _) in &mut self.resume_installed {
            if *slot > idx {
                *slot -= 1;
            }
        }
        if resume.mergelist.is_empty() && self.resume_installed.is_empty() {
            self.resume = None;
        }
        Some(removed)
    }

    fn to_pretty_json_bytes(&self) -> Result<Vec<u8>, StoreError> {
        let mut root = default_preserved_keys();
        for (k, v) in &self.extra {
            root.insert(k.clone(), v.clone());
        }
        for key in PRESERVED_KEYS {
            if let Some(val) = self.preserved.get(key) {
                root.insert(key.to_owned(), val.clone());
            }
        }
        if let Some(ref resume) = self.resume {
            root.insert(
                "resume".to_owned(),
                resume.to_json_value(&self.resume_installed, &self.resume_extra),
            );
        }
        if let Some(ref resume_backup) = self.resume_backup {
            root.insert(
                "resume_backup".to_owned(),
                resume_backup
                    .to_json_value(&self.resume_backup_installed, &self.resume_backup_extra),
            );
        }

        let mut buf = Vec::new();
        let mut ser =
            serde_json::Serializer::with_formatter(&mut buf, PrettyFormatter::with_indent(b"\t"));
        root.serialize(&mut ser).map_err(|err| StoreError::Parse {
            what: "mtimedb".to_owned(),
            line: None,
            reason: format!("failed to serialize JSON: {err}"),
        })?;
        Ok(buf)
    }
}

fn resolve_mtimedb_path(eroot: &Path) -> Result<PathBuf, StoreError> {
    resolve_state_path_in_root(eroot, eroot, "var/cache/edb/mtimedb").map_err(|err| match err {
        MergeError::Io { path, source } => StoreError::Io { path, source },
        MergeError::Store(s) => s,
        other => StoreError::Io {
            path: MtimeDb::path_for(eroot),
            source: io::Error::new(ErrorKind::PermissionDenied, other.to_string()),
        },
    })
}

fn default_preserved_keys() -> BTreeMap<String, Value> {
    let mut map = BTreeMap::new();
    map.insert("info".to_owned(), Value::Object(Map::new()));
    map.insert("ldpath".to_owned(), Value::Object(Map::new()));
    map.insert("starttime".to_owned(), Value::Number(0.into()));
    map.insert("updates".to_owned(), Value::Object(Map::new()));
    map.insert("version".to_owned(), Value::String(String::new()));
    map
}

fn acquire_best_effort_read_lock(path: &Path) -> Result<Option<LockGuard>, StoreError> {
    if !path.parent().is_some_and(Path::is_dir) {
        return Ok(None);
    }
    match LockGuard::acquire(path) {
        Ok(guard) => Ok(Some(guard)),
        Err(StoreError::Io { source, .. })
            if matches!(
                source.raw_os_error(),
                Some(
                    libc::EACCES
                        | libc::EPERM
                        | libc::EROFS
                        | libc::ENOSYS
                        | libc::EOPNOTSUPP
                        | libc::ENOLCK
                )
            ) =>
        {
            Ok(None)
        }
        Err(err) => Err(err),
    }
}

fn acquire_write_lock(path: &Path) -> Result<Option<LockGuard>, StoreError> {
    match LockGuard::acquire(path) {
        Ok(guard) => Ok(Some(guard)),
        Err(StoreError::Io { source, .. })
            if matches!(
                source.raw_os_error(),
                Some(libc::ENOSYS | libc::EOPNOTSUPP | libc::ENOLCK)
            ) =>
        {
            Ok(None)
        }
        Err(err) => Err(err),
    }
}

fn write_atomic_mtimedb(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("/"));
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let rand = random_u64();
    let tmp = parent.join(format!(
        ".{name}.mortis-tmp.{}.{seq}.{rand:016x}",
        std::process::id()
    ));

    let write_res = (|| -> io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)?;
        file.write_all(bytes)?;
        file.set_permissions(Permissions::from_mode(0o644))?;
        if let Some(gid) = portage_gid() {
            let _ = fchown(&file, None, Some(gid));
        }
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)?;
        fsync_dir(parent)?;
        Ok(())
    })();

    if let Err(source) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(StoreError::Io {
            path: path.to_path_buf(),
            source,
        });
    }
    Ok(())
}
