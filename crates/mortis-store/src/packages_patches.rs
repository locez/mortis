//! Lazy `/etc/portage/patches` user-patch digest calculator matching Portage
//! 3.0.83 (`portage/package/ebuild/_config/UserPatches.py` and
//! `portage/package/ebuild/config.py:1383-1391`).
//!
//! Fast-path guarantee: when `<config_root>/etc/portage/patches` is absent or
//! contains no category subdirectories, [`UserPatchCache::new`] records `None`
//! after a single `read_dir` and every subsequent [`UserPatchCache::digest`]
//! call returns `""` with zero syscalls and zero heap allocations.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use mortis_pms::Cpv;

use crate::config::{PortageConfig, join_under};
use crate::digest::HashAlgo;
use crate::read_file_capped;

/// SHA-256 hex digest of empty bytes (`hashlib.sha256(b"").hexdigest()`),
/// filtered out just like Portage `UserPatches.py:10,76` (`eapply_user()`
/// ignores empty override files used to suppress less-specific patches).
const EMPTY_SHA256_HEX: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Maximum size of a single user patch file read into memory (64 MiB).
const MAX_USER_PATCH_BYTES: u64 = 64 * 1024 * 1024;

/// Lazy, per-category cached evaluator for `<config_root>/etc/portage/patches`
/// user patch digests (`USER_PATCHES` in `$PKGDIR/Packages` and binpkgs).
#[derive(Debug, Clone)]
pub struct UserPatchCache {
    patches_dir: PathBuf,
    /// `None` when `etc/portage/patches` is absent or contains no category
    /// directories — guarantees zero syscalls on every query.
    categories: Option<HashSet<String>>,
    /// Lazily populated `category -> set of entry names inside patches/<cat>`.
    cat_entries: HashMap<String, HashSet<String>>,
    /// Lazily populated `(cat, sub_dir) -> (raw filename bytes -> sha256 hex)`.
    dir_hashes: HashMap<(String, String), BTreeMap<Vec<u8>, String>>,
    /// Memoized `(cpv_string, main_slot) -> final USER_PATCHES digest`.
    digest_cache: HashMap<(String, String), String>,
}

impl UserPatchCache {
    /// Initializes a lazy user-patch cache rooted at
    /// `<config_root>/etc/portage/patches`.
    ///
    /// Performs at most one `read_dir` on `etc/portage/patches` (never touches
    /// nested directories or files during construction).
    pub fn new(config_root: &Path) -> Self {
        let patches_dir = join_under(config_root, "etc/portage/patches");
        let categories = scan_category_dirs(&patches_dir);
        Self {
            patches_dir,
            categories,
            cat_entries: HashMap::new(),
            dir_hashes: HashMap::new(),
            digest_cache: HashMap::new(),
        }
    }

    /// Convenience constructor from [`PortageConfig`].
    pub fn from_config(config: &PortageConfig) -> Self {
        Self::new(&config.config_root)
    }

    /// Returns `true` when `<config_root>/etc/portage/patches` is absent or has
    /// no category directories.
    pub fn is_empty(&self) -> bool {
        self.categories.is_none()
    }

    /// Returns the Portage `USER_PATCHES` SHA-256 digest for `(cpv, slot)` (or
    /// `""` when no effective user patches apply).
    ///
    /// `slot` may be either a main slot (`"2"`) or a `slot/subslot` pair
    /// (`"2/20"`); only the main slot before `/` is used, matching Portage's
    /// `_pkg_str.slot`.
    pub fn digest(&mut self, cpv: &Cpv, slot: &str) -> &str {
        let Some(ref cats) = self.categories else {
            return "";
        };
        if !cats.contains(cpv.category.as_str()) {
            return "";
        }
        let main_slot = slot.split('/').next().unwrap_or(slot).trim();
        let key = (cpv.to_string(), main_slot.to_owned());
        if !self.digest_cache.contains_key(&key) {
            let computed = self.compute_digest(cpv, main_slot);
            self.digest_cache.insert(key.clone(), computed);
        }
        self.digest_cache
            .get(&key)
            .map(String::as_str)
            .unwrap_or("")
    }

    /// Returns the relative paths (`<cat>/<sub_dir>/<filename>`) of user patch
    /// files applicable to `(cpv, slot)` in deterministic order (matching
    /// Portage `UserPatches.patches()`).
    pub fn patch_files(&mut self, cpv: &Cpv, slot: &str) -> Vec<String> {
        let Some(ref cats) = self.categories else {
            return Vec::new();
        };
        if !cats.contains(cpv.category.as_str()) {
            return Vec::new();
        }
        let main_slot = slot.split('/').next().unwrap_or(slot).trim();
        let matched_subs = self.matching_subdirs(cpv, main_slot);
        let mut out = Vec::new();
        for sub in matched_subs {
            let hashes = self.load_subdir(&cpv.category, &sub);
            for name in hashes.keys() {
                let fname = String::from_utf8_lossy(name);
                out.push(format!("{}/{}/{fname}", cpv.category, sub));
            }
        }
        out.sort();
        out
    }

    fn compute_digest(&mut self, cpv: &Cpv, main_slot: &str) -> String {
        let matched_subs = self.matching_subdirs(cpv, main_slot);
        if matched_subs.is_empty() {
            return String::new();
        }
        // Exact Portage `UserPatches._query` precedence (`UserPatches.py:101-109`):
        // cat/pn -> cat/pf -> cat/pn:slot -> cat/pf:slot; later entries override
        // earlier entries with the exact same basename bytes (including empty
        // override files that suppress an inherited patch).
        let mut merged: BTreeMap<Vec<u8>, String> = BTreeMap::new();
        for sub in matched_subs {
            let hashes = self.load_subdir(&cpv.category, &sub);
            for (name, hex) in hashes {
                merged.insert(name, hex);
            }
        }
        let mut combined = String::new();
        for hex in merged.values() {
            if hex != EMPTY_SHA256_HEX {
                combined.push_str(hex);
            }
        }
        if combined.is_empty() {
            return String::new();
        }
        HashAlgo::Sha256.hex_digest(combined.as_bytes())
    }

    fn matching_subdirs(&mut self, cpv: &Cpv, main_slot: &str) -> Vec<String> {
        let cat = cpv.category.as_str();
        if !self.cat_entries.contains_key(cat) {
            let entries = read_dir_names(&self.patches_dir.join(cat));
            self.cat_entries.insert(cat.to_owned(), entries);
        }
        let Some(existing) = self.cat_entries.get(cat) else {
            return Vec::new();
        };
        if existing.is_empty() {
            return Vec::new();
        }
        let pn = cpv.package.as_str();
        let pf = cpv.pf();
        let mut candidates = Vec::with_capacity(4);
        candidates.push(pn.to_owned());
        candidates.push(pf.clone());
        if !main_slot.is_empty() {
            candidates.push(format!("{pn}:{main_slot}"));
            candidates.push(format!("{pf}:{main_slot}"));
        }
        candidates.retain(|c| existing.contains(c));
        candidates
    }

    fn load_subdir(&mut self, cat: &str, sub: &str) -> BTreeMap<Vec<u8>, String> {
        let key = (cat.to_owned(), sub.to_owned());
        if let Some(cached) = self.dir_hashes.get(&key) {
            return cached.clone();
        }
        let dir = self.patches_dir.join(cat).join(sub);
        let hashes = hash_patch_dir(&dir);
        self.dir_hashes.insert(key, hashes.clone());
        hashes
    }
}

/// Computes the Portage `USER_PATCHES` digest for a single `(cpv, slot)` under
/// `<config_root>/etc/portage/patches`.
///
/// For repeated lookups across a solve, prefer [`UserPatchCache`] so directory
/// listings and file digests are cached lazily.
pub fn user_patch_digest(config_root: &Path, cpv: &Cpv, slot: &str) -> String {
    let mut cache = UserPatchCache::new(config_root);
    cache.digest(cpv, slot).to_owned()
}

fn scan_category_dirs(patches_dir: &Path) -> Option<HashSet<String>> {
    let rd = fs::read_dir(patches_dir).ok()?;
    let mut cats = HashSet::new();
    for entry in rd.flatten() {
        // Follow symlinks (`fs::metadata`, matching Python `os.path.isdir`).
        if fs::metadata(entry.path()).is_ok_and(|m| m.is_dir())
            && let Some(name) = entry.file_name().to_str()
        {
            cats.insert(name.to_owned());
        }
    }
    (!cats.is_empty()).then_some(cats)
}

fn read_dir_names(dir: &Path) -> HashSet<String> {
    let Ok(rd) = fs::read_dir(dir) else {
        return HashSet::new();
    };
    let mut out = HashSet::new();
    for entry in rd.flatten() {
        if let Some(name) = entry.file_name().to_str() {
            out.insert(name.to_owned());
        }
    }
    out
}

fn hash_patch_dir(dir: &Path) -> BTreeMap<Vec<u8>, String> {
    let Ok(rd) = fs::read_dir(dir) else {
        return BTreeMap::new();
    };
    let mut hashes = BTreeMap::new();
    for entry in rd.flatten() {
        let fname = entry.file_name();
        let raw = fname.as_bytes();
        if !(raw.ends_with(b".diff") || raw.ends_with(b".patch")) {
            continue;
        }
        let path = entry.path();
        if !fs::metadata(&path).is_ok_and(|m| m.is_file()) {
            continue;
        }
        if let Ok(bytes) = read_file_capped(&path, MAX_USER_PATCH_BYTES, "user patch") {
            hashes.insert(raw.to_vec(), HashAlgo::Sha256.hex_digest(&bytes));
        }
    }
    hashes
}
