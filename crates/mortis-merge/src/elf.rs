//! Pure-Rust ELF32/ELF64 `PT_DYNAMIC` scanner (`NEEDED.ELF.2`), dynamic
//! linkage map, and Portage `preserved_libs_registry` JSON manager.
//!
//! Owner: `solver` worker.

use std::collections::BTreeMap;
use std::path::Path;

use crate::MergeError;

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

/// Dynamic linkage graph built from VDB `NEEDED.ELF.2` records.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LinkageMap {
    /// Entries indexed by owning package CPV.
    pub by_cpv: BTreeMap<String, Vec<NeededEntry>>,
}

impl LinkageMap {
    /// Scans all installed VDB entries under `vdb_dir` into a [`LinkageMap`].
    pub fn from_vdb(_vdb_dir: &Path) -> Result<Self, MergeError> {
        todo!("solver: load NEEDED.ELF.2 across VDB")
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
    pub fn load(_root: &Path, _registry_path: &Path) -> Result<Self, MergeError> {
        todo!("solver: load preserved_libs_registry JSON")
    }

    /// Atomically writes tab-indented sorted JSON matching `PreservedLibsRegistry.py`.
    pub fn store(&self, _registry_path: &Path) -> Result<(), MergeError> {
        todo!("solver: write preserved_libs_registry JSON")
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

/// Parses one ELF32/ELF64 binary at `path`, returning `Ok(None)` for non-ELF
/// files.
pub fn scan_elf_file(
    _path: &Path,
    _image_rel_path: &str,
) -> Result<Option<NeededEntry>, MergeError> {
    todo!("solver: pure-Rust ELF32/ELF64 PT_DYNAMIC parser")
}

/// Walks `image_dir` and scans all regular ELF files.
pub fn scan_image_elfs(_image_dir: &Path) -> Result<Vec<NeededEntry>, MergeError> {
    todo!("solver: scan ELF files under image_dir")
}

/// Parses a `NEEDED.ELF.2` file into [`NeededEntry`] records.
pub fn parse_needed_elf_2(_text: &str) -> Result<Vec<NeededEntry>, MergeError> {
    todo!("solver: parse NEEDED.ELF.2")
}

/// Formats [`NeededEntry`] records in exact Portage `NEEDED.ELF.2` format.
pub fn format_needed_elf_2(_entries: &[NeededEntry]) -> String {
    todo!("solver: format NEEDED.ELF.2")
}
