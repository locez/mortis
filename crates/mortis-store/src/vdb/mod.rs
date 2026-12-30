//! Parallel `/var/db/pkg` (VDB) reader honoring Portage 3.0.83 consolidated
//! `metadata` (`#format=1` + `#dir_mtime=<ns>`) with automatic fallback to
//! individual files when missing or stale, plus lazy `CONTENTS` owner scanning.

mod owners;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use mortis_pms::{
    Cpn, Cpv, DepAtom, DepExpr, IuseEntry, Keyword, ParseError, Slot, parse_dep_expr, parse_license,
};

use crate::config::join_under;
use crate::sys::root_path::{resolve_in_root_non_symlink, resolve_in_root_path};
use crate::sys::safe_fs::{
    read_regular_file_capped as read_regular_file_nofollow_capped, read_regular_to_string_nofollow,
    validate_single_normal_segment,
};
use crate::{StoreError, parse_iuse_lenient, parse_keywords_lenient, read_file_capped};

pub use owners::{vdb_packages_owning, vdb_packages_owning_in_eroot};

const METADATA_FORMAT_1: &str = "#format=1";
const DIR_MTIME_PREFIX: &str = "#dir_mtime=";
/// Upper bound for individual VDB metadata files read into memory (16 MiB).
pub const MAX_VDB_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Exact 23 metadata keys consolidated into Portage 3.0.83 `#format=1`
/// `metadata` (`portage/dbapi/vartree.py` `_METADATA_FILE_FIELDS`, ASCII-sorted).
pub const VDB_CONSOLIDATED_FIELDS: [&str; 23] = [
    "BDEPEND",
    "BUILD_ID",
    "BUILD_TIME",
    "CHOST",
    "COUNTER",
    "DEFINED_PHASES",
    "DEPEND",
    "DESCRIPTION",
    "EAPI",
    "HOMEPAGE",
    "IDEPEND",
    "IUSE",
    "KEYWORDS",
    "LICENSE",
    "PDEPEND",
    "PROPERTIES",
    "PROVIDES",
    "RDEPEND",
    "REQUIRES",
    "RESTRICT",
    "SLOT",
    "USE",
    "repository",
];

/// Reads all consolidated VDB metadata fields from `pkg_dir`, honoring Portage
/// 3.0.83 `#format=1` consolidated `metadata` (verified against `pkg_dir`'s
/// `#dir_mtime=`) with automatic fallback to individual per-field files.
pub fn read_vdb_fields(pkg_dir: &Path) -> BTreeMap<String, String> {
    if let Ok(st) = fs::metadata(pkg_dir)
        && let Some(fields) =
            read_consolidated_metadata(&pkg_dir.join("metadata"), dir_mtime_ns(&st))
    {
        return fields;
    }
    read_individual_fields(pkg_dir)
}

/// Reads a single VDB metadata field `key` from `pkg_dir`, checking fresh
/// `#format=1` consolidated `metadata` first and falling back to the
/// individual `pkg_dir/<key>` file (which also handles non-consolidated files
/// like `SIZE`, `BINPKGMD5`, `PF`, `CATEGORY`, `IUSE_EFFECTIVE`).
pub fn read_vdb_field(pkg_dir: &Path, key: &str) -> Option<String> {
    if let Ok(st) = fs::metadata(pkg_dir) {
        let mtime_ns = dir_mtime_ns(&st);
        let mut found: Option<String> = None;
        if parse_consolidated_metadata(&pkg_dir.join("metadata"), mtime_ns, |k, v| {
            if k == key {
                found = Some(v.trim().to_owned());
            }
        }) {
            if VDB_CONSOLIDATED_FIELDS.contains(&key) {
                // Fresh consolidated `#format=1` metadata is authoritative for
                // all 23 consolidated keys (Portage `vartree.py:122-125`): an
                // omitted or empty key is absent and must NOT fall back to a
                // stale leftover individual file.
                return found.filter(|s| !s.is_empty());
            }
            if let Some(val) = found.filter(|s| !s.is_empty()) {
                return Some(val);
            }
        }
    }
    read_opt_trimmed(&pkg_dir.join(key)).filter(|s| !s.is_empty())
}

/// Reads a single VDB metadata field `key` from `pkg_dir` strictly confined
/// inside `root` without following final symlinks or blocking on FIFOs.
///
/// Handles unnormalized `root`/`pkg_dir` inputs and independently confines
/// `pkg_dir/metadata` and `pkg_dir/<key>`. When `pkg_dir/metadata` is a
/// confined non-symlink fresh `#format=1` file, it is authoritative for all
/// [`VDB_CONSOLIDATED_FIELDS`] (never falling back to individual files even if
/// `<key>` is absent or a symlink). Otherwise, reads confined non-symlink
/// `pkg_dir/<key>` via [`read_regular_to_string_nofollow`] capped at
/// [`MAX_VDB_FILE_BYTES`].
pub fn read_vdb_field_in_root(root: &Path, pkg_dir: &Path, key: &str) -> Option<String> {
    validate_single_normal_segment(key).ok()?;
    let confined_pkg_dir = resolve_in_root_path(root, pkg_dir, true).ok()?;
    let dir_st = fs::symlink_metadata(&confined_pkg_dir).ok()?;
    if !dir_st.file_type().is_dir() {
        return None;
    }
    let mtime_ns = dir_mtime_ns(&dir_st);
    if let Ok(meta_path) = resolve_in_root_non_symlink(root, &confined_pkg_dir.join("metadata"))
        && let Ok(bytes) = read_regular_file_nofollow_capped(&meta_path, MAX_VDB_FILE_BYTES)
    {
        let mut found: Option<String> = None;
        if parse_consolidated_metadata_bytes(&bytes, mtime_ns, |k, v| {
            if k == key {
                found = Some(v.trim().to_owned());
            }
        }) {
            if VDB_CONSOLIDATED_FIELDS.contains(&key) {
                return found.filter(|s| !s.is_empty());
            }
            if let Some(val) = found.filter(|s| !s.is_empty()) {
                return Some(val);
            }
        }
    }
    let key_path = resolve_in_root_non_symlink(root, &confined_pkg_dir.join(key)).ok()?;
    let raw = read_regular_to_string_nofollow(&key_path, MAX_VDB_FILE_BYTES).ok()?;
    let normalized = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    (!normalized.is_empty()).then_some(normalized)
}

/// Reads all `key=value` fields from an existing `#format=1` `metadata` file
/// without requiring `#dir_mtime=` to match `pkg_dir`'s current mtime.
///
/// Used when re-stamping a consolidated-only (`delete_individual=True`) VDB
/// directory right after mutating `CONTENTS` / `NEEDED.ELF.2` or running
/// `pkg_postinst` (which updates `pkg_dir`'s mtime), so consolidated fields are
/// preserved before overlaying any individual per-field files present on disk.
pub fn read_vdb_consolidated_seed(pkg_dir: &Path) -> BTreeMap<String, String> {
    let mut fields = BTreeMap::new();
    let Ok(bytes) = read_file_capped(
        &pkg_dir.join("metadata"),
        MAX_VDB_FILE_BYTES,
        "VDB metadata",
    ) else {
        return fields;
    };
    let text = String::from_utf8_lossy(&bytes);
    let mut format_ok = false;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix('#') {
            if line == METADATA_FORMAT_1 {
                format_ok = true;
            } else if rest.starts_with("format=") {
                return BTreeMap::new();
            }
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            fields.insert(k.to_owned(), v.to_owned());
        }
    }
    if format_ok { fields } else { BTreeMap::new() }
}

/// One installed package entry from `/var/db/pkg/<cat>/<pf>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VdbPkg {
    /// Category/package-version.
    pub cpv: Cpv,
    /// Category/package name.
    pub cpn: Cpn,
    /// Bound `SLOT[/SUBSLOT]`.
    pub slot: Slot,
    /// EAPI string (default `"0"`).
    pub eapi: String,
    /// Repository the package was installed from (`repository`).
    pub repo: String,
    /// Bound build-time `DEPEND`.
    pub depend: String,
    /// Bound build-time `RDEPEND` (including bound `:slot/subslot=` operators).
    pub rdepend: String,
    /// Bound `BDEPEND`.
    pub bdepend: String,
    /// Bound `IDEPEND`.
    pub idepend: String,
    /// Bound `PDEPEND`.
    pub pdepend: String,
    /// `LICENSE`.
    pub license: String,
    /// One-line package summary (`DESCRIPTION`).
    pub description: String,
    /// Upstream project URL(s) (`HOMEPAGE`).
    pub homepage: String,
    /// `KEYWORDS`.
    pub keywords: Vec<Keyword>,
    /// Enabled USE flags at build time (`USE`).
    pub use_enabled: BTreeSet<String>,
    /// Explicit `IUSE` entries at build time.
    pub iuse: Vec<IuseEntry>,
    /// On-disk `IUSE_EFFECTIVE` file contents when present (for VDB inspection
    /// and `doctor`; SAT and `depclean` derive implicit IUSE from the current
    /// profile + EAPI 5+ `use_enabled` per Portage `vartree.py` / `dbapi/__init__.py`).
    pub iuse_effective: Option<BTreeSet<String>>,
    /// Build target tuple (`CHOST`), retained from consolidated `metadata` or
    /// individual VDB file with zero extra I/O on the consolidated fast path.
    pub chost: String,
    /// VDB `COUNTER`.
    pub counter: u64,
    /// `BUILD_TIME` unix timestamp.
    pub build_time: u64,
    /// `BUILD_ID` when installed from a multi-instance binpkg.
    pub build_id: Option<u64>,
    /// `BINPKGMD5` when installed from a binpkg.
    pub binpkg_md5: Option<String>,
    /// Installed `SIZE` in bytes.
    pub size: u64,
    /// `DEFINED_PHASES`.
    pub defined_phases: Vec<String>,
    /// `RESTRICT`.
    pub restrict: String,
    /// `PROPERTIES`.
    pub properties: String,
}

impl VdbPkg {
    /// Parses bound `DEPEND`.
    pub fn parse_depend(&self) -> Result<DepExpr<DepAtom>, ParseError> {
        parse_dep_expr(&self.depend)
    }

    /// Parses bound `RDEPEND`.
    pub fn parse_rdepend(&self) -> Result<DepExpr<DepAtom>, ParseError> {
        parse_dep_expr(&self.rdepend)
    }

    /// Parses bound `BDEPEND`.
    pub fn parse_bdepend(&self) -> Result<DepExpr<DepAtom>, ParseError> {
        parse_dep_expr(&self.bdepend)
    }

    /// Parses bound `IDEPEND`.
    pub fn parse_idepend(&self) -> Result<DepExpr<DepAtom>, ParseError> {
        parse_dep_expr(&self.idepend)
    }

    /// Parses bound `PDEPEND`.
    pub fn parse_pdepend(&self) -> Result<DepExpr<DepAtom>, ParseError> {
        parse_dep_expr(&self.pdepend)
    }

    /// Parses `LICENSE`.
    pub fn parse_license(&self) -> Result<DepExpr<String>, ParseError> {
        parse_license(&self.license)
    }
}

/// Indexed snapshot of installed packages under `<root>/var/db/pkg`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VdbIndex {
    /// All installed packages in deterministic `(category, pf)` order.
    pub packages: Vec<VdbPkg>,
    /// Fast `Cpn -> indices into packages` lookup.
    pub by_cpn: HashMap<Cpn, Vec<usize>>,
    /// Non-fatal warnings encountered while scanning VDB.
    pub warnings: Vec<String>,
}

impl VdbIndex {
    /// Builds an index from an explicit vector of installed packages.
    pub fn from_packages(packages: Vec<VdbPkg>) -> Self {
        let mut by_cpn: HashMap<Cpn, Vec<usize>> = HashMap::with_capacity(packages.len());
        for (idx, pkg) in packages.iter().enumerate() {
            by_cpn.entry(pkg.cpn.clone()).or_default().push(idx);
        }
        Self {
            packages,
            by_cpn,
            warnings: Vec::new(),
        }
    }

    /// Iterates over installed packages matching `cpn`.
    pub fn get(&self, cpn: &Cpn) -> impl Iterator<Item = &VdbPkg> {
        self.by_cpn
            .get(cpn)
            .into_iter()
            .flat_map(|idxs| idxs.iter().map(|&i| &self.packages[i]))
    }

    /// Looks up a specific installed CPV.
    pub fn find(&self, cpv: &Cpv) -> Option<&VdbPkg> {
        self.get(&cpv.cpn()).find(|p| p.cpv == *cpv)
    }

    /// Number of installed packages.
    pub fn len(&self) -> usize {
        self.packages.len()
    }

    /// Whether no packages are installed.
    pub fn is_empty(&self) -> bool {
        self.packages.is_empty()
    }
}

/// Lightweight directory-only snapshot of installed packages under
/// `<root>/var/db/pkg` (no VDB file reads during initial scan).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VdbShallowIndex {
    /// Installed CPVs grouped by `Cpn`, each list sorted ascending by version.
    pub by_cpn: HashMap<Cpn, Vec<Cpv>>,
    vdb_dir: PathBuf,
}

impl VdbShallowIndex {
    /// Returns installed CPVs matching `cpn`, sorted ascending by version.
    pub fn get(&self, cpn: &Cpn) -> &[Cpv] {
        self.by_cpn.get(cpn).map(Vec::as_slice).unwrap_or(&[])
    }

    /// Lazily reads ONLY `repository` and `DESCRIPTION` for a single installed
    /// package, honoring Portage 3.0.83 `#format=1` consolidated `metadata`
    /// (with `#dir_mtime=` freshness verification) and falling back to legacy
    /// individual `repository` / `DESCRIPTION` files when absent or stale.
    pub fn read_repo_and_description(&self, cpv: &Cpv) -> (String, String) {
        let pkg_dir = self.vdb_dir.join(&cpv.category).join(cpv.pf());
        if let Ok(st) = fs::metadata(&pkg_dir) {
            let mtime_ns = dir_mtime_ns(&st);
            let mut repo = String::new();
            let mut description = String::new();
            if parse_consolidated_metadata(&pkg_dir.join("metadata"), mtime_ns, |k, v| match k {
                "repository" => repo = v.trim().to_owned(),
                "DESCRIPTION" => description = v.trim().to_owned(),
                _ => {}
            }) {
                return (repo, description);
            }
        }
        let repo = read_opt_trimmed(&pkg_dir.join("repository")).unwrap_or_default();
        let description = read_opt_trimmed(&pkg_dir.join("DESCRIPTION")).unwrap_or_default();
        (repo, description)
    }
}

/// Walks `<root>/var/db/pkg/<cat>/<pf>` using ONLY `fs::read_dir` (no file
/// opens or metadata reads), skipping `-MERGING-*`, hidden, and non-CPV
/// entries. Returns an empty index if `<root>/var/db/pkg` does not exist.
pub fn load_vdb_names(root: &Path) -> Result<VdbShallowIndex, StoreError> {
    let vdb_dir = join_under(root, "var/db/pkg");
    let Some(cats) = list_vdb_categories(&vdb_dir)? else {
        return Ok(VdbShallowIndex {
            by_cpn: HashMap::new(),
            vdb_dir,
        });
    };

    let threads = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1)
        .min(cats.len().max(1));

    let cpvs: Vec<Cpv> = if threads <= 1 || cats.len() <= 4 {
        let mut all = Vec::new();
        for (cat, dir) in &cats {
            scan_vdb_category_names(cat, dir, &mut all);
        }
        all
    } else {
        let next_idx = AtomicUsize::new(0);
        let mut chunks: Vec<Vec<Cpv>> = (0..threads).map(|_| Vec::new()).collect();
        std::thread::scope(|s| {
            for slot in &mut chunks {
                let cats = &cats;
                let next_idx = &next_idx;
                s.spawn(move || {
                    loop {
                        let i = next_idx.fetch_add(1, Ordering::Relaxed);
                        let Some((cat, dir)) = cats.get(i) else {
                            break;
                        };
                        scan_vdb_category_names(cat, dir, slot);
                    }
                });
            }
        });
        let total: usize = chunks.iter().map(Vec::len).sum();
        let mut all = Vec::with_capacity(total);
        for mut chunk in chunks {
            all.append(&mut chunk);
        }
        all
    };

    let mut by_cpn: HashMap<Cpn, Vec<Cpv>> = HashMap::with_capacity(cpvs.len());
    for cpv in cpvs {
        by_cpn.entry(cpv.cpn()).or_default().push(cpv);
    }
    for list in by_cpn.values_mut() {
        if list.len() > 1 {
            list.sort_by(|a, b| {
                a.cmp(b)
                    .then_with(|| a.version.as_str().cmp(b.version.as_str()))
            });
        }
    }

    Ok(VdbShallowIndex { by_cpn, vdb_dir })
}

/// Loads a single installed package directory `<root>/var/db/pkg/<cat>/<pf>`,
/// honoring Portage 3.0.83 `#format=1` consolidated `metadata` (verified by
/// `#dir_mtime=`) with automatic fallback to individual VDB files.
///
/// Returns `Ok(None)` when the package directory does not exist (or is not a
/// directory), and `Err(StoreError::Io { .. })` on other filesystem errors.
/// Empty or malformed `SLOT` values coerce to `"0"` matching Portage
/// `portage/dbapi/vartree.py:964-968`.
pub fn load_vdb_pkg(root: &Path, cpv: &Cpv) -> Result<Option<VdbPkg>, StoreError> {
    let pkg_dir = join_under(root, "var/db/pkg")
        .join(&cpv.category)
        .join(cpv.pf());
    let dir_st = match fs::metadata(&pkg_dir) {
        Ok(st) => st,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(StoreError::Io {
                path: pkg_dir,
                source,
            });
        }
    };
    if !dir_st.is_dir() {
        return Ok(None);
    }
    let mut warnings = Vec::new();
    Ok(Some(read_vdb_pkg_at(
        cpv,
        &pkg_dir,
        dir_mtime_ns(&dir_st),
        &mut warnings,
    )))
}

/// Loads all installed packages from `<root>/var/db/pkg` in parallel using
/// `std::thread::scope`. Returns an empty index if `<root>/var/db/pkg` does
/// not exist.
pub fn load_vdb(root: &Path) -> Result<VdbIndex, StoreError> {
    let vdb_root = join_under(root, "var/db/pkg");
    let Some(cats) = list_vdb_categories(&vdb_root)? else {
        return Ok(VdbIndex::default());
    };

    type VdbChunk = (String, Vec<VdbPkg>, Vec<String>);

    let threads = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1)
        .min(cats.len().max(1));
    let next_idx = AtomicUsize::new(0);
    let mut chunks: Vec<Vec<VdbChunk>> = (0..threads).map(|_| Vec::new()).collect();

    std::thread::scope(|s| {
        for slot in &mut chunks {
            let cats = &cats;
            let next_idx = &next_idx;
            s.spawn(move || {
                loop {
                    let i = next_idx.fetch_add(1, Ordering::Relaxed);
                    let Some((cat, dir)) = cats.get(i) else {
                        break;
                    };
                    let (pkgs, warns) = scan_vdb_category(cat, dir);
                    slot.push((cat.clone(), pkgs, warns));
                }
            });
        }
    });

    let mut collected: Vec<VdbChunk> = chunks.into_iter().flatten().collect();
    collected.sort_by(|a, b| a.0.cmp(&b.0));

    let total: usize = collected.iter().map(|c| c.1.len()).sum();
    let mut packages = Vec::with_capacity(total);
    let mut warnings = Vec::new();
    for (_, mut pkgs, warns) in collected {
        packages.append(&mut pkgs);
        warnings.extend(warns);
    }

    let mut index = VdbIndex::from_packages(packages);
    index.warnings = warnings;
    Ok(index)
}

fn is_entry_dir(e: &fs::DirEntry) -> bool {
    e.file_type()
        .is_ok_and(|t| t.is_dir() || (t.is_symlink() && e.path().is_dir()))
}

fn list_vdb_categories(vdb_root: &Path) -> Result<Option<Vec<(String, PathBuf)>>, StoreError> {
    let entries = match fs::read_dir(vdb_root) {
        Ok(rd) => rd,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(StoreError::Io {
                path: vdb_root.to_path_buf(),
                source,
            });
        }
    };

    let mut cats: Vec<(String, PathBuf)> = entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            (!name.starts_with('.') && is_entry_dir(&e)).then(|| (name, e.path()))
        })
        .collect();
    cats.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(Some(cats))
}

fn scan_vdb_category_names(category: &str, cat_dir: &Path, out: &mut Vec<Cpv>) {
    let Ok(entries) = fs::read_dir(cat_dir) else {
        return;
    };
    for entry in entries.flatten() {
        if !is_entry_dir(&entry) {
            continue;
        }
        let name = entry.file_name();
        let Some(pf) = name.to_str() else {
            continue;
        };
        if pf.starts_with('.') || pf.starts_with("-MERGING-") {
            continue;
        }
        let cpv_str = format!("{category}/{pf}");
        if let Ok(cpv) = cpv_str.parse::<Cpv>() {
            out.push(cpv);
        }
    }
}

fn dir_mtime_ns(st: &fs::Metadata) -> i128 {
    i128::from(st.mtime()) * 1_000_000_000 + i128::from(st.mtime_nsec())
}

fn scan_vdb_category(category: &str, cat_dir: &Path) -> (Vec<VdbPkg>, Vec<String>) {
    let mut pkgs = Vec::new();
    let mut warnings = Vec::new();
    let Ok(entries) = fs::read_dir(cat_dir) else {
        return (pkgs, warnings);
    };
    let mut dirs: Vec<(String, PathBuf)> = entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            (!name.starts_with('.') && !name.starts_with("-MERGING-") && is_entry_dir(&e))
                .then(|| (name, e.path()))
        })
        .collect();
    dirs.sort_by(|a, b| a.0.cmp(&b.0));

    for (pf, pkg_dir) in dirs {
        let cpv_str = format!("{category}/{pf}");
        let Ok(cpv) = cpv_str.parse::<Cpv>() else {
            continue;
        };
        match read_vdb_pkg(&cpv, &pkg_dir, &mut warnings) {
            Ok(pkg) => pkgs.push(pkg),
            Err(reason) => warnings.push(format!("skipping VDB {}: {reason}", pkg_dir.display())),
        }
    }
    (pkgs, warnings)
}

fn read_vdb_pkg(cpv: &Cpv, pkg_dir: &Path, warnings: &mut Vec<String>) -> Result<VdbPkg, String> {
    let dir_st = fs::metadata(pkg_dir).map_err(|e| format!("stat failed: {e}"))?;
    Ok(read_vdb_pkg_at(
        cpv,
        pkg_dir,
        dir_mtime_ns(&dir_st),
        warnings,
    ))
}

fn read_vdb_pkg_at(
    cpv: &Cpv,
    pkg_dir: &Path,
    mtime_ns: i128,
    warnings: &mut Vec<String>,
) -> VdbPkg {
    // Skip heavy ELF `PROVIDES`/`REQUIRES` soname lists during bulk VDB load
    // (read lazily via `read_vdb_field` only on the rare `NEEDED.ELF.2`-less
    // fallback in `depclean-lib-check`).
    let mut fields = read_consolidated_metadata_for_pkg(&pkg_dir.join("metadata"), mtime_ns)
        .unwrap_or_else(|| read_individual_fields_for_pkg(pkg_dir));

    let eapi = match fields.get("EAPI").map(|s| s.trim()).unwrap_or("") {
        "" => "0".to_owned(),
        s => s.to_owned(),
    };
    let slot_raw = fields.get("SLOT").map(|s| s.trim()).unwrap_or("");
    let slot: Slot = if slot_raw.is_empty() {
        "0".parse().expect("slot 0 is valid")
    } else {
        match slot_raw.parse() {
            Ok(s) => s,
            Err(e) => {
                // Match Portage `portage/dbapi/vartree.py:964-968`: coerce
                // corrupt/invalid VDB SLOT to "0" instead of dropping the
                // installed package.
                warnings.push(format!(
                    "VDB ({cpv}): invalid SLOT '{slot_raw}' ({e}); defaulting to '0'"
                ));
                "0".parse().expect("slot 0 is valid")
            }
        }
    };
    let ctx = format!("VDB ({cpv})");
    let keywords = parse_keywords_lenient(
        fields.get("KEYWORDS").map(String::as_str).unwrap_or(""),
        &ctx,
        warnings,
    );
    let iuse = parse_iuse_lenient(
        fields.get("IUSE").map(String::as_str).unwrap_or(""),
        &ctx,
        warnings,
    );
    let use_enabled = fields
        .get("USE")
        .map(String::as_str)
        .unwrap_or("")
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    let counter = fields
        .get("COUNTER")
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);
    let build_time = fields
        .get("BUILD_TIME")
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);
    let build_id = fields.get("BUILD_ID").and_then(|s| s.trim().parse().ok());
    let defined_phases = fields
        .get("DEFINED_PHASES")
        .map(String::as_str)
        .unwrap_or("")
        .split_whitespace()
        .filter(|&p| p != "-")
        .map(str::to_owned)
        .collect();

    // Non-consolidated VDB files (Portage _METADATA_FILE_FIELDS intentionally omits these).
    let iuse_effective = read_opt_trimmed(&pkg_dir.join("IUSE_EFFECTIVE"))
        .map(|s| s.split_whitespace().map(str::to_owned).collect());
    let size = read_opt_trimmed(&pkg_dir.join("SIZE"))
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let binpkg_md5 = read_opt_trimmed(&pkg_dir.join("BINPKGMD5")).filter(|s| !s.is_empty());

    let take = |map: &mut BTreeMap<String, String>, k: &str| map.remove(k).unwrap_or_default();
    let take_trimmed = |map: &mut BTreeMap<String, String>, k: &str| {
        let mut s = map.remove(k).unwrap_or_default();
        let trimmed = s.trim();
        if trimmed.len() != s.len() {
            s = trimmed.to_owned();
        }
        s
    };

    VdbPkg {
        cpn: cpv.cpn(),
        cpv: cpv.clone(),
        slot,
        eapi,
        repo: take_trimmed(&mut fields, "repository"),
        depend: take(&mut fields, "DEPEND"),
        rdepend: take(&mut fields, "RDEPEND"),
        bdepend: take(&mut fields, "BDEPEND"),
        idepend: take(&mut fields, "IDEPEND"),
        pdepend: take(&mut fields, "PDEPEND"),
        license: take(&mut fields, "LICENSE"),
        description: take_trimmed(&mut fields, "DESCRIPTION"),
        homepage: take_trimmed(&mut fields, "HOMEPAGE"),
        keywords,
        use_enabled,
        iuse,
        iuse_effective,
        chost: take_trimmed(&mut fields, "CHOST"),
        counter,
        build_time,
        build_id,
        binpkg_md5,
        size,
        defined_phases,
        restrict: take(&mut fields, "RESTRICT"),
        properties: take_trimmed(&mut fields, "PROPERTIES"),
    }
}

/// Parses Portage 3.0.83 `metadata` file iff `#format=1` AND `#dir_mtime=`
/// matches `dir_mtime_ns`, invoking `on_field(key, value)` for each entry.
/// Returns `false` on any mismatch or truncation so the caller can fall back
/// to individual per-field files.
fn parse_consolidated_metadata(
    path: &Path,
    dir_mtime_ns: i128,
    on_field: impl FnMut(&str, &str),
) -> bool {
    let Ok(bytes) = read_file_capped(path, MAX_VDB_FILE_BYTES, "VDB metadata") else {
        return false;
    };
    parse_consolidated_metadata_bytes(&bytes, dir_mtime_ns, on_field)
}

fn parse_consolidated_metadata_bytes(
    bytes: &[u8],
    dir_mtime_ns: i128,
    mut on_field: impl FnMut(&str, &str),
) -> bool {
    let text = String::from_utf8_lossy(bytes);
    let mut format_ok = false;
    let mut mtime_ok = false;

    for line in text.lines() {
        if let Some(rest) = line.strip_prefix('#') {
            if line == METADATA_FORMAT_1 {
                format_ok = true;
            } else if rest.starts_with("format=") {
                return false;
            } else if let Some(ns_str) = line.strip_prefix(DIR_MTIME_PREFIX) {
                let Ok(recorded) = ns_str.trim().parse::<i128>() else {
                    return false;
                };
                if recorded != dir_mtime_ns {
                    return false;
                }
                mtime_ok = true;
            }
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            on_field(k, v);
        }
    }
    format_ok && mtime_ok
}

fn read_consolidated_metadata(path: &Path, dir_mtime_ns: i128) -> Option<BTreeMap<String, String>> {
    let mut fields = BTreeMap::new();
    parse_consolidated_metadata(path, dir_mtime_ns, |k, v| {
        fields.insert(k.to_owned(), v.to_owned());
    })
    .then_some(fields)
}

fn read_consolidated_metadata_for_pkg(
    path: &Path,
    dir_mtime_ns: i128,
) -> Option<BTreeMap<String, String>> {
    let mut fields = BTreeMap::new();
    parse_consolidated_metadata(path, dir_mtime_ns, |k, v| {
        if !matches!(k, "PROVIDES" | "REQUIRES") {
            fields.insert(k.to_owned(), v.to_owned());
        }
    })
    .then_some(fields)
}

fn read_individual_fields(pkg_dir: &Path) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for key in VDB_CONSOLIDATED_FIELDS {
        if let Some(v) = read_opt_trimmed(&pkg_dir.join(key)) {
            map.insert(key.to_owned(), v);
        }
    }
    map
}

fn read_individual_fields_for_pkg(pkg_dir: &Path) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for key in VDB_CONSOLIDATED_FIELDS {
        if matches!(key, "PROVIDES" | "REQUIRES") {
            continue;
        }
        if let Some(v) = read_opt_trimmed(&pkg_dir.join(key)) {
            map.insert(key.to_owned(), v);
        }
    }
    map
}

fn read_opt_trimmed(path: &Path) -> Option<String> {
    let bytes = read_file_capped(path, MAX_VDB_FILE_BYTES, "VDB field").ok()?;
    let text = String::from_utf8_lossy(&bytes);
    let normalized = text.split_whitespace().collect::<Vec<_>>().join(" ");
    Some(normalized)
}

#[cfg(test)]
pub(super) mod tests;
