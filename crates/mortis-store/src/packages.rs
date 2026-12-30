//! Binhost `Packages` index parser (Portage `getbinpkg.py` `PackageIndex` and
//! `bintree.py` header inheritance), plus Portage's `BinpkgVerifier` digest
//! presence rule.

#[path = "packages_parse.rs"]
mod parse;
#[path = "packages_patches.rs"]
mod patches;
#[path = "packages_scan.rs"]
mod scan;
#[path = "packages_uri.rs"]
mod uri;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use mortis_plan::Digests;
use mortis_pms::{Cpn, Cpv, IuseEntry, Keyword, Slot};

use crate::config::{BinrepoConfig, PortageConfig};
use crate::digest::HashAlgo;
use crate::keyring::load_keyblocks;
use crate::signature::{PgpVerifier, SignatureVerifier};
use crate::{StoreError, parse_iuse_lenient, parse_keywords_lenient, read_file_capped};

use parse::parse_packages_body;
pub use parse::{
    MAX_PACKAGES_BYTES, PackageDigests, PackagesIndex, is_clearsigned_packages,
    is_packages_version_supported, merge_packages_header_iuse_vars, package_digests,
    parse_packages, parse_packages_header, validate_binpkg_rel_path,
};
pub use patches::{UserPatchCache, user_patch_digest};
use uri::BinrepoEntryFilter;
pub(crate) use uri::is_valid_binrepo_filter_atom;
pub use uri::{
    edb_binhost_packages_path, parse_binrepo_filter_pattern, parse_local_binhost_path,
    uris_same_origin, validate_remote_packages_uri,
};

/// Typed binary package entry loaded from local `$PKGDIR/Packages` or a cached
/// `binrepos.conf` `Packages` index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BinpkgEntry {
    /// Category/package-version.
    pub cpv: Cpv,
    /// Category/package name.
    pub cpn: Cpn,
    /// `SLOT[/SUBSLOT]`.
    pub slot: Slot,
    /// Multi-instance `BUILD_ID`, if present.
    pub build_id: Option<u64>,
    /// `BUILD_TIME` unix timestamp.
    pub build_time: u64,
    /// Remote/index `MTIME` (`_mtime_`).
    pub mtime: Option<i64>,
    /// Package archive byte size (`SIZE`).
    pub size: Option<u64>,
    /// Supported cryptographic digests from the index.
    pub digests: Digests,
    /// Relative path in index (`PATH`, or default `<cpv>.tbz2`), or destination
    /// under local cache location.
    pub path: PathBuf,
    /// Remote base URI (`URI` header or binrepo `sync-uri`), `None` for local `$PKGDIR`.
    pub base_uri: Option<String>,
    /// True when `base_uri` came from a `Packages` `URI:` header whose origin
    /// `(scheme, host, port)` differs from the binrepo's configured `sync-uri`,
    /// suppressing `.netrc` / `Authorization` attachment during download (`SEC-7`).
    pub cross_origin_uri: bool,
    /// Originating binhost name (`None` for local `$PKGDIR`).
    pub binhost: Option<String>,
    /// `true` for remote binhost entries, `false` for local `$PKGDIR`.
    pub is_remote: bool,
    /// Tri-state `verify-signature` policy from `binrepos.conf` (`Some(true)` =
    /// required, `Some(false)` = ignore, `None` = unset / if-present).
    pub verify_signature: Option<bool>,
    /// Target tuple (`CHOST`), inherited from index header or per-package stanza.
    pub chost: Option<String>,
    /// Source repository (`REPO` / `repository`).
    pub repo: String,
    /// EAPI string.
    pub eapi: String,
    /// Parsed `KEYWORDS`.
    pub keywords: Vec<Keyword>,
    /// Parsed explicit `IUSE`.
    pub iuse: Vec<IuseEntry>,
    /// Normalized `IUSE_EFFECTIVE` if present in the index.
    pub iuse_effective: Option<BTreeSet<String>>,
    /// Built-in enabled `USE` flags.
    pub use_enabled: BTreeSet<String>,
    /// Raw `RDEPEND`.
    pub rdepend: String,
    /// Raw `IDEPEND`.
    pub idepend: String,
    /// Raw `PDEPEND`.
    pub pdepend: String,
    /// Raw `DEPEND`.
    pub depend: String,
    /// Raw `BDEPEND`.
    pub bdepend: String,
    /// Raw `LICENSE`.
    pub license: String,
    /// Raw `RESTRICT`.
    pub restrict: String,
    /// Raw `PROPERTIES`.
    pub properties: String,
    /// `DEFINED_PHASES`.
    pub defined_phases: Vec<String>,
}

/// Indexed local and cached remote binary packages.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BinpkgIndex {
    /// All binary package entries.
    pub packages: Vec<BinpkgEntry>,
    /// Fast `Cpn -> indices into packages` lookup.
    pub by_cpn: HashMap<Cpn, Vec<usize>>,
    /// Sparse `packages` index -> `USER_PATCHES` SHA-256 digest (empty when no
    /// binpkg carries user patches, keeping common-case memory overhead at 0).
    pub user_patches: BTreeMap<usize, String>,
    /// Merged `Packages` header implicit-IUSE / `USE_EXPAND*` / `ARCH` values
    /// propagated across local and remote indexes for `--usepkgonly`
    /// (`bintree.py:_merge_pkgindex_header`).
    pub propagated_header: BTreeMap<String, String>,
    /// Non-fatal warnings encountered while reading `Packages` files.
    pub warnings: Vec<String>,
}

impl BinpkgIndex {
    /// Builds an index from an explicit vector of binpkg entries.
    pub fn from_packages(packages: Vec<BinpkgEntry>) -> Self {
        let mut by_cpn: HashMap<Cpn, Vec<usize>> = HashMap::with_capacity(packages.len());
        for (idx, pkg) in packages.iter().enumerate() {
            by_cpn.entry(pkg.cpn.clone()).or_default().push(idx);
        }
        Self {
            packages,
            by_cpn,
            user_patches: BTreeMap::new(),
            propagated_header: BTreeMap::new(),
            warnings: Vec::new(),
        }
    }

    /// Iterates over binpkgs matching `cpn`.
    pub fn get(&self, cpn: &Cpn) -> impl Iterator<Item = &BinpkgEntry> {
        self.by_cpn
            .get(cpn)
            .into_iter()
            .flat_map(|idxs| idxs.iter().map(|&i| &self.packages[i]))
    }

    /// Returns the recorded `USER_PATCHES` digest for `packages[idx]` (or `""`
    /// when absent).
    pub fn user_patches(&self, idx: usize) -> &str {
        self.user_patches
            .get(&idx)
            .map(String::as_str)
            .unwrap_or("")
    }

    /// Sets or clears the `USER_PATCHES` digest for `packages[idx]`.
    pub fn set_user_patches(&mut self, idx: usize, digest: String) {
        let trimmed = digest.trim();
        if trimmed.is_empty() {
            self.user_patches.remove(&idx);
        } else {
            self.user_patches.insert(idx, trimmed.to_owned());
        }
    }

    /// Number of loaded binary packages.
    pub fn len(&self) -> usize {
        self.packages.len()
    }

    /// Whether no binary packages were loaded.
    pub fn is_empty(&self) -> bool {
        self.packages.is_empty()
    }
}

fn is_gpkg_path(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.ends_with(".gpkg.tar"))
}

fn verify_and_parse_packages_bytes(
    bytes: &[u8],
    source_path: &Path,
    verifier: &mut dyn VerifierProvider,
    require_signature: bool,
    ignore_signature: bool,
) -> Result<PackagesIndex, StoreError> {
    if bytes.len() as u64 > MAX_PACKAGES_BYTES {
        return Err(StoreError::Parse {
            what: "Packages".to_owned(),
            line: None,
            reason: format!(
                "{} exceeds {MAX_PACKAGES_BYTES}-byte size limit",
                source_path.display()
            ),
        });
    }
    let clearsigned = is_clearsigned_packages(bytes);
    if !ignore_signature && (clearsigned || require_signature) {
        if !clearsigned {
            return Err(StoreError::Unsigned(source_path.to_path_buf()));
        }
        let Some(v) = verifier.get_verifier() else {
            return Err(StoreError::Signature(format!(
                "{}: cannot verify clearsigned Packages index without a trusted keyring",
                source_path.display()
            )));
        };
        let verified = v.verify_cleartext(bytes)?;
        let verified_str = std::str::from_utf8(&verified).map_err(|_| StoreError::Parse {
            what: "Packages".to_owned(),
            line: None,
            reason: "verified Packages body is not valid UTF-8".to_owned(),
        })?;
        return Ok(parse_packages_body(verified_str));
    }
    let text = String::from_utf8_lossy(bytes);
    parse_packages(&text)
}

fn load_packages_file_verified_with(
    path: &Path,
    verifier: &mut dyn VerifierProvider,
    require_signature: bool,
    ignore_signature: bool,
) -> Result<PackagesIndex, StoreError> {
    let bytes = read_file_capped(path, MAX_PACKAGES_BYTES, "Packages")?;
    verify_and_parse_packages_bytes(&bytes, path, verifier, require_signature, ignore_signature)
}

/// Loads and parses a `Packages` index from `path` with bounded memory usage
/// ([`MAX_PACKAGES_BYTES`]) and fail-closed OpenPGP cleartext verification.
///
/// When `ignore_signature` is `false` and either the file is PGP-clearsigned or
/// `require_signature` is `true`, the file MUST carry a valid cleartext
/// signature verified by `verifier` (failing closed with [`StoreError::Unsigned`]
/// or [`StoreError::Signature`] if unsigned, unverified, or lacking a verifier).
pub fn load_packages_file_verified(
    path: &Path,
    verifier: Option<&dyn SignatureVerifier>,
    require_signature: bool,
    ignore_signature: bool,
) -> Result<PackagesIndex, StoreError> {
    let mut fixed = FixedVerifier(verifier);
    load_packages_file_verified_with(path, &mut fixed, require_signature, ignore_signature)
}

/// Loads binary package entries from local `$PKGDIR/Packages` and each
/// configured binrepo's cached `Packages` index (no network I/O).
///
/// Lazily loads the trusted keyring from `config.gpg_dir` only when a `Packages`
/// file actually requires OpenPGP cleartext verification, avoiding ~100 ms of
/// eager keyring self-signature verification on hosts with no signed binhosts.
///
/// For remote binhosts (both `binrepos.conf` and `PORTAGE_BINHOST`), checks
/// Portage's exact cache path `<root>/var/cache/edb/binhost/<host>/<path>/Packages`
/// first (`bintree.py:1478-1485`), falling back to `<location>/Packages` if
/// absent.
pub fn load_binpkgs(config: &PortageConfig) -> Result<BinpkgIndex, StoreError> {
    let mut lazy = LazyPgpVerifier::new(config.gpg_dir.as_deref());
    load_binpkgs_inner(config, &mut lazy, None, true)
}

/// Like [`load_binpkgs`], using an explicit optional [`SignatureVerifier`].
pub fn load_binpkgs_with_verifier(
    config: &PortageConfig,
    verifier: Option<&dyn SignatureVerifier>,
) -> Result<BinpkgIndex, StoreError> {
    let mut fixed = FixedVerifier(verifier);
    load_binpkgs_inner(config, &mut fixed, None, true)
}

/// Loads binary package entries using optional in-memory refreshed remote
/// `Packages` index bytes (keyed by binrepo name, used when the on-disk
/// `<eroot>/var/cache/edb/binhost` directory is read-only). When
/// `apply_binrepo_filters` is `false`, per-binrepo `getbinpkg-exclude` /
/// `getbinpkg-include` filtering is deferred to the caller (e.g. `mortis-solver`
/// so CLI `--getbinpkg-include` / `--getbinpkg-exclude` overrides work per
/// Portage `bintree.py:1398-1433`).
pub fn load_binpkgs_with_overrides(
    config: &PortageConfig,
    in_memory_indexes: &BTreeMap<String, Vec<u8>>,
    apply_binrepo_filters: bool,
) -> Result<BinpkgIndex, StoreError> {
    let mut lazy = LazyPgpVerifier::new(config.gpg_dir.as_deref());
    let overrides = (!in_memory_indexes.is_empty()).then_some(in_memory_indexes);
    load_binpkgs_inner(config, &mut lazy, overrides, apply_binrepo_filters)
}

trait VerifierProvider {
    fn get_verifier(&mut self) -> Option<&dyn SignatureVerifier>;
}

struct FixedVerifier<'a>(Option<&'a dyn SignatureVerifier>);

impl VerifierProvider for FixedVerifier<'_> {
    fn get_verifier(&mut self) -> Option<&dyn SignatureVerifier> {
        self.0
    }
}

struct LazyPgpVerifier<'a> {
    gpg_dir: Option<&'a Path>,
    loaded: Option<Option<PgpVerifier>>,
}

impl<'a> LazyPgpVerifier<'a> {
    fn new(gpg_dir: Option<&'a Path>) -> Self {
        Self {
            gpg_dir,
            loaded: None,
        }
    }
}

impl VerifierProvider for LazyPgpVerifier<'_> {
    fn get_verifier(&mut self) -> Option<&dyn SignatureVerifier> {
        let slot = self.loaded.get_or_insert_with(|| {
            self.gpg_dir
                .and_then(|dir| load_keyblocks(dir).ok())
                .and_then(|keys| PgpVerifier::from_keyblocks(keys).ok())
        });
        slot.as_ref().map(|v| v as &dyn SignatureVerifier)
    }
}

type InstanceKey = (Cpv, Option<u64>, Option<u64>, u64, Option<i64>);

fn is_pkgdir_index_trusted(config: &PortageConfig) -> bool {
    if config.features.contains("pkgdir-index-trusted") {
        return true;
    }
    if !config.make_globals.is_empty() {
        return false;
    }
    let has_neg = |s: &str| s.split_whitespace().any(|t| t == "-pkgdir-index-trusted");
    let negated = config.features.contains("-pkgdir-index-trusted")
        || config.vars.get("FEATURES").is_some_and(|s| has_neg(s))
        || config.make_conf.get("FEATURES").is_some_and(|s| has_neg(s))
        || config
            .env_overrides
            .get("FEATURES")
            .is_some_and(|s| has_neg(s));
    !negated
}

fn load_binpkgs_inner(
    config: &PortageConfig,
    verifier: &mut dyn VerifierProvider,
    in_memory_indexes: Option<&BTreeMap<String, Vec<u8>>>,
    apply_binrepo_filters: bool,
) -> Result<BinpkgIndex, StoreError> {
    let mut entries = Vec::new();
    let mut user_patches = BTreeMap::new();
    let mut propagated_header = BTreeMap::new();
    let mut warnings = Vec::new();

    let global_req_sig = config.features.contains("binpkg-request-signature");
    let global_ign_sig = !global_req_sig && config.features.contains("binpkg-ignore-signature");

    load_local_pkgdir(
        config,
        global_req_sig,
        global_ign_sig,
        verifier,
        &mut entries,
        &mut user_patches,
        &mut propagated_header,
        &mut warnings,
    )?;

    let eroot = config.eroot();
    // Order remote binrepos descending by `(priority, name)` matching Portage
    // `bintree.py:1393` + `binrepo/config.py:175`.
    let mut ordered_binrepos: Vec<&BinrepoConfig> = config.binrepos.iter().collect();
    ordered_binrepos.sort_by(|a, b| {
        b.priority
            .cmp(&a.priority)
            .then_with(|| b.name.cmp(&a.name))
    });
    let mut seen_remote: Option<HashSet<InstanceKey>> =
        (ordered_binrepos.len() > 1).then(HashSet::new);

    for binrepo in ordered_binrepos {
        let edb_cache = edb_binhost_packages_path(&eroot, &binrepo.sync_uri);
        let mem_bytes = in_memory_indexes.and_then(|m| m.get(&binrepo.name));
        let index_path = if mem_bytes.is_some() || edb_cache.is_file() {
            Some(edb_cache)
        } else {
            binrepo
                .location
                .as_ref()
                .map(|loc| loc.join("Packages"))
                .filter(|p| p.is_file())
                .or_else(|| {
                    parse_local_binhost_path(&binrepo.sync_uri)
                        .map(|d| d.join("Packages"))
                        .filter(|p| p.is_file())
                })
        };
        let Some(path) = index_path else {
            continue;
        };
        // Per Portage `bintree.py:1396`, `verify-signature = true` and
        // `FEATURES="binpkg-request-signature"` gate `gpkg_only` + `.gpkg.tar`
        // OpenPGP verification, NEVER requiring clearsigned `Packages` indexes
        // (H1). `binpkg-ignore-signature` does not disable `gpkg_only`.
        let ign_sig =
            !global_req_sig && (global_ign_sig || binrepo.verify_signature == Some(false));
        let gpkg_only = global_req_sig || binrepo.verify_signature == Some(true);
        let binrepo_filter = (!binrepo.getbinpkg_exclude.is_empty()
            || !binrepo.getbinpkg_include.is_empty())
        .then(|| BinrepoEntryFilter::from_binrepo(binrepo));
        load_packages_file(
            &path,
            mem_bytes.map(Vec::as_slice),
            PackagesLoadSpec {
                binhost: Some(&binrepo.name),
                default_uri: Some(&binrepo.sync_uri),
                is_remote: true,
                verify_signature: binrepo.verify_signature,
                require_index_sig: false,
                ignore_index_sig: ign_sig,
                gpkg_only,
                binrepo_filter: apply_binrepo_filters
                    .then_some(binrepo_filter.as_ref())
                    .flatten(),
                claim_filter: (!apply_binrepo_filters)
                    .then_some(binrepo_filter.as_ref())
                    .flatten(),
            },
            verifier,
            seen_remote.as_mut(),
            &mut entries,
            &mut user_patches,
            &mut propagated_header,
            &mut warnings,
        )?;
    }

    let mut idx = BinpkgIndex::from_packages(entries);
    idx.user_patches = user_patches;
    idx.propagated_header = propagated_header;
    idx.warnings = warnings;
    Ok(idx)
}

#[allow(clippy::too_many_arguments)]
fn load_local_pkgdir(
    config: &PortageConfig,
    gpkg_only: bool,
    ignore_sig: bool,
    verifier: &mut dyn VerifierProvider,
    out: &mut Vec<BinpkgEntry>,
    user_patches: &mut BTreeMap<usize, String>,
    propagated_header: &mut BTreeMap<String, String>,
    warnings: &mut Vec<String>,
) -> Result<(), StoreError> {
    let packages_path = config.pkgdir.join("Packages");
    let trusted = is_pkgdir_index_trusted(config);
    let mut parsed_index: Option<PackagesIndex> = None;
    let mut need_scan = !trusted;

    match load_packages_file_verified_with(&packages_path, verifier, false, ignore_sig) {
        Ok(parsed) => {
            if is_packages_version_supported(&parsed.header) {
                merge_packages_header_iuse_vars(&parsed.header, propagated_header);
                parsed_index = Some(parsed);
            } else {
                let ver = parsed
                    .header
                    .get("VERSION")
                    .map(String::as_str)
                    .unwrap_or("");
                warnings.push(format!(
                    "ignoring {}: unsupported Packages VERSION {ver:?}; scanning local PKGDIR",
                    packages_path.display()
                ));
                need_scan = true;
            }
        }
        Err(StoreError::Io { source, .. }) if source.kind() == ErrorKind::NotFound => {
            need_scan = true;
        }
        Err(StoreError::Io { path, source }) => {
            return Err(StoreError::Io { path, source });
        }
        Err(e) => {
            warnings.push(format!("ignoring {}: {e}", packages_path.display()));
            need_scan = true;
        }
    }

    let stanzas = if need_scan {
        let existing = parsed_index.map(|p| p.packages).unwrap_or_default();
        scan::scan_local_pkgdir(
            &config.pkgdir,
            existing,
            gpkg_only,
            ignore_sig,
            verifier,
            warnings,
        )
    } else {
        parsed_index.map(|p| p.packages).unwrap_or_default()
    };

    let spec = PackagesLoadSpec {
        binhost: None,
        default_uri: None,
        is_remote: false,
        verify_signature: None,
        require_index_sig: false,
        ignore_index_sig: ignore_sig,
        gpkg_only,
        binrepo_filter: None,
        claim_filter: None,
    };
    ingest_stanzas(
        stanzas,
        &spec,
        None,
        false,
        None,
        out,
        user_patches,
        warnings,
    );
    Ok(())
}

struct PackagesLoadSpec<'a> {
    binhost: Option<&'a str>,
    default_uri: Option<&'a str>,
    is_remote: bool,
    verify_signature: Option<bool>,
    require_index_sig: bool,
    ignore_index_sig: bool,
    gpkg_only: bool,
    binrepo_filter: Option<&'a BinrepoEntryFilter>,
    /// When `apply_binrepo_filters` is `false`, still consult the binrepo's
    /// own exclude/include list before claiming a 5-tuple in `seen_remote` so
    /// an excluded high-priority binrepo never shadows a lower-priority one.
    claim_filter: Option<&'a BinrepoEntryFilter>,
}

#[allow(clippy::too_many_arguments)]
fn load_packages_file(
    path: &Path,
    override_bytes: Option<&[u8]>,
    spec: PackagesLoadSpec<'_>,
    verifier: &mut dyn VerifierProvider,
    seen_remote: Option<&mut HashSet<InstanceKey>>,
    out: &mut Vec<BinpkgEntry>,
    user_patches: &mut BTreeMap<usize, String>,
    propagated_header: &mut BTreeMap<String, String>,
    warnings: &mut Vec<String>,
) -> Result<(), StoreError> {
    let load_res = match override_bytes {
        Some(bytes) => verify_and_parse_packages_bytes(
            bytes,
            path,
            verifier,
            spec.require_index_sig,
            spec.ignore_index_sig,
        ),
        None => load_packages_file_verified_with(
            path,
            verifier,
            spec.require_index_sig,
            spec.ignore_index_sig,
        ),
    };
    let parsed = match load_res {
        Ok(p) => p,
        Err(StoreError::Io { source, .. }) if source.kind() == ErrorKind::NotFound => {
            return Ok(());
        }
        Err(StoreError::Io { path, source }) => {
            return Err(StoreError::Io { path, source });
        }
        Err(e) => {
            warnings.push(format!("ignoring {}: {e}", path.display()));
            return Ok(());
        }
    };
    if !is_packages_version_supported(&parsed.header) {
        let ver = parsed
            .header
            .get("VERSION")
            .map(String::as_str)
            .unwrap_or("");
        warnings.push(format!(
            "ignoring {}: unsupported Packages VERSION {ver:?}",
            path.display()
        ));
        return Ok(());
    }
    let (base_uri, cross_origin_uri) = if spec.is_remote {
        if let Some(raw_uri) = parsed
            .header
            .get("URI")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            match validate_remote_packages_uri(raw_uri, spec.default_uri) {
                Ok((valid_uri, cross_origin)) => (Some(valid_uri), cross_origin),
                Err(e) => {
                    warnings.push(format!("ignoring {}: {e}", path.display()));
                    return Ok(());
                }
            }
        } else {
            (
                spec.default_uri.map(|u| u.trim_end_matches('/').to_owned()),
                false,
            )
        }
    } else {
        (None, false)
    };
    merge_packages_header_iuse_vars(&parsed.header, propagated_header);
    ingest_stanzas(
        parsed.packages,
        &spec,
        base_uri,
        cross_origin_uri,
        seen_remote,
        out,
        user_patches,
        warnings,
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn ingest_stanzas(
    stanzas: Vec<BTreeMap<String, String>>,
    spec: &PackagesLoadSpec<'_>,
    base_uri: Option<String>,
    cross_origin_uri: bool,
    mut seen_remote: Option<&mut HashSet<InstanceKey>>,
    out: &mut Vec<BinpkgEntry>,
    user_patches: &mut BTreeMap<usize, String>,
    warnings: &mut Vec<String>,
) {
    for raw in stanzas {
        let Some(cpv_str) = raw.get("CPV") else {
            continue;
        };
        let Ok(cpv) = cpv_str.parse::<Cpv>() else {
            warnings.push(format!("skipping invalid binpkg CPV {cpv_str:?}"));
            continue;
        };
        let get = |k: &str| raw.get(k).map(String::as_str).unwrap_or("");
        let slot: Slot = match get("SLOT").trim() {
            "" => "0".parse().expect("slot 0 is valid"),
            s => match s.parse() {
                Ok(slot) => slot,
                Err(_) => continue,
            },
        };
        // Per Portage `bintree.py:1022-1037,1838-1863` (M19): legacy PATH-less
        // stanzas ALWAYS default to `<cpv>.tbz2` (never `BINPKG_FORMAT=gpkg`),
        // so they are properly rejected under `gpkg_only`.
        let rel_path = match get("PATH").trim() {
            "" => match validate_binpkg_rel_path(&format!("{cpv_str}.tbz2")) {
                Ok(p) => p,
                Err(e) => {
                    warnings.push(format!("skipping binpkg {cpv_str}: {e}"));
                    continue;
                }
            },
            p => match validate_binpkg_rel_path(p) {
                Ok(valid) => valid,
                Err(e) => {
                    warnings.push(format!("skipping binpkg {cpv_str}: {e}"));
                    continue;
                }
            },
        };
        if spec.gpkg_only && !is_gpkg_path(&rel_path) {
            warnings.push(format!(
                "skipping non-GPKG binpkg {cpv_str} ({}) because signature verification is required",
                rel_path.display()
            ));
            continue;
        }
        let repo_name = raw
            .get("REPO")
            .filter(|s| !s.is_empty())
            .or_else(|| raw.get("repository").filter(|s| !s.is_empty()))
            .cloned()
            .unwrap_or_default();
        if let Some(filter) = spec.binrepo_filter
            && !filter.allows(
                &cpv,
                &slot,
                (!repo_name.is_empty()).then_some(repo_name.as_str()),
            )
        {
            continue;
        }
        let build_id = get("BUILD_ID").trim().parse().ok();
        let build_time = get("BUILD_TIME").trim().parse().unwrap_or(0);
        let mtime = get("MTIME").trim().parse().ok();
        let size = get("SIZE").trim().parse().ok();

        // Multi-binhost identical 5-tuple deduplication in descending priority
        // order (M20, matching `bintree.py:1393,1835` + `virtual.py:55`).
        if let Some(seen) = seen_remote.as_deref_mut() {
            let key: InstanceKey = (cpv.clone(), build_id, size, build_time, mtime);
            if seen.contains(&key) {
                continue;
            }
            let claims = spec.claim_filter.is_none_or(|f| {
                f.allows(
                    &cpv,
                    &slot,
                    (!repo_name.is_empty()).then_some(repo_name.as_str()),
                )
            });
            if claims {
                seen.insert(key);
            }
        }

        let digests: Digests = raw
            .iter()
            .filter(|(k, v)| !v.is_empty() && HashAlgo::from_portage_name(k).is_some())
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let iuse_effective = raw
            .get("IUSE_EFFECTIVE")
            .filter(|s| !s.is_empty())
            .map(|s| s.split_whitespace().map(str::to_owned).collect());
        let ctx = format!("Packages ({cpv_str})");
        let keywords = parse_keywords_lenient(get("KEYWORDS"), &ctx, warnings);
        let iuse = parse_iuse_lenient(get("IUSE"), &ctx, warnings);
        let user_patch_val = get("USER_PATCHES").trim();
        let entry_idx = out.len();
        if !user_patch_val.is_empty() {
            user_patches.insert(entry_idx, user_patch_val.to_owned());
        }
        out.push(BinpkgEntry {
            cpn: cpv.cpn(),
            cpv,
            slot,
            build_id,
            build_time,
            mtime,
            size,
            digests,
            path: rel_path,
            base_uri: base_uri.clone(),
            cross_origin_uri,
            binhost: spec.binhost.map(str::to_owned),
            is_remote: spec.is_remote,
            verify_signature: spec.verify_signature,
            chost: {
                let c = get("CHOST").trim();
                (!c.is_empty()).then(|| c.to_owned())
            },
            repo: repo_name,
            eapi: match get("EAPI").trim() {
                "" => "0".to_owned(),
                s => s.to_owned(),
            },
            keywords,
            iuse,
            iuse_effective,
            use_enabled: get("USE").split_whitespace().map(str::to_owned).collect(),
            rdepend: get("RDEPEND").to_owned(),
            idepend: get("IDEPEND").to_owned(),
            pdepend: get("PDEPEND").to_owned(),
            depend: get("DEPEND").to_owned(),
            bdepend: get("BDEPEND").to_owned(),
            license: get("LICENSE").to_owned(),
            restrict: get("RESTRICT").to_owned(),
            properties: get("PROPERTIES").to_owned(),
            defined_phases: get("DEFINED_PHASES")
                .split_whitespace()
                .filter(|&p| p != "-")
                .map(str::to_owned)
                .collect(),
        });
    }
}

#[cfg(test)]
#[path = "packages_tests.rs"]
mod tests;
