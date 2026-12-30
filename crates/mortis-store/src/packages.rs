//! Binhost `Packages` index parser (Portage `getbinpkg.py` `PackageIndex` and
//! `bintree.py` header inheritance), plus Portage's `BinpkgVerifier` digest
//! presence rule.

#[path = "packages_uri.rs"]
mod uri;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

use mortis_plan::Digests;
use mortis_pms::{Cpn, Cpv, IuseEntry, Keyword, Slot};

use crate::config::PortageConfig;
use crate::digest::HashAlgo;
use crate::keyring::load_keyblocks;
use crate::signature::{PgpVerifier, SignatureVerifier};
use crate::{StoreError, parse_iuse_lenient, parse_keywords_lenient, read_file_capped};

use uri::BinrepoEntryFilter;
pub(crate) use uri::is_valid_binrepo_filter_atom;
pub use uri::{
    edb_binhost_packages_path, parse_binrepo_filter_pattern, uris_same_origin,
    validate_remote_packages_uri,
};

/// Maximum size of a `Packages` index file read from disk (64 MiB).
pub const MAX_PACKAGES_BYTES: u64 = 64 * 1024 * 1024;

const CLEARSIGN_BEGIN: &str = "-----BEGIN PGP SIGNED MESSAGE-----";
const SIG_BEGIN: &str = "-----BEGIN PGP SIGNATURE-----";
const SIG_END: &str = "-----END PGP SIGNATURE-----";

/// Header keys inherited by package stanzas when omitted (`bintree.py`
/// `_pkgindex_inherited_keys`: `CHOST` and `REPO` / `repository`).
const INHERITED_KEYS: [&str; 3] = ["CHOST", "REPO", "repository"];

/// Parsed `Packages` index; keys kept verbatim (`CPV`, `BUILD_ID`, `PATH`,
/// `SIZE`, `MD5`, `SHA1`, `BLAKE2B`, `SHA512`, `MTIME`, `USE`, ...).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PackagesIndex {
    /// Header block.
    pub header: BTreeMap<String, String>,
    /// Package blocks in file order.
    pub packages: Vec<BTreeMap<String, String>>,
}

/// Verified size and cryptographic digests extracted from a `Packages` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageDigests {
    /// Package size in bytes (`SIZE`).
    pub size: u64,
    /// Supported cryptographic digests (`BLAKE2B`, `SHA512`, `SHA256`, `SHA1`, `MD5`).
    pub digests: Digests,
}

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

    /// Number of loaded binary packages.
    pub fn len(&self) -> usize {
        self.packages.len()
    }

    /// Whether no binary packages were loaded.
    pub fn is_empty(&self) -> bool {
        self.packages.is_empty()
    }
}

/// Validates that a `Packages` `PATH:` value is a strictly relative path
/// consisting solely of normal path segments (rejecting empty paths, leading or
/// trailing `/`, empty segments `//`, `.`, `..`, `\`, and NUL bytes).
pub fn validate_binpkg_rel_path(raw: &str) -> Result<PathBuf, StoreError> {
    let bad = |reason: &str| StoreError::Parse {
        what: "Packages PATH".to_owned(),
        line: None,
        reason: format!("invalid binpkg relative path {raw:?}: {reason}"),
    };
    if raw.is_empty() {
        return Err(bad("path is empty"));
    }
    if raw.contains('\0') {
        return Err(bad("path contains NUL byte"));
    }
    if raw.contains('\\') {
        return Err(bad("path contains backslash"));
    }
    if raw.starts_with('/') || raw.ends_with('/') {
        return Err(bad("path must be relative without leading/trailing slash"));
    }
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(bad("path contains disallowed segment"));
        }
    }
    let path = PathBuf::from(raw);
    let mut has_any = false;
    for comp in path.components() {
        match comp {
            Component::Normal(_) => has_any = true,
            _ => return Err(bad("path contains non-normal component")),
        }
    }
    if !has_any {
        return Err(bad("path has no normal components"));
    }
    Ok(path)
}

fn is_gpkg_path(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.ends_with(".gpkg.tar"))
}

/// Returns `true` when `bytes` begins with an OpenPGP cleartext signature armor header.
pub fn is_clearsigned_packages(bytes: &[u8]) -> bool {
    let first_line = match bytes.iter().position(|&b| b == b'\n') {
        Some(idx) => &bytes[..idx],
        None => bytes,
    };
    let trimmed = first_line.strip_suffix(b"\r").unwrap_or(first_line);
    trimmed == CLEARSIGN_BEGIN.as_bytes()
}

/// Parses ONLY the header stanza of a plain or PGP-clearsigned `Packages` index
/// (without verifying the signature) for fast cache-freshness inspection (`TTL`,
/// `TIMESTAMP`, `DOWNLOAD_TIMESTAMP`).
pub fn parse_packages_header(bytes: &[u8]) -> Result<BTreeMap<String, String>, StoreError> {
    let text = String::from_utf8_lossy(bytes);
    if is_clearsigned_packages(bytes) {
        let body = unwrap_clearsigned(&text)?;
        let mut lines = body.lines();
        return Ok(read_stanza(&mut lines));
    }
    let mut lines = text.lines();
    Ok(read_stanza(&mut lines))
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

fn load_binpkgs_inner(
    config: &PortageConfig,
    verifier: &mut dyn VerifierProvider,
    in_memory_indexes: Option<&BTreeMap<String, Vec<u8>>>,
    apply_binrepo_filters: bool,
) -> Result<BinpkgIndex, StoreError> {
    let mut entries = Vec::new();
    let mut warnings = Vec::new();

    let global_req_sig = config.features.contains("binpkg-request-signature");
    let global_ign_sig = !global_req_sig && config.features.contains("binpkg-ignore-signature");
    let default_binpkg_format = config.var("BINPKG_FORMAT");

    load_packages_file(
        &config.pkgdir.join("Packages"),
        None,
        PackagesLoadSpec {
            binhost: None,
            default_uri: None,
            is_remote: false,
            verify_signature: None,
            require_index_sig: false,
            ignore_index_sig: global_ign_sig,
            gpkg_only: global_req_sig,
            default_binpkg_format,
            binrepo_filter: None,
        },
        verifier,
        &mut entries,
        &mut warnings,
    )?;

    let eroot = config.eroot();
    for binrepo in &config.binrepos {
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
        };
        let Some(path) = index_path else {
            continue;
        };
        let ign_sig =
            !global_req_sig && (global_ign_sig || binrepo.verify_signature == Some(false));
        let req_sig = global_req_sig || (!ign_sig && binrepo.verify_signature == Some(true));
        let filter = apply_binrepo_filters.then(|| BinrepoEntryFilter::from_binrepo(binrepo));
        load_packages_file(
            &path,
            mem_bytes.map(Vec::as_slice),
            PackagesLoadSpec {
                binhost: Some(&binrepo.name),
                default_uri: Some(&binrepo.sync_uri),
                is_remote: true,
                verify_signature: binrepo.verify_signature,
                require_index_sig: req_sig,
                ignore_index_sig: ign_sig,
                gpkg_only: req_sig,
                default_binpkg_format,
                binrepo_filter: filter.as_ref(),
            },
            verifier,
            &mut entries,
            &mut warnings,
        )?;
    }

    let mut idx = BinpkgIndex::from_packages(entries);
    idx.warnings = warnings;
    Ok(idx)
}

struct PackagesLoadSpec<'a> {
    binhost: Option<&'a str>,
    default_uri: Option<&'a str>,
    is_remote: bool,
    verify_signature: Option<bool>,
    require_index_sig: bool,
    ignore_index_sig: bool,
    gpkg_only: bool,
    default_binpkg_format: Option<&'a str>,
    binrepo_filter: Option<&'a BinrepoEntryFilter>,
}

fn load_packages_file(
    path: &Path,
    override_bytes: Option<&[u8]>,
    spec: PackagesLoadSpec<'_>,
    verifier: &mut dyn VerifierProvider,
    out: &mut Vec<BinpkgEntry>,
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
    let header_binpkg_format = parsed
        .header
        .get("BINPKG_FORMAT")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());

    for raw in parsed.packages {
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
        let rel_path = match get("PATH").trim() {
            "" => {
                let fmt = raw
                    .get("BINPKG_FORMAT")
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                    .or(header_binpkg_format)
                    .or(spec.default_binpkg_format);
                let default_rel = if fmt.is_some_and(|f| f.trim().eq_ignore_ascii_case("gpkg")) {
                    format!("{cpv_str}.gpkg.tar")
                } else {
                    format!("{cpv_str}.tbz2")
                };
                match validate_binpkg_rel_path(&default_rel) {
                    Ok(p) => p,
                    Err(e) => {
                        warnings.push(format!("skipping binpkg {cpv_str}: {e}"));
                        continue;
                    }
                }
            }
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
            .or_else(|| raw.get("repository"))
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
        out.push(BinpkgEntry {
            cpn: cpv.cpn(),
            cpv,
            slot,
            build_id: get("BUILD_ID").trim().parse().ok(),
            build_time: get("BUILD_TIME").trim().parse().unwrap_or(0),
            mtime: get("MTIME").trim().parse().ok(),
            size: get("SIZE").trim().parse().ok(),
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
    Ok(())
}

/// Parses a `Packages` index (plain text or PGP-clearsigned armor), applying
/// header inheritance defaults (`CHOST`, `REPO`) like Portage.
///
/// When given a PGP-clearsigned index, this strips the armor envelope and
/// undoes RFC 4880 §7.1 dash-escaping without verifying the signature; callers
/// requiring cryptographic verification should use [`load_packages_file_verified`]
/// or pass raw bytes through
/// [`crate::signature::SignatureVerifier::verify_cleartext`].
pub fn parse_packages(text: &str) -> Result<PackagesIndex, StoreError> {
    let body = unwrap_clearsigned(text)?;
    Ok(parse_packages_body(&body))
}

fn parse_packages_body(body: &str) -> PackagesIndex {
    let mut lines = body.lines();
    let header = read_stanza(&mut lines);
    let mut packages = Vec::new();
    loop {
        let mut entry = read_stanza(&mut lines);
        if entry.is_empty() {
            // Skip consecutive blank lines; stop only once the iterator ends.
            let mut next = None;
            for line in lines.by_ref() {
                if !line.is_empty() {
                    next = Some(line);
                    break;
                }
            }
            let Some(first) = next else {
                break;
            };
            parse_kv(first, &mut entry);
            entry.extend(read_stanza(&mut lines));
        }
        if entry.get("CPV").is_none_or(String::is_empty) {
            continue;
        }
        for key in INHERITED_KEYS {
            if let Some(val) = header.get(key).filter(|v| !v.is_empty()) {
                entry.entry(key.to_owned()).or_insert_with(|| val.clone());
            }
        }
        packages.push(entry);
    }
    PackagesIndex { header, packages }
}

/// Extracts `SIZE` and cryptographic digests from a `Packages` stanza,
/// enforcing Portage's `BinpkgVerifier` rule: remote binary packages must
/// declare both a valid `SIZE` and at least one supported cryptographic
/// digest (`BLAKE2B`, `SHA512`, `SHA256`, `SHA1`, or `MD5`).
pub fn package_digests(entry: &BTreeMap<String, String>) -> Result<PackageDigests, StoreError> {
    let cpv = entry.get("CPV").map(String::as_str).unwrap_or("<unknown>");
    let err = |reason: String| StoreError::Parse {
        what: format!("Packages ({cpv})"),
        line: None,
        reason,
    };
    let size_raw = entry
        .get("SIZE")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| err("missing SIZE field".to_owned()))?;
    let size = size_raw
        .parse::<u64>()
        .map_err(|_| err(format!("malformed SIZE {size_raw:?}")))?;
    let digests: Digests = entry
        .iter()
        .filter(|(k, v)| !v.is_empty() && HashAlgo::from_portage_name(k).is_some())
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    if digests.is_empty() {
        return Err(err(
            "missing cryptographic digest (BinpkgVerifier rule)".to_owned()
        ));
    }
    Ok(PackageDigests { size, digests })
}

fn read_stanza<'a>(lines: &mut impl Iterator<Item = &'a str>) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        parse_kv(line, &mut map);
    }
    map
}

fn parse_kv(line: &str, out: &mut BTreeMap<String, String>) {
    let Some((key, rest)) = line.split_once(':') else {
        return;
    };
    if key.is_empty() {
        return;
    }
    // Portage writes `KEY: value` and slices `v[1:]` on read.
    let val = rest.strip_prefix(' ').unwrap_or(rest);
    out.insert(key.to_owned(), val.to_owned());
}

fn unwrap_clearsigned(text: &str) -> Result<String, StoreError> {
    let mut lines = text.lines().enumerate();
    let Some((_, first)) = lines.next() else {
        return Ok(String::new());
    };
    if first != CLEARSIGN_BEGIN {
        return Ok(text.to_owned());
    }
    let err = |line, reason: &str| StoreError::Parse {
        what: "Packages".to_owned(),
        line,
        reason: reason.to_owned(),
    };
    // Skip armor header lines up to the blank separator line.
    let mut saw_blank = false;
    for (_, line) in lines.by_ref() {
        if line.is_empty() {
            saw_blank = true;
            break;
        }
    }
    if !saw_blank {
        return Err(err(None, "unterminated PGP clearsign header"));
    }
    let mut body = String::new();
    let mut saw_sig_begin = false;
    for (_, line) in lines.by_ref() {
        if line == SIG_BEGIN {
            saw_sig_begin = true;
            break;
        }
        let unescaped = line.strip_prefix("- ").unwrap_or(line);
        body.push_str(unescaped);
        body.push('\n');
    }
    if !saw_sig_begin {
        return Err(err(None, "missing PGP signature block"));
    }
    if !lines.any(|(_, line)| line == SIG_END) {
        return Err(err(None, "missing PGP signature end marker"));
    }
    Ok(body)
}

#[cfg(test)]
#[path = "packages_tests.rs"]
mod tests;
