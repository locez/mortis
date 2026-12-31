//! Read-only [`ResolveSnapshot`] IR, fail-closed sanitization, ELF linkage
//! capture, and zstd-compressed JSON bundle I/O for `--dump-snapshot` and
//! offline `mortis replay`.

pub mod elf;
pub mod sanitize;
pub mod wire;

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{BufReader, ErrorKind, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use mortis_pms::Cpv;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::StoreError;
use crate::cache::RepoIndex;
use crate::config::PortageConfig;
use crate::packages::{BinpkgIndex, UserPatchCache};
use crate::sys::safe_fs::random_u64;
use crate::vdb::VdbIndex;

pub use elf::{ElfLinkageSnapshot, PkgElfSnapshot, PreservedLibTarget, collect_elf_linkage};
pub use sanitize::{SnapshotSanitizeOptions, sanitize_snapshot};
pub use wire::SnapshotWireDto;

/// Current wire schema version for [`ResolveSnapshot`] bundles.
pub const SNAPSHOT_SCHEMA_VERSION: u32 = 1;

/// Maximum compressed input byte size permitted when reading a snapshot bundle
/// (128 MiB) to defend against multi-GiB RFC 8878 skippable-frame DoS inputs.
pub const MAX_SNAPSHOT_BUNDLE_COMPRESSED_BYTES: u64 = 128 * 1024 * 1024;

/// Maximum decompressed JSON byte size permitted when reading a snapshot bundle
/// (256 MiB) to defend against zstd decompression bombs.
pub const MAX_SNAPSHOT_BUNDLE_DECOMPRESSED_BYTES: u64 = 256 * 1024 * 1024;

/// Maximum zstd decoding window log (2^27 = 128 MiB) matching `AGENTS.md` §3.
const SNAPSHOT_ZSTD_WINDOW_LOG_MAX: u32 = 27;

/// Default zstd compression level for snapshot bundles (fast, compact).
const SNAPSHOT_ZSTD_LEVEL: i32 = 3;

/// Maximum byte length retained from destination filename when constructing a
/// sibling temporary file name (guarantees well under Linux `NAME_MAX = 255`).
const MAX_TMP_STEM_BYTES: usize = 128;

/// Immutable, self-contained Phase-0 -> Phase-1 intermediate representation
/// passed into pure resolution and depclean entrypoints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolveSnapshot {
    /// Wire schema version (always [`SNAPSHOT_SCHEMA_VERSION`] for new snapshots).
    pub schema_version: u32,
    /// Resolved Portage configuration, cascading profiles, rules, sets, and updates.
    pub config: PortageConfig,
    /// Loaded repository metadata and pending uncached overlay ebuilds.
    pub repos: RepoIndex,
    /// Installed packages under target `EROOT/var/db/pkg`.
    pub vdb: VdbIndex,
    /// Optional host `BROOT/var/db/pkg` VDB loaded for cross-root (`ROOT != /`) solves.
    pub broot_vdb: Option<VdbIndex>,
    /// Local `$PKGDIR` and cached remote binhost entries.
    pub binpkgs: BinpkgIndex,
    /// Pre-hashed `<config_root>/etc/portage/patches` digests keyed by
    /// `(cpv, main_slot)` (empty when `etc/portage/patches` is absent/empty).
    pub user_patch_digests: BTreeMap<(Cpv, String), String>,
    /// Pre-expanded dynamic/owner/plugin `@set` definitions (`set_name -> atoms`).
    pub expanded_sets: BTreeMap<String, Vec<String>>,
    /// Optional pre-scanned ELF shared-library linkage snapshot enabling pure
    /// Phase-1 `depclean-lib-check` and `@preserved-rebuild` evaluation.
    pub elf_linkage: Option<ElfLinkageSnapshot>,
    /// Optional stacked category allowlist loaded in Phase 0 via
    /// [`crate::cache::load_configured_categories`] so pure Phase-1
    /// `CategorySet` evaluation never touches disk.
    pub configured_categories: Option<BTreeSet<String>>,
}

impl ResolveSnapshot {
    /// Creates a new [`ResolveSnapshot`] stamped with [`SNAPSHOT_SCHEMA_VERSION`].
    pub fn new(
        config: PortageConfig,
        repos: RepoIndex,
        vdb: VdbIndex,
        broot_vdb: Option<VdbIndex>,
        binpkgs: BinpkgIndex,
    ) -> Self {
        let configured_categories = repos.configured_categories().cloned();
        Self {
            schema_version: SNAPSHOT_SCHEMA_VERSION,
            config,
            repos,
            vdb,
            broot_vdb,
            binpkgs,
            user_patch_digests: BTreeMap::new(),
            expanded_sets: BTreeMap::new(),
            elf_linkage: None,
            configured_categories,
        }
    }
}

/// Collects Portage `USER_PATCHES` SHA-256 digests for all binary packages in
/// `binpkgs`, preserving [`UserPatchCache`]'s single-`read_dir` zero-traversal
/// fast path when `<config_root>/etc/portage/patches` is absent or has no
/// category subdirectories.
pub fn collect_user_patch_digests(
    config: &PortageConfig,
    binpkgs: &BinpkgIndex,
) -> BTreeMap<(Cpv, String), String> {
    let mut cache = UserPatchCache::from_config(config);
    if cache.is_empty() {
        return BTreeMap::new();
    }
    let mut out = BTreeMap::new();
    for pkg in &binpkgs.packages {
        let main_slot = pkg.slot.slot.as_str();
        let digest = cache.digest(&pkg.cpv, main_slot);
        if !digest.is_empty() {
            out.insert((pkg.cpv.clone(), main_slot.to_owned()), digest.to_owned());
        }
    }
    out
}

#[derive(Debug, Serialize, serde::Deserialize)]
struct SnapshotBundleEnvelope<I> {
    schema_version: u32,
    snapshot: SnapshotWireDto,
    intent: I,
}

/// Fail-closed sanitizes `snap`, serializes `(SnapshotWireDto, intent)` as JSON
/// compressed with zstd, and atomically writes the resulting bundle to `path`.
pub fn write_snapshot_bundle<I: Serialize>(
    path: &Path,
    snap: &ResolveSnapshot,
    intent: &I,
    opts: &SnapshotSanitizeOptions,
) -> Result<(), StoreError> {
    let sanitized = sanitize_snapshot(snap, opts);
    let wire = SnapshotWireDto::from_snapshot(&sanitized);
    let envelope = SnapshotBundleEnvelope {
        schema_version: sanitized.schema_version,
        snapshot: wire,
        intent,
    };

    let json = serde_json::to_vec(&envelope).map_err(|e| StoreError::Parse {
        what: "snapshot bundle".to_owned(),
        line: None,
        reason: format!("failed to serialize snapshot bundle: {e}"),
    })?;
    let compressed =
        zstd::stream::encode_all(json.as_slice(), SNAPSHOT_ZSTD_LEVEL).map_err(|source| {
            StoreError::Io {
                path: path.to_path_buf(),
                source,
            }
        })?;

    atomic_write_private(path, &compressed)
}

/// Reads and decompresses the raw UTF-8 JSON bytes of a zstd-compressed
/// snapshot bundle at `path`, enforcing
/// [`MAX_SNAPSHOT_BUNDLE_COMPRESSED_BYTES`],
/// [`MAX_SNAPSHOT_BUNDLE_DECOMPRESSED_BYTES`], bounded zstd window memory, and
/// regular-file validation.
pub fn read_snapshot_bundle_json(path: &Path) -> Result<Vec<u8>, StoreError> {
    decompress_snapshot_bundle(
        path,
        MAX_SNAPSHOT_BUNDLE_COMPRESSED_BYTES,
        MAX_SNAPSHOT_BUNDLE_DECOMPRESSED_BYTES,
    )
}

/// Reads a zstd-compressed JSON snapshot bundle from `path` with strict
/// compressed/decompressed size caps and bounded zstd window memory, validates
/// its schema version, and reconstructs `(ResolveSnapshot, I)`.
pub fn read_snapshot_bundle<I: DeserializeOwned>(
    path: &Path,
) -> Result<(ResolveSnapshot, I), StoreError> {
    read_snapshot_bundle_with_limits(
        path,
        MAX_SNAPSHOT_BUNDLE_COMPRESSED_BYTES,
        MAX_SNAPSHOT_BUNDLE_DECOMPRESSED_BYTES,
    )
}

fn decompress_snapshot_bundle(
    path: &Path,
    max_compressed_bytes: u64,
    max_decompressed_bytes: u64,
) -> Result<Vec<u8>, StoreError> {
    let io_err = |source| StoreError::Io {
        path: path.to_path_buf(),
        source,
    };
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .map_err(io_err)?;
    let meta = file.metadata().map_err(io_err)?;
    if !meta.is_file() {
        return Err(StoreError::Parse {
            what: "snapshot bundle".to_owned(),
            line: None,
            reason: format!("{} is not a regular file", path.display()),
        });
    }
    if meta.len() > max_compressed_bytes {
        return Err(StoreError::Parse {
            what: "snapshot bundle".to_owned(),
            line: None,
            reason: format!(
                "{} exceeds {max_compressed_bytes}-byte compressed limit",
                path.display()
            ),
        });
    }

    let mut decoder = zstd::stream::read::Decoder::with_buffer(BufReader::new(
        file.take(max_compressed_bytes.saturating_add(1)),
    ))
    .map_err(io_err)?;
    decoder
        .window_log_max(SNAPSHOT_ZSTD_WINDOW_LOG_MAX)
        .map_err(io_err)?;

    let mut json = Vec::new();
    decoder
        .take(max_decompressed_bytes.saturating_add(1))
        .read_to_end(&mut json)
        .map_err(io_err)?;
    if json.len() as u64 > max_decompressed_bytes {
        return Err(StoreError::Parse {
            what: "snapshot bundle".to_owned(),
            line: None,
            reason: format!(
                "{} exceeds {max_decompressed_bytes}-byte decompressed limit",
                path.display()
            ),
        });
    }
    Ok(json)
}

#[cfg(test)]
pub(crate) fn read_snapshot_bundle_with_limit<I: DeserializeOwned>(
    path: &Path,
    max_decompressed_bytes: u64,
) -> Result<(ResolveSnapshot, I), StoreError> {
    read_snapshot_bundle_with_limits(
        path,
        MAX_SNAPSHOT_BUNDLE_COMPRESSED_BYTES,
        max_decompressed_bytes,
    )
}

pub(crate) fn read_snapshot_bundle_with_limits<I: DeserializeOwned>(
    path: &Path,
    max_compressed_bytes: u64,
    max_decompressed_bytes: u64,
) -> Result<(ResolveSnapshot, I), StoreError> {
    let json = decompress_snapshot_bundle(path, max_compressed_bytes, max_decompressed_bytes)?;

    let envelope: SnapshotBundleEnvelope<I> =
        serde_json::from_slice(&json).map_err(|e| StoreError::Parse {
            what: "snapshot bundle".to_owned(),
            line: None,
            reason: format!("invalid snapshot bundle JSON: {e}"),
        })?;

    if envelope.schema_version != SNAPSHOT_SCHEMA_VERSION
        || envelope.snapshot.schema_version != SNAPSHOT_SCHEMA_VERSION
    {
        return Err(StoreError::Parse {
            what: "snapshot bundle".to_owned(),
            line: None,
            reason: format!(
                "unsupported snapshot schema_version (envelope={}, snapshot={}, expected={SNAPSHOT_SCHEMA_VERSION})",
                envelope.schema_version, envelope.snapshot.schema_version
            ),
        });
    }

    let snap = envelope.snapshot.into_snapshot()?;
    Ok((snap, envelope.intent))
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn atomic_write_private(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    let io_err = |p: &Path, source| StoreError::Io {
        path: p.to_path_buf(),
        source,
    };
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| io_err(parent, e))?;

    let raw_fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("snapshot");
    let stem = truncate_utf8_bytes(raw_fname, MAX_TMP_STEM_BYTES);
    let pid = std::process::id();

    let (tmp_path, mut file) = {
        let mut attempt = 0usize;
        loop {
            let nonce = random_u64();
            let candidate = parent.join(format!(".{stem}.mortis.{pid}.{nonce:016x}.tmp"));
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .custom_flags(libc::O_NOFOLLOW)
                .mode(0o600)
                .open(&candidate)
            {
                Ok(f) => break (candidate, f),
                Err(e) if e.kind() == ErrorKind::AlreadyExists && attempt < 8 => {
                    attempt += 1;
                }
                Err(e) => return Err(io_err(&candidate, e)),
            }
        }
    };

    let write_res = file
        .write_all(bytes)
        .and_then(|()| file.set_permissions(fs::Permissions::from_mode(0o600)))
        .and_then(|()| file.sync_all());
    drop(file);

    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(io_err(&tmp_path, e));
    }

    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(io_err(path, e));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_review;
