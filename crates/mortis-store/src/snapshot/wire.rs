//! String-keyed, `Vec`-backed wire DTO (`SnapshotWireDto`) for lossless,
//! deterministic JSON serialization of [`ResolveSnapshot`] while keeping
//! `mortis-pms` strictly zero-dependency and omitting derived `by_cpn` indexes.

#[path = "wire_config.rs"]
mod wire_config;
#[path = "wire_indexes.rs"]
mod wire_indexes;
#[path = "wire_profiles.rs"]
mod wire_profiles;

use std::collections::BTreeMap;
use std::path::Path;

use mortis_pms::{Cpn, Cpv, DepAtom, IuseEntry, Keyword, Slot};
use serde::{Deserialize, Serialize};

use crate::StoreError;

use super::{ResolveSnapshot, SNAPSHOT_SCHEMA_VERSION};

pub use wire_config::{
    BinrepoConfigDto, ConfiguredSetDto, EnvFileChainDto, PackageSetsDto, PortageConfigDto,
    PreservedLibDto, RepoConfigDto, StaticSetMetaDto, UpdateEntryDto,
};
pub use wire_indexes::{
    BinpkgEntryDto, BinpkgIndexDto, BinpkgUserPatchDto, ElfLinkageSnapshotDto, NeededEntryDto,
    PkgElfSnapshotDto, PreservedLibTargetDto, RepoIndexDto, RepoPkgDto, UncachedEbuildDto,
    VdbIndexDto, VdbPkgDto,
};
pub use wire_profiles::{ProfileNodeDto, RepoProfileRulesDto};

/// Wire representation of [`ResolveSnapshot`].
///
/// Guarantees strictly string JSON map keys (never serializing `(Cpv, String)`,
/// `Cpn`, or `PathBuf` as JSON map keys) and omits derived `by_cpn` lookup
/// maps, rebuilding them deterministically on [`Self::into_snapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotWireDto {
    /// Snapshot schema version ([`super::SNAPSHOT_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Normalized/sanitized Portage configuration.
    pub config: PortageConfigDto,
    /// Repository index without derived `by_cpn`.
    pub repos: RepoIndexDto,
    /// Target `EROOT` VDB index without derived `by_cpn`.
    pub vdb: VdbIndexDto,
    /// Optional host `BROOT` VDB index (cross-root solves).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub broot_vdb: Option<VdbIndexDto>,
    /// Binary package index without derived `by_cpn`.
    pub binpkgs: BinpkgIndexDto,
    /// Pre-hashed user patch digests as a `Vec` of `(cpv, slot, digest)` records.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub user_patch_digests: Vec<UserPatchDigestDto>,
    /// Pre-expanded `@set` contents keyed by set name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub expanded_sets: BTreeMap<String, Vec<String>>,
    /// Optional pre-scanned ELF linkage snapshot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elf_linkage: Option<ElfLinkageSnapshotDto>,
    /// Optional stacked category allowlist (`profiles/categories` +
    /// `/etc/portage/categories`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub configured_categories: Option<Vec<String>>,
}

impl SnapshotWireDto {
    /// Converts an in-memory [`ResolveSnapshot`] into its wire DTO.
    pub fn from_snapshot(snap: &ResolveSnapshot) -> Self {
        Self {
            schema_version: snap.schema_version,
            config: PortageConfigDto::from_config(&snap.config),
            repos: RepoIndexDto::from_index(&snap.repos),
            vdb: VdbIndexDto::from_index(&snap.vdb),
            broot_vdb: snap.broot_vdb.as_ref().map(VdbIndexDto::from_index),
            binpkgs: BinpkgIndexDto::from_index(&snap.binpkgs),
            user_patch_digests: snap
                .user_patch_digests
                .iter()
                .map(|((cpv, slot), digest)| UserPatchDigestDto {
                    cpv: cpv.to_string(),
                    slot: slot.clone(),
                    digest: digest.clone(),
                })
                .collect(),
            expanded_sets: snap.expanded_sets.clone(),
            elf_linkage: snap
                .elf_linkage
                .as_ref()
                .map(ElfLinkageSnapshotDto::from_elf),
            configured_categories: snap
                .configured_categories
                .as_ref()
                .map(|cats| cats.iter().cloned().collect()),
        }
    }

    /// Reconstructs a validated [`ResolveSnapshot`], enforcing
    /// [`SNAPSHOT_SCHEMA_VERSION`], `elf_linkage.packages.len() == vdb.packages.len()`,
    /// and deterministically rebuilding all derived `by_cpn` indexes.
    pub fn into_snapshot(self) -> Result<ResolveSnapshot, StoreError> {
        if self.schema_version != SNAPSHOT_SCHEMA_VERSION {
            return Err(parse_err(
                "snapshot.schema_version",
                format!(
                    "unsupported snapshot schema_version {} (expected {SNAPSHOT_SCHEMA_VERSION})",
                    self.schema_version
                ),
            ));
        }
        let mut user_patch_digests = BTreeMap::new();
        for entry in self.user_patch_digests {
            let cpv = parse_cpv(&entry.cpv, "user_patch_digests.cpv")?;
            user_patch_digests.insert((cpv, entry.slot), entry.digest);
        }
        let vdb = self.vdb.into_index()?;
        let elf_linkage = self.elf_linkage.map(ElfLinkageSnapshotDto::into_elf);
        if let Some(elf) = &elf_linkage
            && elf.packages.len() != vdb.packages.len()
        {
            return Err(parse_err(
                "snapshot.elf_linkage.packages",
                format!(
                    "elf_linkage.packages length {} does not match vdb.packages length {}",
                    elf.packages.len(),
                    vdb.packages.len()
                ),
            ));
        }
        Ok(ResolveSnapshot {
            schema_version: self.schema_version,
            config: self.config.into_config()?,
            repos: self.repos.into_index()?,
            vdb,
            broot_vdb: self.broot_vdb.map(VdbIndexDto::into_index).transpose()?,
            binpkgs: self.binpkgs.into_index()?,
            user_patch_digests,
            expanded_sets: self.expanded_sets,
            elf_linkage,
            configured_categories: self
                .configured_categories
                .map(|cats| cats.into_iter().collect()),
        })
    }
}

/// Wire record for one `(cpv, slot) -> sha256` user-patch digest entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserPatchDigestDto {
    /// Package CPV string.
    pub cpv: String,
    /// Main slot name.
    pub slot: String,
    /// Portage `USER_PATCHES` SHA-256 hex digest.
    pub digest: String,
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn is_zero_u64(n: &u64) -> bool {
    *n == 0
}

fn is_zero_i32(n: &i32) -> bool {
    *n == 0
}

fn path_to_str(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

fn parse_err(what: &str, reason: impl ToString) -> StoreError {
    StoreError::Parse {
        what: what.to_owned(),
        line: None,
        reason: reason.to_string(),
    }
}

fn parse_cpv(s: &str, what: &str) -> Result<Cpv, StoreError> {
    s.parse().map_err(|e| parse_err(what, e))
}

fn parse_cpn(s: &str, what: &str) -> Result<Cpn, StoreError> {
    s.parse().map_err(|e| parse_err(what, e))
}

fn parse_slot(s: &str, what: &str) -> Result<Slot, StoreError> {
    s.parse().map_err(|e| parse_err(what, e))
}

fn parse_atom(s: &str, what: &str) -> Result<DepAtom, StoreError> {
    s.parse().map_err(|e| parse_err(what, e))
}

fn parse_keywords_vec(tokens: &[String], what: &str) -> Result<Vec<Keyword>, StoreError> {
    tokens
        .iter()
        .map(|s| s.parse().map_err(|e| parse_err(what, e)))
        .collect()
}

fn parse_iuse_vec(tokens: &[String], what: &str) -> Result<Vec<IuseEntry>, StoreError> {
    tokens
        .iter()
        .map(|s| s.parse().map_err(|e| parse_err(what, e)))
        .collect()
}

fn encode_hex_16(bytes: [u8; 16]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(32);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex_16(hex: &str, what: &str) -> Result<[u8; 16], StoreError> {
    let bytes = hex.as_bytes();
    if bytes.len() != 32 {
        return Err(parse_err(
            what,
            format!("expected 32 hex chars, got {}", bytes.len()),
        ));
    }
    let hex_nibble = |b: u8| -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    };
    let mut out = [0u8; 16];
    for i in 0..16 {
        let Some(hi) = hex_nibble(bytes[i * 2]) else {
            return Err(parse_err(what, "invalid hex digit"));
        };
        let Some(lo) = hex_nibble(bytes[i * 2 + 1]) else {
            return Err(parse_err(what, "invalid hex digit"));
        };
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}
