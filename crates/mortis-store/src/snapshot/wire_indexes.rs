//! Wire DTOs for [`RepoIndex`], [`VdbIndex`], [`BinpkgIndex`], and
//! [`ElfLinkageSnapshot`], omitting derived `by_cpn` maps and rebuilding them
//! deterministically on decode.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;

use mortis_pms::Cpn;
use serde::{Deserialize, Serialize};

use crate::StoreError;
use crate::cache::{RepoIndex, RepoPkg, UncachedEbuild};
use crate::elf::NeededEntry;
use crate::packages::{BinpkgEntry, BinpkgIndex};
use crate::vdb::{VdbIndex, VdbPkg};

use super::super::elf::{ElfLinkageSnapshot, PkgElfSnapshot, PreservedLibTarget};
use super::{
    decode_hex_16, encode_hex_16, is_false, is_zero_u64, parse_cpv, parse_iuse_vec,
    parse_keywords_vec, parse_slot, path_to_str,
};

/// Wire DTO for [`RepoIndex`] (omits derived `by_cpn`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoIndexDto {
    /// Loaded ebuild entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub packages: Vec<RepoPkgDto>,
    /// Pending uncached overlay ebuilds as a sorted `Vec`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uncached: Vec<UncachedEbuildDto>,
    /// Non-fatal scan warnings.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Wire DTO for [`RepoPkg`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoPkgDto {
    /// `cat/pkg-ver`.
    pub cpv: String,
    /// Owning repository name.
    pub repo: String,
    /// EAPI string.
    pub eapi: String,
    /// `SLOT[/SUBSLOT]`.
    pub slot: String,
    /// `KEYWORDS` tokens.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keywords: Vec<String>,
    /// `IUSE` tokens.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub iuse: Vec<String>,
    /// Raw `DEPEND`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub depend: String,
    /// Raw `RDEPEND`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub rdepend: String,
    /// Raw `BDEPEND`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub bdepend: String,
    /// Raw `IDEPEND`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub idepend: String,
    /// Raw `PDEPEND`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pdepend: String,
    /// Raw `SRC_URI`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub src_uri: String,
    /// Raw `LICENSE`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub license: String,
    /// `DESCRIPTION`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    /// `HOMEPAGE`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub homepage: String,
    /// Raw `REQUIRED_USE`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub required_use: String,
    /// Raw `RESTRICT`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub restrict: String,
    /// Raw `PROPERTIES`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub properties: String,
    /// `DEFINED_PHASES`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub defined_phases: Vec<String>,
    /// Optional hex-encoded `_md5_` digest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ebuild_md5: Option<String>,
}

/// Wire DTO for [`UncachedEbuild`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UncachedEbuildDto {
    /// Owning repository name.
    pub repo: String,
    /// Normalized repository location.
    pub repo_location: String,
    /// Ebuild CPV.
    pub cpv: String,
    /// Normalized path to the `.ebuild` file.
    pub ebuild_path: String,
}

/// Wire DTO for [`VdbIndex`] (omits derived `by_cpn`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VdbIndexDto {
    /// Installed packages.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub packages: Vec<VdbPkgDto>,
    /// Non-fatal scan warnings.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Wire DTO for [`VdbPkg`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VdbPkgDto {
    /// `cat/pkg-ver`.
    pub cpv: String,
    /// Bound `SLOT[/SUBSLOT]`.
    pub slot: String,
    /// EAPI string.
    pub eapi: String,
    /// Source repository name.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub repo: String,
    /// Bound `DEPEND`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub depend: String,
    /// Bound `RDEPEND`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub rdepend: String,
    /// Bound `BDEPEND`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub bdepend: String,
    /// Bound `IDEPEND`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub idepend: String,
    /// Bound `PDEPEND`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pdepend: String,
    /// `LICENSE`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub license: String,
    /// `DESCRIPTION`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    /// `HOMEPAGE`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub homepage: String,
    /// `KEYWORDS` tokens.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keywords: Vec<String>,
    /// Built `USE` flags.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub use_enabled: Vec<String>,
    /// Explicit `IUSE` tokens.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub iuse: Vec<String>,
    /// On-disk `IUSE_EFFECTIVE` if recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iuse_effective: Option<Vec<String>>,
    /// Build target `CHOST`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub chost: String,
    /// VDB `COUNTER`.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub counter: u64,
    /// `BUILD_TIME`.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub build_time: u64,
    /// Optional `BUILD_ID`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_id: Option<u64>,
    /// Optional `BINPKGMD5`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binpkg_md5: Option<String>,
    /// Installed `SIZE`.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub size: u64,
    /// `DEFINED_PHASES`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub defined_phases: Vec<String>,
    /// `RESTRICT`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub restrict: String,
    /// `PROPERTIES`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub properties: String,
}

/// Wire DTO for [`BinpkgIndex`] (omits derived `by_cpn`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinpkgIndexDto {
    /// Loaded binary packages.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub packages: Vec<BinpkgEntryDto>,
    /// Sparse `(package_index, user_patches_digest)` records.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub user_patches: Vec<BinpkgUserPatchDto>,
    /// Propagated `Packages` header implicit-IUSE / `USE_EXPAND*` / `ARCH` vars.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub propagated_header: BTreeMap<String, String>,
    /// Non-fatal scan warnings.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Wire record for one sparse [`BinpkgIndex::user_patches`] entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinpkgUserPatchDto {
    /// Index into [`BinpkgIndexDto::packages`].
    pub index: usize,
    /// `USER_PATCHES` SHA-256 digest.
    pub digest: String,
}

/// Wire DTO for [`BinpkgEntry`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinpkgEntryDto {
    /// `cat/pkg-ver`.
    pub cpv: String,
    /// `SLOT[/SUBSLOT]`.
    pub slot: String,
    /// Multi-instance `BUILD_ID`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_id: Option<u64>,
    /// `BUILD_TIME`.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub build_time: u64,
    /// Optional `MTIME`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtime: Option<i64>,
    /// Optional archive byte size.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    /// Cryptographic digests (`algo -> hex`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub digests: BTreeMap<String, String>,
    /// Relative or normalized archive path.
    pub path: String,
    /// Sanitized remote base URI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_uri: Option<String>,
    /// Cross-origin URI flag.
    #[serde(default, skip_serializing_if = "is_false")]
    pub cross_origin_uri: bool,
    /// Originating binhost name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binhost: Option<String>,
    /// Remote vs local flag.
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_remote: bool,
    /// Tri-state `verify-signature`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify_signature: Option<bool>,
    /// Optional target `CHOST`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chost: Option<String>,
    /// Source repository name.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub repo: String,
    /// EAPI string.
    pub eapi: String,
    /// `KEYWORDS` tokens.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keywords: Vec<String>,
    /// Explicit `IUSE` tokens.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub iuse: Vec<String>,
    /// Optional `IUSE_EFFECTIVE`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iuse_effective: Option<Vec<String>>,
    /// Built `USE` flags.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub use_enabled: Vec<String>,
    /// Raw `RDEPEND`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub rdepend: String,
    /// Raw `IDEPEND`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub idepend: String,
    /// Raw `PDEPEND`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pdepend: String,
    /// Raw `DEPEND`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub depend: String,
    /// Raw `BDEPEND`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub bdepend: String,
    /// Raw `LICENSE`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub license: String,
    /// Raw `RESTRICT`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub restrict: String,
    /// Raw `PROPERTIES`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub properties: String,
    /// `DEFINED_PHASES`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub defined_phases: Vec<String>,
}

/// Wire DTO for [`ElfLinkageSnapshot`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElfLinkageSnapshotDto {
    /// Per-VDB-package ELF objects aligned 1:1 with `vdb.packages`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub packages: Vec<PkgElfSnapshotDto>,
    /// Canonical logical default library search directories.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub default_lib_dirs: Vec<String>,
    /// Non-identity logical dir equivalence map.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub canonical_dirs: BTreeMap<String, String>,
    /// Active unshadowed preserved libraries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub preserved_libs: Vec<PreservedLibTargetDto>,
    /// Active preserved object logical paths.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub preserved_obj_paths: Vec<String>,
}

/// Wire DTO for [`PkgElfSnapshot`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PkgElfSnapshotDto {
    /// `NEEDED.ELF.2` entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub needed_entries: Vec<NeededEntryDto>,
    /// Legacy `[abi, soname]` `PROVIDES` fallback pairs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fallback_provides: Vec<[String; 2]>,
    /// Legacy `[abi, soname]` `REQUIRES` fallback pairs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fallback_needs: Vec<[String; 2]>,
}

/// Wire DTO for [`NeededEntry`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NeededEntryDto {
    /// ELF machine label.
    pub arch: String,
    /// Root-relative image path.
    pub filename: String,
    /// `DT_SONAME`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub soname: String,
    /// `DT_RUNPATH` / `DT_RPATH` directories.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub runpaths: Vec<String>,
    /// `DT_NEEDED` sonames.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub needed: Vec<String>,
    /// Optional multilib category.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multilib_category: Option<String>,
}

/// Wire DTO for [`PreservedLibTarget`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreservedLibTargetDto {
    /// Multilib ABI category.
    pub abi: String,
    /// `DT_SONAME`.
    pub soname: String,
    /// Canonical logical directory path.
    pub dir: String,
}

impl RepoIndexDto {
    pub(super) fn from_index(idx: &RepoIndex) -> Self {
        let mut cpn_buckets: Vec<(&Cpn, &Vec<UncachedEbuild>)> =
            idx.uncached_by_cpn.iter().collect();
        cpn_buckets.sort_by_key(|(a, _)| *a);
        let uncached: Vec<UncachedEbuildDto> = cpn_buckets
            .into_iter()
            .flat_map(|(_, items)| items.iter())
            .map(|u| UncachedEbuildDto {
                repo: u.repo.clone(),
                repo_location: path_to_str(&u.repo_location),
                cpv: u.cpv.to_string(),
                ebuild_path: path_to_str(&u.ebuild_path),
            })
            .collect();
        Self {
            packages: idx.packages.iter().map(RepoPkgDto::from_pkg).collect(),
            uncached,
            warnings: idx.warnings.clone(),
        }
    }

    pub(super) fn into_index(self) -> Result<RepoIndex, StoreError> {
        let packages = self
            .packages
            .into_iter()
            .map(RepoPkgDto::into_pkg)
            .collect::<Result<Vec<_>, _>>()?;
        let mut idx = RepoIndex::from_packages(packages);
        let mut uncached_by_cpn: HashMap<Cpn, Vec<UncachedEbuild>> = HashMap::new();
        for u in self.uncached {
            let cpv = parse_cpv(&u.cpv, "repos.uncached.cpv")?;
            let cpn = cpv.cpn();
            uncached_by_cpn
                .entry(cpn)
                .or_default()
                .push(UncachedEbuild {
                    repo: u.repo,
                    repo_location: PathBuf::from(u.repo_location),
                    cpv,
                    ebuild_path: PathBuf::from(u.ebuild_path),
                });
        }
        idx.uncached_by_cpn = uncached_by_cpn;
        idx.warnings = self.warnings;
        Ok(idx)
    }
}

impl RepoPkgDto {
    fn from_pkg(p: &RepoPkg) -> Self {
        Self {
            cpv: p.cpv.to_string(),
            repo: p.repo.clone(),
            eapi: p.eapi.clone(),
            slot: p.slot.to_string(),
            keywords: p.keywords.iter().map(ToString::to_string).collect(),
            iuse: p.iuse.iter().map(ToString::to_string).collect(),
            depend: p.depend.clone(),
            rdepend: p.rdepend.clone(),
            bdepend: p.bdepend.clone(),
            idepend: p.idepend.clone(),
            pdepend: p.pdepend.clone(),
            src_uri: p.src_uri.clone(),
            license: p.license.clone(),
            description: p.description.clone(),
            homepage: p.homepage.clone(),
            required_use: p.required_use.clone(),
            restrict: p.restrict.clone(),
            properties: p.properties.clone(),
            defined_phases: p.defined_phases.clone(),
            ebuild_md5: p.ebuild_md5.map(encode_hex_16),
        }
    }

    fn into_pkg(self) -> Result<RepoPkg, StoreError> {
        let cpv = parse_cpv(&self.cpv, "repos.packages.cpv")?;
        let cpn = cpv.cpn();
        let slot = parse_slot(&self.slot, "repos.packages.slot")?;
        let keywords = parse_keywords_vec(&self.keywords, "repos.packages.keywords")?;
        let iuse = parse_iuse_vec(&self.iuse, "repos.packages.iuse")?;
        let ebuild_md5 = self
            .ebuild_md5
            .as_deref()
            .map(|h| decode_hex_16(h, "repos.packages.ebuild_md5"))
            .transpose()?;
        Ok(RepoPkg {
            cpv,
            cpn,
            repo: self.repo,
            eapi: self.eapi,
            slot,
            keywords,
            iuse,
            depend: self.depend,
            rdepend: self.rdepend,
            bdepend: self.bdepend,
            idepend: self.idepend,
            pdepend: self.pdepend,
            src_uri: self.src_uri,
            license: self.license,
            description: self.description,
            homepage: self.homepage,
            required_use: self.required_use,
            restrict: self.restrict,
            properties: self.properties,
            defined_phases: self.defined_phases,
            ebuild_md5,
        })
    }
}

impl VdbIndexDto {
    pub(super) fn from_index(idx: &VdbIndex) -> Self {
        Self {
            packages: idx.packages.iter().map(VdbPkgDto::from_pkg).collect(),
            warnings: idx.warnings.clone(),
        }
    }

    pub(super) fn into_index(self) -> Result<VdbIndex, StoreError> {
        let packages = self
            .packages
            .into_iter()
            .map(VdbPkgDto::into_pkg)
            .collect::<Result<Vec<_>, _>>()?;
        let mut idx = VdbIndex::from_packages(packages);
        idx.warnings = self.warnings;
        Ok(idx)
    }
}

impl VdbPkgDto {
    fn from_pkg(p: &VdbPkg) -> Self {
        Self {
            cpv: p.cpv.to_string(),
            slot: p.slot.to_string(),
            eapi: p.eapi.clone(),
            repo: p.repo.clone(),
            depend: p.depend.clone(),
            rdepend: p.rdepend.clone(),
            bdepend: p.bdepend.clone(),
            idepend: p.idepend.clone(),
            pdepend: p.pdepend.clone(),
            license: p.license.clone(),
            description: p.description.clone(),
            homepage: p.homepage.clone(),
            keywords: p.keywords.iter().map(ToString::to_string).collect(),
            use_enabled: p.use_enabled.iter().cloned().collect(),
            iuse: p.iuse.iter().map(ToString::to_string).collect(),
            iuse_effective: p
                .iuse_effective
                .as_ref()
                .map(|s| s.iter().cloned().collect()),
            chost: p.chost.clone(),
            counter: p.counter,
            build_time: p.build_time,
            build_id: p.build_id,
            binpkg_md5: p.binpkg_md5.clone(),
            size: p.size,
            defined_phases: p.defined_phases.clone(),
            restrict: p.restrict.clone(),
            properties: p.properties.clone(),
        }
    }

    fn into_pkg(self) -> Result<VdbPkg, StoreError> {
        let cpv = parse_cpv(&self.cpv, "vdb.packages.cpv")?;
        let cpn = cpv.cpn();
        let slot = parse_slot(&self.slot, "vdb.packages.slot")?;
        let keywords = parse_keywords_vec(&self.keywords, "vdb.packages.keywords")?;
        let iuse = parse_iuse_vec(&self.iuse, "vdb.packages.iuse")?;
        Ok(VdbPkg {
            cpv,
            cpn,
            slot,
            eapi: self.eapi,
            repo: self.repo,
            depend: self.depend,
            rdepend: self.rdepend,
            bdepend: self.bdepend,
            idepend: self.idepend,
            pdepend: self.pdepend,
            license: self.license,
            description: self.description,
            homepage: self.homepage,
            keywords,
            use_enabled: self.use_enabled.into_iter().collect(),
            iuse,
            iuse_effective: self.iuse_effective.map(|v| v.into_iter().collect()),
            chost: self.chost,
            counter: self.counter,
            build_time: self.build_time,
            build_id: self.build_id,
            binpkg_md5: self.binpkg_md5,
            size: self.size,
            defined_phases: self.defined_phases,
            restrict: self.restrict,
            properties: self.properties,
        })
    }
}

impl BinpkgIndexDto {
    pub(super) fn from_index(idx: &BinpkgIndex) -> Self {
        Self {
            packages: idx
                .packages
                .iter()
                .map(BinpkgEntryDto::from_entry)
                .collect(),
            user_patches: idx
                .user_patches
                .iter()
                .map(|(&index, digest)| BinpkgUserPatchDto {
                    index,
                    digest: digest.clone(),
                })
                .collect(),
            propagated_header: idx.propagated_header.clone(),
            warnings: idx.warnings.clone(),
        }
    }

    pub(super) fn into_index(self) -> Result<BinpkgIndex, StoreError> {
        let packages = self
            .packages
            .into_iter()
            .map(BinpkgEntryDto::into_entry)
            .collect::<Result<Vec<_>, _>>()?;
        let mut idx = BinpkgIndex::from_packages(packages);
        for up in self.user_patches {
            if up.index >= idx.packages.len() {
                return Err(StoreError::Parse {
                    what: "binpkgs.user_patches".to_owned(),
                    line: None,
                    reason: format!(
                        "user_patches index {} out of bounds (len {})",
                        up.index,
                        idx.packages.len()
                    ),
                });
            }
            idx.set_user_patches(up.index, up.digest);
        }
        idx.propagated_header = self.propagated_header;
        idx.warnings = self.warnings;
        Ok(idx)
    }
}

impl BinpkgEntryDto {
    fn from_entry(e: &BinpkgEntry) -> Self {
        Self {
            cpv: e.cpv.to_string(),
            slot: e.slot.to_string(),
            build_id: e.build_id,
            build_time: e.build_time,
            mtime: e.mtime,
            size: e.size,
            digests: e.digests.clone(),
            path: path_to_str(&e.path),
            base_uri: e.base_uri.clone(),
            cross_origin_uri: e.cross_origin_uri,
            binhost: e.binhost.clone(),
            is_remote: e.is_remote,
            verify_signature: e.verify_signature,
            chost: e.chost.clone(),
            repo: e.repo.clone(),
            eapi: e.eapi.clone(),
            keywords: e.keywords.iter().map(ToString::to_string).collect(),
            iuse: e.iuse.iter().map(ToString::to_string).collect(),
            iuse_effective: e
                .iuse_effective
                .as_ref()
                .map(|s| s.iter().cloned().collect()),
            use_enabled: e.use_enabled.iter().cloned().collect(),
            rdepend: e.rdepend.clone(),
            idepend: e.idepend.clone(),
            pdepend: e.pdepend.clone(),
            depend: e.depend.clone(),
            bdepend: e.bdepend.clone(),
            license: e.license.clone(),
            restrict: e.restrict.clone(),
            properties: e.properties.clone(),
            defined_phases: e.defined_phases.clone(),
        }
    }

    fn into_entry(self) -> Result<BinpkgEntry, StoreError> {
        let cpv = parse_cpv(&self.cpv, "binpkgs.packages.cpv")?;
        let cpn = cpv.cpn();
        let slot = parse_slot(&self.slot, "binpkgs.packages.slot")?;
        let keywords = parse_keywords_vec(&self.keywords, "binpkgs.packages.keywords")?;
        let iuse = parse_iuse_vec(&self.iuse, "binpkgs.packages.iuse")?;
        Ok(BinpkgEntry {
            cpv,
            cpn,
            slot,
            build_id: self.build_id,
            build_time: self.build_time,
            mtime: self.mtime,
            size: self.size,
            digests: self.digests,
            path: PathBuf::from(self.path),
            base_uri: self.base_uri,
            cross_origin_uri: self.cross_origin_uri,
            binhost: self.binhost,
            is_remote: self.is_remote,
            verify_signature: self.verify_signature,
            chost: self.chost,
            repo: self.repo,
            eapi: self.eapi,
            keywords,
            iuse,
            iuse_effective: self.iuse_effective.map(|v| v.into_iter().collect()),
            use_enabled: self.use_enabled.into_iter().collect(),
            rdepend: self.rdepend,
            idepend: self.idepend,
            pdepend: self.pdepend,
            depend: self.depend,
            bdepend: self.bdepend,
            license: self.license,
            restrict: self.restrict,
            properties: self.properties,
            defined_phases: self.defined_phases,
        })
    }
}

impl ElfLinkageSnapshotDto {
    pub(super) fn from_elf(e: &ElfLinkageSnapshot) -> Self {
        Self {
            packages: e
                .packages
                .iter()
                .map(|p| PkgElfSnapshotDto {
                    needed_entries: p
                        .needed_entries
                        .iter()
                        .map(|n| NeededEntryDto {
                            arch: n.arch.clone(),
                            filename: n.filename.clone(),
                            soname: n.soname.clone(),
                            runpaths: n.runpaths.clone(),
                            needed: n.needed.clone(),
                            multilib_category: n.multilib_category.clone(),
                        })
                        .collect(),
                    fallback_provides: p
                        .fallback_provides
                        .iter()
                        .map(|(a, s)| [a.clone(), s.clone()])
                        .collect(),
                    fallback_needs: p
                        .fallback_needs
                        .iter()
                        .map(|(a, s)| [a.clone(), s.clone()])
                        .collect(),
                })
                .collect(),
            default_lib_dirs: e.default_lib_dirs.clone(),
            canonical_dirs: e.canonical_dirs.clone(),
            preserved_libs: e
                .preserved_libs
                .iter()
                .map(|t| PreservedLibTargetDto {
                    abi: t.abi.clone(),
                    soname: t.soname.clone(),
                    dir: t.dir.clone(),
                })
                .collect(),
            preserved_obj_paths: e.preserved_obj_paths.iter().cloned().collect(),
        }
    }

    pub(super) fn into_elf(self) -> ElfLinkageSnapshot {
        ElfLinkageSnapshot {
            packages: self
                .packages
                .into_iter()
                .map(|p| PkgElfSnapshot {
                    needed_entries: p
                        .needed_entries
                        .into_iter()
                        .map(|n| NeededEntry {
                            arch: n.arch,
                            filename: n.filename,
                            soname: n.soname,
                            runpaths: n.runpaths,
                            needed: n.needed,
                            multilib_category: n.multilib_category,
                        })
                        .collect(),
                    fallback_provides: p
                        .fallback_provides
                        .into_iter()
                        .map(|[a, s]| (a, s))
                        .collect::<BTreeSet<_>>(),
                    fallback_needs: p
                        .fallback_needs
                        .into_iter()
                        .map(|[a, s]| (a, s))
                        .collect::<BTreeSet<_>>(),
                })
                .collect(),
            default_lib_dirs: self.default_lib_dirs,
            canonical_dirs: self.canonical_dirs,
            preserved_libs: self
                .preserved_libs
                .into_iter()
                .map(|t| PreservedLibTarget {
                    abi: t.abi,
                    soname: t.soname,
                    dir: t.dir,
                })
                .collect(),
            preserved_obj_paths: self.preserved_obj_paths.into_iter().collect(),
        }
    }
}
