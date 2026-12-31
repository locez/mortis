//! Wire DTOs for [`PortageConfig`], repositories, binrepos, sets, and updates.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::StoreError;
use crate::config::{
    BinrepoConfig, ConfiguredSet, PackageSets, PortageConfig, PreservedLib, RepoConfig,
    RepoUpdates, StaticSetMeta, UpdateEntry,
};

use super::wire_profiles::{ProfileNodeDto, RepoProfileRulesDto};
use super::{is_false, is_zero_i32, parse_atom, parse_cpn, parse_slot, path_to_str};

/// Wire DTO for [`PortageConfig`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortageConfigDto {
    /// Normalized `PORTAGE_CONFIGROOT`.
    pub config_root: String,
    /// Normalized target `ROOT`.
    pub root: String,
    /// Optional explicit `BROOT`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub broot: Option<String>,
    /// Gentoo Prefix offset (`EPREFIX`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub eprefix: String,
    /// Default main repository name.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub main_repo: String,
    /// Configured repositories.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub repos: Vec<RepoConfigDto>,
    /// Configured binrepos.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub binrepos: Vec<BinrepoConfigDto>,
    /// Filtered `make.globals` variables.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub make_globals: BTreeMap<String, String>,
    /// Filtered `make.conf` variables.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub make_conf: BTreeMap<String, String>,
    /// Filtered process-env overrides.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env_overrides: BTreeMap<String, String>,
    /// Filtered effective merged variables.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub vars: BTreeMap<String, String>,
    /// Cascading profile nodes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub profiles: Vec<ProfileNodeDto>,
    /// Per-repository `profiles/*` rules.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub repo_rules: Vec<RepoProfileRulesDto>,
    /// `/etc/portage/package.use`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub user_package_use: Vec<(String, Vec<String>)>,
    /// `/etc/portage/package.mask`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub user_package_mask: Vec<String>,
    /// `/etc/portage/package.unmask`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub user_package_unmask: Vec<String>,
    /// `/etc/portage/package.accept_keywords`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub user_package_keywords: Vec<(String, Vec<String>)>,
    /// `/etc/portage/package.license`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub user_package_license: Vec<(String, Vec<String>)>,
    /// `/etc/portage/package.properties`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub user_package_properties: Vec<(String, Vec<String>)>,
    /// `/etc/portage/package.accept_restrict`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub user_package_accept_restrict: Vec<(String, Vec<String>)>,
    /// `/etc/portage/package.env`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub user_package_env: Vec<(String, Vec<String>)>,
    /// Allowlist-filtered `/etc/portage/env/*` variables.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env_files: BTreeMap<String, BTreeMap<String, String>>,
    /// Allowlist-filtered pre-evaluated multi-file `/etc/portage/env/*` chains.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env_file_chains: Vec<EnvFileChainDto>,
    /// Effective `PROFILE_ONLY_VARIABLES`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub profile_only_vars: Vec<String>,
    /// Cascaded `package.provided` entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub package_provided: Vec<String>,
    /// Merged license groups.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub license_groups: BTreeMap<String, Vec<String>>,
    /// Merged third-party mirrors (sanitized).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub thirdparty_mirrors: BTreeMap<String, Vec<String>>,
    /// User mirrors (sanitized).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub custom_mirrors: BTreeMap<String, Vec<String>>,
    /// Local mirrors (sanitized).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub local_mirrors: Vec<String>,
    /// `GENTOO_MIRRORS` (sanitized).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gentoo_mirrors: Vec<String>,
    /// Normalized `DISTDIR`.
    pub distdir: String,
    /// Normalized `PORTAGE_RO_DISTDIRS`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ro_distdirs: Vec<String>,
    /// Normalized `PKGDIR`.
    pub pkgdir: String,
    /// Active `FEATURES`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub features: Vec<String>,
    /// Split `EMERGE_DEFAULT_OPTS`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub emerge_default_opts: Vec<String>,
    /// Configured package sets.
    pub sets: PackageSetsDto,
    /// Global `profiles/updates` entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub updates: Vec<UpdateEntryDto>,
    /// Per-repository `profiles/updates` entries.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub repo_updates: BTreeMap<String, Vec<UpdateEntryDto>>,
    /// Non-fatal config warnings.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Wire record for one pre-evaluated multi-file `/etc/portage/env/*` chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvFileChainDto {
    /// Ordered `/etc/portage/env/<relpath>` sequence.
    pub files: Vec<String>,
    /// Allowlist-filtered variable maps aligned with `files`.
    pub maps: Vec<BTreeMap<String, String>>,
}

/// Wire DTO for [`RepoConfig`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoConfigDto {
    /// Repository name.
    pub name: String,
    /// Normalized repository location.
    pub location: String,
    /// Repository priority.
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub priority: i32,
    /// Direct master repository names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub masters: Vec<String>,
    /// Eclass override repository names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub eclass_overrides: Vec<String>,
    /// Repository aliases.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
    /// Declared `cache-formats`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cache_formats: Vec<String>,
    /// `auto-sync` flag.
    #[serde(default)]
    pub auto_sync: bool,
    /// Declared `profile-formats`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub profile_formats: Vec<String>,
    /// `profile_eapi_when_unspecified`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_eapi_when_unspecified: Option<String>,
    /// Banned EAPI strings.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub eapis_banned: Vec<String>,
    /// Sync backend type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_type: Option<String>,
    /// Sanitized upstream sync URI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_uri: Option<String>,
    /// `sync-depth`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_depth: Option<u32>,
    /// `clone-depth`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clone_depth: Option<u32>,
    /// `sync-git-verify-commit-signature`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_git_verify_commit_signature: Option<bool>,
    /// `sync-rsync-verify-metamanifest`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_rsync_verify_metamanifest: Option<bool>,
    /// Sanitized `sync-rsync-extra-opts`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sync_rsync_extra_opts: Vec<String>,
    /// Sanitized `sync-git-clone-extra-opts`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sync_git_clone_extra_opts: Vec<String>,
    /// Sanitized `sync-git-pull-extra-opts`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sync_git_pull_extra_opts: Vec<String>,
    /// `volatile` flag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volatile: Option<bool>,
    /// `sync-hooks-only-on-change` flag.
    #[serde(default, skip_serializing_if = "is_false")]
    pub sync_hooks_only_on_change: bool,
    /// `usepkg-exclude` atoms.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub usepkg_exclude: Vec<String>,
    /// `usepkg-include` atoms.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub usepkg_include: Vec<String>,
}

/// Wire DTO for [`BinrepoConfig`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinrepoConfigDto {
    /// Binrepo name.
    pub name: String,
    /// Sanitized `sync-uri`.
    pub sync_uri: String,
    /// Optional normalized local cache location.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    /// Priority.
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub priority: i32,
    /// Tri-state `verify-signature`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify_signature: Option<bool>,
    /// `frozen` flag.
    #[serde(default, skip_serializing_if = "is_false")]
    pub frozen: bool,
    /// `getbinpkg-exclude` atoms.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub getbinpkg_exclude: Vec<String>,
    /// `getbinpkg-include` atoms.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub getbinpkg_include: Vec<String>,
}

/// Wire DTO for [`PreservedLib`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreservedLibDto {
    /// Registry key (`cat/pkg:slot`).
    pub key: String,
    /// Owning package CPV string.
    pub cpv: String,
    /// VDB counter string.
    pub counter: String,
    /// Preserved shared library paths.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
}

/// Wire DTO for [`ConfiguredSet`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfiguredSetDto {
    /// Portage set class path.
    pub class: String,
    /// Lowercased INI option fields.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub fields: BTreeMap<String, String>,
}

/// Wire DTO for [`StaticSetMeta`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaticSetMetaDto {
    /// Normalized backing file path.
    pub path: String,
    /// `greedy` flag.
    #[serde(default, skip_serializing_if = "is_false")]
    pub greedy: bool,
    /// `world-candidate` flag.
    #[serde(default, skip_serializing_if = "is_false")]
    pub world_candidate: bool,
    /// Originating section name.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub creator: String,
}

/// Wire DTO for [`PackageSets`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageSetsDto {
    /// `@system` atoms.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub system: Vec<String>,
    /// `@profile` atoms.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub profile: Vec<String>,
    /// `@selected` atoms.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub selected: Vec<String>,
    /// `@selected-packages` atoms.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub selected_packages: Vec<String>,
    /// Set names in `world_sets`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub world_sets: Vec<String>,
    /// Expanded atoms from `world_sets`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub world_sets_atoms: Vec<String>,
    /// Entries from `preserved_libs_registry`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub preserved_rebuild: Vec<PreservedLibDto>,
    /// Non-fatal read error on `preserved_libs_registry`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preserved_rebuild_error: Option<String>,
    /// Static file sets.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub custom: BTreeMap<String, Vec<String>>,
    /// Per-static-set metadata.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub custom_set_meta: BTreeMap<String, StaticSetMetaDto>,
    /// Parsed `sets.conf` sections.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub sets_conf: BTreeMap<String, BTreeMap<String, String>>,
    /// Merged single-set definitions.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub configured_sets: BTreeMap<String, ConfiguredSetDto>,
    /// Merged `multiset = true` definitions.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub multiset_configs: BTreeMap<String, ConfiguredSetDto>,
}

/// Wire DTO for [`UpdateEntry`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum UpdateEntryDto {
    /// `move <old> <new>`.
    Move {
        /// Original `cat/pkg`.
        old: String,
        /// Replacement `cat/pkg`.
        new: String,
    },
    /// `slotmove <atom> <old_slot> <new_slot>`.
    SlotMove {
        /// Matching dependency atom.
        atom: String,
        /// Previous slot.
        old_slot: String,
        /// Replacement slot.
        new_slot: String,
    },
}

impl PortageConfigDto {
    pub(super) fn from_config(c: &PortageConfig) -> Self {
        Self {
            config_root: path_to_str(&c.config_root),
            root: path_to_str(&c.root),
            broot: c.broot.as_deref().map(path_to_str),
            eprefix: c.eprefix.clone(),
            main_repo: c.main_repo.clone(),
            repos: c.repos.iter().map(RepoConfigDto::from_repo).collect(),
            binrepos: c
                .binrepos
                .iter()
                .map(BinrepoConfigDto::from_binrepo)
                .collect(),
            make_globals: c.make_globals.clone(),
            make_conf: c.make_conf.clone(),
            env_overrides: c.env_overrides.clone(),
            vars: c.vars.clone(),
            profiles: c.profiles.iter().map(ProfileNodeDto::from_node).collect(),
            repo_rules: c
                .repo_rules
                .iter()
                .map(RepoProfileRulesDto::from_rules)
                .collect(),
            user_package_use: c.user_package_use.clone(),
            user_package_mask: c.user_package_mask.clone(),
            user_package_unmask: c.user_package_unmask.clone(),
            user_package_keywords: c.user_package_keywords.clone(),
            user_package_license: c.user_package_license.clone(),
            user_package_properties: c.user_package_properties.clone(),
            user_package_accept_restrict: c.user_package_accept_restrict.clone(),
            user_package_env: c.user_package_env.clone(),
            env_files: c.env_files.clone(),
            env_file_chains: c
                .env_file_chains
                .iter()
                .map(|(files, maps)| EnvFileChainDto {
                    files: files.clone(),
                    maps: maps.clone(),
                })
                .collect(),
            profile_only_vars: c.profile_only_vars.iter().cloned().collect(),
            package_provided: c.package_provided.clone(),
            license_groups: c.license_groups.clone(),
            thirdparty_mirrors: c.thirdparty_mirrors.clone(),
            custom_mirrors: c.custom_mirrors.clone(),
            local_mirrors: c.local_mirrors.clone(),
            gentoo_mirrors: c.gentoo_mirrors.clone(),
            distdir: path_to_str(&c.distdir),
            ro_distdirs: c.ro_distdirs.iter().map(|p| path_to_str(p)).collect(),
            pkgdir: path_to_str(&c.pkgdir),
            features: c.features.iter().cloned().collect(),
            emerge_default_opts: c.emerge_default_opts.clone(),
            sets: PackageSetsDto::from_sets(&c.sets),
            updates: c
                .updates
                .entries
                .iter()
                .map(UpdateEntryDto::from_entry)
                .collect(),
            repo_updates: c
                .repo_updates
                .iter()
                .map(|(k, v)| {
                    (
                        k.clone(),
                        v.entries.iter().map(UpdateEntryDto::from_entry).collect(),
                    )
                })
                .collect(),
            warnings: c.warnings.clone(),
        }
    }

    pub(super) fn into_config(self) -> Result<PortageConfig, StoreError> {
        let updates = RepoUpdates {
            entries: self
                .updates
                .into_iter()
                .map(UpdateEntryDto::into_entry)
                .collect::<Result<Vec<_>, _>>()?,
        };
        let mut repo_updates = BTreeMap::new();
        for (repo, entries) in self.repo_updates {
            let decoded = entries
                .into_iter()
                .map(UpdateEntryDto::into_entry)
                .collect::<Result<Vec<_>, _>>()?;
            repo_updates.insert(repo, RepoUpdates { entries: decoded });
        }
        Ok(PortageConfig {
            config_root: PathBuf::from(self.config_root),
            root: PathBuf::from(self.root),
            broot: self.broot.map(PathBuf::from),
            eprefix: self.eprefix,
            main_repo: self.main_repo,
            repos: self
                .repos
                .into_iter()
                .map(RepoConfigDto::into_repo)
                .collect(),
            binrepos: self
                .binrepos
                .into_iter()
                .map(BinrepoConfigDto::into_binrepo)
                .collect(),
            make_globals: self.make_globals,
            make_conf: self.make_conf,
            env_overrides: self.env_overrides,
            vars: self.vars,
            profiles: self
                .profiles
                .into_iter()
                .map(ProfileNodeDto::into_node)
                .collect(),
            repo_rules: self
                .repo_rules
                .into_iter()
                .map(RepoProfileRulesDto::into_rules)
                .collect(),
            user_package_use: self.user_package_use,
            user_package_mask: self.user_package_mask,
            user_package_unmask: self.user_package_unmask,
            user_package_keywords: self.user_package_keywords,
            user_package_license: self.user_package_license,
            user_package_properties: self.user_package_properties,
            user_package_accept_restrict: self.user_package_accept_restrict,
            user_package_env: self.user_package_env,
            env_files: self.env_files,
            env_file_chains: self
                .env_file_chains
                .into_iter()
                .map(|c| (c.files, c.maps))
                .collect(),
            profile_only_vars: self.profile_only_vars.into_iter().collect(),
            package_provided: self.package_provided,
            license_groups: self.license_groups,
            thirdparty_mirrors: self.thirdparty_mirrors,
            custom_mirrors: self.custom_mirrors,
            local_mirrors: self.local_mirrors,
            gentoo_mirrors: self.gentoo_mirrors,
            distdir: PathBuf::from(self.distdir),
            ro_distdirs: self.ro_distdirs.into_iter().map(PathBuf::from).collect(),
            pkgdir: PathBuf::from(self.pkgdir),
            gpg_dir: None,
            features: self.features.into_iter().collect(),
            emerge_default_opts: self.emerge_default_opts,
            sets: self.sets.into_sets(),
            updates,
            repo_updates,
            warnings: self.warnings,
        })
    }
}

impl RepoConfigDto {
    fn from_repo(r: &RepoConfig) -> Self {
        Self {
            name: r.name.clone(),
            location: path_to_str(&r.location),
            priority: r.priority,
            masters: r.masters.clone(),
            eclass_overrides: r.eclass_overrides.clone(),
            aliases: r.aliases.clone(),
            cache_formats: r.cache_formats.clone(),
            auto_sync: r.auto_sync,
            profile_formats: r.profile_formats.clone(),
            profile_eapi_when_unspecified: r.profile_eapi_when_unspecified.clone(),
            eapis_banned: r.eapis_banned.iter().cloned().collect(),
            sync_type: r.sync_type.clone(),
            sync_uri: r.sync_uri.clone(),
            sync_depth: r.sync_depth,
            clone_depth: r.clone_depth,
            sync_git_verify_commit_signature: r.sync_git_verify_commit_signature,
            sync_rsync_verify_metamanifest: r.sync_rsync_verify_metamanifest,
            sync_rsync_extra_opts: r.sync_rsync_extra_opts.clone(),
            sync_git_clone_extra_opts: r.sync_git_clone_extra_opts.clone(),
            sync_git_pull_extra_opts: r.sync_git_pull_extra_opts.clone(),
            volatile: r.volatile,
            sync_hooks_only_on_change: r.sync_hooks_only_on_change,
            usepkg_exclude: r.usepkg_exclude.clone(),
            usepkg_include: r.usepkg_include.clone(),
        }
    }

    fn into_repo(self) -> RepoConfig {
        RepoConfig {
            name: self.name,
            location: PathBuf::from(self.location),
            priority: self.priority,
            masters: self.masters,
            eclass_overrides: self.eclass_overrides,
            aliases: self.aliases,
            cache_formats: self.cache_formats,
            auto_sync: self.auto_sync,
            profile_formats: self.profile_formats,
            profile_eapi_when_unspecified: self.profile_eapi_when_unspecified,
            eapis_banned: self.eapis_banned.into_iter().collect(),
            sync_type: self.sync_type,
            sync_uri: self.sync_uri,
            sync_depth: self.sync_depth,
            clone_depth: self.clone_depth,
            sync_git_verify_commit_signature: self.sync_git_verify_commit_signature,
            sync_openpgp_key_path: None,
            sync_rsync_verify_metamanifest: self.sync_rsync_verify_metamanifest,
            sync_rsync_extra_opts: self.sync_rsync_extra_opts,
            sync_git_clone_extra_opts: self.sync_git_clone_extra_opts,
            sync_git_pull_extra_opts: self.sync_git_pull_extra_opts,
            sync_user: None,
            volatile: self.volatile,
            sync_hooks_only_on_change: self.sync_hooks_only_on_change,
            usepkg_exclude: self.usepkg_exclude,
            usepkg_include: self.usepkg_include,
        }
    }
}

impl BinrepoConfigDto {
    fn from_binrepo(b: &BinrepoConfig) -> Self {
        Self {
            name: b.name.clone(),
            sync_uri: b.sync_uri.clone(),
            location: b.location.as_deref().map(path_to_str),
            priority: b.priority,
            verify_signature: b.verify_signature,
            frozen: b.frozen,
            getbinpkg_exclude: b.getbinpkg_exclude.clone(),
            getbinpkg_include: b.getbinpkg_include.clone(),
        }
    }

    fn into_binrepo(self) -> BinrepoConfig {
        BinrepoConfig {
            name: self.name,
            sync_uri: self.sync_uri,
            location: self.location.map(PathBuf::from),
            priority: self.priority,
            verify_signature: self.verify_signature,
            frozen: self.frozen,
            getbinpkg_exclude: self.getbinpkg_exclude,
            getbinpkg_include: self.getbinpkg_include,
        }
    }
}

impl PackageSetsDto {
    fn from_sets(s: &PackageSets) -> Self {
        Self {
            system: s.system.clone(),
            profile: s.profile.clone(),
            selected: s.selected.clone(),
            selected_packages: s.selected_packages.clone(),
            world_sets: s.world_sets.clone(),
            world_sets_atoms: s.world_sets_atoms.clone(),
            preserved_rebuild: s
                .preserved_rebuild
                .iter()
                .map(|p| PreservedLibDto {
                    key: p.key.clone(),
                    cpv: p.cpv.clone(),
                    counter: p.counter.clone(),
                    paths: p.paths.clone(),
                })
                .collect(),
            preserved_rebuild_error: s.preserved_rebuild_error.clone(),
            custom: s.custom.clone(),
            custom_set_meta: s
                .custom_set_meta
                .iter()
                .map(|(k, m)| {
                    (
                        k.clone(),
                        StaticSetMetaDto {
                            path: path_to_str(&m.path),
                            greedy: m.greedy,
                            world_candidate: m.world_candidate,
                            creator: m.creator.clone(),
                        },
                    )
                })
                .collect(),
            sets_conf: s.sets_conf.clone(),
            configured_sets: s
                .configured_sets
                .iter()
                .map(|(k, c)| {
                    (
                        k.clone(),
                        ConfiguredSetDto {
                            class: c.class.clone(),
                            fields: c.fields.clone(),
                        },
                    )
                })
                .collect(),
            multiset_configs: s
                .multiset_configs
                .iter()
                .map(|(k, c)| {
                    (
                        k.clone(),
                        ConfiguredSetDto {
                            class: c.class.clone(),
                            fields: c.fields.clone(),
                        },
                    )
                })
                .collect(),
        }
    }

    fn into_sets(self) -> PackageSets {
        PackageSets {
            system: self.system,
            profile: self.profile,
            selected: self.selected,
            selected_packages: self.selected_packages,
            world_sets: self.world_sets,
            world_sets_atoms: self.world_sets_atoms,
            preserved_rebuild: self
                .preserved_rebuild
                .into_iter()
                .map(|p| PreservedLib {
                    key: p.key,
                    cpv: p.cpv,
                    counter: p.counter,
                    paths: p.paths,
                })
                .collect(),
            preserved_rebuild_error: self.preserved_rebuild_error,
            custom: self.custom,
            custom_set_meta: self
                .custom_set_meta
                .into_iter()
                .map(|(k, m)| {
                    (
                        k,
                        StaticSetMeta {
                            path: PathBuf::from(m.path),
                            greedy: m.greedy,
                            world_candidate: m.world_candidate,
                            creator: m.creator,
                        },
                    )
                })
                .collect(),
            sets_conf: self.sets_conf,
            configured_sets: self
                .configured_sets
                .into_iter()
                .map(|(k, c)| {
                    (
                        k,
                        ConfiguredSet {
                            class: c.class,
                            fields: c.fields,
                        },
                    )
                })
                .collect(),
            multiset_configs: self
                .multiset_configs
                .into_iter()
                .map(|(k, c)| {
                    (
                        k,
                        ConfiguredSet {
                            class: c.class,
                            fields: c.fields,
                        },
                    )
                })
                .collect(),
        }
    }
}

impl UpdateEntryDto {
    fn from_entry(e: &UpdateEntry) -> Self {
        match e {
            UpdateEntry::Move { old, new } => Self::Move {
                old: old.to_string(),
                new: new.to_string(),
            },
            UpdateEntry::SlotMove {
                atom,
                old_slot,
                new_slot,
            } => Self::SlotMove {
                atom: atom.to_string(),
                old_slot: old_slot.to_string(),
                new_slot: new_slot.to_string(),
            },
        }
    }

    fn into_entry(self) -> Result<UpdateEntry, StoreError> {
        match self {
            Self::Move { old, new } => Ok(UpdateEntry::Move {
                old: parse_cpn(&old, "updates.move.old")?,
                new: parse_cpn(&new, "updates.move.new")?,
            }),
            Self::SlotMove {
                atom,
                old_slot,
                new_slot,
            } => Ok(UpdateEntry::SlotMove {
                atom: Box::new(parse_atom(&atom, "updates.slotmove.atom")?),
                old_slot: parse_slot(&old_slot, "updates.slotmove.old_slot")?,
                new_slot: parse_slot(&new_slot, "updates.slotmove.new_slot")?,
            }),
        }
    }
}
