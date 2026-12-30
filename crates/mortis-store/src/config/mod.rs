//! Portage configuration, cascading profile DAG, `/etc/portage/*` user rules,
//! `repos.conf` / `binrepos.conf`, license groups, mirrors, and package sets.

pub(crate) mod parse;
mod paths;
mod pkg_env;
mod profile;
pub(crate) mod python;
mod repos;
mod set_plugin;
mod sets;
mod shell;
mod updates;

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use crate::StoreError;

pub use parse::{PreservedLib, parse_logical_lines};
use parse::{grab_file, is_env_blacklisted, is_host_portage_var, parse_ro_distdirs};
pub(crate) use paths::join_under;
use paths::{
    add_portdir_to_expand_map, build_builtin_expand_map, join_eroot, load_env_files,
    load_make_conf, load_make_globals, load_token_map, normalize_root_path, resolve_eprefix,
    resolve_eprefix_layered, resolve_global_config, resolve_gpg_dir,
};
use pkg_env::promote_global_package_env;
pub use pkg_env::{
    DEFAULT_FETCH_RESUME_MIN_SIZE, GLOBAL_ONLY_VARS, apply_incremental_paths, is_global_only_var,
    parse_fetch_resume_min_size,
};
use profile::{
    collect_package_provided, collect_profile_only_vars, load_profiles, load_repo_profile_rules,
    merge_effective_vars, parse_pair_rules,
};
use repos::{apply_portage_rsync_extra_opts, load_binrepos_conf, load_repos_conf};
pub use set_plugin::{PortageSetExpander, SetPluginExpander};
pub use sets::discover_set_names;
use sets::load_sets;
pub use updates::{RepoUpdates, UpdateEntry};

/// Portage incremental variables (`portage/const.py` `INCREMENTALS`).
pub const INCREMENTALS: [&str; 13] = [
    "ACCEPT_KEYWORDS",
    "CONFIG_PROTECT",
    "CONFIG_PROTECT_MASK",
    "ENV_UNSET",
    "FEATURES",
    "IUSE_IMPLICIT",
    "PROFILE_ONLY_VARIABLES",
    "USE",
    "USE_EXPAND",
    "USE_EXPAND_HIDDEN",
    "USE_EXPAND_IMPLICIT",
    "USE_EXPAND_UNPREFIXED",
    "ACCEPT_LICENSE",
];

/// Default `USE_ORDER` when `make.globals` does not set one.
pub const DEFAULT_USE_ORDER: &str = "env:pkg:conf:defaults:pkginternal:features:repo:env.d";

/// Roots and overrides for [`PortageConfig::load`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadOptions {
    /// Configuration root (`PORTAGE_CONFIGROOT`), default `/`.
    pub config_root: PathBuf,
    /// Target filesystem root (`ROOT` for VDB and `/var/lib/portage`), default `/`.
    /// When left empty (see [`LoadOptions::with_unset_root`]), `PortageConfig::load`
    /// honors `ROOT` from `make.conf` if set, falling back to `/`.
    pub root: PathBuf,
    /// Explicit repository location overrides (`repo_name -> location`).
    pub repo_overrides: Vec<(String, PathBuf)>,
    /// Process-environment variable overrides (highest precedence in `USE_ORDER`).
    pub env_overrides: BTreeMap<String, String>,
}

impl Default for LoadOptions {
    fn default() -> Self {
        Self {
            config_root: PathBuf::from("/"),
            root: PathBuf::from("/"),
            repo_overrides: Vec::new(),
            env_overrides: BTreeMap::new(),
        }
    }
}

impl LoadOptions {
    /// Populates `env_overrides` with Portage process-environment variables
    /// (`USE`, `ACCEPT_KEYWORDS`, `ACCEPT_LICENSE`, `FEATURES`, `INSTALL_MASK`,
    /// `PKG_INSTALL_MASK`, `DISTDIR`, `PKGDIR`, `PORTAGE_BINHOST`,
    /// `EMERGE_DEFAULT_OPTS`, `EPREFIX`, `PORTAGE_REPOSITORIES`,
    /// `PORTAGE_RSYNC_EXTRA_OPTS`, `CARGO_BUILD_JOBS`, plus arbitrary
    /// `USE_EXPAND` variables such as `INPUT_DEVICES`, `LLVM_TARGETS`,
    /// `GRUB_PLATFORMS`, `VIDEO_CARDS`, `PYTHON_TARGETS`, etc.), while
    /// excluding Portage's internal env blacklist, ambient OS/session
    /// variables, and safely skipping any non-UTF-8 entries via `vars_os()`.
    pub fn with_host_env(self) -> Self {
        self.with_env_pairs(std::env::vars_os())
    }

    /// Marks `ROOT` as not explicitly supplied via CLI or environment, allowing
    /// `make.conf`'s `ROOT` variable to take effect (falling back to `/` when
    /// unset in `make.conf`).
    pub fn with_unset_root(mut self) -> Self {
        self.root = PathBuf::new();
        self
    }

    pub(crate) fn with_env_pairs<K, V>(mut self, pairs: impl IntoIterator<Item = (K, V)>) -> Self
    where
        K: Into<OsString>,
        V: Into<OsString>,
    {
        for (raw_key, raw_val) in pairs {
            let key_os = raw_key.into();
            let Some(key) = key_os.to_str() else {
                continue;
            };
            if !is_host_portage_var(key) {
                continue;
            }
            let val_os = raw_val.into();
            let Some(val) = val_os.to_str() else {
                continue;
            };
            self.env_overrides.insert(key.to_owned(), val.to_owned());
        }
        self
    }
}

/// One ebuild repository from `repos.conf` + `<repo>/metadata/layout.conf`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoConfig {
    /// Repository name (`[section]` or `profiles/repo_name`).
    pub name: String,
    /// Repository root directory on disk.
    pub location: PathBuf,
    /// Priority (higher wins; default `0`, main repo `-1000` if unset).
    pub priority: i32,
    /// Master repository names from `metadata/layout.conf` or `repos.conf`.
    pub masters: Vec<String>,
    /// Eclass override repository names from `repos.conf` `eclass-overrides`.
    pub eclass_overrides: Vec<String>,
    /// Repository aliases from `metadata/layout.conf` and `repos.conf` `aliases`.
    pub aliases: Vec<String>,
    /// Metadata cache formats declared in `metadata/layout.conf` `cache-formats`.
    pub cache_formats: Vec<String>,
    /// `auto-sync` flag.
    pub auto_sync: bool,
    /// `profile-formats` from `metadata/layout.conf`.
    pub profile_formats: Vec<String>,
    /// `profile_eapi_when_unspecified` from `metadata/layout.conf` (or EAPI 9+ `<repo>/profiles/eapi`).
    pub profile_eapi_when_unspecified: Option<String>,
    /// Banned EAPI strings from `metadata/layout.conf` `eapis-banned`.
    pub eapis_banned: BTreeSet<String>,
    /// Sync backend type (`sync-type`, e.g. `git`, `rsync`, `webrsync`).
    pub sync_type: Option<String>,
    /// Upstream sync URI (`sync-uri`).
    pub sync_uri: Option<String>,
    /// History depth for incremental syncs (`sync-depth`, falling back to `clone-depth`).
    pub sync_depth: Option<u32>,
    /// History depth for initial clones (`clone-depth`).
    pub clone_depth: Option<u32>,
    /// Whether git commit signatures should be verified (`sync-git-verify-commit-signature`).
    pub sync_git_verify_commit_signature: Option<bool>,
    /// OpenPGP key path for sync verification (`sync-openpgp-key-path`).
    pub sync_openpgp_key_path: Option<PathBuf>,
    /// Whether rsync MetaManifest verification is enabled (`sync-rsync-verify-metamanifest`).
    pub sync_rsync_verify_metamanifest: Option<bool>,
    /// Quote-split extra options passed to rsync (`sync-rsync-extra-opts`).
    pub sync_rsync_extra_opts: Vec<String>,
    /// Quote-split extra options passed to `git clone` (`sync-git-clone-extra-opts`).
    pub sync_git_clone_extra_opts: Vec<String>,
    /// Quote-split extra options passed to `git pull` (`sync-git-pull-extra-opts`).
    pub sync_git_pull_extra_opts: Vec<String>,
    /// Optional user/group specifier for sync operations (`sync-user`).
    pub sync_user: Option<String>,
    /// Whether the repository may contain local user edits (`volatile`).
    pub volatile: Option<bool>,
    /// Whether post-sync hooks only run when the repository changed (`sync-hooks-only-on-change`).
    pub sync_hooks_only_on_change: bool,
    /// Package atoms excluded from binpkg usage for this repo (`repos.conf` `usepkg-exclude`).
    pub usepkg_exclude: Vec<String>,
    /// Package atoms explicitly included for binpkg usage for this repo (`repos.conf` `usepkg-include`).
    pub usepkg_include: Vec<String>,
}

impl Default for RepoConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            location: PathBuf::new(),
            priority: 0,
            masters: Vec::new(),
            eclass_overrides: Vec::new(),
            aliases: Vec::new(),
            cache_formats: Vec::new(),
            auto_sync: true,
            profile_formats: Vec::new(),
            profile_eapi_when_unspecified: None,
            eapis_banned: BTreeSet::new(),
            sync_type: None,
            sync_uri: None,
            sync_depth: None,
            clone_depth: None,
            sync_git_verify_commit_signature: None,
            sync_openpgp_key_path: None,
            sync_rsync_verify_metamanifest: None,
            sync_rsync_extra_opts: Vec::new(),
            sync_git_clone_extra_opts: Vec::new(),
            sync_git_pull_extra_opts: Vec::new(),
            sync_user: None,
            volatile: None,
            sync_hooks_only_on_change: false,
            usepkg_exclude: Vec::new(),
            usepkg_include: Vec::new(),
        }
    }
}

/// One binary package host from `binrepos.conf` or `PORTAGE_BINHOST`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BinrepoConfig {
    /// Binhost name (section name or MD5 of `sync_uri`).
    pub name: String,
    /// Base URI (`sync-uri`, trailing slash stripped).
    pub sync_uri: String,
    /// Local cache location (e.g. `/var/cache/binhost/<name>`), if any.
    pub location: Option<PathBuf>,
    /// Priority (higher preferred).
    pub priority: i32,
    /// Tri-state `verify-signature` (`Some(true)` = required, `Some(false)` = ignore,
    /// `None` = unset / if-present, including `PORTAGE_BINHOST`).
    pub verify_signature: Option<bool>,
    /// Whether remote index refresh is frozen.
    pub frozen: bool,
    /// Package atoms excluded from remote binpkg usage for this binrepo (`getbinpkg-exclude`).
    pub getbinpkg_exclude: Vec<String>,
    /// Package atoms explicitly included for remote binpkg usage for this binrepo (`getbinpkg-include`).
    pub getbinpkg_include: Vec<String>,
}

/// One directory in the cascading `make.profile` DAG (or `/etc/portage/profile`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProfileNode {
    /// Directory path.
    pub path: PathBuf,
    /// Effective profile EAPI (from `eapi` file or repo `profile_eapi_when_unspecified`).
    pub eapi: String,
    /// Owning repository name, when inside a known repository.
    pub repo: Option<String>,
    /// `true` strictly for user configuration (`/etc/portage/profile` without
    /// an explicit `eapi` file), enabling `USE_EXPAND:` colon syntax.
    pub user_config: bool,
    /// Variables set in this node's `make.defaults`.
    pub make_defaults: BTreeMap<String, String>,
    /// Raw lines from `packages` (`*atom`, `-*atom`, `atom`, `-atom`).
    pub packages: Vec<String>,
    /// Lines from `package.provided`.
    pub package_provided: Vec<String>,
    /// Lines from `package.mask` (including `-atom` profile unmasks).
    pub package_mask: Vec<String>,
    /// Lines from `package.unmask` (including `-atom` profile cancellations).
    pub package_unmask: Vec<String>,
    /// `(atom, flags)` lines from `package.use`.
    pub package_use: Vec<(String, Vec<String>)>,
    /// EAPI 9+ tokens from `use.stable`.
    pub use_stable: Vec<String>,
    /// EAPI 9+ `(atom, flags)` lines from `package.use.stable`.
    pub package_use_stable: Vec<(String, Vec<String>)>,
    /// `(atom, flags)` lines from `package.use.mask`.
    pub package_use_mask: Vec<(String, Vec<String>)>,
    /// `(atom, flags)` lines from `package.use.force`.
    pub package_use_force: Vec<(String, Vec<String>)>,
    /// `(atom, flags)` lines from `package.use.stable.mask`.
    pub package_use_stable_mask: Vec<(String, Vec<String>)>,
    /// `(atom, flags)` lines from `package.use.stable.force`.
    pub package_use_stable_force: Vec<(String, Vec<String>)>,
    /// `(atom, keywords)` lines from `<profile>/package.keywords` (modifies ebuild `KEYWORDS`).
    pub package_keywords: Vec<(String, Vec<String>)>,
    /// `(atom, keywords)` lines from `<profile>/package.accept_keywords`.
    pub package_accept_keywords: Vec<(String, Vec<String>)>,
    /// `(atom, licenses)` lines from `<profile>/package.license` (`profile-license`).
    pub package_license: Vec<(String, Vec<String>)>,
    /// Tokens from `use.mask`.
    pub use_mask: Vec<String>,
    /// Tokens from `use.force`.
    pub use_force: Vec<String>,
    /// Tokens from `use.stable.mask`.
    pub use_stable_mask: Vec<String>,
    /// Tokens from `use.stable.force`.
    pub use_stable_force: Vec<String>,
}

/// Repository-wide `profiles/` mask and USE rules for one repository.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RepoProfileRules {
    /// Repository name.
    pub repo: String,
    /// `<repo>/profiles/make.defaults` variables.
    pub make_defaults: BTreeMap<String, String>,
    /// `<repo>/profiles/package.mask`.
    pub package_mask: Vec<String>,
    /// `<repo>/profiles/package.unmask`.
    pub package_unmask: Vec<String>,
    /// `<repo>/profiles/use.mask`.
    pub use_mask: Vec<String>,
    /// `<repo>/profiles/use.force`.
    pub use_force: Vec<String>,
    /// `<repo>/profiles/use.stable.mask`.
    pub use_stable_mask: Vec<String>,
    /// `<repo>/profiles/use.stable.force`.
    pub use_stable_force: Vec<String>,
    /// `<repo>/profiles/package.use`.
    pub package_use: Vec<(String, Vec<String>)>,
    /// EAPI 9+ `<repo>/profiles/use.stable`.
    pub use_stable: Vec<String>,
    /// EAPI 9+ `<repo>/profiles/package.use.stable`.
    pub package_use_stable: Vec<(String, Vec<String>)>,
    /// `<repo>/profiles/package.use.mask`.
    pub package_use_mask: Vec<(String, Vec<String>)>,
    /// `<repo>/profiles/package.use.force`.
    pub package_use_force: Vec<(String, Vec<String>)>,
    /// `<repo>/profiles/package.use.stable.mask`.
    pub package_use_stable_mask: Vec<(String, Vec<String>)>,
    /// `<repo>/profiles/package.use.stable.force`.
    pub package_use_stable_force: Vec<(String, Vec<String>)>,
}

/// One parsed package set definition from `/usr/share/portage/config/sets/*.conf`,
/// `<repo>/sets.conf`, or `/etc/portage/sets.conf`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfiguredSet {
    /// Portage set class path (e.g. `portage.sets.dbapi.OwnerSet`,
    /// `portage.sets.dbapi.VariableSet`, `smartliverebuild.sets.SmartLiveRebuildSet`).
    pub class: String,
    /// Lowercased INI option fields for this set (e.g. `variable`, `includes`,
    /// `excludes`, `excludes_output`, `files`, `exclude-files`, `world-candidate`).
    pub fields: BTreeMap<String, String>,
}

/// Resolved Portage sets (`@system`, `@profile`, `@selected`, `@world`,
/// `@preserved-rebuild`, `/etc/portage/sets/`, `/usr/share/portage/config/sets/`,
/// and `/etc/portage/sets.conf`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PackageSets {
    /// `@system`: `*atom` entries from cascading `packages` (minus `-*atom`).
    pub system: Vec<String>,
    /// `@profile`: EAPI 7+ bare `atom` entries from cascading `packages` (minus `-atom`).
    pub profile: Vec<String>,
    /// `@selected`: atoms from `/var/lib/portage/world` plus expanded custom `world_sets`.
    pub selected: Vec<String>,
    /// `@selected-packages`: strictly atoms from `/var/lib/portage/world`.
    pub selected_packages: Vec<String>,
    /// Set names (without `@`) listed in `/var/lib/portage/world_sets`.
    pub world_sets: Vec<String>,
    /// Atoms expanded from custom sets listed in `/var/lib/portage/world_sets`.
    pub world_sets_atoms: Vec<String>,
    /// Entries from `/var/lib/portage/preserved_libs_registry`.
    pub preserved_rebuild: Vec<PreservedLib>,
    /// Non-fatal read error (such as `PermissionDenied`) encountered while
    /// reading `/var/lib/portage/preserved_libs_registry`, recorded here for
    /// lazy reporting only when `@preserved-rebuild` is explicitly queried.
    pub preserved_rebuild_error: Option<String>,
    /// Static file sets from `/etc/portage/sets/<name>`.
    pub custom: BTreeMap<String, Vec<String>>,
    /// Parsed `/etc/portage/sets.conf` sections.
    pub sets_conf: BTreeMap<String, BTreeMap<String, String>>,
    /// Merged configured sets from global `sets/*.conf`, repo `sets.conf`,
    /// and `/etc/portage/sets.conf` (excluding `multiset = true` sections such
    /// as `[usersets]`).
    pub configured_sets: BTreeMap<String, ConfiguredSet>,
}

impl PackageSets {
    /// `@world` = `@system ∪ @profile ∪ @selected` in deterministic order.
    pub fn world_atoms(&self) -> Vec<String> {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for atom in self
            .system
            .iter()
            .chain(&self.profile)
            .chain(&self.selected_packages)
            .chain(&self.world_sets_atoms)
            .chain(&self.selected)
        {
            if seen.insert(atom.as_str()) {
                out.push(atom.clone());
            }
        }
        out
    }
}

/// Complete resolved Portage configuration snapshot.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PortageConfig {
    /// Configuration root (`PORTAGE_CONFIGROOT`).
    pub config_root: PathBuf,
    /// Target filesystem root (`ROOT`).
    pub root: PathBuf,
    /// Explicit build-host root (`BROOT`) override; when `None`, cross-root
    /// detection derives host `BROOT` from `/` plus any host Prefix offset.
    pub broot: Option<PathBuf>,
    /// Gentoo Prefix offset (`EPREFIX` / `PORTAGE_OVERRIDE_EPREFIX`, empty when unset).
    pub eprefix: String,
    /// Default main repository name from `[DEFAULT] main-repo`.
    pub main_repo: String,
    /// Active repositories in priority order (lowest first, highest last).
    pub repos: Vec<RepoConfig>,
    /// Configured binary package hosts.
    pub binrepos: Vec<BinrepoConfig>,
    /// Variables parsed from `make.globals`.
    pub make_globals: BTreeMap<String, String>,
    /// Variables parsed from `make.conf` (file or directory).
    pub make_conf: BTreeMap<String, String>,
    /// Process-environment overrides supplied in [`LoadOptions`].
    pub env_overrides: BTreeMap<String, String>,
    /// Effective merged configuration variables (non-incremental + stacked
    /// incrementals).
    pub vars: BTreeMap<String, String>,
    /// Cascading profile nodes (parents first, `/etc/portage/profile` last).
    pub profiles: Vec<ProfileNode>,
    /// Repository-level `profiles/*` rules for each active repo.
    pub repo_rules: Vec<RepoProfileRules>,
    /// `/etc/portage/package.use`.
    pub user_package_use: Vec<(String, Vec<String>)>,
    /// `/etc/portage/package.mask`.
    pub user_package_mask: Vec<String>,
    /// `/etc/portage/package.unmask`.
    pub user_package_unmask: Vec<String>,
    /// `/etc/portage/package.accept_keywords`.
    pub user_package_keywords: Vec<(String, Vec<String>)>,
    /// `/etc/portage/package.license`.
    pub user_package_license: Vec<(String, Vec<String>)>,
    /// `/etc/portage/package.properties`.
    pub user_package_properties: Vec<(String, Vec<String>)>,
    /// `/etc/portage/package.accept_restrict`.
    pub user_package_accept_restrict: Vec<(String, Vec<String>)>,
    /// `/etc/portage/package.env` (`(atom, env_file_names)`).
    pub user_package_env: Vec<(String, Vec<String>)>,
    /// Parsed `/etc/portage/env/<relpath>` files.
    pub env_files: BTreeMap<String, BTreeMap<String, String>>,
    /// Cascaded `package.provided` CPV strings from all profiles.
    pub package_provided: Vec<String>,
    /// Merged `profiles/license_groups` across active repos.
    pub license_groups: BTreeMap<String, Vec<String>>,
    /// Merged `profiles/thirdpartymirrors` across active repos.
    pub thirdparty_mirrors: BTreeMap<String, Vec<String>>,
    /// User mirrors from `/etc/portage/mirrors` (`name -> urls`).
    pub custom_mirrors: BTreeMap<String, Vec<String>>,
    /// `local` entries from `/etc/portage/mirrors` (always eligible).
    pub local_mirrors: Vec<String>,
    /// `GENTOO_MIRRORS` entries (trailing slash stripped).
    pub gentoo_mirrors: Vec<String>,
    /// `DISTDIR`.
    pub distdir: PathBuf,
    /// Read-only distfile search directories (`PORTAGE_RO_DISTDIRS`).
    pub ro_distdirs: Vec<PathBuf>,
    /// `PKGDIR`.
    pub pkgdir: PathBuf,
    /// GnuPG home (`BINPKG_GPG_VERIFY_GPG_HOME` / `PORTAGE_GPG_DIR`).
    pub gpg_dir: Option<PathBuf>,
    /// Active `FEATURES` set.
    pub features: BTreeSet<String>,
    /// Split `EMERGE_DEFAULT_OPTS` tokens.
    pub emerge_default_opts: Vec<String>,
    /// Sets (`@system`, `@profile`, `@selected`, `@world`, `@preserved-rebuild`).
    pub sets: PackageSets,
    /// Parsed `<repo>/profiles/updates/*` (`move`/`slotmove`) history across all
    /// configured repositories (used for repo-unqualified atoms such as `@world`).
    pub updates: RepoUpdates,
    /// Per-repository `profiles/updates/*` entries keyed by canonical repo name;
    /// query via [`Self::updates_for_repo`] for repo + direct-master scoping.
    pub repo_updates: BTreeMap<String, RepoUpdates>,
    /// Non-fatal diagnostics collected during loading.
    pub warnings: Vec<String>,
}

impl PortageConfig {
    /// Loads a full Portage configuration rooted at `opts.config_root` / `opts.root`.
    pub fn load(opts: &LoadOptions) -> Result<Self, StoreError> {
        for var in ["DISTDIR", "PKGDIR", "PORTAGE_TMPDIR"] {
            if opts
                .env_overrides
                .get(var)
                .is_some_and(|v| v.trim().is_empty())
            {
                return Err(StoreError::Parse {
                    what: format!("environment variable {var}"),
                    line: None,
                    reason: format!("{var} is explicitly set to empty"),
                });
            }
        }

        let mut warnings = Vec::new();
        let config_root = normalize_root_path(&opts.config_root);
        let etc_portage = join_under(&config_root, "etc/portage");

        let (root_explicit, initial_root) = if !opts.root.as_os_str().is_empty() {
            (true, normalize_root_path(&opts.root))
        } else if let Some(raw) = opts.env_overrides.get("ROOT") {
            (true, normalize_root_path(Path::new(raw.trim())))
        } else {
            (false, PathBuf::from("/"))
        };

        let env_eprefix = resolve_eprefix(&opts.env_overrides, &BTreeMap::new());
        let prelim_expand = build_builtin_expand_map(
            &config_root,
            &initial_root,
            &env_eprefix,
            &opts.env_overrides,
        );
        let (mut make_globals, used_local_make_globals) = load_make_globals(
            &config_root,
            Path::new("/usr/share/portage/config/make.globals"),
            &prelim_expand,
        )?;

        let prelim_eprefix = resolve_eprefix(&opts.env_overrides, &make_globals);
        let effective_root = if root_explicit {
            initial_root.clone()
        } else {
            let mut peek_scope = prelim_expand.clone();
            peek_scope.extend(make_globals.iter().map(|(k, v)| (k.clone(), v.clone())));
            let peek_conf = load_make_conf(&config_root, &etc_portage, &peek_scope)?;
            match peek_conf
                .get("ROOT")
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
            {
                Some(raw) => normalize_root_path(Path::new(raw)),
                None => initial_root.clone(),
            }
        };

        let mut base_expand = build_builtin_expand_map(
            &config_root,
            &effective_root,
            &prelim_eprefix,
            &opts.env_overrides,
        );
        if effective_root != initial_root || prelim_eprefix != env_eprefix {
            let (reloaded, _) = load_make_globals(
                &config_root,
                Path::new("/usr/share/portage/config/make.globals"),
                &base_expand,
            )?;
            make_globals = reloaded;
        }

        let effective_opts = LoadOptions {
            config_root: config_root.clone(),
            root: effective_root.clone(),
            repo_overrides: opts.repo_overrides.clone(),
            env_overrides: opts.env_overrides.clone(),
        };
        let prelim_eroot = join_eroot(&effective_root, &prelim_eprefix);
        let loaded_repos = load_repos_conf(
            &effective_opts,
            &etc_portage,
            Path::new("/usr/share/portage/config/repos.conf"),
            &prelim_eprefix,
            &prelim_eroot,
            None,
            false,
            &mut warnings,
        )?;
        let main_repo = loaded_repos.main_repo;
        let mut repos = loaded_repos.repos;
        add_portdir_to_expand_map(&mut base_expand, &main_repo, &repos);

        let mut globals_expand = base_expand.clone();
        globals_expand.extend(make_globals.iter().map(|(k, v)| (k.clone(), v.clone())));

        let profiles = load_profiles(
            &effective_opts,
            &etc_portage,
            &repos,
            &globals_expand,
            &mut warnings,
        )?;
        let profile_only_vars = collect_profile_only_vars(&make_globals, &profiles);

        // Stack non-`USE` `INCREMENTALS` across `make.globals` and cascading
        // profiles on top of built-in location/repo vars so `make.conf`
        // expansions like `DISTDIR="${EPREFIX}/..."` and `FEATURES="${FEATURES} test"`
        // see both built-ins and stacked profile defaults (Portage `config.py`).
        let mut defaults_scope = base_expand.clone();
        defaults_scope.extend(merge_effective_vars(
            &make_globals,
            &profiles,
            &BTreeMap::new(),
            &BTreeMap::new(),
        ));
        // Prevent `USE="${USE} ..."` in make.conf from pulling a child
        // profile's `-*` into the conf layer and wiping parent/pkginternal USE.
        defaults_scope.remove("USE");
        let mut make_conf = load_make_conf(&config_root, &etc_portage, &defaults_scope)?;
        // Per Portage `config.py:722-754`, strip `__*` local vars, blacklisted
        // vars, and `PROFILE_ONLY_VARIABLES` from user `make.conf` and `env`.
        make_conf.retain(|k, _| {
            !k.starts_with("__") && !profile_only_vars.contains(k) && !is_env_blacklisted(k)
        });

        // Load `package.env` + `/etc/portage/env/*` before `merge_effective_vars`
        // so exact `*/*` entries are promoted into `make_conf` (`conf` layer,
        // Portage `config.py:884-908`).
        let mut user_package_env = parse_pair_rules(&etc_portage.join("package.env"), true)?;
        let build_env_file_scope = |mc: &BTreeMap<String, String>| {
            let mut scope = base_expand.clone();
            scope.extend(merge_effective_vars(
                &make_globals,
                &profiles,
                mc,
                &BTreeMap::new(),
            ));
            if let Some(u) = mc.get("USE") {
                scope.insert("USE".to_owned(), u.clone());
            } else {
                scope.remove("USE");
            }
            scope
        };
        let env_file_scope = build_env_file_scope(&make_conf);
        let mut env_files = load_env_files(
            &etc_portage.join("env"),
            &env_file_scope,
            &profile_only_vars,
        )?;
        if promote_global_package_env(&mut user_package_env, &env_files, &mut make_conf)
            && !user_package_env.is_empty()
        {
            let refreshed = build_env_file_scope(&make_conf);
            env_files = load_env_files(&etc_portage.join("env"), &refreshed, &profile_only_vars)?;
        }

        let eprefix =
            resolve_eprefix_layered(&opts.env_overrides, &make_conf, &profiles, &make_globals);
        let mut env_overrides = opts.env_overrides.clone();
        env_overrides.retain(|k, _| !profile_only_vars.contains(k) && !is_env_blacklisted(k));

        let mut vars = merge_effective_vars(&make_globals, &profiles, &make_conf, &env_overrides);
        if !eprefix.is_empty() {
            vars.insert("EPREFIX".to_owned(), eprefix.clone());
        }
        apply_portage_rsync_extra_opts(
            &mut repos,
            &loaded_repos.explicit_rsync_opts,
            vars.get("PORTAGE_RSYNC_EXTRA_OPTS").map(String::as_str),
            &mut warnings,
        );
        let eroot = join_eroot(&effective_root, &eprefix);
        let binrepos = load_binrepos_conf(
            &effective_opts,
            &etc_portage,
            Path::new("/usr/share/portage/config/binrepos.conf"),
            &eprefix,
            &eroot,
            &vars,
            &mut warnings,
        )?;

        let mut repo_rules = Vec::new();
        let mut license_groups = BTreeMap::new();
        let mut thirdparty_mirrors = BTreeMap::new();
        let mut update_entries = Vec::new();
        let mut repo_updates = BTreeMap::new();
        for repo in &repos {
            repo_rules.push(load_repo_profile_rules(
                repo,
                &globals_expand,
                &profile_only_vars,
                &mut warnings,
            )?);
            load_token_map(
                &repo.location.join("profiles/license_groups"),
                &mut license_groups,
            )?;
            load_token_map(
                &repo.location.join("profiles/thirdpartymirrors"),
                &mut thirdparty_mirrors,
            )?;
            let per_repo = RepoUpdates::load_repo_dir(&repo.location.join("profiles/updates"))?;
            update_entries.extend(per_repo.iter().cloned());
            if !per_repo.is_empty() {
                repo_updates.insert(repo.name.clone(), RepoUpdates { entries: per_repo });
            }
        }
        // Per Portage `LicenseManager.py:24-27`, also load profile-dir and
        // `/etc/portage/license_groups`.
        for node in &profiles {
            load_token_map(&node.path.join("license_groups"), &mut license_groups)?;
        }
        load_token_map(&etc_portage.join("license_groups"), &mut license_groups)?;
        let updates = RepoUpdates {
            entries: update_entries,
        };

        let user_package_use = parse_pair_rules(&etc_portage.join("package.use"), true)?;
        let user_package_mask = grab_file(&etc_portage.join("package.mask"), true)?;
        let user_package_unmask = grab_file(&etc_portage.join("package.unmask"), true)?;
        // Per Portage `KeywordsManager.py:72-99`, load legacy `/etc/portage/package.keywords`
        // before `/etc/portage/package.accept_keywords`.
        let mut user_package_keywords =
            parse_pair_rules(&etc_portage.join("package.keywords"), true)?;
        user_package_keywords.extend(parse_pair_rules(
            &etc_portage.join("package.accept_keywords"),
            true,
        )?);
        let user_package_license = parse_pair_rules(&etc_portage.join("package.license"), true)?;
        let user_package_properties =
            parse_pair_rules(&etc_portage.join("package.properties"), true)?;
        let user_package_accept_restrict =
            parse_pair_rules(&etc_portage.join("package.accept_restrict"), true)?;

        let mut custom_mirrors = BTreeMap::new();
        load_token_map(&etc_portage.join("mirrors"), &mut custom_mirrors)?;
        let local_mirrors = custom_mirrors
            .get("local")
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .map(|u| u.trim_end_matches('/').to_owned())
            .collect();
        let gentoo_mirrors = vars
            .get("GENTOO_MIRRORS")
            .map(|s| {
                s.split_whitespace()
                    .map(|u| u.trim_end_matches('/').to_owned())
                    .collect()
            })
            .unwrap_or_default();

        let distdir = PathBuf::from(
            vars.get("DISTDIR")
                .map(String::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("/var/cache/distfiles"),
        );
        let ro_distdirs = vars
            .get("PORTAGE_RO_DISTDIRS")
            .map(|s| parse_ro_distdirs(s))
            .unwrap_or_default();
        let pkgdir = PathBuf::from(
            vars.get("PKGDIR")
                .map(String::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("/var/cache/binpkgs"),
        );
        let gpg_dir = resolve_gpg_dir(
            &config_root,
            &etc_portage,
            &env_overrides,
            &make_conf,
            &profiles,
            &make_globals,
            used_local_make_globals,
        );
        let features = vars
            .get("FEATURES")
            .map(|s| s.split_whitespace().map(str::to_owned).collect())
            .unwrap_or_default();
        let emerge_default_opts = vars
            .get("EMERGE_DEFAULT_OPTS")
            .map(|s| s.split_whitespace().map(str::to_owned).collect())
            .unwrap_or_default();
        let package_provided = collect_package_provided(&profiles);
        let sets = load_sets(
            &config_root,
            &effective_root,
            &eprefix,
            &eroot,
            &etc_portage,
            &repos,
            &profiles,
            &mut warnings,
        )?;

        Ok(Self {
            config_root,
            root: effective_root,
            broot: None,
            eprefix,
            main_repo,
            repos,
            binrepos,
            make_globals,
            make_conf,
            env_overrides,
            vars,
            profiles,
            repo_rules,
            user_package_use,
            user_package_mask,
            user_package_unmask,
            user_package_keywords,
            user_package_license,
            user_package_properties,
            user_package_accept_restrict,
            user_package_env,
            env_files,
            package_provided,
            license_groups,
            thirdparty_mirrors,
            custom_mirrors,
            local_mirrors,
            gentoo_mirrors,
            distdir,
            ro_distdirs,
            pkgdir,
            gpg_dir,
            features,
            emerge_default_opts,
            sets,
            updates,
            repo_updates,
            warnings,
        })
    }

    /// Returns `profiles/updates` scoped to `repo` plus its direct (non-transitive)
    /// `masters` (`[direct masters..., repo]`), preventing unrelated overlays'
    /// moves/slotmoves from leaking across repositories.
    ///
    /// When `repo` is `None` or empty (e.g. unqualified `@world` atoms), or when
    /// `repo_updates` was not populated (synthetic unit tests), returns
    /// `self.updates`.
    pub fn updates_for_repo(&self, repo: Option<&str>) -> RepoUpdates {
        let Some(name) = repo.filter(|r| !r.is_empty()) else {
            return self.updates.clone();
        };
        if self.repo_updates.is_empty() {
            return self.updates.clone();
        }
        if let Some(rc) = self.repo(name) {
            return RepoUpdates::scoped_for_repo(&self.repo_updates, &rc.masters, &rc.name);
        }
        self.repo_updates.get(name).cloned().unwrap_or_default()
    }

    /// Returns effective `EROOT` (`<root>/<eprefix>` when `eprefix` or
    /// `vars["EPREFIX"]` is non-empty, otherwise `root`).
    pub fn eroot(&self) -> PathBuf {
        let eprefix = if !self.eprefix.is_empty() {
            self.eprefix.as_str()
        } else {
            self.vars.get("EPREFIX").map(String::as_str).unwrap_or("")
        };
        join_eroot(&self.root, eprefix)
    }

    /// Looks up a configured repository by canonical name or alias.
    pub fn repo(&self, name: &str) -> Option<&RepoConfig> {
        self.repos.iter().find(|r| r.name == name).or_else(|| {
            self.repos
                .iter()
                .find(|r| r.aliases.iter().any(|a| a == name))
        })
    }

    /// Looks up a variable in the merged configuration map.
    pub fn var(&self, name: &str) -> Option<&str> {
        self.vars.get(name).map(String::as_str)
    }

    /// Returns effective `PORTAGE_RO_DISTDIRS` paths (preferring populated
    /// [`Self::ro_distdirs`] and falling back to parsing `vars["PORTAGE_RO_DISTDIRS"]`
    /// for synthetic configs).
    pub fn effective_ro_distdirs(&self) -> Vec<PathBuf> {
        if !self.ro_distdirs.is_empty() {
            return self.ro_distdirs.clone();
        }
        self.vars
            .get("PORTAGE_RO_DISTDIRS")
            .map(|s| parse_ro_distdirs(s))
            .unwrap_or_default()
    }
}

/// Loads all repositories configured in `repos.conf` — including repositories
/// whose `location` directory does not yet exist on disk — so `mortis sync`
/// can perform initial clones and completions can list every configured repo.
///
/// Returns `(main_repo, repos, warnings)`.
pub fn load_sync_repos(
    opts: &LoadOptions,
) -> Result<(String, Vec<RepoConfig>, Vec<String>), StoreError> {
    let mut warnings = Vec::new();
    let config_root = normalize_root_path(&opts.config_root);
    let etc_portage = join_under(&config_root, "etc/portage");
    let root_explicit =
        !opts.root.as_os_str().is_empty() || opts.env_overrides.contains_key("ROOT");
    let initial_root = if !opts.root.as_os_str().is_empty() {
        normalize_root_path(&opts.root)
    } else if let Some(raw) = opts.env_overrides.get("ROOT") {
        normalize_root_path(Path::new(raw.trim()))
    } else {
        PathBuf::from("/")
    };
    let env_eprefix = resolve_eprefix(&opts.env_overrides, &BTreeMap::new());
    let prelim_expand = build_builtin_expand_map(
        &config_root,
        &initial_root,
        &env_eprefix,
        &opts.env_overrides,
    );
    let (make_globals, _) = load_make_globals(
        &config_root,
        Path::new("/usr/share/portage/config/make.globals"),
        &prelim_expand,
    )
    .unwrap_or_default();
    let mut conf_scope = prelim_expand;
    conf_scope.extend(make_globals.iter().map(|(k, v)| (k.clone(), v.clone())));
    let make_conf = load_make_conf(&config_root, &etc_portage, &conf_scope).unwrap_or_default();
    let effective_root = if root_explicit {
        initial_root
    } else {
        match make_conf
            .get("ROOT")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            Some(raw) => normalize_root_path(Path::new(raw)),
            None => initial_root,
        }
    };
    let eprefix = resolve_eprefix_layered(&opts.env_overrides, &make_conf, &[], &make_globals);
    let eroot = join_eroot(&effective_root, &eprefix);
    let effective_opts = LoadOptions {
        config_root,
        root: effective_root,
        repo_overrides: opts.repo_overrides.clone(),
        env_overrides: opts.env_overrides.clone(),
    };
    let rsync_extra = opts
        .env_overrides
        .get("PORTAGE_RSYNC_EXTRA_OPTS")
        .or_else(|| make_conf.get("PORTAGE_RSYNC_EXTRA_OPTS"))
        .or_else(|| make_globals.get("PORTAGE_RSYNC_EXTRA_OPTS"))
        .map(String::as_str);
    let loaded = load_repos_conf(
        &effective_opts,
        &etc_portage,
        Path::new("/usr/share/portage/config/repos.conf"),
        &eprefix,
        &eroot,
        rsync_extra,
        true,
        &mut warnings,
    )?;
    Ok((loaded.main_repo, loaded.repos, warnings))
}

#[cfg(test)]
mod tests;
