//! Portage configuration, cascading profile DAG, `/etc/portage/*` user rules,
//! `repos.conf` / `binrepos.conf`, license groups, mirrors, and package sets.

mod parse;
mod profile;
mod repos;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::StoreError;

pub use parse::PreservedLib;
use parse::{grab_file, parse_shell_file, walk_config_files};
use profile::{
    collect_package_provided, load_profiles, load_repo_profile_rules, load_sets,
    merge_effective_vars, parse_pair_rules,
};
use repos::{load_binrepos_conf, load_repos_conf};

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
    /// Populates `env_overrides` with standard Portage process-environment
    /// variables (`USE`, `ACCEPT_KEYWORDS`, `ACCEPT_LICENSE`, `FEATURES`,
    /// `DISTDIR`, `PKGDIR`, `PORTAGE_BINHOST`, `PORTAGE_GPG_DIR`,
    /// `BINPKG_GPG_VERIFY_GPG_HOME`, `EMERGE_DEFAULT_OPTS`, `GENTOO_MIRRORS`).
    pub fn with_host_env(mut self) -> Self {
        const KEYS: [&str; 11] = [
            "USE",
            "ACCEPT_KEYWORDS",
            "ACCEPT_LICENSE",
            "FEATURES",
            "DISTDIR",
            "PKGDIR",
            "PORTAGE_BINHOST",
            "PORTAGE_GPG_DIR",
            "BINPKG_GPG_VERIFY_GPG_HOME",
            "EMERGE_DEFAULT_OPTS",
            "GENTOO_MIRRORS",
        ];
        for key in KEYS {
            if let Ok(val) = std::env::var(key) {
                self.env_overrides.insert(key.to_owned(), val);
            }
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
    /// `auto-sync` flag.
    pub auto_sync: bool,
    /// `profile-formats` from `metadata/layout.conf`.
    pub profile_formats: Vec<String>,
    /// `profile_eapi_when_unspecified` from `metadata/layout.conf`.
    pub profile_eapi_when_unspecified: Option<String>,
}

/// One binary package host from `binrepos.conf` or `PORTAGE_BINHOST`.
#[derive(Debug, Clone, PartialEq, Eq)]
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
    /// Variables set in this node's `make.defaults`.
    pub make_defaults: BTreeMap<String, String>,
    /// Raw lines from `packages` (`*atom`, `-*atom`, `atom`, `-atom`).
    pub packages: Vec<String>,
    /// Lines from `package.provided`.
    pub package_provided: Vec<String>,
    /// Lines from `package.mask` (including `-atom` profile unmasks).
    pub package_mask: Vec<String>,
    /// `(atom, flags)` lines from `package.use`.
    pub package_use: Vec<(String, Vec<String>)>,
    /// `(atom, flags)` lines from `package.use.mask`.
    pub package_use_mask: Vec<(String, Vec<String>)>,
    /// `(atom, flags)` lines from `package.use.force`.
    pub package_use_force: Vec<(String, Vec<String>)>,
    /// `(atom, flags)` lines from `package.use.stable.mask`.
    pub package_use_stable_mask: Vec<(String, Vec<String>)>,
    /// `(atom, flags)` lines from `package.use.stable.force`.
    pub package_use_stable_force: Vec<(String, Vec<String>)>,
    /// `(atom, keywords)` lines from `package.accept_keywords` / `package.keywords`.
    pub package_accept_keywords: Vec<(String, Vec<String>)>,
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
    /// `<repo>/profiles/package.use.mask`.
    pub package_use_mask: Vec<(String, Vec<String>)>,
    /// `<repo>/profiles/package.use.force`.
    pub package_use_force: Vec<(String, Vec<String>)>,
    /// `<repo>/profiles/package.use.stable.mask`.
    pub package_use_stable_mask: Vec<(String, Vec<String>)>,
    /// `<repo>/profiles/package.use.stable.force`.
    pub package_use_stable_force: Vec<(String, Vec<String>)>,
}

/// Resolved Portage sets (`@system`, `@profile`, `@selected`, `@world`,
/// `@preserved-rebuild`, `/etc/portage/sets/`, and `/etc/portage/sets.conf`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PackageSets {
    /// `@system`: `*atom` entries from cascading `packages` (minus `-*atom`).
    pub system: Vec<String>,
    /// `@profile`: EAPI 7+ bare `atom` entries from cascading `packages` (minus `-atom`).
    pub profile: Vec<String>,
    /// `@selected`: atoms from `/var/lib/portage/world` plus expanded `world_sets`.
    pub selected: Vec<String>,
    /// Set names (without `@`) listed in `/var/lib/portage/world_sets`.
    pub world_sets: Vec<String>,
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
    /// Non-fatal diagnostics collected during loading.
    pub warnings: Vec<String>,
}

impl PortageConfig {
    /// Loads a full Portage configuration rooted at `opts.config_root` / `opts.root`.
    pub fn load(opts: &LoadOptions) -> Result<Self, StoreError> {
        let mut warnings = Vec::new();
        let etc_portage = join_under(&opts.config_root, "etc/portage");

        let globals_path = join_under(&opts.config_root, "usr/share/portage/config/make.globals");
        let make_globals = if globals_path.is_file() {
            parse_shell_file(&globals_path, &BTreeMap::new())?
        } else {
            BTreeMap::new()
        };

        let (main_repo, repos) = load_repos_conf(opts, &etc_portage, &mut warnings)?;
        let profiles = load_profiles(opts, &etc_portage, &repos, &make_globals, &mut warnings)?;

        let mut defaults_scope = make_globals.clone();
        for node in &profiles {
            for (k, v) in &node.make_defaults {
                defaults_scope.insert(k.clone(), v.clone());
            }
        }
        // Prevent `USE="${USE} ..."` in make.conf from pulling a child
        // profile's `-*` into the conf layer and wiping parent/pkginternal USE.
        defaults_scope.remove("USE");
        let make_conf = load_make_conf(&opts.config_root, &etc_portage, &defaults_scope)?;
        let vars = merge_effective_vars(&make_globals, &profiles, &make_conf, &opts.env_overrides);
        let binrepos = load_binrepos_conf(opts, &etc_portage, &vars, &mut warnings)?;

        let mut repo_rules = Vec::new();
        let mut license_groups = BTreeMap::new();
        let mut thirdparty_mirrors = BTreeMap::new();
        for repo in &repos {
            repo_rules.push(load_repo_profile_rules(repo)?);
            load_token_map(
                &repo.location.join("profiles/license_groups"),
                &mut license_groups,
            )?;
            load_token_map(
                &repo.location.join("profiles/thirdpartymirrors"),
                &mut thirdparty_mirrors,
            )?;
        }

        let user_package_use = parse_pair_rules(&etc_portage.join("package.use"), true)?;
        let user_package_mask = grab_file(&etc_portage.join("package.mask"), true)?;
        let user_package_unmask = grab_file(&etc_portage.join("package.unmask"), true)?;
        let user_package_keywords =
            parse_pair_rules(&etc_portage.join("package.accept_keywords"), true)?;
        let user_package_license = parse_pair_rules(&etc_portage.join("package.license"), true)?;
        let user_package_env = parse_pair_rules(&etc_portage.join("package.env"), true)?;
        let env_files = load_env_files(&etc_portage.join("env"), &vars)?;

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
        let pkgdir = PathBuf::from(
            vars.get("PKGDIR")
                .map(String::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("/var/cache/binpkgs"),
        );
        let gpg_dir = vars
            .get("BINPKG_GPG_VERIFY_GPG_HOME")
            .or_else(|| vars.get("PORTAGE_GPG_DIR"))
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                let d = etc_portage.join("gnupg");
                d.is_dir().then_some(d)
            });
        let features = vars
            .get("FEATURES")
            .map(|s| s.split_whitespace().map(str::to_owned).collect())
            .unwrap_or_default();
        let emerge_default_opts = vars
            .get("EMERGE_DEFAULT_OPTS")
            .map(|s| s.split_whitespace().map(str::to_owned).collect())
            .unwrap_or_default();
        let package_provided = collect_package_provided(&profiles);
        let sets = load_sets(&opts.root, &etc_portage, &profiles, &mut warnings)?;

        Ok(Self {
            config_root: opts.config_root.clone(),
            root: opts.root.clone(),
            main_repo,
            repos,
            binrepos,
            make_globals,
            make_conf,
            env_overrides: opts.env_overrides.clone(),
            vars,
            profiles,
            repo_rules,
            user_package_use,
            user_package_mask,
            user_package_unmask,
            user_package_keywords,
            user_package_license,
            user_package_env,
            env_files,
            package_provided,
            license_groups,
            thirdparty_mirrors,
            custom_mirrors,
            local_mirrors,
            gentoo_mirrors,
            distdir,
            pkgdir,
            gpg_dir,
            features,
            emerge_default_opts,
            sets,
            warnings,
        })
    }

    /// Looks up a configured repository by name.
    pub fn repo(&self, name: &str) -> Option<&RepoConfig> {
        self.repos.iter().find(|r| r.name == name)
    }

    /// Looks up a variable in the merged configuration map.
    pub fn var(&self, name: &str) -> Option<&str> {
        self.vars.get(name).map(String::as_str)
    }
}

/// Joins a root-relative path (without leading `/`) under `root`.
pub(crate) fn join_under(root: &Path, rel: &str) -> PathBuf {
    root.join(rel.trim_start_matches('/'))
}

fn load_make_conf(
    config_root: &Path,
    etc_portage: &Path,
    base: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, StoreError> {
    let mut scope = base.clone();
    let mut conf = BTreeMap::new();
    for candidate in [
        join_under(config_root, "etc/make.conf"),
        etc_portage.join("make.conf"),
    ] {
        for file in walk_config_files(&candidate)? {
            let parsed = parse_shell_file(&file, &scope)?;
            for (k, v) in parsed {
                scope.insert(k.clone(), v.clone());
                conf.insert(k, v);
            }
        }
    }
    Ok(conf)
}

fn load_env_files(
    env_dir: &Path,
    base: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, BTreeMap<String, String>>, StoreError> {
    let mut out = BTreeMap::new();
    for file in walk_config_files(env_dir)? {
        if let Ok(rel) = file.strip_prefix(env_dir) {
            let key = rel.to_string_lossy().into_owned();
            out.insert(key, parse_shell_file(&file, base)?);
        }
    }
    Ok(out)
}

fn load_token_map(path: &Path, out: &mut BTreeMap<String, Vec<String>>) -> Result<(), StoreError> {
    for line in grab_file(path, false)? {
        let mut parts = line.split_whitespace();
        if let Some(key) = parts.next() {
            let entry = out.entry(key.to_owned()).or_default();
            for val in parts {
                if !entry.iter().any(|v| v == val) {
                    entry.push(val.to_owned());
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    pub(super) struct TempRoot(pub(super) PathBuf);

    impl TempRoot {
        pub(super) fn new(tag: &str) -> Self {
            static N: AtomicU64 = AtomicU64::new(0);
            let dir = std::env::temp_dir().join(format!(
                "mortis-config-{tag}-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        pub(super) fn write(&self, rel: &str, content: &str) {
            let p = self.0.join(rel);
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(p, content).unwrap();
        }
    }

    impl Drop for TempRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn parses_shell_quotes_continuations_and_var_expansion() {
        let base = BTreeMap::from([("BASE".to_owned(), "foo".to_owned())]);
        let text = concat!(
            "# comment\n",
            "COMMON=\"-O2 -pipe\"\n",
            "CFLAGS=\"${COMMON} -march=native\"\n",
            "FEATURES=\"a b\n",
            "  c\"\n",
            "FEATURES=\"${FEATURES} $BASE\"\n",
            "SINGLE='${COMMON}' # inline comment\n",
            "ESC=\"\\${LITERAL}\"\n",
            "CONT=one\\\n",
            "two\n",
        );
        let vars = parse::parse_shell_vars(text, &base);
        assert_eq!(vars["CFLAGS"], "-O2 -pipe -march=native");
        assert_eq!(vars["FEATURES"], "a b\n  c foo");
        assert_eq!(vars["SINGLE"], "${COMMON}");
        assert_eq!(vars["ESC"], "${LITERAL}");
        assert_eq!(vars["CONT"], "onetwo");
    }

    #[test]
    fn loads_cascading_cross_repo_profiles_sets_and_user_rules() {
        let tmp = TempRoot::new("full");
        let gentoo = tmp.0.join("repos/gentoo");
        let overlay = tmp.0.join("repos/overlay");

        tmp.write(
            "etc/portage/repos.conf/00.conf",
            &format!(
                "[DEFAULT]\nmain-repo = gentoo\n[gentoo]\nlocation = {}\n[overlay]\nlocation = {}\npriority = 50\n",
                gentoo.display(),
                overlay.display()
            ),
        );
        tmp.write("repos/gentoo/metadata/layout.conf", "masters =\n");
        tmp.write(
            "repos/overlay/metadata/layout.conf",
            "masters = gentoo\nprofile_eapi_when_unspecified = 8\n",
        );
        tmp.write("repos/gentoo/profiles/license_groups", "FREE GPL-2 MIT\n");
        tmp.write(
            "repos/gentoo/profiles/thirdpartymirrors",
            "gnu https://ftpmirror.gnu.org\n",
        );
        tmp.write("repos/gentoo/profiles/package.mask", "=cat/broken-1\n");

        tmp.write("repos/gentoo/profiles/base/eapi", "8\n");
        tmp.write(
            "repos/gentoo/profiles/base/make.defaults",
            "ARCH=\"amd64\"\nUSE=\"ssl nls\"\nUSE_EXPAND=\"VIDEO_CARDS\"\n",
        );
        tmp.write(
            "repos/gentoo/profiles/base/packages",
            "*sys-apps/baselayout\n*sys-apps/old\n",
        );
        tmp.write(
            "repos/overlay/profiles/mixin/packages",
            "app-misc/mixin-pkg\n",
        );
        tmp.write(
            "repos/overlay/profiles/host/parent",
            "gentoo:base\n:mixin\n",
        );
        tmp.write(
            "repos/overlay/profiles/host/packages",
            "-*sys-apps/old\napp-misc/host-pkg\n",
        );
        std::os::unix::fs::symlink(
            overlay.join("profiles/host"),
            tmp.0.join("etc/portage/make.profile"),
        )
        .unwrap();

        tmp.write(
            "usr/share/portage/config/make.globals",
            "FEATURES=\"sandbox userpriv\"\nDISTDIR=\"/var/cache/distfiles\"\n",
        );
        tmp.write(
            "etc/portage/make.conf",
            "FEATURES=\"${FEATURES} -sandbox test\"\nACCEPT_LICENSE=\"@FREE\"\nGENTOO_MIRRORS=\"https://m.example/\"\n",
        );
        tmp.write(
            "etc/portage/binrepos.conf",
            "[DEFAULT]\nverify-signature = true\n[gentoo]\nsync-uri = https://bin.example/amd64/\npriority = 10\n",
        );
        tmp.write(
            "etc/portage/mirrors",
            "local https://local.example/\ngnu https://my-gnu.example\n",
        );
        tmp.write(
            "etc/portage/package.use/00-base",
            "dev-libs/openssl asm # inline comment\n",
        );
        tmp.write(
            "etc/portage/package.use/.ignored",
            "dev-libs/openssl -asm\n",
        );
        tmp.write("etc/portage/package.env/a", "cat/a no-lto.conf\n");
        tmp.write("etc/portage/env/no-lto.conf", "FEATURES=\"-test\"\n");
        tmp.write("etc/portage/sets/my-set", "app-misc/from-set\n");
        tmp.write("etc/portage/sets.conf", "[smart-live]\nclass = demo\n");
        tmp.write("var/lib/portage/world", "app-misc/hello\n");
        tmp.write("var/lib/portage/world_sets", "@my-set\n");
        tmp.write(
            "var/lib/portage/preserved_libs_registry",
            r#"{"dev-libs/foo:0": ["dev-libs/foo-1.0", "42", ["/usr/lib64/libfoo.so.1"]]}"#,
        );

        let cfg = PortageConfig::load(&LoadOptions {
            config_root: tmp.0.clone(),
            root: tmp.0.clone(),
            repo_overrides: Vec::new(),
            env_overrides: BTreeMap::new(),
        })
        .unwrap();

        assert_eq!(cfg.main_repo, "gentoo");
        assert_eq!(cfg.repos.len(), 2);
        assert_eq!(cfg.profiles.len(), 3);
        assert_eq!(cfg.profiles[0].repo.as_deref(), Some("gentoo"));
        assert_eq!(cfg.profiles[1].eapi, "8");
        assert!(cfg.features.contains("userpriv"));
        assert!(cfg.features.contains("test"));
        assert!(!cfg.features.contains("sandbox"));
        assert_eq!(cfg.local_mirrors, vec!["https://local.example"]);
        assert_eq!(cfg.gentoo_mirrors, vec!["https://m.example"]);
        assert_eq!(cfg.binrepos.len(), 1);
        assert_eq!(cfg.binrepos[0].verify_signature, Some(true));
        assert_eq!(
            cfg.binrepos[0].location.as_deref(),
            Some(tmp.0.join("var/cache/binhost/gentoo").as_path())
        );
        assert_eq!(cfg.sets.system, vec!["sys-apps/baselayout"]);
        assert_eq!(
            cfg.sets.profile,
            vec!["app-misc/mixin-pkg", "app-misc/host-pkg"]
        );
        assert_eq!(
            cfg.sets.selected,
            vec!["app-misc/hello", "app-misc/from-set"]
        );
        assert_eq!(cfg.sets.sets_conf["smart-live"]["class"], "demo");
        assert_eq!(cfg.sets.preserved_rebuild.len(), 1);
        assert_eq!(cfg.sets.preserved_rebuild[0].cpv, "dev-libs/foo-1.0");
        assert!(cfg.sets.preserved_rebuild_error.is_none());
        assert_eq!(cfg.user_package_use.len(), 1);
        assert_eq!(cfg.env_files["no-lto.conf"]["FEATURES"], "-test");
        assert_eq!(cfg.repo_rules[0].package_mask, vec!["=cat/broken-1"]);
    }

    #[test]
    fn verify_signature_tristate_and_make_conf_use_isolation() {
        let tmp = TempRoot::new("tristate");
        let repo = tmp.0.join("repos/gentoo");
        tmp.write(
            "etc/portage/repos.conf",
            &format!("[gentoo]\nlocation = {}\n", repo.display()),
        );
        tmp.write("repos/gentoo/profiles/p/eapi", "8\n");
        tmp.write("repos/gentoo/profiles/p/make.defaults", "USE=\"-* bar\"\n");
        std::os::unix::fs::symlink(
            repo.join("profiles/p"),
            tmp.0.join("etc/portage/make.profile"),
        )
        .unwrap();
        tmp.write(
            "etc/portage/make.conf",
            "USE=\"${USE} foo\"\nPORTAGE_BINHOST=\"https://legacy.example/pkgs\"\n",
        );
        tmp.write(
            "etc/portage/binrepos.conf",
            "[DEFAULT]\nverify-signature = true\n[signed]\nsync-uri = https://s.example\n[unsigned]\nsync-uri = https://u.example\nverify-signature = false\n",
        );

        let cfg = PortageConfig::load(&LoadOptions {
            config_root: tmp.0.clone(),
            root: tmp.0.clone(),
            repo_overrides: Vec::new(),
            env_overrides: BTreeMap::new(),
        })
        .unwrap();

        // make.conf USE must NOT inherit `-* bar` from profile defaults_scope.
        assert_eq!(cfg.make_conf["USE"].trim(), "foo");

        let by_uri: BTreeMap<&str, Option<bool>> = cfg
            .binrepos
            .iter()
            .map(|b| (b.sync_uri.as_str(), b.verify_signature))
            .collect();
        assert_eq!(by_uri["https://s.example"], Some(true));
        assert_eq!(by_uri["https://u.example"], Some(false));
        // PORTAGE_BINHOST must NOT inherit [DEFAULT] verify-signature = true.
        assert_eq!(by_uri["https://legacy.example/pkgs"], None);
    }
}
