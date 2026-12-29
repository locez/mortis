//! `mortis-merge`: pure-Rust Gentoo Portage package merge, VDB writer,
//! `CONFIG_PROTECT`, collision protection, ELF preserved-libs, and unmerge
//! engine.
//!
//! Keeps 100% Portage 3.0.83 on-disk compatibility (`CONTENTS`, individual VDB
//! files + `#format=1`/`#dir_mtime` `metadata`, `COUNTER`, `NEEDED.ELF.2`,
//! `preserved_libs_registry`, merged-usr parent-inode matching) while exposing
//! [`LifecycleHook`] as a Cordis seam for ebuild bash hooks.

pub mod archive;
pub mod collision;
pub mod elf;
pub mod finalize;
pub mod fs_ops;
pub mod mask;
pub mod mtimedb;
mod preflight;
pub mod prepare;
mod preserved;
pub mod protect;
mod root_path;
mod sys_unix;
pub mod transaction;
mod unmerge_ops;
pub mod vdb_write;

use std::collections::BTreeMap;
use std::fmt;
use std::fs::File;
use std::path::{Path, PathBuf};

use mortis_store::StoreError;
use mortis_store::config::PortageConfig;

pub use prepare::{
    PreparedBinpkg, commit_prepared_binpkg, prepare_binpkg, prepare_binpkg_from_file,
};
pub use transaction::{BinpkgMergeInput, StagedMergeInput};

/// Feature flags relevant to package merging and unmerging.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeFeatures {
    /// `FEATURES=preserve-libs`: preserve shared libraries still needed by consumers.
    pub preserve_libs: bool,
    /// `FEATURES=collision-protect`: reject overwriting any existing unowned/foreign file.
    pub collision_protect: bool,
    /// `FEATURES=protect-owned`: reject overwriting files owned by another package.
    pub protect_owned: bool,
    /// `FEATURES=xattr`: preserve extended attributes on merged files.
    pub xattr: bool,
    /// `FEATURES=config-protect-if-modified`: skip `._cfgNNNN_` when live file matches VDB.
    pub config_protect_if_modified: bool,
    /// `FEATURES=noclean`: retain temporary staging directories after merge.
    pub noclean: bool,
    /// `NOCONFMEM` / `--noconfmem`: disable `/var/lib/portage/config` deduplication.
    pub noconfmem: bool,
    /// `FEATURES=sfperms`: strip world/group read bits on SUID/SGID files.
    pub sfperms: bool,
    /// `FEATURES=nodoc`: mask `<EPREFIX>/usr/share/doc` before collision check.
    pub nodoc: bool,
    /// `FEATURES=noman`: mask `<EPREFIX>/usr/share/man` before collision check.
    pub noman: bool,
    /// `FEATURES=noinfo`: mask `<EPREFIX>/usr/share/info` before collision check.
    pub noinfo: bool,
    /// `FEATURES=unmerge-orphans`: unlink unprotected modified files during unmerge/upgrade.
    pub unmerge_orphans: bool,
    /// True when `!binpkg-docompress || !binpkg-dostrip` requires `instprep`.
    pub needs_instprep: bool,
    /// `FEATURES=suidctl`: strip unapproved SUID/SGID bits via `preinst` hook.
    pub suidctl: bool,
    /// `FEATURES=selinux`: label staged files via `preinst` hook.
    pub selinux: bool,
    /// `FEATURES=unmerge-backup`: preserve backup binpkg via Portage lifecycle hook.
    pub unmerge_backup: bool,
    /// `FEATURES=downgrade-backup`: preserve backup binpkg on downgrade via hook.
    pub downgrade_backup: bool,
    /// `FEATURES=merge-sync`: invoke `syncfs(2)` on touched filesystems after merge/unmerge.
    pub merge_sync: bool,
    /// `PORTAGE_PACKAGE_EMPTY_ABORT=1`: abort when an empty package replaces a non-empty one.
    pub package_empty_abort: bool,
    /// `UNINSTALL_IGNORE` fnmatch patterns (default `["/lib/modules/*"]`, Portage `make.globals`).
    pub uninstall_ignore: Vec<String>,
    /// Extra GNU info directories from `INFOPATH` / `INFODIR` beyond `/usr/share/info`.
    pub infopath: Vec<String>,
    /// Custom `PORTAGE_BASHRC` path when set in config/env.
    pub portage_bashrc: Option<PathBuf>,
    /// True when any active cascading profile defines `profile.bashrc`.
    pub profile_bashrc: bool,
}

impl MergeFeatures {
    /// Returns `true` when active `FEATURES` require running the `preinst`
    /// lifecycle hook even if `DEFINED_PHASES` omits `preinst` (`VDB-2`).
    ///
    /// Note: `unmerge-backup` and `downgrade-backup` run inside Portage's
    /// Python `dblink._pre_merge_backup` (`quickpkg`), not `pkg_preinst`, so
    /// callers delegate those merges/unmerges to the Portage daemon directly.
    pub fn requires_preinst_hook(&self) -> bool {
        self.suidctl || self.selinux
    }
}

impl Default for MergeFeatures {
    fn default() -> Self {
        Self {
            preserve_libs: true,
            collision_protect: false,
            protect_owned: true,
            xattr: true,
            config_protect_if_modified: true,
            noclean: false,
            noconfmem: false,
            sfperms: false,
            nodoc: false,
            noman: false,
            noinfo: false,
            unmerge_orphans: false,
            needs_instprep: false,
            suidctl: false,
            selinux: false,
            unmerge_backup: false,
            downgrade_backup: false,
            merge_sync: false,
            package_empty_abort: false,
            uninstall_ignore: vec!["/lib/modules/*".to_owned()],
            infopath: Vec::new(),
            portage_bashrc: None,
            profile_bashrc: false,
        }
    }
}

/// Resolved host paths, protection lists, and feature toggles for merging.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeConfig {
    /// Target filesystem root (`ROOT`, default `/`).
    pub root: PathBuf,
    /// Target root joined with `EPREFIX` (`EROOT`).
    pub eroot: PathBuf,
    /// Configuration root (`PORTAGE_CONFIGROOT`).
    pub config_root: PathBuf,
    /// Installed package database directory (`<EROOT>/var/db/pkg`).
    pub vdb_dir: PathBuf,
    /// Build/unpack staging parent directory (`PORTAGE_TMPDIR`).
    pub tmpdir: PathBuf,
    /// Resolved `CONFIG_PROTECT` paths.
    pub config_protect: Vec<String>,
    /// Resolved `CONFIG_PROTECT_MASK` paths.
    pub config_protect_mask: Vec<String>,
    /// `COLLISION_IGNORE` path/glob entries.
    pub collision_ignore: Vec<String>,
    /// `PORTAGE_XATTR_EXCLUDE` glob patterns.
    pub xattr_exclude: Vec<String>,
    /// Resolved `INSTALL_MASK` patterns (plus `nodoc`/`noman`/`noinfo` paths).
    pub install_mask: Vec<String>,
    /// True when `<config_root>/etc/portage/bashrc` exists and must fire hooks.
    pub has_user_bashrc: bool,
    /// Active merge feature flags.
    pub features: MergeFeatures,
}

impl MergeConfig {
    /// Builds a [`MergeConfig`] from a loaded [`PortageConfig`].
    pub fn from_portage_config(config: &PortageConfig) -> Self {
        let root = if config.root.as_os_str().is_empty() {
            PathBuf::from("/")
        } else {
            config.root.clone()
        };
        let eprefix = if !config.eprefix.is_empty() {
            config.eprefix.trim_start_matches('/')
        } else {
            config
                .vars
                .get("EPREFIX")
                .map(String::as_str)
                .unwrap_or("")
                .trim_start_matches('/')
        };
        let eroot = if eprefix.is_empty() {
            root.clone()
        } else {
            root.join(eprefix)
        };
        let config_root = if config.config_root.as_os_str().is_empty() {
            PathBuf::from("/")
        } else {
            config.config_root.clone()
        };
        let vdb_dir = eroot.join("var/db/pkg");
        let tmpdir = config
            .vars
            .get("PORTAGE_TMPDIR")
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/var/tmp"));

        let config_protect = match config.vars.get("CONFIG_PROTECT") {
            Some(raw) => resolve_incremental_tokens(raw),
            None => vec!["/etc".to_owned()],
        };
        let config_protect_mask = config
            .vars
            .get("CONFIG_PROTECT_MASK")
            .map(|raw| resolve_incremental_tokens(raw))
            .unwrap_or_default();
        let collision_ignore = config
            .vars
            .get("COLLISION_IGNORE")
            .map(|raw| raw.split_whitespace().map(str::to_owned).collect())
            .unwrap_or_default();
        let xattr_exclude = config
            .vars
            .get("PORTAGE_XATTR_EXCLUDE")
            .map(|raw| raw.split_whitespace().map(str::to_owned).collect())
            .unwrap_or_default();

        let has = |feat: &str| config.features.contains(feat);
        let (nodoc, noman, noinfo) = (has("nodoc"), has("noman"), has("noinfo"));
        let mut install_mask: Vec<String> = config
            .vars
            .get("INSTALL_MASK")
            .map(|raw| raw.split_whitespace().map(str::to_owned).collect())
            .unwrap_or_default();
        let eprefix_clean = eprefix.trim_matches('/');
        for (enabled, sub) in [(noman, "man"), (noinfo, "info"), (nodoc, "doc")] {
            if enabled {
                let p = if eprefix_clean.is_empty() {
                    format!("/usr/share/{sub}")
                } else {
                    format!("/{eprefix_clean}/usr/share/{sub}")
                };
                install_mask.push(p);
            }
        }
        let has_user_bashrc = config_root.join("etc/portage/bashrc").is_file();
        let uninstall_ignore = match config.vars.get("UNINSTALL_IGNORE") {
            Some(raw) => raw.split_whitespace().map(str::to_owned).collect(),
            None => vec!["/lib/modules/*".to_owned()],
        };
        let mut infopath = Vec::new();
        for key in ["INFOPATH", "INFODIR"] {
            if let Some(raw) = config.vars.get(key) {
                for entry in raw.split(':') {
                    let trimmed = entry.trim();
                    if !trimmed.is_empty() && !infopath.iter().any(|s| s == trimmed) {
                        infopath.push(trimmed.to_owned());
                    }
                }
            }
        }
        let portage_bashrc = config
            .vars
            .get("PORTAGE_BASHRC")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let profile_bashrc = config
            .profiles
            .iter()
            .any(|p| p.path.join("profile.bashrc").is_file());

        let features = MergeFeatures {
            preserve_libs: has("preserve-libs"),
            collision_protect: has("collision-protect"),
            protect_owned: has("protect-owned"),
            xattr: has("xattr"),
            config_protect_if_modified: has("config-protect-if-modified"),
            noclean: has("noclean"),
            noconfmem: config
                .vars
                .get("NOCONFMEM")
                .is_some_and(|v| !v.trim().is_empty() && v.trim() != "0"),
            sfperms: has("sfperms"),
            nodoc,
            noman,
            noinfo,
            unmerge_orphans: has("unmerge-orphans"),
            needs_instprep: !has("binpkg-docompress") || !has("binpkg-dostrip"),
            suidctl: has("suidctl"),
            selinux: has("selinux"),
            unmerge_backup: has("unmerge-backup"),
            downgrade_backup: has("downgrade-backup"),
            merge_sync: has("merge-sync"),
            package_empty_abort: config
                .vars
                .get("PORTAGE_PACKAGE_EMPTY_ABORT")
                .is_some_and(|v| v.trim() == "1"),
            uninstall_ignore,
            infopath,
            portage_bashrc,
            profile_bashrc,
        };

        Self {
            root,
            eroot,
            config_root,
            vdb_dir,
            tmpdir,
            config_protect,
            config_protect_mask,
            collision_ignore,
            xattr_exclude,
            install_mask,
            has_user_bashrc,
            features,
        }
    }

    /// Overrides `UNINSTALL_IGNORE` fnmatch patterns on this [`MergeConfig`].
    pub fn with_uninstall_ignore(mut self, patterns: Vec<String>) -> Self {
        self.features.uninstall_ignore = patterns;
        self
    }

    /// Overrides extra `INFOPATH` / `INFODIR` directories on this [`MergeConfig`].
    pub fn with_infopath(mut self, dirs: Vec<String>) -> Self {
        self.features.infopath = dirs;
        self
    }

    /// Sets an explicit custom `PORTAGE_BASHRC` path on this [`MergeConfig`].
    pub fn with_portage_bashrc(mut self, path: Option<PathBuf>) -> Self {
        self.features.portage_bashrc = path;
        self
    }

    /// Returns `true` when global `<config_root>/etc/portage/bashrc`, a custom
    /// `PORTAGE_BASHRC`, any active cascading profile `profile.bashrc`, a
    /// matching `package.bashrc`, OR any Portage per-package hook file under
    /// `<config_root>/etc/portage/env/<cat>/` (`${PN}`, `${PN}:${SLOT%/*}`,
    /// `${P}`, `${PF}`, matching `ebuild.sh` `__source_env_files`) exists and
    /// must fire lifecycle hooks.
    pub fn has_bashrc_for(&self, cpv: &str, slot: &str) -> bool {
        if self.has_user_bashrc
            || self.features.profile_bashrc
            || self
                .features
                .portage_bashrc
                .as_deref()
                .is_some_and(Path::is_file)
        {
            return true;
        }
        let Ok(parsed) = cpv.parse::<mortis_pms::Cpv>() else {
            return false;
        };
        let parsed_slot = slot.parse::<mortis_pms::Slot>().ok();
        if has_profile_or_package_bashrc(&self.config_root, &parsed, parsed_slot.as_ref()) {
            return true;
        }
        let env_cat = self
            .config_root
            .join("etc/portage/env")
            .join(&parsed.category);
        if !env_cat.is_dir() {
            return false;
        }
        let pn = &parsed.package;
        let main_slot = slot.split('/').next().unwrap_or(slot);
        let pf = parsed.pf();
        let p = pf
            .rsplit_once("-r")
            .and_then(|(base, rev)| {
                (!rev.is_empty() && rev.bytes().all(|b| b.is_ascii_digit())).then_some(base)
            })
            .unwrap_or(&pf);
        [pn.as_str(), &format!("{pn}:{main_slot}"), p, pf.as_str()]
            .into_iter()
            .any(|name| env_cat.join(name).is_file())
    }

    /// Applies matching `/etc/portage/package.env` overrides (`FEATURES`,
    /// `CONFIG_PROTECT`, `CONFIG_PROTECT_MASK` as Portage incrementals;
    /// `INSTALL_MASK`, `COLLISION_IGNORE`, `PORTAGE_XATTR_EXCLUDE`,
    /// `UNINSTALL_IGNORE`, `NOCONFMEM`, `PORTAGE_TMPDIR`,
    /// `PORTAGE_PACKAGE_EMPTY_ABORT`, `PORTAGE_BASHRC`, `INFOPATH`, `INFODIR`
    /// as non-incremental replacements) onto `self`.
    pub fn apply_package_env(
        &mut self,
        config: &PortageConfig,
        cpv: &str,
        slot: &str,
        repo: Option<&str>,
    ) {
        if config.user_package_env.is_empty() {
            return;
        }
        let Ok(parsed) = cpv.parse::<mortis_pms::Cpv>() else {
            return;
        };
        let parsed_slot = slot.parse::<mortis_pms::Slot>().ok();
        let mut matched_files: Vec<&BTreeMap<String, String>> = Vec::new();
        for (pattern_str, env_names) in &config.user_package_env {
            let Ok(pat) = pattern_str.parse::<mortis_pms::PackagePattern>() else {
                continue;
            };
            if !pat.matches_pkg(&parsed, parsed_slot.as_ref(), repo) {
                continue;
            }
            for env_name in env_names {
                if let Some(vars) = config.env_files.get(env_name) {
                    matched_files.push(vars);
                }
            }
        }
        if matched_files.is_empty() {
            return;
        }
        let mut eff = config.clone();
        // Per Portage `const.py:125-138`, only `FEATURES`, `CONFIG_PROTECT`,
        // and `CONFIG_PROTECT_MASK` are incrementals; `INSTALL_MASK`,
        // `COLLISION_IGNORE`, `PORTAGE_XATTR_EXCLUDE`, `UNINSTALL_IGNORE`, etc.
        // replace the previous value (so `INSTALL_MASK=""` clears global masks).
        const INCREMENTAL_KEYS: &[&str] = &["FEATURES", "CONFIG_PROTECT", "CONFIG_PROTECT_MASK"];
        const REPLACE_KEYS: &[&str] = &[
            "INSTALL_MASK",
            "COLLISION_IGNORE",
            "PORTAGE_XATTR_EXCLUDE",
            "UNINSTALL_IGNORE",
            "NOCONFMEM",
            "PORTAGE_TMPDIR",
            "PORTAGE_PACKAGE_EMPTY_ABORT",
            "PORTAGE_BASHRC",
            "INFOPATH",
            "INFODIR",
        ];
        for map in matched_files {
            for (k, v) in map {
                if INCREMENTAL_KEYS.contains(&k.as_str()) {
                    eff.vars
                        .entry(k.clone())
                        .and_modify(|cur| {
                            if !cur.is_empty() {
                                cur.push(' ');
                            }
                            cur.push_str(v);
                        })
                        .or_insert_with(|| v.clone());
                } else if REPLACE_KEYS.contains(&k.as_str()) {
                    eff.vars.insert(k.clone(), v.clone());
                }
                if k == "FEATURES" {
                    for tok in v.split_whitespace() {
                        if let Some(neg) = tok.strip_prefix('-') {
                            eff.features.remove(neg);
                        } else if !tok.is_empty() {
                            eff.features.insert(tok.to_owned());
                        }
                    }
                }
            }
        }
        let mut updated = Self::from_portage_config(&eff);
        updated.root = self.root.clone();
        updated.eroot = self.eroot.clone();
        updated.config_root = self.config_root.clone();
        updated.vdb_dir = self.vdb_dir.clone();
        *self = updated;
    }
}

fn has_profile_or_package_bashrc(
    config_root: &Path,
    cpv: &mortis_pms::Cpv,
    slot: Option<&mortis_pms::Slot>,
) -> bool {
    let mut visited = std::collections::HashSet::new();
    let mut stack = Vec::new();
    for start in [
        config_root.join("etc/portage/make.profile"),
        config_root.join("etc/portage/profile"),
    ] {
        if start.is_dir() {
            stack.push(start);
        }
    }
    while let Some(dir) = stack.pop() {
        let canon = std::fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
        if !visited.insert(canon.clone()) {
            continue;
        }
        if canon.join("profile.bashrc").is_file() {
            return true;
        }
        if matches_package_bashrc(&canon.join("package.bashrc"), cpv, slot) {
            return true;
        }
        if let Ok(parent_txt) = std::fs::read_to_string(canon.join("parent")) {
            for raw in parent_txt.lines() {
                let line = raw.split('#').next().unwrap_or("").trim();
                if line.is_empty() || line.contains(':') {
                    continue;
                }
                let next = canon.join(line);
                if next.is_dir() {
                    stack.push(next);
                }
            }
        }
    }
    false
}

fn matches_package_bashrc(
    path: &Path,
    cpv: &mortis_pms::Cpv,
    slot: Option<&mortis_pms::Slot>,
) -> bool {
    let mut files = Vec::new();
    if path.is_file() {
        files.push(path.to_path_buf());
    } else if path.is_dir()
        && let Ok(rd) = std::fs::read_dir(path)
    {
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_file() {
                files.push(p);
            }
        }
    }
    for file in files {
        let Ok(text) = std::fs::read_to_string(&file) else {
            continue;
        };
        for raw in text.lines() {
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let mut parts = line.split_whitespace();
            let Some(atom_str) = parts.next() else {
                continue;
            };
            if parts.next().is_none() {
                continue;
            }
            if let Ok(pat) = atom_str.parse::<mortis_pms::PackagePattern>()
                && pat.matches_pkg(cpv, slot, None)
            {
                return true;
            }
        }
    }
    false
}

fn resolve_incremental_tokens(raw: &str) -> Vec<String> {
    fn norm(s: &str) -> &str {
        let t = s.trim_end_matches('/');
        if t.is_empty() { "/" } else { t }
    }
    let mut out: Vec<String> = Vec::new();
    for tok in raw.split_whitespace() {
        if tok == "-*" {
            out.clear();
        } else if let Some(neg) = tok.strip_prefix('-') {
            if !neg.is_empty() {
                let target = norm(neg);
                out.retain(|item| norm(item) != target);
            }
        } else if !out.iter().any(|item| norm(item) == norm(tok)) {
            out.push(tok.to_owned());
        }
    }
    out
}

/// Errors produced during archive extraction, checking, merging, or unmerging.
#[derive(Debug)]
pub enum MergeError {
    /// Host filesystem or syscall I/O failure.
    Io {
        /// File or directory involved.
        path: PathBuf,
        /// Underlying OS error.
        source: std::io::Error,
    },
    /// Error propagated from `mortis-store`.
    Store(StoreError),
    /// Malformed or unsupported binary package archive or compression stream.
    Archive(String),
    /// Blocking file collision under `collision-protect` or `protect-owned`.
    Collision {
        /// Colliding paths reported to the user.
        paths: Vec<PathBuf>,
        /// Summary explanation.
        message: String,
    },
    /// Ebuild lifecycle hook failure (`pkg_setup`, `pkg_preinst`, `pkg_prerm`, etc.).
    Hook {
        /// Phase name.
        phase: &'static str,
        /// Failure detail.
        message: String,
    },
    /// VDB formatting, counter, or registry error.
    Vdb(String),
    /// Invalid caller input or missing required path.
    InvalidInput(String),
}

impl fmt::Display for MergeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => write!(f, "{}: {source}", path.display()),
            Self::Store(e) => write!(f, "store error: {e}"),
            Self::Archive(msg) => write!(f, "archive error: {msg}"),
            Self::Collision { paths, message } => {
                write!(f, "file collision ({} path(s)): {message}", paths.len())
            }
            Self::Hook { phase, message } => write!(f, "lifecycle hook {phase} failed: {message}"),
            Self::Vdb(msg) => write!(f, "VDB error: {msg}"),
            Self::InvalidInput(msg) => write!(f, "invalid merge input: {msg}"),
        }
    }
}

impl std::error::Error for MergeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Store(e) => Some(e),
            _ => None,
        }
    }
}

impl From<StoreError> for MergeError {
    fn from(value: StoreError) -> Self {
        Self::Store(value)
    }
}

/// Summary produced by a completed merge transaction.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MergeResult {
    /// Merged `category/package-version`.
    pub cpv: String,
    /// Number of filesystem objects merged.
    pub merged_files: usize,
    /// `._cfgNNNN_*` paths created by `CONFIG_PROTECT`.
    pub protected_files: Vec<PathBuf>,
    /// Replaced same-slot CPVs unmerged during upgrade.
    pub unmerged_old_cpvs: Vec<String>,
    /// Shared library paths preserved in `preserved_libs_registry`.
    pub preserved_libs: Vec<PathBuf>,
    /// Non-fatal notices (elog output, `pkg_postinst` warnings, config-protect alerts).
    pub notices: Vec<String>,
    /// True if any installed or removed non-directory entry lay under `/etc/env.d/`
    /// (or `<EPREFIX>/etc/env.d/`).
    pub touched_env_d: bool,
    /// True if any installed or removed non-directory entry looked like a shared
    /// library (`*.so` / `*.so.*`), or `preserved_libs` was non-empty, or
    /// `preserved_libs_registry` changed.
    pub touched_shared_libs: bool,
    /// True if any installed or removed non-directory entry lay under
    /// `/usr/share/info/` (or `<EPREFIX>/usr/share/info/`).
    pub touched_info_dir: bool,
}

/// Ebuild bash lifecycle hook phases invoked around filesystem merges/unmerges.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PhaseKind {
    /// `pkg_pretend` (binary package pre-merge validation before touching `/`).
    Pretend,
    /// `instprep` (compress/strip preparation when `!binpkg-docompress || !binpkg-dostrip`).
    Instprep,
    /// `pkg_setup` (for binary packages prior to merge).
    Setup,
    /// `pkg_preinst` (before merging files into `ROOT`).
    Preinst,
    /// `pkg_postinst` (after VDB commit; non-fatal in Portage).
    Postinst,
    /// `pkg_prerm` (before unmerging files; non-fatal in Portage).
    Prerm,
    /// `pkg_postrm` (after unmerging files, before deleting old VDB dir; non-fatal).
    Postrm,
}

impl PhaseKind {
    /// Portage phase name matching `DEFINED_PHASES`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pretend => "pretend",
            Self::Instprep => "instprep",
            Self::Setup => "setup",
            Self::Preinst => "preinst",
            Self::Postinst => "postinst",
            Self::Prerm => "prerm",
            Self::Postrm => "postrm",
        }
    }
}

/// Context handed to [`LifecycleHook::run_phase`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhaseRequest {
    /// Package `category/package-version`.
    pub cpv: String,
    /// Phase to execute.
    pub phase: PhaseKind,
    /// Ebuild path (repo or VDB `<pf>.ebuild`), when available.
    pub ebuild_path: Option<PathBuf>,
    /// `PORTAGE_BUILDDIR`, when merging a staged source or binpkg build.
    pub build_dir: Option<PathBuf>,
    /// Staged image directory (`D`), when applicable.
    pub image_dir: Option<PathBuf>,
    /// VDB entry directory (`<VDB>/<cat>/<pf>` or `-MERGING-<pf>`).
    pub vdb_dir: Option<PathBuf>,
    /// `REPLACING_VERSIONS` list for `preinst`/`postinst`.
    pub replacing_versions: Vec<String>,
    /// `REPLACED_BY_VERSION` for `prerm`/`postrm` during upgrades.
    pub replaced_by_version: Option<String>,
    /// True when merging a binary package (`EMERGE_FROM=binary`).
    pub is_binpkg: bool,
}

/// Cordis seam: executes ebuild bash lifecycle hooks and environment updates
/// (`env-update` / `ldconfig`). Production wires this to Portage's persistent
/// helper daemon; tests inject [`NoopLifecycleHook`] or a recording mock.
pub trait LifecycleHook: Send + Sync {
    /// Runs a single ebuild lifecycle phase, returning any captured notices.
    fn run_phase(&self, req: &PhaseRequest) -> Result<Vec<String>, MergeError>;

    /// Updates environment/library caches (`env-update` / `ldconfig`) for `root`.
    fn finalize_env(&self, root: &Path) -> Result<Vec<String>, MergeError>;
}

/// No-op [`LifecycleHook`] provider for hermetic pure-Rust tests.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopLifecycleHook;

impl LifecycleHook for NoopLifecycleHook {
    fn run_phase(&self, _req: &PhaseRequest) -> Result<Vec<String>, MergeError> {
        Ok(Vec::new())
    }

    fn finalize_env(&self, _root: &Path) -> Result<Vec<String>, MergeError> {
        Ok(Vec::new())
    }
}

/// High-level pure-Rust merge engine combining a [`MergeConfig`] and a
/// [`LifecycleHook`] provider.
pub struct MergeEngine<'a> {
    config: &'a MergeConfig,
    hook: &'a dyn LifecycleHook,
    soft_blockers: Vec<String>,
    replacing_cpvs: Vec<String>,
}

impl fmt::Debug for MergeEngine<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MergeEngine")
            .field("config", self.config)
            .field("soft_blockers", &self.soft_blockers)
            .field("replacing_cpvs", &self.replacing_cpvs)
            .finish_non_exhaustive()
    }
}

impl<'a> MergeEngine<'a> {
    /// Creates a merge engine targeting `config` with lifecycle provider `hook`.
    pub fn new(config: &'a MergeConfig, hook: &'a dyn LifecycleHook) -> Self {
        Self {
            config,
            hook,
            soft_blockers: Vec::new(),
            replacing_cpvs: Vec::new(),
        }
    }

    /// Declares installed CPVs scheduled as PMS soft blockers (`!`) whose
    /// overlapping files may be safely taken over during this merge without
    /// triggering `protect-owned` collisions (`vartree.py:4706-4722,5142-5152`).
    pub fn with_soft_blockers(mut self, blockers: Vec<String>) -> Self {
        self.soft_blockers = blockers;
        self
    }

    /// Declares additional installed CPVs being replaced in-slot by this merge
    /// (for example after an in-memory `slotmove` whose stale on-disk VDB `SLOT`
    /// has not been rewritten).
    pub fn with_replacing_cpvs(mut self, cpvs: Vec<String>) -> Self {
        self.replacing_cpvs = cpvs;
        self
    }

    /// Returns the active [`MergeConfig`].
    pub fn config(&self) -> &MergeConfig {
        self.config
    }

    /// Returns the active [`LifecycleHook`] seam provider.
    pub fn hook(&self) -> &dyn LifecycleHook {
        self.hook
    }

    pub(crate) fn soft_blockers(&self) -> &[String] {
        &self.soft_blockers
    }

    pub(crate) fn extra_replacing_cpvs(&self) -> &[String] {
        &self.replacing_cpvs
    }

    /// Merges a staged source build (`${D}` + `build-info/`).
    pub fn merge_staged(&self, input: &StagedMergeInput) -> Result<MergeResult, MergeError> {
        transaction::merge_staged(self, input)
    }

    /// Unpacks and merges a verified binary package archive (`.gpkg.tar` / `.tbz2`).
    pub fn merge_binpkg(&self, input: &BinpkgMergeInput) -> Result<MergeResult, MergeError> {
        transaction::merge_binpkg(self, input)
    }

    /// Unpacks and merges a caller-opened verified binary package [`File`]
    /// without reopening `input.pkg_path` (`S-05` single-fd boundary).
    pub fn merge_binpkg_from_file(
        &self,
        input: &BinpkgMergeInput,
        file: File,
    ) -> Result<MergeResult, MergeError> {
        transaction::merge_binpkg_from_file(self, input, file)
    }

    /// Commits a pre-extracted [`PreparedBinpkg`] against live `/` and VDB.
    pub fn commit_prepared_binpkg(
        &self,
        prepared: PreparedBinpkg,
    ) -> Result<MergeResult, MergeError> {
        prepare::commit_prepared_binpkg(self, prepared)
    }

    /// Unmerges an installed package from VDB and `ROOT`.
    pub fn unmerge(&self, cpv: &str, reason: &str) -> Result<fs_ops::UnmergeReport, MergeError> {
        transaction::unmerge(self, cpv, reason)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_config_derives_paths_incrementals_and_features() {
        let mut cfg = PortageConfig {
            config_root: PathBuf::from("/mnt/cfg"),
            root: PathBuf::from("/mnt/root"),
            ..PortageConfig::default()
        };
        cfg.vars.insert("PORTAGE_TMPDIR".into(), "/mnt/tmp".into());
        cfg.vars.insert(
            "CONFIG_PROTECT".into(),
            "/etc /usr/share -/usr/share /var/lib".into(),
        );
        cfg.vars
            .insert("CONFIG_PROTECT_MASK".into(), "/etc/env.d /etc/gconf".into());
        cfg.vars.insert(
            "COLLISION_IGNORE".into(),
            "/lib/modules/* /usr/share/info/dir".into(),
        );
        cfg.vars.insert(
            "PORTAGE_XATTR_EXCLUDE".into(),
            "btrfs.* security.evm".into(),
        );
        cfg.vars.insert("INSTALL_MASK".into(), "*.la".into());
        cfg.features.insert("preserve-libs".into());
        cfg.features.insert("collision-protect".into());
        cfg.features.insert("xattr".into());
        cfg.features.insert("sfperms".into());
        cfg.features.insert("nodoc".into());
        cfg.features.insert("binpkg-docompress".into());

        let m = MergeConfig::from_portage_config(&cfg);
        assert_eq!(m.root, PathBuf::from("/mnt/root"));
        assert_eq!(m.eroot, PathBuf::from("/mnt/root"));
        assert_eq!(m.vdb_dir, PathBuf::from("/mnt/root/var/db/pkg"));
        assert_eq!(m.tmpdir, PathBuf::from("/mnt/tmp"));
        assert_eq!(m.config_protect, vec!["/etc", "/var/lib"]);
        assert_eq!(m.config_protect_mask, vec!["/etc/env.d", "/etc/gconf"]);
        assert_eq!(m.collision_ignore.len(), 2);
        assert_eq!(m.xattr_exclude.len(), 2);
        assert_eq!(m.install_mask, vec!["*.la", "/usr/share/doc"]);
        assert!(!m.has_user_bashrc);
        assert!(m.features.preserve_libs && m.features.collision_protect && m.features.xattr);
        assert!(m.features.sfperms && m.features.nodoc && m.features.needs_instprep);
        assert!(!m.features.protect_owned && !m.features.noconfmem && !m.features.noman);

        // Per-package `/etc/portage/package.env` + `/etc/portage/env/<cat>/<pn>` bashrc.
        let tmp = std::env::temp_dir().join(format!("mortis-penv-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(tmp.join("etc/portage/env/app-misc")).unwrap();
        std::fs::write(
            tmp.join("etc/portage/env/app-misc/foo"),
            "post_pkg_preinst() { :; }\n",
        )
        .unwrap();
        cfg.user_package_env
            .push(("app-misc/foo".into(), vec!["extra.conf".into()]));
        let mut ev = BTreeMap::new();
        ev.insert("INSTALL_MASK".into(), "/usr/share/drop".into());
        ev.insert("FEATURES".into(), "-sfperms unmerge-orphans".into());
        cfg.env_files.insert("extra.conf".into(), ev);
        let mut m2 = m.clone();
        m2.config_root = tmp.clone();
        m2.apply_package_env(&cfg, "app-misc/foo-1.0-r1", "0", None);
        assert!(m2.install_mask.iter().any(|p| p == "/usr/share/drop"));
        assert!(!m2.features.sfperms && m2.features.unmerge_orphans);
        assert!(m2.has_bashrc_for("app-misc/foo-1.0-r1", "0"));
        assert!(!m2.has_bashrc_for("app-misc/other-1.0", "0"));
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
