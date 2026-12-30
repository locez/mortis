//! Pure-Rust wave-finalization fast path and per-wave touch tracking for
//! [`crate::NativeMergeProvider`].
//!
//! When a wave ran strictly in pure Rust (no Portage Python daemon spawned for
//! bash lifecycle hooks or legacy `.tbz2` fallback), no `/etc/env.d/` entry
//! was touched, and the target root is already initialized (`/etc/profile.env`
//! exists whenever `/etc/env.d` does), wave finalization completes 100% in Rust
//! with zero Python startup: Portage-exact `ldconfig` when shared libraries
//! changed, GNU info `dir` regeneration when `/usr/share/info` changed,
//! OFD-locked atomic `@world` updates, `preserved_libs_registry` summary, and
//! `CONFIG_PROTECT` `._cfgNNNN_*` scanning.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use mortis_merge::finalize::{
    find_cfg_updates_in_root, read_preserved_libs_summary_in_root, regen_info_dirs,
    update_world_locked_in_root,
};
use mortis_merge::{BinpkgMergeInput, MergeConfig, MergeResult};
use mortis_plan::{ActionKind, BlockerKind, DepEdgeKind, ElogEntry, PreservedLib, ResolvePlan};
use mortis_pms::{Cpv, Slot};
use mortis_store::StoreError;
use mortis_store::config::PortageConfig;
use mortis_store::gpkg::{gpkg_has_signature, verify_gpkg};
use mortis_store::signature::SignatureVerifier;
use mortis_store::sys::env_scrub::{ScrubProfile, scrub_command_env};
use mortis_store::sys::root_path::resolve_in_root_path;
use mortis_store::sys::safe_fs::{
    is_executable_file, is_root_slash, open_regular_nofollow, read_regular_to_string_nofollow,
};
use mortis_store::vdb::read_vdb_field;

pub(crate) use crate::build_elogs::{
    collect_build_dir_elogs, has_non_echo_elog_modules, has_non_empty_build_dir_elogs, merge_elogs,
};
use crate::runner_env::MAX_BUILD_INFO_BYTES;
use crate::seam::{BinpkgMergeTask, ExecError, FinalizeOutcome, MergeOutcome, MergedSummary};

/// Atomically captured snapshot of per-wave flags returned by [`WaveFlags::take_all`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct WaveFlagsSnapshot {
    pub(crate) daemon_started: bool,
    pub(crate) touched_env_d: bool,
    pub(crate) touched_shared_libs: bool,
    pub(crate) touched_info_dir: bool,
    pub(crate) elogs: Vec<ElogEntry>,
}

/// Per-wave atomic state shared across clones of [`crate::NativeMergeProvider`].
#[derive(Debug, Default)]
pub(crate) struct WaveFlags {
    daemon_started: AtomicBool,
    touched_env_d: AtomicBool,
    touched_shared_libs: AtomicBool,
    touched_info_dir: AtomicBool,
    elogs: Mutex<Vec<ElogEntry>>,
}

impl WaveFlags {
    /// Marks that the Portage Python daemon was invoked during this wave.
    pub(crate) fn mark_daemon_started(&self) {
        self.daemon_started.store(true, Ordering::Release);
    }

    /// Records wave-touch flags reported by a native merge or unmerge.
    pub(crate) fn record_touch(
        &self,
        touched_env_d: bool,
        touched_shared_libs: bool,
        touched_info_dir: bool,
    ) {
        if touched_env_d {
            self.touched_env_d.store(true, Ordering::Release);
        }
        if touched_shared_libs {
            self.touched_shared_libs.store(true, Ordering::Release);
        }
        if touched_info_dir {
            self.touched_info_dir.store(true, Ordering::Release);
        }
    }

    /// Records build-phase elog messages collected from `<build_dir>/temp/logging/`.
    pub(crate) fn record_elog(&self, entry: ElogEntry) {
        if entry.messages.is_empty() {
            return;
        }
        if let Ok(mut list) = self.elogs.lock() {
            list.push(entry);
        }
    }

    /// Drains buffered build-phase elog entries without touching wave flags.
    pub(crate) fn take_elogs(&self) -> Vec<ElogEntry> {
        self.elogs
            .lock()
            .map(|mut list| std::mem::take(&mut *list))
            .unwrap_or_default()
    }

    /// Atomically reads and resets all per-wave flags and collected elogs so a
    /// reused provider always begins the next wave cleanly.
    pub(crate) fn take_all(&self) -> WaveFlagsSnapshot {
        let elogs = self.take_elogs();
        WaveFlagsSnapshot {
            daemon_started: self.daemon_started.swap(false, Ordering::AcqRel),
            touched_env_d: self.touched_env_d.swap(false, Ordering::AcqRel),
            touched_shared_libs: self.touched_shared_libs.swap(false, Ordering::AcqRel),
            touched_info_dir: self.touched_info_dir.swap(false, Ordering::AcqRel),
            elogs,
        }
    }
}

/// Resolves GNU info directories from `config_infopath`/`config_infodir` and
/// `<eroot>/etc/profile.env` (`INFOPATH` + `INFODIR`), stripping any leading
/// `EPREFIX` (`eroot.strip_prefix(root)`) so callers targeting `eroot` never
/// double `EPREFIX`, deduplicated in order and defaulting to `["/usr/share/info"]`.
pub(crate) fn resolve_info_dirs(
    root: &Path,
    eroot: &Path,
    config_infopath: Option<&str>,
    config_infodir: Option<&str>,
) -> Vec<String> {
    let eprefix = eprefix_from_roots(root, eroot);
    let mut dirs = Vec::new();
    let mut push_colon_list = |raw: &str| {
        for part in raw.split(':') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            let normalized = strip_eprefix_from_path(trimmed, eprefix.as_deref());
            if !dirs.iter().any(|d: &String| d == &normalized) {
                dirs.push(normalized);
            }
        }
    };

    if let Some(raw) = config_infopath {
        push_colon_list(raw);
    }
    if let Some(raw) = config_infodir {
        push_colon_list(raw);
    }
    if let Ok(profile_path) = resolve_in_root_path(root, &eroot.join("etc/profile.env"), false)
        && let Ok(profile_env) =
            read_regular_to_string_nofollow(&profile_path, MAX_BUILD_INFO_BYTES)
    {
        for key in ["INFOPATH", "INFODIR"] {
            if let Some(val) = parse_profile_env_var(&profile_env, key) {
                push_colon_list(&val);
            }
        }
    }
    if dirs.is_empty() {
        dirs.push("/usr/share/info".to_owned());
    }
    dirs
}

fn parse_profile_env_var(text: &str, key: &str) -> Option<String> {
    let mut found = None;
    for line in text.lines() {
        let trimmed = line.trim();
        let rest = trimmed.strip_prefix("export ").unwrap_or(trimmed).trim();
        let Some((lhs, rhs)) = rest.split_once('=') else {
            continue;
        };
        if lhs.trim() != key {
            continue;
        }
        let val = rhs.trim();
        let unquoted = if (val.starts_with('\'') && val.ends_with('\'') && val.len() >= 2)
            || (val.starts_with('"') && val.ends_with('"') && val.len() >= 2)
        {
            &val[1..val.len() - 1]
        } else {
            val
        };
        found = Some(unquoted.to_owned());
    }
    found
}

/// Executes coalesced wave finalization purely in Rust (zero Python startup).
#[allow(clippy::too_many_arguments)]
pub(crate) fn finalize_wave_pure_rust(
    cfg: &MergeConfig,
    chost: Option<&str>,
    cbuild: Option<&str>,
    infopath: Option<&str>,
    infodir: Option<&str>,
    touched_shared_libs: bool,
    touched_info_dir: bool,
    elogs: Vec<ElogEntry>,
    merged: &[MergedSummary],
    deselect: &[String],
) -> Result<FinalizeOutcome, ExecError> {
    if touched_shared_libs {
        run_ldconfig_best_effort(&cfg.root, &cfg.eroot, chost, cbuild);
    }
    if touched_info_dir && !cfg.features.noinfo {
        let mut info_dirs = resolve_info_dirs(&cfg.root, &cfg.eroot, infopath, infodir);
        for extra in &cfg.features.infopath {
            if !extra.is_empty() && !info_dirs.iter().any(|d| d == extra) {
                info_dirs.push(extra.clone());
            }
        }
        let refs: Vec<&str> = info_dirs.iter().map(String::as_str).collect();
        regen_info_dirs(&cfg.eroot, &refs);
    }

    let record_atoms = build_record_atoms(merged);
    let world = update_world_locked_in_root(&cfg.root, &cfg.eroot, &record_atoms, deselect)
        .map_err(|e| ExecError::Merge {
            cpv: "wave".to_owned(),
            message: format!("failed to update @world: {e}"),
        })?;

    // Use `cfg.root` for existence checks and `cfg.eroot` for the registry file
    // path so non-empty `EPREFIX` is never doubled when loading preserved libs.
    let preserved_libs = read_preserved_libs_summary_in_root(&cfg.root, &cfg.eroot)
        .map_err(|e| ExecError::Merge {
            cpv: "wave".to_owned(),
            message: format!("failed to read preserved_libs_registry: {e}"),
        })?
        .into_iter()
        .map(|(cpv, paths)| PreservedLib { cpv, paths })
        .collect();

    let protected_files = find_cfg_updates_in_root(
        &cfg.root,
        &cfg.eroot,
        &cfg.config_protect,
        &cfg.config_protect_mask,
    );

    Ok(FinalizeOutcome {
        elogs,
        protected_files,
        preserved_libs,
        world_notices: world.world_notices,
        recorded_world: world.recorded_world,
        deselected_world: world.deselected_world,
        notices: Vec::new(),
    })
}

fn eprefix_from_roots(root: &Path, eroot: &Path) -> Option<String> {
    let rel = eroot.strip_prefix(root).ok()?;
    let trimmed = rel.to_string_lossy().trim_matches('/').to_owned();
    (!trimmed.is_empty()).then(|| format!("/{trimmed}"))
}

fn strip_eprefix_from_path(path: &str, eprefix: Option<&str>) -> String {
    let Some(ep) = eprefix else {
        return path.to_owned();
    };
    if let Some(rest) = path.strip_prefix(ep)
        && (rest.is_empty() || rest.starts_with('/'))
    {
        return if rest.is_empty() {
            "/".to_owned()
        } else {
            rest.to_owned()
        };
    }
    path.to_owned()
}

/// Builds canonical `@world` record atoms matching `merge_helper.py`: uses
/// `item.world_atom` when non-empty, otherwise derives `category/package` via
/// `mortis_pms::Cpv`.
pub(crate) fn build_record_atoms(merged: &[MergedSummary]) -> Vec<String> {
    let mut atoms = Vec::new();
    for item in merged {
        if !item.record_world {
            continue;
        }
        let atom = item
            .world_atom
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| {
                item.cpv
                    .parse::<Cpv>()
                    .map(|c| c.cp())
                    .unwrap_or_else(|_| item.cpv.trim().to_owned())
            });
        if !atom.is_empty() {
            atoms.push(atom);
        }
    }
    atoms
}

/// Runs host `ldconfig -X` directly (matching Portage 3.0.83's
/// `portage/util/env_update.py::_env_update` while eliminating container-to-host
/// execution of guest binaries, `SEC-5`) when shared libraries changed:
/// - `ROOT == /` (unprefixed): invokes host `/sbin/ldconfig -X` (falling back
///   to `ldconfig` in `PATH`) with a scrubbed subprocess environment.
/// - `ROOT != /` (or prefixed `EROOT`): confines `eroot` and its `etc` /
///   `sbin/ldconfig` checks via [`resolve_in_root_path`]; invokes host
///   `{chost}-ldconfig -X -r <eroot>` from `PATH` when present, or host
///   `/sbin/ldconfig -X -r <eroot>` (falling back to host `ldconfig` in `PATH`)
///   when `CHOST == CBUILD` (or either is unset) and the guest root carries a
///   non-symlink executable `ldconfig` (skipping glibc-less isolated roots and
///   NEVER executing guest `<eroot>/sbin/ldconfig` on the host).
pub(crate) fn run_ldconfig_best_effort(
    root: &Path,
    eroot: &Path,
    chost: Option<&str>,
    cbuild: Option<&str>,
) {
    let path_env = std::env::var_os("PATH");
    run_ldconfig_with_host(
        root,
        eroot,
        chost,
        cbuild,
        path_env.as_deref(),
        Path::new("/sbin/ldconfig"),
    );
}

fn build_ldconfig_command(bin: &Path, target_eroot: Option<&Path>) -> Command {
    let mut cmd = Command::new(bin);
    scrub_command_env(&mut cmd, ScrubProfile::HostTool);
    cmd.arg("-X");
    if let Some(target) = target_eroot {
        cmd.arg("-r").arg(target);
    }
    cmd.current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0);
    cmd
}

fn run_ldconfig_with_host(
    root: &Path,
    eroot: &Path,
    chost: Option<&str>,
    cbuild: Option<&str>,
    path_env: Option<&OsStr>,
    host_sbin: &Path,
) {
    let Some((bin, target_eroot)) =
        resolve_ldconfig_invocation(root, eroot, chost, cbuild, path_env, host_sbin)
    else {
        return;
    };
    let mut cmd = build_ldconfig_command(&bin, target_eroot.as_deref());
    for attempt in 0..5 {
        match cmd.status() {
            Err(err) if err.raw_os_error() == Some(libc::ETXTBSY) && attempt < 4 => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            _ => break,
        }
    }
}

fn is_confined_real_dir(root: &Path, path: &Path) -> bool {
    resolve_in_root_path(root, path, false)
        .ok()
        .and_then(|p| fs::symlink_metadata(p).ok())
        .is_some_and(|m| m.file_type().is_dir())
}

fn has_confined_guest_ldconfig(root: &Path, eroot: &Path) -> bool {
    ["sbin/ldconfig", "usr/sbin/ldconfig"].iter().any(|rel| {
        resolve_in_root_path(root, &eroot.join(rel), false)
            .ok()
            .and_then(|p| fs::symlink_metadata(p).ok())
            .is_some_and(|m| m.file_type().is_file() && (m.permissions().mode() & 0o111) != 0)
    })
}

fn resolve_host_ldconfig(host_sbin: &Path, path_env: Option<&OsStr>) -> Option<PathBuf> {
    if is_executable_file(host_sbin) {
        return Some(host_sbin.to_path_buf());
    }
    find_executable_in_path("ldconfig", path_env)
}

fn resolve_ldconfig_invocation(
    root: &Path,
    eroot: &Path,
    chost: Option<&str>,
    cbuild: Option<&str>,
    path_env: Option<&OsStr>,
    host_sbin: &Path,
) -> Option<(PathBuf, Option<PathBuf>)> {
    if is_root_slash(root) && is_root_slash(eroot) {
        return resolve_host_ldconfig(host_sbin, path_env).map(|bin| (bin, None));
    }

    let confined_eroot = resolve_in_root_path(root, eroot, false).ok()?;
    if fs::symlink_metadata(&confined_eroot).is_ok_and(|m| !m.file_type().is_dir()) {
        return None;
    }

    if !is_confined_real_dir(root, &root.join("etc"))
        && !is_confined_real_dir(root, &confined_eroot.join("etc"))
    {
        return None;
    }

    let chost = chost.map(str::trim).filter(|s| !s.is_empty());
    let cbuild = cbuild.map(str::trim).filter(|s| !s.is_empty());
    let is_cross = matches!((chost, cbuild), (Some(h), Some(b)) if h != b);

    if let Some(chost) = chost
        && let Some(cross) = find_executable_in_path(&format!("{chost}-ldconfig"), path_env)
    {
        return Some((cross, Some(confined_eroot)));
    }

    if is_cross {
        return None;
    }

    if !has_confined_guest_ldconfig(root, &confined_eroot) {
        return None;
    }

    resolve_host_ldconfig(host_sbin, path_env).map(|bin| (bin, Some(confined_eroot)))
}

#[cfg(test)]
fn resolve_ldconfig_bin(
    root: &Path,
    eroot: &Path,
    chost: Option<&str>,
    cbuild: Option<&str>,
    path_env: Option<&OsStr>,
) -> Option<PathBuf> {
    resolve_ldconfig_invocation(
        root,
        eroot,
        chost,
        cbuild,
        path_env,
        Path::new("/sbin/ldconfig"),
    )
    .map(|(bin, _)| bin)
}

fn find_executable_in_path(name: &str, path_env: Option<&OsStr>) -> Option<PathBuf> {
    let path_env = path_env?;
    for dir in std::env::split_paths(path_env) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let cand = dir.join(name);
        if is_executable_file(&cand) {
            return Some(cand);
        }
    }
    None
}

/// Per-wave merge hints derived from [`ResolvePlan`] (planned PMS soft-blocker
/// CPVs and post-`slotmove`/`move` replacing CPVs keyed by action CPV).
#[derive(Debug, Default)]
pub(crate) struct WaveMergeContext {
    pub(crate) soft_blockers: BTreeMap<String, Vec<String>>,
    pub(crate) replacing_cpvs: BTreeMap<String, Vec<String>>,
}

pub(crate) fn extract_wave_merge_context(plan: &ResolvePlan) -> WaveMergeContext {
    let mut soft_sets: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut repl_sets: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for action in &plan.actions {
        if action.kind == ActionKind::Uninstall {
            for dep in &action.deps {
                if dep.kind == DepEdgeKind::SoftBlocker
                    && let Some(owner) = plan.actions.get(dep.target_index)
                    && owner.kind != ActionKind::Uninstall
                    && action.cpv != owner.cpv
                {
                    soft_sets
                        .entry(owner.cpv.clone())
                        .or_default()
                        .insert(action.cpv.clone());
                }
            }
            continue;
        }
        if let Some(old) = action.old_cpv.as_deref()
            && !old.is_empty()
            && old != action.cpv
        {
            repl_sets
                .entry(action.cpv.clone())
                .or_default()
                .insert(old.to_owned());
        }
        for dep in &action.deps {
            if dep.kind == DepEdgeKind::SoftBlocker
                && let Some(target) = plan.actions.get(dep.target_index)
            {
                let blocked_cpv = if target.kind == ActionKind::Uninstall {
                    Some(target.cpv.as_str())
                } else {
                    target.old_cpv.as_deref()
                };
                if let Some(bcpv) = blocked_cpv
                    && !bcpv.is_empty()
                    && bcpv != action.cpv
                {
                    soft_sets
                        .entry(action.cpv.clone())
                        .or_default()
                        .insert(bcpv.to_owned());
                }
            }
        }
    }

    for b in &plan.blockers {
        if b.kind != BlockerKind::Soft || !b.resolved {
            continue;
        }
        if plan
            .actions
            .iter()
            .any(|a| a.kind != ActionKind::Uninstall && a.cpv == b.owner)
        {
            let set = soft_sets.entry(b.owner.clone()).or_default();
            for blocked in &b.blocked {
                if !blocked.is_empty() && blocked != &b.owner {
                    set.insert(blocked.clone());
                }
            }
        }
        for blocked in &b.blocked {
            if plan
                .actions
                .iter()
                .any(|a| a.kind != ActionKind::Uninstall && a.cpv == *blocked)
                && !b.owner.is_empty()
                && b.owner != *blocked
            {
                soft_sets
                    .entry(blocked.clone())
                    .or_default()
                    .insert(b.owner.clone());
            }
        }
    }

    WaveMergeContext {
        soft_blockers: soft_sets
            .into_iter()
            .map(|(k, v)| (k, v.into_iter().collect()))
            .collect(),
        replacing_cpvs: repl_sets
            .into_iter()
            .map(|(k, v)| (k, v.into_iter().collect()))
            .collect(),
    }
}

pub(crate) fn append_update_replacing_cpvs(
    vdb_dir: &Path,
    pcfg: &PortageConfig,
    new_cpv_str: &str,
    new_slot: &str,
    out: &mut Vec<String>,
) {
    let Ok(new_cpv) = new_cpv_str.parse::<Cpv>() else {
        return;
    };
    let target_cpn = new_cpv.cpn();
    let target_slot = new_slot.split('/').next().unwrap_or(new_slot).trim();
    let mut cats: BTreeSet<String> = BTreeSet::new();
    cats.insert(target_cpn.category.clone());
    for entry in &pcfg.updates.entries {
        if let mortis_store::config::UpdateEntry::Move { old, .. } = entry
            && pcfg.updates.rewrite_cpn(old) == target_cpn
        {
            cats.insert(old.category.clone());
        }
    }
    for cat in cats {
        let Ok(rd) = fs::read_dir(vdb_dir.join(&cat)) else {
            continue;
        };
        for ent in rd.flatten() {
            let name = ent.file_name().to_string_lossy().into_owned();
            if name.starts_with('.')
                || name.starts_with("-MERGING-")
                || !ent.file_type().is_ok_and(|t| t.is_dir())
            {
                continue;
            }
            let cand_str = format!("{cat}/{name}");
            let Ok(cand_cpv) = cand_str.parse::<Cpv>() else {
                continue;
            };
            if pcfg.updates.rewrite_cpv(&cand_cpv).cpn() != target_cpn {
                continue;
            }
            let raw_slot = read_vdb_field(&ent.path(), "SLOT").unwrap_or_else(|| "0".to_owned());
            let parsed_slot = raw_slot.parse::<Slot>().unwrap_or(Slot {
                slot: raw_slot,
                subslot: None,
            });
            let eff_slot = pcfg.updates.rewrite_slot(&cand_cpv, &parsed_slot);
            if eff_slot.slot == target_slot && cand_str != new_cpv_str {
                out.push(cand_str);
            }
        }
    }
}

/// Returns `true` when Portage's Python `dblink` `_pre_merge_backup` (`quickpkg`)
/// must run for this merge (`FEATURES=unmerge-backup`, or
/// `FEATURES=downgrade-backup` when replacing a higher installed version).
pub(crate) fn should_delegate_backup_merge(
    cfg: &MergeConfig,
    new_cpv: &str,
    new_slot: &str,
    extra_replacing: &[String],
) -> bool {
    if cfg.features.unmerge_backup {
        return true;
    }
    cfg.features.downgrade_backup
        && is_replacing_higher_version(&cfg.vdb_dir, new_cpv, new_slot, extra_replacing)
}

fn is_replacing_higher_version(
    vdb_dir: &Path,
    new_cpv_str: &str,
    new_slot: &str,
    extra_replacing: &[String],
) -> bool {
    let Ok(new_cpv) = new_cpv_str.parse::<Cpv>() else {
        return false;
    };
    let target_slot = new_slot.split('/').next().unwrap_or(new_slot).trim();
    if let Ok(rd) = fs::read_dir(vdb_dir.join(&new_cpv.category)) {
        for ent in rd.flatten() {
            let name = ent.file_name().to_string_lossy().into_owned();
            if name.starts_with('.')
                || name.starts_with("-MERGING-")
                || !ent.file_type().is_ok_and(|t| t.is_dir())
            {
                continue;
            }
            let cand_str = format!("{}/{name}", new_cpv.category);
            let Ok(cand) = cand_str.parse::<Cpv>() else {
                continue;
            };
            if cand.package != new_cpv.package {
                continue;
            }
            let raw_slot = read_vdb_field(&ent.path(), "SLOT").unwrap_or_else(|| "0".to_owned());
            let base = raw_slot.split('/').next().unwrap_or(&raw_slot).trim();
            if (base == target_slot || extra_replacing.iter().any(|c| c == &cand_str))
                && cand.version > new_cpv.version
            {
                return true;
            }
        }
    }
    for extra in extra_replacing {
        if let Ok(cand) = extra.parse::<Cpv>()
            && vdb_dir.join(&cand.category).join(cand.pf()).is_dir()
            && cand.version > new_cpv.version
        {
            return true;
        }
    }
    false
}

/// Opens `&task.pkg_path` ONCE (`O_NOFOLLOW | O_NONBLOCK`, `fstat(S_ISREG)`),
/// inspects whether it is a legacy `.tbz2`/`.xpak` archive on that exact fd,
/// enforces the resolved OpenPGP signature policy on `/proc/self/fd/<fd>`, and
/// returns `(verified_file_at_offset_0, is_legacy_xpak)` (`S-05`).
pub(crate) fn open_and_verify_binpkg_fd(
    task: &BinpkgMergeTask,
    req_sig: bool,
    ign_sig: bool,
    repo_policy: Option<bool>,
    verifier: Option<&dyn SignatureVerifier>,
) -> Result<(File, bool), ExecError> {
    let mut file = open_regular_nofollow(&task.pkg_path).map_err(|err| ExecError::Merge {
        cpv: task.cpv.clone(),
        message: format!(
            "failed to safely open binpkg '{}': {err}",
            task.pkg_path.display()
        ),
    })?;
    let is_xpak = is_legacy_xpak_file(&mut file, &task.pkg_path);
    file.seek(SeekFrom::Start(0))
        .map_err(|err| ExecError::Merge {
            cpv: task.cpv.clone(),
            message: format!(
                "failed to rewind binpkg '{}': {err}",
                task.pkg_path.display()
            ),
        })?;

    let require_sig = if req_sig {
        true
    } else if ign_sig || repo_policy == Some(false) {
        return Ok((file, is_xpak));
    } else {
        repo_policy == Some(true)
    };

    if is_xpak {
        if require_sig {
            return Err(ExecError::Merge {
                cpv: task.cpv.clone(),
                message: "legacy xpak/tbz2 binary package cannot be verified: OpenPGP signatures require GPKG format (binpkg-request-signature / verify-signature)".to_owned(),
            });
        }
        return Ok((file, true));
    }

    let fd_path = PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()));
    let fmt_verify_err = |err: StoreError| {
        let detail = match err {
            StoreError::Unsigned(_) => format!("unsigned gpkg: {}", task.pkg_path.display()),
            other => other.to_string(),
        };
        ExecError::Merge {
            cpv: task.cpv.clone(),
            message: format!("binpkg signature verification failed: {detail}"),
        }
    };

    let Some(verifier) = verifier else {
        if require_sig {
            return Err(ExecError::Merge {
                cpv: task.cpv.clone(),
                message: "binpkg signature verification required but no OpenPGP keyring loaded"
                    .to_owned(),
            });
        }
        return match gpkg_has_signature(&fd_path) {
            Ok(false) => {
                file.seek(SeekFrom::Start(0)).map_err(ExecError::Io)?;
                Ok((file, false))
            }
            Ok(true) => Err(ExecError::Merge {
                cpv: task.cpv.clone(),
                message: "signed binpkg cannot be verified because no OpenPGP keyring is loaded"
                    .to_owned(),
            }),
            Err(err) => Err(ExecError::Merge {
                cpv: task.cpv.clone(),
                message: format!("binpkg signature inspection failed: {err}"),
            }),
        };
    };

    if !require_sig {
        match gpkg_has_signature(&fd_path) {
            Ok(false) => {
                file.seek(SeekFrom::Start(0)).map_err(ExecError::Io)?;
                return Ok((file, false));
            }
            Ok(true) => {}
            Err(err) => {
                return Err(ExecError::Merge {
                    cpv: task.cpv.clone(),
                    message: format!("binpkg signature inspection failed: {err}"),
                });
            }
        }
    }

    verify_gpkg(&fd_path, verifier).map_err(fmt_verify_err)?;
    file.seek(SeekFrom::Start(0)).map_err(ExecError::Io)?;
    Ok((file, false))
}

pub(crate) fn is_legacy_xpak_file(file: &mut File, path: &Path) -> bool {
    if let Some(name) = path.file_name().and_then(|s| s.to_str())
        && (name.ends_with(".tbz2") || name.ends_with(".xpak"))
    {
        return true;
    }
    let Ok(meta) = file.metadata() else {
        return false;
    };
    if meta.len() < 16 {
        return false;
    }
    let mut trailer = [0u8; 16];
    file.seek(SeekFrom::End(-16)).is_ok()
        && file.read_exact(&mut trailer).is_ok()
        && &trailer[..8] == b"XPAKSTOP"
        && &trailer[12..] == b"STOP"
}

pub(crate) fn is_gpkg_path(path: &Path) -> bool {
    path.file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|name| name.ends_with(".gpkg.tar"))
}

pub(crate) fn binpkg_input(task: &BinpkgMergeTask) -> BinpkgMergeInput {
    BinpkgMergeInput {
        cpv: task.cpv.clone(),
        slot: task.slot.clone(),
        pkg_path: task.pkg_path.clone(),
        build_id: task.build_id,
        repo: task.repo.clone(),
        defined_phases: Vec::new(),
    }
}

pub(crate) fn merge_result_to_outcome(res: MergeResult, elapsed_ms: u64) -> MergeOutcome {
    let mut protected_files: Vec<String> = res
        .protected_files
        .into_iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    protected_files.sort();
    protected_files.dedup();
    let preserved_libs = if res.preserved_libs.is_empty() {
        Vec::new()
    } else {
        let mut paths: Vec<String> = res
            .preserved_libs
            .into_iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        paths.sort();
        paths.dedup();
        vec![PreservedLib {
            cpv: res.cpv,
            paths,
        }]
    };
    MergeOutcome {
        elapsed_ms,
        protected_files,
        preserved_libs,
        notices: res.notices,
    }
}

#[cfg(test)]
#[path = "native_finalize_tests.rs"]
mod tests;
