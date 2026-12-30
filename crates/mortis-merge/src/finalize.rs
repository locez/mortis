//! Pure-Rust wave-finalization primitives replacing Python helper round-trips:
//! - [`update_world_locked`]: Portage OFD-locked atomic `@world` updates
//! - [`find_cfg_updates`]: `CONFIG_PROTECT` / `CONFIG_PROTECT_MASK` `._cfgNNNN_*` scan
//! - [`read_preserved_libs_summary`]: structured `preserved_libs_registry` summary
//! - [`regen_info_dirs`]: Portage-exact GNU info `dir` index regeneration

#[path = "finalize_info.rs"]
mod info;

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs::{self, OpenOptions, Permissions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, fchown};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use mortis_store::StoreError;
use mortis_store::lock::LockGuard;
use mortis_store::sys::root_path::{normalize_lexical, resolve_in_root_path, resolve_in_root_rel};
use mortis_store::sys::safe_fs::{random_u64, read_regular_file_capped};

use crate::MergeError;
use crate::elf::PreservedLibRegistry;
use crate::root_path::resolve_state_path_in_root;
use crate::sys_unix::{fsync_dir, portage_gid};

pub use info::regen_info_dirs;
#[cfg(test)]
use info::{INSTALL_INFO_BIN, regen_info_dirs_with, resolve_install_info_bin_with};

static WORLD_TMP_SEQ: AtomicU64 = AtomicU64::new(0);
const MAX_PLIB_SUMMARY_BYTES: u64 = 32 * 1024 * 1024;

/// Result of updating `<eroot>/var/lib/portage/world` via [`update_world_locked`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorldUpdateOutcome {
    /// All canonical atoms ensured in `@world` for `record` (whether newly
    /// added or already present, deduplicated preserving order).
    pub recorded_world: Vec<String>,
    /// Exact atoms that were present in `@world` and actually removed on disk
    /// (deduplicated preserving order).
    pub deselected_world: Vec<String>,
    /// Human-readable notices matching Portage (`"recorded <atom> in @world"`,
    /// `"deselected <atom> from @world"`).
    pub world_notices: Vec<String>,
}

/// Atomically updates `<eroot>/var/lib/portage/world` under Portage's OFD
/// advisory lock (`.world.portage_lockfile`), recording `record` atoms and
/// removing `deselect` atoms with deterministic sorted output.
///
/// Confines symlink resolution strictly inside `eroot`. For Prefix layouts
/// where `ROOT != EROOT`, prefer [`update_world_locked_in_root`].
///
/// Fast no-op when both `record` and `deselect` are empty. Creates
/// `<eroot>/var/lib/portage` (`0755`) if needed when recording new atoms,
/// preserves existing permissions (`0644` for new files), and writes via a
/// dot-prefixed sibling temp file + `fsync` + atomic `rename`.
pub fn update_world_locked(
    eroot: &Path,
    record: &[String],
    deselect: &[String],
) -> Result<WorldUpdateOutcome, MergeError> {
    update_world_locked_in_root(eroot, eroot, record, deselect)
}

/// Prefix-aware [`update_world_locked`] confining all symlink traversal for
/// `var/lib/portage/{world,world_sets}` strictly inside `root` (`ROOT`) while
/// targeting `<eroot>/var/lib/portage/{world,world_sets}` (`EROOT = ROOT + EPREFIX`).
pub fn update_world_locked_in_root(
    root: &Path,
    eroot: &Path,
    record: &[String],
    deselect: &[String],
) -> Result<WorldUpdateOutcome, MergeError> {
    let mut record_pkgs = Vec::new();
    let mut record_sets = Vec::new();
    for raw in record {
        let tok = raw.trim();
        if tok.is_empty() {
            continue;
        }
        if tok.starts_with('@') {
            record_sets.push(tok);
        } else {
            record_pkgs.push(tok);
        }
    }
    let mut deselect_pkgs = Vec::new();
    let mut deselect_sets = Vec::new();
    for raw in deselect {
        let tok = raw.trim();
        if tok.is_empty() {
            continue;
        }
        if tok.starts_with('@') {
            deselect_sets.push(tok);
        } else {
            deselect_pkgs.push(tok);
        }
    }
    if record_pkgs.is_empty()
        && deselect_pkgs.is_empty()
        && record_sets.is_empty()
        && deselect_sets.is_empty()
    {
        return Ok(WorldUpdateOutcome::default());
    }

    let root_norm = normalize_lexical(root);
    let eroot_norm = normalize_lexical(eroot);
    if eroot_norm.strip_prefix(&root_norm).is_err() {
        return Err(MergeError::InvalidInput(format!(
            "eroot '{}' is not under root '{}'",
            eroot_norm.display(),
            root_norm.display()
        )));
    }
    let raw_var_portage = eroot_norm.join("var/lib/portage");
    let var_portage = resolve_in_root_path(&root_norm, &raw_var_portage, true)
        .map_err(|e| io_err(&raw_var_portage, e))?;
    let mut outcome = WorldUpdateOutcome::default();
    if !record_pkgs.is_empty() || !deselect_pkgs.is_empty() {
        update_world_file_locked(
            &root_norm,
            &var_portage,
            &var_portage.join("world"),
            &record_pkgs,
            &deselect_pkgs,
            &mut outcome,
        )?;
    }
    if !record_sets.is_empty() || !deselect_sets.is_empty() {
        update_world_file_locked(
            &root_norm,
            &var_portage,
            &var_portage.join("world_sets"),
            &record_sets,
            &deselect_sets,
            &mut outcome,
        )?;
    }
    Ok(outcome)
}

fn update_world_file_locked(
    root_norm: &Path,
    var_portage: &Path,
    world_path: &Path,
    record_atoms: &[&str],
    deselect_atoms: &[&str],
    outcome: &mut WorldUpdateOutcome,
) -> Result<(), MergeError> {
    let target_path =
        resolve_in_root_path(root_norm, world_path, true).map_err(|e| io_err(world_path, e))?;
    if record_atoms.is_empty() && fs::symlink_metadata(&target_path).is_err() {
        return Ok(());
    }
    if !var_portage.is_dir() {
        fs::create_dir_all(var_portage).map_err(|e| io_err(var_portage, e))?;
        let _ = fs::set_permissions(var_portage, Permissions::from_mode(0o755));
    }

    let _lock = match LockGuard::acquire(world_path) {
        Ok(guard) => Some(guard),
        Err(StoreError::Io { source, .. })
            if matches!(
                source.raw_os_error(),
                Some(libc::EACCES | libc::EPERM | libc::ENOSYS | libc::EOPNOTSUPP | libc::ENOLCK)
            ) =>
        {
            None
        }
        Err(err) => return Err(MergeError::Store(err)),
    };

    // Re-resolve under lock in case the symlink changed before lock acquisition.
    let target_path =
        resolve_in_root_path(root_norm, world_path, true).map_err(|e| io_err(world_path, e))?;
    let (existed, existing_perms, mut atoms) = match fs::read_to_string(&target_path) {
        Ok(text) => {
            let perms = fs::symlink_metadata(&target_path)
                .ok()
                .map(|m| m.permissions());
            let set: BTreeSet<String> = text
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
                .map(str::to_owned)
                .collect();
            (true, perms, set)
        }
        Err(e) if e.kind() == ErrorKind::NotFound => (false, None, BTreeSet::new()),
        Err(e) => return Err(io_err(&target_path, e)),
    };

    let mut dirty = !existed && !record_atoms.is_empty();
    let mut recorded_seen: HashSet<&str> =
        outcome.recorded_world.iter().map(String::as_str).collect();
    let mut deselected_seen: HashSet<&str> = outcome
        .deselected_world
        .iter()
        .map(String::as_str)
        .collect();
    let mut new_recorded = Vec::new();
    let mut new_deselected = Vec::new();

    for &atom in record_atoms {
        if atoms.insert(atom.to_owned()) {
            dirty = true;
        }
        if recorded_seen.insert(atom) {
            new_recorded.push(atom.to_owned());
        }
    }
    for &atom in deselect_atoms {
        if atoms.remove(atom) {
            dirty = true;
            if deselected_seen.insert(atom) {
                new_deselected.push(atom.to_owned());
            }
        }
    }

    for atom in new_recorded {
        outcome
            .world_notices
            .push(format!("recorded {atom} in @world"));
        outcome.recorded_world.push(atom);
    }
    for atom in new_deselected {
        outcome
            .world_notices
            .push(format!("deselected {atom} from @world"));
        outcome.deselected_world.push(atom);
    }

    if dirty {
        let mut content = String::new();
        for atom in &atoms {
            content.push_str(atom);
            content.push('\n');
        }
        write_world_atomic(root_norm, &target_path, content.as_bytes(), existing_perms)?;
    }
    Ok(())
}

/// Returns `true` when `<eroot>/etc/env.d` exists as a directory and either
/// `/etc/profile.env` or `/etc/csh.env` is absent inside `eroot`, requiring an
/// initial `env-update` pass.
pub fn needs_initial_env_update(eroot: &Path) -> bool {
    let Ok(env_d) = resolve_in_root_rel(eroot, "/etc/env.d", true) else {
        return false;
    };
    if !fs::symlink_metadata(&env_d).is_ok_and(|m| m.file_type().is_dir()) {
        return false;
    }
    let profile_ok = resolve_in_root_rel(eroot, "/etc/profile.env", false)
        .is_ok_and(|p| fs::symlink_metadata(&p).is_ok());
    let csh_ok = resolve_in_root_rel(eroot, "/etc/csh.env", false)
        .is_ok_and(|p| fs::symlink_metadata(&p).is_ok());
    !profile_ok || !csh_ok
}

/// Scans `CONFIG_PROTECT` targets under `eroot` for pending `._cfgNNNN_*`
/// configuration updates, honoring `-*` / `-<dir>` incremental exclusions,
/// `CONFIG_PROTECT_MASK` prefixes, `ROOT`-confined symlink resolution, and
/// 4-ASCII-digit `NNNN` validation.
///
/// Returned paths are deduplicated and sorted lexicographically.
pub fn find_cfg_updates(
    eroot: &Path,
    config_protect: &[String],
    config_protect_mask: &[String],
) -> Vec<String> {
    find_cfg_updates_in_root(eroot, eroot, config_protect, config_protect_mask)
}

/// Prefix-aware [`find_cfg_updates`] separating `root` (`ROOT`, confining
/// absolute symlink traversal) from `eroot` (`EROOT = ROOT + EPREFIX`, under
/// which `CONFIG_PROTECT` / `CONFIG_PROTECT_MASK` tokens are rooted).
pub fn find_cfg_updates_in_root(
    root: &Path,
    eroot: &Path,
    config_protect: &[String],
    config_protect_mask: &[String],
) -> Vec<String> {
    let effective_protect = effective_protect_tokens(config_protect);
    if effective_protect.is_empty() {
        return Vec::new();
    }
    let effective_mask = effective_protect_tokens(config_protect_mask);
    // Confine `eroot` strictly inside `root` via `resolve_in_root_path` instead
    // of host `fs::canonicalize` (`AGENTS.md §2`, `MERGE-11`) so `ROOT != /`
    // absolute symlinks never escape onto host `/` or silently reset `eprefix`.
    let root_base = normalize_lexical(root);
    let eroot_norm = normalize_lexical(eroot);
    let Ok(eroot_confined) = resolve_in_root_path(&root_base, &eroot_norm, true) else {
        return Vec::new();
    };
    let eprefix = eroot_confined
        .strip_prefix(&root_base)
        .ok()
        .map(|p| p.to_string_lossy().trim_matches('/').to_owned())
        .unwrap_or_default();
    let with_ep = |rel: &str| -> String {
        if eprefix.is_empty() {
            rel.to_owned()
        } else {
            let trimmed = rel.trim_start_matches('/');
            if trimmed.is_empty() {
                format!("/{eprefix}")
            } else {
                format!("/{eprefix}/{trimmed}")
            }
        }
    };

    let protect_rules: Vec<(PathBuf, bool)> = effective_protect
        .iter()
        .filter_map(|rel| {
            let resolved = resolve_rooted_realpath(&root_base, &with_ep(rel))?;
            let is_dir = fs::symlink_metadata(&resolved).is_ok_and(|m| m.file_type().is_dir());
            Some((resolved, is_dir))
        })
        .collect();
    let mask_rules: Vec<(PathBuf, bool)> = effective_mask
        .iter()
        .filter_map(|rel| {
            let resolved = resolve_rooted_realpath(&root_base, &with_ep(rel))?;
            let is_dir = fs::symlink_metadata(&resolved).is_ok_and(|m| m.file_type().is_dir());
            Some((resolved, is_dir))
        })
        .collect();

    let mut found = BTreeSet::new();
    let mut seen_dirs = HashSet::new();

    for rel in &effective_protect {
        let ep_rel = with_ep(rel);
        if let Ok(resolved_full) = resolve_in_root_rel(&root_base, &ep_rel, true)
            && fs::symlink_metadata(&resolved_full).is_ok_and(|m| m.file_type().is_dir())
        {
            if !seen_dirs.insert(resolved_full.clone()) {
                continue;
            }
            walk_cfg_dir(
                &root_base,
                &resolved_full,
                &protect_rules,
                &mask_rules,
                &mut found,
            );
        } else {
            let Ok(target) = resolve_in_root_rel(&root_base, &ep_rel, false) else {
                continue;
            };
            let (Some(parent), Some(base)) =
                (target.parent(), target.file_name().and_then(|s| s.to_str()))
            else {
                continue;
            };
            if base.is_empty()
                || !fs::symlink_metadata(parent).is_ok_and(|m| m.file_type().is_dir())
            {
                continue;
            }
            let real_target = parent.join(base);
            if is_path_masked(&real_target, &protect_rules, &mask_rules) {
                continue;
            }
            let suffix = format!("_{base}");
            if let Ok(rd) = fs::read_dir(parent) {
                for entry in rd.flatten() {
                    let name = entry.file_name();
                    let Some(fname) = name.to_str() else {
                        continue;
                    };
                    if is_cfg_update_file(fname) && fname.as_bytes()[9..] == *suffix.as_bytes() {
                        found.insert(parent.join(fname).to_string_lossy().into_owned());
                    }
                }
            }
        }
    }

    found.into_iter().collect()
}

/// Loads `<eroot>/var/lib/portage/preserved_libs_registry` via
/// [`PreservedLibRegistry::load`] and returns sorted `(owner_cpv, sorted_paths)`
/// pairs with deduplicated paths.
///
/// For Prefix layouts where `ROOT != /` AND `EPREFIX != ""`, prefer
/// [`read_preserved_libs_summary_in_root`]. When called with a host-Prefix
/// `eroot` (`ROOT=/`, `EPREFIX=/opt/gentoo`), automatically detects that
/// registry paths already include `eroot` so `EPREFIX` is not doubled.
pub fn read_preserved_libs_summary(eroot: &Path) -> Result<Vec<(String, Vec<String>)>, MergeError> {
    let reg_path =
        resolve_state_path_in_root(eroot, eroot, "var/lib/portage/preserved_libs_registry")?;
    let effective_root = detect_preserved_root_for_eroot(eroot, &reg_path);
    read_preserved_libs_summary_from_path(&effective_root, &reg_path)
}

/// Prefix-aware [`read_preserved_libs_summary`] resolving tracked library paths
/// relative to `root` (`ROOT`) while reading the registry from
/// `<eroot>/var/lib/portage/preserved_libs_registry` (matching Portage
/// `PreservedLibsRegistry(settings["ROOT"], ...)`) strictly confined inside `root`.
pub fn read_preserved_libs_summary_in_root(
    root: &Path,
    eroot: &Path,
) -> Result<Vec<(String, Vec<String>)>, MergeError> {
    let reg_path =
        resolve_state_path_in_root(root, eroot, "var/lib/portage/preserved_libs_registry")?;
    read_preserved_libs_summary_from_path(root, &reg_path)
}

fn read_preserved_libs_summary_from_path(
    root: &Path,
    reg_path: &Path,
) -> Result<Vec<(String, Vec<String>)>, MergeError> {
    let reg = PreservedLibRegistry::load(root, reg_path)?;
    let mut by_cpv: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for entry in reg.entries.into_values() {
        let paths = by_cpv.entry(entry.cpv).or_default();
        for path in entry.paths {
            if !path.is_empty() {
                paths.insert(path);
            }
        }
    }
    Ok(by_cpv
        .into_iter()
        .filter(|(_, paths)| !paths.is_empty())
        .map(|(cpv, paths)| (cpv, paths.into_iter().collect()))
        .collect())
}

fn detect_preserved_root_for_eroot(eroot: &Path, reg_path: &Path) -> PathBuf {
    let eroot_norm = normalize_lexical(eroot);
    if eroot_norm == Path::new("/") {
        return eroot_norm;
    }
    let eroot_str = eroot_norm.to_string_lossy();
    let Ok(bytes) = read_regular_file_capped(reg_path, MAX_PLIB_SUMMARY_BYTES) else {
        return eroot_norm;
    };
    let Ok(raw) = std::str::from_utf8(&bytes) else {
        return eroot_norm;
    };
    let Ok(parsed) = serde_json::from_str::<BTreeMap<String, serde_json::Value>>(raw) else {
        return eroot_norm;
    };
    let mut saw_any = false;
    let mut all_prefixed = true;
    for val in parsed.values() {
        let Some(paths) = val
            .as_array()
            .and_then(|a| a.get(2))
            .and_then(|v| v.as_array())
        else {
            continue;
        };
        for p in paths.iter().filter_map(|v| v.as_str()) {
            saw_any = true;
            if !p
                .strip_prefix(eroot_str.as_ref())
                .is_some_and(|rest| rest.starts_with('/'))
            {
                all_prefixed = false;
                break;
            }
        }
    }
    if saw_any && all_prefixed {
        PathBuf::from("/")
    } else {
        eroot_norm
    }
}

fn walk_cfg_dir(
    eroot_base: &Path,
    root_dir: &Path,
    protect_rules: &[(PathBuf, bool)],
    mask_rules: &[(PathBuf, bool)],
    found: &mut BTreeSet<String>,
) {
    let mut stack = vec![root_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if is_path_masked(&dir, protect_rules, mask_rules) {
            continue;
        }
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            let name = entry.file_name();
            let Some(fname) = name.to_str() else {
                continue;
            };
            let ft = meta.file_type();
            if ft.is_dir() {
                if !fname.starts_with('.') {
                    stack.push(path);
                }
            } else if ft.is_file()
                || (ft.is_symlink() && {
                    resolve_in_root_path(eroot_base, &path, true).is_ok_and(|t| {
                        !fs::symlink_metadata(&t).is_ok_and(|m| m.file_type().is_dir())
                    })
                })
            {
                if !is_cfg_update_file(fname) {
                    continue;
                }
                let real_target = dir.join(&fname[10..]);
                if !is_path_masked(&real_target, protect_rules, mask_rules) {
                    found.insert(path.to_string_lossy().into_owned());
                }
            }
        }
    }
}

fn effective_protect_tokens(tokens: &[String]) -> Vec<String> {
    let mut active = Vec::new();
    for raw in tokens {
        for tok in raw.split_whitespace() {
            if tok == "-*" {
                active.clear();
            } else if let Some(neg) = tok.strip_prefix('-') {
                if !neg.is_empty() {
                    let target = normalize_token_dir(neg);
                    active.retain(|p: &String| normalize_token_dir(p) != target);
                }
            } else {
                active.push(tok.to_owned());
            }
        }
    }
    active
}

fn normalize_token_dir(tok: &str) -> &str {
    let trimmed = tok.trim_end_matches('/');
    if trimmed.is_empty() { "/" } else { trimmed }
}

fn is_cfg_update_file(fname: &str) -> bool {
    let bytes = fname.as_bytes();
    bytes.len() > 10
        && bytes.starts_with(b"._cfg")
        && bytes[5..9].iter().all(u8::is_ascii_digit)
        && bytes[9] == b'_'
        && !fname.ends_with('~')
        && !fname.to_ascii_lowercase().ends_with(".bak")
}

fn is_path_masked(
    target: &Path,
    protect_rules: &[(PathBuf, bool)],
    mask_rules: &[(PathBuf, bool)],
) -> bool {
    if mask_rules.is_empty() {
        return false;
    }
    let mut best_protect = 0usize;
    for (p, is_dir) in protect_rules {
        if rule_matches(p, *is_dir, target) {
            best_protect = best_protect.max(p.as_os_str().len());
        }
    }
    let mut best_mask = 0usize;
    for (m, is_dir) in mask_rules {
        if rule_matches(m, *is_dir, target) {
            best_mask = best_mask.max(m.as_os_str().len());
        }
    }
    best_mask > 0 && best_mask >= best_protect
}

fn rule_matches(rule: &Path, rule_is_dir: bool, target: &Path) -> bool {
    target == rule || (rule_is_dir && target.starts_with(rule))
}

fn resolve_rooted_realpath(eroot_base: &Path, rel: &str) -> Option<PathBuf> {
    let parent_resolved = resolve_in_root_rel(eroot_base, rel, false).ok()?;
    if fs::symlink_metadata(&parent_resolved).is_ok_and(|m| m.file_type().is_symlink())
        && let Ok(full) = resolve_in_root_rel(eroot_base, rel, true)
        && fs::symlink_metadata(&full).is_ok_and(|m| m.file_type().is_dir())
    {
        return Some(full);
    }
    Some(parent_resolved)
}

fn write_world_atomic(
    root_norm: &Path,
    world_path: &Path,
    bytes: &[u8],
    existing_perms: Option<Permissions>,
) -> Result<(), MergeError> {
    // Match Portage `atomic_ofstream(..., follow_links=True)` strictly confined
    // to `root_norm`: if `world` or `world_sets` is a symlink, atomically
    // replace its `ROOT`-confined resolved target instead of unlinking the
    // symlink or escaping onto host `/`.
    let target_path =
        resolve_in_root_path(root_norm, world_path, true).map_err(|e| io_err(world_path, e))?;
    let parent = target_path.parent().unwrap_or_else(|| Path::new("."));
    let name = target_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("world");
    let seq = WORLD_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let rand = random_u64();
    let tmp = parent.join(format!(
        ".{name}.mortis.{}.{seq}.{rand:016x}",
        std::process::id()
    ));
    let perms = existing_perms.unwrap_or_else(|| Permissions::from_mode(0o644));
    let res = (|| -> std::io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.set_permissions(perms)?;
        if let Some(gid) = portage_gid() {
            let _ = fchown(&f, None, Some(gid));
        }
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, &target_path)?;
        fsync_dir(parent)?;
        Ok(())
    })();
    if let Err(source) = res {
        let _ = fs::remove_file(&tmp);
        return Err(io_err(&target_path, source));
    }
    Ok(())
}

fn io_err(path: &Path, source: std::io::Error) -> MergeError {
    MergeError::Io {
        path: path.to_path_buf(),
        source,
    }
}

#[cfg(test)]
#[path = "finalize_tests.rs"]
mod tests;
