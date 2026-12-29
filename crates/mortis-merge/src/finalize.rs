//! Pure-Rust wave-finalization primitives replacing Python helper round-trips:
//! - [`update_world_locked`]: Portage OFD-locked atomic `@world` updates
//! - [`find_cfg_updates`]: `CONFIG_PROTECT` / `CONFIG_PROTECT_MASK` `._cfgNNNN_*` scan
//! - [`read_preserved_libs_summary`]: structured `preserved_libs_registry` summary
//! - [`regen_info_dirs`]: Portage-exact GNU info `dir` index regeneration

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::ffi::OsString;
use std::fs::{self, OpenOptions, Permissions};
use std::io::{ErrorKind, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, fchown};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use mortis_store::StoreError;
use mortis_store::lock::LockGuard;

use crate::MergeError;
use crate::elf::PreservedLibRegistry;
use crate::root_path::{normalize_lexical, resolve_in_root_path, resolve_in_root_rel};
use crate::sys_unix::{fsync_dir, is_writable, portage_gid, random_u64};

static WORLD_TMP_SEQ: AtomicU64 = AtomicU64::new(0);
const INSTALL_INFO_BIN: &str = "/usr/bin/install-info";
const DEFAULT_INFO_DIRS: &[&str] = &["/usr/share/info"];
const INFO_DIR_EXTENSIONS: &[&str] = &["", ".gz", ".bz2", ".xz", ".lz", ".lz4", ".zst", ".lzma"];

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
    let var_portage = resolve_in_root_path(&root_norm, &eroot_norm.join("var/lib/portage"), true)?;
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
    let target_path = resolve_in_root_path(root_norm, world_path, true)?;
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
    let target_path = resolve_in_root_path(root_norm, world_path, true)?;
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
    let root_base = fs::canonicalize(root).unwrap_or_else(|_| normalize_lexical(root));
    let eroot_base = fs::canonicalize(eroot).unwrap_or_else(|_| normalize_lexical(eroot));
    let eprefix = eroot_base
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
    let reg_path = eroot.join("var/lib/portage/preserved_libs_registry");
    let effective_root = detect_preserved_root_for_eroot(eroot, &reg_path);
    read_preserved_libs_summary_in_root(&effective_root, eroot)
}

/// Prefix-aware [`read_preserved_libs_summary`] resolving tracked library paths
/// relative to `root` (`ROOT`) while reading the registry from
/// `<eroot>/var/lib/portage/preserved_libs_registry` (matching Portage
/// `PreservedLibsRegistry(settings["ROOT"], ...)`).
pub fn read_preserved_libs_summary_in_root(
    root: &Path,
    eroot: &Path,
) -> Result<Vec<(String, Vec<String>)>, MergeError> {
    let reg_path = eroot.join("var/lib/portage/preserved_libs_registry");
    let reg = PreservedLibRegistry::load(root, &reg_path)?;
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
    let Ok(raw) = fs::read_to_string(reg_path) else {
        return eroot_norm;
    };
    let Ok(parsed) = serde_json::from_str::<BTreeMap<String, serde_json::Value>>(&raw) else {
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

/// Regenerates GNU info `dir` directory indices under `eroot` matching Portage
/// 3.0.83's `portage/util/_info_files.py::chk_updated_info_files`.
///
/// Defaults to `&["/usr/share/info"]` when `info_dirs` is empty and acts as a
/// silent no-op when `install-info` is absent. Resolves `install-info` via
/// `<eroot>/usr/bin/install-info`, `PATH`, and `/usr/bin/install-info`.
/// Individual malformed info files are non-fatal, existing `dir<ext>` indices
/// are backed up to `dir<ext>.old` (restored if no new `dir` is produced, then
/// cleaned up), and directories containing `.keepinfodir*` or lacking write
/// permission are skipped.
pub fn regen_info_dirs(eroot: &Path, info_dirs: &[&str]) {
    if let Some(bin) = resolve_install_info_bin(eroot) {
        regen_info_dirs_with(eroot, info_dirs, &bin);
    }
}

fn resolve_install_info_bin(eroot: &Path) -> Option<PathBuf> {
    let eroot_bin = eroot.join("usr/bin/install-info");
    if eroot_bin.is_file() {
        return Some(eroot_bin);
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join("install-info");
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    let fallback = PathBuf::from(INSTALL_INFO_BIN);
    fallback.is_file().then_some(fallback)
}

fn regen_info_dirs_with(eroot: &Path, info_dirs: &[&str], install_info: &Path) {
    if !install_info.exists() {
        return;
    }
    let dirs = if info_dirs.is_empty() {
        DEFAULT_INFO_DIRS
    } else {
        info_dirs
    };
    let mut seen = HashSet::new();
    for &raw_dir in dirs {
        let dir = raw_dir.trim();
        if dir.is_empty() {
            continue;
        }
        let Ok(inforoot) = resolve_in_root_rel(eroot, dir, true) else {
            continue;
        };
        if !seen.insert(inforoot.clone())
            || !fs::symlink_metadata(&inforoot).is_ok_and(|m| m.file_type().is_dir())
            || !is_writable(&inforoot)
        {
            continue;
        }
        let Ok(rd) = fs::read_dir(&inforoot) else {
            continue;
        };
        let mut names: Vec<OsString> = rd.flatten().map(|e| e.file_name()).collect();
        if names
            .iter()
            .any(|n| n.as_bytes().starts_with(b".keepinfodir"))
        {
            continue;
        }
        names.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));

        let dir_file = inforoot.join("dir");
        let mut moved_old_dir = false;
        let mut processed_count = 0usize;

        for name in &names {
            let bytes = name.as_bytes();
            if bytes.starts_with(b".") || is_info_dir_index_name(bytes) {
                continue;
            }
            let full = inforoot.join(name);
            if full.is_dir() {
                continue;
            }
            if processed_count == 0 {
                for ext in INFO_DIR_EXTENSIONS {
                    let src = inforoot.join(format!("dir{ext}"));
                    let dst = inforoot.join(format!("dir{ext}.old"));
                    if fs::rename(&src, &dst).is_ok() {
                        moved_old_dir = true;
                    }
                }
            }
            processed_count += 1;
            let mut dir_arg = OsString::from("--dir-file=");
            dir_arg.push(&dir_file);
            let mut cmd = Command::new(install_info);
            cmd.arg(&dir_arg)
                .arg(&full)
                .env("LANG", "C")
                .env("LANGUAGE", "C")
                .stdin(Stdio::null());
            for attempt in 0..5 {
                match cmd.output() {
                    Err(err) if err.raw_os_error() == Some(libc::ETXTBSY) && attempt < 4 => {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    _ => break,
                }
            }
        }

        if moved_old_dir && !dir_file.exists() {
            for ext in INFO_DIR_EXTENSIONS {
                let bak = inforoot.join(format!("dir{ext}.old"));
                let dst = inforoot.join(format!("dir{ext}"));
                let _ = fs::rename(&bak, &dst);
            }
        }
        for ext in INFO_DIR_EXTENSIONS {
            let _ = fs::remove_file(inforoot.join(format!("dir{ext}.old")));
        }
    }
}

fn is_info_dir_index_name(name: &[u8]) -> bool {
    let Some(rest) = name.strip_prefix(b"dir") else {
        return false;
    };
    let rest = rest.strip_suffix(b".old").unwrap_or(rest);
    INFO_DIR_EXTENSIONS.iter().any(|ext| rest == ext.as_bytes())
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
    let target_path = resolve_in_root_path(root_norm, world_path, true)?;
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
mod tests {
    use super::*;

    fn mk_tmp(tag: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "mortis-finalize-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_fake_install_info(path: &Path, log: &Path, create_dir_file: bool) {
        let body = if create_dir_file {
            format!(
                "#!/bin/sh\n\
                 printf '%s|%s|%s|%s\\n' \"$LANG\" \"$LANGUAGE\" \"$1\" \"$2\" >> \"{}\"\n\
                 df=\"${{1#--dir-file=}}\"\n\
                 printf '%s\\n' \"$(basename \"$2\")\" >> \"$df\"\n",
                log.display()
            )
        } else {
            format!(
                "#!/bin/sh\n\
                 printf '%s|%s\\n' \"$1\" \"$2\" >> \"{}\"\n\
                 echo 'install-info: malformed input' >&2\n\
                 exit 1\n",
                log.display()
            )
        };
        fs::write(path, body).unwrap();
        fs::set_permissions(path, Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn regen_info_dirs_matches_portage_filtering_backup_cleanup_and_env() {
        let tmp = mk_tmp("info-filter");
        let eroot = tmp.join("eroot");
        let info = eroot.join("usr/share/info");
        fs::create_dir_all(info.join("subdir")).unwrap();

        // Real info files (unsorted) + files that MUST be skipped.
        fs::write(info.join("zeta.info.gz"), b"z").unwrap();
        fs::write(info.join("alpha.info"), b"a").unwrap();
        fs::write(info.join("dircolors.info"), b"dc").unwrap();
        fs::write(info.join(".hidden.info"), b"h").unwrap();
        fs::write(info.join("dir"), b"stale-dir").unwrap();
        fs::write(info.join("dir.gz"), b"stale-dir-gz").unwrap();
        fs::write(info.join("dir.xz.old"), b"stale-old").unwrap();

        let fake_bin = tmp.join("install-info");
        let log = tmp.join("calls.log");
        write_fake_install_info(&fake_bin, &log, true);

        // Missing install-info binary is a silent no-op.
        regen_info_dirs_with(&eroot, &[], &tmp.join("missing-install-info"));
        assert_eq!(fs::read_to_string(info.join("dir")).unwrap(), "stale-dir");

        // Run with fake install-info and empty info_dirs (defaults to /usr/share/info).
        regen_info_dirs_with(&eroot, &[], &fake_bin);

        let lines: Vec<String> = fs::read_to_string(&log)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        let expected_df = format!("--dir-file={}", info.join("dir").display());
        assert_eq!(
            lines,
            vec![
                format!("C|C|{expected_df}|{}", info.join("alpha.info").display()),
                format!(
                    "C|C|{expected_df}|{}",
                    info.join("dircolors.info").display()
                ),
                format!("C|C|{expected_df}|{}", info.join("zeta.info.gz").display()),
            ]
        );
        assert_eq!(
            fs::read_to_string(info.join("dir")).unwrap(),
            "alpha.info\ndircolors.info\nzeta.info.gz\n"
        );
        // Old dir backups & stale .old cruft must all be removed.
        for gone in ["dir.old", "dir.gz", "dir.gz.old", "dir.xz.old"] {
            assert!(!info.join(gone).exists(), "{gone} should have been removed");
        }

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn regen_info_dirs_skips_keepinfodir_and_restores_old_dir_when_all_fail() {
        let tmp = mk_tmp("info-guards");
        let eroot = tmp.join("eroot");
        let kept = eroot.join("usr/share/info-keep");
        let broken = eroot.join("usr/share/info-broken");
        fs::create_dir_all(&kept).unwrap();
        fs::create_dir_all(&broken).unwrap();

        fs::write(kept.join(".keepinfodir-custom"), b"").unwrap();
        fs::write(kept.join("foo.info"), b"f").unwrap();
        fs::write(kept.join("dir"), b"original-kept").unwrap();

        fs::write(broken.join("bad.info"), b"bad").unwrap();
        fs::write(broken.join("dir"), b"original-broken").unwrap();

        let fake_fail = tmp.join("install-info-fail");
        let log = tmp.join("fail.log");
        write_fake_install_info(&fake_fail, &log, false);

        regen_info_dirs_with(
            &eroot,
            &["/usr/share/info-keep", "/usr/share/info-broken"],
            &fake_fail,
        );

        let recorded = fs::read_to_string(&log).unwrap();
        assert!(!recorded.contains("info-keep"), ".keepinfodir must skip");
        assert!(recorded.contains("bad.info"));
        assert_eq!(
            fs::read_to_string(kept.join("dir")).unwrap(),
            "original-kept"
        );
        // Malformed info produced no new `dir` -> old `dir` restored and `dir.old` cleaned!
        assert_eq!(
            fs::read_to_string(broken.join("dir")).unwrap(),
            "original-broken"
        );
        assert!(!broken.join("dir.old").exists());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn regen_info_dirs_real_install_info_generates_valid_dir_index() {
        if !Path::new(INSTALL_INFO_BIN).exists() {
            return;
        }
        let tmp = mk_tmp("info-real");
        let eroot = tmp.join("eroot");
        let info = eroot.join("usr/share/info");
        fs::create_dir_all(&info).unwrap();
        fs::write(
            info.join("mortis-demo.info"),
            b"This is mortis-demo.info, produced by test.\n\n\
              INFO-DIR-SECTION Miscellaneous\n\
              START-INFO-DIR-ENTRY\n\
              * MortisDemo: (mortis-demo).    Demo entry for parity test.\n\
              END-INFO-DIR-ENTRY\n\n\
              File: mortis-demo.info,  Node: Top,  Up: (dir)\n",
        )
        .unwrap();

        regen_info_dirs(&eroot, &[]);

        let dir_txt = fs::read_to_string(info.join("dir")).unwrap();
        assert!(
            dir_txt.contains("* MortisDemo: (mortis-demo)."),
            "unexpected dir content: {dir_txt}"
        );
        assert!(!info.join("dir.old").exists());

        // Read-only directory is skipped cleanly when non-writable.
        let ro_info = eroot.join("usr/share/info-ro");
        fs::create_dir_all(&ro_info).unwrap();
        fs::write(ro_info.join("ro.info"), b"not-processed").unwrap();
        fs::set_permissions(&ro_info, Permissions::from_mode(0o555)).unwrap();
        if !is_writable(&ro_info) {
            regen_info_dirs(&eroot, &["/usr/share/info-ro"]);
            assert!(!ro_info.join("dir").exists());
        }
        fs::set_permissions(&ro_info, Permissions::from_mode(0o755)).unwrap();

        let _ = fs::remove_dir_all(&tmp);
    }
}
