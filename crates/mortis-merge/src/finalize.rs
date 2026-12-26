//! Pure-Rust wave-finalization primitives replacing Python helper round-trips:
//! - [`update_world_locked`]: Portage OFD-locked atomic `@world` updates
//! - [`find_cfg_updates`]: `CONFIG_PROTECT` / `CONFIG_PROTECT_MASK` `._cfgNNNN_*` scan
//! - [`read_preserved_libs_summary`]: structured `preserved_libs_registry` summary

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs::{self, OpenOptions, Permissions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use mortis_store::StoreError;
use mortis_store::lock::LockGuard;

use crate::MergeError;
use crate::elf::PreservedLibRegistry;

static WORLD_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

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
/// Fast no-op when both `record` and `deselect` are empty. Creates
/// `<eroot>/var/lib/portage` (`0755`) if needed when recording new atoms,
/// preserves existing permissions (`0644` for new files), and writes via a
/// dot-prefixed sibling temp file + `fsync` + atomic `rename`.
pub fn update_world_locked(
    eroot: &Path,
    record: &[String],
    deselect: &[String],
) -> Result<WorldUpdateOutcome, MergeError> {
    let record_atoms: Vec<&str> = record
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    let deselect_atoms: Vec<&str> = deselect
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if record_atoms.is_empty() && deselect_atoms.is_empty() {
        return Ok(WorldUpdateOutcome::default());
    }

    let var_portage = eroot.join("var/lib/portage");
    let world_path = var_portage.join("world");
    if record_atoms.is_empty() && !world_path.exists() {
        return Ok(WorldUpdateOutcome::default());
    }
    if !var_portage.is_dir() {
        fs::create_dir_all(&var_portage).map_err(|e| io_err(&var_portage, e))?;
        let _ = fs::set_permissions(&var_portage, Permissions::from_mode(0o755));
    }

    let _lock = match LockGuard::acquire(&world_path) {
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

    let (existed, existing_perms, mut atoms) = match fs::read_to_string(&world_path) {
        Ok(text) => {
            let perms = fs::metadata(&world_path).ok().map(|m| m.permissions());
            let set: BTreeSet<String> = text
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
                .map(str::to_owned)
                .collect();
            (true, perms, set)
        }
        Err(e) if e.kind() == ErrorKind::NotFound => (false, None, BTreeSet::new()),
        Err(e) => return Err(io_err(&world_path, e)),
    };

    let mut dirty = !existed && !record_atoms.is_empty();
    let mut recorded_world = Vec::new();
    let mut recorded_seen = HashSet::new();
    let mut deselected_world = Vec::new();
    let mut deselected_seen = HashSet::new();
    let mut world_notices = Vec::new();

    for atom in record_atoms {
        if atoms.insert(atom.to_owned()) {
            dirty = true;
        }
        if recorded_seen.insert(atom) {
            recorded_world.push(atom.to_owned());
            world_notices.push(format!("recorded {atom} in @world"));
        }
    }
    for atom in deselect_atoms {
        if atoms.remove(atom) {
            dirty = true;
            if deselected_seen.insert(atom) {
                deselected_world.push(atom.to_owned());
                world_notices.push(format!("deselected {atom} from @world"));
            }
        }
    }

    if dirty {
        let mut content = String::new();
        for atom in &atoms {
            content.push_str(atom);
            content.push('\n');
        }
        write_world_atomic(&world_path, content.as_bytes(), existing_perms)?;
    }

    Ok(WorldUpdateOutcome {
        recorded_world,
        deselected_world,
        world_notices,
    })
}

/// Scans `CONFIG_PROTECT` targets under `eroot` for pending `._cfgNNNN_*`
/// configuration updates, honoring `-*` / `-<dir>` incremental exclusions,
/// `CONFIG_PROTECT_MASK` prefixes, and 4-ASCII-digit `NNNN` validation.
///
/// Returned paths are deduplicated and sorted lexicographically.
pub fn find_cfg_updates(
    eroot: &Path,
    config_protect: &[String],
    config_protect_mask: &[String],
) -> Vec<String> {
    let effective_protect = effective_protect_tokens(config_protect);
    if effective_protect.is_empty() {
        return Vec::new();
    }
    let effective_mask = effective_protect_tokens(config_protect_mask);

    let protect_rules: Vec<(PathBuf, bool)> = effective_protect
        .iter()
        .map(|rel| {
            let resolved = resolve_rooted_realpath(eroot, rel);
            let is_dir = fs::metadata(&resolved).is_ok_and(|m| m.is_dir());
            (resolved, is_dir)
        })
        .collect();
    let mask_rules: Vec<(PathBuf, bool)> = effective_mask
        .iter()
        .map(|rel| {
            let resolved = resolve_rooted_realpath(eroot, rel);
            let is_dir = fs::metadata(&resolved).is_ok_and(|m| m.is_dir());
            (resolved, is_dir)
        })
        .collect();

    let mut found = BTreeSet::new();
    let mut seen_dirs = HashSet::new();

    for rel in &effective_protect {
        let target = eroot.join(rel.trim_start_matches('/'));
        if target.is_dir() {
            let real = fs::canonicalize(&target).unwrap_or_else(|_| normalize_lexical(&target));
            if !seen_dirs.insert(real.clone()) {
                continue;
            }
            walk_cfg_dir(&real, &protect_rules, &mask_rules, &mut found);
        } else {
            let trimmed = target.to_string_lossy();
            let trimmed = trimmed.trim_end_matches('/');
            let trimmed_path = Path::new(trimmed);
            let (Some(parent), Some(base)) = (
                trimmed_path.parent(),
                trimmed_path.file_name().and_then(|s| s.to_str()),
            ) else {
                continue;
            };
            if base.is_empty() || !parent.is_dir() {
                continue;
            }
            let real_parent =
                fs::canonicalize(parent).unwrap_or_else(|_| normalize_lexical(parent));
            let real_target = real_parent.join(base);
            if is_path_masked(&real_target, &protect_rules, &mask_rules) {
                continue;
            }
            let suffix = format!("_{base}");
            if let Ok(rd) = fs::read_dir(&real_parent) {
                for entry in rd.flatten() {
                    let name = entry.file_name();
                    let Some(fname) = name.to_str() else {
                        continue;
                    };
                    if is_cfg_update_file(fname) && fname.as_bytes()[9..] == *suffix.as_bytes() {
                        found.insert(real_parent.join(fname).to_string_lossy().into_owned());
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
pub fn read_preserved_libs_summary(eroot: &Path) -> Result<Vec<(String, Vec<String>)>, MergeError> {
    let reg_path = eroot.join("var/lib/portage/preserved_libs_registry");
    let reg = PreservedLibRegistry::load(eroot, &reg_path)?;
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

fn walk_cfg_dir(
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
                || (ft.is_symlink() && !fs::metadata(&path).is_ok_and(|m| m.is_dir()))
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

fn resolve_rooted_realpath(eroot: &Path, rel: &str) -> PathBuf {
    let joined = eroot.join(rel.trim_start_matches('/'));
    if let Ok(canon) = fs::canonicalize(&joined) {
        return canon;
    }
    let mut tail = Vec::new();
    let mut cur = joined.as_path();
    while let Some(parent) = cur.parent() {
        if let Some(name) = cur.file_name() {
            tail.push(name.to_os_string());
        }
        if let Ok(mut canon) = fs::canonicalize(parent) {
            for comp in tail.into_iter().rev() {
                canon.push(comp);
            }
            return canon;
        }
        cur = parent;
    }
    normalize_lexical(&joined)
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push("/"),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(s) => out.push(s),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

fn write_world_atomic(
    world_path: &Path,
    bytes: &[u8],
    existing_perms: Option<Permissions>,
) -> Result<(), MergeError> {
    let parent = world_path.parent().unwrap_or_else(|| Path::new("."));
    let name = world_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("world");
    let seq = WORLD_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{name}.mortis.{}.{seq}", std::process::id()));
    let perms = existing_perms.unwrap_or_else(|| Permissions::from_mode(0o644));
    let res = (|| -> std::io::Result<()> {
        let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        f.set_permissions(perms)?;
        drop(f);
        fs::rename(&tmp, world_path)?;
        Ok(())
    })();
    if let Err(source) = res {
        let _ = fs::remove_file(&tmp);
        return Err(io_err(world_path, source));
    }
    Ok(())
}

fn io_err(path: &Path, source: std::io::Error) -> MergeError {
    MergeError::Io {
        path: path.to_path_buf(),
        source,
    }
}
