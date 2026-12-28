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

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::ffi::OsStr;
use std::fs::{self, OpenOptions, Permissions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, fchown};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use mortis_merge::MergeConfig;
use mortis_merge::elf::PreservedLibRegistry;
use mortis_merge::finalize::{find_cfg_updates, regen_info_dirs};
use mortis_plan::{ElogEntry, PreservedLib};
use mortis_pms::Cpv;
use mortis_store::StoreError;
use mortis_store::lock::LockGuard;

use crate::jobserver::{is_root_euid, lookup_portage_ids};
use crate::seam::{ExecError, FinalizeOutcome, MergedSummary};

static WORLD_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Canonical Portage ebuild phase ordering (`portage.const.EBUILD_PHASES`) used
/// when draining `<build_dir>/temp/logging/<phase>` on zero-hook source builds.
const EBUILD_PHASES: &[&str] = &[
    "pretend",
    "setup",
    "unpack",
    "prepare",
    "configure",
    "compile",
    "test",
    "install",
    "instprep",
    "preinst",
    "postinst",
    "prerm",
    "postrm",
    "config",
    "info",
    "nofetch",
    "other",
];

/// Valid Portage elog message levels (`portage.elog.messages._log_levels`).
const VALID_ELOG_LEVELS: &[&str] = &["INFO", "WARN", "ERROR", "LOG", "QA"];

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

    /// Atomically reads and resets all per-wave flags and collected elogs so a
    /// reused provider always begins the next wave cleanly.
    pub(crate) fn take_all(&self) -> WaveFlagsSnapshot {
        let elogs = self
            .elogs
            .lock()
            .map(|mut list| std::mem::take(&mut *list))
            .unwrap_or_default();
        WaveFlagsSnapshot {
            daemon_started: self.daemon_started.swap(false, Ordering::AcqRel),
            touched_env_d: self.touched_env_d.swap(false, Ordering::AcqRel),
            touched_shared_libs: self.touched_shared_libs.swap(false, Ordering::AcqRel),
            touched_info_dir: self.touched_info_dir.swap(false, Ordering::AcqRel),
            elogs,
        }
    }
}

/// Collects build-phase `elog`/`ewarn`/`eerror`/`eqawarn`/`einfo` messages from
/// `<build_dir>/temp/logging/<phase>` before `build_dir` cleanup on zero-hook
/// source builds (matching Portage's `collect_ebuild_messages` + `mod_echo`).
///
/// Unlinks processed phase log files so they cannot be emitted twice.
pub(crate) fn collect_build_dir_elogs(
    build_dir: &Path,
    cpv: &str,
    elog_classes: Option<&str>,
) -> Option<ElogEntry> {
    let logging_dir = build_dir.join("temp/logging");
    if !logging_dir.is_dir() {
        return None;
    }

    let allowed: BTreeSet<String> = match elog_classes.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => raw
            .split_whitespace()
            .map(|tok| tok.to_ascii_uppercase())
            .collect(),
        None => ["LOG", "WARN", "ERROR"]
            .into_iter()
            .map(str::to_owned)
            .collect(),
    };
    let allow_all = allowed.contains("*");

    let mut messages = Vec::new();
    for &phase in EBUILD_PHASES {
        let path = logging_dir.join(phase);
        if !path.is_file() {
            continue;
        }
        if let Ok(bytes) = fs::read(&path) {
            let text = String::from_utf8_lossy(&bytes);
            for line in text.split('\n') {
                if line.is_empty() {
                    continue;
                }
                let Some((level, body)) = line.split_once(' ') else {
                    continue;
                };
                if !VALID_ELOG_LEVELS.contains(&level) {
                    continue;
                }
                if !allow_all && !allowed.contains(level) {
                    continue;
                }
                let trimmed = body.trim();
                if !trimmed.is_empty() {
                    messages.push(format!("  * [{level}] {trimmed}"));
                }
            }
        }
        let _ = fs::remove_file(&path);
    }

    (!messages.is_empty()).then(|| ElogEntry {
        cpv: cpv.to_owned(),
        messages,
    })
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
    if let Ok(profile_env) = fs::read_to_string(eroot.join("etc/profile.env")) {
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
    infopath: Option<&str>,
    infodir: Option<&str>,
    touched_shared_libs: bool,
    touched_info_dir: bool,
    elogs: Vec<ElogEntry>,
    merged: &[MergedSummary],
    deselect: &[String],
) -> Result<FinalizeOutcome, ExecError> {
    if touched_shared_libs {
        run_ldconfig_best_effort(&cfg.root, &cfg.eroot, chost);
    }
    if touched_info_dir && !cfg.features.noinfo {
        let info_dirs = resolve_info_dirs(&cfg.root, &cfg.eroot, infopath, infodir);
        let refs: Vec<&str> = info_dirs.iter().map(String::as_str).collect();
        regen_info_dirs(&cfg.eroot, &refs);
    }

    let record_atoms = build_record_atoms(merged);
    let (pkg_record, set_record) = partition_world_atoms(&record_atoms);
    let (pkg_deselect, set_deselect) = partition_world_atoms(deselect);

    let mut world_notices = Vec::new();
    let mut recorded_world = Vec::new();
    let mut deselected_world = Vec::new();

    update_world_file_locked(
        &cfg.eroot,
        "world",
        &pkg_record,
        &pkg_deselect,
        &mut recorded_world,
        &mut deselected_world,
        &mut world_notices,
    )?;
    update_world_file_locked(
        &cfg.eroot,
        "world_sets",
        &set_record,
        &set_deselect,
        &mut recorded_world,
        &mut deselected_world,
        &mut world_notices,
    )?;

    // Use `cfg.root` for existence checks and `cfg.eroot` for the registry file
    // path so non-empty `EPREFIX` is never doubled when loading preserved libs.
    let preserved_libs = read_preserved_libs_for_root(&cfg.root, &cfg.eroot)?;

    let protected_files =
        find_cfg_updates(&cfg.eroot, &cfg.config_protect, &cfg.config_protect_mask);

    Ok(FinalizeOutcome {
        elogs,
        protected_files,
        preserved_libs,
        world_notices,
        recorded_world,
        deselected_world,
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

fn partition_world_atoms(atoms: &[String]) -> (Vec<&str>, Vec<&str>) {
    let mut pkgs = Vec::new();
    let mut sets = Vec::new();
    for raw in atoms {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('@') {
            sets.push(trimmed);
        } else {
            pkgs.push(trimmed);
        }
    }
    (pkgs, sets)
}

fn update_world_file_locked(
    eroot: &Path,
    filename: &str,
    record_atoms: &[&str],
    deselect_atoms: &[&str],
    recorded_world: &mut Vec<String>,
    deselected_world: &mut Vec<String>,
    world_notices: &mut Vec<String>,
) -> Result<(), ExecError> {
    if record_atoms.is_empty() && deselect_atoms.is_empty() {
        return Ok(());
    }
    let var_portage = eroot.join("var/lib/portage");
    let file_path = var_portage.join(filename);
    if record_atoms.is_empty() && fs::symlink_metadata(&file_path).is_err() {
        return Ok(());
    }
    if !var_portage.is_dir() {
        fs::create_dir_all(&var_portage).map_err(|e| ExecError::Merge {
            cpv: "wave".to_owned(),
            message: format!("failed to create {}: {e}", var_portage.display()),
        })?;
        let _ = fs::set_permissions(&var_portage, Permissions::from_mode(0o755));
    }

    let _lock = match LockGuard::acquire(&file_path) {
        Ok(guard) => Some(guard),
        Err(StoreError::Io { source, .. })
            if matches!(
                source.raw_os_error(),
                Some(libc::EACCES | libc::EPERM | libc::ENOSYS | libc::EOPNOTSUPP | libc::ENOLCK)
            ) =>
        {
            None
        }
        Err(err) => {
            return Err(ExecError::Merge {
                cpv: "wave".to_owned(),
                message: format!("failed to lock {}: {err}", file_path.display()),
            });
        }
    };

    let (existed, existing_perms, mut entries) = match fs::read_to_string(&file_path) {
        Ok(text) => {
            let perms = fs::metadata(&file_path).ok().map(|m| m.permissions());
            let set: BTreeSet<String> = text
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
                .map(str::to_owned)
                .collect();
            (true, perms, set)
        }
        Err(e) if e.kind() == ErrorKind::NotFound => (false, None, BTreeSet::new()),
        Err(e) => {
            return Err(ExecError::Merge {
                cpv: "wave".to_owned(),
                message: format!("failed to read {}: {e}", file_path.display()),
            });
        }
    };

    let mut dirty = !existed && !record_atoms.is_empty();
    let mut rec_seen: HashSet<&str> = HashSet::new();
    let mut des_seen: HashSet<&str> = HashSet::new();
    for &atom in record_atoms {
        if entries.insert(atom.to_owned()) {
            dirty = true;
        }
        if rec_seen.insert(atom) {
            recorded_world.push(atom.to_owned());
            world_notices.push(format!("recorded {atom} in @world"));
        }
    }
    for &atom in deselect_atoms {
        if entries.remove(atom) {
            dirty = true;
            if des_seen.insert(atom) {
                deselected_world.push(atom.to_owned());
                world_notices.push(format!("deselected {atom} from @world"));
            }
        }
    }

    if dirty {
        let mut content = String::new();
        for entry in &entries {
            content.push_str(entry);
            content.push('\n');
        }
        write_following_symlinks_atomic(&file_path, content.as_bytes(), existing_perms).map_err(
            |e| ExecError::Merge {
                cpv: "wave".to_owned(),
                message: format!("failed to write {}: {e}", file_path.display()),
            },
        )?;
    }
    Ok(())
}

/// Resolves the real destination of `path`, following symlinks (including
/// dangling symlinks) so atomic rename updates the link target instead of
/// replacing a symlinked `world` / `world_sets` with a regular file (matching
/// Portage `atomic_ofstream(follow_links=True)`).
fn resolve_symlink_write_target(path: &Path) -> PathBuf {
    if !fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        return path.to_path_buf();
    }
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    let mut current = path.to_path_buf();
    for _ in 0..16 {
        let Ok(target) = fs::read_link(&current) else {
            break;
        };
        current = if target.is_absolute() {
            target
        } else {
            current
                .parent()
                .unwrap_or_else(|| Path::new("/"))
                .join(target)
        };
        if !fs::symlink_metadata(&current).is_ok_and(|m| m.file_type().is_symlink()) {
            break;
        }
    }
    current
}

fn write_following_symlinks_atomic(
    path: &Path,
    bytes: &[u8],
    existing_perms: Option<Permissions>,
) -> std::io::Result<()> {
    let dest = resolve_symlink_write_target(path);
    let parent = dest.parent().unwrap_or_else(|| Path::new("."));
    if !parent.is_dir() {
        fs::create_dir_all(parent)?;
    }
    let name = dest.file_name().and_then(|s| s.to_str()).unwrap_or("world");
    let seq = WORLD_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{name}.mortis.{}.{seq}", std::process::id()));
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
        if is_root_euid()
            && let Some((_, gid)) = lookup_portage_ids()
        {
            let _ = fchown(&f, None, Some(gid));
        }
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, &dest)?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

fn read_preserved_libs_for_root(root: &Path, eroot: &Path) -> Result<Vec<PreservedLib>, ExecError> {
    let reg_path = eroot.join("var/lib/portage/preserved_libs_registry");
    let reg = PreservedLibRegistry::load(root, &reg_path).map_err(|e| ExecError::Merge {
        cpv: "wave".to_owned(),
        message: format!("failed to read preserved_libs_registry: {e}"),
    })?;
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
        .map(|(cpv, paths)| PreservedLib {
            cpv,
            paths: paths.into_iter().collect(),
        })
        .collect())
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

/// Runs `ldconfig -X` directly (matching Portage 3.0.83's
/// `portage/util/env_update.py::_env_update`) when shared libraries changed
/// during the wave:
/// - `ROOT == /`: invokes `/sbin/ldconfig -X` (falling back to `ldconfig` in `PATH`).
/// - `ROOT != /`: invokes `<bin> -X -r <root>` ONLY when `{chost}-ldconfig`
///   exists in `PATH` or `<eroot>/sbin/ldconfig` / `<eroot>/usr/sbin/ldconfig`
///   exists and is executable, skipping cleanly on glibc-less isolated roots so
///   no spurious `var/cache/ldconfig/aux-cache` is created.
pub(crate) fn run_ldconfig_best_effort(root: &Path, eroot: &Path, chost: Option<&str>) {
    let path_env = std::env::var_os("PATH");
    let Some(bin) = resolve_ldconfig_bin(root, eroot, chost, path_env.as_deref()) else {
        return;
    };
    let mut cmd = Command::new(&bin);
    cmd.arg("-X");
    if !is_root_slash(root) {
        cmd.arg("-r").arg(root);
    }
    cmd.current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    for attempt in 0..5 {
        match cmd.status() {
            Err(err) if err.raw_os_error() == Some(libc::ETXTBSY) && attempt < 4 => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            _ => break,
        }
    }
}

fn resolve_ldconfig_bin(
    root: &Path,
    eroot: &Path,
    chost: Option<&str>,
    path_env: Option<&OsStr>,
) -> Option<PathBuf> {
    if is_root_slash(root) {
        let sbin = PathBuf::from("/sbin/ldconfig");
        if is_executable_file(&sbin) {
            return Some(sbin);
        }
        return find_executable_in_path("ldconfig", path_env);
    }

    if !root.join("etc").is_dir() && !eroot.join("etc").is_dir() {
        return None;
    }

    if let Some(chost) = chost.map(str::trim).filter(|s| !s.is_empty())
        && let Some(cross) = find_executable_in_path(&format!("{chost}-ldconfig"), path_env)
    {
        return Some(cross);
    }

    for rel in ["sbin/ldconfig", "usr/sbin/ldconfig"] {
        let cand = eroot.join(rel);
        if is_executable_file(&cand) {
            return Some(cand);
        }
    }

    None
}

fn is_executable_file(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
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

fn is_root_slash(path: &Path) -> bool {
    let mut comps = path.components();
    matches!(
        (comps.next(), comps.next()),
        (Some(std::path::Component::RootDir), None)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::Permissions;
    use std::sync::atomic::AtomicU64;

    fn mk_tmp(tag: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "mortis-nfin-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_exec_stub(path: &Path, body: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, body).unwrap();
        fs::set_permissions(path, Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn build_record_atoms_matches_merge_helper_canonicalization() {
        let merged = vec![
            MergedSummary {
                cpv: "app-misc/foo-1.0".into(),
                slot: "0".into(),
                record_world: true,
                world_atom: Some("  app-misc/foo  ".into()),
            },
            MergedSummary {
                cpv: "dev-lang/python-3.13.1".into(),
                slot: "3.13".into(),
                record_world: true,
                world_atom: Some("dev-lang/python:3.13".into()),
            },
            MergedSummary {
                cpv: "app-misc/fallback-1.2.3-r1".into(),
                slot: "0".into(),
                record_world: true,
                world_atom: None,
            },
            MergedSummary {
                cpv: "app-misc/blank-atom-2.0".into(),
                slot: "0".into(),
                record_world: true,
                world_atom: Some("   ".into()),
            },
            MergedSummary {
                cpv: "dev-libs/implicit-1.0".into(),
                slot: "0".into(),
                record_world: false,
                world_atom: Some("dev-libs/implicit".into()),
            },
        ];

        assert_eq!(
            build_record_atoms(&merged),
            vec![
                "app-misc/foo",
                "dev-lang/python:3.13",
                "app-misc/fallback",
                "app-misc/blank-atom",
            ]
        );
    }

    #[test]
    fn wave_flags_reset_cleanly_on_take_all() {
        let flags = WaveFlags::default();
        assert_eq!(flags.take_all(), WaveFlagsSnapshot::default());

        flags.mark_daemon_started();
        flags.record_touch(true, false, true);
        assert_eq!(
            flags.take_all(),
            WaveFlagsSnapshot {
                daemon_started: true,
                touched_env_d: true,
                touched_shared_libs: false,
                touched_info_dir: true,
                elogs: Vec::new(),
            }
        );
        assert_eq!(flags.take_all(), WaveFlagsSnapshot::default());

        flags.record_touch(false, true, false);
        assert_eq!(
            flags.take_all(),
            WaveFlagsSnapshot {
                daemon_started: false,
                touched_env_d: false,
                touched_shared_libs: true,
                touched_info_dir: false,
                elogs: Vec::new(),
            }
        );
        assert_eq!(flags.take_all(), WaveFlagsSnapshot::default());
    }

    #[test]
    fn collect_build_dir_elogs_parses_filters_and_cleans_logging_files() {
        let tmp = mk_tmp("elogs");
        let log_dir = tmp.join("temp/logging");
        fs::create_dir_all(&log_dir).unwrap();
        fs::write(
            log_dir.join("compile"),
            "INFO compiling fast\nWARN deprecated api\nLOG note to user\n",
        )
        .unwrap();
        fs::write(
            log_dir.join("install"),
            "ERROR missing helper\nQA bad rpath\n",
        )
        .unwrap();

        let entry = collect_build_dir_elogs(&tmp, "app-misc/demo-1.0", None).unwrap();
        assert_eq!(entry.cpv, "app-misc/demo-1.0");
        assert_eq!(
            entry.messages,
            vec![
                "  * [WARN] deprecated api",
                "  * [LOG] note to user",
                "  * [ERROR] missing helper",
            ]
        );
        // Processed files are unlinked to prevent duplicate emission.
        assert!(!log_dir.join("compile").exists());
        assert!(!log_dir.join("install").exists());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn resolve_info_dirs_parses_profile_env_and_config_infopath() {
        let tmp = mk_tmp("infopath");
        fs::create_dir_all(tmp.join("etc")).unwrap();
        fs::write(
            tmp.join("etc/profile.env"),
            "export INFOPATH='/usr/share/info:/usr/share/gcc-data/x86_64-pc-linux-gnu/14/info'\n\
             export INFODIR=\"/usr/share/binutils-data/x86_64-pc-linux-gnu/2.43/info\"\n",
        )
        .unwrap();

        let dirs = resolve_info_dirs(
            &tmp,
            &tmp,
            Some("/usr/local/share/info:/usr/share/info"),
            None,
        );
        assert_eq!(
            dirs,
            vec![
                "/usr/local/share/info",
                "/usr/share/info",
                "/usr/share/gcc-data/x86_64-pc-linux-gnu/14/info",
                "/usr/share/binutils-data/x86_64-pc-linux-gnu/2.43/info",
            ]
        );

        let empty_tmp = mk_tmp("infopath-empty");
        assert_eq!(
            resolve_info_dirs(&empty_tmp, &empty_tmp, None, None),
            vec!["/usr/share/info"]
        );

        let _ = fs::remove_dir_all(&tmp);
        let _ = fs::remove_dir_all(&empty_tmp);
    }

    #[test]
    fn is_root_slash_handles_root_and_isolated_paths() {
        assert!(is_root_slash(Path::new("/")));
        assert!(is_root_slash(Path::new("//")));
        assert!(!is_root_slash(Path::new("/tmp/root")));
        assert!(!is_root_slash(Path::new("relative")));
    }

    #[test]
    fn ldconfig_resolution_for_root_slash_uses_sbin_or_path_fallback() {
        let tmp = mk_tmp("ldcfg-slash");
        let fake_ldc = tmp.join("bin/ldconfig");
        write_exec_stub(&fake_ldc, "#!/bin/sh\nexit 0\n");

        let resolved = resolve_ldconfig_bin(
            Path::new("/"),
            Path::new("/"),
            None,
            Some(tmp.join("bin").as_os_str()),
        );
        if is_executable_file(Path::new("/sbin/ldconfig")) {
            assert_eq!(resolved, Some(PathBuf::from("/sbin/ldconfig")));
        } else {
            assert_eq!(resolved, Some(fake_ldc));
        }

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn ldconfig_skipped_for_non_slash_root_without_target_or_cross_binary() {
        let tmp = mk_tmp("ldcfg-skip");
        let root = tmp.join("root");
        fs::create_dir_all(root.join("etc")).unwrap();
        fs::write(root.join("etc/ld.so.conf"), b"/usr/lib64\n").unwrap();

        // Non-executable stub must still be ignored.
        fs::create_dir_all(root.join("sbin")).unwrap();
        fs::write(root.join("sbin/ldconfig"), b"not-exec").unwrap();
        fs::set_permissions(root.join("sbin/ldconfig"), Permissions::from_mode(0o644)).unwrap();

        assert_eq!(
            resolve_ldconfig_bin(
                &root,
                &root,
                Some("x86_64-pc-linux-gnu"),
                Some(OsStr::new(""))
            ),
            None
        );

        run_ldconfig_best_effort(&root, &root, None);
        assert!(
            !root.join("var/cache/ldconfig/aux-cache").exists(),
            "isolated glibc-less root must not get spurious aux-cache"
        );
        assert!(!root.join("etc/ld.so.cache").exists());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn ldconfig_runs_for_non_slash_root_with_target_sbin_usr_sbin_or_chost_binary() {
        let tmp = mk_tmp("ldcfg-present");
        let root = tmp.join("root");
        fs::create_dir_all(root.join("etc")).unwrap();
        let marker = tmp.join("args.txt");

        // 1. `<eroot>/sbin/ldconfig` present -> resolved and invoked with `-X -r <root>`.
        let target_sbin = root.join("sbin/ldconfig");
        write_exec_stub(
            &target_sbin,
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" > \"{}\"\n",
                marker.display()
            ),
        );
        assert_eq!(
            resolve_ldconfig_bin(&root, &root, None, Some(OsStr::new(""))),
            Some(target_sbin.clone())
        );
        run_ldconfig_best_effort(&root, &root, None);
        assert_eq!(
            fs::read_to_string(&marker).unwrap().trim(),
            format!("-X -r {}", root.display())
        );

        // 2. `<eroot>/usr/sbin/ldconfig` fallback when `sbin/ldconfig` is absent.
        fs::remove_file(&target_sbin).unwrap();
        let target_usr_sbin = root.join("usr/sbin/ldconfig");
        write_exec_stub(&target_usr_sbin, "#!/bin/sh\nexit 0\n");
        assert_eq!(
            resolve_ldconfig_bin(&root, &root, None, Some(OsStr::new(""))),
            Some(target_usr_sbin)
        );

        // 3. `{chost}-ldconfig` in PATH takes precedence for cross-compile roots.
        let cross_bin = tmp.join("cross/aarch64-unknown-linux-gnu-ldconfig");
        write_exec_stub(&cross_bin, "#!/bin/sh\nexit 0\n");
        assert_eq!(
            resolve_ldconfig_bin(
                &root,
                &root,
                Some("aarch64-unknown-linux-gnu"),
                Some(tmp.join("cross").as_os_str()),
            ),
            Some(cross_bin)
        );

        let _ = fs::remove_dir_all(&tmp);
    }
}
