//! Safe, bounded build-directory `elog`/`ewarn`/`eerror` collection and
//! grouping helpers shared by [`crate::native_finalize`], [`crate::native_merge`],
//! [`crate::portage_runner`], [`crate::portage_merge`], and [`crate::scheduler`].
//!
//! All reads and unlinks inside `<build_dir>/temp/logging` traverse strictly via
//! `openat(..., O_RDONLY | O_DIRECTORY | O_NOFOLLOW)` and operate via `dir_fd`
//! (`O_NOFOLLOW | O_NONBLOCK`, `fstat(S_ISREG)`, bounded read cap, and
//! `unlinkat`) so a compromised `userpriv` build cannot redirect `temp/logging`
//! to delete or read arbitrary host files (`SEC-3`).

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CString;
use std::io::Read;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::Path;

use mortis_plan::ElogEntry;
use mortis_store::sys::safe_fs::{
    fstatat_nofollow, open_dir_nofollow, openat_dir_nofollow, openat_regular_nofollow, unlinkat_raw,
};

/// Canonical Portage ebuild phase ordering (`portage.const.EBUILD_PHASES`) used
/// when draining `<build_dir>/temp/logging/<phase>` on source builds.
pub(crate) const EBUILD_PHASES: &[&str] = &[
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

/// Maximum bytes read from a single `<build_dir>/temp/logging/<phase>` file (`SEC-3`).
pub(crate) const MAX_ELOG_PHASE_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum cumulative bytes read across all phase files in one collection pass (`SEC-3`).
const MAX_ELOG_TOTAL_BYTES: usize = 8 * 1024 * 1024;

/// Groups `ElogEntry` blocks by `cpv` preserving first-seen package order and
/// dropping empty entries (matching live Portage `mod_echo` grouping).
pub(crate) fn merge_elogs(entries: impl IntoIterator<Item = ElogEntry>) -> Vec<ElogEntry> {
    let mut order: Vec<String> = Vec::new();
    let mut by_cpv: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for entry in entries {
        if entry.messages.is_empty() {
            continue;
        }
        if !by_cpv.contains_key(&entry.cpv) {
            order.push(entry.cpv.clone());
        }
        by_cpv.entry(entry.cpv).or_default().extend(entry.messages);
    }
    order
        .into_iter()
        .filter_map(|cpv| {
            let messages = by_cpv.remove(&cpv)?;
            (!messages.is_empty()).then_some(ElogEntry { cpv, messages })
        })
        .collect()
}

/// Returns `true` when `PORTAGE_ELOG_SYSTEM` specifies any module other than
/// `echo` (e.g. `save`, `save_summary`, `mail`, `mail_summary`, `syslog`,
/// `custom`), requiring Portage's `elog_process` to persist/dispatch logs (`M-14`).
pub(crate) fn has_non_echo_elog_modules(elog_system: Option<&str>) -> bool {
    let Some(raw) = elog_system.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    raw.split_whitespace().any(|tok| {
        let module = tok.split(':').next().unwrap_or("").trim();
        !module.is_empty() && module != "echo"
    })
}

/// Opens `<build_dir> -> temp -> logging` strictly without following symlinks
/// at any hop (`O_RDONLY | O_DIRECTORY | O_NOFOLLOW`).
fn open_logging_dir_nofollow(build_dir: &Path) -> Option<OwnedFd> {
    let bdir_fd = open_dir_nofollow(build_dir).ok()?;
    let temp_fd = openat_dir_nofollow(bdir_fd.as_raw_fd(), c"temp").ok()?;
    openat_dir_nofollow(temp_fd.as_raw_fd(), c"logging").ok()
}

/// Returns `true` when `<build_dir>/temp/logging/` contains at least one
/// non-empty regular Portage phase log file without following symlinks (`M-14`, `SEC-3`).
pub(crate) fn has_non_empty_build_dir_elogs(build_dir: &Path) -> bool {
    let Some(logging_fd) = open_logging_dir_nofollow(build_dir) else {
        return false;
    };
    EBUILD_PHASES.iter().any(|&phase| {
        let Ok(c_phase) = CString::new(phase) else {
            return false;
        };
        fstatat_nofollow(logging_fd.as_raw_fd(), &c_phase)
            .is_ok_and(|st| (st.st_mode & libc::S_IFMT) == libc::S_IFREG && st.st_size > 0)
    })
}

/// Safely removes `<build_dir>/temp/logging/pretend` if it is a regular file
/// without following any symlinks (`PAR-6`, `SEC-3`).
pub(crate) fn unlink_pretend_elog_nofollow(build_dir: &Path) {
    let Some(logging_fd) = open_logging_dir_nofollow(build_dir) else {
        return;
    };
    if fstatat_nofollow(logging_fd.as_raw_fd(), c"pretend")
        .is_ok_and(|st| (st.st_mode & libc::S_IFMT) == libc::S_IFREG)
    {
        let _ = unlinkat_raw(logging_fd.as_raw_fd(), c"pretend", 0);
    }
}

/// Resolves the active uppercase elog class set for Portage's `echo` module
/// from `(PORTAGE_ELOG_SYSTEM, PORTAGE_ELOG_CLASSES)` (`E2-12`).
///
/// - Explicit `PORTAGE_ELOG_SYSTEM=""` (or a value with no `echo` module) returns `None`.
/// - Per-module `echo:warn,error` overrides `PORTAGE_ELOG_CLASSES`.
/// - Explicit `PORTAGE_ELOG_CLASSES=""` yields an empty set (emits nothing), NOT
///   the unset default `LOG WARN ERROR`.
/// - Unset `PORTAGE_ELOG_SYSTEM` (`None`) preserves default `echo` behavior.
pub(crate) fn resolve_echo_elog_classes(
    elog_system: Option<&str>,
    elog_classes: Option<&str>,
) -> Option<BTreeSet<String>> {
    if let Some(sys_raw) = elog_system {
        let mut has_echo = false;
        let mut echo_levels = BTreeSet::new();
        for tok in sys_raw.split_whitespace() {
            let (module_raw, levels_raw) = match tok.split_once(':') {
                Some((m, lvls)) => (m, Some(lvls)),
                None => (tok, None),
            };
            if module_raw.trim().replace('-', "_") == "echo" {
                has_echo = true;
                if let Some(lvls) = levels_raw {
                    for lvl in lvls.split(',') {
                        let t = lvl.trim();
                        if !t.is_empty() {
                            echo_levels.insert(t.to_ascii_uppercase());
                        }
                    }
                }
            }
        }
        if !has_echo {
            return None;
        }
        if !echo_levels.is_empty() {
            return Some(echo_levels);
        }
    }

    Some(match elog_classes {
        Some(raw) => raw
            .split_whitespace()
            .map(|tok| tok.to_ascii_uppercase())
            .collect(),
        None => ["LOG", "WARN", "ERROR"]
            .into_iter()
            .map(str::to_owned)
            .collect(),
    })
}

/// Collects build-phase `elog`/`ewarn`/`eerror`/`eqawarn`/`einfo` messages from
/// `<build_dir>/temp/logging/<phase>` before `build_dir` cleanup (matching
/// Portage's `collect_ebuild_messages` + `mod_echo`).
///
/// Traverses `build_dir -> temp -> logging` strictly via `openat(...,
/// O_RDONLY | O_DIRECTORY | O_NOFOLLOW)`, opens regular phase files with
/// `O_NOFOLLOW | O_NONBLOCK` + `fstat(S_ISREG)` + bounded byte caps, and
/// unlinks processed regular files via `unlinkat(logging_fd, phase, 0)` (`SEC-3`).
pub(crate) fn collect_build_dir_elogs(
    build_dir: &Path,
    cpv: &str,
    elog_system: Option<&str>,
    elog_classes: Option<&str>,
) -> Option<ElogEntry> {
    let logging_fd = open_logging_dir_nofollow(build_dir)?;

    let allowed = resolve_echo_elog_classes(elog_system, elog_classes);
    let allow_all = allowed.as_ref().is_some_and(|s| s.contains("*"));

    let mut messages = Vec::new();
    let mut total_read = 0usize;
    for &phase in EBUILD_PHASES {
        let Ok(c_phase) = CString::new(phase) else {
            continue;
        };
        let Ok(file) = openat_regular_nofollow(logging_fd.as_raw_fd(), &c_phase) else {
            continue;
        };
        if let Some(allowed_set) = allowed.as_ref()
            && (allow_all || !allowed_set.is_empty())
            && total_read < MAX_ELOG_TOTAL_BYTES
        {
            let rem = (MAX_ELOG_TOTAL_BYTES - total_read) as u64;
            let cap = rem.min(MAX_ELOG_PHASE_BYTES);
            let mut bytes = Vec::new();
            if file.take(cap).read_to_end(&mut bytes).is_ok() {
                total_read = total_read.saturating_add(bytes.len());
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
                    if !allow_all && !allowed_set.contains(level) {
                        continue;
                    }
                    let trimmed = body.trim();
                    if !trimmed.is_empty() {
                        messages.push(format!("  * [{level}] {trimmed}"));
                    }
                }
            }
        }
        let _ = unlinkat_raw(logging_fd.as_raw_fd(), &c_phase, 0);
    }

    (!messages.is_empty()).then(|| ElogEntry {
        cpv: cpv.to_owned(),
        messages,
    })
}
