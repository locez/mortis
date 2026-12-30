//! Portage-exact GNU info `dir` index regeneration (`portage/util/_info_files.py`),
//! hardened against `ROOT != /` symlink-leaf / `dir.old` attacks (`SEC-5`) and
//! ambient subprocess env injection / uncapped pipe reads (`SEC-6`).

use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{ErrorKind, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::root_path::{normalize_lexical, resolve_in_root_path, resolve_in_root_rel};
use crate::safe_fs::current_euid;
use crate::sys_unix::is_writable;

pub(super) const INSTALL_INFO_BIN: &str = "/usr/bin/install-info";
const DEFAULT_INFO_DIRS: &[&str] = &["/usr/share/info"];
const INFO_DIR_EXTENSIONS: &[&str] = &["", ".gz", ".bz2", ".xz", ".lz", ".lz4", ".zst", ".lzma"];
const MAX_INSTALL_INFO_PIPE_BYTES: usize = 1024 * 1024;

const INSTALL_INFO_SCRUB_VARS: &[&str] = &[
    "BASH_ENV",
    "ENV",
    "IFS",
    "CDPATH",
    "SHELLOPTS",
    "BASHOPTS",
    "PYTHONPATH",
    "PYTHONHOME",
    "PYTHONSTARTUP",
    "PYTHONUSERBASE",
    "PYTHONINSPECT",
    "PYTHONBREAKPOINT",
    "EPYTHON",
    "PERL5OPT",
    "PERL5LIB",
    "PERLLIB",
    "PERL5DB",
    "RUBYOPT",
    "RUBYLIB",
    "GCONV_PATH",
    "GETCONF_DIR",
    "HOSTALIASES",
    "LOCALDOMAIN",
    "RES_OPTIONS",
    "LD_PRELOAD",
    "LD_AUDIT",
];

/// Regenerates GNU info `dir` directory indices under `eroot` matching Portage
/// 3.0.83's `portage/util/_info_files.py::chk_updated_info_files`.
///
/// Defaults to `&["/usr/share/info"]` when `info_dirs` is empty and acts as a
/// silent no-op when `install-info` is absent. Resolves host `install-info` via
/// `/usr/bin/install-info` then `PATH` (skipping empty segments and checking
/// execute bits, matching `_info_files.py:15` and avoiding cross-arch target
/// binaries). Individual malformed info files are non-fatal, existing
/// `dir<ext>` indices are backed up to `dir<ext>.old` (restored if no new `dir`
/// is produced, then cleaned up), and directories containing `.keepinfodir*`,
/// lacking write permission, or containing symlink/directory `dir`/`dir.old`
/// entries are skipped safely.
pub fn regen_info_dirs(eroot: &Path, info_dirs: &[&str]) {
    let path_env = std::env::var_os("PATH");
    if let Some(bin) =
        resolve_install_info_bin_with(Path::new(INSTALL_INFO_BIN), path_env.as_deref())
    {
        regen_info_dirs_with(eroot, info_dirs, &bin);
    }
}

fn is_executable_file(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
}

pub(super) fn resolve_install_info_bin_with(
    default_bin: &Path,
    path_env: Option<&OsStr>,
) -> Option<PathBuf> {
    if is_executable_file(default_bin) {
        return Some(default_bin.to_path_buf());
    }
    if let Some(path_var) = path_env {
        for dir in std::env::split_paths(path_var) {
            if dir.as_os_str().is_empty() {
                continue;
            }
            let cand = dir.join("install-info");
            if is_executable_file(&cand) {
                return Some(cand);
            }
        }
    }
    None
}

pub(super) fn regen_info_dirs_with(eroot: &Path, info_dirs: &[&str], install_info: &Path) {
    if !install_info.exists() {
        return;
    }
    let eroot_norm = normalize_lexical(eroot);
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
        let Ok(inforoot) = resolve_in_root_rel(&eroot_norm, dir, true) else {
            continue;
        };
        if !seen.insert(inforoot.clone())
            || !fs::symlink_metadata(&inforoot).is_ok_and(|m| m.file_type().is_dir())
            || !is_writable(&inforoot)
        {
            continue;
        }
        // Fail closed if `dir` or `dir.old` is a symlink or directory (`SEC-5`):
        // prevents a guest-controlled `dir -> /etc/...` symlink (with or without
        // a pre-existing non-empty `dir.old/` directory blocking `rename`) from
        // making host `install-info --dir-file=...` write outside `eroot`.
        let dir_file = inforoot.join("dir");
        let dir_old = inforoot.join("dir.old");
        if is_non_regular_entry(&dir_file) || is_non_regular_entry(&dir_old) {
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

        let mut moved_old_dir = false;
        let mut processed_count = 0usize;
        let mut aborted_backup = false;

        for name in &names {
            let bytes = name.as_bytes();
            if bytes.starts_with(b".") || is_info_dir_index_name(bytes) {
                continue;
            }
            let raw_full = inforoot.join(name);
            let Ok(full) = resolve_in_root_path(&eroot_norm, &raw_full, true) else {
                continue;
            };
            if !fs::symlink_metadata(&full).is_ok_and(|m| m.file_type().is_file()) {
                continue;
            }
            if processed_count == 0 {
                for ext in INFO_DIR_EXTENSIONS {
                    let src = inforoot.join(format!("dir{ext}"));
                    let dst = inforoot.join(format!("dir{ext}.old"));
                    if is_non_regular_entry(&src) || is_non_regular_entry(&dst) {
                        if ext.is_empty() {
                            aborted_backup = true;
                            break;
                        }
                        continue;
                    }
                    if fs::symlink_metadata(&src).is_ok_and(|m| m.file_type().is_file()) {
                        match fs::rename(&src, &dst) {
                            Ok(()) => moved_old_dir = true,
                            Err(_) if ext.is_empty() => {
                                aborted_backup = true;
                                break;
                            }
                            Err(_) => {}
                        }
                    }
                }
                if aborted_backup {
                    break;
                }
            }
            if is_non_regular_entry(&dir_file) {
                aborted_backup = true;
                break;
            }
            processed_count += 1;
            let mut dir_arg = OsString::from("--dir-file=");
            dir_arg.push(&dir_file);
            let mut cmd = Command::new(install_info);
            scrub_install_info_env(&mut cmd, current_euid() == 0);
            cmd.arg(&dir_arg)
                .arg(&full)
                .current_dir("/")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .process_group(0);
            run_install_info_bounded(&mut cmd);
        }

        if !aborted_backup && moved_old_dir && fs::symlink_metadata(&dir_file).is_err() {
            for ext in INFO_DIR_EXTENSIONS {
                let bak = inforoot.join(format!("dir{ext}.old"));
                let dst = inforoot.join(format!("dir{ext}"));
                if fs::symlink_metadata(&bak).is_ok_and(|m| m.file_type().is_file())
                    && fs::symlink_metadata(&dst).is_err()
                {
                    let _ = fs::rename(&bak, &dst);
                }
            }
        }
        if !aborted_backup {
            for ext in INFO_DIR_EXTENSIONS {
                let bak = inforoot.join(format!("dir{ext}.old"));
                if fs::symlink_metadata(&bak).is_ok_and(|m| m.file_type().is_file()) {
                    let _ = fs::remove_file(&bak);
                }
            }
        }
    }
}

fn is_non_regular_entry(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_file())
}

/// Scrubs dangerous ambient linker, shell, and scripting-runtime variables
/// before invoking `install-info` (`SEC-6`).
pub(super) fn scrub_install_info_env(cmd: &mut Command, is_root: bool) {
    for &var in INSTALL_INFO_SCRUB_VARS {
        cmd.env_remove(var);
    }
    let should_scrub_key = |k: &OsStr| -> bool {
        let b = k.as_bytes();
        b.starts_with(b"BASH_FUNC_") || (is_root && b.starts_with(b"LD_"))
    };
    for (k, _) in std::env::vars_os() {
        if should_scrub_key(&k) {
            cmd.env_remove(&k);
        }
    }
    let staged: Vec<OsString> = cmd
        .get_envs()
        .filter(|&(k, v)| v.is_some() && should_scrub_key(k))
        .map(|(k, _)| k.to_os_string())
        .collect();
    for k in staged {
        cmd.env_remove(&k);
    }
    cmd.env("LC_ALL", "C")
        .env("LANG", "C")
        .env("LANGUAGE", "C")
        .env("PYTHONNOUSERSITE", "1")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .env("PYTHONSAFEPATH", "1");
}

struct PgrpKillGuard(Option<libc::pid_t>);

impl PgrpKillGuard {
    fn disarm(&mut self) {
        self.0 = None;
    }

    #[allow(unsafe_code)]
    fn kill_now(&self) {
        if let Some(pid) = self.0
            && pid > 0
        {
            // SAFETY: child ran in `.process_group(0)` so `-pid` targets only its group.
            unsafe {
                libc::kill(-pid, libc::SIGKILL);
            }
        }
    }
}

impl Drop for PgrpKillGuard {
    fn drop(&mut self) {
        self.kill_now();
    }
}

fn drain_pipe_bounded(mut pipe: impl Read, max_bytes: usize) -> bool {
    let mut buf = [0u8; 8192];
    let mut total = 0usize;
    loop {
        match pipe.read(&mut buf) {
            Ok(0) => return true,
            Ok(n) => {
                total = total.saturating_add(n);
                if total > max_bytes {
                    return false;
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return true,
        }
    }
}

/// Spawns `install-info` with bounded stdout/stderr draining and `-pgid`
/// `SIGKILL` teardown instead of uncapped `Command::output()` (`SEC-6`, `AGENTS.md §3`).
fn run_install_info_bounded(cmd: &mut Command) {
    let mut child = None;
    for attempt in 0..5 {
        match cmd.spawn() {
            Ok(c) => {
                child = Some(c);
                break;
            }
            Err(err) if err.raw_os_error() == Some(libc::ETXTBSY) && attempt < 4 => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(_) => return,
        }
    }
    let Some(mut child) = child else {
        return;
    };
    let pgid = child.id() as libc::pid_t;
    let mut guard = PgrpKillGuard(Some(pgid));
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();

    let stderr_handle = stderr.map(|err_pipe| {
        std::thread::spawn(move || drain_pipe_bounded(err_pipe, MAX_INSTALL_INFO_PIPE_BYTES))
    });
    if let Some(out_pipe) = stdout
        && !drain_pipe_bounded(out_pipe, MAX_INSTALL_INFO_PIPE_BYTES)
    {
        guard.kill_now();
    }
    if let Some(handle) = stderr_handle
        && matches!(handle.join(), Ok(false))
    {
        guard.kill_now();
    }
    let _ = child.wait();
    guard.disarm();
}

fn is_info_dir_index_name(name: &[u8]) -> bool {
    let Some(rest) = name.strip_prefix(b"dir") else {
        return false;
    };
    let rest = rest.strip_suffix(b".old").unwrap_or(rest);
    INFO_DIR_EXTENSIONS.iter().any(|ext| rest == ext.as_bytes())
}
