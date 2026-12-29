//! Pure-Rust Linux FIFO jobserver (GNU Make 4.4+ / Cargo `--jobserver-auth=fifo:`).
//!
//! Creates a private `0700` temp directory containing a `0600` named pipe
//! (`libc::mkfifo`), opens it read-write (`O_NONBLOCK`) to hold both ends open,
//! pre-populates `capacity.saturating_sub(1)` token bytes (`+`), and exports
//! `MAKEFLAGS` + `SANDBOX_WRITE` so Portage sandboxed child builds (`make`,
//! `cargo`, etc.) can share a global parallelism budget across parallel ebuilds.
//! Cleaned up deterministically on [`Drop`] and optionally via a Cordis
//! [`mortis_kernel::Journal`].

use std::ffi::{CString, OsStr, OsString};
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{
    DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt, fchown,
};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use mortis_kernel::{EffectKey, Journal};

use crate::safe_fs::random_u64;

/// Maximum tokens pre-loaded into a single FIFO write (stays well within Linux
/// `PIPE_BUF` = 4096 so non-blocking initialization never returns `EAGAIN`).
const MAX_FIFO_TOKENS: usize = 4096;

static SEQ: AtomicU64 = AtomicU64::new(0);

/// RAII guard holding one explicit FIFO jobserver token byte, returning it to
/// the pipe on [`Drop`] (including task cancellation, abort, or panic).
#[derive(Debug)]
pub(crate) struct JobserverTokenGuard {
    jobserver: Arc<FifoJobserver>,
    token: Option<u8>,
}

impl Drop for JobserverTokenGuard {
    fn drop(&mut self) {
        if let Some(tok) = self.token.take() {
            let _ = self.jobserver.release_token(tok);
        }
    }
}

/// Pure-Rust POSIX FIFO jobserver with RAII and Cordis [`Journal`] teardown.
#[derive(Debug)]
pub struct FifoJobserver {
    dir: PathBuf,
    fifo_path: PathBuf,
    /// Open `O_RDWR | O_NONBLOCK` handle keeping both ends of the FIFO alive.
    handle: File,
    capacity: usize,
    initial_tokens: usize,
}

impl FifoJobserver {
    /// Creates a new FIFO jobserver under the OS temporary directory with
    /// global concurrency `capacity` (writes `capacity.saturating_sub(1)` tokens),
    /// falling back to `/tmp` if `$TMPDIR` contains whitespace/`:` or is not
    /// traversable by `portage` when running as root (`E1-07`).
    pub fn new(capacity: usize) -> io::Result<Self> {
        Self::new_with_fallback(&std::env::temp_dir(), Path::new("/tmp"), capacity)
    }

    pub(crate) fn new_with_fallback(
        preferred: &Path,
        fallback: &Path,
        capacity: usize,
    ) -> io::Result<Self> {
        match Self::new_in(preferred, capacity) {
            Ok(js) => Ok(js),
            Err(_) if preferred != fallback => Self::new_in(fallback, capacity),
            Err(err) => Err(err),
        }
    }

    /// Creates a new FIFO jobserver under `base_dir` (useful for tests or
    /// custom `PORTAGE_TMPDIR`). Rejects base dirs containing ASCII whitespace
    /// or `:` (which break GNU Make `MAKEFLAGS` and `SANDBOX_WRITE`) or, when
    /// running as root, base dirs not traversable by `portage` (`E1-07`).
    pub fn new_in(base_dir: &Path, capacity: usize) -> io::Result<Self> {
        let capacity = capacity.max(1);
        let safe_base =
            validate_jobserver_base_dir(base_dir, is_root_euid(), lookup_portage_ids())?;
        let dir = create_private_dir(&safe_base)?;
        let fifo_path = dir.join("jobserver.fifo");
        if !is_safe_jobserver_path(&fifo_path) {
            let _ = fs::remove_dir_all(&dir);
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "jobserver FIFO path contains unsafe whitespace or ':'",
            ));
        }

        if let Err(err) = create_fifo(&fifo_path) {
            let _ = fs::remove_dir_all(&dir);
            return Err(err);
        }

        // Open the FIFO while `dir` is still private `0700` with `O_NOFOLLOW |
        // O_NONBLOCK` and verify `S_ISFIFO` via `fstat` BEFORE widening
        // directory/FIFO group permissions (`S-13`).
        let mut handle = match open_fifo_nofollow(&fifo_path) {
            Ok(f) => f,
            Err(err) => {
                let _ = fs::remove_dir_all(&dir);
                return Err(err);
            }
        };

        if let Err(err) =
            configure_userpriv_access(&dir, &handle, is_root_euid(), lookup_portage_ids())
        {
            let _ = fs::remove_dir_all(&dir);
            return Err(err);
        }

        let initial_tokens = capacity.saturating_sub(1).min(MAX_FIFO_TOKENS);
        if initial_tokens > 0 {
            let buf = vec![b'+'; initial_tokens];
            if let Err(err) = handle.write_all(&buf) {
                let _ = fs::remove_dir_all(&dir);
                return Err(err);
            }
        }

        Ok(Self {
            dir,
            fifo_path,
            handle,
            capacity,
            initial_tokens,
        })
    }

    /// Path to the named pipe passed to `--jobserver-auth=fifo:<path>`.
    pub fn path(&self) -> &Path {
        &self.fifo_path
    }

    /// Private directory owning the FIFO.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Total configured concurrency capacity.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Number of explicit tokens initially written into the FIFO (`capacity - 1`).
    pub fn initial_tokens(&self) -> usize {
        self.initial_tokens
    }

    /// Attempts to acquire one token byte without blocking (retrying `EINTR`).
    /// Returns `Ok(Some(byte))` if a token was read, `Ok(None)` on `WouldBlock`.
    pub fn try_acquire_token(&self) -> io::Result<Option<u8>> {
        let mut buf = [0u8; 1];
        loop {
            match (&self.handle).read(&mut buf) {
                Ok(1) => return Ok(Some(buf[0])),
                Ok(_) => return Ok(None),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(None),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }

    /// Non-blockingly acquires one token wrapped in an RAII
    /// [`JobserverTokenGuard`] that releases the byte back into the FIFO on drop.
    pub(crate) fn try_acquire_guard(self: &Arc<Self>) -> io::Result<Option<JobserverTokenGuard>> {
        Ok(self.try_acquire_token()?.map(|tok| JobserverTokenGuard {
            jobserver: Arc::clone(self),
            token: Some(tok),
        }))
    }

    /// Releases a previously acquired token byte back into the FIFO.
    pub fn release_token(&self, token: u8) -> io::Result<()> {
        (&self.handle).write_all(&[token])
    }

    /// Drains any remaining bytes from the FIFO and restores the token count to
    /// [`Self::initial_tokens`] (`capacity - 1`).
    ///
    /// Must be called ONLY when no child build processes are active
    /// (`active_builds.total == 0`) so tokens leaked by OOM-killed or
    /// `SIGKILL`ed children never permanently starve later builds to `-j1`.
    /// Returns the number of leaked tokens replenished.
    pub fn reseed_tokens(&self) -> io::Result<usize> {
        let mut drained = 0usize;
        let mut buf = [0u8; 256];
        loop {
            match (&self.handle).read(&mut buf) {
                Ok(0) => break,
                Ok(n) => drained += n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        if self.initial_tokens > 0 {
            let buf = vec![b'+'; self.initial_tokens];
            (&self.handle).write_all(&buf)?;
        }
        Ok(self.initial_tokens.saturating_sub(drained))
    }

    /// Builds the `MAKEFLAGS` value with `-j<jobs> --jobserver-auth=fifo:<path>`,
    /// stripping any prior `--jobserver-auth=...`, `--jobserver-fds=...`,
    /// `--jobserver-style=...`, packed short `-j` flags (`-kwj4`, `kwj4`, `kj`),
    /// or `-j`/`--jobs` flags (including bare `-j`, `--jobs`, `--jobs=`) (`O-15`/`E1-08`).
    pub fn makeflags_value(&self, existing: Option<&str>, jobs: usize) -> String {
        let j_flag = format!("-j{}", jobs.max(1));
        let auth = format!("--jobserver-auth=fifo:{}", self.fifo_path.display());
        let Some(prev) = existing.map(str::trim).filter(|s| !s.is_empty()) else {
            return format!("{j_flag} {auth}");
        };
        let mut parts = strip_makeflags_job_tokens(prev);
        if let Some(dd_pos) = parts.iter().position(|t| t == "--") {
            parts.splice(dd_pos..dd_pos, [j_flag, auth]);
        } else {
            parts.push(j_flag);
            parts.push(auth);
        }
        parts.join(" ")
    }

    /// Builds the `SANDBOX_WRITE` value with `<fifo_path>` appended (colon-separated,
    /// deduplicated) so Portage's sandbox permits child `make`/`cargo` token I/O.
    pub fn sandbox_write_value(&self, existing: Option<&str>) -> String {
        self.sandbox_write_value_os(existing.map(OsStr::new))
            .to_string_lossy()
            .into_owned()
    }

    /// Lossless `OsString` variant of [`Self::sandbox_write_value`] preserving
    /// any non-UTF-8 ambient `SANDBOX_WRITE` path entries (`E1-01`).
    pub(crate) fn sandbox_write_value_os(&self, existing: Option<&OsStr>) -> OsString {
        let fifo = self.fifo_path.as_os_str().as_bytes();
        let Some(prev) = existing.filter(|s| !s.is_empty()) else {
            return self.fifo_path.as_os_str().to_os_string();
        };
        let prev_bytes = prev.as_bytes();
        if prev_bytes.split(|&b| b == b':').any(|entry| entry == fifo) {
            return prev.to_os_string();
        }
        let mut out = Vec::with_capacity(prev_bytes.len() + 1 + fifo.len());
        out.extend_from_slice(prev_bytes);
        out.push(b':');
        out.extend_from_slice(fifo);
        OsString::from_vec(out)
    }

    /// Returns the `(MAKEFLAGS, SANDBOX_WRITE)` environment overrides to inject
    /// into spawned build subprocesses.
    pub fn env_overrides(
        &self,
        jobs: usize,
        existing_makeflags: Option<&str>,
        existing_sandbox_write: Option<&str>,
    ) -> Vec<(String, String)> {
        vec![
            (
                "MAKEFLAGS".to_owned(),
                self.makeflags_value(existing_makeflags, jobs),
            ),
            (
                "SANDBOX_WRITE".to_owned(),
                self.sandbox_write_value(existing_sandbox_write),
            ),
        ]
    }

    /// Registers FIFO teardown in a Cordis [`Journal`] so rollback/abort cleans
    /// up the temp FIFO and directory even before normal drop.
    pub fn register_in_journal(&self, journal: &mut Journal) {
        let fifo = self.fifo_path.clone();
        let dir = self.dir.clone();
        let key = EffectKey::new("jobserver", fifo.display().to_string());
        journal.record(key, move || cleanup_paths(&fifo, &dir));
    }
}

impl Drop for FifoJobserver {
    fn drop(&mut self) {
        let _ = cleanup_paths(&self.fifo_path, &self.dir);
    }
}

fn is_safe_jobserver_path(path: &Path) -> bool {
    let bytes = path.as_os_str().as_bytes();
    !bytes.is_empty()
        && !bytes
            .iter()
            .any(|&b| b.is_ascii_whitespace() || b == b':' || b == 0)
}

fn is_traversable_by(dir: &Path, uid: Option<u32>, gid: u32) -> bool {
    let mut check = dir;
    loop {
        let Ok(meta) = fs::metadata(check) else {
            return false;
        };
        let mode = meta.permissions().mode();
        let ok = (mode & 0o001) != 0
            || (meta.gid() == gid && (mode & 0o010) != 0)
            || (uid.is_some_and(|u| meta.uid() == u) && (mode & 0o100) != 0);
        if !ok {
            return false;
        }
        match check.parent() {
            Some(parent) if parent != check => check = parent,
            _ => break,
        }
    }
    true
}

pub(crate) fn validate_jobserver_base_dir(
    base_dir: &Path,
    as_root: bool,
    portage_ids: Option<(Option<u32>, u32)>,
) -> io::Result<PathBuf> {
    if !is_safe_jobserver_path(base_dir) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "jobserver base dir contains whitespace or ':': {}",
                base_dir.display()
            ),
        ));
    }
    let resolved = if base_dir.exists() {
        fs::canonicalize(base_dir)?
    } else if base_dir.is_absolute() {
        base_dir.to_path_buf()
    } else {
        std::env::current_dir()?.join(base_dir)
    };
    if !is_safe_jobserver_path(&resolved) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "resolved jobserver base dir contains whitespace or ':': {}",
                resolved.display()
            ),
        ));
    }
    if as_root {
        let Some((uid, gid)) = portage_ids else {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "cannot validate jobserver base dir traversability without portage group",
            ));
        };
        let mut existing = resolved.as_path();
        while !existing.exists() {
            match existing.parent() {
                Some(p) if p != existing => existing = p,
                _ => break,
            }
        }
        if !is_traversable_by(existing, uid, gid) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "jobserver base dir '{}' is not traversable by portage",
                    resolved.display()
                ),
            ));
        }
    }
    Ok(resolved)
}

/// Strips `-j`/`--jobs`, `--jobserver-{auth,fds,style}`, and packed short flags
/// containing `j` (e.g. `-kwj4`, `kwj4`, `kj`, `-kj 4`) from `MAKEFLAGS`.
fn strip_makeflags_job_tokens(raw: &str) -> Vec<String> {
    let tokens: Vec<&str> = raw.split_whitespace().collect();
    let mut out = Vec::with_capacity(tokens.len());
    let mut i = 0;
    let mut after_double_dash = false;
    while i < tokens.len() {
        let tok = tokens[i];
        if tok == "--" {
            after_double_dash = true;
            out.push(tok.to_owned());
            i += 1;
            continue;
        }
        if after_double_dash {
            out.push(tok.to_owned());
            i += 1;
            continue;
        }
        if tok == "-j" || tok == "--jobs" {
            if tokens
                .get(i + 1)
                .is_some_and(|next| next.parse::<usize>().is_ok())
            {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if tok == "--jobserver-style" {
            i += if tokens.get(i + 1).is_some() { 2 } else { 1 };
            continue;
        }
        if tok == "--jobs="
            || tok
                .strip_prefix("-j")
                .is_some_and(|r| r.parse::<usize>().is_ok())
            || tok
                .strip_prefix("--jobs=")
                .is_some_and(|r| r.parse::<usize>().is_ok())
            || tok.starts_with("--jobserver-auth=")
            || tok.starts_with("--jobserver-fds=")
            || tok.starts_with("--jobserver-style=")
        {
            i += 1;
            continue;
        }
        // Packed short flags containing `j` (`-kwj4`, `-kj`, or Make's dashless
        // first short-flag word `kwj4` / `kj`).
        if let Some(stripped) = strip_packed_short_j(tok, i == 0) {
            let ended_with_bare_j = tok.ends_with('j');
            if !stripped.is_empty() {
                out.push(stripped);
            }
            if ended_with_bare_j
                && tokens
                    .get(i + 1)
                    .is_some_and(|next| next.parse::<usize>().is_ok())
            {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        out.push(tok.to_owned());
        i += 1;
    }
    out
}

fn strip_packed_short_j(tok: &str, allow_dashless: bool) -> Option<String> {
    if tok.contains('=') || tok.starts_with("--") {
        return None;
    }
    let (prefix, flags) = if let Some(rest) = tok.strip_prefix('-') {
        ("-", rest)
    } else if allow_dashless
        && tok.bytes().next().is_some_and(|b| b.is_ascii_alphabetic())
        && tok.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        ("", tok)
    } else {
        return None;
    };
    let j_pos = flags.find('j')?;
    let before = &flags[..j_pos];
    let after = &flags[j_pos + 1..];
    // `-j` consumes any immediately following digits; reject non-flag words
    // unless `before` is purely ASCII letters and `after` is purely digits.
    if !before.bytes().all(|b| b.is_ascii_alphabetic())
        || !after.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    if before.is_empty() {
        Some(String::new())
    } else {
        Some(format!("{prefix}{before}"))
    }
}

fn create_private_dir(base_dir: &Path) -> io::Result<PathBuf> {
    fs::create_dir_all(base_dir)?;
    let pid = std::process::id();
    for _ in 0..64 {
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let nonce = random_u64();
        let candidate = base_dir.join(format!("mortis-jobserver-{pid}-{n}-{nonce:08x}"));
        match fs::DirBuilder::new().mode(0o700).create(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "failed to allocate unique jobserver directory",
    ))
}

fn open_fifo_nofollow(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.file_type().is_fifo() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "jobserver path is not a FIFO",
        ));
    }
    Ok(file)
}

/// Narrowly scoped `unsafe` wrapper around POSIX `mkfifo(3)`.
#[allow(unsafe_code)]
fn create_fifo(path: &Path) -> io::Result<()> {
    let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "jobserver FIFO path contains interior NUL byte",
        )
    })?;
    // SAFETY: `c_path` is a valid NUL-terminated C string pointing to a path
    // inside our newly created private 0700 directory; mode 0600 restricts
    // access to the current user.
    let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[allow(unsafe_code)]
pub(crate) fn is_root_euid() -> bool {
    // SAFETY: `geteuid(2)` is always safe to call and cannot fail.
    unsafe { libc::geteuid() == 0 }
}

pub(crate) fn lookup_portage_ids() -> Option<(Option<u32>, u32)> {
    let root = Path::new("/");
    let gid = mortis_store::user_db::lookup_gid(root, "portage")?;
    let uid = mortis_store::user_db::lookup_uid(root, "portage");
    Some((uid, gid))
}

/// Ensures Portage `FEATURES=userpriv` (`portage:portage`) builds can traverse
/// the jobserver directory and open the FIFO `O_RDWR` when `mortis` runs as
/// `root`. Keeps `dir` owned by `root:portage 0750` (group `r-x` only, NEVER
/// writable by `portage`) and sets the already-opened verified FIFO fd to
/// `root:portage 0660` via `fchown`/`fchmod` (`S-13`). Refuses to fall back to
/// a world-writable `0666` FIFO if the `portage` group is absent or `fchown`
/// fails. Non-root runs keep strict `0700` / `0600`.
pub(crate) fn configure_userpriv_access(
    dir: &Path,
    fifo: &File,
    as_root: bool,
    portage_ids: Option<(Option<u32>, u32)>,
) -> io::Result<()> {
    if !fifo.metadata()?.file_type().is_fifo() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "jobserver handle is not a FIFO",
        ));
    }
    let dir_fd = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(dir)?;
    if !as_root {
        dir_fd.set_permissions(Permissions::from_mode(0o700))?;
        fifo.set_permissions(Permissions::from_mode(0o600))?;
        return Ok(());
    }
    if let Some((_, gid)) = portage_ids
        && fchown(&dir_fd, None, Some(gid)).is_ok()
        && fchown(fifo, None, Some(gid)).is_ok()
    {
        dir_fd.set_permissions(Permissions::from_mode(0o750))?;
        fifo.set_permissions(Permissions::from_mode(0o660))?;
        return Ok(());
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        "cannot configure portage-group jobserver FIFO without portage group",
    ))
}

fn cleanup_paths(fifo: &Path, dir: &Path) -> io::Result<()> {
    match fs::remove_file(fifo) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    match fs::remove_dir(dir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fifo_token_round_trip_and_drop_cleanup() {
        let js = FifoJobserver::new(4).expect("create FIFO jobserver");
        assert_eq!(js.capacity(), 4);
        assert_eq!(js.initial_tokens(), 3);
        let fifo_path = js.path().to_path_buf();
        let dir_path = js.dir().to_path_buf();
        assert!(fifo_path.exists());

        // Acquire all 3 tokens (N - 1); 4th attempt must report WouldBlock (None).
        let mut acquired = Vec::new();
        for _ in 0..3 {
            acquired.push(js.try_acquire_token().unwrap().expect("token expected"));
        }
        assert_eq!(acquired, vec![b'+', b'+', b'+']);
        assert_eq!(js.try_acquire_token().unwrap(), None);

        // Release tokens back and verify another reader can acquire them.
        for tok in acquired {
            js.release_token(tok).unwrap();
        }
        let external = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&fifo_path)
            .unwrap();
        let mut buf = [0u8; 3];
        assert_eq!((&external).read(&mut buf).unwrap(), 3);
        assert_eq!(&buf, b"+++");
        (&external).write_all(&buf).unwrap();

        drop(external);
        drop(js);
        assert!(!fifo_path.exists(), "FIFO removed on drop");
        assert!(!dir_path.exists(), "private dir removed on drop");
    }

    #[test]
    fn capacity_one_has_zero_explicit_tokens() {
        let js = FifoJobserver::new(1).unwrap();
        assert_eq!(js.initial_tokens(), 0);
        assert_eq!(js.try_acquire_token().unwrap(), None);
    }

    #[test]
    fn makeflags_and_sandbox_write_formatting() {
        let js = FifoJobserver::new(4).unwrap();
        let p = js.path().display().to_string();

        assert_eq!(
            js.makeflags_value(None, 4),
            format!("-j4 --jobserver-auth=fifo:{p}")
        );
        assert_eq!(
            js.makeflags_value(Some("-w -j12 --jobserver-auth=3,4 -s"), 4),
            format!("-w -s -j4 --jobserver-auth=fifo:{p}")
        );
        // O-15 / E1-08: strip bare `-j`, `--jobs`, `--jobs=`, packed short flags,
        // legacy `--jobserver-fds=*`, and `--jobserver-style=*`.
        assert_eq!(
            js.makeflags_value(
                Some(
                    "-w -j --jobs --jobs= --jobserver-fds=3,4 --jobserver-style=fifo --keep-going"
                ),
                4
            ),
            format!("-w --keep-going -j4 --jobserver-auth=fifo:{p}")
        );
        assert_eq!(
            js.makeflags_value(Some("kwj4 --jobserver-style pipe -s"), 4),
            format!("kw -s -j4 --jobserver-auth=fifo:{p}")
        );
        assert_eq!(
            js.makeflags_value(Some("-kj 8 -- -j9"), 4),
            format!("-k -j4 --jobserver-auth=fifo:{p} -- -j9")
        );
        assert_eq!(
            js.makeflags_value(Some("-- FOO=1"), 4),
            format!("-j4 --jobserver-auth=fifo:{p} -- FOO=1")
        );

        assert_eq!(js.sandbox_write_value(None), p);
        assert_eq!(
            js.sandbox_write_value(Some("/dev/null:/var/tmp")),
            format!("/dev/null:/var/tmp:{p}")
        );
        // No duplicate append when path already listed.
        assert_eq!(
            js.sandbox_write_value(Some(&format!("/dev/null:{p}"))),
            format!("/dev/null:{p}")
        );
        // E1-01: lossless non-UTF-8 SANDBOX_WRITE preservation.
        let raw_non_utf8 = OsString::from_vec(b"/dev/null:/tmp/bad\xff\xfedir".to_vec());
        let joined = js.sandbox_write_value_os(Some(&raw_non_utf8));
        assert!(
            joined
                .as_bytes()
                .starts_with(b"/dev/null:/tmp/bad\xff\xfedir:")
        );
        assert!(
            joined
                .as_bytes()
                .ends_with(js.path().as_os_str().as_bytes())
        );
    }

    #[test]
    fn e1_07_rejects_unsafe_tmpdir_chars_and_untraversable_root_dir_with_fallback() {
        let base = std::env::temp_dir().join(format!(
            "mortis-js-e107-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&base);
        let space_dir = base.join("has space");
        let colon_dir = base.join("has:colon");
        let private_dir = base.join("root-only");
        fs::create_dir_all(&space_dir).unwrap();
        fs::create_dir_all(&colon_dir).unwrap();
        fs::create_dir_all(&private_dir).unwrap();
        fs::set_permissions(&private_dir, Permissions::from_mode(0o700)).unwrap();

        assert_eq!(
            FifoJobserver::new_in(&space_dir, 4).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            FifoJobserver::new_in(&colon_dir, 4).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );

        // Simulate root running with a 0700 TMPDIR that portage (different uid/gid) cannot traverse.
        let other_gid = fs::metadata(&private_dir).unwrap().gid().wrapping_add(1);
        let other_uid = fs::metadata(&private_dir).unwrap().uid().wrapping_add(1);
        assert_eq!(
            validate_jobserver_base_dir(&private_dir, true, Some((Some(other_uid), other_gid)))
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );

        // Fallback cleanly recovers on `/tmp` when preferred base dir has whitespace/`:`.
        let js = FifoJobserver::new_with_fallback(&space_dir, Path::new("/tmp"), 2).unwrap();
        assert!(js.dir().starts_with("/tmp"));
        drop(js);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn journal_rollback_removes_fifo_cleanly() {
        let js = FifoJobserver::new(2).unwrap();
        let fifo = js.path().to_path_buf();
        let dir = js.dir().to_path_buf();
        let mut journal = Journal::default();
        js.register_in_journal(&mut journal);
        let failures = journal.rollback();
        assert!(failures.is_empty());
        assert!(!fifo.exists());
        assert!(!dir.exists());
        // Dropping afterwards must remain idempotent.
        drop(js);
    }

    #[test]
    fn reseed_tokens_replenishes_leaked_tokens_to_initial_capacity() {
        let js = FifoJobserver::new(5).unwrap();
        assert_eq!(js.initial_tokens(), 4);

        // Simulate SIGKILLed children leaking 3 of the 4 tokens.
        for _ in 0..3 {
            assert_eq!(js.try_acquire_token().unwrap(), Some(b'+'));
        }
        assert_eq!(js.reseed_tokens().unwrap(), 3);

        // Full capacity (4 explicit tokens) is available again.
        for _ in 0..4 {
            assert_eq!(js.try_acquire_token().unwrap(), Some(b'+'));
        }
        assert_eq!(js.try_acquire_token().unwrap(), None);

        // Reseeding an empty FIFO restores all 4 tokens.
        assert_eq!(js.reseed_tokens().unwrap(), 4);
        assert_eq!(js.reseed_tokens().unwrap(), 0);
    }

    #[test]
    fn userpriv_permissions_support_portage_group_and_refuse_world_writable_fallback() {
        use std::os::unix::fs::MetadataExt;

        let js = FifoJobserver::new(2).unwrap();
        let mode_of = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;

        // Non-root stays strictly 0700 / 0600.
        configure_userpriv_access(js.dir(), &js.handle, false, Some((Some(250), 250))).unwrap();
        assert_eq!(mode_of(js.dir()), 0o700);
        assert_eq!(mode_of(js.path()), 0o600);

        // Root with accessible group keeps dir owned by original UID (not switched to
        // portage UID!) with 0750 dir + 0660 FIFO.
        let self_meta = fs::metadata(js.dir()).unwrap();
        configure_userpriv_access(
            js.dir(),
            &js.handle,
            true,
            Some((Some(self_meta.uid().wrapping_add(1)), self_meta.gid())),
        )
        .unwrap();
        assert_eq!(fs::metadata(js.dir()).unwrap().uid(), self_meta.uid());
        assert_eq!(mode_of(js.dir()), 0o750);
        assert_eq!(mode_of(js.path()), 0o660);

        // Non-FIFO handle MUST be rejected fail-closed (`S-13`).
        let reg_path = js.dir().join("not-a-fifo");
        let reg_file = File::create(&reg_path).unwrap();
        assert_eq!(
            configure_userpriv_access(js.dir(), &reg_file, false, None)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        let _ = fs::remove_file(&reg_path);

        // Root without portage group MUST fail closed (never chmod to world-writable 0666).
        let err = configure_userpriv_access(js.dir(), &js.handle, true, None).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert_ne!(mode_of(js.path()), 0o666);

        // `open_fifo_nofollow` MUST reject a symlink pointing to the FIFO (`S-13`).
        let sym_fifo = js.dir().join("symlink.fifo");
        std::os::unix::fs::symlink(js.path(), &sym_fifo).unwrap();
        assert!(open_fifo_nofollow(&sym_fifo).is_err());
        let _ = fs::remove_file(&sym_fifo);
    }
}
