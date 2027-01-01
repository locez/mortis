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
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{
    DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt, fchown,
};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use mortis_kernel::{EffectKey, Journal};
use mortis_store::sys::safe_fs::{is_effective_root, random_u64};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;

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
            validate_jobserver_base_dir(base_dir, is_effective_root(), lookup_portage_ids())?;
        let dir = create_private_dir(&safe_base)?;
        let init = (|| -> io::Result<Self> {
            let fifo_path = dir.join("jobserver.fifo");
            if !is_safe_jobserver_path(&fifo_path) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "jobserver FIFO path contains unsafe whitespace or ':'",
                ));
            }
            create_fifo(&fifo_path)?;
            // Open while `dir` is still `0700` with `O_NOFOLLOW | O_NONBLOCK`
            // and verify `S_ISFIFO` BEFORE widening group permissions (`S-13`).
            let mut handle = open_fifo_nofollow(&fifo_path)?;
            configure_userpriv_access(&dir, &handle, is_effective_root(), lookup_portage_ids())?;
            let initial_tokens = capacity.saturating_sub(1).min(MAX_FIFO_TOKENS);
            if initial_tokens > 0 {
                handle.write_all(&vec![b'+'; initial_tokens])?;
            }
            Ok(Self {
                dir: dir.clone(),
                fifo_path,
                handle,
                capacity,
                initial_tokens,
            })
        })();
        if init.is_err() {
            let _ = fs::remove_dir_all(&dir);
        }
        init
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
        let (drained, _) = drain_fd_up_to(self.handle.as_raw_fd(), usize::MAX, None)?;
        if self.initial_tokens > 0 {
            (&self.handle).write_all(&vec![b'+'; self.initial_tokens])?;
        }
        Ok(self.initial_tokens.saturating_sub(drained))
    }

    /// Builds the `MAKEFLAGS` value with `-j<jobs> --jobserver-auth=fifo:<path>`,
    /// stripping any prior `--jobserver-auth=...`, `--jobserver-fds=...`,
    /// `--jobserver-style=...`, packed short `-j` flags (`-kwj4`, `kwj4`, `kj`),
    /// or `-j`/`--jobs` flags (including bare `-j`, `--jobs`, `--jobs=`) (`O-15`/`E1-08`).
    pub fn makeflags_value(&self, existing: Option<&str>, jobs: usize) -> String {
        build_makeflags_with_jobserver(existing, jobs, &self.fifo_path)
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

/// Builds `MAKEFLAGS` from `raw_makeopts` (never ambient `MAKEFLAGS`),
/// preserving non-`-j` user flags (`-Otarget`, `-k`, `-l`, `-- ...`) across
/// Portage `emake` (`[[ -n ${MAKEFLAGS} ]] && unset MAKEOPTS`) while stripping
/// `-j`/`--jobs`/packed `-kjN`/`--jobserver-*` and inserting
/// `-j<safe_k> --jobserver-auth=fifo:<path>` before `--`.
pub fn build_makeflags_with_jobserver(
    raw_makeopts: Option<&str>,
    safe_k: usize,
    fifo_path: &Path,
) -> String {
    let j_flag = format!("-j{}", safe_k.max(1));
    let auth = format!("--jobserver-auth=fifo:{}", fifo_path.display());
    let Some(prev) = raw_makeopts.map(str::trim).filter(|s| !s.is_empty()) else {
        return format!("{j_flag} {auth}");
    };
    let mut parts = crate::admission::parse_and_strip_job_tokens(prev, true, true).0;
    if let Some(dd_pos) = parts.iter().position(|t| t == "--") {
        parts.splice(dd_pos..dd_pos, [j_flag, auth]);
    } else {
        parts.push(j_flag);
        parts.push(auth);
    }
    parts.join(" ")
}

/// Dynamic POSIX FIFO jobserver token controller with strict conservation
/// (`tokens_in_fifo + tokens_in_children + vault.len() + leaked == t_max`).
///
/// Withholds idle or returned tokens via an `O_RDWR | O_NONBLOCK` [`AsyncFd`]
/// (`EPOLLIN`) and releases only vaulted bytes without minting fresh tokens.
#[derive(Debug)]
pub struct JobserverVault {
    jobserver: Arc<FifoJobserver>,
    async_fd: AsyncFd<OwnedFd>,
    vault: Vec<u8>,
    t_max: usize,
    target_vault: usize,
    suspected_leak: bool,
    drain_to_reseed: bool,
}

impl JobserverVault {
    /// Creates a [`JobserverVault`] with a dedicated `O_RDWR | O_NONBLOCK`
    /// FIFO descriptor. Must be called inside a Tokio runtime context.
    #[allow(unsafe_code)]
    pub fn new(jobserver: Arc<FifoJobserver>) -> io::Result<Self> {
        let file = open_fifo_nofollow(jobserver.path())?;
        // SAFETY: `OwnedFd` exclusively owns this live `O_NONBLOCK` FIFO fd
        // and keeps it open until `AsyncFd` is dropped and deregistered.
        let async_fd =
            unsafe { AsyncFd::register_with_interest(OwnedFd::from(file), Interest::READABLE) }?;
        let t_max = jobserver.initial_tokens();
        Ok(Self {
            jobserver,
            async_fd,
            vault: Vec::with_capacity(t_max),
            t_max,
            target_vault: 0,
            suspected_leak: false,
            drain_to_reseed: false,
        })
    }

    /// Total configured concurrency capacity.
    pub fn capacity(&self) -> usize {
        self.jobserver.capacity()
    }

    /// Total conserved explicit tokens (`capacity - 1`, capped at `PIPE_BUF`).
    pub fn t_max(&self) -> usize {
        self.t_max
    }

    /// Number of explicit tokens currently withheld in the vault.
    pub fn vault_len(&self) -> usize {
        self.vault.len()
    }

    /// Target number of tokens to hold in the vault.
    pub fn target_vault(&self) -> usize {
        self.target_vault
    }

    /// Whether an abnormal child signal exit flagged a possible token leak.
    pub fn suspected_leak(&self) -> bool {
        self.suspected_leak
    }

    /// Whether new FIFO admissions are paused to drain active builds for reseed.
    pub fn drain_to_reseed(&self) -> bool {
        self.drain_to_reseed
    }

    /// Flags a suspected token leak after a signal-terminated FIFO build.
    pub fn mark_suspected_leak(&mut self) {
        self.suspected_leak = true;
    }

    /// Toggles drain-to-reseed mode while active FIFO builds finish.
    pub fn set_drain_to_reseed(&mut self, draining: bool) {
        self.drain_to_reseed = draining;
    }

    /// Returns the underlying shared [`FifoJobserver`].
    pub fn jobserver(&self) -> &Arc<FifoJobserver> {
        &self.jobserver
    }

    /// Reconciles vaulted tokens against `target_global_slots`,
    /// `active_fifo_builds` (1 implicit slot each), and `non_fifo_reserved`,
    /// releasing vaulted bytes or synchronously pre-draining idle FIFO bytes.
    pub fn reconcile(
        &mut self,
        target_global_slots: usize,
        active_fifo_builds: usize,
        non_fifo_reserved: usize,
    ) {
        let desired_explicit = target_global_slots
            .saturating_sub(active_fifo_builds.saturating_add(non_fifo_reserved));
        self.target_vault = self.t_max.saturating_sub(desired_explicit);
        if self.vault.len() > self.target_vault {
            self.release_from_vault(self.vault.len() - self.target_vault);
        } else if self.vault.len() < self.target_vault {
            let _ = self.drain_fifo_nonblocking();
        }
    }

    /// Returns `true` while fewer tokens are vaulted than `target_vault`.
    pub fn needs_reclaim(&self) -> bool {
        self.vault.len() < self.target_vault
    }

    /// Event-driven (`EPOLLIN`) reclaimer awaiting `AsyncFd::readable()` only
    /// while [`Self::needs_reclaim`] is true. Cancel-safe for `tokio::select!`.
    pub async fn wait_and_reclaim(&mut self) -> io::Result<usize> {
        let mut reclaimed = 0usize;
        while self.needs_reclaim() {
            let (got, eof) = self.drain_fifo_nonblocking()?;
            reclaimed += got;
            if !self.needs_reclaim() || eof {
                break;
            }
            let mut guard = self.async_fd.readable().await?;
            let fd = guard.get_inner().as_raw_fd();
            let want = self.target_vault.saturating_sub(self.vault.len());
            let (got, eof) = drain_fd_up_to(fd, want, Some(&mut self.vault))?;
            reclaimed += got;
            if self.needs_reclaim() {
                guard.clear_ready();
                if eof {
                    break;
                }
            } else {
                guard.retain_ready();
                break;
            }
        }
        Ok(reclaimed)
    }

    /// Unread bytes currently buffered in the FIFO via Linux `ioctl(FIONREAD)`.
    #[allow(unsafe_code)]
    pub fn fionread_unread(&self) -> Option<usize> {
        #[cfg(not(target_os = "linux"))]
        return None;
        #[cfg(target_os = "linux")]
        {
            let mut unread: libc::c_int = 0;
            // SAFETY: `FIONREAD` on an open pipe/FIFO writes one `c_int`.
            let rc = unsafe {
                libc::ioctl(
                    self.async_fd.as_raw_fd(),
                    libc::FIONREAD,
                    std::ptr::addr_of_mut!(unread),
                )
            };
            (rc == 0 && unread >= 0).then_some(unread as usize)
        }
    }

    /// Live FIFO-backed worker slots `W_fifo` (`t_max - vault - unread + active`).
    pub fn active_fifo_workers(&self, active_fifo_builds: usize) -> Option<usize> {
        let unread = self.fionread_unread()?;
        Some(
            self.t_max
                .saturating_sub(self.vault.len())
                .saturating_sub(unread)
                .saturating_add(active_fifo_builds),
        )
    }

    /// Reseeds FIFO + vault to exact `t_max` split for `target_global_slots`,
    /// clearing leak/drain flags. Call ONLY when `active_fifo_builds == 0`.
    pub fn reseed_when_idle(&mut self, target_global_slots: usize) -> io::Result<usize> {
        let fd = self.async_fd.as_raw_fd();
        let (fifo_present, _) = drain_fd_up_to(fd, usize::MAX, None)?;
        let leaked = self
            .t_max
            .saturating_sub(self.vault.len().saturating_add(fifo_present));
        let desired_fifo = target_global_slots.saturating_sub(1).min(self.t_max);
        self.target_vault = self.t_max.saturating_sub(desired_fifo);
        self.vault.clear();
        self.vault.resize(self.target_vault, b'+');
        if desired_fifo > 0 && write_fd_partial(fd, &vec![b'+'; desired_fifo])? < desired_fifo {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short write reseeding jobserver FIFO",
            ));
        }
        self.suspected_leak = false;
        self.drain_to_reseed = false;
        Ok(leaked)
    }

    fn drain_fifo_nonblocking(&mut self) -> io::Result<(usize, bool)> {
        let want = self.target_vault.saturating_sub(self.vault.len());
        drain_fd_up_to(self.async_fd.as_raw_fd(), want, Some(&mut self.vault))
    }

    fn release_from_vault(&mut self, count: usize) {
        let count = count.min(self.vault.len());
        if count == 0 {
            return;
        }
        let start = self.vault.len() - count;
        if let Ok(written) = write_fd_partial(self.async_fd.as_raw_fd(), &self.vault[start..])
            && written > 0
        {
            self.vault.drain(start..start + written);
        }
    }
}

impl Drop for JobserverVault {
    fn drop(&mut self) {
        self.release_from_vault(self.vault.len());
    }
}

#[allow(unsafe_code)]
fn drain_fd_up_to(
    fd: RawFd,
    limit: usize,
    mut dst: Option<&mut Vec<u8>>,
) -> io::Result<(usize, bool)> {
    let (mut total, mut buf) = (0usize, [0u8; 256]);
    while total < limit {
        let want = (limit - total).min(buf.len());
        // SAFETY: `fd` is a valid non-blocking FIFO fd and `buf[..want]` is writable.
        let rc = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), want) };
        match rc {
            0 => return Ok((total, true)),
            n if n > 0 => {
                let n = n as usize;
                if let Some(v) = dst.as_deref_mut() {
                    v.extend_from_slice(&buf[..n]);
                }
                total += n;
            }
            _ => match io::Error::last_os_error() {
                e if e.kind() == io::ErrorKind::WouldBlock => break,
                e if e.kind() == io::ErrorKind::Interrupted => continue,
                e => return Err(e),
            },
        }
    }
    Ok((total, false))
}

#[allow(unsafe_code)]
fn write_fd_partial(fd: RawFd, buf: &[u8]) -> io::Result<usize> {
    let mut written = 0usize;
    while written < buf.len() {
        let chunk = &buf[written..];
        // SAFETY: `fd` is a valid non-blocking FIFO fd and `chunk` is readable.
        let rc = unsafe { libc::write(fd, chunk.as_ptr().cast(), chunk.len()) };
        match rc {
            0 => break,
            n if n > 0 => written += n as usize,
            _ => match io::Error::last_os_error() {
                e if e.kind() == io::ErrorKind::WouldBlock => break,
                e if e.kind() == io::ErrorKind::Interrupted => continue,
                e => return if written > 0 { Ok(written) } else { Err(e) },
            },
        }
    }
    Ok(written)
}

fn is_safe_jobserver_path(path: &Path) -> bool {
    let bytes = path.as_os_str().as_bytes();
    !bytes.is_empty()
        && !bytes
            .iter()
            .any(|&b| b.is_ascii_whitespace() || b == b':' || b == 0)
}

pub(crate) fn is_traversable_by(dir: &Path, uid: Option<u32>, gid: u32) -> bool {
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
    let ignore_missing = |res: io::Result<()>| match res {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        other => other,
    };
    ignore_missing(fs::remove_file(fifo))?;
    ignore_missing(fs::remove_dir(dir))
}

#[cfg(test)]
#[path = "jobserver_tests.rs"]
mod tests;
