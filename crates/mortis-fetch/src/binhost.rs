//! Remote binhost `Packages` index HTTP(S) fetching and cache refreshing
//! (`PAR-3`), matching Portage `portage/dbapi/bintree.py:1456-1630` and
//! `portage/util/_urlopen.py`:
//! - Honors `BinrepoConfig.frozen` (never hits network when frozen)
//! - Honors `TTL:` header / `DOWNLOAD_TIMESTAMP` cache freshness before HTTP
//! - Sends `If-Modified-Since` and honors `304 Not Modified` (preserving &
//!   updating cache freshness)
//! - Confines cache paths strictly under `config.root` (resolving intermediate
//!   symlinks inside `root` and rejecting symlink leaves)
//! - Enforces [`MAX_PACKAGES_BYTES`] hard download cap, transport stall/idle
//!   timeouts, HTTPS->HTTP downgrade protection, and atomic private temp-file
//!   landing (`uid == euid`, `0600` -> `rename` -> `0644`).

use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, VecDeque};
use std::ffi::OsString;
use std::fs::{self, File, FileTimes, OpenOptions};
use std::hash::BuildHasher;
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mortis_store::config::{BinrepoConfig, PortageConfig};
use mortis_store::packages::{
    MAX_PACKAGES_BYTES, edb_binhost_packages_path, is_clearsigned_packages,
    is_packages_version_supported, parse_local_binhost_path, parse_packages_header,
};

use crate::auth::redact_url;
use crate::land::{
    FileId, O_NOFOLLOW, O_NONBLOCK, current_effective_uid, file_id, open_regular_readonly,
    open_regular_write_matching,
};
use crate::transport::{Body, Request, Transport};

/// Portage `portage/util/_urlopen.py:14` tolerance added to `TIMESTAMP` when
/// formatting `If-Modified-Since`.
const TIMESTAMP_TOLERANCE_SECS: i64 = 5;
/// Linux `MAXSYMLINKS` upper bound for confined `ROOT` path resolution.
const MAX_SYMLINK_HOPS: usize = 40;
/// `O_NOFOLLOW | O_NONBLOCK` flags for safe cache file opens.
const SAFE_OPEN_FLAGS: i32 = O_NOFOLLOW | O_NONBLOCK;

/// Options controlling remote binhost `Packages` index refresh.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BinhostRefreshOptions {
    /// Whether to hit the network when cached index is missing or stale
    /// (mirrors Portage's `getbinpkg_refresh`, default `true`).
    pub refresh: bool,
    /// Optional clock override for deterministic tests (`None` = wall clock).
    pub now_unix: Option<i64>,
}

impl Default for BinhostRefreshOptions {
    fn default() -> Self {
        Self {
            refresh: true,
            now_unix: None,
        }
    }
}

/// Outcome of refreshing one binrepo's `Packages` index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BinhostRefreshOutcome {
    /// `BinrepoConfig.frozen` was `true`; skipped network completely.
    Frozen,
    /// Unsupported non-HTTP(S)/non-local `sync-uri` (e.g. `ssh://` or `ftp://`); skipped refresh.
    SkippedNonHttp,
    /// Local cached `Packages` index was still within `TTL:`; no HTTP request sent.
    FreshTtl,
    /// `refresh == false` and a local cached index was present.
    Cached,
    /// Server answered `304 Not Modified`; cached index preserved and freshness updated.
    NotModified,
    /// Downloaded `200 OK` and atomically landed to `<eroot>/var/cache/edb/binhost/.../Packages`.
    Refreshed,
    /// Downloaded `200 OK`, but cache dir was read-only; stored in memory for this run.
    RefreshedInMemory,
    /// Refresh failed (network/HTTP/parse/path error); warning recorded and prior cache kept.
    Failed(String),
}

/// Aggregated result of refreshing all configured remote binhosts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BinhostRefreshReport {
    /// Per-binrepo outcome keyed by `BinrepoConfig.name`.
    pub outcomes: BTreeMap<String, BinhostRefreshOutcome>,
    /// Non-fatal diagnostics (with any URL credentials redacted).
    pub warnings: Vec<String>,
    /// Refreshed `Packages` index bytes kept in memory when the on-disk cache
    /// directory is not writable (matching Portage `bintree.py:1798-1805`).
    pub in_memory_indexes: BTreeMap<String, Vec<u8>>,
}

/// Refreshes remote `Packages` indexes for all configured binrepos in `config`.
pub async fn refresh_binhost_indexes<T: Transport + 'static>(
    transport: &T,
    config: &PortageConfig,
    opts: &BinhostRefreshOptions,
) -> BinhostRefreshReport {
    let mut report = BinhostRefreshReport::default();
    let now = opts.now_unix.unwrap_or_else(current_unix_secs);
    let eroot = config.eroot();
    for binrepo in &config.binrepos {
        match refresh_binhost_index(transport, &config.root, &eroot, binrepo, opts.refresh, now)
            .await
        {
            RefreshOne::Outcome { outcome, warning } => {
                if let Some(w) = warning {
                    report.warnings.push(w);
                }
                if let BinhostRefreshOutcome::Failed(ref msg) = outcome {
                    report.warnings.push(format!(
                        "[{}] binhost Packages refresh failed: {msg}",
                        binrepo.name
                    ));
                }
                report.outcomes.insert(binrepo.name.clone(), outcome);
            }
            RefreshOne::InMemory { bytes, warning } => {
                if let Some(w) = warning {
                    report.warnings.push(w);
                }
                report.in_memory_indexes.insert(binrepo.name.clone(), bytes);
                report.outcomes.insert(
                    binrepo.name.clone(),
                    BinhostRefreshOutcome::RefreshedInMemory,
                );
            }
        }
    }
    report
}

enum RefreshOne {
    Outcome {
        outcome: BinhostRefreshOutcome,
        warning: Option<String>,
    },
    InMemory {
        bytes: Vec<u8>,
        warning: Option<String>,
    },
}

impl RefreshOne {
    fn outcome(outcome: BinhostRefreshOutcome) -> Self {
        Self::Outcome {
            outcome,
            warning: None,
        }
    }

    fn failed(msg: String) -> Self {
        Self::outcome(BinhostRefreshOutcome::Failed(msg))
    }
}

struct CachedIndexInfo {
    id: FileId,
    bytes: Vec<u8>,
    file_mtime: i64,
    local_timestamp: Option<i64>,
    download_timestamp: Option<i64>,
    ttl: Option<f64>,
    clearsigned: bool,
}

async fn refresh_binhost_index<T: Transport + 'static>(
    transport: &T,
    root: &Path,
    eroot: &Path,
    binrepo: &BinrepoConfig,
    refresh: bool,
    now_secs: i64,
) -> RefreshOne {
    if binrepo.frozen {
        return RefreshOne::outcome(BinhostRefreshOutcome::Frozen);
    }
    let sync_uri = binrepo.sync_uri.trim().trim_end_matches('/');
    let local_binhost_dir = parse_local_binhost_path(sync_uri);
    if local_binhost_dir.is_none() && !is_http_or_https(sync_uri) {
        return RefreshOne::outcome(BinhostRefreshOutcome::SkippedNonHttp);
    }

    let raw_cache_path = edb_binhost_packages_path(eroot, sync_uri);
    let root_owned = root.to_path_buf();
    let cache_path = match tokio::task::spawn_blocking(move || {
        resolve_confined_in_root(&root_owned, &raw_cache_path)
    })
    .await
    {
        Ok(Ok(p)) => p,
        Ok(Err(e)) => return RefreshOne::failed(format!("cache path confinement failed: {e}")),
        Err(e) => return RefreshOne::failed(format!("cache confinement task panicked: {e}")),
    };

    let read_path = cache_path.clone();
    let cached = match tokio::task::spawn_blocking(move || read_cached_index(&read_path)).await {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => {
            return RefreshOne::failed(format!(
                "failed reading cached index {}: {e}",
                cache_path.display()
            ));
        }
        Err(e) => return RefreshOne::failed(format!("cache read task panicked: {e}")),
    };

    if let Some(ref info) = cached {
        if !refresh {
            return RefreshOne::outcome(BinhostRefreshOutcome::Cached);
        }
        let freshness_ts = info.download_timestamp.unwrap_or(info.file_mtime);
        if let Some(ttl) = info.ttl
            && ttl.is_finite()
            && ttl > 0.0
            && (freshness_ts as f64) + ttl > (now_secs as f64)
        {
            return RefreshOne::outcome(BinhostRefreshOutcome::FreshTtl);
        }
    }

    let (body, safe_url) = if let Some(local_dir) = local_binhost_dir {
        let src_path = local_dir.join("Packages");
        let safe_label = src_path.display().to_string();
        let src_read = src_path.clone();
        match tokio::task::spawn_blocking(move || read_local_binhost_packages(&src_read)).await {
            Ok(Ok(bytes)) => (bytes, safe_label),
            Ok(Err(e)) => return RefreshOne::failed(format!("{safe_label}: {e}")),
            Err(e) => return RefreshOne::failed(format!("local binhost read panicked: {e}")),
        }
    } else {
        let url = format!("{sync_uri}/Packages");
        let safe_url = redact_url(&url);
        let mut req = Request::get(url);
        if let Some(ref info) = cached {
            let ims_ts = info
                .local_timestamp
                .map(|t| t.saturating_add(TIMESTAMP_TOLERANCE_SECS))
                .unwrap_or(info.file_mtime);
            req = req.with_if_modified_since(format_http_date(ims_ts));
        }

        let mut resp = match transport.get(&req).await {
            Ok(r) => r,
            Err(e) => return RefreshOne::failed(format!("{safe_url}: {e}")),
        };

        if resp.status == 304 {
            if let Some(info) = cached {
                renew_cached_freshness(root, &cache_path, info, now_secs).await;
            }
            return RefreshOne::outcome(BinhostRefreshOutcome::NotModified);
        }

        if resp.status != 200 {
            return RefreshOne::failed(format!("{safe_url}: HTTP {}", resp.status));
        }

        if let Some(cl) = resp.content_length
            && cl > MAX_PACKAGES_BYTES
        {
            return RefreshOne::failed(format!(
                "{safe_url}: Packages index exceeds {MAX_PACKAGES_BYTES}-byte limit ({cl} bytes)"
            ));
        }

        let mut body = Vec::new();
        loop {
            match resp.body.next_chunk().await {
                Ok(Some(chunk)) => {
                    if (body.len() as u64).saturating_add(chunk.len() as u64) > MAX_PACKAGES_BYTES {
                        return RefreshOne::failed(format!(
                            "{safe_url}: Packages index exceeds {MAX_PACKAGES_BYTES}-byte limit"
                        ));
                    }
                    body.extend_from_slice(&chunk);
                }
                Ok(None) => break,
                Err(e) => return RefreshOne::failed(format!("{safe_url}: {e}")),
            }
        }
        (body, safe_url)
    };

    let header = match parse_packages_header(&body) {
        Ok(h) => h,
        Err(e) => return RefreshOne::failed(format!("{safe_url}: malformed Packages index: {e}")),
    };
    if header.is_empty() && body.iter().all(|b| b.is_ascii_whitespace()) {
        return RefreshOne::failed(format!("{safe_url}: empty Packages index"));
    }
    if !is_packages_version_supported(&header) {
        let ver = header.get("VERSION").map(String::as_str).unwrap_or("");
        return RefreshOne::failed(format!("{safe_url}: unsupported Packages VERSION {ver:?}"));
    }
    let remote_ts = match header
        .get("TIMESTAMP")
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => match raw.parse::<i64>() {
            Ok(ts) => ts,
            Err(_) => {
                return RefreshOne::failed(format!(
                    "{safe_url}: malformed Packages TIMESTAMP {raw:?}"
                ));
            }
        },
        None => {
            return RefreshOne::failed(format!("{safe_url}: Packages index missing TIMESTAMP"));
        }
    };
    if let Some(info) = cached
        && let Some(local_ts) = info.local_timestamp
    {
        if remote_ts < local_ts {
            return RefreshOne::Outcome {
                outcome: BinhostRefreshOutcome::NotModified,
                warning: Some(format!(
                    "[{}] refusing older remote Packages TIMESTAMP ({remote_ts} < local {local_ts}); keeping cached index",
                    binrepo.name
                )),
            };
        }
        if remote_ts == local_ts {
            renew_cached_freshness(root, &cache_path, info, now_secs).await;
            return RefreshOne::outcome(BinhostRefreshOutcome::NotModified);
        }
    }

    let final_bytes = if is_clearsigned_packages(&body) {
        body
    } else {
        inject_download_timestamp(&body, now_secs)
    };

    let root_w = root.to_path_buf();
    let path_w = cache_path.clone();
    let bytes_w = final_bytes.clone();
    match tokio::task::spawn_blocking(move || {
        land_packages_atomic(&root_w, &path_w, &bytes_w, now_secs)
    })
    .await
    {
        Ok(Ok(())) => RefreshOne::outcome(BinhostRefreshOutcome::Refreshed),
        Ok(Err(e))
            if matches!(
                e.kind(),
                ErrorKind::PermissionDenied | ErrorKind::ReadOnlyFilesystem
            ) =>
        {
            RefreshOne::InMemory {
                bytes: final_bytes,
                warning: None,
            }
        }
        Ok(Err(e)) => RefreshOne::failed(format!(
            "cannot write cached index {}: {e}",
            cache_path.display()
        )),
        Err(e) => RefreshOne::failed(format!("cache write task panicked: {e}")),
    }
}

async fn renew_cached_freshness(root: &Path, cache_path: &Path, info: CachedIndexInfo, now: i64) {
    let root_w = root.to_path_buf();
    let path_w = cache_path.to_path_buf();
    let _ = tokio::task::spawn_blocking(move || {
        if info.clearsigned {
            let _ = touch_packages_mtime(&path_w, info.id, unix_to_systime(now));
        } else {
            let updated = inject_download_timestamp(&info.bytes, now);
            if land_packages_atomic(&root_w, &path_w, &updated, now).is_err() {
                let _ = touch_packages_mtime(&path_w, info.id, unix_to_systime(now));
            }
        }
    })
    .await;
}

fn read_local_binhost_packages(path: &Path) -> io::Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "local binhost Packages is not a regular file",
        ));
    }
    if meta.len() > MAX_PACKAGES_BYTES {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!("Packages index exceeds {MAX_PACKAGES_BYTES}-byte limit"),
        ));
    }
    let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.take(MAX_PACKAGES_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_PACKAGES_BYTES {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!("Packages index exceeds {MAX_PACKAGES_BYTES}-byte limit"),
        ));
    }
    Ok(bytes)
}

fn is_http_or_https(uri: &str) -> bool {
    uri.split_once("://").is_some_and(|(scheme, rest)| {
        !rest.is_empty()
            && (scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https"))
    })
}

fn read_cached_index(path: &Path) -> io::Result<Option<CachedIndexInfo>> {
    let (file, id) = match open_regular_readonly(path) {
        Ok(res) => res,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let meta = file.metadata()?;
    if meta.len() > MAX_PACKAGES_BYTES {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!(
                "cached Packages {} exceeds {MAX_PACKAGES_BYTES}-byte limit",
                path.display()
            ),
        ));
    }
    let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.take(MAX_PACKAGES_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_PACKAGES_BYTES {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!(
                "cached Packages {} exceeds {MAX_PACKAGES_BYTES}-byte limit",
                path.display()
            ),
        ));
    }
    let clearsigned = is_clearsigned_packages(&bytes);
    let header = parse_packages_header(&bytes).unwrap_or_default();
    let local_timestamp = header
        .get("TIMESTAMP")
        .and_then(|s| s.trim().parse::<i64>().ok());
    let download_timestamp = header
        .get("DOWNLOAD_TIMESTAMP")
        .and_then(|s| s.trim().parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v > 0.0)
        .map(|v| v as i64);
    let ttl = header
        .get("TTL")
        .and_then(|s| s.trim().parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v > 0.0);
    Ok(Some(CachedIndexInfo {
        id,
        bytes,
        file_mtime: meta.mtime(),
        local_timestamp,
        download_timestamp,
        ttl,
        clearsigned,
    }))
}

/// Inserts or updates `DOWNLOAD_TIMESTAMP: <now_secs>` in the header stanza
/// (before the first empty line) of an unsigned `Packages` index, preserving
/// the remainder of the document verbatim.
pub(crate) fn inject_download_timestamp(bytes: &[u8], now_secs: i64) -> Vec<u8> {
    let text = String::from_utf8_lossy(bytes);
    let mut out = String::with_capacity(text.len() + 36);
    let mut in_header = true;
    let mut wrote_ts = false;
    let mut saw_any_header_line = false;
    for raw_line in text.split_inclusive('\n') {
        let stripped = raw_line.trim_end_matches(['\r', '\n']);
        if in_header {
            if stripped.is_empty() {
                if saw_any_header_line && !wrote_ts {
                    out.push_str(&format!("DOWNLOAD_TIMESTAMP: {now_secs}\n"));
                    wrote_ts = true;
                }
                in_header = false;
                out.push_str(raw_line);
                continue;
            }
            saw_any_header_line = true;
            if stripped.starts_with("DOWNLOAD_TIMESTAMP:") {
                out.push_str(&format!("DOWNLOAD_TIMESTAMP: {now_secs}\n"));
                wrote_ts = true;
                continue;
            }
        }
        out.push_str(raw_line);
    }
    if in_header && saw_any_header_line && !wrote_ts {
        if !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(&format!("DOWNLOAD_TIMESTAMP: {now_secs}\n"));
    }
    out.into_bytes()
}

/// Formats a Unix timestamp as an RFC 7231 IMF-fixdate (`Day, DD Mon YYYY HH:MM:SS GMT`).
pub(crate) fn format_http_date(unix_secs: i64) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let secs = unix_secs.max(0);
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;
    let wday = (days.rem_euclid(7)) as usize;

    // Civil date from days since 1970-01-01 (Howard Hinnant algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
        DAYS[wday],
        d,
        MONTHS[(m - 1) as usize],
        year,
        hour,
        min,
        sec
    )
}

fn current_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

fn unix_to_systime(secs: i64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(u64::try_from(secs).unwrap_or(0))
}

fn touch_packages_mtime(dest: &Path, expected_id: FileId, when: SystemTime) -> io::Result<()> {
    let file = open_regular_write_matching(dest, expected_id)?;
    file.set_times(FileTimes::new().set_modified(when))?;
    file.sync_all()
}

/// Atomically lands `data` to `dest` (already confined under `root`), creating
/// missing parent dirs safely, using a private `0600` `O_CREAT | O_EXCL | O_NOFOLLOW`
/// random temp file, verifying `uid == euid && (mode & 0o077) == 0 && nlink == 1`
/// and `(dev, ino)` across rename, then publishing as `0644`.
fn land_packages_atomic(root: &Path, dest: &Path, data: &[u8], now_secs: i64) -> io::Result<()> {
    ensure_confined_parent_dirs(root, dest)?;
    match fs::symlink_metadata(dest) {
        Ok(m) if !m.file_type().is_file() => {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                format!(
                    "refusing non-regular Packages cache target: {}",
                    dest.display()
                ),
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }

    let parent = dest.parent().ok_or_else(|| {
        io::Error::new(
            ErrorKind::InvalidInput,
            format!("Packages path has no parent: {}", dest.display()),
        )
    })?;
    let euid = current_effective_uid();
    let (mut file, tmp_path, tmp_id) = create_unique_private_temp(parent)?;
    let write_res = (|| -> io::Result<()> {
        file.write_all(data)?;
        file.set_times(FileTimes::new().set_modified(unix_to_systime(now_secs)))?;
        file.sync_all()?;
        let fmeta = file.metadata()?;
        if !fmeta.file_type().is_file()
            || fmeta.uid() != euid
            || (fmeta.mode() & 0o077) != 0
            || fmeta.nlink() != 1
            || file_id(&fmeta) != tmp_id
        {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                format!(
                    "temp file safety invariants violated: {}",
                    tmp_path.display()
                ),
            ));
        }
        let disk_tmp = fs::symlink_metadata(&tmp_path)?;
        if !disk_tmp.file_type().is_file() || disk_tmp.nlink() != 1 || file_id(&disk_tmp) != tmp_id
        {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                format!("temp file replaced before rename: {}", tmp_path.display()),
            ));
        }
        fs::rename(&tmp_path, dest)?;
        let landed = fs::symlink_metadata(dest)?;
        if !landed.file_type().is_file() || file_id(&landed) != tmp_id {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                format!(
                    "Packages cache inode mismatch after rename: {}",
                    dest.display()
                ),
            ));
        }
        file.set_permissions(fs::Permissions::from_mode(0o644))?;
        file.sync_all()?;
        if let Ok(dir_fd) = OpenOptions::new()
            .read(true)
            .custom_flags(O_NONBLOCK)
            .open(parent)
            && dir_fd.metadata().is_ok_and(|m| m.is_dir())
        {
            let _ = dir_fd.sync_all();
        }
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

fn create_unique_private_temp(parent: &Path) -> io::Result<(File, PathBuf, FileId)> {
    let state = RandomState::new();
    let pid = std::process::id();
    for attempt in 0u32..32 {
        let nonce = state.hash_one((parent, pid, attempt, SystemTime::now()));
        let tmp = parent.join(format!(".Packages.mortis.{pid}.{nonce:016x}"));
        match OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(SAFE_OPEN_FLAGS)
            .open(&tmp)
        {
            Ok(file) => {
                let meta = file.metadata()?;
                if !meta.file_type().is_file() {
                    let _ = fs::remove_file(&tmp);
                    return Err(io::Error::new(
                        ErrorKind::InvalidInput,
                        "temp file is not regular",
                    ));
                }
                return Ok((file, tmp, file_id(&meta)));
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::other(
        "could not allocate unique Packages temp file",
    ))
}

/// Resolves `path` strictly inside `root` (matching `mortis_merge::resolve_in_root_path`),
/// confining intermediate symlinks inside `root` (absolute targets reset to `root`,
/// `..` clamps at `root`, bounded by [`MAX_SYMLINK_HOPS`]) and rejecting symlink leaves.
pub(crate) fn resolve_confined_in_root(root: &Path, path: &Path) -> io::Result<PathBuf> {
    let root_norm = normalize_lexical(root);
    let path_norm = normalize_lexical(path);
    let rel = path_norm.strip_prefix(&root_norm).map_err(|_| {
        io::Error::new(
            ErrorKind::PermissionDenied,
            format!(
                "path '{}' escapes root '{}'",
                path_norm.display(),
                root_norm.display()
            ),
        )
    })?;
    let mut pending = VecDeque::new();
    push_comps_back(&mut pending, rel);
    let mut stack: Vec<OsString> = Vec::new();
    let mut hops = 0usize;
    while let Some(comp) = pending.pop_front() {
        match comp {
            PendingComp::Parent => {
                stack.pop();
            }
            PendingComp::Normal(seg) => {
                if !pending.is_empty() {
                    let cand = join_stack(&root_norm, &stack, Some(&seg));
                    match fs::symlink_metadata(&cand) {
                        Ok(meta) if meta.file_type().is_symlink() => {
                            if hops >= MAX_SYMLINK_HOPS {
                                return Err(io::Error::new(
                                    ErrorKind::InvalidInput,
                                    format!("too many symlink hops resolving {}", cand.display()),
                                ));
                            }
                            let target = fs::read_link(&cand)?;
                            hops += 1;
                            if target.is_absolute() {
                                stack.clear();
                            }
                            push_comps_front(&mut pending, &target);
                            continue;
                        }
                        Ok(_) => {}
                        Err(e)
                            if matches!(
                                e.kind(),
                                ErrorKind::NotFound | ErrorKind::NotADirectory
                            ) => {}
                        Err(e) => return Err(e),
                    }
                }
                stack.push(seg);
            }
        }
    }
    let resolved = join_stack(&root_norm, &stack, None);
    if fs::symlink_metadata(&resolved).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            format!(
                "refusing symlink Packages cache leaf: {}",
                resolved.display()
            ),
        ));
    }
    Ok(resolved)
}

fn ensure_confined_parent_dirs(root: &Path, resolved_dest: &Path) -> io::Result<()> {
    let root_norm = normalize_lexical(root);
    let rel = resolved_dest.strip_prefix(&root_norm).map_err(|_| {
        io::Error::new(
            ErrorKind::PermissionDenied,
            format!(
                "path '{}' escapes root '{}'",
                resolved_dest.display(),
                root_norm.display()
            ),
        )
    })?;
    let mut cur = root_norm;
    if let Some(parent_rel) = rel.parent() {
        for comp in parent_rel.components() {
            let Component::Normal(seg) = comp else {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    format!("non-normal component in {}", resolved_dest.display()),
                ));
            };
            cur.push(seg);
            match fs::create_dir(&cur) {
                Ok(()) => {}
                Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                    let meta = fs::symlink_metadata(&cur)?;
                    if !meta.file_type().is_dir() {
                        return Err(io::Error::new(
                            ErrorKind::PermissionDenied,
                            format!(
                                "refusing symlink or non-directory cache parent: {}",
                                cur.display()
                            ),
                        ));
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone)]
enum PendingComp {
    Parent,
    Normal(OsString),
}

fn push_comps_back(queue: &mut VecDeque<PendingComp>, path: &Path) {
    for comp in path.components() {
        match comp {
            Component::Normal(s) => queue.push_back(PendingComp::Normal(s.to_os_string())),
            Component::ParentDir => queue.push_back(PendingComp::Parent),
            Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
        }
    }
}

fn push_comps_front(queue: &mut VecDeque<PendingComp>, path: &Path) {
    let mut items = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Normal(s) => items.push(PendingComp::Normal(s.to_os_string())),
            Component::ParentDir => items.push(PendingComp::Parent),
            Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
        }
    }
    for item in items.into_iter().rev() {
        queue.push_front(item);
    }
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

fn join_stack(root_norm: &Path, stack: &[OsString], extra: Option<&OsString>) -> PathBuf {
    let mut out = root_norm.to_path_buf();
    for seg in stack {
        out.push(seg);
    }
    if let Some(seg) = extra {
        out.push(seg);
    }
    out
}

#[cfg(test)]
#[path = "binhost_tests.rs"]
mod tests;
