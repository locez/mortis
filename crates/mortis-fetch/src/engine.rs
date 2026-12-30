//! Concurrent scheduler: bounded parallelism over effects, Portage locks,
//! local inspection, candidate download, signature policy, atomic landing.
//! Dry runs share the planner and inspection but never write.

use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use mortis_kernel::{Capabilities, Effect, Journal};
use mortis_plan::{FetchManifest, FetchReport, ItemKind, ItemReport, Outcome, SignaturePolicy};
use mortis_store::digest::{ChecksumFilter, DigestPolicy, HashAlgo, has_strong_digest};
use mortis_store::gpkg::verify_gpkg;
use mortis_store::lock::LockGuard;
use mortis_store::signature::SignatureVerifier;
use mortis_store::{StoreError, gpkg_has_signature};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::auth::redact_url;
use crate::download::{Failure, fetch_candidates};
use crate::effect::{self, Candidate, FetchEffect, FetchPlanError};
use crate::events::{Event, EventSink, Meter};
use crate::land::{self, Local};
use crate::limiter::HostLimits;
use crate::mirrors::MirrorLayouts;
use crate::ro_distdirs;
use crate::transport::Transport;

/// Engine tuning.
#[derive(Debug, Clone)]
pub struct EngineOptions {
    /// Maximum concurrently processed files.
    pub jobs: usize,
    /// Maximum concurrent connections per host (AIMD ceiling).
    pub per_host: usize,
    /// Extra attempts per candidate URL on transient failures.
    pub retries: u32,
    /// Plan and report without writing anything.
    pub dry_run: bool,
    /// Trusted binhost cache roots (from local `binrepos.conf` `location`)
    /// authorized for [`mortis_plan::Binpkg::base_dir`]. Empty by default so
    /// untrusted `--plan` JSON cannot direct writes outside `settings.pkgdir`.
    pub allowed_pkgdirs: Vec<PathBuf>,
}

impl Default for EngineOptions {
    fn default() -> Self {
        Self {
            jobs: 8,
            per_host: 3,
            retries: 2,
            dry_run: false,
            allowed_pkgdirs: Vec::new(),
        }
    }
}

/// Fetch engine generic over the transport seam.
#[derive(Debug)]
pub struct Engine<T> {
    transport: Arc<T>,
    options: EngineOptions,
    resume_min_size: Option<u64>,
    checksum_filter: Option<ChecksumFilter>,
}

/// Per-run state shared by item tasks.
pub(crate) struct Shared<T> {
    pub(crate) transport: Arc<T>,
    pub(crate) options: EngineOptions,
    pub(crate) resume_min_size: u64,
    pub(crate) checksum_filter: ChecksumFilter,
    pub(crate) ro_distdirs: Vec<PathBuf>,
    pub(crate) hosts: HostLimits,
    pub(crate) layouts: MirrorLayouts,
    events: Option<Arc<dyn EventSink>>,
    verifier: Option<Arc<dyn SignatureVerifier>>,
}

impl<T> Shared<T> {
    #[cfg(test)]
    pub(crate) fn for_test(transport: Arc<T>, options: EngineOptions) -> Self {
        Self {
            hosts: HostLimits::new(options.per_host),
            layouts: MirrorLayouts::default(),
            resume_min_size: land::RESUME_MIN_SIZE,
            checksum_filter: ChecksumFilter::default(),
            ro_distdirs: Vec::new(),
            transport,
            options,
            events: None,
            verifier: None,
        }
    }

    pub(crate) fn sink(&self) -> Option<&dyn EventSink> {
        self.events.as_deref()
    }

    pub(crate) fn emit(&self, event: &Event<'_>) {
        if let Some(sink) = &self.events {
            sink.event(event);
        }
    }
}

impl<T: Transport + 'static> Engine<T> {
    /// Creates an engine.
    pub fn new(transport: T, options: EngineOptions) -> Self {
        Self {
            transport: Arc::new(transport),
            options,
            resume_min_size: None,
            checksum_filter: None,
        }
    }

    /// Overrides `PORTAGE_FETCH_RESUME_MIN_SIZE` (bytes) for partial distfile
    /// resumption instead of reading only the process environment.
    pub fn with_resume_min_size(mut self, bytes: u64) -> Self {
        self.resume_min_size = Some(bytes);
        self
    }

    /// Overrides `PORTAGE_CHECKSUM_FILTER` instead of reading only the process
    /// environment (retaining the [`DigestPolicy::StrongRequired`] floor).
    pub fn with_checksum_filter(mut self, filter: ChecksumFilter) -> Self {
        self.checksum_filter = Some(filter);
        self
    }

    /// Runs the manifest. Optional capabilities read from `caps`:
    /// `Arc<dyn EventSink>` (absent ⇒ silent) and `Arc<dyn SignatureVerifier>`
    /// (absent ⇒ `Required` binpkgs and signed `IfPresent` `.gpkg.tar` binpkgs
    /// are invalid; unsigned `IfPresent` `.gpkg.tar` binpkgs still verify
    /// inner GPKG `Manifest` digests). Fails fast when the plan itself is
    /// contradictory or contains an invalid/escaping path.
    pub async fn run(
        &self,
        manifest: &FetchManifest,
        caps: &Capabilities,
    ) -> Result<FetchReport, FetchPlanError> {
        let effects = effect::plan(manifest, &self.options.allowed_pkgdirs)?.into_effects();
        let resume_min_size = self
            .resume_min_size
            .unwrap_or_else(land::resume_min_size_from_env);
        let checksum_filter = self
            .checksum_filter
            .clone()
            .unwrap_or_else(checksum_filter_from_env);
        let shared = Arc::new(Shared {
            transport: Arc::clone(&self.transport),
            options: self.options.clone(),
            resume_min_size,
            checksum_filter,
            ro_distdirs: manifest.settings.ro_distdirs.clone(),
            hosts: HostLimits::new(self.options.per_host),
            layouts: MirrorLayouts::default(),
            events: caps.optional::<Arc<dyn EventSink>>().cloned(),
            verifier: caps.optional::<Arc<dyn SignatureVerifier>>().cloned(),
        });
        let jobs = Arc::new(Semaphore::new(self.options.jobs.max(1)));
        let mut set = JoinSet::new();
        for effect in effects {
            shared.emit(&Event::Queued {
                kind: effect.kind,
                name: &effect.name,
                size: effect.size,
            });
            let (shared, jobs) = (Arc::clone(&shared), Arc::clone(&jobs));
            set.spawn(async move {
                let _slot = jobs.acquire_owned().await;
                let report = process(&shared, &effect).await;
                shared.emit(&Event::Finished(&report));
                report
            });
        }
        let mut items = Vec::with_capacity(set.len());
        while let Some(joined) = set.join_next().await {
            items.push(joined.unwrap_or_else(|e| std::panic::resume_unwind(e.into_panic())));
        }
        items.sort_by(|a, b| {
            let rank = |k: ItemKind| matches!(k, ItemKind::Binpkg);
            (rank(a.kind), &a.name).cmp(&(rank(b.kind), &b.name))
        });
        Ok(FetchReport {
            schema_version: mortis_plan::SCHEMA_VERSION,
            items,
        })
    }
}

/// Outcome, URL and detail for one item.
type Verdict = (Outcome, Option<String>, Option<String>);

async fn process<T: Transport + 'static>(
    shared: &Arc<Shared<T>>,
    effect: &FetchEffect,
) -> ItemReport {
    let meter = Arc::new(Meter::default());
    let (root, dest) = (effect.root.clone(), effect.dest.clone());
    let verdict = match blocking(move || land::verify_containment(&root, &dest)).await {
        Err(e) => Err(e),
        Ok(()) => {
            if let Some(reason) = unverifiable(effect) {
                Ok((Outcome::Failed, None, Some(reason)))
            } else if let Some(reason) = signature_precheck(shared, effect) {
                Ok((Outcome::Invalid, None, Some(reason)))
            } else if shared.options.dry_run {
                dry_run(shared, effect).await
            } else {
                fetch(shared, effect, &meter).await
            }
        }
    };
    let (outcome, uri, message) =
        verdict.unwrap_or_else(|e| (Outcome::Failed, None, Some(e.to_string())));
    ItemReport {
        kind: effect.kind,
        name: effect.name.clone(),
        path: effect.dest.clone(),
        outcome,
        bytes: meter.transferred(),
        uri,
        message,
    }
}

/// True only for binpkgs whose final filename is a verifiable `.gpkg.tar` archive.
fn is_verifiable_gpkg(effect: &FetchEffect) -> bool {
    effect.kind == ItemKind::Binpkg
        && effect.dest.file_name().is_some_and(|name| {
            let bytes = name.as_bytes();
            bytes.len() > b".gpkg.tar".len() && bytes.ends_with(b".gpkg.tar")
        })
}

/// Fails closed for `SignaturePolicy::Required` before touching disk or network
/// when the target is not a verifiable `.gpkg.tar` or no trusted keyring exists.
fn signature_precheck<T>(shared: &Shared<T>, effect: &FetchEffect) -> Option<String> {
    if effect.signature != SignaturePolicy::Required {
        return None;
    }
    if !is_verifiable_gpkg(effect) {
        return Some("signature required but only gpkg binpkgs can be signed".into());
    }
    if shared.verifier.is_none() {
        return Some("signature required but no trusted keyring is available".into());
    }
    None
}

/// Portage refuses to fetch what it cannot verify: distfiles need at least one
/// strong digest (`BLAKE2B`/`SHA512`/`SHA256`), whereas legacy remote binpkgs
/// require `SIZE` plus any supported digest (including legacy `SHA1`/`MD5`).
fn unverifiable(effect: &FetchEffect) -> Option<String> {
    let any_supported = effect
        .digests
        .keys()
        .any(|k| HashAlgo::from_portage_name(k).is_some());
    let digest = match effect.digest_policy() {
        DigestPolicy::StrongRequired => has_strong_digest(&effect.digests),
        DigestPolicy::AllowLegacyWeak => any_supported,
    };
    let size = effect.kind == ItemKind::Distfile || effect.size.is_some();
    (!digest || !size).then(|| {
        let got: Vec<_> = effect.digests.keys().map(String::as_str).collect();
        if !digest && any_supported && effect.digest_policy() == DigestPolicy::StrongRequired {
            format!(
                "no strong cryptographic digest (require BLAKE2B, SHA512, or SHA256; got [{}])",
                got.join(" ")
            )
        } else {
            format!(
                "insufficient data for checksum verification (size {:?}, digests [{}])",
                effect.size,
                got.join(" ")
            )
        }
    })
}

/// Verdict for a missing item that has no candidate URL at all.
fn no_candidates(effect: &FetchEffect) -> Verdict {
    if effect.fetch_restricted {
        let dir = effect.dest.parent().unwrap_or(Path::new("/"));
        let msg = format!("RESTRICT=fetch: download manually into {}", dir.display());
        (Outcome::Restricted, None, Some(msg))
    } else {
        (Outcome::Failed, None, Some("no URIs available".into()))
    }
}

async fn blocking<R: Send + 'static>(
    f: impl FnOnce() -> io::Result<R> + Send + 'static,
) -> io::Result<R> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(io::Error::other)?
}

fn checksum_filter_from_env() -> ChecksumFilter {
    std::env::var_os("PORTAGE_CHECKSUM_FILTER")
        .and_then(|v| v.into_string().ok())
        .map(|s| ChecksumFilter::parse(&s))
        .unwrap_or_default()
}

async fn inspect<T>(shared: &Shared<T>, effect: &FetchEffect, mutate: bool) -> io::Result<Local> {
    let effect = effect.clone();
    let resume_min = shared.resume_min_size;
    let filter = shared.checksum_filter.clone();
    let ro_distdirs = shared.ro_distdirs.clone();
    blocking(move || land::inspect(&effect, mutate, resume_min, &filter, &ro_distdirs)).await
}

async fn search_ro_distdirs<T>(
    shared: &Shared<T>,
    effect: &FetchEffect,
) -> io::Result<Option<PathBuf>> {
    if effect.kind != ItemKind::Distfile || shared.ro_distdirs.is_empty() {
        return Ok(None);
    }
    let ro_distdirs = shared.ro_distdirs.clone();
    let name = effect.name.clone();
    let size = effect.size;
    let digests = effect.digests.clone();
    let policy = effect.digest_policy();
    let filter = shared.checksum_filter.clone();
    blocking(move || {
        ro_distdirs::find_verified_ro_distfile(&ro_distdirs, &name, size, &digests, policy, &filter)
    })
    .await
}

async fn dry_run<T: Transport + 'static>(
    shared: &Arc<Shared<T>>,
    effect: &FetchEffect,
) -> io::Result<Verdict> {
    let (resume, corrupt) = match inspect(shared, effect, false).await? {
        Local::Present { file, .. } => {
            return match check_signature(shared, effect, &file).await {
                Ok(()) => Ok((Outcome::Present, None, None)),
                Err(reason) => Ok((Outcome::Invalid, None, Some(reason))),
            };
        }
        Local::Missing { resume, corrupt } => (resume, corrupt),
    };
    if let Some(ro_source) = search_ro_distdirs(shared, effect).await? {
        return Ok((
            Outcome::Planned,
            Some(ro_source.display().to_string()),
            Some("would symlink from PORTAGE_RO_DISTDIRS".to_owned()),
        ));
    }
    let Some(first) = effect.candidates.first() else {
        return Ok(no_candidates(effect));
    };
    let uri = match first {
        Candidate::Direct(url) => redact_url(url),
        Candidate::Mirror(base) => {
            let digests = &effect.digests;
            redact_url(
                &shared
                    .layouts
                    .url(&*shared.transport, base, &effect.name, digests)
                    .await,
            )
        }
    };
    let message = match (corrupt, resume) {
        (true, _) => "mismatching file would be set aside and refetched".to_owned(),
        (false, 0) => "missing".to_owned(),
        (false, n) => format!("partial: would resume at byte {n}"),
    };
    Ok((Outcome::Planned, Some(uri), Some(message)))
}

/// Async wrapper over [`LockGuard`] whose blocking acquisition and release
/// (`unlink` + `close`) run on Tokio's blocking pool rather than a runtime
/// worker thread.
struct AsyncLockGuard(Option<LockGuard>);

impl AsyncLockGuard {
    async fn acquire(root: PathBuf, target: PathBuf) -> io::Result<Self> {
        let guard = blocking(move || {
            land::ensure_contained_parent_dirs(&root, &target)?;
            let lock_path = LockGuard::lock_path(&target);
            match std::fs::symlink_metadata(&lock_path) {
                Ok(meta) if !meta.file_type().is_file() => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!(
                            "refusing non-regular or symlink lockfile: {}",
                            lock_path.display()
                        ),
                    ));
                }
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
            LockGuard::acquire(&target).map_err(store_io)
        })
        .await?;
        Ok(Self(Some(guard)))
    }

    async fn release(mut self) {
        if let Some(guard) = self.0.take() {
            let _ = tokio::task::spawn_blocking(move || drop(guard)).await;
        }
    }
}

impl Drop for AsyncLockGuard {
    fn drop(&mut self) {
        if let Some(guard) = self.0.take()
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            handle.spawn_blocking(move || drop(guard));
        }
    }
}

async fn fetch<T: Transport + 'static>(
    shared: &Arc<Shared<T>>,
    effect: &FetchEffect,
    meter: &Arc<Meter>,
) -> io::Result<Verdict> {
    let lock = AsyncLockGuard::acquire(effect.root.clone(), effect.lock_target()).await?;
    let verdict = fetch_locked(shared, effect, meter).await;
    lock.release().await;
    verdict
}

async fn fetch_locked<T: Transport + 'static>(
    shared: &Arc<Shared<T>>,
    effect: &FetchEffect,
    meter: &Arc<Meter>,
) -> io::Result<Verdict> {
    let (resume, corrupt) = match inspect(shared, effect, true).await? {
        Local::Present { file, id } => {
            if let Err(reason) = check_signature(shared, effect, &file).await {
                return Ok((Outcome::Invalid, None, Some(reason)));
            }
            drop(file);
            if let Some(mtime) = effect.mtime {
                let dest = effect.dest.clone();
                blocking(move || land::touch(&dest, mtime, Some(id))).await?;
            }
            return Ok((Outcome::Present, None, None));
        }
        Local::Missing { resume, corrupt } => (resume, corrupt),
    };
    // Search PORTAGE_RO_DISTDIRS before hitting HTTP or failing RESTRICT="fetch" (PAR-11).
    if let Some(ro_source) = search_ro_distdirs(shared, effect).await? {
        let (root, dest) = (effect.root.clone(), effect.dest.clone());
        let src = ro_source.clone();
        blocking(move || ro_distdirs::symlink_ro_distfile(&root, &dest, &src, corrupt)).await?;
        return Ok((Outcome::Present, None, None));
    }
    if effect.candidates.is_empty() {
        return Ok(no_candidates(effect));
    }
    // Revertible: a mismatching final file is moved aside and restored if
    // no verified replacement lands, so a failed run leaves DISTDIR as found.
    let mut journal = Journal::default();
    if corrupt {
        let dest = effect.dest.clone();
        let aside = blocking(move || land::set_aside(&dest)).await?;
        let dest = effect.dest.clone();
        journal.record(effect.key(), move || std::fs::rename(&aside, &dest));
    }
    let verdict = download_and_land(shared, effect, resume, meter).await;
    if matches!(verdict, Ok((Outcome::Fetched, ..))) {
        journal.commit();
    } else if let Some((key, e)) = blocking(move || Ok(journal.rollback()))
        .await?
        .into_iter()
        .next()
    {
        return Err(io::Error::other(format!("restoring {key}: {e}")));
    }
    verdict
}

async fn download_and_land<T: Transport + 'static>(
    shared: &Arc<Shared<T>>,
    effect: &FetchEffect,
    resume: u64,
    meter: &Arc<Meter>,
) -> io::Result<Verdict> {
    let (uri, verified_file) = match fetch_candidates(shared, effect, resume, meter).await {
        Ok(res) => res,
        Err(Failure::Local(e)) => return Err(e),
        Err(Failure::Exhausted { invalid, reasons }) => {
            let outcome = match (effect.fetch_restricted, invalid) {
                (true, _) => Outcome::Restricted,
                (false, true) => Outcome::Invalid,
                (false, false) => Outcome::Failed,
            };
            return Ok((outcome, None, Some(reasons.join("; "))));
        }
    };
    let temp = effect.temp_path();
    if let Err(reason) = check_signature(shared, effect, &verified_file).await {
        drop(verified_file);
        let temp_rm = temp.clone();
        blocking(move || land::remove_if_exists(&temp_rm)).await?;
        return Ok((Outcome::Invalid, Some(uri), Some(reason)));
    }
    let (root, dest, mtime) = (effect.root.clone(), effect.dest.clone(), effect.mtime);
    blocking(move || land::land(&verified_file, &root, &temp, &dest, mtime)).await?;
    Ok((Outcome::Fetched, Some(uri), None))
}

/// Fail-closed verifier used to validate inner GPKG `Manifest` structure and
/// member digests on unsigned archives when no OpenPGP keyring is loaded.
struct NoKeyringVerifier;

impl SignatureVerifier for NoKeyringVerifier {
    fn verify_detached(
        &self,
        _data: &mut dyn io::Read,
        _signature: &[u8],
    ) -> Result<(), StoreError> {
        Err(StoreError::Signature(
            "gpkg binpkg is signed but no trusted OpenPGP keyring is available".into(),
        ))
    }

    fn verify_cleartext(&self, _message: &[u8]) -> Result<Vec<u8>, StoreError> {
        Err(StoreError::Signature(
            "gpkg binpkg is signed but no trusted OpenPGP keyring is available".into(),
        ))
    }
}

/// Applies the binpkg signature policy directly to the open verified `file`
/// handle via `/proc/self/fd/<fd>`, eliminating path-reopen TOCTOU.
async fn check_signature<T>(
    shared: &Shared<T>,
    effect: &FetchEffect,
    file: &File,
) -> Result<(), String> {
    let policy = effect.signature;
    if let Some(reason) = signature_precheck(shared, effect) {
        return Err(reason);
    }
    let gpkg = is_verifiable_gpkg(effect);
    match policy {
        SignaturePolicy::Ignore => return Ok(()),
        SignaturePolicy::IfPresent if !gpkg => return Ok(()),
        _ => {}
    }

    let fd_keepalive = file
        .try_clone()
        .map_err(|e| format!("duplicating verified file descriptor failed: {e}"))?;
    let dest_display = effect.dest.display().to_string();
    let verifier = shared.verifier.clone();
    tokio::task::spawn_blocking(move || {
        let meta = fd_keepalive
            .metadata()
            .map_err(|e| format!("fstat verified gpkg failed: {e}"))?;
        if !meta.file_type().is_file() {
            return Err("refusing non-regular file during gpkg signature check".into());
        }
        let fd_path = PathBuf::from(format!("/proc/self/fd/{}", fd_keepalive.as_raw_fd()));
        let fmt_verify_err = |e: StoreError| match e {
            StoreError::Unsigned(_) => {
                format!("gpkg verification failed: unsigned gpkg: {dest_display}")
            }
            other => format!("gpkg verification failed: {other}"),
        };
        let res = if policy == SignaturePolicy::IfPresent {
            let signed = gpkg_has_signature(&fd_path)
                .map_err(|e| format!("gpkg signature inspection failed: {e}"))?;
            match (signed, verifier.as_deref()) {
                (true, None) => {
                    Err("gpkg binpkg is signed but no trusted OpenPGP keyring is available".into())
                }
                (true, Some(v)) => verify_gpkg(&fd_path, v).map_err(fmt_verify_err),
                (false, None) => match verify_gpkg(&fd_path, &NoKeyringVerifier) {
                    Err(StoreError::Unsigned(_)) => Ok(()),
                    Ok(()) => Err(
                        "gpkg binpkg is signed but no trusted OpenPGP keyring is available".into(),
                    ),
                    Err(e) => Err(fmt_verify_err(e)),
                },
                (false, Some(v)) => match verify_gpkg(&fd_path, v) {
                    Ok(()) | Err(StoreError::Unsigned(_)) => Ok(()),
                    Err(e) => Err(fmt_verify_err(e)),
                },
            }
        } else {
            let Some(v) = verifier.as_deref() else {
                return Err("signature required but no trusted keyring is available".into());
            };
            verify_gpkg(&fd_path, v).map_err(fmt_verify_err)
        };
        drop(fd_keepalive);
        res
    })
    .await
    .map_err(|e| e.to_string())?
}

fn store_io(e: StoreError) -> io::Error {
    match e {
        StoreError::Io { source, .. } => source,
        other => io::Error::other(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    #[test]
    fn async_lock_guard_offloads_contention_and_release_off_worker_thread() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let dir =
                std::env::temp_dir().join(format!("mortis-async-lock-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let target = dir.join("dist.tar.gz");

            let first = AsyncLockGuard::acquire(dir.clone(), target.clone())
                .await
                .unwrap();
            assert!(LockGuard::lock_path(&target).exists());

            // Contend from another task on the SAME single-threaded runtime:
            // if acquire blocked the worker thread, the second task below could
            // never run to release `first`.
            let acquired = Arc::new(AtomicBool::new(false));
            let acq_bg = Arc::clone(&acquired);
            let dir_bg = dir.clone();
            let target_bg = target.clone();
            let waiter = tokio::spawn(async move {
                let guard = AsyncLockGuard::acquire(dir_bg, target_bg).await.unwrap();
                acq_bg.store(true, Ordering::SeqCst);
                guard.release().await;
            });

            tokio::time::sleep(Duration::from_millis(30)).await;
            assert!(
                !acquired.load(Ordering::SeqCst),
                "waiter must block while first lock is held"
            );

            first.release().await;
            tokio::time::timeout(Duration::from_secs(5), waiter)
                .await
                .unwrap()
                .unwrap();
            assert!(acquired.load(Ordering::SeqCst));
            assert!(
                !LockGuard::lock_path(&target).exists(),
                "lockfile must be unlinked after async release"
            );

            let _ = std::fs::remove_dir_all(&dir);
        });
    }
}
