//! Concurrent scheduler: bounded parallelism over effects, Portage locks,
//! local inspection, candidate download, signature policy, atomic landing.
//! Dry runs share the planner and inspection but never write.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use mortis_kernel::{Capabilities, Effect, EffectCollision, Journal};
use mortis_plan::{FetchManifest, FetchReport, ItemKind, ItemReport, Outcome, SignaturePolicy};
use mortis_store::StoreError;
use mortis_store::digest::HashAlgo;
use mortis_store::gpkg::verify_gpkg;
use mortis_store::lock::LockGuard;
use mortis_store::signature::SignatureVerifier;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::download::{Failure, fetch_candidates};
use crate::effect::{self, Candidate, FetchEffect};
use crate::events::{Event, EventSink, Meter};
use crate::land::{self, Local};
use crate::limiter::HostLimits;
use crate::mirrors::MirrorLayouts;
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
}

impl Default for EngineOptions {
    fn default() -> Self {
        Self {
            jobs: 8,
            per_host: 3,
            retries: 2,
            dry_run: false,
        }
    }
}

/// Fetch engine generic over the transport seam.
#[derive(Debug)]
pub struct Engine<T> {
    transport: Arc<T>,
    options: EngineOptions,
}

/// Per-run state shared by item tasks.
pub(crate) struct Shared<T> {
    pub(crate) transport: Arc<T>,
    pub(crate) options: EngineOptions,
    pub(crate) hosts: HostLimits,
    pub(crate) layouts: MirrorLayouts,
    events: Option<Arc<dyn EventSink>>,
    verifier: Option<Arc<dyn SignatureVerifier>>,
}

impl<T> Shared<T> {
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
        }
    }

    /// Runs the manifest. Optional capabilities read from `caps`:
    /// `Arc<dyn EventSink>` (absent ⇒ silent) and `Arc<dyn SignatureVerifier>`
    /// (absent ⇒ `Required` binpkgs are invalid, `IfPresent` digest-only).
    /// Fails only when the plan itself is contradictory.
    pub async fn run(
        &self,
        manifest: &FetchManifest,
        caps: &Capabilities,
    ) -> Result<FetchReport, EffectCollision> {
        let effects = effect::plan(manifest)?.into_effects();
        let shared = Arc::new(Shared {
            transport: Arc::clone(&self.transport),
            options: self.options.clone(),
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
    let verdict = if let Some(reason) = unverifiable(effect) {
        Ok((Outcome::Failed, None, Some(reason)))
    } else if shared.options.dry_run {
        dry_run(shared, effect).await
    } else {
        fetch(shared, effect, &meter).await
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

/// Portage refuses to fetch what it cannot verify: distfiles need a supported
/// digest (`fetch.py`), remote binpkgs SIZE plus a digest (`BinpkgVerifier`).
fn unverifiable(effect: &FetchEffect) -> Option<String> {
    let digest = effect
        .digests
        .keys()
        .any(|k| HashAlgo::from_portage_name(k).is_some());
    let size = effect.kind == ItemKind::Distfile || effect.size.is_some();
    (!digest || !size).then(|| {
        let got: Vec<_> = effect.digests.keys().map(String::as_str).collect();
        format!(
            "insufficient data for checksum verification (size {:?}, digests [{}])",
            effect.size,
            got.join(" ")
        )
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

async fn inspect(effect: &FetchEffect, mutate: bool) -> io::Result<Local> {
    let effect = effect.clone();
    blocking(move || land::inspect(&effect, mutate)).await
}

async fn dry_run<T: Transport + 'static>(
    shared: &Arc<Shared<T>>,
    effect: &FetchEffect,
) -> io::Result<Verdict> {
    let (resume, corrupt) = match inspect(effect, false).await? {
        Local::Present => {
            return match check_signature(shared, effect, &effect.dest).await {
                Ok(()) => Ok((Outcome::Present, None, None)),
                Err(reason) => Ok((Outcome::Invalid, None, Some(reason))),
            };
        }
        Local::Missing { resume, corrupt } => (resume, corrupt),
    };
    let Some(first) = effect.candidates.first() else {
        return Ok(no_candidates(effect));
    };
    let uri = match first {
        Candidate::Direct(url) => url.clone(),
        Candidate::Mirror(base) => {
            let digests = &effect.digests;
            shared
                .layouts
                .url(&*shared.transport, base, &effect.name, digests)
                .await
        }
    };
    let message = match (corrupt, resume) {
        (true, _) => "mismatching file would be set aside and refetched".to_owned(),
        (false, 0) => "missing".to_owned(),
        (false, n) => format!("partial: would resume at byte {n}"),
    };
    Ok((Outcome::Planned, Some(uri), Some(message)))
}

async fn fetch<T: Transport + 'static>(
    shared: &Arc<Shared<T>>,
    effect: &FetchEffect,
    meter: &Arc<Meter>,
) -> io::Result<Verdict> {
    let target = effect.lock_target();
    let _lock = blocking(move || {
        if let Some(dir) = target.parent() {
            std::fs::create_dir_all(dir)?;
        }
        LockGuard::acquire(&target).map_err(store_io)
    })
    .await?;
    let (resume, corrupt) = match inspect(effect, true).await? {
        Local::Present => {
            if let Err(reason) = check_signature(shared, effect, &effect.dest).await {
                return Ok((Outcome::Invalid, None, Some(reason)));
            }
            if let Some(mtime) = effect.mtime {
                let dest = effect.dest.clone();
                blocking(move || land::touch(&dest, mtime)).await?;
            }
            return Ok((Outcome::Present, None, None));
        }
        Local::Missing { resume, corrupt } => (resume, corrupt),
    };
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
    let uri = match fetch_candidates(shared, effect, resume, meter).await {
        Ok(uri) => uri,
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
    if let Err(reason) = check_signature(shared, effect, &temp).await {
        land::remove_if_exists(&temp)?;
        return Ok((Outcome::Invalid, Some(uri), Some(reason)));
    }
    let (dest, mtime) = (effect.dest.clone(), effect.mtime);
    blocking(move || land::land(&temp, &dest, mtime)).await?;
    Ok((Outcome::Fetched, Some(uri), None))
}

/// Applies the binpkg signature policy to the verified temp file (#23).
async fn check_signature<T>(
    shared: &Shared<T>,
    effect: &FetchEffect,
    temp: &Path,
) -> Result<(), String> {
    let policy = effect.signature;
    let gpkg = effect.dest.to_string_lossy().ends_with(".gpkg.tar");
    let verifier = match (policy, &shared.verifier) {
        (SignaturePolicy::Ignore, _) => return Ok(()),
        (SignaturePolicy::Required, _) if !gpkg => {
            return Err("signature required but only gpkg binpkgs can be signed".into());
        }
        (SignaturePolicy::Required, None) => {
            return Err("signature required but no trusted keyring is available".into());
        }
        (SignaturePolicy::IfPresent, None) => return Ok(()),
        (SignaturePolicy::IfPresent, _) if !gpkg => return Ok(()),
        (_, Some(v)) => Arc::clone(v),
    };
    let path = PathBuf::from(temp);
    let result = tokio::task::spawn_blocking(move || verify_gpkg(&path, verifier.as_ref()))
        .await
        .map_err(|e| e.to_string())?;
    match result {
        Ok(()) => Ok(()),
        Err(StoreError::Unsigned(_)) if policy == SignaturePolicy::IfPresent => Ok(()),
        Err(e) => Err(format!("gpkg verification failed: {e}")),
    }
}

fn store_io(e: StoreError) -> io::Error {
    match e {
        StoreError::Io { source, .. } => source,
        other => io::Error::other(other.to_string()),
    }
}
