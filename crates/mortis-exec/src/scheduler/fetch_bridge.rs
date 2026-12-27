//! Per-item `mortis-fetch` task spawner and [`mortis_fetch::EventSink`] bridge
//! forwarding per-file `name`/`bytes`/`total`/`done` into [`ExecEvent::FetchProgress`].

use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex};

use mortis_fetch::{Event as FetchEvent, EventSink as FetchEventSink};
use mortis_kernel::Capabilities;
use mortis_plan::{FetchManifest, Outcome as FetchOutcome, ResolvePlan};
use mortis_solver::SolverData;
use mortis_store::signature::SignatureVerifier;
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinHandle;

use crate::plan_dag::{CompiledWave, FetchUnit};
use crate::seam::{ActionFetcher, ExecError, ExecEvent, ExecEventSink};

use super::state::{FetchTaskResult, LoopEvent};

struct FetchEventBridge {
    cpv: String,
    sink: Arc<dyn ExecEventSink>,
    totals: StdMutex<HashMap<String, Option<u64>>>,
}

impl FetchEventBridge {
    fn new(cpv: String, sink: Arc<dyn ExecEventSink>) -> Self {
        Self {
            cpv,
            sink,
            totals: StdMutex::new(HashMap::new()),
        }
    }
}

impl FetchEventSink for FetchEventBridge {
    fn event(&self, event: &FetchEvent<'_>) {
        match event {
            FetchEvent::Queued { name, size, .. } => {
                if let Ok(mut map) = self.totals.lock() {
                    map.insert((*name).to_owned(), *size);
                }
            }
            FetchEvent::Started { name, total, .. } => {
                let resolved = if let Ok(mut map) = self.totals.lock() {
                    let prev = map.get(*name).copied().flatten();
                    let best = total.or(prev);
                    map.insert((*name).to_owned(), best);
                    best
                } else {
                    *total
                };
                self.sink.event(&ExecEvent::FetchProgress {
                    cpv: &self.cpv,
                    name,
                    bytes: 0,
                    total: resolved,
                    done: false,
                });
            }
            FetchEvent::Progress { name, bytes } => {
                let total = self
                    .totals
                    .lock()
                    .ok()
                    .and_then(|map| map.get(*name).copied().flatten());
                self.sink.event(&ExecEvent::FetchProgress {
                    cpv: &self.cpv,
                    name,
                    bytes: *bytes,
                    total,
                    done: false,
                });
            }
            FetchEvent::Finished(report) => {
                let total = self
                    .totals
                    .lock()
                    .ok()
                    .and_then(|mut map| map.remove(&report.name))
                    .flatten();
                let bytes = if report.bytes > 0 {
                    report.bytes
                } else {
                    total.unwrap_or(0)
                };
                self.sink.event(&ExecEvent::FetchProgress {
                    cpv: &self.cpv,
                    name: &report.name,
                    bytes,
                    total,
                    done: true,
                });
            }
            FetchEvent::Retry { name, uri, reason } => {
                self.sink.event(&ExecEvent::FetchRetry {
                    cpv: &self.cpv,
                    name,
                    uri,
                    reason,
                });
            }
        }
    }
}

/// RAII panic guard ensuring a panicking fetch task ALWAYS reports failure to
/// the scheduler event loop instead of hanging the wave forever.
struct FetchPanicGuard {
    tx: Option<mpsc::UnboundedSender<LoopEvent>>,
    unit_idx: usize,
    owners: Vec<usize>,
}

impl FetchPanicGuard {
    fn send_result(
        mut self,
        binpkg_dest: Option<(usize, std::path::PathBuf)>,
        result: Result<(), String>,
    ) {
        if let Some(tx) = self.tx.take() {
            let owners = std::mem::take(&mut self.owners);
            let _ = tx.send(LoopEvent::Fetch(FetchTaskResult {
                unit_idx: self.unit_idx,
                owners,
                binpkg_dest,
                result,
            }));
        }
    }
}

impl Drop for FetchPanicGuard {
    fn drop(&mut self) {
        if std::thread::panicking()
            && let Some(tx) = self.tx.take()
        {
            let owners = std::mem::take(&mut self.owners);
            let _ = tx.send(LoopEvent::Fetch(FetchTaskResult {
                unit_idx: self.unit_idx,
                owners,
                binpkg_dest: None,
                result: Err("fetch task panicked".to_owned()),
            }));
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn spawn_fetch_unit(
    unit_idx: usize,
    tx: mpsc::UnboundedSender<LoopEvent>,
    sem: Arc<Semaphore>,
    fetcher: Arc<dyn ActionFetcher>,
    verifier: Option<Arc<dyn SignatureVerifier>>,
    sink: Option<Arc<dyn ExecEventSink>>,
    wave: &CompiledWave,
    unit: FetchUnit,
    live_owners: Vec<usize>,
) -> JoinHandle<()> {
    let primary_cpv = live_owners
        .first()
        .map(|&idx| wave.nodes[idx].action.cpv.clone())
        .unwrap_or_else(|| unit.id.clone());
    tokio::spawn(async move {
        let guard = FetchPanicGuard {
            tx: Some(tx),
            unit_idx,
            owners: live_owners,
        };
        let _permit = sem.acquire_owned().await;
        let mut fetch_caps = Capabilities::default();
        if let Some(v) = verifier {
            let _ = fetch_caps.provide(v);
        }
        if let Some(s) = sink {
            let bridge: Arc<dyn FetchEventSink> = Arc::new(FetchEventBridge::new(primary_cpv, s));
            let _ = fetch_caps.provide(bridge);
        }
        let result = match fetcher.fetch(&unit.manifest, &fetch_caps).await {
            Ok(report) => {
                let bad: Vec<String> = report
                    .items
                    .iter()
                    .filter(|item| {
                        !matches!(item.outcome, FetchOutcome::Present | FetchOutcome::Fetched)
                    })
                    .map(|item| {
                        let detail = item.message.as_deref().unwrap_or("fetch failed");
                        format!("{} ({:?}): {detail}", item.name, item.outcome)
                    })
                    .collect();
                if bad.is_empty() {
                    Ok(())
                } else {
                    Err(bad.join("; "))
                }
            }
            Err(err) => Err(err.to_string()),
        };
        guard.send_result(unit.binpkg_dest, result);
    })
}

pub(super) fn resolve_fetch_manifest(
    data: &SolverData,
    plan: &ResolvePlan,
    caps: &Capabilities,
) -> Result<Option<FetchManifest>, ExecError> {
    if let Some(manifest) = caps.optional::<FetchManifest>() {
        return Ok(Some(manifest.clone()));
    }
    if data.repos.is_empty() && data.binpkgs.is_empty() {
        return Ok(None);
    }
    let manifest = mortis_solver::Engine::build_manifest_for_plan(data, plan).map_err(|e| {
        ExecError::Fetch {
            cpv: "manifest".to_owned(),
            message: e.to_string(),
        }
    })?;
    Ok(Some(manifest))
}
