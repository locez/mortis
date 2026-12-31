//! Full-tree in-process SAT solve audit across every CPN in a repository.
//!
//! - [`synthetic_full_tree_audit_invariants_hold`] runs on every `cargo test`
//!   invocation against a small synthetic repository exercising resolved,
//!   `profiles/updates`-moved, masked, keyword-rejected, and missing-dep CPNs
//!   through the exact same concurrent audit runner.
//! - [`live_gentoo_full_tree_solve_audit`] (`#[ignore]`) loads `/var/db/repos/gentoo`
//!   once into a shared `Arc<SolverData>` with a hermetic temporary `config_root`
//!   and empty VDB, then resolves every unique CPN in `::gentoo` concurrently
//!   across all available CPU threads to catch panics, malformed plans, blank
//!   UNSAT reports, and pathological SAT latency blowups.

mod common;

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::os::unix::fs::symlink;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use common::EcoBuilder;
use mortis_plan::{
    ActionKind, ConflictReason, NomergeTarget, ResolvePlan, ResolveRequest, ResolveStatus,
};
use mortis_pms::{Cpn, Cpv};
use mortis_solver::{Engine as SolverEngine, SolverData};
use mortis_store::config::{LoadOptions, PortageConfig, UpdateEntry};

const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<SolverData>();
};

/// Upper bound on any single CPN solve time in `--release` before failing as a
/// pathological SAT regression (~20x headroom above the observed ~0.8s max,
/// safe on 4-core CI runners while catching true hangs / exponential blowups).
const LIVE_SINGLE_CPN_WATCHDOG: Duration = Duration::from_secs(15);

static TEMP_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempAuditRoot {
    base: PathBuf,
    config_root: PathBuf,
    root: PathBuf,
}

impl TempAuditRoot {
    fn new(tag: &str, gentoo_repo: &Path, arch: &str) -> Self {
        let seq = TEMP_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!(
            "mortis-full-tree-audit-{tag}-{}-{seq}",
            std::process::id()
        ));
        if base.exists() {
            let _ = fs::remove_dir_all(&base);
        }

        let config_root = base.join("cfg");
        let root = base.join("root");
        let etc_portage = config_root.join("etc/portage");
        let global_cfg = config_root.join("usr/share/portage/config");
        let portage_tmpdir = base.join("var/tmp");
        let distdir = base.join("var/cache/distfiles");
        let pkgdir = base.join("var/cache/binpkgs");

        for dir in [
            &etc_portage,
            &global_cfg,
            &root.join("var/db/pkg"),
            &portage_tmpdir,
            &distdir,
            &pkgdir,
        ] {
            fs::create_dir_all(dir)
                .unwrap_or_else(|e| panic!("failed to create {}: {e}", dir.display()));
        }

        let profile_rel = format!("profiles/default/linux/{arch}/23.0");
        let profile_target = gentoo_repo.join(&profile_rel);
        assert!(
            profile_target.is_dir(),
            "missing expected Gentoo profile directory: {}",
            profile_target.display()
        );
        symlink(&profile_target, etc_portage.join("make.profile")).unwrap_or_else(|e| {
            panic!(
                "failed to symlink make.profile -> {}: {e}",
                profile_target.display()
            )
        });

        let repos_conf = format!(
            "[DEFAULT]\nmain-repo = gentoo\n\n[gentoo]\nlocation = {}\npriority = -1000\n",
            gentoo_repo.display()
        );
        fs::write(etc_portage.join("repos.conf"), repos_conf).expect("write hermetic repos.conf");

        // Shadow host /usr/share/portage/config/binrepos.conf so binhost config
        // never leaks into this hermetic audit root.
        fs::write(global_cfg.join("binrepos.conf"), "")
            .expect("write empty hermetic binrepos.conf");

        let make_conf = format!(
            "PORTAGE_TMPDIR=\"{}\"\nDISTDIR=\"{}\"\nPKGDIR=\"{}\"\n",
            portage_tmpdir.display(),
            distdir.display(),
            pkgdir.display(),
        );
        fs::write(etc_portage.join("make.conf"), make_conf).expect("write hermetic make.conf");

        Self {
            base,
            config_root,
            root,
        }
    }

    fn load_portage_config(&self) -> PortageConfig {
        // Deliberately omit `.with_host_env()` so ambient host USE / ACCEPT_KEYWORDS /
        // FEATURES / PORTAGE_REPOSITORIES / PORTAGE_BINHOST never leak in.
        let opts = LoadOptions {
            config_root: self.config_root.clone(),
            root: self.root.clone(),
            repo_overrides: Vec::new(),
            env_overrides: BTreeMap::new(),
        };
        let mut cfg = PortageConfig::load(&opts).expect("load hermetic PortageConfig");
        // Explicitly pin BROOT == EROOT so this isolated audit root is strictly
        // single-root and never reads the host's `/var/db/pkg` VDB.
        cfg.broot = Some(cfg.eroot());
        cfg
    }
}

impl Drop for TempAuditRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

struct SampleRecord {
    cpn: String,
    elapsed: Duration,
    status_label: &'static str,
}

#[derive(Default)]
struct WorkerBatch {
    resolved: usize,
    unsat: usize,
    unsat_by_reason: BTreeMap<&'static str, usize>,
    unsat_examples: BTreeMap<&'static str, (String, String)>,
    panics: Vec<(String, String)>,
    invariant_failures: Vec<String>,
    samples: Vec<SampleRecord>,
}

struct AuditReport {
    total_cpns: usize,
    threads: usize,
    wall_elapsed: Duration,
    resolved: usize,
    unsat: usize,
    unsat_by_reason: BTreeMap<&'static str, usize>,
    unsat_examples: BTreeMap<&'static str, (String, String)>,
    panics: Vec<(String, String)>,
    invariant_failures: Vec<String>,
    p50_ms: f64,
    p95_ms: f64,
    p99_ms: f64,
    max_ms: f64,
    top_slowest: Vec<SampleRecord>,
}

fn action_kind_tag(kind: ActionKind) -> u8 {
    match kind {
        ActionKind::Ebuild => 0,
        ActionKind::Binpkg => 1,
        ActionKind::Uninstall => 2,
    }
}

fn conflict_reason_label(reason: ConflictReason) -> &'static str {
    match reason {
        ConflictReason::Missing => "missing",
        ConflictReason::Masked => "masked",
        ConflictReason::Keyword => "keyword",
        ConflictReason::License => "license",
        ConflictReason::UseConflict => "use_conflict",
        ConflictReason::SlotConflict => "slot_conflict",
        ConflictReason::Blocker => "blocker",
        ConflictReason::Cycle => "cycle",
        ConflictReason::Unsatisfiable => "unsatisfiable",
    }
}

fn panic_payload_to_string(payload: Box<dyn std::any::Any + Send>) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_owned()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "non-string panic payload".to_owned()
    }
}

fn percentile_ms(sorted_ms: &[f64], p: f64) -> f64 {
    if sorted_ms.is_empty() {
        return 0.0;
    }
    let idx = ((sorted_ms.len() - 1) as f64 * p).round() as usize;
    sorted_ms[idx.min(sorted_ms.len() - 1)]
}

fn validate_plan(
    cpn: &Cpn,
    expected_cpn: &Cpn,
    provided_cpns: &HashSet<Cpn>,
    plan: &ResolvePlan,
    failures: &mut Vec<String>,
) {
    match plan.status {
        ResolveStatus::Resolved => {
            if plan.conflict.is_some() {
                failures.push(format!("{cpn}: Resolved plan unexpectedly has conflict"));
            }
            let is_provided = provided_cpns.contains(expected_cpn);
            if !is_provided && plan.actions.is_empty() {
                failures.push(format!("{cpn}: Resolved plan has empty actions"));
            }

            let mut seen_actions: HashSet<(&str, u8)> = HashSet::with_capacity(plan.actions.len());
            let mut target_present = false;
            for (idx, action) in plan.actions.iter().enumerate() {
                if action.slot.trim().is_empty() {
                    failures.push(format!(
                        "{cpn}: action[{idx}] ({}) has empty slot",
                        action.cpv
                    ));
                }
                match action.cpv.parse::<Cpv>() {
                    Ok(parsed) => {
                        if parsed.cpn() == *expected_cpn {
                            target_present = true;
                        }
                    }
                    Err(err) => failures.push(format!(
                        "{cpn}: action[{idx}] has invalid CPV {:?}: {err}",
                        action.cpv
                    )),
                }

                if !seen_actions.insert((action.cpv.as_str(), action_kind_tag(action.kind))) {
                    failures.push(format!(
                        "{cpn}: duplicate action ({}, {:?})",
                        action.cpv, action.kind
                    ));
                }

                for dep in &action.deps {
                    if dep.target_index >= plan.actions.len() {
                        failures.push(format!(
                            "{cpn}: action[{idx}] ({}) has out-of-bounds dep target_index={} (len={})",
                            action.cpv,
                            dep.target_index,
                            plan.actions.len()
                        ));
                    }
                    if dep.target_index == idx {
                        failures.push(format!(
                            "{cpn}: action[{idx}] ({}) has self-loop dep ({:?})",
                            action.cpv, dep.kind
                        ));
                    }
                }
            }

            if !is_provided && !plan.actions.is_empty() && !target_present {
                failures.push(format!(
                    "{cpn}: Resolved plan ({} actions) missing target CPN '{expected_cpn}'",
                    plan.actions.len()
                ));
            }

            for (nidx, node) in plan.nomerge_nodes.iter().enumerate() {
                for dep in &node.deps {
                    match dep.target {
                        NomergeTarget::Action(i) if i >= plan.actions.len() => {
                            failures.push(format!(
                                "{cpn}: nomerge[{nidx}] ({}) has out-of-bounds action target {i} (len={})",
                                node.cpv,
                                plan.actions.len()
                            ));
                        }
                        NomergeTarget::Nomerge(i) if i >= plan.nomerge_nodes.len() || i == nidx => {
                            failures.push(format!(
                                "{cpn}: nomerge[{nidx}] ({}) has invalid nomerge target {i} (len={})",
                                node.cpv,
                                plan.nomerge_nodes.len()
                            ));
                        }
                        _ => {}
                    }
                }
            }
        }
        ResolveStatus::Unsat => {
            if !plan.actions.is_empty() {
                failures.push(format!(
                    "{cpn}: Unsat plan unexpectedly contains {} actions",
                    plan.actions.len()
                ));
            }
            match &plan.conflict {
                None => failures.push(format!("{cpn}: Unsat plan missing conflict report")),
                Some(conflict) => {
                    if conflict.summary.trim().is_empty() {
                        failures.push(format!(
                            "{cpn}: Unsat plan has blank conflict summary (reason={:?})",
                            conflict.reason
                        ));
                    }
                }
            }
        }
    }
}

fn run_full_tree_solve_audit(data: &Arc<SolverData>, max_threads: Option<usize>) -> AuditReport {
    let mut cpns: Vec<Cpn> = data.repos.by_cpn.keys().cloned().collect();
    cpns.sort();

    let provided_cpns: HashSet<Cpn> = data
        .config
        .package_provided
        .iter()
        .filter_map(|raw| raw.parse::<Cpv>().ok())
        .map(|cpv| data.config.updates.rewrite_cpv(&cpv).cpn())
        .collect();

    let available = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1);
    let threads = max_threads
        .unwrap_or(available)
        .min(cpns.len().max(1))
        .max(1);

    let data_ref: &SolverData = data.as_ref();
    let cpns_ref: &[Cpn] = &cpns;
    let provided_ref: &HashSet<Cpn> = &provided_cpns;
    let cursor = AtomicUsize::new(0);
    let cursor_ref = &cursor;

    let wall_start = Instant::now();
    let batches: Vec<WorkerBatch> = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(threads);
        for _ in 0..threads {
            handles.push(scope.spawn(move || {
                let mut batch = WorkerBatch::default();
                loop {
                    let idx = cursor_ref.fetch_add(1, Ordering::Relaxed);
                    if idx >= cpns_ref.len() {
                        break;
                    }
                    let cpn = &cpns_ref[idx];
                    let cpn_str = cpn.to_string();
                    let expected_cpn = data_ref.config.updates.rewrite_cpn(cpn);
                    let request = ResolveRequest {
                        targets: vec![cpn_str.clone()],
                        selection: mortis_plan::SelectionPolicy {
                            oneshot: true,
                            ..Default::default()
                        },
                        ..Default::default()
                    };

                    let t0 = Instant::now();
                    let outcome = catch_unwind(AssertUnwindSafe(|| {
                        SolverEngine::resolve_loaded(data_ref, &request)
                    }));
                    let elapsed = t0.elapsed();

                    match outcome {
                        Ok(plan) => {
                            validate_plan(
                                cpn,
                                &expected_cpn,
                                provided_ref,
                                &plan,
                                &mut batch.invariant_failures,
                            );
                            let status_label = match plan.status {
                                ResolveStatus::Resolved => {
                                    batch.resolved += 1;
                                    "resolved"
                                }
                                ResolveStatus::Unsat => {
                                    batch.unsat += 1;
                                    if let Some(conflict) = &plan.conflict {
                                        let label = conflict_reason_label(conflict.reason);
                                        *batch.unsat_by_reason.entry(label).or_insert(0) += 1;
                                        batch
                                            .unsat_examples
                                            .entry(label)
                                            .and_modify(|cur| {
                                                if cpn_str < cur.0 {
                                                    *cur =
                                                        (cpn_str.clone(), conflict.summary.clone());
                                                }
                                            })
                                            .or_insert_with(|| {
                                                (cpn_str.clone(), conflict.summary.clone())
                                            });
                                        label
                                    } else {
                                        "unsat:no_conflict"
                                    }
                                }
                            };
                            batch.samples.push(SampleRecord {
                                cpn: cpn_str,
                                elapsed,
                                status_label,
                            });
                        }
                        Err(payload) => {
                            batch
                                .panics
                                .push((cpn_str, panic_payload_to_string(payload)));
                        }
                    }
                }
                batch
            }));
        }
        handles
            .into_iter()
            .map(|h| h.join().expect("audit worker thread panicked unexpectedly"))
            .collect()
    });
    let wall_elapsed = wall_start.elapsed();

    let mut resolved = 0usize;
    let mut unsat = 0usize;
    let mut unsat_by_reason: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut unsat_examples: BTreeMap<&'static str, (String, String)> = BTreeMap::new();
    let mut panics = Vec::new();
    let mut invariant_failures = Vec::new();
    let mut all_samples = Vec::with_capacity(cpns.len());

    for batch in batches {
        resolved += batch.resolved;
        unsat += batch.unsat;
        for (reason, count) in batch.unsat_by_reason {
            *unsat_by_reason.entry(reason).or_insert(0) += count;
        }
        for (reason, example) in batch.unsat_examples {
            unsat_examples
                .entry(reason)
                .and_modify(|cur| {
                    if example.0 < cur.0 {
                        *cur = example.clone();
                    }
                })
                .or_insert(example);
        }
        panics.extend(batch.panics);
        invariant_failures.extend(batch.invariant_failures);
        all_samples.extend(batch.samples);
    }

    panics.sort();
    invariant_failures.sort();

    let mut latencies_ms: Vec<f64> = all_samples
        .iter()
        .map(|s| s.elapsed.as_secs_f64() * 1000.0)
        .collect();
    latencies_ms.sort_by(f64::total_cmp);

    let p50_ms = percentile_ms(&latencies_ms, 0.50);
    let p95_ms = percentile_ms(&latencies_ms, 0.95);
    let p99_ms = percentile_ms(&latencies_ms, 0.99);
    let max_ms = latencies_ms.last().copied().unwrap_or(0.0);

    all_samples.sort_by(|a, b| b.elapsed.cmp(&a.elapsed).then_with(|| a.cpn.cmp(&b.cpn)));
    all_samples.truncate(10);

    AuditReport {
        total_cpns: cpns.len(),
        threads,
        wall_elapsed,
        resolved,
        unsat,
        unsat_by_reason,
        unsat_examples,
        panics,
        invariant_failures,
        p50_ms,
        p95_ms,
        p99_ms,
        max_ms,
        top_slowest: all_samples,
    }
}

fn print_audit_summary(label: &str, load_ms: u64, repo_ebuilds: usize, report: &AuditReport) {
    let wall_secs = report.wall_elapsed.as_secs_f64();
    let throughput = if wall_secs > 0.0 {
        report.total_cpns as f64 / wall_secs
    } else {
        0.0
    };
    eprintln!(
        "[{label}] ebuilds={repo_ebuilds} cpns={} threads={} load={}ms wall={:.2}s throughput={:.1} pkgs/s",
        report.total_cpns, report.threads, load_ms, wall_secs, throughput
    );
    eprintln!(
        "[{label}] resolved={} unsat={} panics={} invariant_failures={}",
        report.resolved,
        report.unsat,
        report.panics.len(),
        report.invariant_failures.len()
    );
    eprintln!(
        "[{label}] latency(ms): p50={:.2} p95={:.2} p99={:.2} max={:.2}",
        report.p50_ms, report.p95_ms, report.p99_ms, report.max_ms
    );
    if !report.unsat_by_reason.is_empty() {
        let breakdown: Vec<String> = report
            .unsat_by_reason
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        eprintln!("[{label}] unsat_by_reason: {}", breakdown.join(", "));
        for (reason, (cpn, summary)) in &report.unsat_examples {
            let one_line = summary.lines().next().unwrap_or("");
            eprintln!("  [{reason}] e.g. {cpn}: {one_line}");
        }
    }
    if !report.top_slowest.is_empty() {
        eprintln!("[{label}] top {} slowest CPNs:", report.top_slowest.len());
        for (rank, rec) in report.top_slowest.iter().enumerate() {
            eprintln!(
                "  {:>2}. {:<45} {:>8.2} ms  ({})",
                rank + 1,
                rec.cpn,
                rec.elapsed.as_secs_f64() * 1000.0,
                rec.status_label
            );
        }
    }
}

fn assert_audit_clean(report: &AuditReport, max_single: Duration) {
    assert!(
        report.panics.is_empty(),
        "{} CPN(s) panicked during solve (showing up to 20):\n{}",
        report.panics.len(),
        report
            .panics
            .iter()
            .take(20)
            .map(|(cpn, msg)| format!("  {cpn}: {msg}"))
            .collect::<Vec<_>>()
            .join("\n")
    );
    assert!(
        report.invariant_failures.is_empty(),
        "{} plan invariant failure(s) (showing up to 20):\n{}",
        report.invariant_failures.len(),
        report
            .invariant_failures
            .iter()
            .take(20)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
    assert_eq!(
        report.resolved + report.unsat,
        report.total_cpns,
        "every CPN must resolve or report UNSAT"
    );
    if let Some(slowest) = report.top_slowest.first() {
        assert!(
            slowest.elapsed <= max_single,
            "single-CPN solve latency watchdog exceeded: {} took {:.2}s (limit {:.2}s, status={})",
            slowest.cpn,
            slowest.elapsed.as_secs_f64(),
            max_single.as_secs_f64(),
            slowest.status_label
        );
    }
}

fn detect_gentoo_profile_arch() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "arm64",
        _ => "amd64",
    }
}

/// Fast non-ignored smoke test verifying the shared concurrent full-tree audit
/// runner and all plan/conflict invariants against a synthetic repository.
#[test]
fn synthetic_full_tree_audit_invariants_hold() {
    let mut eco = EcoBuilder::new();
    eco.repo("dev-libs/base-1.0");
    eco.repo("app-misc/good-1.0").rdepend("dev-libs/base");
    eco.repo("app-misc/old-alias-1.0");
    eco.repo("app-misc/masked-1.0");
    eco.repo("app-misc/testing-only-1.0").keywords("~amd64");
    eco.repo("app-misc/broken-dep-1.0")
        .rdepend("dev-libs/does-not-exist");

    eco.config.profiles[0]
        .package_mask
        .push("app-misc/masked".into());
    eco.config.updates.entries.push(UpdateEntry::Move {
        old: "app-misc/old-alias".parse().unwrap(),
        new: "app-misc/good".parse().unwrap(),
    });

    let data = Arc::new(eco.build());
    let report = run_full_tree_solve_audit(&data, Some(2));
    print_audit_summary("synthetic", 0, data.repos.len(), &report);
    assert_audit_clean(&report, Duration::from_secs(5));

    assert_eq!(report.total_cpns, 6);
    assert_eq!(report.resolved, 3);
    assert_eq!(report.unsat, 3);
    assert_eq!(report.unsat_by_reason.get("masked"), Some(&1));
    assert_eq!(report.unsat_by_reason.get("keyword"), Some(&1));
    assert_eq!(report.unsat_by_reason.get("missing"), Some(&1));
}

/// Live full-tree SAT audit: loads `/var/db/repos/gentoo` once into a shared
/// `Arc<SolverData>` with a hermetic `default/linux/{amd64,arm64}/23.0` profile
/// and empty VDB, then resolves every unique CPN in `::gentoo` concurrently.
#[test]
#[ignore = "requires live /var/db/repos/gentoo tree (run in parity CI / locally)"]
fn live_gentoo_full_tree_solve_audit() {
    let gentoo = Path::new("/var/db/repos/gentoo");
    assert!(
        gentoo.join("metadata/md5-cache").is_dir(),
        "missing /var/db/repos/gentoo/metadata/md5-cache"
    );

    let arch = detect_gentoo_profile_arch();
    let audit_root = TempAuditRoot::new("gentoo", gentoo, arch);
    let config = audit_root.load_portage_config();
    assert_eq!(
        config.repos.len(),
        1,
        "expected only ::gentoo in audit root"
    );
    assert_eq!(config.repos[0].name, "gentoo");
    assert!(
        !config.profiles.is_empty(),
        "hermetic default/linux/{arch}/23.0 profile failed to load"
    );
    assert!(
        config.user_package_mask.is_empty()
            && config.user_package_use.is_empty()
            && config.user_package_keywords.is_empty(),
        "unexpected host /etc/portage leakage into hermetic audit config"
    );

    let (solver_data, load_ms) =
        SolverEngine::load_data_with_config(config).expect("load ::gentoo SolverData");
    assert!(
        solver_data.vdb.is_empty(),
        "expected empty VDB in hermetic root"
    );
    assert!(
        solver_data.binpkgs.is_empty(),
        "expected empty binpkgs in hermetic root"
    );
    assert!(
        solver_data.repos.len() > 10_000,
        "unexpectedly small ::gentoo repo: {}",
        solver_data.repos.len()
    );

    let data = Arc::new(solver_data);
    let report = run_full_tree_solve_audit(&data, None);
    print_audit_summary(
        &format!("live-gentoo-{arch}"),
        load_ms,
        data.repos.len(),
        &report,
    );
    assert_audit_clean(&report, LIVE_SINGLE_CPN_WATCHDOG);
}
