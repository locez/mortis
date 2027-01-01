//! Wave-2 comprehensive hardening regression tests for `mortis-exec`:
//! - `S-05`: Single-fd binpkg verify-to-extract eliminates `$PKGDIR` TOCTOU swap & symlink open
//! - `O-07`: `--keep-going` cascade skip emits `Skipped` completion for active builds & queued nodes
//! - `O-08`: Panicked `pkg_pretend` marks failed and cascades skips under `--keep-going`
//! - `O-09`: Disk-backed `PORTAGE_TMPDIR` admission tracks `reserved_tmpdir_bytes` across concurrent builds
//! - `M-02`: `merge_helper.py` `_find_cfg_updates` confines symlinks & ELOOP inside `ROOT`;
//!   `NativeMergeProvider::finalize_wave` prefers pure-Rust `find_cfg_updates_in_root`
//! - `M-07`: `sys-apps/baselayout` and `--nodeps` `acct-*` act as speculative staging barriers
//! - `M-08`: `EPREFIX` propagated through `PortageMergeConfig`, daemon env/RPC, `eroot` info check
//! - `M-13`: `_cmd_run_phase` decompresses `environment.bz2` directly; `_cmd_merge_binpkg` defers
//!   GPKG signature enforcement until after `setcpv()` applies `package.env`
//! - `M-14`: Non-`echo` `PORTAGE_ELOG_SYSTEM` delegates `elog_process`; delegated merges check
//!   `touched_info_dir` (including `INFOPATH`) *after* completion
//! - `D-19`: `Scheduler::run` rejects invalid `ExecOptions` upfront

mod common;

use std::collections::BTreeMap;
use std::fs::{self, Permissions};
use std::io::Read;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mortis_exec::{
    AdmissionConfig, BinpkgMergeTask, BoxFuture, BuildEnv, BuildRunner, BuildTask, ExecError,
    ExecEventSink, FinalizeOutcome, HostMetrics, MemSnapshot, MergeOutcome, MergeProvider,
    MergedSummary, NativeMergeProvider, PortageMergeConfig, PortageMergeProvider, Scheduler,
    StagedBuild, TmpdirSnapshot,
};
use mortis_merge::PreparedBinpkg;
use mortis_plan::{ActionKind, DepEdgeKind, ExecItemOutcome, ExecOptions};
use mortis_store::StoreError;
use mortis_store::config::PortageConfig;
use mortis_store::signature::SignatureVerifier;

use common::gpkg::{DEMO_INFO_FILE, PkgItem, build_gpkg, dep, make_caps, make_merge_config};
use common::{
    GIB, Gate, MockMerger, MockRunner, RealPortageEnv, StaticProbe, TraceState, action,
    ample_metrics, clean_python_cmd, empty_solver_data, has_python_portage, init_portage_repo,
    plan, rt, temp_dir, write_build_info,
};

fn caps_with_runner(
    trace: &Arc<TraceState>,
    runner: Arc<dyn BuildRunner>,
    probe: Arc<dyn mortis_exec::HostProbe>,
) -> mortis_kernel::Capabilities {
    let mut caps = mortis_kernel::Capabilities::default();
    caps.provide(runner).unwrap();
    caps.provide(Arc::new(MockMerger::new(Arc::clone(trace))) as Arc<dyn MergeProvider>)
        .unwrap();
    caps.provide(probe).unwrap();
    caps.provide(Arc::new(common::TraceSink {
        trace: Arc::clone(trace),
        on_event: None,
    }) as Arc<dyn ExecEventSink>)
        .unwrap();
    caps
}

fn write_exec_stub(path: &Path, body: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, body).unwrap();
    fs::set_permissions(path, Permissions::from_mode(0o755)).unwrap();
}

/// Builds a synthetic clearsigned-marker GPKG (matching `gpkg_has_signature` == true
/// so a custom `SignatureVerifier` is invoked on `verify_cleartext` + `verify_detached`).
fn build_signed_marker_gpkg(dest: &Path, cpv: &str, items: &[PkgItem<'_>]) -> PathBuf {
    // First build a valid unsigned gpkg via the shared helper, then wrap its
    // Manifest with PGP clearsigned armor headers and add dummy `.sig` entries
    // so `verify_gpkg` invokes our test `SignatureVerifier` on the exact fd.
    let base = build_gpkg(dest, cpv, "0", &[], items);
    let script = r#"
import hashlib, io, os, sys, tarfile
path = sys.argv[1]
members = []
manifest_text = None
prefix = None
with tarfile.open(path, "r:") as tf:
    for m in tf.getmembers():
        data = tf.extractfile(m).read()
        prefix, name = m.name.split("/", 1)
        if name == "Manifest":
            manifest_text = data.decode("utf-8")
        else:
            members.append((name, data))
sig_bytes = b"dummy-sig"
sig_b2 = hashlib.blake2b(sig_bytes).hexdigest()
sig_s512 = hashlib.sha512(sig_bytes).hexdigest()
lines = [l for l in manifest_text.splitlines() if l.strip()]
extra = []
for name, _ in members:
    if name != "gpkg-1":
        sname = f"{name}.sig"
        extra.append((sname, sig_bytes))
        lines.append(f"DATA {sname} {len(sig_bytes)} BLAKE2B {sig_b2} SHA512 {sig_s512}")
clearsigned = (
    "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n"
    + "\n".join(lines)
    + "\n-----BEGIN PGP SIGNATURE-----\ndummy\n-----END PGP SIGNATURE-----\n"
).encode("utf-8")
tmp = path + ".tmp"
with tarfile.open(tmp, "w:", format=tarfile.USTAR_FORMAT) as out:
    for name, data in members + extra + [("Manifest", clearsigned)]:
        ti = tarfile.TarInfo(f"{prefix}/{name}")
        ti.size = len(data)
        ti.mode = 0o644
        out.addfile(ti, io.BytesIO(data))
os.replace(tmp, path)
"#;
    let out = clean_python_cmd()
        .args(["-c", script])
        .arg(&base)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "build_signed_marker_gpkg failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    base
}

/// Custom `SignatureVerifier` that atomically swaps `target_path` on disk to
/// `malicious_path` *during* signature verification, directly exercising S-05!
struct ToctouSwappingVerifier {
    target_path: PathBuf,
    malicious_path: PathBuf,
    swapped: AtomicBool,
}

impl SignatureVerifier for ToctouSwappingVerifier {
    fn verify_detached(&self, reader: &mut dyn Read, _sig: &[u8]) -> Result<(), StoreError> {
        let mut sink = std::io::sink();
        let _ = std::io::copy(reader, &mut sink);
        Ok(())
    }

    fn verify_cleartext(&self, msg: &[u8]) -> Result<Vec<u8>, StoreError> {
        if !self.swapped.swap(true, Ordering::SeqCst) {
            let tmp = self.target_path.with_extension("swap");
            fs::copy(&self.malicious_path, &tmp).unwrap();
            fs::rename(&tmp, &self.target_path).unwrap();
        }
        let text = std::str::from_utf8(msg).unwrap();
        let body = text
            .split("\n\n")
            .nth(1)
            .unwrap()
            .split("-----BEGIN PGP SIGNATURE-----")
            .next()
            .unwrap();
        Ok(body.as_bytes().to_vec())
    }
}

#[test]
fn s05_single_fd_verification_defeats_pkgdir_toctou_swap_and_rejects_symlinks() {
    let dir = temp_dir("s05-toctou");
    let legit_src = build_signed_marker_gpkg(
        &dir.join("legit.gpkg.tar"),
        "app-misc/demo-1.0",
        &[PkgItem::File("usr/bin/legit", 0o755, b"LEGIT\n")],
    );
    let evil_src = build_gpkg(
        &dir.join("evil.gpkg.tar"),
        "app-misc/demo-1.0",
        "0",
        &[],
        &[PkgItem::File("usr/bin/pwned", 0o755, b"PWNED\n")],
    );

    // 1. Symlink at `task.pkg_path` MUST be rejected fail-closed (`O_NOFOLLOW`).
    let sym_pkg = dir.join("sym-demo-1.0.gpkg.tar");
    symlink(&legit_src, &sym_pkg).unwrap();
    let root_sym = dir.join("root-sym");
    fs::create_dir_all(&root_sym).unwrap();
    let cfg_sym = make_merge_config(&root_sym, &root_sym, &dir.join("tmp-sym"));
    let daemon_sym = PortageMergeProvider::new(PortageMergeConfig {
        python_bin: PathBuf::from("/nonexistent/must-not-run"),
        config_root: root_sym.clone(),
        root: root_sym.clone(),
        eprefix: String::new(),
        binrepo_verify_signature: BTreeMap::new(),
        portage_tmpdir: None,
    });
    let prov_sym = NativeMergeProvider::new(cfg_sym, daemon_sym, None, BTreeMap::new(), false);
    let sym_task = BinpkgMergeTask {
        cpv: "app-misc/demo-1.0".into(),
        slot: "0".into(),
        pkg_path: sym_pkg,
        build_id: None,
        repo: None,
        binhost: None,
    };
    assert!(rt().block_on(prov_sym.prepare_binpkg(&sym_task)).is_err());
    assert!(rt().block_on(prov_sym.merge_binpkg(&sym_task)).is_err());

    // 2. TOCTOU swap during `merge_binpkg` AND `prepare_binpkg` + `commit_prepared_binpkg`:
    //    even though the attacker atomically replaces `pkg_path` during verification,
    //    only the originally opened + verified inode (`usr/bin/legit`) may be merged!
    for use_prepare in [false, true] {
        let tag = if use_prepare { "prepare" } else { "direct" };
        let root = dir.join(format!("root-{tag}"));
        fs::create_dir_all(&root).unwrap();
        let pkg_path = dir.join(format!("pkg-{tag}.gpkg.tar"));
        fs::copy(&legit_src, &pkg_path).unwrap();

        let verifier = Arc::new(ToctouSwappingVerifier {
            target_path: pkg_path.clone(),
            malicious_path: evil_src.clone(),
            swapped: AtomicBool::new(false),
        });
        let cfg = make_merge_config(&root, &root, &dir.join(format!("tmp-{tag}")));
        let daemon = PortageMergeProvider::new(PortageMergeConfig {
            python_bin: PathBuf::from("/nonexistent/must-not-run"),
            config_root: root.clone(),
            root: root.clone(),
            eprefix: String::new(),
            binrepo_verify_signature: BTreeMap::new(),
            portage_tmpdir: None,
        });
        let prov = NativeMergeProvider::new(
            cfg,
            daemon,
            Some(Arc::clone(&verifier) as Arc<dyn SignatureVerifier>),
            BTreeMap::new(),
            true,
        );
        let task = BinpkgMergeTask {
            cpv: "app-misc/demo-1.0".into(),
            slot: "0".into(),
            pkg_path: pkg_path.clone(),
            build_id: None,
            repo: None,
            binhost: None,
        };
        rt().block_on(async {
            if use_prepare {
                let prepared = prov.prepare_binpkg(&task).await.unwrap().expect("prepared");
                prov.commit_prepared_binpkg(&task, prepared).await.unwrap();
            } else {
                prov.merge_binpkg(&task).await.unwrap();
            }
        });

        assert!(
            verifier.swapped.load(Ordering::SeqCst),
            "{tag}: verifier must have performed swap"
        );
        assert_eq!(
            fs::read(root.join("usr/bin/legit")).unwrap(),
            b"LEGIT\n",
            "{tag}: verified inode must be extracted"
        );
        assert!(
            !root.join("usr/bin/pwned").exists(),
            "{tag}: swapped malicious binpkg must NEVER be extracted!"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn d19_scheduler_rejects_invalid_exec_options_upfront() {
    let invalid_cases = [
        ExecOptions {
            jobs: 0,
            ..Default::default()
        },
        ExecOptions {
            fetch_jobs: 0,
            ..Default::default()
        },
        ExecOptions {
            per_host: 0,
            ..Default::default()
        },
        ExecOptions {
            load_average: Some(f64::NAN),
            ..Default::default()
        },
        ExecOptions {
            load_average: Some(-1.0),
            ..Default::default()
        },
        ExecOptions {
            load_average: Some(0.0),
            ..Default::default()
        },
        ExecOptions {
            load_average: Some(f64::INFINITY),
            ..Default::default()
        },
        // Even dry_run with empty plan must fail validation upfront.
        ExecOptions {
            jobs: 0,
            dry_run: true,
            ..Default::default()
        },
    ];
    let data = empty_solver_data();
    let empty_plan = plan(Vec::new());
    let caps = mortis_kernel::Capabilities::default();
    for opts in invalid_cases {
        let sched = Scheduler::new(opts.clone(), Arc::new(AtomicBool::new(false)));
        let err = rt()
            .block_on(sched.run(&data, &empty_plan, &caps))
            .unwrap_err();
        assert!(
            matches!(err, ExecError::Aborted(_)),
            "expected ExecError::Aborted for {opts:?}, got {err:?}"
        );
    }
}

#[test]
fn o07_cascade_skip_emits_skipped_events_for_aborted_active_builds_and_queued_dependents() {
    let trace = TraceState::new();
    let mut runner = MockRunner::new(Arc::clone(&trace));
    let fail_a_gate = Gate::new();
    let b_started = Gate::new();
    let b_never_finishes = Gate::new();

    runner
        .build_gates
        .insert("dev-libs/a-1.0".into(), Arc::clone(&fail_a_gate));
    runner
        .fail_build
        .insert("dev-libs/a-1.0".into(), "boom".into());
    runner
        .build_gates
        .insert("app-misc/b-1.0".into(), Arc::clone(&b_never_finishes));
    let b_started_cb = Arc::clone(&b_started);
    runner.on_build_start = Some(Arc::new(move |cpv| {
        if cpv == "app-misc/b-1.0" {
            b_started_cb.open();
        }
    }));

    // A (0) fails; B (1) has Rdepend on A so B starts Building in parallel with A;
    // C (2) has Depend on B so C stays queued; D (3) is independent and completes.
    let a = action(ActionKind::Ebuild, "dev-libs/a-1.0");
    let mut b = action(ActionKind::Ebuild, "app-misc/b-1.0");
    b.deps.push(dep(0, DepEdgeKind::Rdepend));
    let mut c = action(ActionKind::Ebuild, "app-misc/c-1.0");
    c.deps.push(dep(1, DepEdgeKind::Depend));
    let d = action(ActionKind::Ebuild, "app-misc/d-1.0");

    let caps = caps_with_runner(
        &trace,
        Arc::new(runner) as Arc<dyn BuildRunner>,
        StaticProbe::new(ample_metrics()) as Arc<dyn mortis_exec::HostProbe>,
    );
    let report = rt().block_on(async {
        let trigger = tokio::spawn(async move {
            b_started.wait("b_started").await;
            fail_a_gate.open();
        });
        let sched = Scheduler::new(
            ExecOptions {
                jobs: 4,
                keep_going: true,
                ..Default::default()
            },
            Arc::new(AtomicBool::new(false)),
        );
        let rep = sched
            .run(&empty_solver_data(), &plan(vec![a, b, c, d]), &caps)
            .await
            .unwrap();
        trigger.await.unwrap();
        rep
    });

    assert_eq!(report.items[0].outcome, ExecItemOutcome::Failed);
    assert_eq!(report.items[1].outcome, ExecItemOutcome::Skipped);
    assert_eq!(report.items[2].outcome, ExecItemOutcome::Skipped);
    assert_eq!(report.items[3].outcome, ExecItemOutcome::Merged);

    let events = trace.events.lock().unwrap();
    assert!(
        events
            .iter()
            .any(|e| e == "merge_end:app-misc/b-1.0:Skipped"),
        "aborted active build B must emit MergeFinished(Skipped): {events:?}"
    );
    assert!(
        events
            .iter()
            .any(|e| e == "merge_end:app-misc/c-1.0:Skipped"),
        "queued dependent C must emit MergeFinished(Skipped): {events:?}"
    );
    assert!(
        !events.iter().any(|e| e == "build_end:app-misc/b-1.0:false"),
        "aborted build B must not emit misleading BuildFinished(ok=false): {events:?}"
    );
}

struct PanickingPretendRunner {
    built: Arc<Mutex<Vec<String>>>,
}

impl BuildRunner for PanickingPretendRunner {
    fn pretend<'a>(&'a self, task: &'a BuildTask) -> BoxFuture<'a, Result<(), ExecError>> {
        let cpv = task.cpv.clone();
        Box::pin(async move {
            if cpv == "dev-libs/panicky-1.0" {
                panic!("simulated pkg_pretend panic");
            }
            Ok(())
        })
    }

    fn build<'a>(
        &'a self,
        task: &'a BuildTask,
        _opts: &'a BuildEnv,
        _sink: Option<Arc<dyn ExecEventSink>>,
        _runtime: Arc<mortis_exec::BuildRuntimeHandle>,
        _cancel: tokio::sync::watch::Receiver<bool>,
    ) -> BoxFuture<'a, Result<StagedBuild, ExecError>> {
        let cpv = task.cpv.clone();
        let slot = task.slot.clone();
        let ebuild_path = task.ebuild_path.clone();
        let built = Arc::clone(&self.built);
        Box::pin(async move {
            built.lock().unwrap().push(cpv.clone());
            Ok(StagedBuild {
                cpv,
                slot,
                ebuild_path,
                image_dir: None,
                build_dir: None,
                log_path: None,
                elapsed_ms: 1,
            })
        })
    }

    fn clean<'a>(&'a self, _task: &'a BuildTask) -> BoxFuture<'a, Result<(), ExecError>> {
        Box::pin(async { Ok(()) })
    }
}

#[test]
fn o08_panicked_pkg_pretend_marks_failed_and_skips_dependents_under_keep_going() {
    let trace = TraceState::new();
    let built = Arc::new(Mutex::new(Vec::new()));
    let runner = PanickingPretendRunner {
        built: Arc::clone(&built),
    };

    let mut panicky = action(ActionKind::Ebuild, "dev-libs/panicky-1.0");
    panicky.defined_phases = vec!["pretend".into(), "compile".into(), "install".into()];
    let mut child = action(ActionKind::Ebuild, "app-misc/child-1.0");
    child.deps.push(dep(0, DepEdgeKind::Depend));
    let mut ok = action(ActionKind::Ebuild, "app-misc/ok-1.0");
    ok.defined_phases = vec!["pretend".into(), "compile".into(), "install".into()];

    let caps = caps_with_runner(
        &trace,
        Arc::new(runner) as Arc<dyn BuildRunner>,
        StaticProbe::new(ample_metrics()) as Arc<dyn mortis_exec::HostProbe>,
    );
    let sched = Scheduler::new(
        ExecOptions {
            jobs: 2,
            keep_going: true,
            ..Default::default()
        },
        Arc::new(AtomicBool::new(false)),
    );
    let report = rt()
        .block_on(sched.run(&empty_solver_data(), &plan(vec![panicky, child, ok]), &caps))
        .unwrap();

    assert_eq!(report.items[0].outcome, ExecItemOutcome::Failed);
    assert_eq!(report.items[1].outcome, ExecItemOutcome::Skipped);
    assert_eq!(report.items[2].outcome, ExecItemOutcome::Merged);
    assert_eq!(
        *built.lock().unwrap(),
        vec!["app-misc/ok-1.0".to_owned()],
        "panicked pkg_pretend package and its dependent must NEVER be built"
    );
}

#[test]
fn o09_scheduler_serializes_builds_on_tight_disk_backed_tmpdir() {
    struct CountingDelayRunner {
        active: Arc<AtomicUsize>,
        max_seen: Arc<AtomicUsize>,
    }
    impl BuildRunner for CountingDelayRunner {
        fn pretend<'a>(&'a self, _task: &'a BuildTask) -> BoxFuture<'a, Result<(), ExecError>> {
            Box::pin(async { Ok(()) })
        }
        fn build<'a>(
            &'a self,
            task: &'a BuildTask,
            _opts: &'a BuildEnv,
            _sink: Option<Arc<dyn ExecEventSink>>,
            _runtime: Arc<mortis_exec::BuildRuntimeHandle>,
            _cancel: tokio::sync::watch::Receiver<bool>,
        ) -> BoxFuture<'a, Result<StagedBuild, ExecError>> {
            let active = Arc::clone(&self.active);
            let max_seen = Arc::clone(&self.max_seen);
            let cpv = task.cpv.clone();
            let slot = task.slot.clone();
            let ebuild_path = task.ebuild_path.clone();
            Box::pin(async move {
                let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
                max_seen.fetch_max(cur, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(60)).await;
                active.fetch_sub(1, Ordering::SeqCst);
                Ok(StagedBuild {
                    cpv,
                    slot,
                    ebuild_path,
                    image_dir: None,
                    build_dir: None,
                    log_path: None,
                    elapsed_ms: 60,
                })
            })
        }
        fn clean<'a>(&'a self, _task: &'a BuildTask) -> BoxFuture<'a, Result<(), ExecError>> {
            Box::pin(async { Ok(()) })
        }
    }

    let trace = TraceState::new();
    let active_now = Arc::new(AtomicUsize::new(0));
    let max_seen = Arc::new(AtomicUsize::new(0));
    let runner = CountingDelayRunner {
        active: Arc::clone(&active_now),
        max_seen: Arc::clone(&max_seen),
    };

    // Disk-backed (`is_tmpfs: false`) tmpdir with only 400 MiB free: fits 1 standard
    // build (256 MiB) at a time, NOT 2 concurrent builds (512 MiB > 400 MiB).
    let tight_disk = HostMetrics {
        psi: None,
        mem: Some(MemSnapshot {
            total_bytes: 32 * GIB,
            available_bytes: 24 * GIB,
        }),
        tmpdir: Some(TmpdirSnapshot {
            free_bytes: 400 * 1024 * 1024,
            is_tmpfs: false,
            ..Default::default()
        }),
        load_avg_1m: Some(0.5),
        total_cores: 8,
        ..Default::default()
    };
    let mut caps = caps_with_runner(
        &trace,
        Arc::new(runner) as Arc<dyn BuildRunner>,
        StaticProbe::new(tight_disk) as Arc<dyn mortis_exec::HostProbe>,
    );
    caps.provide(AdmissionConfig {
        max_jobs: 4,
        ..AdmissionConfig::default()
    })
    .unwrap();

    let p = plan(vec![
        action(ActionKind::Ebuild, "app-misc/a-1.0"),
        action(ActionKind::Ebuild, "app-misc/b-1.0"),
    ]);
    let sched = Scheduler::new(
        ExecOptions {
            jobs: 4,
            ..Default::default()
        },
        Arc::new(AtomicBool::new(false)),
    );
    let report = rt()
        .block_on(sched.run(&empty_solver_data(), &p, &caps))
        .unwrap();
    assert!(report.is_success());
    assert_eq!(
        max_seen.load(Ordering::SeqCst),
        1,
        "disk-backed PORTAGE_TMPDIR reservation must prevent concurrent oversubscription"
    );
}

struct RecordingStager {
    events: Arc<Mutex<Vec<String>>>,
    hold_commit: Option<(String, Arc<Gate>)>,
    on_commit_start: Option<(String, Arc<Gate>)>,
}

impl MergeProvider for RecordingStager {
    fn supports_parallel_binpkg_staging(&self) -> bool {
        true
    }

    fn prepare_binpkg<'a>(
        &'a self,
        task: &'a BinpkgMergeTask,
    ) -> BoxFuture<'a, Result<Option<PreparedBinpkg>, ExecError>> {
        let cpv = task.cpv.clone();
        let events = Arc::clone(&self.events);
        Box::pin(async move {
            events.lock().unwrap().push(format!("prepare:{cpv}"));
            Ok(None)
        })
    }

    fn merge_ebuild<'a>(
        &'a self,
        _staged: &'a StagedBuild,
    ) -> BoxFuture<'a, Result<MergeOutcome, ExecError>> {
        Box::pin(async { Ok(MergeOutcome::default()) })
    }

    fn merge_binpkg<'a>(
        &'a self,
        task: &'a BinpkgMergeTask,
    ) -> BoxFuture<'a, Result<MergeOutcome, ExecError>> {
        let cpv = task.cpv.clone();
        let events = Arc::clone(&self.events);
        let hold = self
            .hold_commit
            .as_ref()
            .filter(|(c, _)| c == &cpv)
            .map(|(_, g)| Arc::clone(g));
        let notify = self
            .on_commit_start
            .as_ref()
            .filter(|(c, _)| c == &cpv)
            .map(|(_, g)| Arc::clone(g));
        Box::pin(async move {
            events.lock().unwrap().push(format!("merge_start:{cpv}"));
            if let Some(n) = notify {
                n.open();
            }
            if let Some(h) = hold {
                h.wait(&format!("hold:{cpv}")).await;
            }
            events.lock().unwrap().push(format!("merge_end:{cpv}"));
            Ok(MergeOutcome::default())
        })
    }

    fn unmerge<'a>(
        &'a self,
        _cpv: &'a str,
        _reason: &'a str,
    ) -> BoxFuture<'a, Result<MergeOutcome, ExecError>> {
        Box::pin(async { Ok(MergeOutcome::default()) })
    }

    fn finalize_wave<'a>(
        &'a self,
        _merged: &'a [MergedSummary],
        _deselect: &'a [String],
    ) -> BoxFuture<'a, Result<FinalizeOutcome, ExecError>> {
        Box::pin(async { Ok(FinalizeOutcome::default()) })
    }
}

#[test]
fn m07_staging_treats_baselayout_and_nodeps_acct_packages_as_account_barriers() {
    // Part A: `sys-apps/baselayout` blocks speculative pre-staging of binpkgs
    // even when they have NO explicit dep edge on baselayout (and wave has other edges).
    {
        let events = Arc::new(Mutex::new(Vec::new()));
        let started = Gate::new();
        let release = Gate::new();
        let merger = Arc::new(RecordingStager {
            events: Arc::clone(&events),
            hold_commit: Some(("sys-apps/baselayout-2.17".into(), Arc::clone(&release))),
            on_commit_start: Some(("sys-apps/baselayout-2.17".into(), Arc::clone(&started))),
        });
        let a0 = action(ActionKind::Binpkg, "sys-apps/baselayout-2.17");
        let a1 = action(ActionKind::Binpkg, "app-misc/svc-1.0");
        let mut a2 = action(ActionKind::Binpkg, "app-misc/svc-child-1.0");
        a2.deps.push(dep(1, DepEdgeKind::Rdepend));

        let trace = TraceState::new();
        let caps = make_caps(
            &trace,
            merger,
            StaticProbe::new(ample_metrics()),
            Vec::new(),
            Vec::new(),
        );
        let events_bg = Arc::clone(&events);
        let rep = rt().block_on(async move {
            let ctrl = tokio::spawn(async move {
                started.wait("baselayout_started").await;
                tokio::time::sleep(Duration::from_millis(80)).await;
                let snap = events_bg.lock().unwrap().clone();
                assert!(
                    !snap.iter().any(|e| e == "prepare:app-misc/svc-1.0"),
                    "svc must NOT pre-stage while sys-apps/baselayout is unmerged: {snap:?}"
                );
                release.open();
            });
            let sched = Scheduler::new(
                ExecOptions {
                    jobs: 4,
                    ..Default::default()
                },
                Arc::new(AtomicBool::new(false)),
            );
            let r = sched
                .run(&empty_solver_data(), &plan(vec![a0, a1, a2]), &caps)
                .await
                .unwrap();
            ctrl.await.unwrap();
            r
        });
        assert!(rep.is_success());
        let ev = events.lock().unwrap();
        let pos = |s: &str| ev.iter().position(|e| e == s).expect(s);
        assert!(pos("merge_end:sys-apps/baselayout-2.17") < pos("prepare:app-misc/svc-1.0"));
    }

    // Part B: `--nodeps` wave (zero edges) containing `acct-*` blocks later binpkgs
    // from pre-staging until `acct-*` finishes merging!
    {
        let events = Arc::new(Mutex::new(Vec::new()));
        let started = Gate::new();
        let release = Gate::new();
        let merger = Arc::new(RecordingStager {
            events: Arc::clone(&events),
            hold_commit: Some(("acct-group/demo-0".into(), Arc::clone(&release))),
            on_commit_start: Some(("acct-group/demo-0".into(), Arc::clone(&started))),
        });
        let a0 = action(ActionKind::Binpkg, "acct-group/demo-0");
        let a1 = action(ActionKind::Binpkg, "acct-user/demo-0");
        let a2 = action(ActionKind::Binpkg, "app-misc/daemon-1.0");

        let trace = TraceState::new();
        let caps = make_caps(
            &trace,
            merger,
            StaticProbe::new(ample_metrics()),
            Vec::new(),
            Vec::new(),
        );
        let events_bg = Arc::clone(&events);
        let rep = rt().block_on(async move {
            let ctrl = tokio::spawn(async move {
                started.wait("acct_group_started").await;
                tokio::time::sleep(Duration::from_millis(80)).await;
                let snap = events_bg.lock().unwrap().clone();
                assert!(
                    !snap.iter().any(|e| e == "prepare:acct-user/demo-0"),
                    "--nodeps acct-user must NOT pre-stage before acct-group: {snap:?}"
                );
                assert!(
                    !snap.iter().any(|e| e == "prepare:app-misc/daemon-1.0"),
                    "--nodeps daemon must NOT pre-stage before acct-* finishes: {snap:?}"
                );
                release.open();
            });
            let sched = Scheduler::new(
                ExecOptions {
                    jobs: 4,
                    ..Default::default()
                },
                Arc::new(AtomicBool::new(false)),
            );
            let r = sched
                .run(&empty_solver_data(), &plan(vec![a0, a1, a2]), &caps)
                .await
                .unwrap();
            ctrl.await.unwrap();
            r
        });
        assert!(rep.is_success());
        let ev = events.lock().unwrap();
        let pos = |s: &str| ev.iter().position(|e| e == s).expect(s);
        assert!(pos("merge_end:acct-group/demo-0") < pos("prepare:acct-user/demo-0"));
        assert!(pos("merge_end:acct-user/demo-0") < pos("prepare:app-misc/daemon-1.0"));
    }
}

#[test]
fn m02_merge_helper_cfg_updates_confined_to_root_and_native_finalize_prefers_rust() {
    let dir = temp_dir("m02-root-confinement");
    let root = dir.join("root");
    let outside = dir.join("outside");
    fs::create_dir_all(root.join("etc/real-sub")).unwrap();
    fs::create_dir_all(&outside).unwrap();

    // Legit protected update inside ROOT.
    fs::write(root.join("etc/._cfg0000_legit.conf"), "legit\n").unwrap();
    // Outside file that an attacker tries to reach via absolute + `..` symlinks.
    fs::write(outside.join("._cfg0000_secret.conf"), "secret\n").unwrap();
    symlink(&outside, root.join("etc/abs-escape")).unwrap();
    symlink("../../outside", root.join("etc/rel-escape")).unwrap();

    // 41-hop symlink loop inside ROOT must fail closed cleanly (not hang or follow).
    let loop_dir = root.join("etc/loop");
    fs::create_dir_all(&loop_dir).unwrap();
    for i in 0..41 {
        let next = if i == 40 {
            "h0".to_owned()
        } else {
            format!("h{}", i + 1)
        };
        symlink(&next, loop_dir.join(format!("h{i}"))).unwrap();
    }

    // PortageMergeProvider::finalize_wave delegates CONFIG_PROTECT scanning to
    // unified Rust `find_cfg_updates_in_root` when the daemon returns
    // `config_protect` / `config_protect_mask` (sunk from Python in E-12).
    let fake_py_cfg = dir.join("fake-py-cfg.sh");
    write_exec_stub(
        &fake_py_cfg,
        &format!(
            "#!/bin/sh\n\
             while IFS= read -r line; do\n\
               case \"$line\" in\n\
                 *'\"cmd\":\"quit\"'*) printf '{{\"ok\":true,\"notices\":[]}}\\n'; exit 0 ;;\n\
                 *) printf '{{\"ok\":true,\"notices\":[],\"eroot\":\"{}\",\"noinfo\":true,\"config_protect\":[\"/etc\",\"/etc/abs-escape\",\"/etc/rel-escape\",\"/etc/loop/h0\"],\"config_protect_mask\":[]}}\\n' ;;\n\
               esac\n\
             done\n",
            root.display()
        ),
    );
    let portage_prov = PortageMergeProvider::new(PortageMergeConfig {
        python_bin: fake_py_cfg,
        config_root: root.clone(),
        root: root.clone(),
        eprefix: String::new(),
        binrepo_verify_signature: BTreeMap::new(),
        portage_tmpdir: None,
    });
    let found = rt()
        .block_on(portage_prov.finalize_wave(&[], &[]))
        .unwrap()
        .protected_files;
    assert!(
        found
            .iter()
            .any(|p| p.ends_with("/etc/._cfg0000_legit.conf")),
        "expected legit update inside ROOT, got: {found:?}"
    );
    assert!(
        !found
            .iter()
            .any(|p| p.contains("outside") || p.contains("secret")),
        "symlinks MUST NOT escape ROOT in unified find_cfg_updates_in_root: {found:?}"
    );

    // NativeMergeProvider::finalize_wave daemon path prefers pure-Rust
    // `find_cfg_updates_in_root` even if the daemon returns a bogus host path.
    let fake_py = dir.join("fake-py.sh");
    write_exec_stub(
        &fake_py,
        "#!/bin/sh\n\
         while IFS= read -r line; do\n\
           case \"$line\" in\n\
             *'\"cmd\":\"quit\"'*) printf '{\"ok\":true,\"notices\":[]}\\n'; exit 0 ;;\n\
             *) printf '{\"ok\":true,\"notices\":[],\"protected_files\":[\"/host/escaped/._cfg0000_bad\"]}\\n' ;;\n\
           esac\n\
         done\n",
    );
    let mut cfg = make_merge_config(&root, &root, &dir.join("tmp"));
    cfg.config_protect = vec!["/etc".into()];
    let daemon = PortageMergeProvider::new(PortageMergeConfig {
        python_bin: fake_py,
        config_root: root.clone(),
        root: root.clone(),
        eprefix: String::new(),
        binrepo_verify_signature: BTreeMap::new(),
        portage_tmpdir: None,
    });
    let prov = NativeMergeProvider::new(cfg, daemon, None, BTreeMap::new(), false);
    // Force daemon path via a quick env.d merge or unmerge-backup; simplest: create empty etc/env.d without profile.env.
    fs::create_dir_all(root.join("etc/env.d")).unwrap();
    let fin = rt().block_on(prov.finalize_wave(&[], &[])).unwrap();
    assert!(
        !fin.protected_files
            .iter()
            .any(|p| p.contains("/host/escaped")),
        "NativeMergeProvider must prefer pure-Rust find_cfg_updates_in_root: {:?}",
        fin.protected_files
    );
    assert!(
        fin.protected_files
            .iter()
            .any(|p| p.ends_with("/etc/._cfg0000_legit.conf")),
        "expected pure-Rust scan to find legit ._cfg0000_legit.conf: {:?}",
        fin.protected_files
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn m08_eprefix_propagated_to_daemon_env_rpc_and_eroot_info_check() {
    let dir = temp_dir("m08-eprefix");
    let root = dir.join("root");
    let eroot = root.join("opt/gentoo");
    fs::create_dir_all(eroot.join("usr/share/info")).unwrap();
    let log_file = dir.join("rpc-log.txt");

    let mut pcfg = PortageConfig {
        config_root: dir.join("cfg"),
        root: root.clone(),
        eprefix: "/opt/gentoo".into(),
        ..PortageConfig::default()
    };
    let merge_cfg = PortageMergeConfig::from_config(&pcfg);
    assert_eq!(merge_cfg.eprefix, "/opt/gentoo");
    assert_eq!(merge_cfg.eroot(), eroot);
    // Fallback to `vars["EPREFIX"]` when `config.eprefix` is empty.
    pcfg.eprefix.clear();
    pcfg.vars.insert("EPREFIX".into(), "/custom/pfx".into());
    assert_eq!(
        PortageMergeConfig::from_config(&pcfg).eprefix,
        "/custom/pfx"
    );

    // Fake daemon records initial `EPREFIX` env var + every incoming RPC line.
    let fake_py = dir.join("fake-daemon.sh");
    write_exec_stub(
        &fake_py,
        &format!(
            "#!/bin/sh\n\
             printf 'ENV_EPREFIX=%s\\n' \"$EPREFIX\" >> \"{}\"\n\
             while IFS= read -r line; do\n\
               printf 'RPC=%s\\n' \"$line\" >> \"{}\"\n\
               case \"$line\" in\n\
                 *'\"cmd\":\"quit\"'*) printf '{{\"ok\":true,\"notices\":[]}}\\n'; exit 0 ;;\n\
                 *) printf '{{\"ok\":true,\"notices\":[],\"eroot\":\"{}\",\"noinfo\":true}}\\n' ;;\n\
               esac\n\
             done\n",
            log_file.display(),
            log_file.display(),
            eroot.display()
        ),
    );

    let prov = PortageMergeProvider::new(PortageMergeConfig {
        python_bin: fake_py,
        config_root: dir.join("cfg"),
        root: root.clone(),
        eprefix: "/opt/gentoo".into(),
        binrepo_verify_signature: BTreeMap::new(),
        portage_tmpdir: None,
    });
    rt().block_on(async {
        prov.unmerge("app-misc/demo-1.0", "test").await.unwrap();
        prov.finalize_wave(&[], &[]).await.unwrap();
    });

    let recorded = fs::read_to_string(&log_file).unwrap();
    assert!(
        recorded.contains("ENV_EPREFIX=/opt/gentoo"),
        "daemon spawn must pass EPREFIX env: {recorded}"
    );
    assert!(
        recorded.contains("\"eprefix\":\"/opt/gentoo\""),
        "RPC payloads must carry eprefix: {recorded}"
    );

    // Real Portage 3.0.83 daemon verification: switching `eprefix` resets `EROOT`!
    if has_python_portage() {
        let env = RealPortageEnv::new("m08-real", "");
        let p1 = PortageMergeProvider::new(PortageMergeConfig {
            python_bin: env.clean_python_bin(),
            config_root: env.cfg_root.clone(),
            root: env.root.clone(),
            eprefix: "/opt/pfx".into(),
            binrepo_verify_signature: BTreeMap::new(),
            portage_tmpdir: None,
        });
        fs::create_dir_all(env.root.join("opt/pfx/etc/env.d")).unwrap();
        fs::create_dir_all(env.root.join("opt/pfx/var/db/pkg")).unwrap();
        let fin = rt().block_on(p1.finalize_wave(&[], &[])).unwrap();
        assert!(fin.notices.is_empty());
        assert!(
            env.root.join("opt/pfx/etc/profile.env").is_file(),
            "Portage daemon with EPREFIX=/opt/pfx must write <ROOT>/opt/pfx/etc/profile.env"
        );
        assert!(
            !env.root.join("etc/profile.env").exists(),
            "Portage daemon with EPREFIX=/opt/pfx must NOT write unprefixed <ROOT>/etc/profile.env"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn m13_run_phase_extracts_bz2_directly_and_merge_binpkg_honors_package_env_signature() {
    if !has_python_portage() {
        return;
    }
    let env = RealPortageEnv::new("m13-portage", "");
    let prov = env.portage_provider();

    // Part A: `_cmd_run_phase` with ebuild in a REPO dir (NO `environment.bz2`
    // next to the ebuild!) and `environment.bz2` only in `build-info/`.
    let repo_dir = env.dir.join("repo");
    init_portage_repo(&repo_dir, "m13repo", "");
    let ebuild_dir = repo_dir.join("app-misc/envtest");
    fs::create_dir_all(&ebuild_dir).unwrap();
    let marker = env.dir.join("postinst-marker.txt");
    let ebuild_path = ebuild_dir.join("envtest-1.0.ebuild");
    fs::write(
        &ebuild_path,
        format!(
            "EAPI=8\nDESCRIPTION=\"env test\"\nSLOT=\"0\"\n\
             pkg_postinst() {{ printf '%s\\n' \"$M13_SECRET_VAR\" > \"{}\"; }}\n",
            marker.display()
        ),
    )
    .unwrap();

    let build_dir = env.dir.join("work/app-misc/envtest-1.0");
    let binfo = build_dir.join("build-info");
    let vdb_dir = env.root.join("var/db/pkg/app-misc/envtest-1.0");
    fs::create_dir_all(&binfo).unwrap();
    fs::create_dir_all(&vdb_dir).unwrap();
    write_build_info(&binfo, "app-misc", "envtest-1.0", "postinst", None);
    write_build_info(&vdb_dir, "app-misc", "envtest-1.0", "postinst", None);
    // Compress environment.bz2 ONLY inside `build-info/` (NOT next to `ebuild_path`!),
    // defining `pkg_postinst` + `M13_SECRET_VAR` as Portage saves into `environment.bz2`.
    let bz_script = r#"
import bz2, sys
marker = sys.argv[2]
data = (
    'EAPI="8"\nCATEGORY="app-misc"\nPF="envtest-1.0"\nSLOT="0"\n'
    'M13_SECRET_VAR="from-build-info-bz2"\n'
    f'pkg_postinst() {{ printf "%s\\n" "$M13_SECRET_VAR" > "{marker}"; }}\n'
).encode("utf-8")
with open(sys.argv[1], "wb") as f:
    f.write(bz2.compress(data))
"#;
    assert!(
        clean_python_cmd()
            .args(["-c", bz_script])
            .arg(binfo.join("environment.bz2"))
            .arg(&marker)
            .status()
            .unwrap()
            .success()
    );
    assert!(!ebuild_dir.join("environment.bz2").exists());

    rt().block_on(prov.run_phase(
        serde_json::json!({
            "phase": "postinst",
            "cpv": "app-misc/envtest-1.0",
            "slot": "0",
            "ebuild_path": ebuild_path,
            "build_dir": build_dir,
            "vdb_dir": vdb_dir,
            "merge_type": "source",
        }),
        "app-misc/envtest-1.0",
    ))
    .expect("_cmd_run_phase must extract build-info/environment.bz2 directly without BinpkgEnvExtractor ENOENT");
    assert_eq!(
        fs::read_to_string(&marker).unwrap().trim(),
        "from-build-info-bz2"
    );

    // Part B: `_cmd_merge_binpkg` defers signature enforcement until AFTER
    // `setcpv()` applies per-package `/etc/portage/package.env`!
    let make_unsigned_gpkg = |cpv: &str, path: &Path| {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        build_gpkg(
            path,
            cpv,
            "0",
            &[],
            &[PkgItem::File("usr/share/m13/ok.txt", 0o644, b"ok\n")],
        )
    };
    // Global FEATURES has `binpkg-request-signature`, but `package.env` disables it
    // for `app-misc/unsigned-allowed`.
    let env_strict = RealPortageEnv::new(
        "m13-sig-allow",
        "FEATURES=\"${FEATURES} binpkg-request-signature\"\n",
    );
    fs::create_dir_all(env_strict.cfg_root.join("etc/portage/env")).unwrap();
    fs::write(
        env_strict.cfg_root.join("etc/portage/env/no-sig.conf"),
        "FEATURES=\"-binpkg-request-signature binpkg-ignore-signature\"\n",
    )
    .unwrap();
    fs::write(
        env_strict.cfg_root.join("etc/portage/package.env"),
        "app-misc/unsigned-allowed no-sig.conf\n",
    )
    .unwrap();

    let allowed_pkg = make_unsigned_gpkg(
        "app-misc/unsigned-allowed-1.0",
        &env_strict
            .dir
            .join("pkgs/app-misc/unsigned-allowed-1.0.gpkg.tar"),
    );
    let denied_pkg = make_unsigned_gpkg(
        "app-misc/unsigned-denied-1.0",
        &env_strict
            .dir
            .join("pkgs/app-misc/unsigned-denied-1.0.gpkg.tar"),
    );

    let p_strict = env_strict.portage_provider();
    rt().block_on(p_strict.merge_binpkg(&BinpkgMergeTask {
        cpv: "app-misc/unsigned-allowed-1.0".into(),
        slot: "0".into(),
        pkg_path: allowed_pkg,
        build_id: None,
        repo: None,
        binhost: None,
    }))
    .expect("package.env -binpkg-request-signature must allow unsigned gpkg after setcpv()");
    assert!(env_strict.root.join("usr/share/m13/ok.txt").is_file());

    assert!(
        rt().block_on(p_strict.merge_binpkg(&BinpkgMergeTask {
            cpv: "app-misc/unsigned-denied-1.0".into(),
            slot: "0".into(),
            pkg_path: denied_pkg,
            build_id: None,
            repo: None,
            binhost: None,
        }))
        .is_err(),
        "unsigned gpkg without package.env override must still be rejected"
    );
}

#[test]
fn m14_non_echo_elog_system_delegates_and_delegated_merge_checks_infopath_after() {
    let dir = temp_dir("m14-elog-info");
    let root = dir.join("root");
    let build_dir = dir.join("work/app-misc/demo-1.0");
    let image_dir = build_dir.join("image");
    let build_info = build_dir.join("build-info");
    let logging_dir = build_dir.join("temp/logging");
    fs::create_dir_all(image_dir.join("usr/bin")).unwrap();
    fs::create_dir_all(&build_info).unwrap();
    fs::create_dir_all(&logging_dir).unwrap();
    fs::write(image_dir.join("usr/bin/demo"), b"#!/bin/sh\n").unwrap();
    write_build_info(&build_info, "app-misc", "demo-1.0", "compile install", None);
    fs::write(logging_dir.join("compile"), "WARN saved-elog-line\n").unwrap();

    // Fake daemon records `elog-process` RPC and asserts `temp/logging/compile`
    // STILL EXISTS when `elog-process` is invoked (NOT prematurely unlinked!).
    let rpc_log = dir.join("elog-rpc.txt");
    let compile_log = logging_dir.join("compile");
    let fake_py = dir.join("fake-elog-py.sh");
    write_exec_stub(
        &fake_py,
        &format!(
            "#!/bin/sh\n\
             while IFS= read -r line; do\n\
               case \"$line\" in\n\
                 *'\"cmd\":\"quit\"'*) printf '{{\"ok\":true,\"notices\":[]}}\\n'; exit 0 ;;\n\
                 *'\"cmd\":\"elog-process\"'*)\n\
                   if [ -f \"{}\" ]; then\n\
                     printf 'ELOG_PRESENT\\n' >> \"{}\"\n\
                   else\n\
                     printf 'ELOG_MISSING\\n' >> \"{}\"\n\
                   fi\n\
                   printf '{{\"ok\":true,\"notices\":[]}}\\n'\n\
                   ;;\n\
                 *) printf '{{\"ok\":true,\"notices\":[],\"elogs\":[{{\"cpv\":\"app-misc/demo-1.0\",\"messages\":[\"  * [WARN] saved-elog-line\"]}}]}}\\n' ;;\n\
               esac\n\
             done\n",
            compile_log.display(),
            rpc_log.display(),
            rpc_log.display()
        ),
    );

    let mut cfg = make_merge_config(&root, &root, &dir.join("tmp"));
    cfg.features.noclean = false;
    let daemon = PortageMergeProvider::new(PortageMergeConfig {
        python_bin: fake_py,
        config_root: root.clone(),
        root: root.clone(),
        eprefix: String::new(),
        binrepo_verify_signature: BTreeMap::new(),
        portage_tmpdir: None,
    });
    let prov = NativeMergeProvider::new(cfg, daemon, None, BTreeMap::new(), false)
        .with_elog_system(Some("save_summary:log,warn,error echo".into()));
    rt().block_on(async {
        prov.merge_ebuild(&StagedBuild {
            cpv: "app-misc/demo-1.0".into(),
            slot: "0".into(),
            ebuild_path: dir.join("demo-1.0.ebuild"),
            image_dir: Some(image_dir),
            build_dir: Some(build_dir.clone()),
            log_path: None,
            elapsed_ms: 1,
        })
        .await
        .unwrap();
        let fin = prov.finalize_wave(&[], &[]).await.unwrap();
        assert_eq!(fin.elogs.len(), 1);
    });
    assert_eq!(
        fs::read_to_string(&rpc_log).unwrap().trim(),
        "ELOG_PRESENT",
        "temp/logging/* must be preserved until daemon elog-process runs"
    );
    assert!(
        !build_dir.exists(),
        "build_dir must still be cleaned after delegated elog-process"
    );

    // Part B: Delegated merge (unmerge-backup) creates a custom `INFOPATH`
    // directory *during* the delegated merge (did NOT exist before!).
    // `NativeMergeProvider` must check info dirs *after* delegation and regenerate `dir`!
    let dir_info = temp_dir("m14-post-delegated-info");
    let root_info = dir_info.join("root");
    let custom_info_dir = root_info.join("usr/local/share/info");
    fs::create_dir_all(&root_info).unwrap();
    assert!(!custom_info_dir.exists());

    let info_payload_path = dir_info.join("demo.info");
    fs::write(&info_payload_path, DEMO_INFO_FILE).unwrap();
    let pkg_path = build_gpkg(
        &dir_info.join("demo-1.0.gpkg.tar"),
        "app-misc/demo-1.0",
        "0",
        &[],
        &[PkgItem::File(
            "usr/local/share/info/demo.info",
            0o644,
            DEMO_INFO_FILE,
        )],
    );
    let fake_info_py = dir_info.join("fake-info-py.sh");
    write_exec_stub(
        &fake_info_py,
        &format!(
            "#!/bin/sh\n\
             while IFS= read -r line; do\n\
               case \"$line\" in\n\
                 *'\"cmd\":\"quit\"'*) printf '{{\"ok\":true,\"notices\":[]}}\\n'; exit 0 ;;\n\
                 *'\"cmd\":\"merge-binpkg\"'*)\n\
                   mkdir -p \"{}\"\n\
                   cp \"{}\" \"{}/demo.info\"\n\
                   printf '{{\"ok\":true,\"notices\":[]}}\\n'\n\
                   ;;\n\
                 *) printf '{{\"ok\":true,\"notices\":[]}}\\n' ;;\n\
               esac\n\
             done\n",
            custom_info_dir.display(),
            info_payload_path.display(),
            custom_info_dir.display(),
        ),
    );
    let mut pcfg = PortageConfig {
        config_root: root_info.clone(),
        root: root_info.clone(),
        ..PortageConfig::default()
    };
    pcfg.features.insert("unmerge-backup".into());
    pcfg.vars
        .insert("INFOPATH".into(), "/usr/local/share/info".into());
    let mut mcfg = make_merge_config(&root_info, &root_info, &dir_info.join("tmp"));
    mcfg.features.unmerge_backup = true;
    mcfg.features.infopath = vec!["/usr/local/share/info".into()];
    let daemon_info = PortageMergeProvider::new(PortageMergeConfig {
        python_bin: fake_info_py,
        config_root: root_info.clone(),
        root: root_info.clone(),
        eprefix: String::new(),
        binrepo_verify_signature: BTreeMap::new(),
        portage_tmpdir: None,
    });
    let prov_info = NativeMergeProvider::new(mcfg, daemon_info, None, BTreeMap::new(), false);
    rt().block_on(async {
        prov_info
            .merge_binpkg(&BinpkgMergeTask {
                cpv: "app-misc/demo-1.0".into(),
                slot: "0".into(),
                pkg_path,
                build_id: None,
                repo: None,
                binhost: None,
            })
            .await
            .unwrap();
        prov_info.finalize_wave(&[], &[]).await.unwrap();
    });
    // Only assert `dir` creation if `install-info` binary exists on this host.
    if Command::new("install-info")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        assert!(
            custom_info_dir.join("dir").is_file(),
            "post-delegation INFOPATH check must regenerate {}/dir",
            custom_info_dir.display()
        );
    }

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&dir_info);
}

#[test]
fn lc_all_c_utf8_succeeds_across_eapi8_lifecycle_hooks_binpkg_and_unmerge() {
    if !has_python_portage() {
        return;
    }
    let env = RealPortageEnv::new("lc-all-c-utf8", "");
    let py_wrapper =
        env.write_clean_python_wrapper(&env.dir.join("python3-lc-all.sh"), "export LC_ALL=C.UTF-8");

    let daemon = PortageMergeProvider::new(PortageMergeConfig {
        python_bin: py_wrapper.clone(),
        config_root: env.cfg_root.clone(),
        root: env.root.clone(),
        eprefix: String::new(),
        binrepo_verify_signature: BTreeMap::new(),
        portage_tmpdir: None,
    });
    let mut mcfg = make_merge_config(&env.root, &env.cfg_root, &env.tmpdir);
    mcfg.features.preserve_libs = false;
    let native = NativeMergeProvider::new(mcfg, daemon.clone(), None, BTreeMap::new(), false);

    // 1. Real Portage binpkg merge + unmerge with ALL EAPI 8 lifecycle hooks
    //    (`pretend`, `setup`, `preinst`, `postinst`, `prerm`, `postrm`) under
    //    `LC_ALL=C.UTF-8`! Previously raised:
    //    `AssertionError: LC_ALL=C.UTF-8 for posixish locale. It seems that split_LC_ALL was not called for phase ...?`
    let hook_log = env.dir.join("hooks.log");
    let ebuild_funcs = format!(
        "pkg_pretend() {{ echo \"pretend:${{LC_ALL:-UNSET}}\" >> \"{}\"; }}\n\
         pkg_setup() {{ echo \"setup:${{LC_ALL:-UNSET}}\" >> \"{}\"; }}\n\
         pkg_preinst() {{ echo \"preinst:${{LC_ALL:-UNSET}}\" >> \"{}\"; }}\n\
         pkg_postinst() {{ echo \"postinst:${{LC_ALL:-UNSET}}\" >> \"{}\"; }}\n\
         pkg_prerm() {{ echo \"prerm:${{LC_ALL:-UNSET}}\" >> \"{}\"; }}\n\
         pkg_postrm() {{ echo \"postrm:${{LC_ALL:-UNSET}}\" >> \"{}\"; }}\n",
        hook_log.display(),
        hook_log.display(),
        hook_log.display(),
        hook_log.display(),
        hook_log.display(),
        hook_log.display(),
    );
    let pkg_path = env.dir.join("pkgs/app-misc/locdemo-1.0.gpkg.tar");
    let build_py = r#"
import bz2, os, sys, tempfile, portage
pkg_path, cpv, funcs = sys.argv[1:4]
cat, pf = portage.catsplit(cpv)
os.makedirs(os.path.dirname(pkg_path), exist_ok=True)
with tempfile.TemporaryDirectory() as td:
    img = os.path.join(td, "img")
    os.makedirs(os.path.join(img, "usr/share/locdemo"), exist_ok=True)
    with open(os.path.join(img, "usr/share/locdemo/hi"), "w", encoding="utf-8") as f:
        f.write("hello\n")
    meta = {
        "CATEGORY": f"{cat}\n".encode(),
        "PF": f"{pf}\n".encode(),
        "SLOT": b"0\n",
        "EAPI": b"8\n",
        "USE": b"amd64\n",
        "DEFINED_PHASES": b"pretend setup preinst postinst prerm postrm\n",
        f"{pf}.ebuild": f"EAPI=8\nDESCRIPTION=locale-test\nSLOT=0\n{funcs}\n".encode(),
        "environment.bz2": bz2.compress(
            f'CATEGORY="{cat}"\nPF="{pf}"\nSLOT="0"\nEAPI="8"\n{funcs}\n'.encode()
        ),
    }
    settings = portage.config(clone=portage.settings)
    settings["BINPKG_COMPRESS"] = "gzip"
    portage.gpkg.gpkg(settings, cpv, pkg_path).compress(img, meta)
"#;
    let out = clean_python_cmd()
        .args(["-c", build_py])
        .arg(&pkg_path)
        .arg("app-misc/locdemo-1.0")
        .arg(&ebuild_funcs)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "failed to build locdemo gpkg: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 1a. NativeMergeProvider (invokes `_cmd_run_phase` for pretend/setup/preinst/postinst/prerm/postrm)
    rt().block_on(async {
        native
            .merge_binpkg(&BinpkgMergeTask {
                cpv: "app-misc/locdemo-1.0".into(),
                slot: "0".into(),
                pkg_path: pkg_path.clone(),
                build_id: None,
                repo: None,
                binhost: None,
            })
            .await
            .expect("native merge_binpkg with all EAPI 8 hooks under LC_ALL=C.UTF-8");
        native
            .unmerge("app-misc/locdemo-1.0", "lc_all test")
            .await
            .expect("native unmerge (prerm + postrm) under LC_ALL=C.UTF-8");
        native.finalize_wave(&[], &[]).await.unwrap();
    });
    let native_hooks = fs::read_to_string(&hook_log).unwrap();
    for phase in ["pretend", "setup", "preinst", "postinst", "prerm", "postrm"] {
        let want = format!("{phase}:UNSET");
        assert!(
            native_hooks.lines().any(|l| l == want),
            "expected native lifecycle phase '{want}' under LC_ALL=C.UTF-8, got:\n{native_hooks}"
        );
    }

    // 1b. PortageMergeProvider directly (`_cmd_merge_binpkg` + `_cmd_unmerge`) under LC_ALL=C.UTF-8!
    fs::write(&hook_log, "").unwrap();
    rt().block_on(async {
        daemon
            .merge_binpkg(&BinpkgMergeTask {
                cpv: "app-misc/locdemo-1.0".into(),
                slot: "0".into(),
                pkg_path,
                build_id: None,
                repo: None,
                binhost: None,
            })
            .await
            .expect("portage merge_binpkg under LC_ALL=C.UTF-8");
        daemon
            .unmerge("app-misc/locdemo-1.0", "lc_all test")
            .await
            .expect("portage unmerge under LC_ALL=C.UTF-8");
        daemon.finalize_wave(&[], &[]).await.unwrap();
    });
    let portage_hooks = fs::read_to_string(&hook_log).unwrap();
    for phase in ["pretend", "setup", "preinst", "postinst", "prerm", "postrm"] {
        let want = format!("{phase}:UNSET");
        assert!(
            portage_hooks.lines().any(|l| l == want),
            "expected portage lifecycle phase '{want}' under LC_ALL=C.UTF-8, got:\n{portage_hooks}"
        );
    }

    // 1c. PortageMergeProvider::merge_ebuild (`_cmd_merge_ebuild`) under LC_ALL=C.UTF-8!
    fs::write(&hook_log, "").unwrap();
    let repo_dir = env.dir.join("locrepo");
    init_portage_repo(&repo_dir, "locrepo", "");
    let eb_dir = repo_dir.join("app-misc/locsrc");
    fs::create_dir_all(&eb_dir).unwrap();
    let eb_path = eb_dir.join("locsrc-1.0.ebuild");
    let eb_body = format!("EAPI=8\nDESCRIPTION=locale-src\nSLOT=0\n{ebuild_funcs}\n");
    fs::write(&eb_path, &eb_body).unwrap();
    let bdir = env.tmpdir.join("portage/app-misc/locsrc-1.0");
    let idir = bdir.join("image");
    let binfo = bdir.join("build-info");
    fs::create_dir_all(idir.join("usr/share/locsrc")).unwrap();
    fs::create_dir_all(bdir.join("temp")).unwrap();
    fs::create_dir_all(bdir.join(".ipc")).unwrap();
    fs::write(idir.join("usr/share/locsrc/hi"), "src\n").unwrap();
    write_build_info(
        &binfo,
        "app-misc",
        "locsrc-1.0",
        "preinst postinst prerm postrm",
        Some(&eb_body),
    );
    fs::write(binfo.join("repository"), "locrepo\n").unwrap();
    rt().block_on(async {
        daemon
            .merge_ebuild(&StagedBuild {
                cpv: "app-misc/locsrc-1.0".into(),
                slot: "0".into(),
                ebuild_path: eb_path,
                image_dir: Some(idir),
                build_dir: Some(bdir),
                log_path: None,
                elapsed_ms: 1,
            })
            .await
            .expect("portage merge_ebuild under LC_ALL=C.UTF-8");
        daemon
            .unmerge("app-misc/locsrc-1.0", "lc_all src test")
            .await
            .expect("portage unmerge src under LC_ALL=C.UTF-8");
        daemon.finalize_wave(&[], &[]).await.unwrap();
    });
    let src_hooks = fs::read_to_string(&hook_log).unwrap();
    for phase in ["preinst", "postinst", "prerm", "postrm"] {
        let want = format!("{phase}:UNSET");
        assert!(
            src_hooks.lines().any(|l| l == want),
            "expected source merge/unmerge phase '{want}' under LC_ALL=C.UTF-8, got:\n{src_hooks}"
        );
    }
}
