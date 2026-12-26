//! Lifecycle hook & elog integration tests for `mortis-exec`:
//! - `BuildTask.replacing_versions` populated from VDB (same CPN + base slot)
//!   and passed via `REPLACING_VERSIONS` env var to `ebuild` (`pretend` + `build`)
//! - `Scheduler` calling `finalize_wave` for standalone unmerge waves
//! - Real Portage 3.0.83: `prerm -> postrm` `${T}` handoff, non-fatal `postrm`,
//!   `SANDBOX_LOG` under `${T}`, `elog`/`ewarn` drained into `finalize_wave`
//!   notices (zero ANSI, no swallowed output), and standalone unmerge `elog`!

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mortis_exec::admission::{AdmissionConfig, HostProbe};
use mortis_exec::native_merge::NativeMergeProvider;
use mortis_exec::portage_merge::{PortageMergeConfig, PortageMergeProvider};
use mortis_exec::portage_runner::{PortageBuildRunner, PortageRunnerConfig};
use mortis_exec::scheduler::Scheduler;
use mortis_exec::seam::{
    BinpkgMergeTask, BoxFuture, BuildEnv, BuildRunner, BuildTask, ExecError, ExecEvent,
    ExecEventSink, FinalizeOutcome, MergeOutcome, MergeProvider, MergedSummary, StagedBuild,
    WorldDeselect,
};
use mortis_kernel::Capabilities;
use mortis_merge::{MergeConfig, MergeFeatures};
use mortis_plan::{ActionKind, ElogEntry, ExecOptions, ExecReport};
use mortis_pms::{Cpn, Cpv, Slot};
use mortis_store::vdb::{VdbIndex, VdbPkg};

use common::{CpvHook, StaticProbe, action, ample_metrics, empty_solver_data, plan, rt, temp_dir};

fn has_python_portage() -> bool {
    Command::new("python3")
        .args(["-c", "import portage"])
        .status()
        .is_ok_and(|s| s.success())
}

fn dummy_vdb_pkg(cpv: &str, slot: &str) -> VdbPkg {
    let parsed: Cpv = cpv.parse().unwrap();
    let cpn: Cpn = parsed.cpn();
    let slot: Slot = slot.parse().unwrap();
    VdbPkg {
        cpv: parsed,
        cpn,
        slot,
        eapi: "8".into(),
        repo: "gentoo".into(),
        depend: String::new(),
        rdepend: String::new(),
        bdepend: String::new(),
        idepend: String::new(),
        pdepend: String::new(),
        license: String::new(),
        keywords: Vec::new(),
        use_enabled: BTreeSet::new(),
        iuse: Vec::new(),
        iuse_effective: None,
        counter: 1,
        build_time: 0,
        build_id: None,
        binpkg_md5: None,
        size: 0,
        defined_phases: Vec::new(),
        restrict: String::new(),
        properties: String::new(),
        description: String::new(),
        homepage: String::new(),
    }
}

#[derive(Default)]
struct RecordingRunner {
    pretend_tasks: Mutex<Vec<BuildTask>>,
    build_tasks: Mutex<Vec<BuildTask>>,
}

impl BuildRunner for RecordingRunner {
    fn pretend<'a>(&'a self, task: &'a BuildTask) -> BoxFuture<'a, Result<(), ExecError>> {
        Box::pin(async move {
            self.pretend_tasks.lock().unwrap().push(task.clone());
            Ok(())
        })
    }

    fn build<'a>(
        &'a self,
        task: &'a BuildTask,
        _opts: &'a BuildEnv,
        _sink: Option<Arc<dyn ExecEventSink>>,
    ) -> BoxFuture<'a, Result<StagedBuild, ExecError>> {
        Box::pin(async move {
            self.build_tasks.lock().unwrap().push(task.clone());
            Ok(StagedBuild {
                cpv: task.cpv.clone(),
                slot: task.slot.clone(),
                ebuild_path: task.ebuild_path.clone(),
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

#[derive(Default)]
struct StubMerger {
    finalize_calls: AtomicUsize,
    finalize_outcome: FinalizeOutcome,
    deselect_seen: Mutex<Vec<Vec<String>>>,
    fail_unmerge: Option<String>,
    unmerge_notices: Vec<String>,
    unmerge_delay: Option<Duration>,
    on_unmerge_start: Option<CpvHook>,
}

impl MergeProvider for StubMerger {
    fn merge_ebuild<'a>(
        &'a self,
        _staged: &'a StagedBuild,
    ) -> BoxFuture<'a, Result<MergeOutcome, ExecError>> {
        Box::pin(async { Ok(MergeOutcome::default()) })
    }

    fn merge_binpkg<'a>(
        &'a self,
        _task: &'a BinpkgMergeTask,
    ) -> BoxFuture<'a, Result<MergeOutcome, ExecError>> {
        Box::pin(async { Ok(MergeOutcome::default()) })
    }

    fn unmerge<'a>(
        &'a self,
        cpv: &'a str,
        _reason: &'a str,
    ) -> BoxFuture<'a, Result<MergeOutcome, ExecError>> {
        Box::pin(async move {
            if let Some(cb) = &self.on_unmerge_start {
                cb(cpv);
            }
            if let Some(delay) = self.unmerge_delay {
                tokio::time::sleep(delay).await;
            }
            if self.fail_unmerge.as_deref() == Some(cpv) {
                return Err(ExecError::Merge {
                    cpv: cpv.to_owned(),
                    message: "simulated unmerge failure".into(),
                });
            }
            Ok(MergeOutcome {
                elapsed_ms: 1,
                protected_files: Vec::new(),
                preserved_libs: Vec::new(),
                notices: self.unmerge_notices.clone(),
            })
        })
    }

    fn finalize_wave<'a>(
        &'a self,
        _merged: &'a [MergedSummary],
        deselect: &'a [String],
    ) -> BoxFuture<'a, Result<FinalizeOutcome, ExecError>> {
        Box::pin(async move {
            self.finalize_calls.fetch_add(1, Ordering::SeqCst);
            self.deselect_seen.lock().unwrap().push(deselect.to_vec());
            let mut out = self.finalize_outcome.clone();
            if out.deselected_world.is_empty() {
                out.deselected_world = deselect.to_vec();
            }
            Ok(out)
        })
    }
}

struct SpyMerger {
    inner: Arc<dyn MergeProvider>,
    finalize_outcomes: Mutex<Vec<FinalizeOutcome>>,
}

impl MergeProvider for SpyMerger {
    fn merge_ebuild<'a>(
        &'a self,
        staged: &'a StagedBuild,
    ) -> BoxFuture<'a, Result<MergeOutcome, ExecError>> {
        self.inner.merge_ebuild(staged)
    }

    fn merge_binpkg<'a>(
        &'a self,
        task: &'a BinpkgMergeTask,
    ) -> BoxFuture<'a, Result<MergeOutcome, ExecError>> {
        self.inner.merge_binpkg(task)
    }

    fn unmerge<'a>(
        &'a self,
        cpv: &'a str,
        reason: &'a str,
    ) -> BoxFuture<'a, Result<MergeOutcome, ExecError>> {
        self.inner.unmerge(cpv, reason)
    }

    fn finalize_wave<'a>(
        &'a self,
        merged: &'a [MergedSummary],
        deselect: &'a [String],
    ) -> BoxFuture<'a, Result<FinalizeOutcome, ExecError>> {
        Box::pin(async move {
            let outcome = self.inner.finalize_wave(merged, deselect).await?;
            self.finalize_outcomes.lock().unwrap().push(outcome.clone());
            Ok(outcome)
        })
    }
}

#[derive(Default)]
struct NoticeCollector(Mutex<Vec<String>>);

impl ExecEventSink for NoticeCollector {
    fn event(&self, event: &ExecEvent<'_>) {
        if let ExecEvent::Notice { message } = event {
            self.0.lock().unwrap().push((*message).to_owned());
        }
    }
}

fn scheduler_caps(
    runner: Arc<dyn BuildRunner>,
    merger: Arc<dyn MergeProvider>,
    sink: Arc<dyn ExecEventSink>,
) -> Capabilities {
    let mut caps = Capabilities::default();
    caps.provide(runner).unwrap();
    caps.provide(merger).unwrap();
    caps.provide(sink).unwrap();
    caps.provide(StaticProbe::new(ample_metrics()) as Arc<dyn HostProbe>)
        .unwrap();
    caps.provide(AdmissionConfig::default()).unwrap();
    caps
}

#[test]
fn build_task_replacing_versions_populated_from_vdb_and_exported_to_ebuild() {
    let dir = temp_dir("replacing-vers");
    let ebuild = dir.join("up-1.5.ebuild");
    fs::write(&ebuild, "EAPI=8\nSLOT=0/3\n").unwrap();

    let mut data = empty_solver_data();
    data.vdb = VdbIndex::from_packages(vec![
        dummy_vdb_pkg("app-misc/up-1.1", "0/2"),
        dummy_vdb_pkg("app-misc/up-1.0", "0/1"),
        dummy_vdb_pkg("app-misc/up-2.0", "2"),
    ]);

    let mut act = action(ActionKind::Ebuild, "app-misc/up-1.5");
    act.slot = "0/3".into();
    act.ebuild_path = Some(ebuild);
    act.defined_phases = vec!["pretend".into(), "install".into()];
    let p = plan(vec![act]);

    let runner = Arc::new(RecordingRunner::default());
    let merger = Arc::new(StubMerger::default());
    let sink = Arc::new(NoticeCollector::default());
    let caps = scheduler_caps(Arc::clone(&runner) as Arc<dyn BuildRunner>, merger, sink);
    let sched = Scheduler::new(
        ExecOptions {
            jobs: 2,
            fetch_jobs: 2,
            ..ExecOptions::default()
        },
        Arc::new(AtomicBool::new(false)),
    );
    let report = rt().block_on(sched.run(&data, &p, &caps)).unwrap();
    assert!(report.is_success());

    let pretend = runner.pretend_tasks.lock().unwrap().clone();
    let built = runner.build_tasks.lock().unwrap().clone();
    assert_eq!(pretend.len(), 1);
    assert_eq!(built.len(), 1);
    assert_eq!(pretend[0].replacing_versions, vec!["1.0", "1.1"]);
    assert_eq!(built[0].replacing_versions, vec!["1.0", "1.1"]);

    // Verify PortageBuildRunner passes REPLACING_VERSIONS env var to fake `ebuild`.
    let fake_bin = dir.join("fake-ebuild.sh");
    let env_log = dir.join("env.log");
    fs::write(
        &fake_bin,
        format!(
            "#!/bin/sh\nprintf '%s|%s\\n' \"$2\" \"$REPLACING_VERSIONS\" >> \"{}\"\n",
            env_log.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&fake_bin, Permissions::from_mode(0o755)).unwrap();

    let real_runner = PortageBuildRunner::new(PortageRunnerConfig {
        ebuild_bin: fake_bin,
        config_root: dir.join("cfg"),
        root: dir.join("root"),
        portage_tmpdir: dir.join("tmp"),
        log_dir: dir.join("logs"),
        portage_config: None,
    });
    let runtime = rt();
    runtime.block_on(real_runner.pretend(&pretend[0])).unwrap();
    runtime
        .block_on(real_runner.build(&built[0], &BuildEnv::default(), None))
        .unwrap();
    let lines = fs::read_to_string(&env_log).unwrap();
    assert!(lines.contains("pretend|1.0 1.1"), "got: {lines}");
    assert!(lines.contains("clean|1.0 1.1"), "got: {lines}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn scheduler_invokes_finalize_wave_for_standalone_unmerge() {
    let p = plan(vec![action(ActionKind::Uninstall, "app-misc/old-1.0")]);
    let runner = Arc::new(RecordingRunner::default());
    let merger = Arc::new(StubMerger {
        finalize_outcome: FinalizeOutcome {
            elogs: vec![ElogEntry {
                cpv: "app-misc/old-1.0".into(),
                messages: vec!["  * [LOG] unmerged!".into()],
            }],
            notices: vec!["ad-hoc finalize note".into()],
            ..FinalizeOutcome::default()
        },
        ..StubMerger::default()
    });
    let sink = Arc::new(NoticeCollector::default());
    let caps = scheduler_caps(
        runner,
        Arc::clone(&merger) as Arc<dyn MergeProvider>,
        Arc::clone(&sink) as Arc<dyn ExecEventSink>,
    );
    let sched = Scheduler::new(ExecOptions::default(), Arc::new(AtomicBool::new(false)));
    let rep = rt()
        .block_on(sched.run(&empty_solver_data(), &p, &caps))
        .unwrap();
    assert!(rep.is_success());
    assert_eq!(merger.finalize_calls.load(Ordering::SeqCst), 1);
    assert_eq!(rep.elogs.len(), 1);
    assert_eq!(rep.elogs[0].cpv, "app-misc/old-1.0");
    assert_eq!(rep.elogs[0].messages, vec!["  * [LOG] unmerged!"]);
    // Only ad-hoc notices flow through ExecEvent::Notice (no duplicate elog notice).
    assert_eq!(*sink.0.lock().unwrap(), vec!["ad-hoc finalize note"]);
}

#[test]
fn world_deselect_runs_on_success_skips_on_failure_and_surfaces_unmerge_notices() {
    let p = plan(vec![
        action(ActionKind::Uninstall, "app-misc/a-1.0"),
        action(ActionKind::Uninstall, "app-misc/b-1.0"),
    ]);

    // 1. All uninstalls succeed -> deselect atoms forwarded + unmerge notices on item report.
    let ok_merger = Arc::new(StubMerger {
        unmerge_notices: vec!["pkg_postrm warning: minor cleanup".into()],
        ..StubMerger::default()
    });
    let mut caps_ok = scheduler_caps(
        Arc::new(RecordingRunner::default()),
        Arc::clone(&ok_merger) as Arc<dyn MergeProvider>,
        Arc::new(NoticeCollector::default()),
    );
    caps_ok
        .provide(WorldDeselect(vec![
            "app-misc/a".into(),
            "app-misc/b".into(),
        ]))
        .unwrap();
    let sched_ok = Scheduler::new(ExecOptions::default(), Arc::new(AtomicBool::new(false)));
    let rep_ok = rt()
        .block_on(sched_ok.run(&empty_solver_data(), &p, &caps_ok))
        .unwrap();
    assert!(rep_ok.is_success());
    assert_eq!(
        rep_ok.items[0].message.as_deref(),
        Some("pkg_postrm warning: minor cleanup")
    );
    assert_eq!(
        *ok_merger.deselect_seen.lock().unwrap(),
        vec![vec!["app-misc/a".to_owned(), "app-misc/b".to_owned()]]
    );
    assert_eq!(rep_ok.deselected_world, vec!["app-misc/a", "app-misc/b"]);
    assert!(rep_ok.recorded_world.is_empty());
    let ok_json = serde_json::to_string(&rep_ok).unwrap();
    assert!(ok_json.contains("\"deselected_world\""));
    assert!(!ok_json.contains("recorded_world"));
    assert_eq!(ExecReport::from_json(&ok_json).unwrap(), rep_ok);

    // 2. Partial failure (even under keep_going) -> finalize_wave still flushes elog,
    //    but NEVER passes deselect atoms so `@world` is never mutated on failed prune.
    for keep_going in [false, true] {
        let fail_merger = Arc::new(StubMerger {
            fail_unmerge: Some("app-misc/b-1.0".into()),
            finalize_outcome: FinalizeOutcome {
                deselected_world: vec!["app-misc/must-be-cleared".into()],
                ..FinalizeOutcome::default()
            },
            ..StubMerger::default()
        });
        let mut caps_fail = scheduler_caps(
            Arc::new(RecordingRunner::default()),
            Arc::clone(&fail_merger) as Arc<dyn MergeProvider>,
            Arc::new(NoticeCollector::default()),
        );
        caps_fail
            .provide(WorldDeselect(vec![
                "app-misc/a".into(),
                "app-misc/b".into(),
            ]))
            .unwrap();
        let sched_fail = Scheduler::new(
            ExecOptions {
                keep_going,
                ..ExecOptions::default()
            },
            Arc::new(AtomicBool::new(false)),
        );
        let rep_fail = rt()
            .block_on(sched_fail.run(&empty_solver_data(), &p, &caps_fail))
            .unwrap();
        assert!(!rep_fail.is_success());
        assert_eq!(
            *fail_merger.deselect_seen.lock().unwrap(),
            vec![Vec::<String>::new()],
            "deselect must be empty on failed prune (keep_going={keep_going})"
        );
        assert!(
            rep_fail.deselected_world.is_empty(),
            "ExecReport.deselected_world must be empty on failed prune (keep_going={keep_going})"
        );
        assert!(rep_fail.recorded_world.is_empty());
    }

    // 3. Aborted prune wave (signal arrives while 1st unmerge is in-flight):
    //    in-flight unmerge completes atomically, finalize_wave still runs,
    //    deselect MUST be empty and FinalizeOutcome.deselected_world MUST be [].
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_cb = Arc::clone(&cancel);
    let abort_inner = Arc::new(StubMerger {
        unmerge_delay: Some(Duration::from_millis(60)),
        on_unmerge_start: Some(Arc::new(move |cpv| {
            if cpv == "app-misc/a-1.0" {
                cancel_cb.store(true, Ordering::SeqCst);
            }
        })),
        ..StubMerger::default()
    });
    let abort_spy = Arc::new(SpyMerger {
        inner: Arc::clone(&abort_inner) as Arc<dyn MergeProvider>,
        finalize_outcomes: Mutex::new(Vec::new()),
    });
    let mut caps_abort = scheduler_caps(
        Arc::new(RecordingRunner::default()),
        Arc::clone(&abort_spy) as Arc<dyn MergeProvider>,
        Arc::new(NoticeCollector::default()),
    );
    caps_abort
        .provide(WorldDeselect(vec![
            "app-misc/a".into(),
            "app-misc/b".into(),
        ]))
        .unwrap();
    let sched_abort = Scheduler::new(ExecOptions::default(), cancel);
    let rep_abort = rt()
        .block_on(sched_abort.run(&empty_solver_data(), &p, &caps_abort))
        .unwrap();
    assert!(rep_abort.aborted);
    assert_eq!(rep_abort.summary.unmerged, 1);
    assert_eq!(
        *abort_inner.deselect_seen.lock().unwrap(),
        vec![Vec::<String>::new()],
        "aborted prune wave must pass empty deselect slice to finalize_wave"
    );
    let abort_outcomes = abort_spy.finalize_outcomes.lock().unwrap();
    assert_eq!(abort_outcomes.len(), 1);
    assert!(abort_outcomes[0].deselected_world.is_empty());
    assert!(rep_abort.deselected_world.is_empty());
    assert!(rep_abort.recorded_world.is_empty());
    let abort_json = serde_json::to_string(&rep_abort).unwrap();
    assert!(!abort_json.contains("deselected_world"));
    assert!(!abort_json.contains("recorded_world"));
    assert_eq!(ExecReport::from_json(&abort_json).unwrap(), rep_abort);

    // 4. Non-uninstall wave must never forward WorldDeselect even if provided.
    let merge_plan = plan(vec![action(ActionKind::Ebuild, "app-misc/only-merge-1.0")]);
    let merge_only = Arc::new(StubMerger::default());
    let mut caps_merge = scheduler_caps(
        Arc::new(RecordingRunner::default()),
        Arc::clone(&merge_only) as Arc<dyn MergeProvider>,
        Arc::new(NoticeCollector::default()),
    );
    caps_merge
        .provide(WorldDeselect(vec!["app-misc/stale".into()]))
        .unwrap();
    let rep_merge = rt()
        .block_on(sched_ok.run(&empty_solver_data(), &merge_plan, &caps_merge))
        .unwrap();
    assert!(rep_merge.is_success());
    assert_eq!(
        *merge_only.deselect_seen.lock().unwrap(),
        vec![Vec::<String>::new()],
        "merge-only wave with 0 uninstalls must pass empty deselect slice"
    );
    assert!(rep_merge.deselected_world.is_empty());
    assert!(rep_merge.recorded_world.is_empty());
}

#[test]
fn real_portage_prerm_postrm_t_handoff_elog_and_standalone_unmerge() {
    if !has_python_portage() {
        eprintln!("skipping real Portage lifecycle hook test (python3 portage not installed)");
        return;
    }

    let dir = temp_dir("real-portage");
    let cfg_root = dir.join("cfg");
    let root = dir.join("root");
    let tmpdir = dir.join("tmp");
    let main_repo = dir.join("main-repo");
    fs::create_dir_all(cfg_root.join("etc/portage/make.profile")).unwrap();
    fs::create_dir_all(root.join("var/db/pkg")).unwrap();
    fs::create_dir_all(&tmpdir).unwrap();
    fs::create_dir_all(main_repo.join("profiles")).unwrap();
    fs::create_dir_all(main_repo.join("metadata")).unwrap();
    fs::write(
        cfg_root.join("etc/portage/make.profile/make.defaults"),
        "ARCH=\"amd64\"\nACCEPT_KEYWORDS=\"amd64\"\n",
    )
    .unwrap();
    fs::write(cfg_root.join("etc/portage/make.profile/eapi"), "8\n").unwrap();
    fs::write(
        cfg_root.join("etc/portage/make.conf"),
        format!(
            "PORTAGE_TMPDIR=\"{}\"\n\
             DISTDIR=\"{}\"\n\
             PKGDIR=\"{}\"\n\
             PORTAGE_ELOG_SYSTEM=\"echo\"\n\
             PORTAGE_ELOG_CLASSES=\"log warn error qa\"\n\
             FEATURES=\"-sandbox -usersandbox -userpriv -fakeroot -ipc-sandbox -network-sandbox -pid-sandbox -mount-sandbox\"\n",
            tmpdir.display(),
            dir.join("dist").display(),
            dir.join("pkgs").display()
        ),
    )
    .unwrap();
    fs::write(
        cfg_root.join("etc/portage/repos.conf"),
        format!(
            "[DEFAULT]\nmain-repo = gentoo\n\n[gentoo]\nlocation = {}\n",
            main_repo.display()
        ),
    )
    .unwrap();
    fs::write(main_repo.join("profiles/repo_name"), "gentoo\n").unwrap();
    fs::write(main_repo.join("profiles/categories"), "app-misc\n").unwrap();
    fs::write(
        main_repo.join("metadata/layout.conf"),
        "masters =\nthin-manifests = true\n",
    )
    .unwrap();

    let stage_ebuild = |pf: &str, ebuild_body: &str, phases: &str| {
        let pkg_dir = main_repo.join("app-misc/lifehook");
        fs::create_dir_all(&pkg_dir).unwrap();
        let repo_ebuild = pkg_dir.join(format!("{pf}.ebuild"));
        fs::write(&repo_ebuild, ebuild_body).unwrap();

        let bdir = tmpdir.join(format!("work-{pf}"));
        let img = bdir.join("image");
        let bi = bdir.join("build-info");
        fs::create_dir_all(img.join("usr/bin")).unwrap();
        fs::create_dir_all(&bi).unwrap();
        fs::write(img.join("usr/bin/lifehook"), format!("{pf}\n")).unwrap();
        for (k, v) in [
            ("CATEGORY", "app-misc"),
            ("PF", pf),
            ("SLOT", "0"),
            ("EAPI", "8"),
            ("DEFINED_PHASES", phases),
        ] {
            fs::write(bi.join(k), format!("{v}\n")).unwrap();
        }
        fs::write(bi.join(format!("{pf}.ebuild")), ebuild_body).unwrap();
        StagedBuild {
            cpv: format!("app-misc/{pf}"),
            slot: "0".into(),
            ebuild_path: repo_ebuild,
            image_dir: Some(img),
            build_dir: Some(bdir),
            log_path: None,
            elapsed_ms: 1,
        }
    };

    let merge_cfg = MergeConfig {
        root: root.clone(),
        eroot: root.clone(),
        config_root: cfg_root.clone(),
        vdb_dir: root.join("var/db/pkg"),
        tmpdir: tmpdir.clone(),
        config_protect: vec!["/etc".into()],
        config_protect_mask: Vec::new(),
        collision_ignore: Vec::new(),
        xattr_exclude: Vec::new(),
        install_mask: Vec::new(),
        has_user_bashrc: false,
        features: MergeFeatures::default(),
    };
    let daemon = PortageMergeProvider::new(PortageMergeConfig {
        python_bin: PathBuf::from("python3"),
        config_root: cfg_root,
        root: root.clone(),
        binrepo_verify_signature: BTreeMap::new(),
    });
    let provider = Arc::new(NativeMergeProvider::new(
        merge_cfg,
        daemon,
        None,
        BTreeMap::new(),
        false,
    ));
    let runtime = rt();

    // 1. Fresh install v1.0: verify SANDBOX_LOG under ${T} + elog/ewarn drained in finalize_wave.
    let ebuild_v1 = r#"EAPI=8
DESCRIPTION="lifecycle hook parity test"
SLOT="0"
KEYWORDS="amd64 arm64"
pkg_preinst() {
    case "${SANDBOX_LOG}" in
        "${T}"/*) printf 'sandbox-ok\n' > "${ROOT}/sandbox.check" ;;
        *) die "SANDBOX_LOG not under T: ${SANDBOX_LOG}" ;;
    esac
}
pkg_postinst() {
    elog "postinst-hello-1.0"
    ewarn "postinst-warn-1.0"
}
pkg_prerm() {
    printf 'from-prerm-1.0' > "${T}/handoff.txt" || die
    elog "prerm-1.0-ok"
}
pkg_postrm() {
    cat "${T}/handoff.txt" > "${ROOT}/handoff.verified" || die "missing T handoff"
    ewarn "postrm-nonfatal-warn"
    die "intentional nonfatal postrm error"
}
"#;
    let s1 = stage_ebuild("lifehook-1.0", ebuild_v1, "preinst postinst prerm postrm");
    let out1 = runtime.block_on(provider.merge_ebuild(&s1)).unwrap();
    assert!(
        out1.notices.is_empty(),
        "unexpected notices: {:?}",
        out1.notices
    );
    assert_eq!(
        fs::read_to_string(root.join("sandbox.check"))
            .unwrap()
            .trim(),
        "sandbox-ok"
    );

    let wave1 = runtime.block_on(provider.finalize_wave(&[], &[])).unwrap();
    assert!(
        wave1.notices.is_empty(),
        "unexpected ad-hoc notices: {:?}",
        wave1.notices
    );
    assert_eq!(
        wave1.elogs.len(),
        1,
        "expected 1 elog block: {:?}",
        wave1.elogs
    );
    assert_eq!(wave1.elogs[0].cpv, "app-misc/lifehook-1.0");
    let joined1 = wave1.elogs[0].messages.join("\n");
    assert!(
        joined1.contains("[LOG] postinst-hello-1.0")
            && joined1.contains("[WARN] postinst-warn-1.0"),
        "expected drained elog/ewarn entries, got: {joined1:?}"
    );
    assert!(
        !joined1.contains("\x1b["),
        "elogs must not contain ANSI escapes"
    );
    // Second finalize_wave must NOT re-emit already drained messages.
    let wave1_again = runtime.block_on(provider.finalize_wave(&[], &[])).unwrap();
    assert!(
        wave1_again.elogs.is_empty(),
        "elog queue must be drained after finalize_wave: {:?}",
        wave1_again.elogs
    );

    // 2. Upgrade 1.0 -> 2.0: old prerm->postrm shares ${T}, failing postrm is non-fatal!
    let ebuild_v2 = r#"EAPI=8
DESCRIPTION="lifecycle hook parity test v2"
SLOT="0"
KEYWORDS="amd64 arm64"
pkg_prerm() {
    printf 'unmerge-2.0-ok' > "${T}/u.txt" || die
}
pkg_postrm() {
    cat "${T}/u.txt" > "${ROOT}/unmerge-handoff.verified" || die
    elog "standalone-unmerge-elog"
    die "nonfatal standalone postrm"
}
"#;
    let s2 = stage_ebuild("lifehook-2.0", ebuild_v2, "prerm postrm");
    let out2 = runtime.block_on(provider.merge_ebuild(&s2)).unwrap();
    assert_eq!(
        fs::read_to_string(root.join("handoff.verified")).unwrap(),
        "from-prerm-1.0"
    );
    assert!(
        out2.notices
            .iter()
            .any(|n| n.contains("pkg_postrm") && n.contains("app-misc/lifehook-1.0")),
        "expected non-fatal postrm notice, got: {:?}",
        out2.notices
    );
    assert!(!root.join("var/db/pkg/app-misc/lifehook-1.0").exists());
    assert!(
        root.join("var/db/pkg/app-misc/lifehook-2.0/metadata")
            .is_file()
    );

    let wave2 = runtime.block_on(provider.finalize_wave(&[], &[])).unwrap();
    assert_eq!(
        wave2.elogs.len(),
        1,
        "expected 1 grouped elog entry: {:?}",
        wave2.elogs
    );
    assert_eq!(wave2.elogs[0].cpv, "app-misc/lifehook-1.0");
    let joined2 = wave2.elogs[0].messages.join("\n");
    assert!(
        joined2.contains("prerm-1.0-ok") && joined2.contains("postrm-nonfatal-warn"),
        "expected old prerm/postrm elogs in finalize_wave, got: {joined2:?}"
    );

    // 3. Standalone unmerge via Scheduler: surfaces postrm notice + elog AND deselects @world!
    let world_file = root.join("var/lib/portage/world");
    fs::create_dir_all(world_file.parent().unwrap()).unwrap();
    fs::write(&world_file, "app-misc/keep-me\napp-misc/lifehook\n").unwrap();

    let unmerge_plan = plan(vec![action(ActionKind::Uninstall, "app-misc/lifehook-2.0")]);
    let spy = Arc::new(SpyMerger {
        inner: Arc::clone(&provider) as Arc<dyn MergeProvider>,
        finalize_outcomes: Mutex::new(Vec::new()),
    });
    let sink = Arc::new(NoticeCollector::default());
    let mut caps = scheduler_caps(
        Arc::new(RecordingRunner::default()),
        Arc::clone(&spy) as Arc<dyn MergeProvider>,
        Arc::clone(&sink) as Arc<dyn ExecEventSink>,
    );
    caps.provide(WorldDeselect(vec![
        "app-misc/lifehook".into(),
        "app-misc/not-in-world".into(),
    ]))
    .unwrap();
    let sched = Scheduler::new(ExecOptions::default(), Arc::new(AtomicBool::new(false)));
    let urep = runtime
        .block_on(sched.run(&empty_solver_data(), &unmerge_plan, &caps))
        .unwrap();
    assert!(urep.is_success());
    assert!(
        urep.items[0]
            .message
            .as_deref()
            .is_some_and(|m| m.contains("pkg_postrm") && m.contains("app-misc/lifehook-2.0")),
        "expected standalone unmerge postrm warning in item.message, got: {:?}",
        urep.items[0].message
    );
    assert_eq!(
        fs::read_to_string(root.join("unmerge-handoff.verified")).unwrap(),
        "unmerge-2.0-ok"
    );
    assert!(!root.join("var/db/pkg/app-misc/lifehook-2.0").exists());
    assert!(
        urep.elogs.iter().any(|e| {
            e.cpv == "app-misc/lifehook-2.0"
                && e.messages
                    .iter()
                    .any(|m| m.contains("standalone-unmerge-elog"))
        }),
        "expected standalone unmerge elog in ExecReport.elogs, got: {:?}",
        urep.elogs
    );
    assert_eq!(
        urep.world_notices,
        vec!["deselected app-misc/lifehook from @world"],
        "expected @world deselect notice in ExecReport.world_notices (and none for absent atom)"
    );
    let spy_outcomes = spy.finalize_outcomes.lock().unwrap();
    assert_eq!(spy_outcomes.len(), 1);
    assert_eq!(
        spy_outcomes[0].deselected_world,
        vec!["app-misc/lifehook"],
        "expected exact structured deselected_world from NativeMergeProvider (excluding absent atom)"
    );
    assert!(spy_outcomes[0].recorded_world.is_empty());
    assert_eq!(
        urep.deselected_world,
        vec!["app-misc/lifehook"],
        "expected structured deselected_world wired onto ExecReport"
    );
    assert!(urep.recorded_world.is_empty());
    let urep_json = serde_json::to_string(&urep).unwrap();
    assert_eq!(ExecReport::from_json(&urep_json).unwrap(), urep);
    assert!(
        sink.0.lock().unwrap().is_empty(),
        "structured elogs/world_notices must not be duplicated onto ExecEvent::Notice"
    );
    let world_after = fs::read_to_string(&world_file).unwrap();
    assert_eq!(world_after.trim(), "app-misc/keep-me");

    let _ = fs::remove_dir_all(&dir);
}
