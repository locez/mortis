//! Round 2 `ENV-1` regression tests:
//! 1. Full `slot/subslot` preservation across `Scheduler` admission,
//!    `BuildTask`, `PortageBuildRunner`, `StagedBuild`, `BinpkgMergeTask`, and
//!    `NativeMergeProvider` so `package.env` rules such as `cat/sub:0/3 sub.conf`
//!    match `SLOT=0/3` and do NOT match `SLOT=0/4`.
//! 2. Strict separation of `BinpkgMergeTask.binhost` (used for
//!    `binrepo_verify_signature` policy lookup) from `BinpkgMergeTask.repo`
//!    (ebuild repository name, used for `package.env`, `package.bashrc`, and
//!    VDB `repository` metadata) across `Scheduler`, `NativeMergeProvider`, and
//!    `PortageMergeProvider`.

mod common;

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use mortis_exec::{
    BinpkgMergeTask, BoxFuture, BuildEnv, BuildRunner, BuildTask, ExecError, ExecEventSink,
    HostMetrics, HostProbe, MergeProvider, NativeMergeProvider, PortageBuildRunner,
    PortageMergeConfig, PortageMergeProvider, PortageRunnerConfig, Scheduler, StagedBuild,
};
use mortis_kernel::Capabilities;
use mortis_merge::MergeConfig;
use mortis_plan::{
    ActionKind, Binpkg, ExecOptions, FetchManifest, PlannedAction, SCHEMA_VERSION, Settings,
    SignaturePolicy,
};
use mortis_solver::SolverData;
use mortis_store::cache::RepoIndex;
use mortis_store::config::{BinrepoConfig, PortageConfig, ProfileNode};
use mortis_store::packages::BinpkgIndex;
use mortis_store::vdb::VdbIndex;

use common::gpkg::{PkgItem, build_gpkg, local_binpkg_entry};
use common::{
    MockMerger, MockRoute, StaticProbe, TraceSink, TraceState, action, ample_metrics, digests_of,
    plan, rt, spawn_mock_http, temp_dir,
};

#[derive(Debug)]
struct RecordingProbe {
    metrics: HostMetrics,
    probed_dirs: Mutex<Vec<PathBuf>>,
}

impl RecordingProbe {
    fn new(metrics: HostMetrics) -> Arc<Self> {
        Arc::new(Self {
            metrics,
            probed_dirs: Mutex::new(Vec::new()),
        })
    }
}

impl HostProbe for RecordingProbe {
    fn probe(&self, tmpdir: &Path) -> HostMetrics {
        self.probed_dirs.lock().unwrap().push(tmpdir.to_path_buf());
        self.metrics.clone()
    }
}

struct RecordingBuildRunner {
    tasks: Mutex<HashMap<String, BuildTask>>,
    envs: Mutex<HashMap<String, BuildEnv>>,
}

impl RecordingBuildRunner {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            tasks: Mutex::new(HashMap::new()),
            envs: Mutex::new(HashMap::new()),
        })
    }
}

impl BuildRunner for RecordingBuildRunner {
    fn pretend<'a>(&'a self, _task: &'a BuildTask) -> BoxFuture<'a, Result<(), ExecError>> {
        Box::pin(async { Ok(()) })
    }

    fn build<'a>(
        &'a self,
        task: &'a BuildTask,
        opts: &'a BuildEnv,
        _sink: Option<Arc<dyn ExecEventSink>>,
        _runtime: Arc<mortis_exec::BuildRuntimeHandle>,
        _cancel: tokio::sync::watch::Receiver<bool>,
    ) -> BoxFuture<'a, Result<StagedBuild, ExecError>> {
        Box::pin(async move {
            self.tasks
                .lock()
                .unwrap()
                .insert(task.cpv.clone(), task.clone());
            self.envs
                .lock()
                .unwrap()
                .insert(task.cpv.clone(), opts.clone());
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

fn write_exec_script(path: &Path, body: &str) {
    fs::write(path, body).unwrap();
    fs::set_permissions(path, Permissions::from_mode(0o755)).unwrap();
}

fn write_recording_daemon(script_path: &Path, log_path: &Path) {
    let body = format!(
        "#!/bin/sh\n\
         while IFS= read -r line; do\n\
           printf '%s\\n' \"$line\" >> '{}'\n\
           case \"$line\" in\n\
             *'\"cmd\":\"quit\"'*) printf '{{\"ok\":true,\"notices\":[]}}\\n'; exit 0 ;;\n\
             *) printf '{{\"ok\":true,\"notices\":[],\"protected_files\":[],\"preserved_libs\":[]}}\\n' ;;\n\
           esac\n\
         done\n",
        log_path.display()
    );
    write_exec_script(script_path, &body);
}

fn native_sched_caps(
    cfg: &PortageConfig,
    trace: &Arc<TraceState>,
    manifest: Option<FetchManifest>,
) -> Capabilities {
    let mut caps = Capabilities::default();
    caps.provide(Arc::new(common::MockRunner::new(Arc::clone(trace))) as Arc<dyn BuildRunner>)
        .unwrap();
    caps.provide(Arc::new(NativeMergeProvider::from_config(cfg, None)) as Arc<dyn MergeProvider>)
        .unwrap();
    caps.provide(Arc::new(TraceSink::new(Arc::clone(trace))) as Arc<dyn ExecEventSink>)
        .unwrap();
    caps.provide(StaticProbe::new(ample_metrics()) as Arc<dyn HostProbe>)
        .unwrap();
    if let Some(m) = manifest {
        caps.provide(m).unwrap();
    }
    caps
}

fn subslot_action(kind: ActionKind, cpv: &str, slot: &str, subslot: &str) -> PlannedAction {
    let mut act = action(kind, cpv);
    act.slot = slot.to_owned();
    act.subslot = Some(subslot.to_owned());
    act.repo = Some("gentoo".to_owned());
    act
}

fn remote_binpkg_action(
    cpv: &str,
    slot: &str,
    subslot: &str,
    repo: &str,
    binhost: &str,
) -> PlannedAction {
    let mut act = subslot_action(ActionKind::Binpkg, cpv, slot, subslot);
    act.repo = Some(repo.to_owned());
    act.binhost = Some(binhost.to_owned());
    act.is_remote_binpkg = true;
    act
}

fn mk_binpkg_task(
    cpv: &str,
    slot: &str,
    pkg_path: PathBuf,
    repo: Option<&str>,
    binhost: Option<&str>,
) -> BinpkgMergeTask {
    BinpkgMergeTask {
        cpv: cpv.to_owned(),
        slot: slot.to_owned(),
        pkg_path,
        build_id: None,
        repo: repo.map(str::to_owned),
        binhost: binhost.map(str::to_owned),
    }
}

fn make_subslot_portage_config(root: &Path, tmp_default: &Path, tmp_sub3: &Path) -> PortageConfig {
    let tmp_def_s = tmp_default.to_string_lossy().into_owned();
    let mut cfg = PortageConfig {
        root: root.to_path_buf(),
        config_root: root.to_path_buf(),
        ..PortageConfig::default()
    };
    for (k, v) in [
        ("MAKEOPTS", "-j8"),
        ("PORTAGE_TMPDIR", tmp_def_s.as_str()),
        ("CONFIG_PROTECT", "/etc"),
    ] {
        cfg.make_conf.insert(k.into(), v.into());
        cfg.vars.insert(k.into(), v.into());
    }
    cfg.user_package_env
        .push(("cat/sub:0/3".into(), vec!["sub.conf".into()]));
    cfg.user_package_env
        .push(("cat/sub:0/4".into(), vec!["sub4.conf".into()]));
    cfg.env_files.insert(
        "sub.conf".into(),
        BTreeMap::from([
            ("FEATURES".into(), "test buildpkg".into()),
            ("MAKEOPTS".into(), "-j1".into()),
            (
                "PORTAGE_TMPDIR".into(),
                tmp_sub3.to_string_lossy().into_owned(),
            ),
            ("INSTALL_MASK".into(), "/usr/share/doc".into()),
            ("CONFIG_PROTECT_MASK".into(), "/etc/sub3-unprotected".into()),
        ]),
    );
    // Separate subslot rule on `:0/4` exercising `SANDBOX_WRITE` with active FIFO jobserver (`-j8`).
    cfg.env_files.insert(
        "sub4.conf".into(),
        BTreeMap::from([("SANDBOX_WRITE".into(), "/tmp/sub4-sandbox".into())]),
    );
    cfg
}

fn stage_source_tree(
    base: &Path,
    cpv: &str,
    slot_meta: &str,
    doc_rel: &str,
    cfg_rel: &str,
) -> (PathBuf, PathBuf) {
    let (cat, pf) = cpv.split_once('/').unwrap();
    let bdir = base.join("portage").join(cat).join(pf);
    let image = bdir.join("image");
    let binfo = bdir.join("build-info");
    fs::create_dir_all(image.join(Path::new(doc_rel).parent().unwrap())).unwrap();
    fs::create_dir_all(image.join(Path::new(cfg_rel).parent().unwrap())).unwrap();
    fs::create_dir_all(&binfo).unwrap();
    fs::write(image.join(doc_rel), b"doc-payload\n").unwrap();
    fs::write(image.join(cfg_rel), b"new-config\n").unwrap();
    fs::write(binfo.join("CATEGORY"), format!("{cat}\n")).unwrap();
    fs::write(binfo.join("PF"), format!("{pf}\n")).unwrap();
    fs::write(binfo.join("SLOT"), format!("{slot_meta}\n")).unwrap();
    fs::write(binfo.join("EAPI"), "8\n").unwrap();
    fs::write(binfo.join("repository"), "gentoo\n").unwrap();
    fs::write(binfo.join("DEFINED_PHASES"), "compile install\n").unwrap();
    (bdir, image)
}

#[test]
fn env1_subslot_package_env_matches_source_build_through_scheduler_runner_and_merge() {
    let dir = temp_dir("env1-source-subslot");
    let root = dir.join("root");
    let tmp_default = dir.join("tmp-default");
    let tmp_sub3 = dir.join("tmp-sub3");
    fs::create_dir_all(root.join("etc/sub3-unprotected")).unwrap();
    fs::create_dir_all(&tmp_default).unwrap();
    fs::create_dir_all(&tmp_sub3).unwrap();

    let cfg = make_subslot_portage_config(&root, &tmp_default, &tmp_sub3);
    let data = SolverData {
        config: cfg.clone(),
        repos: RepoIndex::default(),
        vdb: VdbIndex::default(),
        binpkgs: BinpkgIndex::default(),
    };

    let eb_sub3 = dir.join("sub-1.0.ebuild");
    let eb_sub4 = dir.join("sub-2.0.ebuild");
    fs::write(&eb_sub3, "EAPI=8\nSLOT=\"0/3\"\n").unwrap();
    fs::write(&eb_sub4, "EAPI=8\nSLOT=\"0/4\"\n").unwrap();

    let mut act3 = subslot_action(ActionKind::Ebuild, "cat/sub-1.0", "0", "3");
    act3.ebuild_path = Some(eb_sub3.clone());
    act3.defined_phases = vec!["compile".into(), "test".into(), "install".into()];

    let mut act4 = subslot_action(ActionKind::Ebuild, "cat/sub-2.0", "0", "4");
    act4.ebuild_path = Some(eb_sub4.clone());
    act4.defined_phases = vec!["compile".into(), "test".into(), "install".into()];

    // 1. Scheduler admission + BuildTask construction preserve `slot/subslot`.
    let rec_runner = RecordingBuildRunner::new();
    let rec_probe = RecordingProbe::new(ample_metrics());
    let trace = TraceState::new();
    let mut caps = Capabilities::default();
    caps.provide(Arc::clone(&rec_runner) as Arc<dyn BuildRunner>)
        .unwrap();
    caps.provide(Arc::new(MockMerger::new(Arc::clone(&trace))) as Arc<dyn MergeProvider>)
        .unwrap();
    caps.provide(Arc::new(TraceSink::new(Arc::clone(&trace))) as Arc<dyn ExecEventSink>)
        .unwrap();
    caps.provide(Arc::clone(&rec_probe) as Arc<dyn HostProbe>)
        .unwrap();

    let sched = Scheduler::new(
        ExecOptions {
            jobs: 2,
            ..ExecOptions::default()
        },
        Arc::new(AtomicBool::new(false)),
    );
    let report = rt()
        .block_on(sched.run(&data, &plan(vec![act3, act4]), &caps))
        .unwrap();
    assert!(report.is_success(), "{report:?}");

    let tasks = rec_runner.tasks.lock().unwrap();
    let envs = rec_runner.envs.lock().unwrap();
    let t3 = &tasks["cat/sub-1.0"];
    let t4 = &tasks["cat/sub-2.0"];
    assert_eq!(t3.slot, "0/3");
    assert_eq!(t4.slot, "0/4");
    assert!(
        t3.run_tests,
        "cat/sub:0/3 FEATURES=test must enable run_tests for SLOT=0/3"
    );
    assert!(
        !t4.run_tests,
        "cat/sub:0/3 FEATURES=test must NOT enable run_tests for SLOT=0/4"
    );

    let e3 = &envs["cat/sub-1.0"];
    let e4 = &envs["cat/sub-2.0"];
    assert_eq!(
        e3.parallel_jobs, 1,
        "cat/sub:0/3 MAKEOPTS=-j1 must cap parallel_jobs to 1"
    );
    assert!(
        e4.parallel_jobs > 1,
        "SLOT=0/4 must NOT be capped by cat/sub:0/3 MAKEOPTS=-j1 (got {})",
        e4.parallel_jobs
    );
    let has_sb4 = |env: &BuildEnv| {
        env.env_vars
            .iter()
            .any(|(k, v)| k == "SANDBOX_WRITE" && v.contains("/tmp/sub4-sandbox"))
    };
    assert!(
        has_sb4(e4),
        "SLOT=0/4 must get SANDBOX_WRITE: {:?}",
        e4.env_vars
    );
    assert!(
        !has_sb4(e3),
        "SLOT=0/3 must NOT get :0/4 SANDBOX_WRITE: {:?}",
        e3.env_vars
    );
    let probed = rec_probe.probed_dirs.lock().unwrap();
    assert!(probed.iter().any(|p| p == &tmp_sub3), "{probed:?}");
    assert!(probed.iter().any(|p| p == &tmp_default), "{probed:?}");

    // 2. PortageBuildRunner invokes `test` + `package` and resolves `PORTAGE_TMPDIR`
    //    strictly for SLOT=0/3, NOT SLOT=0/4.
    let fake_ebuild = dir.join("fake-ebuild.sh");
    let phase_log = dir.join("ebuild-phases.log");
    write_exec_script(
        &fake_ebuild,
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nexit 0\n",
            phase_log.display()
        ),
    );
    let mut rcfg = PortageRunnerConfig::from_config(&cfg);
    rcfg.ebuild_bin = fake_ebuild;
    rcfg.log_dir = dir.join("logs");
    let runner = PortageBuildRunner::new(rcfg);

    let staged3 = rt()
        .block_on(runner.build(
            t3,
            e3,
            None,
            Arc::new(mortis_exec::BuildRuntimeHandle::default()),
            tokio::sync::watch::channel(false).1,
        ))
        .expect("build SLOT=0/3");
    let staged4 = rt()
        .block_on(runner.build(
            t4,
            e4,
            None,
            Arc::new(mortis_exec::BuildRuntimeHandle::default()),
            tokio::sync::watch::channel(false).1,
        ))
        .expect("build SLOT=0/4");

    assert_eq!(staged3.slot, "0/3");
    assert_eq!(staged4.slot, "0/4");
    assert_eq!(
        staged3.build_dir.as_deref(),
        Some(
            fs::canonicalize(&tmp_sub3)
                .unwrap()
                .join("portage/cat/sub-1.0")
                .as_path()
        )
    );
    assert_eq!(
        staged4.build_dir.as_deref(),
        Some(
            fs::canonicalize(&tmp_default)
                .unwrap()
                .join("portage/cat/sub-2.0")
                .as_path()
        )
    );

    let log_lines: Vec<String> = fs::read_to_string(&phase_log)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(log_lines.len(), 2, "{log_lines:?}");
    assert!(
        log_lines[0].contains(" test ") && log_lines[0].ends_with(" package"),
        "SLOT=0/3 must run test + package phases: {}",
        log_lines[0]
    );
    assert!(
        !log_lines[1].contains(" test ") && !log_lines[1].ends_with(" package"),
        "SLOT=0/4 must NOT run test or package phases: {}",
        log_lines[1]
    );

    // 3. NativeMergeProvider::merge_ebuild applies INSTALL_MASK and
    //    CONFIG_PROTECT_MASK strictly for SLOT=0/3, NOT SLOT=0/4.
    //    (Assert SLOT=0/3 before merging SLOT=0/4 in the same main slot `0`!)
    fs::write(root.join("etc/sub3-unprotected/sub3.conf"), b"old-user\n").unwrap();
    fs::write(root.join("etc/sub3-unprotected/sub4.conf"), b"old-user\n").unwrap();
    let (bdir3, img3) = stage_source_tree(
        &tmp_sub3,
        "cat/sub-1.0",
        "0/3",
        "usr/share/doc/sub3.txt",
        "etc/sub3-unprotected/sub3.conf",
    );
    let (bdir4, img4) = stage_source_tree(
        &tmp_default,
        "cat/sub-2.0",
        "0/4",
        "usr/share/doc/sub4.txt",
        "etc/sub3-unprotected/sub4.conf",
    );

    let provider = NativeMergeProvider::from_config(&cfg, None);
    let merge_staged_case =
        |cpv: &str, slot: &str, ebuild: PathBuf, img: PathBuf, bdir: PathBuf| {
            rt().block_on(provider.merge_ebuild(&StagedBuild {
                cpv: cpv.to_owned(),
                slot: slot.to_owned(),
                ebuild_path: ebuild,
                image_dir: Some(img),
                build_dir: Some(bdir),
                log_path: None,
                elapsed_ms: 1,
            }))
            .unwrap()
        };
    let out3 = merge_staged_case("cat/sub-1.0", "0/3", eb_sub3, img3, bdir3);
    assert!(!root.join("usr/share/doc/sub3.txt").exists());
    assert_eq!(
        fs::read_to_string(root.join("etc/sub3-unprotected/sub3.conf")).unwrap(),
        "new-config\n"
    );
    assert!(
        out3.protected_files.is_empty(),
        "{:?}",
        out3.protected_files
    );

    let out4 = merge_staged_case("cat/sub-2.0", "0/4", eb_sub4, img4, bdir4);
    assert!(root.join("usr/share/doc/sub4.txt").is_file());
    assert_eq!(
        fs::read_to_string(root.join("etc/sub3-unprotected/sub4.conf")).unwrap(),
        "old-user\n"
    );
    assert!(
        out4.protected_files
            .iter()
            .any(|p| p.contains("._cfg0000_sub4.conf")),
        "{:?}",
        out4.protected_files
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn env1_subslot_package_env_matches_binpkg_merge_through_scheduler_and_native_merge() {
    let dir = temp_dir("env1-binpkg-subslot");
    let tmp = dir.join("tmp");
    let pkgs = dir.join("pkgs");
    fs::create_dir_all(&tmp).unwrap();
    fs::create_dir_all(&pkgs).unwrap();

    let pkg3 = build_gpkg(
        &pkgs.join("cat/sub-1.0.gpkg.tar"),
        "cat/sub-1.0",
        "0/3",
        &[],
        &[
            PkgItem::File("usr/share/doc/b3.txt", 0o644, b"doc-b3"),
            PkgItem::File("etc/sub3-unprotected/b3.conf", 0o644, b"new-b3\n"),
        ],
    );
    let pkg4 = build_gpkg(
        &pkgs.join("cat/sub-2.0.gpkg.tar"),
        "cat/sub-2.0",
        "0/4",
        &[],
        &[
            PkgItem::File("usr/share/doc/b4.txt", 0o644, b"doc-b4"),
            PkgItem::File("etc/sub3-unprotected/b4.conf", 0o644, b"new-b4\n"),
        ],
    );

    // Run two waves into separate roots (same CPN `cat/sub` and main slot `0`
    // would otherwise replace one another in VDB!) through real Scheduler +
    // NativeMergeProvider (parallel prepare_binpkg + serialized commit_prepared_binpkg).
    let run_binpkg_wave =
        |wave_root: &Path, act: PlannedAction, entry: mortis_store::packages::BinpkgEntry| {
            let mut wave_cfg = make_subslot_portage_config(wave_root, &tmp, &tmp);
            wave_cfg.pkgdir = pkgs.clone();
            wave_cfg.features.insert("binpkg-docompress".into());
            wave_cfg.features.insert("binpkg-dostrip".into());
            wave_cfg
                .make_conf
                .insert("FEATURES".into(), "binpkg-docompress binpkg-dostrip".into());
            let data = SolverData {
                config: wave_cfg.clone(),
                repos: RepoIndex::default(),
                vdb: VdbIndex::default(),
                binpkgs: BinpkgIndex::from_packages(vec![entry]),
            };
            let trace = TraceState::new();
            let caps = native_sched_caps(&wave_cfg, &trace, None);
            let sched = Scheduler::new(
                ExecOptions {
                    jobs: 2,
                    ..ExecOptions::default()
                },
                Arc::new(AtomicBool::new(false)),
            );
            let report = rt()
                .block_on(sched.run(&data, &plan(vec![act]), &caps))
                .unwrap();
            assert!(report.is_success(), "{report:?}");
            wave_cfg
        };

    let root3 = dir.join("root3");
    let root4 = dir.join("root4");
    fs::create_dir_all(root3.join("etc/sub3-unprotected")).unwrap();
    fs::create_dir_all(root4.join("etc/sub3-unprotected")).unwrap();
    fs::write(root3.join("etc/sub3-unprotected/b3.conf"), b"old-b3\n").unwrap();
    fs::write(root4.join("etc/sub3-unprotected/b4.conf"), b"old-b4\n").unwrap();

    let cfg = run_binpkg_wave(
        &root3,
        subslot_action(ActionKind::Binpkg, "cat/sub-1.0", "0", "3"),
        local_binpkg_entry("cat/sub-1.0", "0/3", pkg3.clone()),
    );
    let _ = run_binpkg_wave(
        &root4,
        subslot_action(ActionKind::Binpkg, "cat/sub-2.0", "0", "4"),
        local_binpkg_entry("cat/sub-2.0", "0/4", pkg4.clone()),
    );

    assert!(
        !root3.join("usr/share/doc/b3.txt").exists(),
        "binpkg SLOT=0/3 must apply cat/sub:0/3 INSTALL_MASK"
    );
    assert!(
        root4.join("usr/share/doc/b4.txt").is_file(),
        "binpkg SLOT=0/4 must NOT apply cat/sub:0/3 INSTALL_MASK"
    );
    assert_eq!(
        fs::read_to_string(root3.join("etc/sub3-unprotected/b3.conf")).unwrap(),
        "new-b3\n",
        "binpkg SLOT=0/3 must apply cat/sub:0/3 CONFIG_PROTECT_MASK"
    );
    assert_eq!(
        fs::read_to_string(root4.join("etc/sub3-unprotected/b4.conf")).unwrap(),
        "old-b4\n",
        "binpkg SLOT=0/4 must preserve CONFIG_PROTECT"
    );
    assert!(
        root4
            .join("etc/sub3-unprotected/._cfg0000_b4.conf")
            .is_file(),
        "binpkg SLOT=0/4 must create ._cfg0000_b4.conf"
    );

    // Also verify `FEATURES=binpkg-request-signature` via `cat/sub:0/3` rejects unsigned
    // SLOT=0/3 binpkg while accepting unsigned SLOT=0/4 binpkg!
    let mut sig_cfg = cfg;
    sig_cfg.env_files.insert(
        "sub.conf".into(),
        BTreeMap::from([("FEATURES".into(), "binpkg-request-signature".into())]),
    );
    let sig_provider = NativeMergeProvider::from_config(&sig_cfg, None);
    let task3 = mk_binpkg_task("cat/sub-1.0", "0/3", pkg3, Some("gentoo"), None);
    let task4 = mk_binpkg_task("cat/sub-2.0", "0/4", pkg4, Some("gentoo"), None);
    let err3 = rt()
        .block_on(sig_provider.prepare_binpkg(&task3))
        .unwrap_err();
    assert!(
        err3.to_string().contains("signature"),
        "SLOT=0/3 must enforce package.env binpkg-request-signature, got: {err3}"
    );
    assert!(
        rt().block_on(sig_provider.prepare_binpkg(&task4))
            .unwrap()
            .is_some(),
        "SLOT=0/4 must NOT be matched by cat/sub:0/3 binpkg-request-signature"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn env1_remote_binpkg_separates_binhost_signature_policy_from_ebuild_repo_package_env_and_bashrc() {
    let dir = temp_dir("env1-binhost-vs-repo");
    let root = dir.join("root");
    let tmp = dir.join("tmp");
    let pkgs = dir.join("pkgs");
    let profile_dir = dir.join("profile");
    fs::create_dir_all(root.join("etc/g-unprotected")).unwrap();
    fs::create_dir_all(&tmp).unwrap();
    fs::create_dir_all(&pkgs).unwrap();
    fs::create_dir_all(&profile_dir).unwrap();
    fs::write(root.join("etc/g-unprotected/gentoo.conf"), b"old-g\n").unwrap();
    fs::write(root.join("etc/g-unprotected/other.conf"), b"old-o\n").unwrap();

    // Build two unsigned GPKG archives served over a loopback HTTP binhost.
    let g_src = build_gpkg(
        &dir.join("serve/pkg-1.0.gpkg.tar"),
        "cat/pkg-1.0",
        "0/3",
        &[],
        &[
            PkgItem::File("usr/share/masked/drop.txt", 0o644, b"drop"),
            PkgItem::File("usr/bin/g-ok", 0o755, b"ok"),
            PkgItem::File("etc/g-unprotected/gentoo.conf", 0o644, b"new-g\n"),
        ],
    );
    let o_src = build_gpkg(
        &dir.join("serve/other-1.0.gpkg.tar"),
        "cat/pkg-2.0",
        "1/1",
        &[("repository", "other-overlay\n")],
        &[
            PkgItem::File("usr/share/masked/keep.txt", 0o644, b"keep"),
            PkgItem::File("etc/g-unprotected/other.conf", 0o644, b"new-o\n"),
        ],
    );
    let g_bytes = fs::read(&g_src).unwrap();
    let o_bytes = fs::read(&o_src).unwrap();

    let mk_binrepo = |name: &str, verify_signature: Option<bool>| BinrepoConfig {
        name: name.to_owned(),
        sync_uri: format!("https://example.invalid/{name}"),
        location: None,
        priority: 10,
        verify_signature,
        frozen: false,
        getbinpkg_exclude: Vec::new(),
        getbinpkg_include: Vec::new(),
    };

    let tmp_s = tmp.to_string_lossy().into_owned();
    let mut cfg = PortageConfig {
        root: root.clone(),
        config_root: root.clone(),
        pkgdir: pkgs.clone(),
        ..PortageConfig::default()
    };
    for (k, v) in [
        ("CONFIG_PROTECT", "/etc"),
        ("PORTAGE_TMPDIR", tmp_s.as_str()),
    ] {
        cfg.make_conf.insert(k.into(), v.into());
        cfg.vars.insert(k.into(), v.into());
    }
    cfg.make_conf
        .insert("FEATURES".into(), "binpkg-docompress binpkg-dostrip".into());
    cfg.features.insert("binpkg-docompress".into());
    cfg.features.insert("binpkg-dostrip".into());
    cfg.binrepos = vec![
        mk_binrepo("my-binhost", Some(true)),
        mk_binrepo("unsigned-binhost", Some(false)),
        // Trap binhost with the same name as ebuild repo `gentoo` and opposite policy!
        mk_binrepo("gentoo", Some(false)),
    ];
    cfg.user_package_env
        .push(("cat/pkg::gentoo".into(), vec!["g.conf".into()]));
    cfg.env_files.insert(
        "g.conf".into(),
        BTreeMap::from([
            ("INSTALL_MASK".into(), "/usr/share/masked".into()),
            ("CONFIG_PROTECT_MASK".into(), "/etc/g-unprotected".into()),
        ]),
    );

    let mk_manifest = |tag: &str, base: &str, specs: &[(&str, &str, &str, &[u8])]| FetchManifest {
        schema_version: SCHEMA_VERSION,
        settings: Settings {
            distdir: dir.join(format!("dist-{tag}")),
            pkgdir: dir.join(format!("bin-{tag}")),
            mirrors: Vec::new(),
            local_mirrors: Vec::new(),
            gpg_dir: None,
            ro_distdirs: Vec::new(),
        },
        distfiles: Vec::new(),
        binpkgs: specs
            .iter()
            .map(|&(cpv, binhost, rel, bytes)| Binpkg {
                cpv: cpv.to_owned(),
                build_id: None,
                binhost: binhost.to_owned(),
                uris: vec![format!("{base}/{rel}")],
                path: PathBuf::from(rel),
                base_dir: None,
                size: Some(bytes.len() as u64),
                digests: digests_of(bytes),
                signature: SignaturePolicy::Ignore,
                mtime: None,
                cross_origin: false,
            })
            .collect(),
    };

    let data_a = SolverData {
        config: cfg.clone(),
        repos: RepoIndex::default(),
        vdb: VdbIndex::default(),
        binpkgs: BinpkgIndex::default(),
    };
    let sched = Scheduler::new(
        ExecOptions {
            jobs: 2,
            ..ExecOptions::default()
        },
        Arc::new(AtomicBool::new(false)),
    );
    let run_remote_wave =
        |tag: &str, specs: &[(&str, &str, &str, &[u8])], acts: Vec<PlannedAction>| {
            rt().block_on(async {
                let trace = TraceState::new();
                let routes = specs
                    .iter()
                    .map(|&(_, _, rel, bytes)| {
                        (format!("/{rel}"), MockRoute::immediate(bytes.to_vec()))
                    })
                    .collect();
                let base = spawn_mock_http(routes, Arc::clone(&trace)).await;
                let manifest = mk_manifest(tag, &base, specs);
                let caps = native_sched_caps(&cfg, &trace, Some(manifest));
                sched.run(&data_a, &plan(acts), &caps).await.unwrap()
            })
        };

    // Part A: Scheduler fetches unsigned remote binpkg from `my-binhost` (verify=true)
    // with ebuild repo `gentoo`. Even though trap binhost `gentoo` has verify=false,
    // signature policy MUST look up `my-binhost` and REJECT the unsigned archive!
    let rep_a = run_remote_wave(
        "a",
        &[(
            "cat/pkg-1.0",
            "my-binhost",
            "cat/pkg-1.0.gpkg.tar",
            &g_bytes,
        )],
        vec![remote_binpkg_action(
            "cat/pkg-1.0",
            "0",
            "3",
            "gentoo",
            "my-binhost",
        )],
    );
    assert!(
        !rep_a.is_success(),
        "remote binpkg from my-binhost (verify=true) must be rejected despite trap binhost gentoo=false"
    );
    assert!(
        rep_a.items[0]
            .message
            .as_deref()
            .is_some_and(|m| m.contains("signature") || m.contains("keyring")),
        "expected signature rejection, got: {:?}",
        rep_a.items[0]
    );

    // Part B: Scheduler fetches unsigned remote binpkgs from `unsigned-binhost` (verify=false):
    //   - `cat/pkg-1.0` with ebuild repo `gentoo` MUST match `cat/pkg::gentoo g.conf`!
    //   - `cat/pkg-2.0` with ebuild repo `other-overlay` MUST NOT match `cat/pkg::gentoo`!
    let rep_b = run_remote_wave(
        "b",
        &[
            (
                "cat/pkg-1.0",
                "unsigned-binhost",
                "cat/pkg-1.0.gpkg.tar",
                &g_bytes,
            ),
            (
                "cat/pkg-2.0",
                "unsigned-binhost",
                "cat/pkg-2.0.gpkg.tar",
                &o_bytes,
            ),
        ],
        vec![
            remote_binpkg_action("cat/pkg-1.0", "0", "3", "gentoo", "unsigned-binhost"),
            remote_binpkg_action("cat/pkg-2.0", "1", "1", "other-overlay", "unsigned-binhost"),
        ],
    );
    assert!(rep_b.is_success(), "{rep_b:?}");
    assert!(
        !root.join("usr/share/masked/drop.txt").exists(),
        "remote binpkg from unsigned-binhost with repo=gentoo must apply cat/pkg::gentoo INSTALL_MASK"
    );
    assert!(root.join("usr/bin/g-ok").is_file());
    assert_eq!(
        fs::read_to_string(root.join("etc/g-unprotected/gentoo.conf")).unwrap(),
        "new-g\n",
        "remote binpkg with repo=gentoo must apply cat/pkg::gentoo CONFIG_PROTECT_MASK"
    );
    assert!(
        root.join("usr/share/masked/keep.txt").is_file(),
        "remote binpkg with repo=other-overlay must NOT apply cat/pkg::gentoo INSTALL_MASK"
    );
    assert_eq!(
        fs::read_to_string(root.join("etc/g-unprotected/other.conf")).unwrap(),
        "old-o\n",
        "remote binpkg with repo=other-overlay must keep CONFIG_PROTECT active"
    );

    // Part C: Combined test in a single open_and_verify_binpkg path:
    // `my-binhost` requires signatures (verify=true), while `cat/pkg::gentoo` sets
    // `FEATURES="binpkg-ignore-signature"`. Unsigned `repo=gentoo` passes, while
    // unsigned `repo=other-overlay` from the same `my-binhost` fails!
    let mut combo_cfg = cfg.clone();
    combo_cfg.env_files.insert(
        "g.conf".into(),
        BTreeMap::from([("FEATURES".into(), "binpkg-ignore-signature".into())]),
    );
    let combo_prov = NativeMergeProvider::from_config(&combo_cfg, None);
    let task_g_ignore = mk_binpkg_task(
        "cat/pkg-1.0",
        "0/3",
        g_src.clone(),
        Some("gentoo"),
        Some("my-binhost"),
    );
    let task_o_strict = mk_binpkg_task(
        "cat/pkg-2.0",
        "0/3",
        o_src.clone(),
        Some("other-overlay"),
        Some("my-binhost"),
    );
    assert!(
        rt().block_on(combo_prov.prepare_binpkg(&task_g_ignore))
            .unwrap()
            .is_some(),
        "cat/pkg::gentoo FEATURES=binpkg-ignore-signature must override my-binhost verify=true"
    );
    assert!(
        rt().block_on(combo_prov.prepare_binpkg(&task_o_strict))
            .is_err(),
        "other-overlay from my-binhost (verify=true) must still be rejected"
    );

    // Part D: `has_bashrc_for` (`profile/package.bashrc` with `cat/pkg:0/3::gentoo`)
    // matches `slot = "0/3", repo = Some("gentoo")` even when `binhost = Some("unsigned-binhost")`
    // and archive omits `metadata/repository`, and does NOT match `repo = Some("other-overlay")`
    // even when `binhost = Some("gentoo")`, NOR `slot = "0/4", repo = Some("gentoo")`!
    fs::write(
        profile_dir.join("package.bashrc"),
        "cat/pkg:0/3::gentoo my-hook.bashrc\n",
    )
    .unwrap();
    let mut brc_cfg = cfg.clone();
    brc_cfg.profiles.push(ProfileNode {
        path: profile_dir.clone(),
        eapi: "8".into(),
        ..ProfileNode::default()
    });
    let no_repo_gpkg_03 = build_gpkg(
        &dir.join("serve/brc-03.gpkg.tar"),
        "cat/pkg-3.0",
        "0/3",
        &[("repository", "")],
        &[PkgItem::File("usr/share/brc/file.txt", 0o644, b"ok")],
    );
    let no_repo_gpkg_04 = build_gpkg(
        &dir.join("serve/brc-04.gpkg.tar"),
        "cat/pkg-4.0",
        "0/4",
        &[("repository", "")],
        &[PkgItem::File("usr/share/brc/file4.txt", 0o644, b"ok")],
    );
    let rpc_log = dir.join("brc-rpc.log");
    let fake_py = dir.join("fake-py.sh");
    write_recording_daemon(&fake_py, &rpc_log);
    let mut mcfg = MergeConfig::from_portage_config(&brc_cfg);
    mcfg.root = dir.join("brc-root");
    mcfg.eroot = mcfg.root.clone();
    mcfg.vdb_dir = mcfg.root.join("var/db/pkg");
    fs::create_dir_all(&mcfg.root).unwrap();
    let verify_map = BTreeMap::from([
        ("my-binhost".into(), Some(true)),
        ("unsigned-binhost".into(), Some(false)),
        ("gentoo".into(), Some(false)),
    ]);
    let daemon = PortageMergeProvider::new(PortageMergeConfig {
        python_bin: fake_py,
        config_root: brc_cfg.config_root.clone(),
        root: mcfg.root.clone(),
        eprefix: String::new(),
        binrepo_verify_signature: verify_map.clone(),
        portage_tmpdir: None,
    });
    let brc_prov = NativeMergeProvider::new(mcfg, daemon, None, verify_map, false);
    // 1. slot="0/3", repo="other-overlay", binhost="gentoo": must NOT trigger `cat/pkg:0/3::gentoo`!
    rt().block_on(brc_prov.merge_binpkg(&mk_binpkg_task(
        "cat/pkg-3.0",
        "0/3",
        no_repo_gpkg_03.clone(),
        Some("other-overlay"),
        Some("gentoo"),
    )))
    .unwrap();
    // 2. slot="0/4", repo="gentoo", binhost="unsigned-binhost": must NOT trigger `cat/pkg:0/3::gentoo`!
    rt().block_on(brc_prov.merge_binpkg(&mk_binpkg_task(
        "cat/pkg-4.0",
        "0/4",
        no_repo_gpkg_04,
        Some("gentoo"),
        Some("unsigned-binhost"),
    )))
    .unwrap();
    assert!(
        !rpc_log.exists(),
        "wrong repo or wrong subslot must NOT trigger cat/pkg:0/3::gentoo package.bashrc"
    );
    // 3. slot="0/3", repo="gentoo", binhost="unsigned-binhost": MUST trigger `cat/pkg:0/3::gentoo`!
    rt().block_on(brc_prov.merge_binpkg(&mk_binpkg_task(
        "cat/pkg-3.0",
        "0/3",
        no_repo_gpkg_03,
        Some("gentoo"),
        Some("unsigned-binhost"),
    )))
    .unwrap();
    let brc_rpc = fs::read_to_string(&rpc_log).unwrap();
    assert!(
        brc_rpc.contains("\"cmd\":\"run-phase\"") && brc_rpc.contains("\"phase\":\"setup\""),
        "slot=0/3 repo=gentoo with binhost=unsigned-binhost must fire cat/pkg:0/3::gentoo package.bashrc:\n{brc_rpc}"
    );

    // Part E: PortageMergeProvider::merge_binpkg looks up `binrepo_verify_signature`
    // via `task.binhost` ("my-binhost" -> true), NOT `task.repo` ("gentoo" -> trap false),
    // and forwards full `slot` ("0/3"), `repo` ("gentoo"), and `binhost` ("my-binhost").
    let p_log = dir.join("portage-merge-rpc.log");
    let p_py = dir.join("fake-portage-py.sh");
    write_recording_daemon(&p_py, &p_log);
    let p_prov = PortageMergeProvider::new(PortageMergeConfig {
        python_bin: p_py,
        config_root: root.clone(),
        root: root.clone(),
        eprefix: String::new(),
        binrepo_verify_signature: BTreeMap::from([
            ("my-binhost".into(), Some(true)),
            ("gentoo".into(), Some(false)),
        ]),
        portage_tmpdir: None,
    });
    rt().block_on(p_prov.merge_binpkg(&BinpkgMergeTask {
        cpv: "cat/pkg-1.0".into(),
        slot: "0/3".into(),
        pkg_path: g_src,
        build_id: Some(7),
        repo: Some("gentoo".into()),
        binhost: Some("my-binhost".into()),
    }))
    .unwrap();
    let p_req: serde_json::Value =
        serde_json::from_str(fs::read_to_string(&p_log).unwrap().lines().next().unwrap()).unwrap();
    assert_eq!(p_req["slot"], "0/3");
    assert_eq!(p_req["repo"], "gentoo");
    assert_eq!(p_req["binhost"], "my-binhost");
    assert_eq!(
        p_req["verify_signature"],
        serde_json::Value::Bool(true),
        "PortageMergeProvider must resolve verify_signature from binhost (my-binhost), not repo (gentoo)"
    );

    let _ = fs::remove_dir_all(&dir);
}
