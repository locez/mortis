//! Unit tests for `cmd_weave`: world target canonicalization, empty-plan
//! `@world` / `@world_sets` recording, and repeated-signal safety across
//! merge and `finalize_wave`.

use std::sync::atomic::AtomicUsize;
use std::time::Duration;

use mortis_exec::{
    BinpkgMergeTask, BoxFuture, BuildEnv, BuildRunner, BuildTask, ExecError, FinalizeOutcome,
    MergeOutcome, MergeProvider, MergedSummary, StagedBuild,
};
use mortis_plan::{
    ChangeKind, DepEdgeKind, PlannedAction, PlannedDep, ResolveStats, ResolveStatus, SCHEMA_VERSION,
};
use mortis_store::cache::{RepoIndex, RepoPkg};
use mortis_store::packages::BinpkgIndex;
use mortis_store::vdb::{VdbIndex, VdbPkg};

use super::*;
use crate::startup::SignalHub;

fn cpn_from_cpv_str(cpv: &str) -> String {
    let (cat, pf) = cpv.split_once('/').unwrap();
    let (pn, _) = split_pf(pf).unwrap();
    format!("{cat}/{pn}")
}

fn repo_pkg(cpv: &str, slot: &str, repo: &str) -> RepoPkg {
    RepoPkg {
        cpn: cpn_from_cpv_str(cpv).parse().unwrap(),
        cpv: cpv.parse().unwrap(),
        repo: repo.to_owned(),
        eapi: "8".to_owned(),
        slot: slot.parse().unwrap(),
        keywords: Vec::new(),
        iuse: Vec::new(),
        depend: String::new(),
        rdepend: String::new(),
        bdepend: String::new(),
        idepend: String::new(),
        pdepend: String::new(),
        src_uri: String::new(),
        license: String::new(),
        description: String::new(),
        homepage: String::new(),
        required_use: String::new(),
        restrict: String::new(),
        properties: String::new(),
        defined_phases: Vec::new(),
        ebuild_md5: None,
    }
}

fn vdb_pkg(cpv: &str, slot: &str, repo: &str) -> VdbPkg {
    VdbPkg {
        cpn: cpn_from_cpv_str(cpv).parse().unwrap(),
        cpv: cpv.parse().unwrap(),
        slot: slot.parse().unwrap(),
        eapi: "8".to_owned(),
        repo: repo.to_owned(),
        depend: String::new(),
        rdepend: String::new(),
        bdepend: String::new(),
        idepend: String::new(),
        pdepend: String::new(),
        license: String::new(),
        description: String::new(),
        homepage: String::new(),
        keywords: Vec::new(),
        use_enabled: Default::default(),
        iuse: Vec::new(),
        iuse_effective: None,
        chost: String::new(),
        counter: 0,
        build_time: 0,
        build_id: None,
        binpkg_md5: None,
        size: 0,
        defined_phases: Vec::new(),
        restrict: String::new(),
        properties: String::new(),
    }
}

fn sample_solver_data() -> SolverData {
    let mut config = PortageConfig::default();
    config.sets.system = vec![
        "sys-apps/coreutils".to_owned(),
        ">=sys-libs/ncurses-6.0".to_owned(),
        "sys-devel/gcc".to_owned(),
        "sys-devel/llvm".to_owned(),
        "sys-apps/multislot-tool".to_owned(),
        "virtual/libc".to_owned(),
    ];

    let repos = RepoIndex::from_packages(vec![
        repo_pkg("sys-apps/coreutils-9.5", "0", "gentoo"),
        repo_pkg("sys-libs/ncurses-6.5", "0/6", "gentoo"),
        repo_pkg("sys-devel/gcc-14.2.0", "14", "gentoo"),
        repo_pkg("sys-devel/gcc-15.1.0", "15", "gentoo"),
        repo_pkg("sys-devel/llvm-19.1.0", "19", "gentoo"),
        repo_pkg("sys-apps/multislot-tool-1.0", "0", "gentoo"),
        repo_pkg("virtual/libc-1-r1", "0", "gentoo"),
        repo_pkg("app-misc/ripgrep-14.1.1", "0", "gentoo"),
    ]);
    let vdb = VdbIndex::from_packages(vec![vdb_pkg("sys-apps/multislot-tool-1.0", "1", "gentoo")]);

    SolverData {
        config,
        repos,
        vdb,
        binpkgs: BinpkgIndex::default(),
    }
}

#[test]
fn explicit_world_targets_excludes_unslotted_system_and_keeps_exceptions() {
    let data = sample_solver_data();

    // Unslotted @system packages (plain, bare, versioned, and subslot 0/6) -> excluded.
    assert!(
        explicit_world_targets(
            &data,
            &[
                "sys-apps/coreutils".into(),
                "coreutils".into(),
                "=sys-apps/coreutils-9.5".into(),
                "sys-libs/ncurses".into(),
            ]
        )
        .is_empty()
    );
    // `@set` targets pass through so `Scheduler` can filter built-ins and
    // record `@custom-set` to `world_sets`.
    assert_eq!(
        explicit_world_targets(&data, &["@world".into(), "@my-tools".into()]),
        vec!["@world", "@my-tools"]
    );

    // Slotted @system packages (multiple slots OR single non-"0" slot OR VDB multislot) -> kept.
    assert_eq!(
        explicit_world_targets(
            &data,
            &[
                "sys-devel/gcc".into(),
                "sys-devel/llvm".into(),
                "sys-apps/multislot-tool".into(),
            ]
        ),
        vec!["sys-devel/gcc", "sys-devel/llvm", "sys-apps/multislot-tool"]
    );

    // ::repo-pinned, :slot-pinned, virtual/* @system, and non-@system packages -> kept.
    assert_eq!(
        explicit_world_targets(
            &data,
            &[
                "sys-apps/coreutils::gentoo".into(),
                "sys-apps/coreutils:0".into(),
                "virtual/libc".into(),
                "app-misc/ripgrep".into(),
                "ripgrep".into(),
            ]
        ),
        vec![
            "sys-apps/coreutils::gentoo",
            "sys-apps/coreutils:0",
            "virtual/libc",
            "app-misc/ripgrep",
            "app-misc/ripgrep",
        ]
    );
}

#[test]
fn empty_plan_world_records_installed_targets_and_custom_sets_only() {
    let mut data = sample_solver_data();
    data.vdb = VdbIndex::from_packages(vec![
        vdb_pkg("app-misc/ripgrep-14.1.1", "0", "gentoo"),
        vdb_pkg("sys-devel/gcc-14.2.0", "14", "gentoo"),
    ]);

    // Installed packages (`--noreplace` / satisfied) and `@custom-set` are recorded;
    // built-in sets (`@world`, `@system`) and uninstalled targets are skipped.
    assert_eq!(
        empty_plan_world_records(
            &data,
            &[
                "@world".into(),
                "@system".into(),
                "@my-tools".into(),
                "ripgrep".into(),
                "=sys-devel/gcc-14.2.0:14".into(),
                "sys-apps/coreutils".into(),
            ]
        ),
        vec!["@my-tools", "app-misc/ripgrep", "sys-devel/gcc:14"]
    );
}

#[test]
fn run_scheduler_absorbs_repeated_signals_during_merge_and_returns_posix_code() {
    struct DummyBuilder;
    impl BuildRunner for DummyBuilder {
        fn pretend<'a>(&'a self, _task: &'a BuildTask) -> BoxFuture<'a, Result<(), ExecError>> {
            Box::pin(async { Ok(()) })
        }
        fn build<'a>(
            &'a self,
            _task: &'a BuildTask,
            _env: &'a BuildEnv,
            _sink: Option<Arc<dyn ExecEventSink>>,
            _runtime: Arc<mortis_exec::BuildRuntimeHandle>,
            _cancel: tokio::sync::watch::Receiver<bool>,
        ) -> BoxFuture<'a, Result<StagedBuild, ExecError>> {
            Box::pin(async { unreachable!("uninstall-only wave") })
        }
        fn clean<'a>(&'a self, _task: &'a BuildTask) -> BoxFuture<'a, Result<(), ExecError>> {
            Box::pin(async { Ok(()) })
        }
    }

    struct SlowSignalMerger {
        hub: Arc<SignalHub>,
        sig: &'static str,
        finalized: Arc<AtomicUsize>,
    }
    impl MergeProvider for SlowSignalMerger {
        fn merge_ebuild<'a>(
            &'a self,
            _staged: &'a StagedBuild,
        ) -> BoxFuture<'a, Result<MergeOutcome, ExecError>> {
            Box::pin(async { unreachable!("uninstall-only wave") })
        }
        fn merge_binpkg<'a>(
            &'a self,
            _task: &'a BinpkgMergeTask,
        ) -> BoxFuture<'a, Result<MergeOutcome, ExecError>> {
            Box::pin(async { unreachable!("uninstall-only wave") })
        }
        fn unmerge<'a>(
            &'a self,
            _cpv: &'a str,
            _slot: &'a str,
        ) -> BoxFuture<'a, Result<MergeOutcome, ExecError>> {
            let hub = Arc::clone(&self.hub);
            let sig = self.sig;
            Box::pin(async move {
                // Dispatch TWO signals while the atomic unmerge is in flight:
                // TermSignals must stay registered so the 2nd signal NEVER falls
                // through to `std::process::exit(130/143)` mid-merge.
                assert!(
                    hub.dispatch(sig),
                    "1st {sig} must have an active subscriber"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
                assert!(hub.dispatch(sig), "2nd {sig} must still be absorbed");
                tokio::time::sleep(Duration::from_millis(20)).await;
                Ok(MergeOutcome::default())
            })
        }
        fn finalize_wave<'a>(
            &'a self,
            _merged: &'a [MergedSummary],
            _deselect: &'a [String],
        ) -> BoxFuture<'a, Result<FinalizeOutcome, ExecError>> {
            let hub = Arc::clone(&self.hub);
            let sig = self.sig;
            let finalized = Arc::clone(&self.finalized);
            Box::pin(async move {
                // Signal during finalize_wave must also be absorbed cleanly.
                assert!(
                    hub.dispatch(sig),
                    "{sig} during finalize_wave must still be absorbed"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
                finalized.fetch_add(1, Ordering::SeqCst);
                Ok(FinalizeOutcome::default())
            })
        }
    }

    let data = sample_solver_data();
    let make_action = |cpv: &str| PlannedAction {
        kind: ActionKind::Uninstall,
        change: ChangeKind::Uninstall,
        cpv: cpv.into(),
        old_cpv: None,
        old_repo: None,
        slot: "0".into(),
        subslot: None,
        repo: Some("gentoo".into()),
        binhost: None,
        is_remote_binpkg: false,
        build_id: None,
        use_flags: Vec::new(),
        download_size: 0,
        keyword_tag: None,
        in_world: false,
        in_system: false,
        defined_phases: Vec::new(),
        ebuild_path: None,
        deps: Vec::new(),
    };
    let mut second = make_action("app-misc/two-1.0");
    second.deps.push(PlannedDep {
        target_index: 0,
        kind: DepEdgeKind::Rdepend,
        satisfied_by_vdb: false,
    });
    let plan = ResolvePlan {
        schema_version: SCHEMA_VERSION,
        status: ResolveStatus::Resolved,
        actions: vec![make_action("app-misc/one-1.0"), second],
        nomerge_nodes: Vec::new(),
        blockers: Vec::new(),
        warnings: Vec::new(),
        conflict: None,
        stats: ResolveStats::default(),
        skipped_updates: Vec::new(),
        rebuild_causes: Vec::new(),
        use_expand: Vec::new(),
        use_expand_hidden: Vec::new(),
        autounmask_applied: false,
        applied_changes: Vec::new(),
    };

    for (sig, expected_code) in [("SIGINT", 130u8), ("SIGTERM", 143u8)] {
        let hub = Arc::new(SignalHub::new());
        let finalized = Arc::new(AtomicUsize::new(0));
        let mut caps = Capabilities::default();
        let _ = caps.provide(Arc::new(DummyBuilder) as Arc<dyn BuildRunner>);
        let _ = caps.provide(Arc::new(SlowSignalMerger {
            hub: Arc::clone(&hub),
            sig,
            finalized: Arc::clone(&finalized),
        }) as Arc<dyn MergeProvider>);
        let exec = ExecOptions {
            dry_run: false,
            oneshot: true,
            ..ExecOptions::default()
        };
        let (code, report) = run_scheduler_with_hub(
            &hub,
            &data,
            &plan,
            exec,
            Output::Human,
            CommandKind::Prune,
            Verbosity::Quiet,
            false,
            ColorChoice::Never,
            &caps,
            None,
        )
        .unwrap();
        assert!(report.aborted, "wave should be marked aborted on {sig}");
        assert_eq!(
            finalized.load(Ordering::SeqCst),
            1,
            "finalize_wave must finish despite repeated {sig}"
        );
        assert_eq!(code, expected_code, "exit code for {sig}");
        assert_eq!(
            hub.active_count(),
            0,
            "TermSignals must unregister once scheduler.run + finalize_wave return"
        );
    }
}

#[test]
fn run_scheduler_promotes_failed_cpv_on_finalize_wave_err_and_unregisters_signals() {
    use mortis_exec::mtimedb::{ResumeEntry, ResumeList, ResumePkgType};

    struct FailOneBuilder;
    impl BuildRunner for FailOneBuilder {
        fn pretend<'a>(&'a self, _task: &'a BuildTask) -> BoxFuture<'a, Result<(), ExecError>> {
            Box::pin(async { Ok(()) })
        }
        fn build<'a>(
            &'a self,
            task: &'a BuildTask,
            _env: &'a BuildEnv,
            _sink: Option<Arc<dyn ExecEventSink>>,
            _runtime: Arc<mortis_exec::BuildRuntimeHandle>,
            _cancel: tokio::sync::watch::Receiver<bool>,
        ) -> BoxFuture<'a, Result<StagedBuild, ExecError>> {
            let cpv = task.cpv.clone();
            let slot = task.slot.clone();
            let ebuild_path = task.ebuild_path.clone();
            Box::pin(async move {
                if cpv == "app-misc/a-1.0" {
                    return Err(ExecError::Aborted("compile boom".into()));
                }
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

    struct ErrFinalizeMerger;
    impl MergeProvider for ErrFinalizeMerger {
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
            Box::pin(async {
                Err(ExecError::Merge {
                    cpv: "wave".into(),
                    message: "simulated finalize_wave failure".into(),
                })
            })
        }
    }

    let dir = std::env::temp_dir().join(format!("mortis-weave-e07-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let norm = MtimeDb::normalize_root_str(&dir);

    let mut data = sample_solver_data();
    data.config.root = dir.clone();
    let mk_ebuild = |cpv: &str| PlannedAction {
        kind: ActionKind::Ebuild,
        change: ChangeKind::New,
        cpv: cpv.into(),
        old_cpv: None,
        old_repo: None,
        slot: "0".into(),
        subslot: None,
        repo: Some("gentoo".into()),
        binhost: None,
        is_remote_binpkg: false,
        build_id: None,
        use_flags: Vec::new(),
        download_size: 0,
        keyword_tag: None,
        in_world: false,
        in_system: false,
        defined_phases: Vec::new(),
        ebuild_path: Some(dir.join(format!("{cpv}.ebuild"))),
        deps: Vec::new(),
    };
    // Wave: X depends on A (so X is skipped when A fails), A fails, B merges -> finalize_wave Err!
    let plan = ResolvePlan {
        schema_version: SCHEMA_VERSION,
        status: ResolveStatus::Resolved,
        actions: vec![
            mk_ebuild("app-misc/a-1.0"),
            mk_ebuild("app-misc/b-1.0"),
            PlannedAction {
                deps: vec![PlannedDep {
                    target_index: 0,
                    kind: DepEdgeKind::Depend,
                    satisfied_by_vdb: false,
                }],
                ..mk_ebuild("app-misc/x-1.0")
            },
        ],
        nomerge_nodes: Vec::new(),
        blockers: Vec::new(),
        warnings: Vec::new(),
        conflict: None,
        stats: ResolveStats::default(),
        skipped_updates: Vec::new(),
        rebuild_causes: Vec::new(),
        use_expand: Vec::new(),
        use_expand_hidden: Vec::new(),
        autounmask_applied: false,
        applied_changes: Vec::new(),
    };

    // Put `x-1.0` ahead of `a-1.0` in mtimedb so promotion of `a-1.0` to index 0 is observable.
    let mut db = MtimeDb::default();
    db.begin_resume(ResumeList {
        mergelist: vec![
            ResumeEntry {
                pkg_type: ResumePkgType::Ebuild,
                root: norm.clone(),
                cpv: "app-misc/x-1.0".into(),
                action: "merge".into(),
            },
            ResumeEntry {
                pkg_type: ResumePkgType::Ebuild,
                root: norm.clone(),
                cpv: "app-misc/a-1.0".into(),
                action: "merge".into(),
            },
            ResumeEntry {
                pkg_type: ResumePkgType::Ebuild,
                root: norm,
                cpv: "app-misc/b-1.0".into(),
                action: "merge".into(),
            },
        ],
        favorites: vec!["@world".into()],
        myopts: BTreeMap::new(),
        binpkgs: None,
    });
    db.save(&dir).unwrap();

    let args =
        match crate::args::parse(["weave", "app-misc/a"].into_iter().map(Into::into)).unwrap() {
            crate::args::Command::Weave(w) => w,
            other => panic!("expected Weave, got {other:?}"),
        };
    let tracker = ResumeTracker::begin_resumed(
        &dir,
        db,
        &ResolvePlan {
            actions: vec![
                mk_ebuild("app-misc/x-1.0"),
                mk_ebuild("app-misc/a-1.0"),
                mk_ebuild("app-misc/b-1.0"),
            ],
            ..plan.clone()
        },
        vec!["@world".into()],
        BTreeMap::new(),
        None,
        &args,
    )
    .unwrap();

    let hub = Arc::new(SignalHub::new());
    let mut caps = Capabilities::default();
    let _ = caps.provide(Arc::new(FailOneBuilder) as Arc<dyn BuildRunner>);
    let _ = caps.provide(Arc::new(ErrFinalizeMerger) as Arc<dyn MergeProvider>);
    let _ = caps.provide(FetchManifest {
        schema_version: SCHEMA_VERSION,
        settings: mortis_plan::Settings {
            distdir: dir.join("distfiles"),
            pkgdir: dir.join("packages"),
            mirrors: Vec::new(),
            local_mirrors: Vec::new(),
            gpg_dir: None,
            ro_distdirs: Vec::new(),
        },
        distfiles: Vec::new(),
        binpkgs: Vec::new(),
    });
    let wrapped = tracker.observer_sink(None, None, ColorChoice::Never);
    caps = replace_exec_sink(&caps, wrapped);

    let err = run_scheduler_with_hub(
        &hub,
        &data,
        &plan,
        ExecOptions {
            jobs: 2,
            keep_going: true,
            oneshot: true,
            ..ExecOptions::default()
        },
        Output::Human,
        CommandKind::Weave,
        Verbosity::Quiet,
        false,
        ColorChoice::Never,
        &caps,
        Some(&tracker),
    )
    .unwrap_err();
    assert!(err.contains("simulated finalize_wave failure"), "{err}");
    assert_eq!(
        hub.active_count(),
        0,
        "TermSignals must unregister even on scheduler Err"
    );

    let saved = MtimeDb::load(&dir).unwrap();
    let cpvs: Vec<&str> = saved
        .resume
        .as_ref()
        .unwrap()
        .mergelist
        .iter()
        .map(|e| e.cpv.as_str())
        .collect();
    assert_eq!(
        cpvs,
        vec!["app-misc/a-1.0", "app-misc/x-1.0"],
        "finalize_on_err must promote failed a-1.0 ahead of x-1.0 and drop merged b-1.0"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn empty_plan_prompts_before_world_or_resume_mutation_and_runs_post_weave() {
    use mortis_exec::mtimedb::{ResumeEntry, ResumeList, ResumePkgType};
    use mortis_plan::{HookEvent, HookOnError};
    use mortis_store::hooks::HookManifest;
    use std::os::unix::fs::PermissionsExt;

    let dir = std::env::temp_dir().join(format!("mortis-empty-plan-c03-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("var/lib/portage")).unwrap();

    let mut data = sample_solver_data();
    data.config.root = dir.clone();
    data.config.config_root = dir.clone();
    data.vdb = VdbIndex::from_packages(vec![vdb_pkg("app-misc/ripgrep-14.1.1", "0", "gentoo")]);

    let empty_plan = ResolvePlan {
        schema_version: SCHEMA_VERSION,
        status: ResolveStatus::Resolved,
        actions: Vec::new(),
        nomerge_nodes: Vec::new(),
        blockers: Vec::new(),
        warnings: Vec::new(),
        conflict: None,
        stats: ResolveStats::default(),
        skipped_updates: Vec::new(),
        rebuild_causes: Vec::new(),
        use_expand: Vec::new(),
        use_expand_hidden: Vec::new(),
        autounmask_applied: false,
        applied_changes: Vec::new(),
    };
    let parse_weave = |argv: &[&str]| match crate::args::parse(argv.iter().map(Into::into)).unwrap()
    {
        crate::args::Command::Weave(w) => w,
        other => panic!("expected Weave, got {other:?}"),
    };
    let ctx = HookContext::new("weave", &dir, &dir);
    let no_hooks = HookDiscovery::default();

    // 1. Declining `-an` on an already-installed package leaves `@world` untouched.
    let args_an = parse_weave(&["weave", "-an", "--color=never", "app-misc/ripgrep"]);
    let mut saw_question = String::new();
    let code = execute_empty_plan(
        &data,
        &empty_plan,
        &args_an,
        &no_hooks,
        &ctx,
        &WeaveResumeContext::Fresh,
        |q| {
            saw_question = q.to_owned();
            Ok(false)
        },
    )
    .unwrap();
    assert_eq!(code, 0);
    assert!(saw_question.contains("@world"), "{saw_question}");
    assert!(!dir.join("var/lib/portage/world").exists());

    // 2. Confirming `-an` with `@my-tools` records both `@world` + `@world_sets`
    //    and invokes `post-weave` hooks with populated `recorded_world`.
    let hook_log = dir.join("post_weave.json");
    let hook_script = dir.join("post_weave.py");
    std::fs::write(
        &hook_script,
        r#"#!/usr/bin/env python3
import json, sys
req = json.loads(sys.stdin.read())
with open(sys.argv[1], "w") as f:
    json.dump(req, f)
print(json.dumps({"ok": True}))
"#,
    )
    .unwrap();
    std::fs::set_permissions(&hook_script, std::fs::Permissions::from_mode(0o755)).unwrap();
    let discovery = HookDiscovery {
        hooks: vec![HookManifest {
            path: dir.join("etc/mortis/hooks.d/10-post.conf"),
            name: "record-check".into(),
            events: vec![HookEvent::PostWeave],
            command: vec![
                hook_script.display().to_string(),
                hook_log.display().to_string(),
            ],
            watch: Vec::new(),
            stamp: None,
            timeout: 10,
            on_error: Some(HookOnError::Abort),
        }],
        warnings: Vec::new(),
    };

    let args_both = parse_weave(&[
        "weave",
        "-an",
        "--color=never",
        "app-misc/ripgrep",
        "@my-tools",
    ]);
    let code2 = execute_empty_plan(
        &data,
        &empty_plan,
        &args_both,
        &discovery,
        &ctx,
        &WeaveResumeContext::Fresh,
        |_| Ok(true),
    )
    .unwrap();
    assert_eq!(code2, 0);
    assert_eq!(
        std::fs::read_to_string(dir.join("var/lib/portage/world")).unwrap(),
        "app-misc/ripgrep\n"
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("var/lib/portage/world_sets")).unwrap(),
        "@my-tools\n"
    );
    let logged: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&hook_log).unwrap()).unwrap();
    assert_eq!(logged["event"], "post-weave");
    assert_eq!(
        logged["recorded_world"],
        serde_json::json!(["app-misc/ripgrep", "@my-tools"])
    );
    assert_eq!(logged["merged"], serde_json::json!([]));

    // 3. `--resume -a` empty plan prompts BEFORE clearing `mtimedb["resume"]`.
    let norm = MtimeDb::normalize_root_str(&dir);
    let mut db = MtimeDb::default();
    db.begin_resume(ResumeList {
        mergelist: vec![ResumeEntry {
            pkg_type: ResumePkgType::Ebuild,
            root: norm,
            cpv: "app-misc/ripgrep-14.1.1".into(),
            action: "merge".into(),
        }],
        favorites: vec!["@world".into()],
        myopts: BTreeMap::new(),
        binpkgs: None,
    });
    db.save(&dir).unwrap();
    let resumed_ctx = WeaveResumeContext::Resumed(Box::new(ResumedContext {
        db,
        favorites: vec!["@world".into()],
        original_myopts: BTreeMap::new(),
        preserved_binpkgs: None,
    }));
    let args_resume = parse_weave(&["weave", "--resume", "-a", "--color=never"]);
    let mut resume_q = String::new();
    let code3 = execute_empty_plan(
        &data,
        &empty_plan,
        &args_resume,
        &no_hooks,
        &ctx,
        &resumed_ctx,
        |q| {
            resume_q = q.to_owned();
            Ok(false)
        },
    )
    .unwrap();
    assert_eq!(code3, 0);
    assert!(resume_q.contains("Clear saved resume list?"), "{resume_q}");
    assert!(
        MtimeDb::load(&dir).unwrap().resume.is_some(),
        "declining --resume -a must keep mtimedb['resume'] intact"
    );

    let code4 = execute_empty_plan(
        &data,
        &empty_plan,
        &args_resume,
        &no_hooks,
        &ctx,
        &resumed_ctx,
        |_| Ok(true),
    )
    .unwrap();
    assert_eq!(code4, 0);
    assert!(
        MtimeDb::load(&dir).unwrap().resume.is_none(),
        "confirming --resume -a must clear mtimedb['resume']"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn matching_installed_world_atom_uses_pms_version_equality_and_glob_boundaries() {
    let mut data = sample_solver_data();
    data.vdb = VdbIndex::from_packages(vec![
        vdb_pkg("app-misc/foo-1.0-r0", "0", "gentoo"),
        vdb_pkg("app-misc/bar-1.0", "0", "gentoo"),
        vdb_pkg("app-misc/ten-10.0", "0", "gentoo"),
        vdb_pkg("app-misc/pre-1.0_pre1", "0", "gentoo"),
        vdb_pkg("app-misc/patch-1.0_p1", "0", "gentoo"),
    ]);

    // PMS `=` equality treats `1.0` and `1.0-r0` as identical in both directions.
    assert_eq!(
        matching_installed_world_atom(&data, "=app-misc/foo-1.0").as_deref(),
        Some("app-misc/foo")
    );
    assert_eq!(
        matching_installed_world_atom(&data, "=app-misc/bar-1.0-r0").as_deref(),
        Some("app-misc/bar")
    );
    assert_eq!(
        matching_installed_world_atom(&data, "=app-misc/foo-1.0-r1"),
        None
    );

    // PMS `=*` glob respects digit/suffix boundaries (`1*` != `10.0`, `1.0_p*` != `1.0_pre1`).
    assert_eq!(
        matching_installed_world_atom(&data, "=app-misc/foo-1*").as_deref(),
        Some("app-misc/foo")
    );
    assert_eq!(
        matching_installed_world_atom(&data, "=app-misc/ten-1*"),
        None
    );
    assert_eq!(
        matching_installed_world_atom(&data, "=app-misc/patch-1.0_p*").as_deref(),
        Some("app-misc/patch")
    );
    assert_eq!(
        matching_installed_world_atom(&data, "=app-misc/pre-1.0_p*"),
        None
    );
}
