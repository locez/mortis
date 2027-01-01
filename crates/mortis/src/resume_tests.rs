//! Unit tests for `resume` (`--resume`, cross-root filtering, live `mtimedb`
//! observer, and `--skipfirst` DAG cascade).

use mortis_plan::{ChangeKind, ExecItemReport, ExecSummary, PlannedAction, PlannedDep};

use super::*;

fn mk_action(cpv: &str, kind: ActionKind, deps: Vec<PlannedDep>) -> PlannedAction {
    PlannedAction {
        kind,
        change: ChangeKind::New,
        cpv: cpv.to_owned(),
        old_cpv: None,
        old_repo: None,
        slot: "0".to_owned(),
        subslot: None,
        repo: Some("test".to_owned()),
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
        deps,
    }
}

fn mk_entry(pkg_type: ResumePkgType, root: &str, cpv: &str) -> ResumeEntry {
    ResumeEntry {
        pkg_type,
        root: root.to_owned(),
        cpv: cpv.to_owned(),
        action: "merge".to_owned(),
    }
}

#[test]
fn solved_plan_cascade_skips_transitive_unmet_deps_but_keeps_vdb_satisfied() {
    let dep = |target_index, kind, satisfied_by_vdb| {
        vec![PlannedDep {
            target_index,
            kind,
            satisfied_by_vdb,
        }]
    };
    let plan = ResolvePlan {
        schema_version: SCHEMA_VERSION,
        status: ResolveStatus::Resolved,
        actions: vec![
            mk_action("dev-libs/a-1.0", ActionKind::Ebuild, vec![]),
            mk_action(
                "dev-libs/b-1.0",
                ActionKind::Ebuild,
                dep(0, DepEdgeKind::Rdepend, false),
            ),
            mk_action(
                "app-misc/c-1.0",
                ActionKind::Ebuild,
                dep(1, DepEdgeKind::Depend, false),
            ),
            mk_action(
                "app-misc/vdb-ok-1.0",
                ActionKind::Ebuild,
                dep(0, DepEdgeKind::Rdepend, true),
            ),
            mk_action("app-misc/indep-1.0", ActionKind::Binpkg, vec![]),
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

    let skipped = cascade_from_solved_plan(&plan, "dev-libs/a-1.0");
    assert!(skipped.contains("dev-libs/b-1.0"));
    assert!(skipped.contains("app-misc/c-1.0"));
    assert!(!skipped.contains("dev-libs/a-1.0"));
    assert!(!skipped.contains("app-misc/vdb-ok-1.0"));
    assert!(!skipped.contains("app-misc/indep-1.0"));
}

#[test]
fn resume_tracker_observer_updates_live_and_finalizes_failed_first_and_clear() {
    let dir = std::env::temp_dir().join(format!("mortis-resume-unit-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let norm = MtimeDb::normalize_root_str(&dir);

    let mut db = MtimeDb::default();
    db.begin_resume(ResumeList {
        mergelist: vec![
            mk_entry(ResumePkgType::Ebuild, &norm, "dev-libs/a-1.0"),
            mk_entry(ResumePkgType::Binary, &norm, "dev-libs/b-1.0"),
            mk_entry(ResumePkgType::Ebuild, &norm, "dev-libs/c-1.0"),
        ],
        favorites: vec!["@world".into()],
        myopts: BTreeMap::new(),
        binpkgs: None,
    });
    db.save(&dir).unwrap();

    let tracker = ResumeTracker::from_db(dir.clone(), db);
    let sink = tracker.observer_sink(None, None, ColorChoice::Never);
    let merged_a = ExecItemReport {
        kind: ActionKind::Ebuild,
        cpv: "dev-libs/a-1.0".into(),
        slot: "0".into(),
        outcome: ExecItemOutcome::Merged,
        barrier: false,
        log_path: None,
        elapsed_ms: 10,
        build_elapsed_ms: None,
        message: None,
    };
    sink.event(&mortis_exec::ExecEvent::MergeFinished { item: &merged_a });

    let live = MtimeDb::load(&dir).unwrap();
    let live_cpvs: Vec<&str> = live
        .resume
        .as_ref()
        .unwrap()
        .mergelist
        .iter()
        .map(|e| e.cpv.as_str())
        .collect();
    assert_eq!(live_cpvs, vec!["dev-libs/b-1.0", "dev-libs/c-1.0"]);

    MtimeDb::update_locked(&dir, |disk| {
        disk.preserved.insert(
            "ldpath".to_owned(),
            serde_json::json!({"/usr/lib64": 123456}),
        );
    })
    .unwrap();
    let merged_b = ExecItemReport {
        cpv: "dev-libs/b-1.0".into(),
        ..merged_a.clone()
    };
    sink.event(&mortis_exec::ExecEvent::MergeFinished { item: &merged_b });
    let after_obs = MtimeDb::load(&dir).unwrap();
    assert_eq!(
        after_obs.preserved.get("ldpath"),
        Some(&serde_json::json!({"/usr/lib64": 123456}))
    );

    let report = ExecReport {
        schema_version: SCHEMA_VERSION,
        dry_run: false,
        items: vec![
            merged_a,
            merged_b,
            ExecItemReport {
                kind: ActionKind::Ebuild,
                cpv: "dev-libs/c-1.0".into(),
                slot: "0".into(),
                outcome: ExecItemOutcome::Failed,
                barrier: false,
                log_path: None,
                elapsed_ms: 5,
                build_elapsed_ms: None,
                message: Some("boom".into()),
            },
        ],
        summary: ExecSummary {
            merged: 2,
            failed: 1,
            ..ExecSummary::default()
        },
        aborted: false,
        elogs: Vec::new(),
        protected_files: Vec::new(),
        preserved_libs: Vec::new(),
        world_notices: Vec::new(),
        recorded_world: Vec::new(),
        deselected_world: Vec::new(),
    };
    tracker.finalize(&report, ColorChoice::Never);
    let after_fail = MtimeDb::load(&dir).unwrap();
    let fail_cpvs: Vec<&str> = after_fail
        .resume
        .as_ref()
        .unwrap()
        .mergelist
        .iter()
        .map(|e| e.cpv.as_str())
        .collect();
    assert_eq!(fail_cpvs, vec!["dev-libs/c-1.0"]);
    assert_eq!(
        after_fail.preserved.get("ldpath"),
        Some(&serde_json::json!({"/usr/lib64": 123456}))
    );

    let ok_report = ExecReport {
        items: Vec::new(),
        summary: ExecSummary::default(),
        ..report
    };
    tracker.finalize(&ok_report, ColorChoice::Never);
    let after_ok = MtimeDb::load(&dir).unwrap();
    assert!(after_ok.resume.is_none());
    assert_eq!(
        after_ok.preserved.get("ldpath"),
        Some(&serde_json::json!({"/usr/lib64": 123456}))
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn mixed_ebuild_binary_resume_excludes_ebuild_from_usepkg_and_getbinpkg() {
    let data = SolverData {
        config: Default::default(),
        repos: Default::default(),
        vdb: Default::default(),
        binpkgs: Default::default(),
    };
    let mut args = match crate::args::parse(["--resume"].into_iter().map(Into::into)).unwrap() {
        crate::args::Command::Weave(w) => w,
        other => panic!("expected Weave, got {other:?}"),
    };
    args.request.binpkg.usepkg = true;
    args.request.binpkg.getbinpkg = true;
    args.request.selection.usepkg_include = vec!["dev-libs/*".into(), "=dev-libs/src-1.0".into()];
    args.request.selection.getbinpkg_include = vec!["=dev-libs/src-1.0 dev-libs/*".into()];
    args.request.upgrade.deep = true;
    args.request.upgrade.deep_limit = Some(2);

    let entries = vec![
        mk_entry(ResumePkgType::Ebuild, "/", "dev-libs/src-1.0"),
        mk_entry(ResumePkgType::Binary, "/", "dev-libs/bin-1.0"),
    ];
    let req = build_resume_resolve_request(&data, &entries, &[], &args, &[]);
    assert!(
        req.selection
            .usepkg_exclude
            .contains(&"=dev-libs/src-1.0".to_owned())
    );
    assert!(
        req.selection
            .getbinpkg_exclude
            .contains(&"=dev-libs/src-1.0".to_owned())
    );
    assert_eq!(req.selection.usepkg_include, vec!["dev-libs/*"]);
    assert_eq!(req.selection.getbinpkg_include, vec!["dev-libs/*"]);
    assert!(!req.upgrade.deep && req.upgrade.deep_limit.is_none());
}

#[test]
fn filter_mergelist_for_root_drops_cross_root_entries() {
    let entries = vec![
        mk_entry(ResumePkgType::Ebuild, "/", "dev-libs/host-1.0"),
        mk_entry(ResumePkgType::Ebuild, "/mnt/stage3/", "dev-libs/stage3-1.0"),
        mk_entry(
            ResumePkgType::Binary,
            "/mnt/stage3",
            "dev-libs/stage3-bin-1.0",
        ),
        ResumeEntry {
            pkg_type: ResumePkgType::Ebuild,
            root: "/mnt/stage3/".into(),
            cpv: "dev-libs/nomerge-1.0".into(),
            action: "nomerge".into(),
        },
    ];
    let (kept_host, skipped_host) = filter_mergelist_for_root(&entries, "/");
    assert_eq!(kept_host.len(), 1);
    assert_eq!(kept_host[0].cpv, "dev-libs/host-1.0");
    assert_eq!(skipped_host, 2);

    let (kept_stage3, skipped_stage3) = filter_mergelist_for_root(&entries, "/mnt/stage3/");
    assert_eq!(kept_stage3.len(), 2);
    assert_eq!(kept_stage3[0].cpv, "dev-libs/stage3-1.0");
    assert_eq!(kept_stage3[1].cpv, "dev-libs/stage3-bin-1.0");
    assert_eq!(skipped_stage3, 1);
}

#[test]
fn observer_sink_transient_error_keeps_mem_and_finalize_retries_and_finalize_on_err_promotes() {
    let dir = std::env::temp_dir().join(format!("mortis-resume-e07-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let norm = MtimeDb::normalize_root_str(&dir);

    let mut db = MtimeDb::default();
    db.begin_resume(ResumeList {
        mergelist: vec![
            mk_entry(ResumePkgType::Ebuild, &norm, "dev-libs/x-1.0"),
            mk_entry(ResumePkgType::Ebuild, &norm, "dev-libs/a-1.0"),
            mk_entry(ResumePkgType::Ebuild, &norm, "dev-libs/b-1.0"),
        ],
        favorites: vec!["@world".into()],
        myopts: BTreeMap::new(),
        binpkgs: None,
    });
    db.save(&dir).unwrap();

    let tracker = ResumeTracker::from_db(dir.clone(), db);
    let sink = tracker.observer_sink(None, None, ColorChoice::Never);

    // Simulate transient I/O failure during observer_sink by replacing `var/cache/edb`
    // with a regular file temporarily (works even if tests run as root!).
    let edb_dir = dir.join("var/cache/edb");
    let edb_bak = dir.join("var/cache/edb.bak");
    std::fs::rename(&edb_dir, &edb_bak).unwrap();
    std::fs::write(&edb_dir, b"blocker").unwrap();

    let merged_b = ExecItemReport {
        kind: ActionKind::Ebuild,
        cpv: "dev-libs/b-1.0".into(),
        slot: "0".into(),
        outcome: ExecItemOutcome::Merged,
        barrier: false,
        log_path: None,
        elapsed_ms: 5,
        build_elapsed_ms: None,
        message: None,
    };
    sink.event(&mortis_exec::ExecEvent::MergeFinished { item: &merged_b });
    // In-memory state must NOT drop `dev-libs/b-1.0` when disk update failed!
    assert!(
        tracker.disk_dirty.load(Ordering::Acquire),
        "transient observer_sink failure must mark disk_dirty"
    );
    {
        let guard = tracker.db.lock().unwrap();
        assert_eq!(guard.resume.as_ref().unwrap().mergelist.len(), 3);
    }

    // Observe `dev-libs/a-1.0` failing a build.
    sink.event(&mortis_exec::ExecEvent::BuildFinished {
        cpv: "dev-libs/a-1.0",
        ok: false,
        elapsed_ms: 10,
    });

    // Restore writable `var/cache/edb` and invoke `finalize_on_err` (e.g. finalize_wave Err).
    std::fs::remove_file(&edb_dir).unwrap();
    std::fs::rename(&edb_bak, &edb_dir).unwrap();
    tracker.finalize_on_err(ColorChoice::Never);

    let persisted = MtimeDb::load(&dir).unwrap();
    let cpvs: Vec<&str> = persisted
        .resume
        .as_ref()
        .unwrap()
        .mergelist
        .iter()
        .map(|e| e.cpv.as_str())
        .collect();
    assert_eq!(
        cpvs,
        vec!["dev-libs/a-1.0", "dev-libs/x-1.0"],
        "finalize_on_err must flush retried merged b-1.0 and promote failed a-1.0 to index 0"
    );
    assert!(!tracker.disk_dirty.load(Ordering::Acquire));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn two_resume_select_n_overridden_by_select_y_stays_not_oneshot() {
    let parse_weave = |argv: &[&str]| match crate::args::parse(argv.iter().map(Into::into)).unwrap()
    {
        crate::args::Command::Weave(w) => w,
        other => panic!("expected Weave, got {other:?}"),
    };
    let mut cfg = mortis_store::config::PortageConfig::default();
    cfg.vars
        .insert("EMERGE_DEFAULT_OPTS".to_owned(), "--oneshot".to_owned());

    // 1. Portage wrote `mtimedb["resume"]["myopts"] = {"--select": "n"}`.
    //    User runs `mortis weave --resume --select=y`, fails mid-wave, and saves `myopts`.
    let portage_myopts = BTreeMap::from([("--select".to_owned(), serde_json::json!("n"))]);
    let mut first = crate::default_opts::replay_weave_defaults(
        &parse_weave(&["weave", "--resume", "--select=y"]),
        &cfg,
        false,
    );
    opts::restore_myopts(&mut first, &portage_myopts);
    assert!(!first.request.selection.oneshot && !first.exec.oneshot);

    let persisted = merge_resumed_myopts(portage_myopts.clone(), &first);
    assert!(
        !persisted.contains_key("--select"),
        "stale --select must not survive merge_resumed_myopts: {persisted:?}"
    );
    assert_eq!(persisted.get("--oneshot"), Some(&serde_json::json!("n")));

    // Second `mortis weave --resume` (even with `EMERGE_DEFAULT_OPTS="--oneshot"`)
    // MUST stay `oneshot == false` so `@selected` recording is preserved.
    let mut second = crate::default_opts::replay_weave_defaults(
        &parse_weave(&["weave", "--resume"]),
        &cfg,
        false,
    );
    opts::restore_myopts(&mut second, &persisted);
    assert!(!second.request.selection.oneshot && !second.exec.oneshot);

    // 2. Without `--select=y`, `{"--select": "n"}` canonicalizes cleanly to `{"--oneshot": true}`.
    let mut keep_oneshot = parse_weave(&["weave", "--resume"]);
    opts::restore_myopts(&mut keep_oneshot, &portage_myopts);
    assert!(keep_oneshot.request.selection.oneshot && keep_oneshot.exec.oneshot);
    let kept_myopts = merge_resumed_myopts(portage_myopts, &keep_oneshot);
    assert!(!kept_myopts.contains_key("--select"));
    assert_eq!(kept_myopts.get("--oneshot"), Some(&serde_json::json!(true)));

    // 3. `{"--select": "y"}` from Portage preserves explicit non-oneshot across `--resume`,
    //    while explicit `--resume -1` still overrides it to `{"--oneshot": true}`.
    let select_y = BTreeMap::from([("--select".to_owned(), serde_json::json!("y"))]);
    let mut res_y = crate::default_opts::replay_weave_defaults(
        &parse_weave(&["weave", "--resume"]),
        &cfg,
        false,
    );
    opts::restore_myopts(&mut res_y, &select_y);
    assert!(!res_y.request.selection.oneshot && !res_y.exec.oneshot);
    let persisted_y = merge_resumed_myopts(select_y.clone(), &res_y);
    assert!(!persisted_y.contains_key("--select"));
    assert_eq!(persisted_y.get("--oneshot"), Some(&serde_json::json!("n")));

    let mut res_1 = parse_weave(&["weave", "--resume", "-1"]);
    opts::restore_myopts(&mut res_1, &select_y);
    let persisted_1 = merge_resumed_myopts(select_y, &res_1);
    assert!(!persisted_1.contains_key("--select"));
    assert_eq!(persisted_1.get("--oneshot"), Some(&serde_json::json!(true)));
}
