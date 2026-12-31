//! Hardening contract regression tests for S-01 (`FetchManifest`), D-14
//! (`ResolveRequest`), and D-19 (`DepcleanPlan`, `ResolvePlan::from_json`,
//! `FetchReport::from_json`, `ExecOptions::validate`).

use mortis_plan::{
    ActionKind, ChangeKind, ConflictReason, ConflictReport, DepEdgeKind, DepcleanEntry,
    DepcleanPlan, ExecOptions, FetchManifest, FetchReport, GraphPolicy, ItemKind, ItemReport,
    NomergeDep, NomergeNode, NomergeTarget, Outcome, PlanError, PlannedAction, PlannedDep,
    ResolvePlan, ResolveRequest, ResolveStats, ResolveStatus, SCHEMA_VERSION, SelectionPolicy,
    UpgradePolicy,
};

fn sample_action(cpv: &str, deps: Vec<usize>) -> PlannedAction {
    PlannedAction {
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
        ebuild_path: None,
        deps: deps
            .into_iter()
            .map(|target_index| PlannedDep {
                target_index,
                kind: DepEdgeKind::Rdepend,
                satisfied_by_vdb: false,
            })
            .collect(),
    }
}

fn sample_conflict() -> ConflictReport {
    ConflictReport {
        reason: ConflictReason::Missing,
        summary: "missing dep".into(),
        explanation: "cannot find cat/missing".into(),
        hints: Vec::new(),
        config_fixes: Vec::new(),
        config_changes: Vec::new(),
        has_unfixable_conjunctive: false,
        withheld_license_conflict: false,
        license_alternatives: Vec::new(),
    }
}

fn sample_resolved_plan(
    actions: Vec<PlannedAction>,
    nomerge_nodes: Vec<NomergeNode>,
) -> ResolvePlan {
    ResolvePlan {
        schema_version: SCHEMA_VERSION,
        status: ResolveStatus::Resolved,
        actions,
        nomerge_nodes,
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
    }
}

fn sample_depclean_entry(
    cpv: &str,
    subslot: Option<&str>,
    defined_phases: &[&str],
    deps: Option<Vec<usize>>,
) -> DepcleanEntry {
    DepcleanEntry {
        cpv: cpv.into(),
        slot: "0".into(),
        subslot: subslot.map(str::to_owned),
        repo: "gentoo".into(),
        protected_versions: Vec::new(),
        omitted_versions: Vec::new(),
        size_bytes: 1024,
        defined_phases: defined_phases.iter().map(|&s| s.to_owned()).collect(),
        deps,
    }
}

fn sample_depclean_plan(remove: Vec<DepcleanEntry>) -> DepcleanPlan {
    DepcleanPlan {
        schema_version: SCHEMA_VERSION,
        remove,
        protected: Vec::new(),
        deselect_atoms: Vec::new(),
        installed_count: 10,
        world_count: 1,
        system_count: 1,
        profile_count: 1,
        required_count: 6,
        total_size_bytes: 4096,
        warnings: Vec::new(),
        elapsed_ms: 5,
    }
}

#[test]
fn fetch_manifest_rejects_unsafe_distfile_filenames_and_binpkg_paths() {
    let base_manifest = |dist_name: &str, bin_path: &str| {
        serde_json::json!({
            "schema_version": 1,
            "settings": {"distdir": "/var/cache/distfiles", "pkgdir": "/var/cache/binpkgs"},
            "distfiles": [{
                "filename": dist_name,
                "uris": ["https://example.org/a.tar.gz"]
            }],
            "binpkgs": [{
                "cpv": "dev-libs/a-1.0",
                "binhost": "main",
                "uris": ["https://example.org/dev-libs/a/a-1.0-1.gpkg.tar"],
                "path": bin_path
            }]
        })
        .to_string()
    };

    assert!(
        FetchManifest::from_json(&base_manifest("a.tar.gz", "dev-libs/a/a-1.0-1.gpkg.tar")).is_ok()
    );
    assert!(FetchManifest::from_json(&base_manifest("a.tar.gz", "a-1.0.gpkg.tar")).is_ok());

    for bad_dist in [
        "",
        ".",
        "..",
        "sub/a.tar.gz",
        "/etc/passwd",
        "../pwn.tar.gz",
        "sub\\a.tar.gz",
        "bad\0name.tar.gz",
    ] {
        let json = base_manifest(bad_dist, "dev-libs/a/a-1.0-1.gpkg.tar");
        assert!(
            matches!(FetchManifest::from_json(&json), Err(PlanError::Source(_))),
            "expected distfile rejection for {bad_dist:?}"
        );
    }

    for bad_bin in [
        "",
        "/etc/cron.d/pwn",
        "../etc/cron.d/pwn",
        "dev-libs/../../etc/cron.d/pwn",
        "./dev-libs/a-1.gpkg.tar",
        "dev-libs/./a-1.gpkg.tar",
        "dev-libs/a/.",
        "dev-libs//a-1.gpkg.tar",
        "dev-libs/a/",
        "dev-libs\\a-1.gpkg.tar",
        "dev-libs/a\0b.gpkg.tar",
    ] {
        let json = base_manifest("a.tar.gz", bad_bin);
        assert!(
            matches!(FetchManifest::from_json(&json), Err(PlanError::Source(_))),
            "expected binpkg path rejection for {bad_bin:?}"
        );
    }

    // Valid optional `base_dir` round-trips cleanly and omits when `None`.
    let default_m =
        FetchManifest::from_json(&base_manifest("a.tar.gz", "dev-libs/a/a-1.0-1.gpkg.tar"))
            .unwrap();
    assert_eq!(default_m.binpkgs[0].base_dir, None);
    assert!(
        !serde_json::to_string(&default_m)
            .unwrap()
            .contains("base_dir")
    );

    let with_base = |base_dir: &str| {
        serde_json::json!({
            "schema_version": 1,
            "settings": {"distdir": "/var/cache/distfiles", "pkgdir": "/var/cache/binpkgs"},
            "distfiles": [],
            "binpkgs": [{
                "cpv": "dev-libs/a-1.0",
                "binhost": "main",
                "uris": ["https://example.org/dev-libs/a/a-1.0-1.gpkg.tar"],
                "path": "dev-libs/a/a-1.0-1.gpkg.tar",
                "base_dir": base_dir
            }]
        })
        .to_string()
    };
    let ok_base = FetchManifest::from_json(&with_base("/var/cache/binhost/main")).unwrap();
    assert_eq!(
        ok_base.binpkgs[0].base_dir.as_deref(),
        Some(std::path::Path::new("/var/cache/binhost/main"))
    );
    for bad_base in [
        "",
        "relative/dir",
        ".",
        "..",
        "/var/cache/../etc",
        "/var/cache/./binhost",
        "/var/cache/bad\0dir",
    ] {
        assert!(
            matches!(
                FetchManifest::from_json(&with_base(bad_base)),
                Err(PlanError::Source(_))
            ),
            "expected binpkg base_dir rejection for {bad_base:?}"
        );
    }
}

#[test]
fn resolve_request_filters_and_d14_fields_round_trip() {
    let legacy: ResolveRequest =
        serde_json::from_str(r#"{"targets":["@world"],"update":true}"#).unwrap();
    assert!(legacy.selection.exclude.is_empty());
    assert!(legacy.selection.usepkg_exclude.is_empty());
    assert!(legacy.selection.usepkg_include.is_empty());
    assert!(legacy.selection.getbinpkg_exclude.is_empty());
    assert!(legacy.selection.getbinpkg_include.is_empty());
    assert_eq!(legacy.selection.usepkg_exclude_live, None);
    assert!(!legacy.graph.verbose_conflicts);
    assert!(!legacy.upgrade.changed_deps);
    assert_eq!(legacy.graph.complete_graph, None);
    assert_eq!(legacy.selection.selective, None);

    let legacy_val = serde_json::to_value(&legacy).unwrap();
    for key in [
        "exclude",
        "usepkg_exclude",
        "usepkg_include",
        "getbinpkg_exclude",
        "getbinpkg_include",
        "usepkg_exclude_live",
        "verbose_conflicts",
        "changed_deps",
        "complete_graph",
        "selective",
    ] {
        assert!(legacy_val.get(key).is_none(), "expected {key} omitted");
    }

    let req = ResolveRequest {
        targets: vec!["@world".into()],
        upgrade: UpgradePolicy {
            changed_deps: true,
            ..Default::default()
        },
        graph: GraphPolicy {
            complete_graph: Some(true),
            verbose_conflicts: true,
            ..Default::default()
        },
        selection: SelectionPolicy {
            selective: Some(false),
            exclude: vec!["dev-lang/rust".into()],
            usepkg_exclude: vec!["app-misc/foo".into()],
            usepkg_include: vec!["app-misc/*".into()],
            getbinpkg_exclude: vec!["dev-libs/bar".into()],
            getbinpkg_include: vec!["*/*".into()],
            usepkg_exclude_live: Some(true),
            ..Default::default()
        },
        ..ResolveRequest::default()
    };
    let json = serde_json::to_string(&req).unwrap();
    let val: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(val["changed_deps"], true);
    assert_eq!(val["complete_graph"], true);
    assert_eq!(val["selective"], false);
    let again: ResolveRequest = serde_json::from_str(&json).unwrap();
    assert_eq!(req, again);
}

#[test]
fn depclean_preserves_independent_removals_subslot_and_defined_phases() {
    // top(0) -> mid(2) -> base(3); solo(1) is independent of all three.
    let plan = sample_depclean_plan(vec![
        sample_depclean_entry("app-misc/top-1.0", Some("1"), &["prerm"], Some(vec![])),
        sample_depclean_entry("app-misc/solo-1.0", None, &["postrm"], Some(vec![])),
        sample_depclean_entry("dev-libs/mid-1.0", Some("2"), &[], Some(vec![0, 0])),
        sample_depclean_entry(
            "dev-libs/base-1.0",
            Some("3"),
            &["prerm", "postrm"],
            Some(vec![2]),
        ),
    ]);

    let json = serde_json::to_string(&plan).unwrap();
    let val: serde_json::Value = serde_json::from_str(&json).unwrap();
    // Explicit empty deps must be preserved on the wire (`[]`, not omitted).
    assert_eq!(val["remove"][0]["deps"], serde_json::json!([]));
    assert_eq!(val["remove"][1]["deps"], serde_json::json!([]));
    assert_eq!(val["remove"][2]["deps"], serde_json::json!([0, 0]));
    assert_eq!(DepcleanPlan::from_json(&json).unwrap(), plan);

    let rplan = plan.to_uninstall_resolve_plan();
    assert!(rplan.validate().is_ok());
    assert_eq!(
        ResolvePlan::from_json(&serde_json::to_string(&rplan).unwrap()).unwrap(),
        rplan
    );

    assert!(rplan.actions[0].deps.is_empty());
    assert_eq!(rplan.actions[0].subslot.as_deref(), Some("1"));
    assert_eq!(rplan.actions[0].defined_phases, vec!["prerm"]);

    // Independent entry has NO synthetic dependency on index 0!
    assert!(rplan.actions[1].deps.is_empty());
    assert_eq!(rplan.actions[1].defined_phases, vec!["postrm"]);

    // Duplicate index `0` deduplicated; `base` depends only on `mid(2)`.
    assert_eq!(
        rplan.actions[2].deps,
        vec![PlannedDep {
            target_index: 0,
            kind: DepEdgeKind::Rdepend,
            satisfied_by_vdb: false,
        }]
    );
    assert_eq!(
        rplan.actions[3].deps,
        vec![PlannedDep {
            target_index: 2,
            kind: DepEdgeKind::Rdepend,
            satisfied_by_vdb: false,
        }]
    );
    assert_eq!(rplan.actions[3].subslot.as_deref(), Some("3"));
    assert_eq!(rplan.actions[3].defined_phases, vec!["prerm", "postrm"]);
}

#[test]
fn depclean_from_json_validates_bounds_self_loops_and_cycles() {
    // Out-of-bounds dep index
    let oob = sample_depclean_plan(vec![sample_depclean_entry(
        "app-misc/a-1.0",
        None,
        &[],
        Some(vec![1]),
    )]);
    assert!(matches!(
        DepcleanPlan::from_json(&serde_json::to_string(&oob).unwrap()),
        Err(PlanError::Source(_))
    ));

    // Self-loop dep index
    let self_loop = sample_depclean_plan(vec![sample_depclean_entry(
        "app-misc/a-1.0",
        None,
        &[],
        Some(vec![0]),
    )]);
    assert!(matches!(
        DepcleanPlan::from_json(&serde_json::to_string(&self_loop).unwrap()),
        Err(PlanError::Source(_))
    ));

    // 2-node cycle
    let cyclic = sample_depclean_plan(vec![
        sample_depclean_entry("app-misc/a-1.0", None, &[], Some(vec![1])),
        sample_depclean_entry("app-misc/b-1.0", None, &[], Some(vec![0])),
    ]);
    assert!(matches!(
        DepcleanPlan::from_json(&serde_json::to_string(&cyclic).unwrap()),
        Err(PlanError::Source(_))
    ));
}

#[test]
fn resolve_plan_from_json_enforces_structural_invariants() {
    // 1. Resolved with conflict -> rejected
    let mut bad_resolved = sample_resolved_plan(vec![], vec![]);
    bad_resolved.conflict = Some(sample_conflict());
    assert!(matches!(
        ResolvePlan::from_json(&serde_json::to_string(&bad_resolved).unwrap()),
        Err(PlanError::Source(_))
    ));

    // 2. Unsat without conflict -> rejected
    let mut unsat_no_conflict = sample_resolved_plan(vec![], vec![]);
    unsat_no_conflict.status = ResolveStatus::Unsat;
    assert!(matches!(
        ResolvePlan::from_json(&serde_json::to_string(&unsat_no_conflict).unwrap()),
        Err(PlanError::Source(_))
    ));

    // 3. Unsat with actions -> rejected
    let mut unsat_with_actions =
        sample_resolved_plan(vec![sample_action("cat/a-1", vec![])], vec![]);
    unsat_with_actions.status = ResolveStatus::Unsat;
    unsat_with_actions.conflict = Some(sample_conflict());
    assert!(matches!(
        ResolvePlan::from_json(&serde_json::to_string(&unsat_with_actions).unwrap()),
        Err(PlanError::Source(_))
    ));

    // 4. Out-of-bounds action target_index -> rejected
    let oob_action = sample_resolved_plan(vec![sample_action("cat/a-1", vec![5])], vec![]);
    assert!(matches!(
        ResolvePlan::from_json(&serde_json::to_string(&oob_action).unwrap()),
        Err(PlanError::Source(_))
    ));

    // 5. Action self-loop -> rejected
    let self_action = sample_resolved_plan(vec![sample_action("cat/a-1", vec![0])], vec![]);
    assert!(matches!(
        ResolvePlan::from_json(&serde_json::to_string(&self_action).unwrap()),
        Err(PlanError::Source(_))
    ));

    // 6. Action cycle (3-node) -> rejected
    let cyclic_actions = sample_resolved_plan(
        vec![
            sample_action("cat/a-1", vec![1]),
            sample_action("cat/b-1", vec![2]),
            sample_action("cat/c-1", vec![0]),
        ],
        vec![],
    );
    assert!(matches!(
        ResolvePlan::from_json(&serde_json::to_string(&cyclic_actions).unwrap()),
        Err(PlanError::Source(_))
    ));

    // 7. Out-of-bounds NomergeTarget::Action and NomergeTarget::Nomerge -> rejected
    let mk_nomerge = |cpv: &str, target: NomergeTarget| NomergeNode {
        cpv: cpv.into(),
        slot: "0".into(),
        subslot: None,
        repo: "gentoo".into(),
        in_world: false,
        in_system: false,
        deps: vec![NomergeDep {
            target,
            kind: DepEdgeKind::Rdepend,
            vdb_only: false,
        }],
    };
    let oob_nm_act = sample_resolved_plan(
        vec![],
        vec![mk_nomerge("cat/p-1", NomergeTarget::Action(0))],
    );
    assert!(matches!(
        ResolvePlan::from_json(&serde_json::to_string(&oob_nm_act).unwrap()),
        Err(PlanError::Source(_))
    ));

    let oob_nm_nm = sample_resolved_plan(
        vec![],
        vec![mk_nomerge("cat/p-1", NomergeTarget::Nomerge(2))],
    );
    assert!(matches!(
        ResolvePlan::from_json(&serde_json::to_string(&oob_nm_nm).unwrap()),
        Err(PlanError::Source(_))
    ));

    // 8. Nomerge self-loop and 2-node cycle -> rejected
    let self_nm = sample_resolved_plan(
        vec![],
        vec![mk_nomerge("cat/p-1", NomergeTarget::Nomerge(0))],
    );
    assert!(matches!(
        ResolvePlan::from_json(&serde_json::to_string(&self_nm).unwrap()),
        Err(PlanError::Source(_))
    ));

    let cyc_nm = sample_resolved_plan(
        vec![],
        vec![
            mk_nomerge("cat/p1-1", NomergeTarget::Nomerge(1)),
            mk_nomerge("cat/p2-1", NomergeTarget::Nomerge(0)),
        ],
    );
    assert!(matches!(
        ResolvePlan::from_json(&serde_json::to_string(&cyc_nm).unwrap()),
        Err(PlanError::Source(_))
    ));
}

#[test]
fn fetch_report_from_json_and_exec_options_validate() {
    let report = FetchReport {
        schema_version: SCHEMA_VERSION,
        items: vec![ItemReport {
            kind: ItemKind::Distfile,
            name: "foo-1.0.tar.gz".into(),
            path: "/var/cache/distfiles/foo-1.0.tar.gz".into(),
            outcome: Outcome::Fetched,
            bytes: 1234,
            uri: Some("https://example.org/foo-1.0.tar.gz".into()),
            message: None,
        }],
    };
    let json = serde_json::to_string(&report).unwrap();
    assert_eq!(FetchReport::from_json(&json).unwrap(), report);
    assert_eq!(
        FetchReport::from_json(r#"{"schema_version":1}"#).unwrap(),
        FetchReport {
            schema_version: SCHEMA_VERSION,
            items: Vec::new(),
        }
    );
    assert!(matches!(
        FetchReport::from_json(r#"{"schema_version":7,"items":[]}"#),
        Err(PlanError::Schema { found: 7 })
    ));
    assert!(matches!(
        FetchReport::from_json("not json"),
        Err(PlanError::Json(_))
    ));

    // ExecOptions::validate
    assert!(ExecOptions::default().validate().is_ok());
    assert!(
        ExecOptions {
            jobs: 4,
            fetch_jobs: 2,
            per_host: 1,
            load_average: Some(8.5),
            ..ExecOptions::default()
        }
        .validate()
        .is_ok()
    );

    for bad in [
        ExecOptions {
            jobs: 0,
            ..ExecOptions::default()
        },
        ExecOptions {
            fetch_jobs: 0,
            ..ExecOptions::default()
        },
        ExecOptions {
            per_host: 0,
            ..ExecOptions::default()
        },
        ExecOptions {
            load_average: Some(0.0),
            ..ExecOptions::default()
        },
        ExecOptions {
            load_average: Some(-0.0),
            ..ExecOptions::default()
        },
        ExecOptions {
            load_average: Some(-1.5),
            ..ExecOptions::default()
        },
        ExecOptions {
            load_average: Some(f64::NAN),
            ..ExecOptions::default()
        },
        ExecOptions {
            load_average: Some(f64::INFINITY),
            ..ExecOptions::default()
        },
        ExecOptions {
            load_average: Some(f64::NEG_INFINITY),
            ..ExecOptions::default()
        },
    ] {
        assert!(
            matches!(bad.validate(), Err(PlanError::Source(_))),
            "expected invalid ExecOptions: {bad:?}"
        );
    }
}
