//! Pure-Rust unit & integration tests for VDB-only safe `depclean`
//! (`Engine::depclean_loaded` / `Engine::depclean`).

mod common;

use common::EcoBuilder;
use mortis_plan::{ActionKind, DepEdgeKind, DepcleanRequest, PlannedDep};
use mortis_solver::{Engine, SolverConfig};

fn removed_cpvs(plan: &mortis_plan::DepcleanPlan) -> Vec<&str> {
    plan.remove.iter().map(|e| e.cpv.as_str()).collect()
}

#[test]
fn whole_system_orphan_removal_and_with_bdeps_toggle() {
    let mut eco = EcoBuilder::new();
    eco.vdb("app-misc/app-1.0")
        .rdepend("dev-libs/runtime")
        .bdepend("dev-build/tool")
        .depend("dev-libs/hdr");
    eco.vdb("dev-libs/runtime-1.0");
    eco.vdb("dev-build/tool-1.0");
    eco.vdb("dev-libs/hdr-1.0");
    eco.vdb("app-misc/orphan-1.0");
    eco.world(&["app-misc/app"]);
    let data = eco.build();

    // Default `with_bdeps: None` behaves like `--with-bdeps=y`: keeps DEPEND/BDEPEND.
    let plan_y =
        Engine::depclean_loaded(&data.config, &data.vdb, &DepcleanRequest::default()).unwrap();
    assert_eq!(removed_cpvs(&plan_y), ["app-misc/orphan-1.0"]);
    assert_eq!(plan_y.installed_count, 5);
    assert_eq!(plan_y.world_count, 1);
    assert_eq!(plan_y.required_count, 4);

    // `--with-bdeps=n` drops DEPEND and BDEPEND, removing tool + hdr + orphan.
    let plan_n = Engine::depclean_loaded(
        &data.config,
        &data.vdb,
        &DepcleanRequest {
            with_bdeps: Some(false),
            ..DepcleanRequest::default()
        },
    )
    .unwrap();
    let mut got_n = removed_cpvs(&plan_n);
    got_n.sort();
    assert_eq!(
        got_n,
        [
            "app-misc/orphan-1.0",
            "dev-build/tool-1.0",
            "dev-libs/hdr-1.0"
        ]
    );
    assert_eq!(plan_n.required_count, 2);
}

#[test]
fn multi_slot_cleanup_keeps_highest_and_reports_omitted_and_protected() {
    let mut eco = EcoBuilder::new();
    eco.vdb("app-misc/builder-1.0")
        .rdepend("dev-build/autoconf");
    eco.vdb("dev-build/autoconf-2.72-r7").slot("2.72");
    eco.vdb("dev-build/autoconf-2.73-r2").slot("2.73");
    eco.vdb("dev-lang/python-3.12.7").slot("3.12");
    eco.vdb("dev-lang/python-3.13.2").slot("3.13");
    eco.world(&["app-misc/builder"]);
    let data = eco.build();

    // Unslotted `dev-build/autoconf` keeps 2.73-r2 and removes 2.72-r7 with `omitted: ["2.73-r2"]`.
    // Excluding `=dev-lang/python-3.13.2` protects 3.13.2 and marks it in `protected_versions` for 3.12.7.
    let plan = Engine::depclean_loaded(
        &data.config,
        &data.vdb,
        &DepcleanRequest {
            exclude: vec!["=dev-lang/python-3.13.2".into()],
            ..DepcleanRequest::default()
        },
    )
    .unwrap();
    let autoconf = plan
        .remove
        .iter()
        .find(|e| e.cpv == "dev-build/autoconf-2.72-r7")
        .expect("old autoconf slot removed");
    assert!(autoconf.protected_versions.is_empty());
    assert_eq!(autoconf.omitted_versions, ["2.73-r2"]);

    let py312 = plan
        .remove
        .iter()
        .find(|e| e.cpv == "dev-lang/python-3.12.7")
        .expect("old python slot removed");
    assert_eq!(py312.protected_versions, ["3.13.2"]);
    assert!(py312.omitted_versions.is_empty());
    assert!(!removed_cpvs(&plan).contains(&"dev-lang/python-3.13.2"));
}

#[test]
fn any_of_prefers_already_kept_branch_before_leftmost_vdb_branch() {
    let mut eco = EcoBuilder::new();
    // `app` wants `|| ( dev-libs/alt-a dev-libs/alt-b )`.
    // `other` unconditionally requires `dev-libs/alt-b`.
    // Because unconditional deps settle before `|| ( )`, `alt-b` is already kept
    // so `alt-a` is cleaned instead of kept unnecessarily!
    eco.vdb("app-misc/app-1.0")
        .rdepend("|| ( dev-libs/alt-a dev-libs/alt-b )");
    eco.vdb("app-misc/other-1.0").rdepend("dev-libs/alt-b");
    eco.vdb("dev-libs/alt-a-1.0");
    eco.vdb("dev-libs/alt-b-1.0");
    // Unsatisfied by kept: `app2` wants `|| ( dev-libs/left dev-libs/right )` -> keeps leftmost (`left`).
    eco.vdb("app-misc/app2-1.0")
        .rdepend("|| ( dev-libs/left dev-libs/right )");
    eco.vdb("dev-libs/left-1.0");
    eco.vdb("dev-libs/right-1.0");
    eco.world(&["app-misc/app", "app-misc/other", "app-misc/app2"]);
    let data = eco.build();

    let plan =
        Engine::depclean_loaded(&data.config, &data.vdb, &DepcleanRequest::default()).unwrap();
    let mut got = removed_cpvs(&plan);
    got.sort();
    assert_eq!(got, ["dev-libs/alt-a-1.0", "dev-libs/right-1.0"]);
}

#[test]
fn targeted_removal_deselects_world_and_reports_protected_reverse_deps() {
    let mut eco = EcoBuilder::new();
    eco.vdb("app-misc/leaf-1.0");
    eco.vdb("app-misc/parent-1.0")
        .rdepend(">=dev-libs/shared-1.0");
    eco.vdb("dev-libs/shared-1.0");
    eco.vdb("app-misc/untargeted-orphan-1.0");
    eco.world(&["app-misc/leaf", "app-misc/parent", "dev-libs/shared"]);
    let data = eco.build();

    // Targeted removal of bare name `leaf` (in @world) + `dev-libs/shared` (pulled by parent)
    // + nonexistent target -> removes leaf (deselecting `app-misc/leaf`), refuses shared with
    // exact `pulled_by`, ignores untargeted orphan, and warns about nonexistent target.
    let plan = Engine::depclean_loaded(
        &data.config,
        &data.vdb,
        &DepcleanRequest {
            targets: vec![
                "leaf".into(),
                "dev-libs/shared".into(),
                "app-misc/missing".into(),
            ],
            deselect: true,
            ..DepcleanRequest::default()
        },
    )
    .unwrap();
    assert_eq!(removed_cpvs(&plan), ["app-misc/leaf-1.0"]);
    assert_eq!(plan.deselect_atoms, ["app-misc/leaf"]);
    assert_eq!(plan.protected.len(), 1);
    assert_eq!(plan.protected[0].cpv, "dev-libs/shared-1.0");
    assert!(
        plan.protected[0]
            .pulled_by
            .iter()
            .any(|r| { r.parent == "app-misc/parent-1.0" && r.atom == ">=dev-libs/shared-1.0" })
    );
    assert!(
        plan.warnings.iter().any(|w| w.contains("app-misc/missing")),
        "expected missing target warning: {:?}",
        plan.warnings
    );

    // With `--deselect=n`, targeted `@world` package `leaf` stays protected by `@selected`.
    let plan_no_desel = Engine::depclean_loaded(
        &data.config,
        &data.vdb,
        &DepcleanRequest {
            targets: vec!["app-misc/leaf".into()],
            deselect: false,
            ..DepcleanRequest::default()
        },
    )
    .unwrap();
    assert!(plan_no_desel.remove.is_empty());
    assert!(plan_no_desel.deselect_atoms.is_empty());
    assert_eq!(plan_no_desel.protected.len(), 1);
    assert!(
        plan_no_desel.protected[0]
            .pulled_by
            .iter()
            .any(|r| r.parent == "@selected" && r.atom == "app-misc/leaf")
    );
}

#[test]
fn empty_world_refuses_depclean_for_safety() {
    let mut eco = EcoBuilder::new();
    eco.vdb("sys-apps/coreutils-9.5");
    let data = eco.build();

    let err =
        Engine::depclean_loaded(&data.config, &data.vdb, &DepcleanRequest::default()).unwrap_err();
    assert!(
        err.to_string().contains("empty"),
        "expected empty @world safety error, got: {err}"
    );
}

#[test]
fn reverse_dependency_unmerge_order_and_resolve_plan_chaining() {
    let mut eco = EcoBuilder::new();
    eco.vdb("sys-apps/keep-1.0");
    // Orphan chain: top -> mid -> base (so unmerge order MUST be top, then mid, then base!).
    // Plus cycle inside clean_set: cyc-a RDEPEND cyc-b, cyc-b PDEPEND cyc-a -> breaks PDEPEND,
    // so cyc-a unmerges before cyc-b!
    eco.vdb("app-misc/top-1.0").rdepend("app-misc/mid");
    eco.vdb("app-misc/mid-1.0").idepend("app-misc/base");
    eco.vdb("app-misc/base-1.0");
    eco.vdb("app-misc/cyc-a-1.0").rdepend("app-misc/cyc-b");
    eco.vdb("app-misc/cyc-b-1.0").pdepend("app-misc/cyc-a");
    eco.world(&["sys-apps/keep"]);
    let data = eco.build();

    let plan =
        Engine::depclean_loaded(&data.config, &data.vdb, &DepcleanRequest::default()).unwrap();
    let order = removed_cpvs(&plan);
    let pos = |c: &str| order.iter().position(|&x| x == c).unwrap();
    assert!(pos("app-misc/top-1.0") < pos("app-misc/mid-1.0"));
    assert!(pos("app-misc/mid-1.0") < pos("app-misc/base-1.0"));
    assert!(pos("app-misc/cyc-a-1.0") < pos("app-misc/cyc-b-1.0"));

    // Verify `to_uninstall_resolve_plan` chains sequential Uninstall actions in exact order.
    let rplan = plan.to_uninstall_resolve_plan();
    assert!(rplan.is_resolved());
    assert_eq!(rplan.actions.len(), 5);
    for (i, action) in rplan.actions.iter().enumerate() {
        assert_eq!(action.kind, ActionKind::Uninstall);
        assert_eq!(action.cpv, order[i]);
        if i == 0 {
            assert!(action.deps.is_empty());
        } else {
            assert_eq!(
                action.deps,
                vec![PlannedDep {
                    target_index: i - 1,
                    kind: DepEdgeKind::Rdepend,
                    satisfied_by_vdb: false,
                }]
            );
        }
    }
}

#[test]
fn package_provided_and_exclude_semantics() {
    let mut eco = EcoBuilder::new();
    eco.config
        .package_provided
        .push("dev-libs/provided-1.0".into());
    eco.vdb("dev-libs/provided-1.0");
    eco.vdb("app-misc/keep-1.0");
    eco.vdb("app-misc/excl-1.0");
    eco.world(&["app-misc/keep", "dev-libs/provided"]);
    let data = eco.build();

    let plan = Engine::depclean_loaded(
        &data.config,
        &data.vdb,
        &DepcleanRequest {
            exclude: vec!["app-misc/excl".into()],
            ..DepcleanRequest::default()
        },
    )
    .unwrap();
    assert_eq!(removed_cpvs(&plan), ["dev-libs/provided-1.0"]);
}

/// Live read-only diagnostic test comparing `Engine::depclean` against host `/`
/// (run explicitly via `--ignored --nocapture` during parity oracle checks).
#[test]
#[ignore]
fn live_host_depclean_oracle_probe() {
    let engine = Engine::new(SolverConfig::default());
    for (label, with_bdeps) in [("default", None), ("no-bdeps", Some(false))] {
        let plan = engine
            .depclean(&DepcleanRequest {
                with_bdeps,
                ..DepcleanRequest::default()
            })
            .unwrap();
        let mut cpvs: Vec<&str> = plan.remove.iter().map(|e| e.cpv.as_str()).collect();
        cpvs.sort();
        eprintln!(
            "[{label}] elapsed={}ms installed={} world={} system={} profile={} req={} remove={}",
            plan.elapsed_ms,
            plan.installed_count,
            plan.world_count,
            plan.system_count,
            plan.profile_count,
            plan.required_count,
            plan.remove.len()
        );
        for c in cpvs {
            eprintln!("  {label}: {c}");
        }
    }
}
