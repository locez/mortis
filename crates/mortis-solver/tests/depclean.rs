//! Pure-Rust unit & integration tests for VDB-only safe `depclean`
//! (`Engine::depclean_loaded` / `Engine::depclean`).

mod common;

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use common::EcoBuilder;
use mortis_plan::{ActionKind, DepEdgeKind, DepcleanRequest, PlannedDep};
use mortis_solver::{Engine, SolverConfig};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn fresh_tmp(label: &str) -> PathBuf {
    let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "mortis-solver-depclean-{label}-{}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn removed_cpvs(plan: &mortis_plan::DepcleanPlan) -> Vec<&str> {
    plan.remove.iter().map(|e| e.cpv.as_str()).collect()
}

fn sorted_removed(eco: EcoBuilder, req: &DepcleanRequest) -> Vec<String> {
    let data = eco.build();
    let plan = Engine::depclean_loaded(&data.config, &data.vdb, req).unwrap();
    let mut out: Vec<String> = plan.remove.into_iter().map(|e| e.cpv).collect();
    out.sort();
    out
}

fn any_of_eco(
    app_rdepend: &str,
    keeper_rdepend: Option<&str>,
    pkgs: &[(&str, Option<&str>)],
) -> EcoBuilder {
    let mut eco = EcoBuilder::new();
    eco.vdb("app-misc/app-1.0").rdepend(app_rdepend);
    let mut world = vec!["app-misc/app"];
    if let Some(kdep) = keeper_rdepend {
        eco.vdb("app-misc/keeper-1.0").rdepend(kdep);
        world.push("app-misc/keeper");
    }
    for &(cpv, slot) in pkgs {
        let mut b = eco.vdb(cpv);
        if let Some(s) = slot {
            b.slot(s);
        }
    }
    eco.world(&world);
    eco
}

#[test]
fn whole_system_orphan_removal_and_with_bdeps_toggle() {
    let mut eco = EcoBuilder::new();
    eco.vdb("app-misc/app-1.0")
        .rdepend("dev-libs/runtime")
        .bdepend("dev-build/tool")
        .depend("dev-libs/hdr");
    eco.vdb("dev-libs/runtime-1.0").size(10_000);
    eco.vdb("dev-build/tool-1.0").size(20_000);
    eco.vdb("dev-libs/hdr-1.0").size(30_000);
    eco.vdb("app-misc/orphan-1.0").size(4_567);
    eco.world(&["app-misc/app"]);
    let data = eco.build();

    // Default `with_bdeps: None` behaves like `--with-bdeps=y`: keeps DEPEND/BDEPEND.
    let plan_y =
        Engine::depclean_loaded(&data.config, &data.vdb, &DepcleanRequest::default()).unwrap();
    assert_eq!(removed_cpvs(&plan_y), ["app-misc/orphan-1.0"]);
    assert_eq!(plan_y.installed_count, 5);
    assert_eq!(plan_y.world_count, 1);
    assert_eq!(plan_y.required_count, 4);
    assert_eq!(plan_y.remove[0].size_bytes, 4_567);
    assert_eq!(plan_y.total_size_bytes, 4_567);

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
    assert_eq!(plan_n.total_size_bytes, 54_567);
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
fn any_of_same_cpn_no_downgrade_and_ascending_upgrade_parity() {
    let def = DepcleanRequest::default();

    // (a) H4a-depclean-no-dynamic-deps regression: descending same-CPN `||`
    // MUST NOT downgrade to an already-kept older slot when the newer slot is
    // installed (Portage `dep_check.py:803`).
    let mut h4a = EcoBuilder::new();
    h4a.vdb("net-print/cups-2.4")
        .bdepend("|| ( >=dev-build/automake-1.19:1.19 >=dev-build/automake-1.18.1:1.18 )");
    h4a.vdb("sys-process/procps-4.0")
        .bdepend(">=dev-build/automake-1.18.1:1.18");
    h4a.vdb("dev-build/libtool-2.6")
        .rdepend(">=dev-build/automake-1.13:*");
    h4a.vdb("dev-build/automake-1.18.1-r1").slot("1.18");
    h4a.vdb("dev-build/automake-1.19").slot("1.19");
    h4a.vdb("dev-build/automake-1.20").slot("1.20");
    h4a.world(&["net-print/cups", "sys-process/procps", "dev-build/libtool"]);
    assert!(
        sorted_removed(
            h4a,
            &DepcleanRequest {
                dynamic_deps: false,
                ..DepcleanRequest::default()
            }
        )
        .is_empty(),
        "automake-1.19 must stay kept under --dynamic-deps=n"
    );

    // (b) Phase B2 ascending same-CPN with neither slot kept prefers higher
    // version (`foo:2`) and prunes older slot (`foo:1`).
    let foo_slots = [
        ("dev-libs/foo-1.0", Some("1")),
        ("dev-libs/foo-2.0", Some("2")),
    ];
    assert_eq!(
        sorted_removed(
            any_of_eco("|| ( dev-libs/foo:1 dev-libs/foo:2 )", None, &foo_slots),
            &def
        ),
        ["dev-libs/foo-1.0"]
    );

    // (c) Distinct-CPN already-kept preference is preserved (no intersecting CPN).
    assert_eq!(
        sorted_removed(
            any_of_eco(
                "|| ( dev-libs/alt-a dev-libs/alt-b )",
                Some("dev-libs/alt-b"),
                &[("dev-libs/alt-a-1.0", None), ("dev-libs/alt-b-1.0", None)],
            ),
            &def
        ),
        ["dev-libs/alt-a-1.0"]
    );

    // (d) Ascending `|| ( foo:1 foo:2 )` with `foo:1` ALREADY KEPT still
    // promotes higher-version `foo:2` (`has_upgrade && !has_downgrade`),
    // matching live Portage `dep_zapdeps`.
    assert!(
        sorted_removed(
            any_of_eco(
                "|| ( dev-libs/foo:1 dev-libs/foo:2 )",
                Some("dev-libs/foo:1"),
                &foo_slots,
            ),
            &def
        )
        .is_empty()
    );

    // Targeted depclean on `|| ( foo:1 foo:2 )`: targeting `foo:2` protects it,
    // while targeting `foo:1` removes it.
    assert!(
        sorted_removed(
            any_of_eco("|| ( dev-libs/foo:1 dev-libs/foo:2 )", None, &foo_slots),
            &DepcleanRequest {
                targets: vec!["dev-libs/foo:2".into()],
                ..DepcleanRequest::default()
            }
        )
        .is_empty()
    );
    assert_eq!(
        sorted_removed(
            any_of_eco("|| ( dev-libs/foo:1 dev-libs/foo:2 )", None, &foo_slots),
            &DepcleanRequest {
                targets: vec!["dev-libs/foo:1".into()],
                ..DepcleanRequest::default()
            }
        ),
        ["dev-libs/foo-1.0"]
    );

    // Chaining: because `app1`'s `|| ( foo:1 foo:2 )` promotes unkept `foo:2`
    // in Phase B2 (not falsely settled on kept `foo:1` in Phase B1), `foo:2`'s
    // dep `bar` expands and satisfies `app2`'s `|| ( alt-a bar )`, pruning `alt-a`.
    let mut chain = EcoBuilder::new();
    chain
        .vdb("app-misc/app1-1.0")
        .rdepend("|| ( dev-libs/foo:1 dev-libs/foo:2 )");
    chain
        .vdb("app-misc/app2-1.0")
        .rdepend("|| ( dev-libs/alt-a dev-libs/bar )");
    chain.vdb("app-misc/keeper-1.0").rdepend("dev-libs/foo:1");
    chain.vdb("dev-libs/foo-1.0").slot("1");
    chain
        .vdb("dev-libs/foo-2.0")
        .slot("2")
        .rdepend("dev-libs/bar");
    chain.vdb("dev-libs/bar-1.0");
    chain.vdb("dev-libs/alt-a-1.0");
    chain.world(&["app-misc/app1", "app-misc/app2", "app-misc/keeper"]);
    assert_eq!(sorted_removed(chain, &def), ["dev-libs/alt-a-1.0"]);
}

#[test]
fn any_of_multi_branch_and_mixed_cpn_ranking_parity() {
    let def = DepcleanRequest::default();

    // 3-branch same-CPN `|| ( foo:1 foo:3 foo:2 )` always selects `foo:3`.
    let three_foo = [
        ("dev-libs/foo-1.0", Some("1")),
        ("dev-libs/foo-2.0", Some("2")),
        ("dev-libs/foo-3.0", Some("3")),
    ];
    for (kept, expect_clean) in [
        (None, vec!["dev-libs/foo-1.0", "dev-libs/foo-2.0"]),
        (Some("dev-libs/foo:1"), vec!["dev-libs/foo-2.0"]),
        (Some("dev-libs/foo:2"), vec!["dev-libs/foo-1.0"]),
        (
            Some("dev-libs/foo:3"),
            vec!["dev-libs/foo-1.0", "dev-libs/foo-2.0"],
        ),
    ] {
        assert_eq!(
            sorted_removed(
                any_of_eco(
                    "|| ( dev-libs/foo:1 dev-libs/foo:3 dev-libs/foo:2 )",
                    kept,
                    &three_foo,
                ),
                &def,
            ),
            expect_clean,
            "3-branch same-CPN kept={kept:?}"
        );
    }

    // 3-branch mixed CPNs: verbatim pairwise promotion order matters!
    let foo_bar = [
        ("dev-libs/foo-1.0", Some("1")),
        ("dev-libs/foo-2.0", Some("2")),
        ("dev-libs/bar-1.0", None),
    ];
    for (expr, kept, expect_clean) in [
        (
            "|| ( dev-libs/foo:1 dev-libs/bar dev-libs/foo:2 )",
            None,
            vec!["dev-libs/bar-1.0", "dev-libs/foo-1.0"],
        ),
        (
            "|| ( dev-libs/foo:1 dev-libs/bar dev-libs/foo:2 )",
            Some("dev-libs/bar"),
            vec!["dev-libs/foo-1.0", "dev-libs/foo-2.0"],
        ),
        (
            "|| ( dev-libs/foo:1 dev-libs/bar dev-libs/foo:2 )",
            Some("dev-libs/foo:1"),
            vec!["dev-libs/bar-1.0"],
        ),
        // Critical pairwise promotion trace: `foo:1` (kept) promotes ahead of
        // `bar`, then `foo:2` upgrades ahead of `foo:1`, cleaning `bar`!
        (
            "|| ( dev-libs/bar dev-libs/foo:1 dev-libs/foo:2 )",
            Some("dev-libs/foo:1"),
            vec!["dev-libs/bar-1.0"],
        ),
        (
            "|| ( dev-libs/bar dev-libs/foo:1 dev-libs/foo:2 )",
            None,
            vec!["dev-libs/foo-1.0", "dev-libs/foo-2.0"],
        ),
        (
            "|| ( dev-libs/foo:2 dev-libs/bar dev-libs/foo:1 )",
            Some("dev-libs/bar"),
            vec!["dev-libs/foo-1.0", "dev-libs/foo-2.0"],
        ),
        (
            "|| ( dev-libs/foo:2 dev-libs/bar dev-libs/foo:1 )",
            Some("dev-libs/foo:1"),
            vec!["dev-libs/bar-1.0"],
        ),
    ] {
        assert_eq!(
            sorted_removed(any_of_eco(expr, kept, &foo_bar), &def),
            expect_clean,
            "{expr} kept={kept:?}"
        );
    }

    // Mixed-CPN conjunctions with opposing version directions:
    // `has_upgrade && has_downgrade` neither promotes without `all_in_graph`,
    // nor blocks `all_in_graph` promotion (`!(has_downgrade && !has_upgrade)`).
    let ab = [
        ("dev-libs/a-1.0", Some("1")),
        ("dev-libs/a-2.0", Some("2")),
        ("dev-libs/b-1.0", Some("1")),
        ("dev-libs/b-2.0", Some("2")),
    ];
    let ab_expr = "|| ( ( dev-libs/a:1 dev-libs/b:2 ) ( dev-libs/a:2 dev-libs/b:1 ) )";
    assert_eq!(
        sorted_removed(any_of_eco(ab_expr, None, &ab), &def),
        ["dev-libs/a-2.0", "dev-libs/b-1.0"]
    );
    assert_eq!(
        sorted_removed(
            any_of_eco(ab_expr, Some("dev-libs/a:2 dev-libs/b:1"), &ab),
            &def
        ),
        ["dev-libs/a-1.0", "dev-libs/b-2.0"]
    );
    assert_eq!(
        sorted_removed(any_of_eco(ab_expr, Some("dev-libs/a:2"), &ab), &def),
        ["dev-libs/b-1.0"]
    );

    // Pure downgrade on intersecting CPN `a` blocks `all_in_graph` even when
    // all packages in the second conjunction (`a:1` + `d`) are already kept.
    assert!(
        sorted_removed(
            any_of_eco(
                "|| ( ( dev-libs/a:2 dev-libs/c ) ( dev-libs/a:1 dev-libs/d ) )",
                Some("dev-libs/a:1 dev-libs/d"),
                &[
                    ("dev-libs/a-1.0", Some("1")),
                    ("dev-libs/a-2.0", Some("2")),
                    ("dev-libs/c-1.0", None),
                    ("dev-libs/d-1.0", None),
                ],
            ),
            &def,
        )
        .is_empty()
    );
}

#[test]
fn any_of_nested_multi_atom_missing_provided_and_blocker_parity() {
    let def = DepcleanRequest::default();
    let foo_slots = [
        ("dev-libs/foo-1.0", Some("1")),
        ("dev-libs/foo-2.0", Some("2")),
    ];

    // Multiple atoms of the same CPN in one branch: `cp_map` picks highest
    // version (`foo:2`), so `( foo:1 foo:2 )` upgrades `foo:1`, while ties
    // (`vercmp == 0`) defer to `all_in_graph`.
    assert!(
        sorted_removed(
            any_of_eco(
                "|| ( dev-libs/foo:1 ( dev-libs/foo:1 dev-libs/foo:2 ) )",
                None,
                &foo_slots,
            ),
            &def,
        )
        .is_empty()
    );
    assert_eq!(
        sorted_removed(
            any_of_eco(
                "|| ( ( dev-libs/foo:1 dev-libs/foo:2 ) dev-libs/foo:2 )",
                Some("dev-libs/foo:2"),
                &foo_slots,
            ),
            &def,
        ),
        ["dev-libs/foo-1.0"]
    );
    assert!(
        sorted_removed(
            any_of_eco(
                "|| ( ( dev-libs/foo:1 dev-libs/foo:2 ) dev-libs/foo:2 )",
                None,
                &foo_slots,
            ),
            &def,
        )
        .is_empty()
    );
    assert!(
        sorted_removed(
            any_of_eco(
                "|| ( ( >=dev-libs/foo-1.0:1 <dev-libs/foo-2.0:1 ) >=dev-libs/foo-2.0:2 )",
                Some("dev-libs/foo:1"),
                &[
                    ("dev-libs/foo-1.5", Some("1")),
                    ("dev-libs/foo-2.0", Some("2")),
                ],
            ),
            &def,
        )
        .is_empty()
    );

    // Nested `||` inside `||` and inside `AllOf` (matching recursive `dep_zapdeps`).
    assert_eq!(
        sorted_removed(
            any_of_eco(
                "|| ( || ( dev-libs/foo:1 dev-libs/foo:2 ) dev-libs/bar )",
                None,
                &[
                    ("dev-libs/foo-1.0", Some("1")),
                    ("dev-libs/foo-2.0", Some("2")),
                    ("dev-libs/bar-1.0", None),
                ],
            ),
            &def,
        ),
        ["dev-libs/bar-1.0", "dev-libs/foo-1.0"]
    );
    let xy_foo = [
        ("dev-libs/x-1.0", None),
        ("dev-libs/y-1.0", None),
        ("dev-libs/foo-1.0", Some("1")),
        ("dev-libs/foo-2.0", Some("2")),
    ];
    for expr in [
        "|| ( ( dev-libs/x || ( dev-libs/foo:1 dev-libs/foo:2 ) ) ( dev-libs/y dev-libs/foo:1 ) )",
        "|| ( ( dev-libs/y dev-libs/foo:1 ) ( dev-libs/x || ( dev-libs/foo:1 dev-libs/foo:2 ) ) )",
    ] {
        assert!(
            sorted_removed(
                any_of_eco(expr, Some("dev-libs/y dev-libs/foo:1"), &xy_foo),
                &def
            )
            .is_empty(),
            "nested AnyOf inside AllOf failed for {expr}"
        );
    }
    assert!(
        sorted_removed(
            any_of_eco(
                "|| ( || ( dev-libs/missing dev-libs/foo:2 ) dev-libs/foo:1 )",
                Some("dev-libs/foo:1"),
                &foo_slots,
            ),
            &def,
        )
        .is_empty()
    );

    // Direct nested `||` inside `||` (including single-element `( || ( ... ) )`)
    // flattens before ranking (matching Portage `use_reduce(..., opconvert=True)`),
    // while multi-element `AllOf` containing `||` MUST NOT flatten.
    let bar_a = [
        ("dev-libs/bar-1.0", None),
        ("dev-libs/a-1.0", Some("1")),
        ("dev-libs/a-2.0", Some("2")),
    ];
    for expr in [
        "|| ( dev-libs/bar || ( dev-libs/a:2 dev-libs/a:1 ) )",
        "|| ( dev-libs/bar ( || ( dev-libs/a:2 dev-libs/a:1 ) ) )",
    ] {
        assert_eq!(
            sorted_removed(any_of_eco(expr, Some("dev-libs/a:1"), &bar_a), &def),
            ["dev-libs/a-2.0", "dev-libs/bar-1.0"],
            "direct nested AnyOf must flatten for {expr}"
        );
    }
    assert_eq!(
        sorted_removed(
            any_of_eco(
                "|| ( dev-libs/bar || ( dev-libs/a:1 dev-libs/a:2 ) )",
                Some("dev-libs/a:1"),
                &bar_a,
            ),
            &def,
        ),
        ["dev-libs/bar-1.0"]
    );
    assert_eq!(
        sorted_removed(
            any_of_eco(
                "|| ( dev-libs/bar ( dev-libs/x || ( dev-libs/a:2 dev-libs/a:1 ) ) )",
                Some("dev-libs/x dev-libs/a:1"),
                &[
                    ("dev-libs/bar-1.0", None),
                    ("dev-libs/x-1.0", None),
                    ("dev-libs/a-1.0", Some("1")),
                    ("dev-libs/a-2.0", Some("2")),
                ],
            ),
            &def,
        ),
        ["dev-libs/a-2.0"]
    );

    // Non-installed branch mixed with installed branches must never block them.
    assert_eq!(
        sorted_removed(
            any_of_eco(
                "|| ( ( dev-libs/foo:3 dev-libs/missing ) dev-libs/foo:1 dev-libs/foo:2 )",
                None,
                &[
                    ("dev-libs/foo-1.0", Some("1")),
                    ("dev-libs/foo-2.0", Some("2")),
                    ("dev-libs/foo-3.0", Some("3")),
                ],
            ),
            &def,
        ),
        ["dev-libs/foo-1.0", "dev-libs/foo-3.0"]
    );

    // `package.provided` inside `||`: whole-branch satisfaction prunes `foo:2`;
    // partial-conjunction `provided` is stripped so `foo:2` upgrades `foo:1`.
    let mut prov1 = any_of_eco(
        "|| ( dev-libs/foo:2 dev-libs/prov )",
        None,
        &[("dev-libs/foo-2.0", Some("2"))],
    );
    prov1
        .config
        .package_provided
        .push("dev-libs/prov-1.0".into());
    assert_eq!(sorted_removed(prov1, &def), ["dev-libs/foo-2.0"]);

    let mut prov2 = any_of_eco(
        "|| ( ( dev-libs/prov dev-libs/foo:1 ) dev-libs/foo:2 )",
        None,
        &foo_slots,
    );
    prov2
        .config
        .package_provided
        .push("dev-libs/prov-1.0".into());
    assert_eq!(sorted_removed(prov2, &def), ["dev-libs/foo-1.0"]);

    // Blocker-only branch has `all_in_graph = true` with empty `cp_map`.
    assert_eq!(
        sorted_removed(
            any_of_eco(
                "|| ( dev-libs/foo:1 !dev-libs/other )",
                None,
                &[("dev-libs/foo-1.0", Some("1"))],
            ),
            &def,
        ),
        ["dev-libs/foo-1.0"]
    );
    assert!(
        sorted_removed(
            any_of_eco(
                "|| ( dev-libs/foo:1 !dev-libs/other )",
                Some("dev-libs/foo:1"),
                &[("dev-libs/foo-1.0", Some("1"))],
            ),
            &def,
        )
        .is_empty()
    );

    // Unslotted `dev-libs/foo` vs slotted `dev-libs/foo:1` with `foo:1` kept:
    // selects `dev-libs/foo` (highest installed `foo:2`) and keeps `foo:2` too.
    assert!(
        sorted_removed(
            any_of_eco(
                "|| ( dev-libs/foo:1 dev-libs/foo )",
                Some("dev-libs/foo:1"),
                &foo_slots,
            ),
            &def,
        )
        .is_empty()
    );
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

    // Verify `to_uninstall_resolve_plan` preserves real reverse-dependency DAG
    // edges (D-19) rather than artificially chaining independent components.
    plan.validate().unwrap();
    let rplan = plan.to_uninstall_resolve_plan();
    assert!(rplan.is_resolved());
    assert_eq!(rplan.actions.len(), 5);
    let rdep = |target_index| {
        vec![PlannedDep {
            target_index,
            kind: DepEdgeKind::Rdepend,
            satisfied_by_vdb: false,
        }]
    };
    for (i, action) in rplan.actions.iter().enumerate() {
        assert_eq!(action.kind, ActionKind::Uninstall);
        assert_eq!(action.cpv, order[i]);
    }
    assert!(rplan.actions[pos("app-misc/top-1.0")].deps.is_empty());
    assert_eq!(
        rplan.actions[pos("app-misc/mid-1.0")].deps,
        rdep(pos("app-misc/top-1.0"))
    );
    assert_eq!(
        rplan.actions[pos("app-misc/base-1.0")].deps,
        rdep(pos("app-misc/mid-1.0"))
    );
    assert!(rplan.actions[pos("app-misc/cyc-a-1.0")].deps.is_empty());
    assert_eq!(
        rplan.actions[pos("app-misc/cyc-b-1.0")].deps,
        rdep(pos("app-misc/cyc-a-1.0"))
    );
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

#[test]
fn dynamic_deps_drops_stale_bdepend_while_static_deps_keeps_it() {
    let dir = fresh_tmp("dynamic-bdep");
    let repo_dir = dir.join("gentoo");
    let md5_dir = repo_dir.join("metadata/md5-cache/sys-apps");
    fs::create_dir_all(&md5_dir).unwrap();
    // Live ebuild in md5-cache dropped `dev-build/meson-format-array` and bumped
    // `autoconf:2.72` -> `autoconf:2.73` without a revision bump.
    fs::write(
        md5_dir.join("systemd-261.2"),
        "EAPI=8\nSLOT=0\nKEYWORDS=amd64\nBDEPEND=dev-build/autoconf:2.73\nRDEPEND=dev-libs/keep\n",
    )
    .unwrap();

    let mut eco = EcoBuilder::new();
    eco.add_repo_cfg("gentoo", repo_dir, -1000);
    eco.vdb("sys-apps/systemd-261.2")
        .bdepend("dev-build/meson-format-array dev-build/autoconf:2.72")
        .rdepend("dev-libs/keep");
    eco.vdb("dev-libs/keep-1.0");
    eco.vdb("dev-build/meson-format-array-0");
    eco.vdb("dev-build/autoconf-2.72-r7").slot("2.72");
    eco.vdb("dev-build/autoconf-2.73-r2").slot("2.73");
    eco.world(&["sys-apps/systemd"]);
    let data = eco.build();

    // Default `--dynamic-deps=y`: sees live BDEPEND -> cleans stale meson-format-array & autoconf:2.72!
    let plan_dyn =
        Engine::depclean_loaded(&data.config, &data.vdb, &DepcleanRequest::default()).unwrap();
    let mut got_dyn = removed_cpvs(&plan_dyn);
    got_dyn.sort();
    assert_eq!(
        got_dyn,
        [
            "dev-build/autoconf-2.72-r7",
            "dev-build/meson-format-array-0"
        ]
    );

    // `--dynamic-deps=n`: uses VDB BDEPEND verbatim -> keeps meson-format-array & autoconf:2.72, cleans 2.73!
    let plan_static = Engine::depclean_loaded(
        &data.config,
        &data.vdb,
        &DepcleanRequest {
            dynamic_deps: false,
            ..DepcleanRequest::default()
        },
    )
    .unwrap();
    assert_eq!(removed_cpvs(&plan_static), ["dev-build/autoconf-2.73-r2"]);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn dynamic_deps_preserves_built_subslot_atoms_and_skips_eapi_lt_5() {
    let dir = fresh_tmp("dynamic-subslot");
    let repo_dir = dir.join("gentoo");
    let md5_dir = repo_dir.join("metadata/md5-cache/app-misc");
    fs::create_dir_all(&md5_dir).unwrap();
    // Live `app-1.0` has unbound `dev-libs/icu:=` (and dropped stale `dev-libs/old-bdep`),
    // while VDB `app-1.0` was built against `dev-libs/icu:0/75=`.
    fs::write(
        md5_dir.join("app-1.0"),
        "EAPI=8\nSLOT=0\nKEYWORDS=amd64\nRDEPEND=dev-libs/icu:=\n",
    )
    .unwrap();
    // Live `legacy-1.0` has EAPI=4 (no slot operators) -> Portage skips dynamic override
    // when VDB has built `:=` atoms so `dev-libs/legacy-bdep` stays protected!
    fs::write(
        md5_dir.join("legacy-1.0"),
        "EAPI=4\nSLOT=0\nKEYWORDS=amd64\nRDEPEND=dev-libs/icu\n",
    )
    .unwrap();

    let mut eco = EcoBuilder::new();
    eco.add_repo_cfg("gentoo", repo_dir, -1000);
    eco.vdb("app-misc/app-1.0")
        .bdepend("dev-libs/old-bdep")
        .rdepend("dev-libs/icu:0/75=");
    eco.vdb("app-misc/legacy-1.0")
        .bdepend("dev-libs/legacy-bdep")
        .rdepend("dev-libs/icu:0/75=");
    eco.vdb("dev-libs/icu-75.1").slot("0/75");
    eco.vdb("dev-libs/icu-76.1").slot("1/76");
    eco.vdb("dev-libs/old-bdep-1.0");
    eco.vdb("dev-libs/legacy-bdep-1.0");
    eco.world(&["app-misc/app", "app-misc/legacy"]);
    let data = eco.build();

    let plan =
        Engine::depclean_loaded(&data.config, &data.vdb, &DepcleanRequest::default()).unwrap();
    let got = removed_cpvs(&plan);
    // `icu-75.1` MUST stay kept because built `dev-libs/icu:0/75=` was preserved!
    assert!(
        !got.contains(&"dev-libs/icu-75.1"),
        "wrongly removed {got:?}"
    );
    // `old-bdep` was dropped by live EAPI=8 `app-1.0`; `legacy-bdep` stays kept (live EAPI=4 skipped)!
    assert!(got.contains(&"dev-libs/old-bdep-1.0"), "{got:?}");
    assert!(
        !got.contains(&"dev-libs/legacy-bdep-1.0"),
        "EAPI<5 live override should have been skipped: {got:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn depclean_supports_bare_slot_repo_targets_descriptions_and_fuzzy_warnings() {
    let mut eco = EcoBuilder::new();
    eco.vdb("dev-build/autoconf-2.72-r7")
        .slot("2.72")
        .repo_name("gentoo");
    eco.vdb("dev-build/autoconf-2.73-r2")
        .slot("2.73")
        .repo_name("gentoo");
    eco.vdb("app-portage/mortis-bin-0.2.0").repo_name("locez");
    eco.vdb("sys-apps/ripgrep-14.1.1");
    eco.vdb("app-misc/foo-1.0")
        .slot("1")
        .description("Foo CLI tool");
    eco.vdb("dev-libs/foo-2.0")
        .slot("2")
        .description("Foo C library");
    eco.world(&[
        "dev-build/autoconf:2.72",
        "dev-build/autoconf:2.73",
        "app-portage/mortis-bin",
        "sys-apps/ripgrep",
        "app-misc/foo",
        "dev-libs/foo",
    ]);
    let data = eco.build();

    // Bare `pkg:slot` (`autoconf:2.72`) and `pkg::repo` (`mortis-bin::locez`) target exact VDB pkgs.
    let plan = Engine::depclean_loaded(
        &data.config,
        &data.vdb,
        &DepcleanRequest {
            targets: vec![
                "autoconf:2.72".into(),
                "mortis-bin::locez".into(),
                "ripgrp".into(),
                "sys-apps/ripgrp".into(),
            ],
            deselect: true,
            ..DepcleanRequest::default()
        },
    )
    .unwrap();
    let mut removed = removed_cpvs(&plan);
    removed.sort();
    assert_eq!(
        removed,
        ["app-portage/mortis-bin-0.2.0", "dev-build/autoconf-2.72-r7"]
    );
    assert!(
        plan.warnings
            .iter()
            .any(|w| w.contains("'ripgrp'") && w.contains("did you mean: sys-apps/ripgrep?")),
        "{:?}",
        plan.warnings
    );
    assert!(
        plan.warnings.iter().any(|w| {
            w.contains("'sys-apps/ripgrp'") && w.contains("did you mean: sys-apps/ripgrep?")
        }),
        "{:?}",
        plan.warnings
    );

    // Ambiguous bare target includes `[installed]` + 1-line description.
    let err = Engine::depclean_loaded(
        &data.config,
        &data.vdb,
        &DepcleanRequest {
            targets: vec!["foo".into()],
            ..DepcleanRequest::default()
        },
    )
    .unwrap_err()
    .to_string();
    assert!(
        err.contains("app-misc/foo [installed] - Foo CLI tool"),
        "{err}"
    );
    assert!(
        err.contains("dev-libs/foo [installed] - Foo C library"),
        "{err}"
    );
}

#[test]
fn targeted_depclean_allows_unrelated_missing_deps_while_protecting_rdeps_and_libs() {
    let tmp = fresh_tmp("targeted-missing-deps");
    let write_elf = |cat: &str, pf: &str, line: &str| {
        let dir = tmp.join("var/db/pkg").join(cat).join(pf);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("NEEDED.ELF.2"), line).unwrap();
    };
    write_elf(
        "sys-apps",
        "shadow-4.20.5",
        "ELF 64-bit LSB pie executable, x86-64;/usr/bin/passwd;;;libelfonly.so.1,libc.so.6;x86_64\n",
    );
    write_elf(
        "dev-libs",
        "elfonly-1.0",
        "ELF 64-bit LSB shared object, x86-64;/usr/lib64/libelfonly.so.1;libelfonly.so.1;;libc.so.6;x86_64\n",
    );

    let mut eco = EcoBuilder::new();
    eco.config.root = tmp.clone();
    eco.config.broot = Some(tmp.clone());
    eco.config.features.remove("preserve-libs");
    // Unrelated kept @world package has missing RDEPEND, IDEPEND, PDEPEND, AnyOf,
    // DEPEND, and BDEPEND — plus a real RDEPEND on `dev-libs/needed` and ELF link on `elfonly`.
    eco.vdb("sys-apps/shadow-4.20.5")
        .rdepend("sys-apps/acl dev-libs/needed || ( sys-libs/pam sys-auth/pambase )")
        .idepend("dev-util/missing-idep")
        .pdepend("app-misc/missing-pdep")
        .depend("dev-libs/missing-dep")
        .bdepend("app-portage/elt-patches");
    eco.vdb("dev-libs/needed-1.0");
    eco.vdb("dev-libs/elfonly-1.0");
    eco.vdb("net-misc/openssh-10.0");
    eco.vdb("dev-db/sqlite-3.49.0");
    eco.world(&["sys-apps/shadow", "net-misc/openssh"]);
    let data = eco.build();

    // 1. Global depclean STILL fails closed on hard missing deps (RDEPEND/IDEPEND/PDEPEND)
    //    and MUST NOT list soft missing DEPEND/BDEPEND.
    let err = Engine::depclean_loaded(&data.config, &data.vdb, &DepcleanRequest::default())
        .expect_err("global depclean must fail closed on missing RDEPEND/IDEPEND/PDEPEND")
        .to_string();
    assert!(err.contains("sys-apps/acl"), "{err}");
    assert!(err.contains("dev-util/missing-idep"), "{err}");
    assert!(err.contains("app-misc/missing-pdep"), "{err}");
    assert!(
        !err.contains("dev-libs/missing-dep") && !err.contains("app-portage/elt-patches"),
        "soft DEPEND/BDEPEND must not be reported as unresolvable: {err}"
    );

    // 2. Targeted depclean succeeds when an unrelated kept package has missing deps,
    //    removes unrelated targets (deselecting @world target), while STILL protecting
    //    both reverse-dep targets and depclean-lib-check ELF providers.
    let plan = Engine::depclean_loaded(
        &data.config,
        &data.vdb,
        &DepcleanRequest {
            targets: vec![
                "=net-misc/openssh-10.0".into(),
                "=dev-db/sqlite-3.49.0".into(),
                "=dev-libs/needed-1.0".into(),
                "=dev-libs/elfonly-1.0".into(),
            ],
            deselect: true,
            ..DepcleanRequest::default()
        },
    )
    .expect("targeted depclean must allow missing deps of unrelated kept packages");
    let mut removed = removed_cpvs(&plan);
    removed.sort();
    assert_eq!(removed, ["dev-db/sqlite-3.49.0", "net-misc/openssh-10.0"]);
    assert_eq!(plan.deselect_atoms, ["net-misc/openssh"]);
    let protected_cpvs: Vec<&str> = plan.protected.iter().map(|p| p.cpv.as_str()).collect();
    assert_eq!(
        protected_cpvs,
        ["dev-libs/elfonly-1.0", "dev-libs/needed-1.0"]
    );
    assert!(
        plan.protected[1]
            .pulled_by
            .iter()
            .any(|r| r.parent == "sys-apps/shadow-4.20.5" && r.atom == "dev-libs/needed"),
        "{:?}",
        plan.protected
    );
    assert!(
        !plan
            .warnings
            .iter()
            .any(|w| w.contains("sys-apps/acl") || w.contains("missing-idep")),
        "targeted depclean must stay clean of missing-dep warnings: {:?}",
        plan.warnings
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn global_depclean_distinguishes_hard_vs_soft_unmerge_dep_priorities() {
    // Missing DEPEND/BDEPEND (including built := subslot and AnyOf) are SOFT
    // (`UnmergeDepPriority.SOFT`) and must NOT abort global depclean under either
    // `with_bdeps: None` or `Some(true)`, while installed DEPEND/BDEPEND are still kept!
    let mut eco = EcoBuilder::new();
    eco.vdb("app-misc/app-1.0")
        .depend(
            "dev-libs/missing-hdr dev-libs/missing-slot:0/1= || ( dev-libs/m1 dev-libs/m2 ) dev-libs/present-hdr",
        )
        .bdepend("dev-build/missing-tool || ( dev-build/t1 dev-build/t2 ) dev-build/present-tool");
    eco.vdb("dev-libs/present-hdr-1.0");
    eco.vdb("dev-build/present-tool-1.0");
    eco.vdb("app-misc/orphan-1.0");
    eco.world(&["app-misc/app"]);
    let data = eco.build();

    for with_bdeps in [None, Some(true)] {
        let plan = Engine::depclean_loaded(
            &data.config,
            &data.vdb,
            &DepcleanRequest {
                with_bdeps,
                ..DepcleanRequest::default()
            },
        )
        .expect("missing soft DEPEND/BDEPEND must not abort global depclean");
        assert_eq!(removed_cpvs(&plan), ["app-misc/orphan-1.0"]);
    }

    let plan_no_bdeps = Engine::depclean_loaded(
        &data.config,
        &data.vdb,
        &DepcleanRequest {
            with_bdeps: Some(false),
            ..DepcleanRequest::default()
        },
    )
    .expect("with_bdeps=false global depclean must succeed");
    let mut got_no_bdeps = removed_cpvs(&plan_no_bdeps);
    got_no_bdeps.sort();
    assert_eq!(
        got_no_bdeps,
        [
            "app-misc/orphan-1.0",
            "dev-build/present-tool-1.0",
            "dev-libs/present-hdr-1.0",
        ]
    );

    // Missing IDEPEND and PDEPEND (direct or AnyOf) ARE hard (> SOFT) and MUST fail closed.
    for (label, set_dep) in [
        ("idepend-atom", 0u8),
        ("pdepend-atom", 1u8),
        ("idepend-anyof", 2u8),
        ("pdepend-anyof", 3u8),
    ] {
        let mut hard_eco = EcoBuilder::new();
        {
            let mut b = hard_eco.vdb("app-misc/hard-1.0");
            match set_dep {
                0 => b.idepend("dev-util/miss-idep"),
                1 => b.pdepend("app-misc/miss-pdep"),
                2 => b.idepend("|| ( dev-util/mi1 dev-util/mi2 )"),
                _ => b.pdepend("|| ( app-misc/mp1 app-misc/mp2 )"),
            };
        }
        hard_eco.vdb("app-misc/orphan-1.0");
        hard_eco.world(&["app-misc/hard"]);
        let d = hard_eco.build();
        assert!(
            Engine::depclean_loaded(&d.config, &d.vdb, &DepcleanRequest::default()).is_err(),
            "global depclean must fail closed for {label}"
        );
    }
}

/// Live read-only diagnostic test comparing `Engine::depclean` against host `/`
/// (run explicitly via `--ignored --nocapture` during parity oracle checks).
#[test]
#[ignore]
fn live_host_depclean_oracle_probe() {
    let engine = Engine::new(SolverConfig::default());
    for (label, with_bdeps, dynamic_deps) in [
        ("default", None, true),
        ("dynamic=n", None, false),
        ("no-bdeps", Some(false), true),
    ] {
        let plan = engine
            .depclean(&DepcleanRequest {
                with_bdeps,
                dynamic_deps,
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
