//! Pure-Rust integration tests for Stage A (5 Day-1 PMS SAT invariants) and
//! Stage B (5-class DAG + VDB-relaxed cycle breaking) in `mortis-solver`.

mod common;

use std::path::PathBuf;

use common::{EcoBuilder, cpvs, req};
use mortis_plan::{ActionKind, BlockerKind, ChangeKind, ConflictReason, ResolveStatus};
use mortis_solver::Engine;

#[test]
fn subslot_rebuild_cascade_and_orphaned_vdb_holdback() {
    let mut eco = EcoBuilder::new();
    eco.repo("dev-build/uninstalled-tool-1.0");
    eco.vdb("dev-libs/icu-75.1").slot("0/75");
    eco.repo("dev-libs/icu-75.1").slot("0/75");
    eco.repo("dev-libs/icu-76.1").slot("0/76");
    eco.vdb("app-misc/app-1.0").rdepend("dev-libs/icu:0/75=");
    eco.repo("app-misc/app-1.0")
        .bdepend("dev-build/uninstalled-tool")
        .rdepend("dev-libs/icu:=");
    eco.world(&["app-misc/app"]);
    let data = eco.build();

    let mut r = req(&["@world"]);
    r.upgrade.update = true;
    r.upgrade.deep = true;
    let plan = Engine::resolve_loaded(&data, &r);
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    let names = cpvs(&plan);
    assert_eq!(names.len(), 3, "{names:?}");
    let pos = |c: &str| names.iter().position(|&x| x == c).unwrap();
    assert!(pos("dev-libs/icu-76.1") < pos("app-misc/app-1.0"));
    assert!(pos("dev-build/uninstalled-tool-1.0") < pos("app-misc/app-1.0"));
    assert_eq!(
        plan.actions[pos("dev-libs/icu-76.1")].change,
        ChangeKind::Upgrade
    );
    assert_eq!(
        plan.actions[pos("app-misc/app-1.0")].change,
        ChangeKind::SlotRebuild
    );

    // Single-target upgrade of icu also pulls installed reverse sub-slot dep `app-1.0`.
    let mut r2 = req(&["dev-libs/icu"]);
    r2.upgrade.update = true;
    let plan2 = Engine::resolve_loaded(&data, &r2);
    assert!(plan2.is_resolved(), "{:?}", plan2.conflict);
    assert!(cpvs(&plan2).contains(&"app-misc/app-1.0"));
    assert_eq!(
        plan2
            .actions
            .iter()
            .find(|a| a.cpv == "app-misc/app-1.0")
            .unwrap()
            .change,
        ChangeKind::SlotRebuild
    );

    // Orphaned VDB holdback: orphan has NO repo ebuild and pins icu:0/75=.
    // Neither `app-1.0` NOR its uninstalled `BDEPEND` (`uninstalled-tool`) may leak!
    let mut eco2 = EcoBuilder::new();
    eco2.repo("dev-build/uninstalled-tool-1.0");
    eco2.vdb("dev-libs/icu-75.1").slot("0/75");
    eco2.repo("dev-libs/icu-75.1").slot("0/75");
    eco2.repo("dev-libs/icu-76.1").slot("0/76");
    eco2.vdb("app-misc/app-1.0").rdepend("dev-libs/icu:0/75=");
    eco2.repo("app-misc/app-1.0")
        .bdepend("dev-build/uninstalled-tool")
        .rdepend("dev-libs/icu:=");
    eco2.vdb("app-misc/orphan-1.0")
        .rdepend("dev-libs/icu:0/75=");
    eco2.world(&["app-misc/app", "app-misc/orphan"]);
    let data2 = eco2.build();

    // With `--dynamic-deps=n` (VDB `app-1.0` itself has no BDEPEND), reverting the
    // speculative sub-slot rebuild of `app-1.0` back to VDB must prune `uninstalled-tool`.
    let mut r_hold_static = r.clone();
    r_hold_static.graph.dynamic_deps = false;
    let plan_hold = Engine::resolve_loaded(&data2, &r_hold_static);
    assert!(plan_hold.is_resolved(), "{:?}", plan_hold.conflict);
    assert!(
        plan_hold.actions.is_empty(),
        "expected icu held back at 0/75 with zero rebuilds or leaked BDEPENDs, got {:?}",
        plan_hold.actions
    );

    // Under default `--dynamic-deps=y` + `bdeps="auto"`, icu is still held back at 0/75
    // (no app rebuild), while VDB `app-1.0` inherits live `BDEPEND` (`uninstalled-tool`),
    // matching Portage 3.0.83.
    let plan_hold_dyn = Engine::resolve_loaded(&data2, &r);
    assert!(plan_hold_dyn.is_resolved(), "{:?}", plan_hold_dyn.conflict);
    assert_eq!(cpvs(&plan_hold_dyn), ["dev-build/uninstalled-tool-1.0"]);

    // Explicitly forcing =dev-libs/icu-76.1 while orphan pins 0/75= -> SlotConflict UNSAT.
    let plan_unsat = Engine::resolve_loaded(&data2, &req(&["=dev-libs/icu-76.1"]));
    assert_eq!(plan_unsat.status, ResolveStatus::Unsat);
    let conflict = plan_unsat.conflict.unwrap();
    assert!(
        matches!(
            conflict.reason,
            ConflictReason::SlotConflict | ConflictReason::Unsatisfiable
        ),
        "unexpected conflict reason: {conflict:?}"
    );
}

#[test]
fn multi_slot_coexistence_and_unslotted_union() {
    let mut eco = EcoBuilder::new();
    eco.vdb("dev-lang/python-3.12.7").slot("3.12");
    eco.repo("dev-lang/python-3.12.7").slot("3.12");
    eco.repo("dev-lang/python-3.13.2").slot("3.13");
    eco.repo("app-misc/tool-1.0")
        .rdepend("dev-lang/python:3.12 dev-lang/python:3.13");
    eco.repo("app-misc/any-py-1.0")
        .rdepend(">=dev-lang/python-3.12");
    let data = eco.build();

    let plan = Engine::resolve_loaded(&data, &req(&["app-misc/tool"]));
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    assert_eq!(cpvs(&plan), ["dev-lang/python-3.13.2", "app-misc/tool-1.0"]);
    assert_eq!(plan.actions[0].change, ChangeKind::NewSlot);
    assert_eq!(plan.actions[0].slot, "3.13");

    let plan_union = Engine::resolve_loaded(&data, &req(&["app-misc/any-py"]));
    assert!(plan_union.is_resolved(), "{:?}", plan_union.conflict);
    assert_eq!(cpvs(&plan_union), ["app-misc/any-py-1.0"]);
}

#[test]
fn upfront_visibility_and_required_use_unsat_diagnostics() {
    let mut eco = EcoBuilder::new();
    eco.make_use("foo bar");
    eco.repo("app-misc/xor-1.0")
        .iuse("foo bar")
        .required_use("^^ ( foo bar )");
    let plan = Engine::resolve_loaded(&eco.build(), &req(&["app-misc/xor"]));
    assert_eq!(plan.status, ResolveStatus::Unsat);
    let c = plan.conflict.unwrap();
    assert_eq!(c.reason, ConflictReason::UseConflict);
    assert!(c.explanation.contains("REQUIRED_USE"), "{}", c.explanation);

    let mut eco = EcoBuilder::new();
    eco.config
        .user_package_mask
        .push(">=app-misc/masked-1.0".into());
    eco.repo("app-misc/masked-1.0");
    let plan = Engine::resolve_loaded(&eco.build(), &req(&["app-misc/masked"]));
    assert_eq!(plan.status, ResolveStatus::Unsat);
    assert_eq!(plan.conflict.unwrap().reason, ConflictReason::Masked);

    let mut eco = EcoBuilder::new();
    eco.repo("app-misc/testing-1.0").keywords("~amd64");
    let plan = Engine::resolve_loaded(&eco.build(), &req(&["app-misc/testing"]));
    assert_eq!(plan.status, ResolveStatus::Unsat);
    assert_eq!(plan.conflict.unwrap().reason, ConflictReason::Keyword);

    let mut eco = EcoBuilder::new();
    eco.repo("app-misc/eula-1.0").license("Proprietary-EULA");
    let plan = Engine::resolve_loaded(&eco.build(), &req(&["app-misc/eula"]));
    assert_eq!(plan.status, ResolveStatus::Unsat);
    assert_eq!(plan.conflict.unwrap().reason, ConflictReason::License);

    let mut eco = EcoBuilder::new();
    eco.make_use("ssl");
    eco.repo("dev-libs/lib-1.0").iuse("ssl");
    eco.config
        .user_package_use
        .push(("dev-libs/lib".into(), vec!["-ssl".into()]));
    eco.repo("app-misc/needs-ssl-1.0")
        .iuse("+ssl")
        .rdepend("dev-libs/lib[ssl=]");
    let plan = Engine::resolve_loaded(&eco.build(), &req(&["app-misc/needs-ssl"]));
    assert_eq!(plan.status, ResolveStatus::Unsat);
    assert_eq!(plan.conflict.unwrap().reason, ConflictReason::UseConflict);
}

#[test]
fn newuse_vs_changed_use_with_normalized_iuse_effective() {
    let mut eco = EcoBuilder::new();
    eco.make_use("foo");
    eco.vdb("app-misc/demo-1.0")
        .iuse("foo")
        .iuse_effective(&[
            "amd64",
            "kernel_linux",
            "elibc_glibc",
            "foo",
            "retired_old_arch",
        ])
        .use_flags(&["foo"]);
    eco.repo("app-misc/demo-1.0").iuse("foo bar");
    // Empty-IUSE VDB with retired legacy flag in IUSE_EFFECTIVE must NOT trigger false -N rebuild!
    eco.vdb("acct-group/adm-0").iuse_effective(&[
        "amd64",
        "kernel_linux",
        "elibc_glibc",
        "retired_old_arch",
    ]);
    eco.repo("acct-group/adm-0");
    eco.world(&["app-misc/demo", "acct-group/adm"]);
    let data = eco.build();

    let mut req_u = req(&["@world"]);
    req_u.upgrade.update = true;
    req_u.upgrade.deep = true;
    req_u.upgrade.changed_use = true;
    let plan_u = Engine::resolve_loaded(&data, &req_u);
    assert!(plan_u.is_resolved());
    assert!(plan_u.actions.is_empty(), "{:?}", plan_u.actions);

    let mut req_n = req(&["@world"]);
    req_n.upgrade.update = true;
    req_n.upgrade.deep = true;
    req_n.upgrade.newuse = true;
    let plan_n = Engine::resolve_loaded(&data, &req_n);
    assert!(plan_n.is_resolved());
    assert_eq!(cpvs(&plan_n), ["app-misc/demo-1.0"]);
    assert_eq!(plan_n.actions[0].change, ChangeKind::Reinstall);
    let bar = plan_n.actions[0]
        .use_flags
        .iter()
        .find(|u| u.name == "bar")
        .unwrap();
    assert!(bar.added && !bar.enabled);

    let mut eco_masked = EcoBuilder::new();
    eco_masked.make_use("foo");
    eco_masked.config.profiles[0].use_mask.push("bar".into());
    eco_masked
        .vdb("app-misc/demo-1.0")
        .iuse("foo")
        .use_flags(&["foo"]);
    eco_masked.repo("app-misc/demo-1.0").iuse("foo bar");
    eco_masked.world(&["app-misc/demo"]);
    assert!(
        Engine::resolve_loaded(&eco_masked.build(), &req_n)
            .actions
            .is_empty()
    );
}

#[test]
fn asymmetric_nested_any_of_precedence_and_virtual_default() {
    let build_base = || {
        let mut eco = EcoBuilder::new();
        eco.repo("dev-libs/a-1.0");
        eco.repo("dev-libs/b-1.0");
        eco.repo("dev-libs/c-1.0");
        eco.repo("app-misc/nested-1.0")
            .rdepend("|| ( ( dev-libs/a dev-libs/b ) dev-libs/c )");
        eco.repo("app-editors/nano-1.0");
        eco.repo("app-editors/vim-1.0");
        eco.repo("virtual/editor-0")
            .rdepend("|| ( app-editors/nano app-editors/vim )");
        eco
    };

    let plan = Engine::resolve_loaded(
        &build_base().build(),
        &req(&["app-misc/nested", "virtual/editor"]),
    );
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    let names = cpvs(&plan);
    assert!(names.contains(&"dev-libs/a-1.0"));
    assert!(names.contains(&"dev-libs/b-1.0"));
    assert!(!names.contains(&"dev-libs/c-1.0"));
    assert!(names.contains(&"app-editors/nano-1.0"));
    assert!(!names.contains(&"app-editors/vim-1.0"));

    let mut eco_vdb = build_base();
    eco_vdb.vdb("dev-libs/c-1.0");
    eco_vdb.vdb("app-editors/vim-1.0");
    let plan_vdb = Engine::resolve_loaded(
        &eco_vdb.build(),
        &req(&["app-misc/nested", "virtual/editor"]),
    );
    assert!(plan_vdb.is_resolved());
    assert_eq!(cpvs(&plan_vdb), ["app-misc/nested-1.0", "virtual/editor-0"]);

    let mut eco_fallback = build_base();
    eco_fallback
        .config
        .user_package_mask
        .push("dev-libs/b".into());
    let plan_fb = Engine::resolve_loaded(&eco_fallback.build(), &req(&["app-misc/nested"]));
    assert!(plan_fb.is_resolved(), "{:?}", plan_fb.conflict);
    assert_eq!(cpvs(&plan_fb), ["dev-libs/c-1.0", "app-misc/nested-1.0"]);
}

#[test]
fn soft_vs_hard_blockers_self_block_exemption_and_non_root_vdb_uninstall() {
    let mut eco = EcoBuilder::new();
    eco.vdb("dev-libs/a-1.0");
    eco.repo("dev-libs/a-2.0")
        .rdepend("!<dev-libs/a-2.0 !dev-libs/a");
    let mut r = req(&["dev-libs/a"]);
    r.upgrade.update = true;
    let plan = Engine::resolve_loaded(&eco.build(), &r);
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    assert_eq!(cpvs(&plan), ["dev-libs/a-2.0"]);
    assert_eq!(plan.actions[0].change, ChangeKind::Upgrade);

    let mut eco_soft = EcoBuilder::new();
    eco_soft.vdb("app-misc/old-1.0");
    eco_soft.repo("app-misc/old-1.0");
    eco_soft
        .repo("app-misc/modern-1.0")
        .rdepend("!app-misc/old");
    let plan_soft = Engine::resolve_loaded(&eco_soft.build(), &req(&["app-misc/modern"]));
    assert!(plan_soft.is_resolved(), "{:?}", plan_soft.conflict);
    assert_eq!(
        cpvs(&plan_soft),
        ["app-misc/modern-1.0", "app-misc/old-1.0"]
    );
    assert_eq!(plan_soft.actions[1].kind, ActionKind::Uninstall);
    assert_eq!(plan_soft.blockers[0].kind, BlockerKind::Soft);
    assert!(plan_soft.blockers[0].resolved);

    // Hard blocker `!!` on an unreplaced installed orphan refuses auto-uninstall (Portage parity).
    let mut eco_hard = EcoBuilder::new();
    eco_hard.vdb("app-misc/old-1.0");
    eco_hard.repo("app-misc/old-1.0");
    eco_hard
        .repo("app-misc/modern-1.0")
        .rdepend("!!app-misc/old");
    let data_hard = eco_hard.build();
    let plan_hard = Engine::resolve_loaded(&data_hard, &req(&["app-misc/modern"]));
    assert_eq!(plan_hard.status, ResolveStatus::Unsat);
    assert_eq!(plan_hard.conflict.unwrap().reason, ConflictReason::Blocker);

    let plan_unsat = Engine::resolve_loaded(&data_hard, &req(&["app-misc/modern", "app-misc/old"]));
    assert_eq!(plan_unsat.status, ResolveStatus::Unsat);
    assert_eq!(plan_unsat.conflict.unwrap().reason, ConflictReason::Blocker);
}

#[test]
fn stage_b_cycles_vdb_relaxation_and_strict_build_cycle() {
    let mut eco = EcoBuilder::new();
    eco.repo("media-libs/freetype-2.13")
        .rdepend("media-libs/harfbuzz");
    eco.repo("media-libs/harfbuzz-9.0")
        .rdepend("media-libs/freetype");
    let plan = Engine::resolve_loaded(&eco.build(), &req(&["media-libs/freetype"]));
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    assert_eq!(plan.actions.len(), 2);
    assert!(
        plan.warnings
            .iter()
            .any(|w| w.contains("circular runtime dependency")),
        "{:?}",
        plan.warnings
    );

    let mut eco_vdb = EcoBuilder::new();
    eco_vdb.vdb("sys-devel/gcc-14.1").slot("14");
    eco_vdb.vdb("sys-libs/glibc-2.39");
    eco_vdb
        .repo("sys-devel/gcc-14.2")
        .slot("14")
        .depend(">=sys-libs/glibc-2.39");
    eco_vdb
        .repo("sys-libs/glibc-2.40")
        .bdepend(">=sys-devel/gcc-14.1");
    eco_vdb.world(&["sys-devel/gcc:14", "sys-libs/glibc"]);
    let mut r = req(&["@world"]);
    r.upgrade.update = true;
    r.upgrade.deep = true;
    let plan_vdb = Engine::resolve_loaded(&eco_vdb.build(), &r);
    assert!(plan_vdb.is_resolved(), "{:?}", plan_vdb.conflict);
    assert_eq!(
        cpvs(&plan_vdb),
        ["sys-libs/glibc-2.40", "sys-devel/gcc-14.2"]
    );

    let mut eco_pdep = EcoBuilder::new();
    eco_pdep.repo("app-misc/a-1.0").rdepend("app-misc/b");
    eco_pdep.repo("app-misc/b-1.0").pdepend("app-misc/a");
    let plan_pdep = Engine::resolve_loaded(&eco_pdep.build(), &req(&["app-misc/a"]));
    assert!(plan_pdep.is_resolved());
    assert_eq!(cpvs(&plan_pdep), ["app-misc/b-1.0", "app-misc/a-1.0"]);
    assert!(plan_pdep.warnings.is_empty());

    let mut eco_strict = EcoBuilder::new();
    eco_strict.repo("app-misc/x-1.0").bdepend("app-misc/y");
    eco_strict.repo("app-misc/y-1.0").depend("app-misc/x");
    let plan_strict = Engine::resolve_loaded(&eco_strict.build(), &req(&["app-misc/x"]));
    assert_eq!(plan_strict.status, ResolveStatus::Unsat);
    let c = plan_strict.conflict.unwrap();
    assert_eq!(c.reason, ConflictReason::Cycle);
    assert!(c.explanation.contains("app-misc/x-1.0"));
    assert!(c.explanation.contains("app-misc/y-1.0"));
}

#[test]
fn hybrid_binpkg_multi_build_id_respect_use_and_idepend_retained() {
    let mut eco = EcoBuilder::new();
    eco.make_use("foo bar");
    eco.repo("app-misc/install-tool-1.0");
    eco.repo("dev-libs/rt-1.0");
    eco.repo("dev-build/cmake-3.30");
    eco.repo("dev-libs/build-only-1.0");

    eco.repo("app-misc/pkg-1.0")
        .iuse("foo bar")
        .bdepend("dev-build/cmake")
        .depend("dev-libs/build-only")
        .idepend("app-misc/install-tool")
        .rdepend("dev-libs/rt");

    eco.binpkg("app-misc/pkg-1.0", 1)
        .iuse("foo bar")
        .use_flags(&["foo"])
        .bdepend("dev-build/cmake")
        .depend("dev-libs/build-only")
        .idepend("app-misc/install-tool")
        .rdepend("dev-libs/rt");
    eco.binpkg("app-misc/pkg-1.0", 2)
        .iuse("foo bar")
        .use_flags(&["foo", "bar"])
        .bdepend("dev-build/cmake")
        .depend("dev-libs/build-only")
        .idepend("app-misc/install-tool")
        .rdepend("dev-libs/rt");
    let data = eco.build();

    let mut rk = req(&["app-misc/pkg"]);
    rk.binpkg.usepkg = true;
    let plan = Engine::resolve_loaded(&data, &rk);
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    let pkg_act = plan
        .actions
        .iter()
        .find(|a| a.cpv == "app-misc/pkg-1.0")
        .unwrap();
    assert_eq!(pkg_act.kind, ActionKind::Binpkg);
    assert_eq!(pkg_act.build_id, Some(2));
    let names = cpvs(&plan);
    assert!(names.contains(&"app-misc/install-tool-1.0"));
    assert!(names.contains(&"dev-libs/rt-1.0"));
    assert!(!names.contains(&"dev-build/cmake-3.30"));
    assert!(!names.contains(&"dev-libs/build-only-1.0"));

    let mut eco2 = EcoBuilder::new();
    eco2.make_use("foo bar");
    eco2.repo("app-misc/pkg-1.0").iuse("foo bar");
    eco2.binpkg("app-misc/pkg-1.0", 1)
        .iuse("foo bar")
        .use_flags(&["foo"]);
    let data2 = eco2.build();

    let mut rg = req(&["app-misc/pkg"]);
    rg.binpkg.usepkgonly = true;
    rg.binpkg.binpkg_respect_use = Some(true);
    assert_eq!(
        Engine::resolve_loaded(&data2, &rg).status,
        ResolveStatus::Unsat
    );

    rg.binpkg.binpkg_respect_use = Some(false);
    let ok = Engine::resolve_loaded(&data2, &rg);
    assert!(ok.is_resolved(), "{:?}", ok.conflict);
    assert_eq!(ok.actions[0].kind, ActionKind::Binpkg);

    // Newer `build_time` wins across remote binhosts (Portage `dbapi._cmp_cpv`),
    // while equal `build_time` breaks ties by higher `binrepos.conf` priority.
    let mut eco3 = EcoBuilder::new();
    eco3.config
        .binrepos
        .push(mortis_store::config::BinrepoConfig {
            name: "low".into(),
            sync_uri: "https://low.example".into(),
            location: None,
            priority: 5,
            verify_signature: None,
            frozen: false,
            ..Default::default()
        });
    eco3.config
        .binrepos
        .push(mortis_store::config::BinrepoConfig {
            name: "high".into(),
            sync_uri: "https://high.example".into(),
            location: None,
            priority: 20,
            verify_signature: None,
            frozen: false,
            ..Default::default()
        });
    let binrepos = eco3.config.binrepos.clone();
    eco3.binpkg("app-misc/prio-1.0", 9)
        .remote("low", "https://low.example", None);
    eco3.binpkg("app-misc/prio-1.0", 1)
        .remote("high", "https://high.example", None);
    let mut r_prio = req(&["app-misc/prio"]);
    r_prio.binpkg.getbinpkg = true;
    let p_prio = Engine::resolve_loaded(&eco3.build(), &r_prio);
    assert!(p_prio.is_resolved(), "{:?}", p_prio.conflict);
    assert_eq!(p_prio.actions[0].kind, ActionKind::Binpkg);
    assert_eq!(p_prio.actions[0].build_id, Some(9));

    // Equal `build_time`: higher remote binhost priority wins.
    let mut eco3_eq = EcoBuilder::new();
    eco3_eq.config.binrepos = binrepos;
    eco3_eq
        .binpkg("app-misc/prio-1.0", 9)
        .build_time(1_700_000_500)
        .remote("low", "https://low.example", None);
    eco3_eq
        .binpkg("app-misc/prio-1.0", 1)
        .build_time(1_700_000_500)
        .remote("high", "https://high.example", None);
    let p_prio_eq = Engine::resolve_loaded(&eco3_eq.build(), &r_prio);
    assert!(p_prio_eq.is_resolved(), "{:?}", p_prio_eq.conflict);
    assert_eq!(p_prio_eq.actions[0].kind, ActionKind::Binpkg);
    assert_eq!(p_prio_eq.actions[0].build_id, Some(1));
}

#[test]
fn traversal_flags_with_bdeps_noreplace_emptytree_and_repo_affinity() {
    let mut eco = EcoBuilder::new();
    eco.add_repo_cfg("overlay", PathBuf::from("/nonexistent/overlay"), 50);

    eco.vdb("app-misc/top-1.0")
        .repo_name("gentoo")
        .rdepend("dev-libs/mid")
        .bdepend("dev-build/tool");
    eco.vdb("dev-libs/mid-1.0");
    eco.vdb("dev-build/tool-1.0");
    eco.repo("app-misc/top-1.0")
        .repo_name("gentoo")
        .rdepend("dev-libs/mid")
        .bdepend("dev-build/tool");
    eco.repo("app-misc/top-1.0")
        .repo_name("overlay")
        .rdepend("dev-libs/mid")
        .bdepend("dev-build/tool");
    eco.repo("dev-libs/mid-1.0");
    eco.repo("dev-libs/mid-2.0");
    eco.repo("dev-build/tool-1.0");
    eco.repo("dev-build/tool-2.0");
    eco.world(&["app-misc/top"]);
    let data = eco.build();

    let mut r_shallow = req(&["@world"]);
    r_shallow.upgrade.update = true;
    assert!(Engine::resolve_loaded(&data, &r_shallow).actions.is_empty());

    let mut r_no_bdeps = req(&["@world"]);
    r_no_bdeps.upgrade.update = true;
    r_no_bdeps.upgrade.deep = true;
    r_no_bdeps.graph.with_bdeps = Some(false);
    assert_eq!(
        cpvs(&Engine::resolve_loaded(&data, &r_no_bdeps)),
        ["dev-libs/mid-2.0"]
    );

    let mut r_bdeps = r_no_bdeps.clone();
    r_bdeps.graph.with_bdeps = Some(true);
    assert_eq!(
        cpvs(&Engine::resolve_loaded(&data, &r_bdeps)),
        ["dev-build/tool-2.0", "dev-libs/mid-2.0"]
    );

    let p_reinstall = Engine::resolve_loaded(&data, &req(&["app-misc/top"]));
    assert_eq!(cpvs(&p_reinstall), ["app-misc/top-1.0"]);
    // Portage 3.0.83 (H2): no installed-repo affinity; higher-priority overlay wins.
    assert_eq!(p_reinstall.actions[0].repo.as_deref(), Some("overlay"));

    let mut r_nr = req(&["app-misc/top"]);
    r_nr.selection.noreplace = true;
    assert!(Engine::resolve_loaded(&data, &r_nr).actions.is_empty());

    let mut r_e = req(&["app-misc/top"]);
    r_e.upgrade.empty_tree = true;
    assert_eq!(Engine::resolve_loaded(&data, &r_e).actions.len(), 3);
}

#[test]
fn sets_preserved_rebuild_package_provided_and_changed_slot() {
    let root = std::env::temp_dir().join(format!(
        "mortis-solver-preserved-set-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("usr/lib64")).unwrap();
    std::fs::write(
        root.join("usr/lib64/libold.so.1"),
        common::build_minimal_elf64_so("libold.so.1"),
    )
    .unwrap();
    let provider_vdb = root.join("var/db/pkg/dev-libs/oldlib-2.0");
    std::fs::create_dir_all(&provider_vdb).unwrap();
    std::fs::write(
        provider_vdb.join("NEEDED.ELF.2"),
        "X86_64;/usr/lib64/libold.so.2;libold.so.2;;libc.so.6;x86_64\n",
    )
    .unwrap();
    let consumer_vdb = root.join("var/db/pkg/app-misc/broken-1.0");
    std::fs::create_dir_all(&consumer_vdb).unwrap();
    std::fs::write(
        consumer_vdb.join("NEEDED.ELF.2"),
        "X86_64;/usr/bin/broken;;;libold.so.1,libc.so.6;x86_64\n",
    )
    .unwrap();

    let mut eco = EcoBuilder::new();
    eco.config.root = root.clone();
    eco.config.sets.system.push("sys-apps/base".into());
    eco.config.sets.profile.push("app-misc/prof-pkg".into());
    eco.config
        .package_provided
        .push("virtual/provided-1.0".into());
    eco.config
        .sets
        .preserved_rebuild
        .push(mortis_store::config::PreservedLib {
            key: "dev-libs/oldlib:0".into(),
            cpv: "dev-libs/oldlib-1.0".into(),
            counter: "1".into(),
            paths: vec!["/usr/lib64/libold.so.1".into()],
        });

    eco.vdb("sys-apps/base-1.0");
    eco.repo("sys-apps/base-2.0");
    eco.repo("app-misc/prof-pkg-1.0")
        .rdepend("virtual/provided");
    eco.vdb("dev-libs/oldlib-2.0");
    eco.repo("dev-libs/oldlib-2.0");
    eco.vdb("app-misc/broken-1.0");
    eco.repo("app-misc/broken-1.0");
    eco.vdb("app-misc/slotchg-1.0").slot("0/1");
    eco.repo("app-misc/slotchg-1.0").slot("0/2");
    eco.world(&["app-misc/slotchg"]);
    let data = eco.build();

    let mut rw = req(&["@world"]);
    rw.upgrade.update = true;
    rw.upgrade.changed_slot = true;
    let pw = Engine::resolve_loaded(&data, &rw);
    assert!(pw.is_resolved(), "{:?}", pw.conflict);
    let names = cpvs(&pw);
    assert!(names.contains(&"sys-apps/base-2.0"));
    assert!(names.contains(&"app-misc/prof-pkg-1.0"));
    assert!(names.contains(&"app-misc/slotchg-1.0"));

    // `@preserved-rebuild` must rebuild the ELF consumer (`app-misc/broken-1.0`),
    // NOT the library provider (`dev-libs/oldlib-2.0`).
    let p_pres = Engine::resolve_loaded(&data, &req(&["@preserved-rebuild"]));
    assert!(p_pres.is_resolved(), "{:?}", p_pres.conflict);
    assert_eq!(cpvs(&p_pres), ["app-misc/broken-1.0"]);
    assert_eq!(p_pres.actions[0].change, ChangeKind::Reinstall);

    let mut ri = req(&["@installed"]);
    ri.upgrade.update = true;
    assert_eq!(
        cpvs(&Engine::resolve_loaded(&data, &ri)),
        ["sys-apps/base-2.0"]
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn stage_b_ignores_unselected_any_of_branches() {
    // (a) Unselected `||` branch blocker `!app-misc/bar` must NOT uninstall `bar`.
    let mut eco = EcoBuilder::new();
    eco.vdb("app-misc/bar-1.0");
    eco.vdb("app-misc/b-1.0");
    eco.repo("app-misc/a-1.0");
    eco.repo("app-misc/b-1.0");
    eco.repo("app-misc/top-1.0")
        .rdepend("|| ( ( !app-misc/bar app-misc/a ) app-misc/b )");
    let plan = Engine::resolve_loaded(&eco.build(), &req(&["app-misc/top"]));
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    assert_eq!(cpvs(&plan), ["app-misc/top-1.0"]);
    assert!(plan.blockers.is_empty(), "{:?}", plan.blockers);

    // (b) Unselected `||` branch `BDEPEND="|| ( y z )"` satisfied by installed `z`
    //     must NOT emit a false strict BDEPEND cycle against `y` (`DEPEND="x"`).
    let mut eco2 = EcoBuilder::new();
    eco2.vdb("app-misc/z-1.0");
    eco2.repo("app-misc/z-1.0");
    eco2.repo("app-misc/x-1.0")
        .bdepend("|| ( app-misc/y app-misc/z )");
    eco2.repo("app-misc/y-1.0").depend("app-misc/x");
    let plan2 = Engine::resolve_loaded(&eco2.build(), &req(&["app-misc/x", "app-misc/y"]));
    assert!(plan2.is_resolved(), "{:?}", plan2.conflict);
    assert_eq!(cpvs(&plan2), ["app-misc/x-1.0", "app-misc/y-1.0"]);
}

#[test]
fn reverse_vdb_blockers_ordering_and_uninstall() {
    // (a) Installed `old-1.0` (`!!>=dev-libs/new-2.0`) upgrades to `old-2.0` alongside
    //     `new-1.0 -> new-2.0`: `old-2.0` MUST merge BEFORE `new-2.0`!
    let mut eco = EcoBuilder::new();
    eco.vdb("app-misc/old-1.0").rdepend("!!>=dev-libs/new-2.0");
    eco.repo("app-misc/old-2.0");
    eco.vdb("dev-libs/new-1.0");
    eco.repo("dev-libs/new-2.0");
    eco.world(&["app-misc/old", "dev-libs/new"]);
    let mut r = req(&["@world"]);
    r.upgrade.update = true;
    let plan = Engine::resolve_loaded(&eco.build(), &r);
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    assert_eq!(cpvs(&plan), ["app-misc/old-2.0", "dev-libs/new-2.0"]);
    assert_eq!(plan.blockers.len(), 1);
    assert_eq!(plan.blockers[0].kind, BlockerKind::Hard);
    assert!(plan.blockers[0].resolved);

    // (b) Reverse hard blocker (`!!dev-libs/new`) on unreplaced installed `old-1.0`
    //     refuses auto-uninstall, whereas reverse soft blocker (`!dev-libs/new`) on an
    //     orphan schedules Uninstall(old-1.0) after Merge(new-1.0).
    let mut eco2 = EcoBuilder::new();
    eco2.vdb("app-misc/old-1.0").rdepend("!!dev-libs/new");
    eco2.repo("dev-libs/new-1.0");
    let plan2 = Engine::resolve_loaded(&eco2.build(), &req(&["dev-libs/new"]));
    assert_eq!(plan2.status, ResolveStatus::Unsat);
    assert_eq!(plan2.conflict.unwrap().reason, ConflictReason::Blocker);

    let mut eco3 = EcoBuilder::new();
    eco3.vdb("app-misc/old-1.0").rdepend("!dev-libs/new");
    eco3.repo("dev-libs/new-1.0");
    let plan3 = Engine::resolve_loaded(&eco3.build(), &req(&["dev-libs/new"]));
    assert!(plan3.is_resolved(), "{:?}", plan3.conflict);
    assert_eq!(cpvs(&plan3), ["dev-libs/new-1.0", "app-misc/old-1.0"]);
    assert_eq!(plan3.actions[1].kind, ActionKind::Uninstall);
    assert_eq!(plan3.blockers[0].kind, BlockerKind::Soft);
}

#[test]
fn versioned_unslotted_target_does_not_force_rebuild_other_slots() {
    let mut eco = EcoBuilder::new();
    eco.vdb("sys-devel/gcc-13.3").slot("13");
    eco.vdb("sys-devel/gcc-14.1").slot("14");
    eco.repo("sys-devel/gcc-13.3").slot("13");
    eco.repo("sys-devel/gcc-14.1").slot("14");
    eco.repo("sys-devel/gcc-14.2").slot("14");
    eco.repo("app-misc/foo-1.0").rdepend("sys-devel/gcc:13");
    let plan = Engine::resolve_loaded(&eco.build(), &req(&["=sys-devel/gcc-14.2", "app-misc/foo"]));
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    assert_eq!(cpvs(&plan), ["app-misc/foo-1.0", "sys-devel/gcc-14.2"]);
}

#[test]
fn usepkgonly_newuse_respects_binpkg_use_and_avoids_mismatched_build_id() {
    let mut eco = EcoBuilder::new();
    eco.config
        .binrepos
        .push(mortis_store::config::BinrepoConfig {
            name: "gentoobinhost".into(),
            sync_uri: "https://binhost.example/amd64".into(),
            location: None,
            priority: 10,
            verify_signature: None,
            frozen: false,
            ..Default::default()
        });
    // Headless server profile: `-X -selinux -nginx`.
    eco.vdb("sys-apps/dbus-1.16.0").iuse("X selinux");
    eco.vdb("app-misc/mime-types-2.1.50").iuse("nginx");
    eco.vdb("app-misc/only-mismatch-0.9").iuse("X");

    // Local ebuild tree adds an unrelated disabled IUSE flag (`doc`) to dbus-1.16.2;
    // under `-uDNG`, Portage keeps `cur_iuse = pkg.iuse.all` so BUILD_ID=1 stays valid!
    eco.repo("sys-apps/dbus-1.16.2")
        .iuse("X selinux doc")
        .rdepend("X? ( x11-libs/libX11 )");
    eco.repo("app-misc/mime-types-2.1.50").iuse("nginx");
    eco.repo("app-misc/only-mismatch-1.0")
        .iuse("X")
        .rdepend("X? ( x11-libs/libX11 )");
    eco.repo("x11-libs/libX11-1.8.0");

    // Binhost publishes older matching BUILD_ID=1 and newer desktop BUILD_ID=2.
    eco.binpkg("sys-apps/dbus-1.16.2", 1)
        .iuse("X selinux")
        .remote("gentoobinhost", "https://binhost.example/amd64", None);
    eco.binpkg("sys-apps/dbus-1.16.2", 2)
        .iuse("X selinux")
        .use_flags(&["X", "selinux"])
        .rdepend("x11-libs/libX11")
        .remote("gentoobinhost", "https://binhost.example/amd64", None);

    eco.binpkg("app-misc/mime-types-2.1.50", 1)
        .iuse("nginx")
        .build_time(1_700_000_000)
        .remote("gentoobinhost", "https://binhost.example/amd64", None);
    eco.binpkg("app-misc/mime-types-2.1.50", 2)
        .iuse("nginx")
        .use_flags(&["nginx"])
        .remote("gentoobinhost", "https://binhost.example/amd64", None);

    eco.binpkg("app-misc/only-mismatch-1.0", 1)
        .iuse("X")
        .use_flags(&["X"])
        .rdepend("x11-libs/libX11")
        .remote("gentoobinhost", "https://binhost.example/amd64", None);
    eco.binpkg("x11-libs/libX11-1.8.0", 1).remote(
        "gentoobinhost",
        "https://binhost.example/amd64",
        None,
    );

    eco.world(&[
        "sys-apps/dbus",
        "app-misc/mime-types",
        "app-misc/only-mismatch",
    ]);
    let data = eco.build();

    // (1) `-uDNG @world` (`binpkg_respect_use: None`): selects `dbus` BUILD_ID=1 (`-X`),
    //     does NOT reinstall `mime-types` (+nginx), holds back mismatched `only-mismatch-1.0`,
    //     and pulls ZERO X11 packages!
    let mut r_udng = req(&["@world"]);
    r_udng.upgrade.update = true;
    r_udng.upgrade.deep = true;
    r_udng.upgrade.newuse = true;
    r_udng.binpkg.getbinpkg = true;
    r_udng.binpkg.usepkgonly = true;
    let p_udng = Engine::resolve_loaded(&data, &r_udng);
    assert!(p_udng.is_resolved(), "{:?}", p_udng.conflict);
    assert_eq!(cpvs(&p_udng), ["sys-apps/dbus-1.16.2"]);
    assert_eq!(p_udng.actions[0].kind, ActionKind::Binpkg);
    assert_eq!(p_udng.actions[0].build_id, Some(1));

    // (2) `-uDUG @world` (`--changed-use` + `-G`): same clean selection.
    let mut r_udug = r_udng.clone();
    r_udug.upgrade.newuse = false;
    r_udug.upgrade.changed_use = true;
    let p_udug = Engine::resolve_loaded(&data, &r_udug);
    assert!(p_udug.is_resolved(), "{:?}", p_udug.conflict);
    assert_eq!(cpvs(&p_udug), ["sys-apps/dbus-1.16.2"]);
    assert_eq!(p_udug.actions[0].build_id, Some(1));

    // (3) Plain `-gG` (no `-N`/`-U`, `binpkg_respect_use: None`):
    //     - When only a mismatched BUILD_ID exists, still installs it (Portage `-gG`).
    //     - When multiple BUILD_IDs exist, Portage `-gG` ignores USE mismatch and
    //       picks newest `BUILD_TIME` (BUILD_ID=2, bt=1_700_000_002 > BUILD_ID=1).
    let mut r_gg_only = req(&["app-misc/only-mismatch"]);
    r_gg_only.binpkg.getbinpkg = true;
    r_gg_only.binpkg.usepkgonly = true;
    let p_gg_only = Engine::resolve_loaded(&data, &r_gg_only);
    assert!(p_gg_only.is_resolved(), "{:?}", p_gg_only.conflict);
    assert!(cpvs(&p_gg_only).contains(&"app-misc/only-mismatch-1.0"));

    let mut r_gg_dbus = req(&["sys-apps/dbus"]);
    r_gg_dbus.binpkg.getbinpkg = true;
    r_gg_dbus.binpkg.usepkgonly = true;
    let p_gg_dbus = Engine::resolve_loaded(&data, &r_gg_dbus);
    assert!(p_gg_dbus.is_resolved(), "{:?}", p_gg_dbus.conflict);
    let dbus_act = p_gg_dbus
        .actions
        .iter()
        .find(|a| a.cpv == "sys-apps/dbus-1.16.2")
        .unwrap();
    assert_eq!(dbus_act.build_id, Some(2));

    // (4) `-g` (without `-G`, `binpkg_respect_use: None` -> "auto"):
    //     rejects mismatched binpkg and falls back to source ebuild (no X11 pulled).
    let mut r_g_only = req(&["app-misc/only-mismatch"]);
    r_g_only.binpkg.getbinpkg = true;
    let p_g_only = Engine::resolve_loaded(&data, &r_g_only);
    assert!(p_g_only.is_resolved(), "{:?}", p_g_only.conflict);
    assert_eq!(cpvs(&p_g_only), ["app-misc/only-mismatch-1.0"]);
    assert_eq!(p_g_only.actions[0].kind, ActionKind::Ebuild);
}

fn stale_vdb_bdeps_ecosystem() -> mortis_solver::SolverData {
    let mut eco = EcoBuilder::new();
    eco.vdb("dev-build/cmake-3.30");
    eco.repo("dev-build/cmake-3.30");
    eco.repo("dev-build/cmake-3.31");
    eco.vdb("dev-build/autoconf-2.73").slot("2.73");
    eco.repo("dev-build/autoconf-2.73").slot("2.73");
    eco.repo("dev-build/autoconf-2.72").slot("2.72");
    eco.repo("dev-build/meson-format-array-0");
    eco.repo("dev-build/source-only-tool-1.0");
    eco.vdb("dev-lang/python-3.14.0").slot("3.14");
    eco.repo("dev-lang/python-3.14.0").slot("3.14");
    eco.repo("dev-lang/python-3.14.1").slot("3.14");
    eco.repo("dev-lang/python-3.12.16").slot("3.12");
    eco.repo("dev-lang/python-3.11.18").slot("3.11");
    eco.repo("dev-libs/ghost-rdep-1.0");

    // Transitive VDB pkg with stale uninstalled BDEPENDs + missing RDEPEND.
    eco.vdb("dev-libs/deep-vdb-1.0")
        .rdepend("dev-libs/ghost-rdep")
        .bdepend("dev-build/meson-format-array || ( dev-lang/python:3.12 dev-lang/python:3.11 )");
    eco.repo("dev-libs/deep-vdb-1.0")
        .bdepend("dev-lang/python:3.14");

    // Installed VDB pkg with both installed (`cmake`, `python:3.14` branch) and
    // stale uninstalled (`autoconf:2.72`, `meson-format-array`, `python:3.12/3.11`) BDEPENDs.
    eco.vdb("dev-libs/glib-2.82")
        .rdepend("dev-libs/deep-vdb")
        .bdepend(
            "dev-build/cmake dev-build/autoconf:2.72 dev-build/meson-format-array \
             || ( dev-lang/python:3.12 dev-lang/python:3.11 ) \
             || ( dev-lang/python:3.14 dev-lang/python:3.12 )",
        );
    eco.repo("dev-libs/glib-2.82").rdepend("dev-libs/deep-vdb");

    // Target upgrading 0.8.8 -> 0.8.9, depending on installed `glib` + live source BDEPEND.
    eco.vdb("x11-libs/libnotify-0.8.8").rdepend("dev-libs/glib");
    eco.repo("x11-libs/libnotify-0.8.9")
        .rdepend("dev-libs/glib")
        .bdepend("dev-build/cmake dev-build/source-only-tool");
    eco.world(&["x11-libs/libnotify"]);
    eco.build()
}

#[test]
fn non_deep_vdb_cutoff_blocks_stale_bdeps_and_transitive_vdb_expansion() {
    let data = stale_vdb_bdeps_ecosystem();

    // Non-deep single-target upgrade (`deep = false`, `dynamic_deps = false`):
    // pulls ONLY target + its own live `source-only-tool` BDEPEND — zero spurious
    // transitive VDB deps (`ghost-rdep`) or stale VDB BDEPENDs (`autoconf:2.72`,
    // `meson-format-array`, `python:3.11/3.12`)!
    let mut r_static = req(&["x11-libs/libnotify"]);
    r_static.graph.dynamic_deps = false;
    let mut ru_static = r_static.clone();
    ru_static.upgrade.update = true;
    let mut ru_default = req(&["x11-libs/libnotify"]);
    ru_default.upgrade.update = true;
    for r in [r_static, ru_static, ru_default] {
        let plan = Engine::resolve_loaded(&data, &r);
        assert!(plan.is_resolved(), "{:?}", plan.conflict);
        assert_eq!(
            cpvs(&plan),
            ["dev-build/source-only-tool-1.0", "x11-libs/libnotify-0.8.9"]
        );
    }

    // Single-target non-deep sub-slot cascade & orphaned-VDB holdback stay intact!
    let mut eco = EcoBuilder::new();
    eco.vdb("dev-libs/icu-75.1").slot("0/75");
    eco.repo("dev-libs/icu-75.1").slot("0/75");
    eco.repo("dev-libs/icu-76.1").slot("0/76");
    eco.vdb("app-misc/app-1.0")
        .rdepend("dev-libs/icu:0/75=")
        .bdepend("dev-build/stale-ghost");
    eco.repo("app-misc/app-1.0").rdepend("dev-libs/icu:=");
    eco.repo("dev-build/stale-ghost-1.0");
    let mut r_icu = req(&["dev-libs/icu"]);
    r_icu.upgrade.update = true;
    let p_icu = Engine::resolve_loaded(&eco.build(), &r_icu);
    assert!(p_icu.is_resolved(), "{:?}", p_icu.conflict);
    assert_eq!(cpvs(&p_icu), ["dev-libs/icu-76.1", "app-misc/app-1.0"]);
    assert_eq!(p_icu.actions[1].change, ChangeKind::SlotRebuild);
}

#[test]
fn deep_auto_bdeps_matches_portage_dynamic_vs_static_deps() {
    let data = stale_vdb_bdeps_ecosystem();

    // Default `-uDN` (`deep = true`, `dynamic_deps = true`, `with_bdeps = None`):
    // live ebuild deps replace stale VDB deps, so only live build tools (`cmake`,
    // `python:3.14`, `source-only-tool`) and `libnotify-0.8.9` are merged.
    let mut r_dyn = req(&["@world"]);
    r_dyn.upgrade.update = true;
    r_dyn.upgrade.deep = true;
    r_dyn.upgrade.newuse = true;
    let p_dyn = Engine::resolve_loaded(&data, &r_dyn);
    assert!(p_dyn.is_resolved(), "{:?}", p_dyn.conflict);
    assert_eq!(
        cpvs(&p_dyn),
        [
            "dev-build/cmake-3.31",
            "dev-build/source-only-tool-1.0",
            "dev-lang/python-3.14.1",
            "x11-libs/libnotify-0.8.9",
        ]
    );

    // Static `-uDN --dynamic-deps=n`: under Portage 3.0.83, both `bdeps="auto"`
    // (`with_bdeps: None`) and `--with-bdeps=y` traverse VDB `BDEPEND`s against VDB
    // and visible repos, pulling satisfiable repo tools (`autoconf:2.72`,
    // `meson-format-array`, `python:3.12`) while keeping already-installed `python:3.14`
    // for `|| ( python:3.14 python:3.12 )` and never pulling the second branch `python:3.11`.
    let mut r_static_auto = r_dyn.clone();
    r_static_auto.graph.dynamic_deps = false;
    let mut r_static_y = r_static_auto.clone();
    r_static_y.graph.with_bdeps = Some(true);
    for r in [&r_static_auto, &r_static_y] {
        let p = Engine::resolve_loaded(&data, r);
        assert!(p.is_resolved(), "{:?}", p.conflict);
        let got = cpvs(&p);
        for want in [
            "dev-build/autoconf-2.72",
            "dev-build/cmake-3.31",
            "dev-build/meson-format-array-0",
            "dev-build/source-only-tool-1.0",
            "dev-lang/python-3.12.16",
            "dev-lang/python-3.14.1",
            "dev-libs/ghost-rdep-1.0",
            "x11-libs/libnotify-0.8.9",
        ] {
            assert!(got.contains(&want), "missing {want}: {got:?}");
        }
        assert!(
            !got.contains(&"dev-lang/python-3.11.18"),
            "spurious second || branch python:3.11: {got:?}"
        );
    }

    // Explicit `--with-bdeps=n` drops VDB `BDEPEND`s even under `--dynamic-deps=n`.
    let mut r_no_bdeps = r_static_auto;
    r_no_bdeps.graph.with_bdeps = Some(false);
    let p_no = Engine::resolve_loaded(&data, &r_no_bdeps);
    assert!(p_no.is_resolved(), "{:?}", p_no.conflict);
    assert_eq!(
        cpvs(&p_no),
        [
            "dev-build/cmake-3.31",
            "dev-build/source-only-tool-1.0",
            "dev-libs/ghost-rdep-1.0",
            "x11-libs/libnotify-0.8.9",
        ]
    );
}

#[test]
fn bdeps_auto_pulls_satisfiable_repo_bdeps_and_skips_unresolvable_historic_ones() {
    // (1) Binpkg-installed `dev-vcs/git` with `USE=rust` and uninstalled repo `BDEPEND`
    //     `|| ( >=dev-lang/rust-bin-1.90.0:* >=dev-lang/rust-1.90.0:* )` (CI `eco-rust-cli-uDN1-n-git`).
    let mut eco = EcoBuilder::new();
    eco.vdb("dev-vcs/git-2.56.1")
        .iuse("+rust")
        .use_flags(&["rust"])
        .bdepend("rust? ( || ( >=dev-lang/rust-bin-1.90.0:* >=dev-lang/rust-1.90.0:* ) )");
    eco.repo("dev-vcs/git-2.56.1")
        .iuse("+rust")
        .bdepend("rust? ( || ( >=dev-lang/rust-bin-1.90.0:* >=dev-lang/rust-1.90.0:* ) )");
    eco.repo("app-eselect/eselect-rust-20210703");
    eco.repo("dev-lang/rust-bin-1.99.1")
        .slot("stable/1.99")
        .rdepend("app-eselect/eselect-rust");
    eco.repo("dev-lang/rust-1.99.1")
        .slot("stable/1.99")
        .rdepend("app-eselect/eselect-rust");
    let data = eco.build();

    let mut base = req(&["dev-vcs/git"]);
    base.upgrade.update = true;
    base.upgrade.deep = true;
    base.upgrade.newuse = true;
    base.selection.oneshot = true;
    base.graph.dynamic_deps = false;

    // Default (`with_bdeps: None`, non-binpkg -> Portage `bdeps="auto"`): pulls `rust-bin`!
    let p_auto = Engine::resolve_loaded(&data, &base);
    assert!(p_auto.is_resolved(), "{:?}", p_auto.conflict);
    assert_eq!(
        cpvs(&p_auto),
        [
            "app-eselect/eselect-rust-20210703",
            "dev-lang/rust-bin-1.99.1"
        ]
    );
    // `-t` nomerge parent edge must NOT be tagged `vdb_only` since live ebuild matches.
    assert_eq!(p_auto.nomerge_nodes.len(), 1);
    assert_eq!(p_auto.nomerge_nodes[0].cpv, "dev-vcs/git-2.56.1");
    assert!(
        p_auto.nomerge_nodes[0].deps.iter().all(|d| !d.vdb_only),
        "live BDEPEND edge wrongly tagged vdb_only: {:?}",
        p_auto.nomerge_nodes
    );

    // Explicit `--with-bdeps=y` (both with and without `-k`): pulls `rust-bin`.
    for usepkg in [false, true] {
        let mut r = base.clone();
        r.binpkg.usepkg = usepkg;
        r.graph.with_bdeps = Some(true);
        let p = Engine::resolve_loaded(&data, &r);
        assert!(p.is_resolved(), "{:?}", p.conflict);
        assert_eq!(
            cpvs(&p),
            [
                "app-eselect/eselect-rust-20210703",
                "dev-lang/rust-bin-1.99.1"
            ]
        );
    }

    // `--with-bdeps=n`, `-k`, `-g`, and non-deep (`-uN1`): none pull `rust-bin`.
    let mut r_n = base.clone();
    r_n.graph.with_bdeps = Some(false);
    let mut r_k = base.clone();
    r_k.binpkg.usepkg = true;
    let mut r_g = base.clone();
    r_g.binpkg.getbinpkg = true;
    let mut r_shallow = base;
    r_shallow.upgrade.deep = false;
    for r in [r_n, r_k, r_g, r_shallow] {
        let p = Engine::resolve_loaded(&data, &r);
        assert!(p.is_resolved(), "{:?}", p.conflict);
        assert!(
            p.actions.is_empty(),
            "expected no actions, got {:?}",
            cpvs(&p)
        );
    }

    // (2) Unresolvable, masked, USE-mismatched, disjunctive, and blocker VDB `BDEPEND`s
    //     under both `with_bdeps: None` (`auto`) and `with_bdeps: Some(true)` (`y`):
    //     Portage marks installed VDB build deps `optional=True` and ignores build blockers.
    let mut eco2 = EcoBuilder::new();
    eco2.config
        .user_package_mask
        .push("dev-build/masked-tool".into());
    eco2.repo("dev-build/masked-tool-1.0");
    eco2.repo("dev-build/use-tool-1.0").iuse("needed");
    eco2.repo("dev-build/avail-alt-1.0");
    eco2.repo("dev-build/avail-conj-1.0");
    eco2.repo("dev-build/avail-unused-1.0");
    eco2.vdb("dev-libs/kept-pkg-1.0");
    eco2.repo("dev-libs/kept-pkg-1.0");
    eco2.vdb("app-misc/legacy-1.0").bdepend(
        "dev-build/missing-tool \
         dev-build/masked-tool \
         dev-build/use-tool[needed] \
         || ( dev-build/missing-tool dev-build/masked-tool ) \
         || ( dev-build/masked-tool dev-build/avail-alt ) \
         || ( ( dev-build/avail-unused dev-build/missing-tool ) dev-build/avail-conj ) \
         !dev-libs/kept-pkg !!dev-libs/kept-pkg",
    );
    eco2.repo("app-misc/legacy-1.0");
    eco2.world(&["app-misc/legacy", "dev-libs/kept-pkg"]);
    let data2 = eco2.build();

    for with_bdeps in [None, Some(true)] {
        let mut r = req(&["@world"]);
        r.upgrade.update = true;
        r.upgrade.deep = true;
        r.upgrade.newuse = true;
        r.graph.dynamic_deps = false;
        r.graph.with_bdeps = with_bdeps;
        let p = Engine::resolve_loaded(&data2, &r);
        assert!(
            p.is_resolved(),
            "with_bdeps={with_bdeps:?} failed: {:?}",
            p.conflict
        );
        assert_eq!(
            cpvs(&p),
            ["dev-build/avail-alt-1.0", "dev-build/avail-conj-1.0"],
            "with_bdeps={with_bdeps:?}"
        );
    }
}

#[test]
fn dynamic_deps_defaults_true_substitutes_live_deps_and_preserves_subslot_bindings() {
    let mut eco = EcoBuilder::new();
    eco.vdb("dev-libs/icu-75.1").slot("0/75");
    eco.repo("dev-libs/icu-75.1").slot("0/75");
    eco.repo("dev-libs/icu-76.1").slot("0/76");
    eco.repo("dev-libs/stale-dep-1.0");
    eco.repo("dev-libs/live-dep-1.0");
    eco.repo("dev-build/stale-bdep-1.0");
    eco.repo("dev-build/live-bdep-1.0");
    eco.vdb("app-misc/app-1.0")
        .rdepend("dev-libs/icu:0/75= dev-libs/stale-dep")
        .bdepend("dev-build/stale-bdep");
    eco.repo("app-misc/app-1.0")
        .rdepend("dev-libs/icu:= dev-libs/live-dep")
        .bdepend("dev-build/live-bdep");
    eco.world(&["app-misc/app"]);
    let data = eco.build();

    // Default `dynamic_deps = true` substitutes live repo deps onto VDB (`live-*`, NOT `stale-*`).
    let mut r_dyn = req(&["@world"]);
    assert!(
        r_dyn.graph.dynamic_deps,
        "ResolveRequest must default dynamic_deps to true"
    );
    r_dyn.upgrade.deep = true;
    r_dyn.graph.with_bdeps = Some(true);
    let p_dyn = Engine::resolve_loaded(&data, &r_dyn);
    assert!(p_dyn.is_resolved(), "{:?}", p_dyn.conflict);
    assert_eq!(
        cpvs(&p_dyn),
        ["dev-build/live-bdep-1.0", "dev-libs/live-dep-1.0"]
    );
    // Live-declared edges are NOT marked `vdb_only`.
    assert_eq!(p_dyn.nomerge_nodes.len(), 1);
    assert_eq!(p_dyn.nomerge_nodes[0].cpv, "app-misc/app-1.0");
    assert!(p_dyn.nomerge_nodes[0].deps.iter().all(|d| !d.vdb_only));

    // Explicit `dynamic_deps = false` reads VDB deps verbatim and tags removed live edges `vdb_only`.
    let mut r_static = r_dyn;
    r_static.graph.dynamic_deps = false;
    let p_static = Engine::resolve_loaded(&data, &r_static);
    assert!(p_static.is_resolved(), "{:?}", p_static.conflict);
    assert_eq!(
        cpvs(&p_static),
        ["dev-build/stale-bdep-1.0", "dev-libs/stale-dep-1.0"]
    );
    assert_eq!(p_static.nomerge_nodes.len(), 1);
    assert_eq!(p_static.nomerge_nodes[0].cpv, "app-misc/app-1.0");
    assert_eq!(p_static.nomerge_nodes[0].deps.len(), 2);
    assert!(
        p_static.nomerge_nodes[0].deps.iter().all(|d| d.vdb_only),
        "stale VDB deps dropped from live ebuild must be marked vdb_only: {:?}",
        p_static.nomerge_nodes
    );

    // Built `:=` sub-slot binding `dev-libs/icu:0/75=` is preserved under default `dynamic_deps = true`.
    let mut r_sub = req(&["@world"]);
    r_sub.upgrade.update = true;
    r_sub.upgrade.deep = true;
    let p_sub = Engine::resolve_loaded(&data, &r_sub);
    assert!(p_sub.is_resolved(), "{:?}", p_sub.conflict);
    let app = p_sub
        .actions
        .iter()
        .find(|a| a.cpv == "app-misc/app-1.0")
        .unwrap();
    assert_eq!(app.change, ChangeKind::SlotRebuild);
}

#[test]
fn nomerge_nodes_build_minimal_single_and_multihop_chains_and_skip_direct_roots() {
    use mortis_plan::{DepEdgeKind, NomergeTarget};

    let mut eco = EcoBuilder::new();
    // 1. Unchanged @world parent pulling a new slot `[NS]` automake:1.18.
    eco.vdb("dev-build/automake-1.16.5").slot("1.16");
    eco.repo("dev-build/automake-1.16.5").slot("1.16");
    eco.repo("dev-build/automake-1.18.0").slot("1.18");
    eco.vdb("app-misc/ns-parent-1.0")
        .rdepend("dev-build/automake:1.18");
    eco.repo("app-misc/ns-parent-1.0")
        .rdepend("dev-build/automake:1.18");

    // 2. Multi-hop unchanged chain: `@world top` -> unchanged `mid` -> planned `leaf`.
    eco.repo("dev-libs/leaf-1.0");
    eco.vdb("dev-libs/mid-1.0").rdepend("dev-libs/leaf");
    eco.repo("dev-libs/mid-1.0").rdepend("dev-libs/leaf");
    eco.vdb("app-misc/top-1.0").rdepend("dev-libs/mid");
    eco.repo("app-misc/top-1.0").rdepend("dev-libs/mid");

    // 3. Unrelated installed @world package (must NEVER appear in nomerge_nodes).
    eco.vdb("app-misc/unrelated-1.0");
    eco.repo("app-misc/unrelated-1.0");

    // 4. Direct @world package upgrading itself (must stay a normal root, NOT bridged).
    eco.vdb("app-misc/direct-1.0");
    eco.repo("app-misc/direct-1.0");
    eco.repo("app-misc/direct-2.0");

    eco.world(&[
        "app-misc/ns-parent",
        "app-misc/top",
        "app-misc/unrelated",
        "app-misc/direct",
    ]);
    let data = eco.build();

    let mut r = req(&["@world"]);
    r.upgrade.update = true;
    r.upgrade.deep = true;
    r.upgrade.newuse = true;
    let plan = Engine::resolve_loaded(&data, &r);
    assert!(plan.is_resolved(), "{:?}", plan.conflict);

    let act_idx = |cpv: &str| {
        plan.actions
            .iter()
            .position(|a| a.cpv == cpv)
            .unwrap_or_else(|| panic!("missing action {cpv} in {:?}", cpvs(&plan)))
    };
    let automake_i = act_idx("dev-build/automake-1.18.0");
    let leaf_i = act_idx("dev-libs/leaf-1.0");
    let direct_i = act_idx("app-misc/direct-2.0");
    assert_eq!(plan.actions[automake_i].change, ChangeKind::NewSlot);
    assert_eq!(plan.actions[direct_i].change, ChangeKind::Upgrade);

    let nm_cpvs: Vec<&str> = plan.nomerge_nodes.iter().map(|n| n.cpv.as_str()).collect();
    assert_eq!(
        nm_cpvs,
        [
            "app-misc/ns-parent-1.0",
            "app-misc/top-1.0",
            "dev-libs/mid-1.0"
        ],
        "must include ONLY bridging VDB nodes, never unrelated packages"
    );

    let ns_parent = &plan.nomerge_nodes[0];
    assert!(ns_parent.in_world);
    assert_eq!(ns_parent.deps.len(), 1);
    assert_eq!(ns_parent.deps[0].target, NomergeTarget::Action(automake_i));
    assert_eq!(ns_parent.deps[0].kind, DepEdgeKind::Rdepend);
    assert!(!ns_parent.deps[0].vdb_only);

    let top = &plan.nomerge_nodes[1];
    assert!(top.in_world);
    assert_eq!(top.deps.len(), 1);
    assert_eq!(top.deps[0].target, NomergeTarget::Nomerge(2));
    assert_eq!(top.deps[0].kind, DepEdgeKind::Rdepend);

    let mid = &plan.nomerge_nodes[2];
    assert!(!mid.in_world);
    assert_eq!(mid.deps.len(), 1);
    assert_eq!(mid.deps[0].target, NomergeTarget::Action(leaf_i));
    assert_eq!(mid.deps[0].kind, DepEdgeKind::Rdepend);

    // Direct @world upgrade must NOT be targeted by any nomerge node.
    assert!(
        plan.nomerge_nodes
            .iter()
            .flat_map(|n| &n.deps)
            .all(|d| d.target != NomergeTarget::Action(direct_i))
    );
}

#[test]
fn nomerge_vdb_only_distinguishes_removed_live_dep_vs_live_kept_vs_missing_ebuild() {
    use mortis_plan::{DepEdgeKind, NomergeTarget};

    let mut eco = EcoBuilder::new();
    eco.repo("dev-libs/stale-child-1.0");
    eco.repo("dev-libs/kept-child-1.0");
    eco.repo("dev-libs/no-ebuild-child-1.0");

    // 1. Live ebuild exists and dropped `stale-child` (while keeping `kept-child`).
    eco.vdb("app-misc/drifted-1.0")
        .rdepend("dev-libs/stale-child dev-libs/kept-child");
    eco.repo("app-misc/drifted-1.0")
        .rdepend("dev-libs/kept-child");

    // 2. Installed VDB package with NO live ebuild in repo -> `vdb_only` must stay `false`.
    eco.vdb("app-misc/removed-from-tree-1.0")
        .rdepend("dev-libs/no-ebuild-child");

    eco.world(&["app-misc/drifted", "app-misc/removed-from-tree"]);
    let data = eco.build();

    let mut r = req(&["@world"]);
    r.upgrade.deep = true;
    r.graph.dynamic_deps = false;
    let plan = Engine::resolve_loaded(&data, &r);
    assert!(plan.is_resolved(), "{:?}", plan.conflict);

    let act_idx = |cpv: &str| plan.actions.iter().position(|a| a.cpv == cpv).unwrap();
    let stale_i = act_idx("dev-libs/stale-child-1.0");
    let kept_i = act_idx("dev-libs/kept-child-1.0");
    let no_eb_i = act_idx("dev-libs/no-ebuild-child-1.0");

    let drifted = plan
        .nomerge_nodes
        .iter()
        .find(|n| n.cpv == "app-misc/drifted-1.0")
        .unwrap();
    let stale_edge = drifted
        .deps
        .iter()
        .find(|d| d.target == NomergeTarget::Action(stale_i))
        .unwrap();
    assert_eq!(stale_edge.kind, DepEdgeKind::Rdepend);
    assert!(stale_edge.vdb_only, "dropped live dep must be vdb_only");

    let kept_edge = drifted
        .deps
        .iter()
        .find(|d| d.target == NomergeTarget::Action(kept_i))
        .unwrap();
    assert!(
        !kept_edge.vdb_only,
        "still-declared live dep must not be vdb_only"
    );

    let removed = plan
        .nomerge_nodes
        .iter()
        .find(|n| n.cpv == "app-misc/removed-from-tree-1.0")
        .unwrap();
    let no_eb_edge = removed
        .deps
        .iter()
        .find(|d| d.target == NomergeTarget::Action(no_eb_i))
        .unwrap();
    assert!(
        !no_eb_edge.vdb_only,
        "missing live ebuild must not claim vdb_only"
    );
}

#[test]
fn newrepo_prefers_visible_ebuild_origin_and_respects_pins() {
    for (priority, expected) in [(-1100, false), (-1000, true), (50, true)] {
        let mut eco = EcoBuilder::new();
        eco.add_repo_cfg("overlay", "/nonexistent/overlay".into(), priority);
        eco.vdb("app-misc/top-1");
        eco.repo("app-misc/top-1");
        eco.repo("app-misc/top-1").repo_name("overlay");
        eco.binpkg("app-misc/top-1", 1);
        let mut data = eco.build();
        let mut request = req(&["app-misc/top"]);
        request.upgrade.newrepo = true;
        request.binpkg.usepkg = true;
        let plan = Engine::resolve_loaded(&data, &request);
        if expected {
            assert_eq!(cpvs(&plan), ["app-misc/top-1"]);
            assert_eq!(plan.actions[0].repo.as_deref(), Some("overlay"));
            assert_eq!(plan.actions[0].kind, ActionKind::Ebuild);
            assert_eq!(plan.actions[0].change, ChangeKind::Reinstall);
        } else {
            assert!(plan.actions.is_empty());
        }

        request.targets = vec!["app-misc/top::gentoo".into()];
        assert!(Engine::resolve_loaded(&data, &request).actions.is_empty());
        request.targets = vec!["app-misc/top".into()];
        request.selection.exclude = request.targets.clone();
        assert!(Engine::resolve_loaded(&data, &request).actions.is_empty());
        request.selection.exclude.clear();
        data.config
            .user_package_mask
            .push("app-misc/top::overlay".into());
        assert!(Engine::resolve_loaded(&data, &request).actions.is_empty());
    }
}

#[test]
fn newrepo_only_traverses_dependencies_when_deep() {
    let mut eco = EcoBuilder::new();
    eco.add_repo_cfg("overlay", "/nonexistent/overlay".into(), 50);
    eco.vdb("app-misc/top-1").rdepend("dev-libs/dep");
    eco.repo("app-misc/top-1").rdepend("dev-libs/dep");
    eco.vdb("dev-libs/dep-2");
    eco.repo("dev-libs/dep-1").repo_name("overlay");
    eco.world(&["app-misc/top"]);
    let data = eco.build();
    let mut request = req(&["@world"]);
    request.upgrade.newrepo = true;
    assert!(Engine::resolve_loaded(&data, &request).actions.is_empty());
    request.upgrade.deep = true;
    let plan = Engine::resolve_loaded(&data, &request);
    assert_eq!(cpvs(&plan), ["dev-libs/dep-1"]);
    assert_eq!(plan.actions[0].change, ChangeKind::Downgrade);
    request.upgrade.newrepo = false;
    assert!(Engine::resolve_loaded(&data, &request).actions.is_empty());
}

#[test]
fn newrepo_backtracking_keeps_installed_before_other_repositories_and_older_versions() {
    for fallback in ["low", "old", "both"] {
        let mut eco = EcoBuilder::new();
        eco.add_repo_cfg("high", "/nonexistent/high".into(), 50);
        eco.add_repo_cfg("low", "/nonexistent/low".into(), -2000);
        eco.vdb("app-misc/pkg-2");
        eco.repo("app-misc/pkg-2");
        eco.repo("app-misc/pkg-2")
            .repo_name("high")
            .rdepend("app-misc/missing");
        if fallback != "old" {
            eco.repo("app-misc/pkg-2").repo_name("low");
        }
        if fallback != "low" {
            eco.repo("app-misc/pkg-1").repo_name("high");
        }
        let data = eco.build();
        for update in [false, true] {
            let mut r = req(&["app-misc/pkg"]);
            r.upgrade.update = update;
            r.upgrade.newrepo = true;
            let plan = Engine::resolve_loaded(&data, &r);
            assert!(
                plan.is_resolved() && plan.actions.is_empty(),
                "{fallback}, update={update}: {:?} {:?}",
                plan.conflict,
                cpvs(&plan)
            );
        }
    }
}

#[test]
fn newrepo_binary_only_rebuilds_only_identical_cpvs() {
    for (version, update, expected) in [
        (1, false, false),
        (1, true, false),
        (2, false, true),
        (3, false, false),
        (3, true, true),
    ] {
        let mut eco = EcoBuilder::new();
        eco.add_repo_cfg("overlay", "/nonexistent/overlay".into(), 50);
        eco.vdb("app-misc/pkg-2");
        let binary = format!("app-misc/pkg-{version}");
        eco.binpkg(&binary, 1).repo_name("overlay");
        let mut r = req(&["app-misc/pkg"]);
        r.upgrade.newrepo = true;
        r.upgrade.update = update;
        r.binpkg.usepkg = true;
        r.binpkg.usepkgonly = true;
        let plan = Engine::resolve_loaded(&eco.build(), &r);
        assert!(plan.is_resolved(), "{:?}", plan.conflict);
        if expected {
            assert_eq!(cpvs(&plan), [binary]);
            assert_eq!(plan.actions[0].kind, ActionKind::Binpkg);
        } else {
            assert!(
                plan.actions.is_empty(),
                "{version}, update={update}: {:?}",
                cpvs(&plan)
            );
        }
    }
}

#[test]
fn newrepo_matches_binary_origin_after_repo_and_use_constraints() {
    let mut eco = EcoBuilder::new();
    eco.add_repo_cfg("overlay", "/nonexistent/overlay".into(), 50);
    eco.repo("app-misc/pkg-1").iuse("+foo");
    eco.repo("app-misc/pkg-1").repo_name("overlay").iuse("-foo");
    eco.binpkg("app-misc/pkg-1", 1)
        .iuse("+foo")
        .use_flags(&["foo"]);
    eco.repo("app-misc/parent-1").rdepend("app-misc/pkg[foo]");
    let data = eco.build();
    for (target, kind, repo) in [
        ("app-misc/pkg", ActionKind::Ebuild, "overlay"),
        ("app-misc/pkg::gentoo", ActionKind::Binpkg, "gentoo"),
        ("app-misc/parent", ActionKind::Binpkg, "gentoo"),
    ] {
        let mut r = req(&[target]);
        r.upgrade.newrepo = true;
        r.binpkg.usepkg = true;
        // Disable USE autounmask to verify fixed-USE SAT origin fallback
        // (`overlay` has adjustable `-foo`, which under `--autounmask=y`
        // triggers D1 Portage bug #350254 below).
        r.autounmask.enabled = Some(false);
        let plan = Engine::resolve_loaded(&data, &r);
        assert!(plan.is_resolved(), "{:?}", plan.conflict);
        let action = plan
            .actions
            .iter()
            .find(|a| a.cpv == "app-misc/pkg-1")
            .unwrap();
        assert_eq!(action.kind, kind, "{target}");
        assert_eq!(action.repo.as_deref(), Some(repo));
    }
    // Under default `--autounmask=y`, Portage bug #350254 refuses silently
    // bypassing higher-priority same-version `pkg-1::overlay` solely due to `-foo`.
    let mut r_au = req(&["app-misc/parent"]);
    r_au.upgrade.newrepo = true;
    r_au.binpkg.usepkg = true;
    let c_au = Engine::resolve_loaded(&data, &r_au)
        .conflict
        .expect("default autounmask must refuse bypassing higher-priority pkg-1::overlay");
    assert_eq!(c_au.reason, ConflictReason::UseConflict);
}

#[test]
fn newrepo_binary_without_equivalent_requires_a_justifying_atom() {
    let mut eco = EcoBuilder::new();
    eco.repo("app-misc/pkg-1");
    eco.binpkg("app-misc/pkg-2", 1).repo_name("overlay");
    eco.repo("app-misc/block-1").rdepend("!=app-misc/pkg-1");
    let data = eco.build();
    let mut r = req(&["app-misc/pkg", "app-misc/block"]);
    r.upgrade.newrepo = true;
    r.binpkg.usepkg = true;
    assert!(!Engine::resolve_loaded(&data, &r).is_resolved());
    r.targets[0] = "=app-misc/pkg-2".into();
    let plan = Engine::resolve_loaded(&data, &r);
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    assert!(
        plan.actions
            .iter()
            .any(|a| a.cpv == "app-misc/pkg-2" && a.kind == ActionKind::Binpkg)
    );
}

#[test]
fn newrepo_subslot_rebuild_without_update() {
    let mut eco = EcoBuilder::new();
    eco.add_repo_cfg("overlay", "/nonexistent/overlay".into(), 50);
    eco.vdb("dev-libs/lib-1").slot("0/1");
    eco.repo("dev-libs/lib-1").slot("0/1");
    eco.repo("dev-libs/lib-1").slot("0/2").repo_name("overlay");
    eco.vdb("app-misc/consumer-1").rdepend("dev-libs/lib:0/1=");
    eco.repo("app-misc/consumer-1").rdepend("dev-libs/lib:=");
    let data = eco.build();
    for (target, deep) in [("dev-libs/lib", false), ("app-misc/consumer", true)] {
        let mut r = req(&[target]);
        r.upgrade.newrepo = true;
        r.upgrade.deep = deep;
        let plan = Engine::resolve_loaded(&data, &r);
        assert!(plan.is_resolved(), "{:?}", plan.conflict);
        assert_eq!(
            cpvs(&plan),
            ["dev-libs/lib-1", "app-misc/consumer-1"],
            "{target}"
        );
        assert_eq!(plan.actions[1].change, ChangeKind::SlotRebuild);
    }
}

#[test]
fn newrepo_unslotted_checks_best_visible_origin_across_slots_without_update() {
    for (same_slot_overlay, new_origin) in [
        (false, "overlay"),
        (true, "gentoo"),
        (true, "overlay"),
        (false, "gentoo"),
    ] {
        let mut eco = EcoBuilder::new();
        eco.add_repo_cfg("overlay", "/nonexistent/overlay".into(), 50);
        eco.vdb("app-misc/ms-1").slot("1");
        eco.repo("app-misc/ms-1").slot("1");
        if same_slot_overlay {
            eco.repo("app-misc/ms-1").slot("1").repo_name("overlay");
        }
        eco.repo("app-misc/ms-2").slot("2").repo_name(new_origin);
        let data = eco.build();
        let mut r = req(&["app-misc/ms"]);
        r.upgrade.newrepo = true;
        let plan = Engine::resolve_loaded(&data, &r);
        assert!(plan.is_resolved(), "{:?}", plan.conflict);
        if new_origin == "overlay" {
            assert_eq!(cpvs(&plan), ["app-misc/ms-2"]);
        } else {
            assert!(plan.actions.is_empty(), "{:?}", cpvs(&plan));
        }
        r.targets = vec!["app-misc/ms:1".into()];
        assert_eq!(
            Engine::resolve_loaded(&data, &r).actions.len(),
            usize::from(same_slot_overlay)
        );
    }
}

#[test]
fn emptytree_any_of_reuses_in_graph_slot_and_preserves_standalone_vdb_slot() {
    const AUTOMAKE_ANY_OF: &str =
        "|| ( >=dev-build/automake-1.20:1.20 >=dev-build/automake-1.19:1.19 )";

    let mut eco = EcoBuilder::new();
    eco.vdb("dev-build/automake-1.19").slot("1.19");
    eco.repo("dev-build/automake-1.19").slot("1.19");
    eco.repo("dev-build/automake-1.20").slot("1.20");
    eco.vdb("dev-build/libtool-2.5.4")
        .rdepend("dev-build/automake:1.20");
    eco.repo("dev-build/libtool-2.5.4")
        .rdepend("dev-build/automake:1.20");
    eco.vdb("app-misc/consumer-1.0").bdepend(AUTOMAKE_ANY_OF);
    eco.repo("app-misc/consumer-1.0").bdepend(AUTOMAKE_ANY_OF);
    let data = eco.build();

    // (a) When `libtool` already pulls `automake:1.20` into the merge graph (Tier 3),
    // `--emptytree` (without `-u`) reuses `1.20` instead of redundantly rebuilding
    // installed `automake:1.19` (Tier 4).
    let mut r_in_graph = req(&["dev-build/libtool", "app-misc/consumer"]);
    r_in_graph.upgrade.empty_tree = true;
    r_in_graph.upgrade.update = false;
    let plan_in_graph = Engine::resolve_loaded(&data, &r_in_graph);
    assert!(plan_in_graph.is_resolved(), "{:?}", plan_in_graph.conflict);
    let got_in_graph = cpvs(&plan_in_graph);
    assert_eq!(got_in_graph.len(), 3, "{got_in_graph:?}");
    assert!(
        got_in_graph.contains(&"dev-build/automake-1.20"),
        "{got_in_graph:?}"
    );
    assert!(
        got_in_graph.contains(&"dev-build/libtool-2.5.4"),
        "{got_in_graph:?}"
    );
    assert!(
        got_in_graph.contains(&"app-misc/consumer-1.0"),
        "{got_in_graph:?}"
    );
    assert!(
        !got_in_graph.contains(&"dev-build/automake-1.19"),
        "should not redundantly rebuild automake:1.19 alongside in-graph 1.20: {got_in_graph:?}"
    );
    assert_eq!(
        plan_in_graph
            .actions
            .iter()
            .find(|a| a.cpv == "dev-build/automake-1.20")
            .unwrap()
            .change,
        ChangeKind::NewSlot
    );

    // (b) When nothing pulls `automake:1.20` into the graph, `--emptytree` (without `-u`)
    // still preserves and rebuilds user-installed `automake:1.19` (Tier 4) rather than
    // switching to uninstalled `automake:1.20` (Tier 6).
    let mut r_standalone = req(&["app-misc/consumer"]);
    r_standalone.upgrade.empty_tree = true;
    r_standalone.upgrade.update = false;
    let plan_standalone = Engine::resolve_loaded(&data, &r_standalone);
    assert!(
        plan_standalone.is_resolved(),
        "{:?}",
        plan_standalone.conflict
    );
    assert_eq!(
        cpvs(&plan_standalone),
        ["dev-build/automake-1.19", "app-misc/consumer-1.0"]
    );
    assert_eq!(plan_standalone.actions[0].change, ChangeKind::Reinstall);
}
