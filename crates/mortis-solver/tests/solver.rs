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
    r.update = true;
    r.deep = true;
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
    r2.update = true;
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

    let plan_hold = Engine::resolve_loaded(&data2, &r);
    assert!(plan_hold.is_resolved(), "{:?}", plan_hold.conflict);
    assert!(
        plan_hold.actions.is_empty(),
        "expected icu held back at 0/75 with zero rebuilds or leaked BDEPENDs, got {:?}",
        plan_hold.actions
    );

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
    req_u.update = true;
    req_u.deep = true;
    req_u.changed_use = true;
    let plan_u = Engine::resolve_loaded(&data, &req_u);
    assert!(plan_u.is_resolved());
    assert!(plan_u.actions.is_empty(), "{:?}", plan_u.actions);

    let mut req_n = req(&["@world"]);
    req_n.update = true;
    req_n.deep = true;
    req_n.newuse = true;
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
    r.update = true;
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
    r.update = true;
    r.deep = true;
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
    rk.usepkg = true;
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
    rg.usepkgonly = true;
    rg.binpkg_respect_use = Some(true);
    assert_eq!(
        Engine::resolve_loaded(&data2, &rg).status,
        ResolveStatus::Unsat
    );

    rg.binpkg_respect_use = Some(false);
    let ok = Engine::resolve_loaded(&data2, &rg);
    assert!(ok.is_resolved(), "{:?}", ok.conflict);
    assert_eq!(ok.actions[0].kind, ActionKind::Binpkg);

    // Remote binhost priority takes precedence over newer build_time/build_id (bintree.py:1391).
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
        });
    eco3.binpkg("app-misc/prio-1.0", 9)
        .remote("low", "https://low.example", None);
    eco3.binpkg("app-misc/prio-1.0", 1)
        .remote("high", "https://high.example", None);
    let mut r_prio = req(&["app-misc/prio"]);
    r_prio.getbinpkg = true;
    let p_prio = Engine::resolve_loaded(&eco3.build(), &r_prio);
    assert!(p_prio.is_resolved(), "{:?}", p_prio.conflict);
    assert_eq!(p_prio.actions[0].kind, ActionKind::Binpkg);
    assert_eq!(p_prio.actions[0].build_id, Some(1));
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
    r_shallow.update = true;
    assert!(Engine::resolve_loaded(&data, &r_shallow).actions.is_empty());

    let mut r_no_bdeps = req(&["@world"]);
    r_no_bdeps.update = true;
    r_no_bdeps.deep = true;
    r_no_bdeps.with_bdeps = Some(false);
    assert_eq!(
        cpvs(&Engine::resolve_loaded(&data, &r_no_bdeps)),
        ["dev-libs/mid-2.0"]
    );

    let mut r_bdeps = r_no_bdeps.clone();
    r_bdeps.with_bdeps = Some(true);
    assert_eq!(
        cpvs(&Engine::resolve_loaded(&data, &r_bdeps)),
        ["dev-build/tool-2.0", "dev-libs/mid-2.0"]
    );

    let p_reinstall = Engine::resolve_loaded(&data, &req(&["app-misc/top"]));
    assert_eq!(cpvs(&p_reinstall), ["app-misc/top-1.0"]);
    assert_eq!(p_reinstall.actions[0].repo.as_deref(), Some("gentoo"));

    let mut r_nr = req(&["app-misc/top"]);
    r_nr.noreplace = true;
    assert!(Engine::resolve_loaded(&data, &r_nr).actions.is_empty());

    let mut r_e = req(&["app-misc/top"]);
    r_e.empty_tree = true;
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
    rw.update = true;
    rw.changed_slot = true;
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
    ri.update = true;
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
    r.update = true;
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
    r_udng.update = true;
    r_udng.deep = true;
    r_udng.newuse = true;
    r_udng.getbinpkg = true;
    r_udng.usepkgonly = true;
    let p_udng = Engine::resolve_loaded(&data, &r_udng);
    assert!(p_udng.is_resolved(), "{:?}", p_udng.conflict);
    assert_eq!(cpvs(&p_udng), ["sys-apps/dbus-1.16.2"]);
    assert_eq!(p_udng.actions[0].kind, ActionKind::Binpkg);
    assert_eq!(p_udng.actions[0].build_id, Some(1));

    // (2) `-uDUG @world` (`--changed-use` + `-G`): same clean selection.
    let mut r_udug = r_udng.clone();
    r_udug.newuse = false;
    r_udug.changed_use = true;
    let p_udug = Engine::resolve_loaded(&data, &r_udug);
    assert!(p_udug.is_resolved(), "{:?}", p_udug.conflict);
    assert_eq!(cpvs(&p_udug), ["sys-apps/dbus-1.16.2"]);
    assert_eq!(p_udug.actions[0].build_id, Some(1));

    // (3) Plain `-gG` (no `-N`/`-U`, `binpkg_respect_use: None`):
    //     - When only a mismatched BUILD_ID exists, still installs it (Portage `-gG`).
    //     - When both matching and mismatched BUILD_IDs exist, prefers matching BUILD_ID=1.
    let mut r_gg_only = req(&["app-misc/only-mismatch"]);
    r_gg_only.getbinpkg = true;
    r_gg_only.usepkgonly = true;
    let p_gg_only = Engine::resolve_loaded(&data, &r_gg_only);
    assert!(p_gg_only.is_resolved(), "{:?}", p_gg_only.conflict);
    assert!(cpvs(&p_gg_only).contains(&"app-misc/only-mismatch-1.0"));

    let mut r_gg_dbus = req(&["sys-apps/dbus"]);
    r_gg_dbus.getbinpkg = true;
    r_gg_dbus.usepkgonly = true;
    let p_gg_dbus = Engine::resolve_loaded(&data, &r_gg_dbus);
    assert!(p_gg_dbus.is_resolved(), "{:?}", p_gg_dbus.conflict);
    assert_eq!(cpvs(&p_gg_dbus), ["sys-apps/dbus-1.16.2"]);
    assert_eq!(p_gg_dbus.actions[0].build_id, Some(1));

    // (4) `-g` (without `-G`, `binpkg_respect_use: None` -> "auto"):
    //     rejects mismatched binpkg and falls back to source ebuild (no X11 pulled).
    let mut r_g_only = req(&["app-misc/only-mismatch"]);
    r_g_only.getbinpkg = true;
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
    let mut ru = req(&["x11-libs/libnotify"]);
    ru.update = true;
    for r in [req(&["x11-libs/libnotify"]), ru] {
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
    r_icu.update = true;
    let p_icu = Engine::resolve_loaded(&eco.build(), &r_icu);
    assert!(p_icu.is_resolved(), "{:?}", p_icu.conflict);
    assert_eq!(cpvs(&p_icu), ["dev-libs/icu-76.1", "app-misc/app-1.0"]);
    assert_eq!(p_icu.actions[1].change, ChangeKind::SlotRebuild);
}

#[test]
fn deep_auto_bdeps_keeps_vdb_installed_tools_and_skips_uninstalled_bdeps() {
    let data = stale_vdb_bdeps_ecosystem();

    // `-uDN` (`deep = true`, `with_bdeps = None`, `dynamic_deps = false`):
    // upgrades installed VDB build tools (`cmake`, `python:3.14`) and source-built
    // `libnotify-0.8.9` (+ its own live `source-only-tool`), while skipping stale
    // uninstalled VDB BDEPENDs (`meson-format-array`, `autoconf:2.72`, `python:3.11/3.12`).
    let mut r_auto = req(&["@world"]);
    r_auto.update = true;
    r_auto.deep = true;
    r_auto.newuse = true;
    let p_auto = Engine::resolve_loaded(&data, &r_auto);
    assert!(p_auto.is_resolved(), "{:?}", p_auto.conflict);
    let auto_cpvs = cpvs(&p_auto);
    for want in [
        "dev-build/cmake-3.31",
        "dev-lang/python-3.14.1",
        "dev-build/source-only-tool-1.0",
        "x11-libs/libnotify-0.8.9",
    ] {
        assert!(auto_cpvs.contains(&want), "missing {want}: {auto_cpvs:?}");
    }
    for unwanted in [
        "dev-build/autoconf-2.72",
        "dev-build/meson-format-array-0",
        "dev-lang/python-3.12.16",
        "dev-lang/python-3.11.18",
    ] {
        assert!(
            !auto_cpvs.contains(&unwanted),
            "spurious {unwanted}: {auto_cpvs:?}"
        );
    }

    // Explicit `--with-bdeps=y` under `--deep` STILL enforces VDB BDEPENDs strictly.
    let mut r_strict = r_auto;
    r_strict.with_bdeps = Some(true);
    let p_strict = Engine::resolve_loaded(&data, &r_strict);
    assert!(p_strict.is_resolved(), "{:?}", p_strict.conflict);
    let strict_cpvs = cpvs(&p_strict);
    for want in [
        "dev-build/autoconf-2.72",
        "dev-build/meson-format-array-0",
        "dev-lang/python-3.12.16",
    ] {
        assert!(
            strict_cpvs.contains(&want),
            "missing {want}: {strict_cpvs:?}"
        );
    }
}

#[test]
fn opt_in_dynamic_deps_substitutes_live_deps_and_preserves_subslot_bindings() {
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

    // Default `dynamic_deps = false` with `--deep --with-bdeps=y` reads VDB deps verbatim.
    let mut r_static = req(&["@world"]);
    r_static.deep = true;
    r_static.with_bdeps = Some(true);
    let p_static = Engine::resolve_loaded(&data, &r_static);
    assert!(p_static.is_resolved(), "{:?}", p_static.conflict);
    assert_eq!(
        cpvs(&p_static),
        ["dev-build/stale-bdep-1.0", "dev-libs/stale-dep-1.0"]
    );

    // Opt-in `dynamic_deps = true` substitutes live repo deps onto VDB (`live-*`, NOT `stale-*`).
    let mut r_dyn = r_static;
    r_dyn.dynamic_deps = true;
    let p_dyn = Engine::resolve_loaded(&data, &r_dyn);
    assert!(p_dyn.is_resolved(), "{:?}", p_dyn.conflict);
    assert_eq!(
        cpvs(&p_dyn),
        ["dev-build/live-bdep-1.0", "dev-libs/live-dep-1.0"]
    );

    // Built `:=` sub-slot binding `dev-libs/icu:0/75=` is preserved under `dynamic_deps = true`.
    let mut r_sub = req(&["@world"]);
    r_sub.update = true;
    r_sub.deep = true;
    r_sub.dynamic_deps = true;
    let p_sub = Engine::resolve_loaded(&data, &r_sub);
    assert!(p_sub.is_resolved(), "{:?}", p_sub.conflict);
    let app = p_sub
        .actions
        .iter()
        .find(|a| a.cpv == "app-misc/app-1.0")
        .unwrap();
    assert_eq!(app.change, ChangeKind::SlotRebuild);
}
