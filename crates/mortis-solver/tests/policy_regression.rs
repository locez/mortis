//! End-to-end solver regression tests for `policy/{visibility,disposition,routing,rank}`
//! (`VIS-01..10`, `TRG-01..09`, `DEP-01..06`, `RANK-01..02`).

mod common;

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use mortis_plan::{ActionKind, ConflictReason, ResolveRequest};
use mortis_solver::Engine;

use common::{EcoBuilder, cpvs, req};

fn temp_dir(label: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let p = std::env::temp_dir().join(format!(
        "mortis-policy-reg-{label}-{}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn emptytree_with_zero_visible_replacement_fails_unsat_instead_of_keeping_vdb() {
    let mut eco = EcoBuilder::new();
    eco.vdb("app-misc/orphan-1.0");
    // No visible repo ebuild or binpkg exists for app-misc/orphan.
    let data = eco.build();

    let mut r = req(&["app-misc/orphan"]);
    r.upgrade.empty_tree = true;
    let plan = Engine::resolve_loaded(&data, &r);
    assert!(
        !plan.is_resolved(),
        "--emptytree with zero visible replacement must fail UNSAT instead of keeping VDB; actions={:?}",
        plan.actions
    );
    let conflict = plan.conflict.expect("conflict report");
    assert_eq!(conflict.reason, ConflictReason::Unsatisfiable);
}

#[test]
fn newrepo_update_falls_back_to_higher_version_but_not_same_ver_foreign_repo() {
    // Case A: `--newrepo -u` where top exact_origin (`2.0::ovl_top`) fails SAT
    // due to a missing dependency; a strictly higher version (`1.5::gentoo`)
    // MUST still beat VDB (`1.0::gentoo`) via composed `TRG-07` (`upgrade_ver`).
    let mut eco_a = EcoBuilder::new();
    eco_a.add_repo_cfg("ovl_top", PathBuf::from("/nonexistent/ovl_top"), 100);
    eco_a.vdb("app-misc/foo-1.0").repo_name("gentoo");
    eco_a
        .repo("app-misc/foo-2.0")
        .repo_name("ovl_top")
        .rdepend("dev-libs/missing-dep");
    eco_a.repo("app-misc/foo-1.5").repo_name("gentoo");
    eco_a.repo("app-misc/foo-1.0").repo_name("gentoo");
    let data_a = eco_a.build();

    let mut r_a = req(&["app-misc/foo"]);
    r_a.upgrade.newrepo = true;
    r_a.upgrade.update = true;
    let plan_a = Engine::resolve_loaded(&data_a, &r_a);
    assert!(plan_a.is_resolved(), "{:?}", plan_a.conflict);
    assert_eq!(cpvs(&plan_a), ["app-misc/foo-1.5"]);

    // Case B: `--newrepo -u` where top exact_origin (`1.0::ovl_top`) fails SAT,
    // and only a same-version foreign repo (`1.0::ovl_other`) remains:
    // `1.0::ovl_other` MUST NOT beat installed VDB `1.0::gentoo`.
    let mut eco_b = EcoBuilder::new();
    eco_b.add_repo_cfg("ovl_top", PathBuf::from("/nonexistent/ovl_top"), 100);
    eco_b.add_repo_cfg("ovl_other", PathBuf::from("/nonexistent/ovl_other"), 50);
    eco_b.vdb("app-misc/foo-1.0").repo_name("gentoo");
    eco_b
        .repo("app-misc/foo-1.0")
        .repo_name("ovl_top")
        .rdepend("dev-libs/missing-dep");
    eco_b.repo("app-misc/foo-1.0").repo_name("ovl_other");
    eco_b.repo("app-misc/foo-1.0").repo_name("gentoo");
    let data_b = eco_b.build();

    let mut r_b = req(&["app-misc/foo"]);
    r_b.upgrade.newrepo = true;
    r_b.upgrade.update = true;
    let plan_b = Engine::resolve_loaded(&data_b, &r_b);
    assert!(plan_b.is_resolved(), "{:?}", plan_b.conflict);
    assert!(
        plan_b.actions.is_empty(),
        "same-version foreign repo must not inherit exact_origin priority over VDB: {:?}",
        plan_b.actions
    );
}

#[test]
fn cross_root_binpkg_with_bdeps_drops_bdepend_and_checks_idepend_on_broot() {
    let base = temp_dir("cross-binpkg");
    let target_root = base.join("target");
    let broot = base.join("broot");
    fs::create_dir_all(&target_root).unwrap();
    fs::create_dir_all(&broot).unwrap();

    // Populate host BROOT VDB with ONLY `dev-util/itool-1.0` (NOT `dev-util/btool`).
    let itool_dir = broot.join("var/db/pkg/dev-util/itool-1.0");
    fs::create_dir_all(&itool_dir).unwrap();
    for (k, v) in [
        ("EAPI", "8\n"),
        ("SLOT", "0\n"),
        ("repository", "gentoo\n"),
        ("KEYWORDS", "amd64\n"),
        ("USE", "amd64\n"),
        ("COUNTER", "1\n"),
    ] {
        fs::write(itool_dir.join(k), v).unwrap();
    }

    // Subcase 1: Binpkg has unsatisfied `BDEPEND=dev-util/btool` and satisfied
    // `IDEPEND=dev-util/itool`. Even with `--with-bdeps=y`, DEP-01 MUST drop
    // `BDEPEND` (no BrootUnsatisfied, no target merge of btool) and succeed!
    let mut eco_ok = EcoBuilder::new();
    eco_ok.config.root = target_root.clone();
    eco_ok.config.broot = Some(broot.clone());
    eco_ok
        .binpkg("app-misc/pkg-1.0", 1)
        .bdepend("dev-util/btool")
        .idepend("dev-util/itool");
    eco_ok.repo("dev-util/btool-1.0");
    let data_ok = eco_ok.build();

    let mut r_ok = req(&["app-misc/pkg"]);
    r_ok.binpkg.usepkg = true;
    r_ok.binpkg.usepkgonly = true;
    r_ok.graph.with_bdeps = Some(true);
    let plan_ok = Engine::resolve_loaded(&data_ok, &r_ok);
    assert!(
        plan_ok.is_resolved(),
        "cross-root binpkg with --with-bdeps=y must drop BDEPEND: {:?}",
        plan_ok.conflict
    );
    assert_eq!(cpvs(&plan_ok), ["app-misc/pkg-1.0"]);
    assert_eq!(plan_ok.actions[0].kind, ActionKind::Binpkg);

    // Subcase 2: Binpkg has unsatisfied `IDEPEND=dev-util/missing-itool` ->
    // DEP-01 MUST check IDEPEND against host BROOT and fail UNSAT!
    let mut eco_fail = EcoBuilder::new();
    eco_fail.config.root = target_root;
    eco_fail.config.broot = Some(broot);
    eco_fail
        .binpkg("app-misc/pkg-1.0", 1)
        .idepend("dev-util/missing-itool");
    let data_fail = eco_fail.build();

    let plan_fail = Engine::resolve_loaded(&data_fail, &r_ok);
    assert!(
        !plan_fail.is_resolved(),
        "cross-root binpkg with missing host BROOT IDEPEND must fail UNSAT"
    );
    let summary = format!(
        "{} {}",
        plan_fail.conflict.as_ref().unwrap().summary,
        plan_fail.conflict.as_ref().unwrap().explanation
    );
    assert!(
        summary.contains("BROOT") || summary.contains("IDEPEND"),
        "expected BROOT IDEPEND diagnostic, got: {summary}"
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn trg08_rebuilt_binaries_timestamp_end_to_end_strict_gt_vdb_and_ge_ts() {
    let run = |vdb_bt: u64, bin_bt: u64, ts: u64| -> Vec<String> {
        let mut eco = EcoBuilder::new();
        eco.vdb("app-misc/foo-1.0").build_time(vdb_bt);
        eco.binpkg("app-misc/foo-1.0", 2).build_time(bin_bt);
        let data = eco.build();
        let req = ResolveRequest {
            targets: vec!["app-misc/foo".into()],
            binpkg: mortis_plan::BinpkgPolicy {
                usepkg: true,
                usepkgonly: true,
                rebuilt_binaries: Some(true),
                rebuilt_binaries_timestamp: Some(ts),
                ..Default::default()
            },
            upgrade: mortis_plan::UpgradePolicy {
                update: true,
                ..Default::default()
            },
            ..Default::default()
        };
        let plan = Engine::resolve_loaded(&data, &req);
        assert!(plan.is_resolved(), "{:?}", plan.conflict);
        plan.actions.into_iter().map(|a| a.cpv).collect()
    };

    // Positive: bt > vdb_bt && bt >= ts -> replaces VDB.
    assert_eq!(run(150, 200, 200), ["app-misc/foo-1.0"]);
    // Negative 1: bt < vdb_bt && bt >= ts -> keeps VDB.
    assert!(run(250, 200, 150).is_empty());
    // Negative 2: bt == vdb_bt && bt >= ts -> keeps VDB.
    assert!(run(200, 200, 150).is_empty());
    // Negative 3: bt > vdb_bt && bt < ts -> keeps VDB.
    assert!(run(150, 199, 200).is_empty());
}

#[test]
fn newuse_higher_version_subslot_change_triggers_consumer_rebuild_without_update() {
    // Regression for drift fix 1 (`preferred_visible_subslot` `==` vs `>=` on
    // `same_ver_rebuild`): `-N` (without `-u`) on `dev-libs/liba` where a newer
    // version `2.0` has subslot `0/2` and installed `app-misc/consumer-1.0`
    // binds `dev-libs/liba:0/1=`. Both `build_pkg_slot_candidates` and
    // `preferred_visible_subslot` now agree `liba` moves to subslot `2`,
    // triggering `consumer` rebuild cleanly!
    let mut eco = EcoBuilder::new();
    eco.make_use("ssl");
    eco.vdb("dev-libs/liba-1.0").slot("0/1").iuse("ssl");
    eco.vdb("app-misc/consumer-1.0")
        .rdepend("dev-libs/liba:0/1=");
    eco.repo("dev-libs/liba-1.0").slot("0/1").iuse("ssl");
    eco.repo("dev-libs/liba-2.0").slot("0/2").iuse("ssl");
    eco.repo("app-misc/consumer-1.0").rdepend("dev-libs/liba:=");
    let data = eco.build();

    let mut r = req(&["dev-libs/liba"]);
    r.upgrade.newuse = true; // update = false!
    let plan = Engine::resolve_loaded(&data, &r);
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    assert_eq!(cpvs(&plan), ["dev-libs/liba-2.0", "app-misc/consumer-1.0"]);
}

#[test]
fn vis10_deferred_required_use_never_silently_downgrades_to_older_ebuild() {
    let mut eco = EcoBuilder::new();
    eco.repo("app-misc/foo-2.0")
        .iuse("a b")
        .required_use("^^ ( a b )");
    eco.repo("app-misc/foo-1.0");
    let data = eco.build();

    let plan = Engine::resolve_loaded(&data, &req(&["app-misc/foo"]));
    assert!(
        !plan.is_resolved(),
        "VIS-10 must reject foo-2.0 post-select instead of silently downgrading to foo-1.0: {:?}",
        plan.actions
    );
    let conflict = plan.conflict.unwrap();
    assert_eq!(conflict.reason, ConflictReason::UseConflict);
    assert!(
        conflict.summary.contains("REQUIRED_USE") || conflict.explanation.contains("REQUIRED_USE"),
        "expected REQUIRED_USE diagnostic, got: {} / {}",
        conflict.summary,
        conflict.explanation
    );
}

#[test]
fn cross_root_bdepend_blocker_does_not_suppress_subslot_rebuild() {
    // Regression for LOW #8 (`subslot::dep_blocks_vdb`): under cross-root
    // (`ROOT != /`), a `BDEPEND` blocker on `dev-libs/liba-2.0` targets host
    // `BROOT`, NOT target `ROOT`, so it must NOT suppress `app-misc/consumer`'s
    // bound `:=` sub-slot rebuild when `liba` upgrades `0/1` -> `0/2`.
    let tmp = temp_dir("cross-subslot-blk");
    let broot = tmp.join("broot");
    let target_root = tmp.join("target");
    std::fs::create_dir_all(broot.join("var/db/pkg")).unwrap();
    std::fs::create_dir_all(target_root.join("var/db/pkg")).unwrap();

    let mut eco = EcoBuilder::new();
    eco.vdb("dev-libs/liba-1.0").slot("0/1");
    eco.vdb("app-misc/consumer-1.0")
        .rdepend("dev-libs/liba:0/1=");
    eco.repo("dev-libs/liba-1.0").slot("0/1");
    eco.repo("dev-libs/liba-2.0")
        .slot("0/2")
        .bdepend("!app-misc/consumer");
    eco.repo("app-misc/consumer-1.0").rdepend("dev-libs/liba:=");
    let mut data = eco.build();
    data.config.root = target_root;
    data.config.broot = Some(broot);

    // Target `dev-libs/liba` directly so `app-misc/consumer` is NOT in
    // `root_target_slots`, forcing `binding_dep_blocks_vdb` -> `dep_blocks_vdb`
    // to inspect `dev-libs/liba-2.0`'s cross-root `BDEPEND` blocker directly.
    let mut r = req(&["dev-libs/liba"]);
    r.upgrade.update = true;
    let plan = Engine::resolve_loaded(&data, &r);
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    assert_eq!(cpvs(&plan), ["dev-libs/liba-2.0", "app-misc/consumer-1.0"]);
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn cross_root_vdb_dynamic_deps_uses_effective_eapi_for_depend_routing() {
    // Regression for LOW #8 (`resolvo_impl`, `graph_bfs`, `nomerge` using
    // `vdb_effective_eapi`): VDB `app-misc/app-1.0` was built under EAPI 6
    // (where `DEPEND` targets host `BROOT`), while the live repo ebuild moved
    // to EAPI 8 with `DEPEND="dev-libs/target-hdr"` (which targets `ROOT`).
    // Under `--dynamic-deps=y --with-bdeps=y -uD`, effective EAPI 8 must pull
    // `dev-libs/target-hdr` onto target `ROOT`.
    let tmp = temp_dir("cross-eff-eapi");
    let broot = tmp.join("broot");
    let target_root = tmp.join("target");
    std::fs::create_dir_all(broot.join("var/db/pkg")).unwrap();
    std::fs::create_dir_all(target_root.join("var/db/pkg")).unwrap();

    let mut eco = EcoBuilder::new();
    eco.vdb("app-misc/app-1.0").eapi("6");
    eco.repo("app-misc/app-1.0")
        .eapi("8")
        .depend("dev-libs/target-hdr");
    eco.repo("dev-libs/target-hdr-1.0").eapi("8");
    eco.world(&["app-misc/app"]);
    let mut data = eco.build();
    data.config.root = target_root;
    data.config.broot = Some(broot);

    let mut r = req(&["@world"]);
    r.upgrade.update = true;
    r.upgrade.deep = true;
    r.graph.dynamic_deps = true;
    r.graph.with_bdeps = Some(true);
    let plan = Engine::resolve_loaded(&data, &r);
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    assert_eq!(cpvs(&plan), ["dev-libs/target-hdr-1.0"]);
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn speculative_rebuild_pruning_checks_highest_visible_ebuild_for_rebuilt_binpkg() {
    // Regression for NIT #9a (`find_unneeded_speculative_rebuild_pins`):
    // `app-misc/consumer-1.0` (VDB bt=100, bound `dev-libs/liba:0/1=`) has a
    // rebuilt binpkg `1.0` (bt=200) AND a higher visible ebuild `2.0` (whose
    // dep `dev-libs/missing-dep` is unsatisfiable). Because `1.0 < 2.0`
    // (`highest_visible_ebuild`), `TRG-08` does NOT beat VDB for `consumer-1.0`.
    // When `dev-libs/liba` is held at `0/1` by `app-misc/pin-1.0`, `consumer-1.0`'s
    // speculative sub-slot rebuild must be pruned cleanly back to VDB!
    let mut eco = EcoBuilder::new();
    eco.vdb("dev-libs/liba-1.0").slot("0/1");
    eco.vdb("app-misc/pin-1.0").rdepend("=dev-libs/liba-1.0");
    eco.vdb("app-misc/consumer-1.0")
        .build_time(100)
        .rdepend("dev-libs/liba:0/1=");
    eco.repo("dev-libs/liba-1.0").slot("0/1");
    eco.repo("dev-libs/liba-2.0").slot("0/2");
    eco.repo("app-misc/pin-1.0").rdepend("=dev-libs/liba-1.0");
    eco.repo("app-misc/consumer-1.0").rdepend("dev-libs/liba:=");
    eco.repo("app-misc/consumer-2.0")
        .rdepend("dev-libs/liba:= dev-libs/unsat-only-dep");
    eco.binpkg("app-misc/consumer-1.0", 2)
        .build_time(200)
        .rdepend("dev-libs/liba:0/1=");
    eco.binpkg("app-misc/consumer-2.0", 3)
        .build_time(200)
        .rdepend("dev-libs/liba:= dev-libs/unsat-only-dep");
    eco.world(&["app-misc/pin", "app-misc/consumer"]);
    let data = eco.build();

    let mut r = req(&["@world"]);
    r.upgrade.update = true;
    r.upgrade.deep = true;
    r.binpkg.usepkg = true;
    r.binpkg.rebuilt_binaries = Some(true);
    let plan = Engine::resolve_loaded(&data, &r);
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    assert!(
        plan.actions.is_empty(),
        "unneeded speculative rebuild of consumer-1.0 must be pruned when 1.0 < highest_visible_ebuild 2.0, got: {:?}",
        plan.actions
    );
}

#[test]
fn blocker1_cross_root_eapi6_depclean_protects_and_orders_target_depend() {
    use mortis_plan::DepcleanRequest;
    use mortis_solver::Engine;

    let tmp = temp_dir("cross-eapi6-dc");
    let broot = tmp.join("broot");
    let target_root = tmp.join("target");
    fs::create_dir_all(broot.join("var/db/pkg")).unwrap();
    fs::create_dir_all(target_root.join("var/db/pkg")).unwrap();

    // Part A: Cross-root EAPI 6 @world package protects its target-root DEPEND,
    // while EAPI 8 @world package does NOT protect host-only BDEPEND on target root.
    // Part B: Two removable EAPI 6 orphans (`orphan-app` DEPENDing on `orphan-hdr`)
    // MUST be removed in reverse-DEPEND order (`orphan-app` BEFORE `orphan-hdr`)
    // with explicit `deps` edge.
    let mut eco = EcoBuilder::new();
    eco.config.root = target_root;
    eco.config.broot = Some(broot);
    eco.config.features.insert("preserve-libs".into());

    eco.vdb("app-misc/e6-world-1.0")
        .eapi("6")
        .depend("dev-libs/e6-kept-hdr");
    eco.vdb("dev-libs/e6-kept-hdr-1.0").eapi("6");
    eco.vdb("app-misc/e8-world-1.0")
        .eapi("8")
        .bdepend("dev-build/e8-host-tool");
    eco.vdb("dev-build/e8-host-tool-1.0").eapi("8");
    eco.vdb("app-misc/e6-orphan-app-1.0")
        .eapi("6")
        .depend("dev-libs/e6-orphan-hdr");
    eco.vdb("dev-libs/e6-orphan-hdr-1.0").eapi("6");
    eco.world(&["app-misc/e6-world", "app-misc/e8-world"]);
    let data = eco.build();

    let dc = Engine::depclean_loaded(&data.config, &data.vdb, &DepcleanRequest::default()).unwrap();
    let rem_cpvs: Vec<&str> = dc.remove.iter().map(|e| e.cpv.as_str()).collect();
    assert!(
        !rem_cpvs.contains(&"dev-libs/e6-kept-hdr-1.0"),
        "cross-root EAPI 6 depclean must keep target-root DEPEND protected: {rem_cpvs:?}"
    );
    assert!(
        rem_cpvs.contains(&"dev-build/e8-host-tool-1.0"),
        "cross-root EAPI 8 BDEPEND remains removable from target root: {rem_cpvs:?}"
    );
    let pos_app = rem_cpvs
        .iter()
        .position(|&c| c == "app-misc/e6-orphan-app-1.0")
        .expect("e6-orphan-app removed");
    let pos_hdr = rem_cpvs
        .iter()
        .position(|&c| c == "dev-libs/e6-orphan-hdr-1.0")
        .expect("e6-orphan-hdr removed");
    assert!(
        pos_app < pos_hdr,
        "cross-root EAPI 6 depclean_order must remove dependent before DEPEND: {rem_cpvs:?}"
    );
    assert!(
        dc.remove[pos_hdr]
            .deps
            .as_ref()
            .is_some_and(|d| d.contains(&pos_app)),
        "e6-orphan-hdr removal deps must reference e6-orphan-app: {:?}",
        dc.remove[pos_hdr].deps
    );
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn sf8_newrepo_plus_rebuilt_binaries_falls_back_to_rebuilt_binpkg_over_vdb() {
    // Under `--newrepo + --rebuilt-binaries`, higher-priority `ovl` source
    // ebuild (`foo-1.0::ovl`, `iuse="-feat"`) is `top_replacement` in slot 0
    // (`top_meta.is_binpkg == false`), ahead of rebuilt `foo-1.0::gentoo`
    // binpkg (`bt=200`). When constrained to `::gentoo` or `[feat]` (both
    // matching `foo-1.0::gentoo` origin), `rebuilt_binpkg` MUST still be active
    // and let the rebuilt `foo-1.0::gentoo` binpkg beat VDB `foo-1.0::gentoo`
    // (`bt=100`).
    let mut eco = EcoBuilder::new();
    eco.add_repo_cfg("ovl", PathBuf::from("/nonexistent/ovl"), 100);
    eco.vdb("app-misc/foo-1.0")
        .repo_name("gentoo")
        .iuse("+feat")
        .use_flags(&["feat"])
        .build_time(100);
    eco.repo("app-misc/foo-1.0").repo_name("ovl").iuse("-feat");
    eco.repo("app-misc/foo-1.0")
        .repo_name("gentoo")
        .iuse("+feat");
    eco.binpkg("app-misc/foo-1.0", 2)
        .repo_name("gentoo")
        .iuse("+feat")
        .use_flags(&["feat"])
        .build_time(200);
    eco.vdb("app-misc/parent-1.0")
        .repo_name("gentoo")
        .rdepend("app-misc/foo[feat]");
    eco.repo("app-misc/parent-1.0")
        .repo_name("gentoo")
        .rdepend("app-misc/foo[feat]");
    let data = eco.build();

    for (target, deep) in [("app-misc/foo::gentoo", false), ("app-misc/parent", true)] {
        let mut r = req(&[target]);
        r.upgrade.newrepo = true;
        r.upgrade.deep = deep;
        r.binpkg.usepkg = true;
        r.binpkg.rebuilt_binaries = Some(true);
        // Disable USE autounmask to verify fixed-USE SAT fallback (`foo-1.0::ovl`
        // has adjustable `-feat`, which under `--autounmask=y` triggers D1
        // Portage bug #350254 below).
        r.autounmask.enabled = Some(false);
        let plan = Engine::resolve_loaded(&data, &r);
        assert!(plan.is_resolved(), "{target}: {:?}", plan.conflict);
        assert_eq!(cpvs(&plan), ["app-misc/foo-1.0"], "{target}");
        assert_eq!(plan.actions[0].kind, ActionKind::Binpkg, "{target}");
        assert_eq!(plan.actions[0].repo.as_deref(), Some("gentoo"), "{target}");
    }
    // Under default `--autounmask=y`, Portage bug #350254 refuses silently
    // bypassing higher-priority `foo-1.0::ovl` solely due to adjustable `-feat`.
    let mut r_au = req(&["app-misc/parent"]);
    r_au.upgrade.newrepo = true;
    r_au.upgrade.deep = true;
    r_au.binpkg.usepkg = true;
    r_au.binpkg.rebuilt_binaries = Some(true);
    let c_au = Engine::resolve_loaded(&data, &r_au)
        .conflict
        .expect("default autounmask must refuse bypassing higher-priority foo-1.0::ovl");
    assert_eq!(c_au.reason, ConflictReason::UseConflict);
}

#[test]
fn sf8_speculative_pruning_respects_active_positive_atoms_and_reverts_cross_version() {
    // Part A: Active positive atom `<app-misc/consumer-2.0` filters out ebuild
    // `consumer-2.0`, so rebuilt binpkg `consumer-1.0` (bt=200 > vdb bt=100)
    // IS the highest matching candidate and must NOT be wrongly reverted back
    // to VDB even when `liba` stays at `0/1`.
    let mut eco_a = EcoBuilder::new();
    eco_a.vdb("dev-libs/liba-1.0").slot("0/1");
    eco_a
        .vdb("app-misc/pin-1.0")
        .rdepend("=dev-libs/liba-1.0 <app-misc/consumer-2.0");
    eco_a
        .vdb("app-misc/consumer-1.0")
        .build_time(100)
        .rdepend("dev-libs/liba:0/1=");
    eco_a.repo("dev-libs/liba-1.0").slot("0/1");
    eco_a.repo("dev-libs/liba-2.0").slot("0/2");
    eco_a
        .repo("app-misc/pin-1.0")
        .rdepend("=dev-libs/liba-1.0 <app-misc/consumer-2.0");
    eco_a
        .repo("app-misc/consumer-1.0")
        .rdepend("dev-libs/liba:=");
    eco_a
        .repo("app-misc/consumer-2.0")
        .rdepend("dev-libs/liba:=");
    eco_a
        .binpkg("app-misc/consumer-1.0", 2)
        .build_time(200)
        .rdepend("dev-libs/liba:0/1=");
    eco_a.world(&["app-misc/pin", "app-misc/consumer"]);
    let data_a = eco_a.build();

    let mut r_a = req(&["@world"]);
    r_a.upgrade.update = true;
    r_a.upgrade.deep = true;
    r_a.binpkg.usepkg = true;
    r_a.binpkg.rebuilt_binaries = Some(true);
    let plan_a = Engine::resolve_loaded(&data_a, &r_a);
    assert!(plan_a.is_resolved(), "{:?}", plan_a.conflict);
    assert_eq!(
        cpvs(&plan_a),
        ["app-misc/consumer-1.0"],
        "rebuilt binpkg 1.0 must NOT be reverted when 2.0 is excluded by active <consumer-2.0"
    );
    assert_eq!(plan_a.actions[0].kind, ActionKind::Binpkg);

    // Part B: Cross-version speculative rebuild revert — targeting ONLY
    // `dev-libs/liba` (without `-u` on non-root `consumer`), `consumer` has
    // newer ebuild `2.0` speculatively preferred only because `liba` looked like
    // upgrading `0/1 -> 0/2`. When `app-misc/pin` holds `liba` at `0/1`,
    // `consumer-2.0` MUST be reverted back to VDB `consumer-1.0`!
    let mut eco_b = EcoBuilder::new();
    eco_b.vdb("dev-libs/liba-1.0").slot("0/1");
    eco_b.vdb("app-misc/pin-1.0").rdepend("=dev-libs/liba-1.0");
    eco_b
        .vdb("app-misc/consumer-1.0")
        .rdepend("dev-libs/liba:0/1=");
    eco_b.repo("dev-libs/liba-1.0").slot("0/1");
    eco_b.repo("dev-libs/liba-2.0").slot("0/2");
    eco_b.repo("app-misc/pin-1.0").rdepend("=dev-libs/liba-1.0");
    eco_b
        .repo("app-misc/consumer-1.0")
        .rdepend("dev-libs/liba:=");
    eco_b
        .repo("app-misc/consumer-2.0")
        .rdepend("dev-libs/liba:=");
    eco_b.world(&["app-misc/pin"]);
    let data_b = eco_b.build();

    let mut r_b = req(&["dev-libs/liba", "app-misc/pin"]);
    r_b.upgrade.update = true;
    // Note: `consumer` is NOT in targets and `deep = false`, so its ONLY trigger
    // is `speculative_subslot` (preferring `2.0` over VDB `1.0`).
    let plan_b = Engine::resolve_loaded(&data_b, &r_b);
    assert!(plan_b.is_resolved(), "{:?}", plan_b.conflict);
    assert!(
        plan_b.actions.is_empty(),
        "unneeded cross-version speculative rebuild consumer-2.0 must revert to VDB 1.0: {:?}",
        plan_b.actions
    );
}

#[test]
fn sf8_uncollected_user_patch_digests_preserve_cycle_binpkg_hints_and_move_skips_old_patches() {
    use mortis_store::config::UpdateEntry;

    // Part A: When `!binpkgs_on`, `dag/graph.rs` cycle-hint probing MUST still
    // recommend `-k/-g` for a local binpkg that carries recorded `USER_PATCHES`
    // (because `user_patch_digests` is `None`, not an empty map).
    let mut eco_a = EcoBuilder::new();
    eco_a.repo("app-misc/ca-1.0").depend("app-misc/cb");
    eco_a.repo("app-misc/cb-1.0").depend("app-misc/ca");
    eco_a.binpkg("app-misc/ca-1.0", 1);
    let mut data_a = eco_a.build();
    data_a.binpkgs.set_user_patches(0, "deadbeef".repeat(8));

    let plan_a = Engine::resolve_loaded(&data_a, &req(&["app-misc/ca"]));
    assert!(!plan_a.is_resolved(), "cycle must be UNSAT without -k");
    let hints = &plan_a.conflict.as_ref().unwrap().hints;
    assert!(
        hints
            .iter()
            .any(|h| h.contains("app-misc/ca-1.0") && h.contains("-k/-g")),
        "uncollected user_patch_digests must preserve -k/-g cycle hint: {hints:?}"
    );

    // Part B: After `move dev-util/oldpkg dev-build/newpkg`, residual patches
    // under `etc/portage/patches/dev-util/oldpkg` MUST NOT exclude a clean
    // binpkg for `dev-build/newpkg`.
    let tmp = temp_dir("move-user-patches");
    let old_patch_dir = tmp.join("etc/portage/patches/dev-util/oldpkg");
    fs::create_dir_all(&old_patch_dir).unwrap();
    fs::write(old_patch_dir.join("01-legacy.patch"), b"--- a\n+++ b\n").unwrap();

    let mut eco_b = EcoBuilder::new();
    eco_b.config.config_root = tmp.clone();
    eco_b.config.updates.entries.push(UpdateEntry::Move {
        old: "dev-util/oldpkg".parse().unwrap(),
        new: "dev-build/newpkg".parse().unwrap(),
    });
    eco_b.repo("dev-build/newpkg-1.0");
    eco_b.binpkg("dev-util/oldpkg-1.0", 1);
    let data_b = eco_b.build();

    let mut r_b = req(&["dev-build/newpkg"]);
    r_b.binpkg.usepkg = true;
    r_b.binpkg.binpkg_respect_user_patches = Some(true);
    let plan_b = Engine::resolve_loaded(&data_b, &r_b);
    assert!(plan_b.is_resolved(), "{:?}", plan_b.conflict);
    assert_eq!(cpvs(&plan_b), ["dev-build/newpkg-1.0"]);
    assert_eq!(
        plan_b.actions[0].kind,
        ActionKind::Binpkg,
        "residual pre-move patches must not exclude moved binpkg"
    );
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn sf7_subslot_bindings_use_dynamic_deps_and_blocker_safety_filters_eapi4_use() {
    // Part A1 (SF 6 corrupt VDB healing): targeting `app-misc/app` directly
    // with a corrupt VDB RDEPEND (`"dev-libs/liba:0/1= ("`) MUST heal cleanly
    // via live `--dynamic-deps=y` repo dep instead of failing InvalidMetadata
    // or forcing a spurious rebuild.
    let mut eco_a1 = EcoBuilder::new();
    eco_a1.vdb("dev-libs/liba-1.0").slot("0/1");
    eco_a1.vdb("app-misc/app-1.0").rdepend("dev-libs/liba:0/1=");
    eco_a1.repo("dev-libs/liba-1.0").slot("0/1");
    eco_a1.repo("app-misc/app-1.0").rdepend("dev-libs/liba:=");
    let mut data_a1 = eco_a1.build();
    data_a1.vdb.packages[1].rdepend = "dev-libs/liba:0/1= (".into();
    let mut r_a1 = req(&["app-misc/app"]);
    r_a1.upgrade.update = true;
    r_a1.graph.dynamic_deps = true;
    let plan_a1 = Engine::resolve_loaded(&data_a1, &r_a1);
    assert!(
        plan_a1.is_resolved(),
        "live repo dep must heal corrupt VDB dep under --dynamic-deps=y: {:?}",
        plan_a1.conflict
    );
    assert!(
        plan_a1.actions.is_empty(),
        "healed VDB app-1.0 must stay kept without InvalidMetadata rebuild: {:?}",
        plan_a1.actions
    );

    // Part A2 (SF 7 `collect_subslot_bindings` dynamic EAPI + dep projection):
    // Under cross-root (`ROOT != /`), installed VDB `app-misc/app-1.0` has
    // EAPI 6 (`DEPEND` routed to host BROOT / dropped on target root), while
    // its live repo ebuild bumped to EAPI 8 (`DEPEND="dev-libs/liba:="`, target
    // root with `--with-bdeps=y`). Upgrading `dev-libs/liba` 0/1 -> 0/2 MUST
    // rebuild `app-misc/app-1.0` via `vdb_effective_eapi` + `vdb_effective_dep`!
    let tmp = temp_dir("sf7-dyn-eapi-subslot");
    let broot = tmp.join("broot");
    let target_root = tmp.join("target");
    fs::create_dir_all(broot.join("var/db/pkg")).unwrap();
    fs::create_dir_all(target_root.join("var/db/pkg")).unwrap();
    let mut eco_a2 = EcoBuilder::new();
    eco_a2.config.root = target_root;
    eco_a2.config.broot = Some(broot);
    eco_a2.vdb("dev-libs/liba-1.0").eapi("8").slot("0/1");
    eco_a2
        .vdb("app-misc/app-1.0")
        .eapi("6")
        .depend("dev-libs/liba:0/1=");
    eco_a2.repo("dev-libs/liba-1.0").eapi("8").slot("0/1");
    eco_a2.repo("dev-libs/liba-2.0").eapi("8").slot("0/2");
    eco_a2
        .repo("app-misc/app-1.0")
        .eapi("8")
        .depend("dev-libs/liba:=");
    let data_a2 = eco_a2.build();
    let mut r_a2 = req(&["dev-libs/liba"]);
    r_a2.upgrade.update = true;
    r_a2.graph.dynamic_deps = true;
    r_a2.graph.with_bdeps = Some(true);
    let plan_a2 = Engine::resolve_loaded(&data_a2, &r_a2);
    assert!(plan_a2.is_resolved(), "{:?}", plan_a2.conflict);
    assert_eq!(
        cpvs(&plan_a2),
        ["dev-libs/liba-2.0", "app-misc/app-1.0"],
        "collect_subslot_bindings must project live EAPI 8 + preserved DEPEND := binding"
    );
    let _ = fs::remove_dir_all(&tmp);

    // Part B: `blocker_safety` uses `universe.effective_vdb_use(kept_idx)` so
    // an EAPI 4 kept VDB with an undeclared `stale_flag` in `use_enabled` does
    // NOT falsely block soft-blocker auto-uninstall of `dev-libs/oldblk`.
    let mut eco_b = EcoBuilder::new();
    eco_b
        .vdb("app-misc/kept-1.0")
        .eapi("4")
        .iuse("ssl")
        .use_flags(&["amd64", "stale_flag"])
        .rdepend("stale_flag? ( dev-libs/oldblk )");
    eco_b.vdb("dev-libs/oldblk-1.0");
    eco_b
        .repo("app-misc/newpkg-1.0")
        .rdepend("!dev-libs/oldblk");
    eco_b.world(&["app-misc/kept"]);
    let data_b = eco_b.build();

    let plan_b = Engine::resolve_loaded(&data_b, &req(&["app-misc/newpkg"]));
    assert!(
        plan_b.is_resolved(),
        "filtered EAPI 4 effective_vdb_use must ignore undeclared stale_flag in blocker safety: {:?}",
        plan_b.conflict
    );
}

#[test]
fn sf8_speculative_pruning_preserves_anyof_upgrade_and_recovers_on_batch_unsat() {
    // Counterexample A: `app-1.0` has `RDEPEND="|| ( >=app-misc/consumer-2.0 app-misc/fallback )"`.
    // Even though `consumer` has `want_check == false` + `speculative_subslot`
    // and `liba` is pinned at `0/1`, active positive atom `>=app-misc/consumer-2.0`
    // does NOT match VDB `consumer-1.0`, so speculative pruning MUST keep
    // `consumer-2.0` and MUST NOT flip `app` to branch 1 (`app-misc/fallback`)!
    let mut eco_a = EcoBuilder::new();
    eco_a.vdb("dev-libs/liba-1.0").slot("0/1");
    eco_a.vdb("app-misc/pin-1.0").rdepend("=dev-libs/liba-1.0");
    eco_a
        .vdb("app-misc/consumer-1.0")
        .rdepend("dev-libs/liba:0/1=");
    eco_a.repo("dev-libs/liba-1.0").slot("0/1");
    eco_a.repo("dev-libs/liba-2.0").slot("0/2");
    eco_a.repo("app-misc/pin-1.0").rdepend("=dev-libs/liba-1.0");
    eco_a
        .repo("app-misc/consumer-1.0")
        .rdepend("dev-libs/liba:=");
    eco_a
        .repo("app-misc/consumer-2.0")
        .rdepend("dev-libs/liba:=");
    eco_a.repo("app-misc/fallback-1.0");
    eco_a
        .repo("app-misc/app-1.0")
        .rdepend("|| ( >=app-misc/consumer-2.0 app-misc/fallback )");
    let data_a = eco_a.build();

    let mut r_a = req(&["dev-libs/liba", "app-misc/pin", "app-misc/app"]);
    r_a.upgrade.update = true;
    let plan_a = Engine::resolve_loaded(&data_a, &r_a);
    assert!(plan_a.is_resolved(), "{:?}", plan_a.conflict);
    let cpvs_a = cpvs(&plan_a);
    assert!(
        cpvs_a.contains(&"app-misc/consumer-2.0") && !cpvs_a.contains(&"app-misc/fallback-1.0"),
        "speculative pruning must not break || ( >=consumer-2.0 fallback ) precedence: {cpvs_a:?}"
    );

    // Counterexample B1: unconditional `RDEPEND=">=app-misc/consumer-2.0"` plus
    // a second genuinely unneeded speculative rebuild `app-misc/other-1.0`.
    // `consumer-2.0` stays required AND `other` MUST still revert to VDB!
    let mut eco_b1 = EcoBuilder::new();
    eco_b1.vdb("dev-libs/liba-1.0").slot("0/1");
    eco_b1.vdb("app-misc/pin-1.0").rdepend("=dev-libs/liba-1.0");
    eco_b1
        .vdb("app-misc/consumer-1.0")
        .rdepend("dev-libs/liba:0/1=");
    eco_b1
        .vdb("app-misc/other-1.0")
        .rdepend("dev-libs/liba:0/1=");
    eco_b1.repo("dev-libs/liba-1.0").slot("0/1");
    eco_b1.repo("dev-libs/liba-2.0").slot("0/2");
    eco_b1
        .repo("app-misc/pin-1.0")
        .rdepend("=dev-libs/liba-1.0");
    eco_b1
        .repo("app-misc/consumer-1.0")
        .rdepend("dev-libs/liba:=");
    eco_b1
        .repo("app-misc/consumer-2.0")
        .rdepend("dev-libs/liba:=");
    eco_b1.repo("app-misc/other-1.0").rdepend("dev-libs/liba:=");
    eco_b1.repo("app-misc/other-2.0").rdepend("dev-libs/liba:=");
    eco_b1
        .repo("app-misc/app-1.0")
        .rdepend(">=app-misc/consumer-2.0");
    let data_b1 = eco_b1.build();

    let mut r_b1 = req(&["dev-libs/liba", "app-misc/pin", "app-misc/app"]);
    r_b1.upgrade.update = true;
    let plan_b1 = Engine::resolve_loaded(&data_b1, &r_b1);
    assert!(plan_b1.is_resolved(), "{:?}", plan_b1.conflict);
    let cpvs_b1 = cpvs(&plan_b1);
    assert!(
        cpvs_b1.contains(&"app-misc/consumer-2.0") && !cpvs_b1.contains(&"app-misc/other-2.0"),
        "required consumer-2.0 must stay while unneeded other-2.0 reverts to VDB: {cpvs_b1:?}"
    );

    // Counterexample B2 (batch UNSAT per-pin fallback in `prune_speculative_rebuilds`):
    // `consumer-1.0` VDB hard-blocks `app-misc/newpkg` (`!!app-misc/newpkg`),
    // whereas `consumer-2.0` drops that blocker. `app-1.0` pulls unversioned
    // `app-misc/consumer` + `app-misc/newpkg`, so `slot_atoms` matches both
    // `1.0` and `2.0` and BOTH `consumer` and `other` enter `revert_pins`.
    // Batch `[consumer->1.0, other->1.0]` hits UNSAT due to `consumer-1.0`'s
    // hard blocker, and per-pin fallback MUST still revert `other` back to VDB!
    let mut eco_b2 = EcoBuilder::new();
    eco_b2.vdb("dev-libs/liba-1.0").slot("0/1");
    eco_b2.vdb("app-misc/pin-1.0").rdepend("=dev-libs/liba-1.0");
    eco_b2
        .vdb("app-misc/consumer-1.0")
        .rdepend("dev-libs/liba:0/1= !!app-misc/newpkg");
    eco_b2
        .vdb("app-misc/other-1.0")
        .rdepend("dev-libs/liba:0/1=");
    eco_b2.repo("dev-libs/liba-1.0").slot("0/1");
    eco_b2.repo("dev-libs/liba-2.0").slot("0/2");
    eco_b2
        .repo("app-misc/pin-1.0")
        .rdepend("=dev-libs/liba-1.0");
    eco_b2
        .repo("app-misc/consumer-2.0")
        .rdepend("dev-libs/liba:=");
    eco_b2.repo("app-misc/other-1.0").rdepend("dev-libs/liba:=");
    eco_b2.repo("app-misc/other-2.0").rdepend("dev-libs/liba:=");
    eco_b2.repo("app-misc/newpkg-1.0");
    eco_b2
        .repo("app-misc/app-1.0")
        .rdepend("app-misc/consumer app-misc/newpkg");
    let data_b2 = eco_b2.build();

    let mut r_b2 = req(&["dev-libs/liba", "app-misc/pin", "app-misc/app"]);
    r_b2.upgrade.update = true;
    let plan_b2 = Engine::resolve_loaded(&data_b2, &r_b2);
    assert!(plan_b2.is_resolved(), "{:?}", plan_b2.conflict);
    let cpvs_b2 = cpvs(&plan_b2);
    assert!(
        cpvs_b2.contains(&"app-misc/consumer-2.0")
            && cpvs_b2.contains(&"app-misc/newpkg-1.0")
            && !cpvs_b2.contains(&"app-misc/other-2.0"),
        "per-pin fallback on batch UNSAT must revert other-2.0 while keeping consumer-2.0: {cpvs_b2:?}"
    );
}
