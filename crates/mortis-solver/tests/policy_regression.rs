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
    r.empty_tree = true;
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
    r_a.newrepo = true;
    r_a.update = true;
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
    r_b.newrepo = true;
    r_b.update = true;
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
    r_ok.usepkg = true;
    r_ok.usepkgonly = true;
    r_ok.with_bdeps = Some(true);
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
            usepkg: true,
            usepkgonly: true,
            update: true,
            rebuilt_binaries: Some(true),
            rebuilt_binaries_timestamp: Some(ts),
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
    r.newuse = true; // update = false!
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
    let tmp = std::env::temp_dir().join(format!(
        "mortis-pol-cross-subslot-blk-{}",
        std::process::id()
    ));
    let broot = tmp.join("broot");
    let target_root = tmp.join("target");
    let _ = std::fs::remove_dir_all(&tmp);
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
    r.update = true;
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
    let tmp =
        std::env::temp_dir().join(format!("mortis-pol-cross-eff-eapi-{}", std::process::id()));
    let broot = tmp.join("broot");
    let target_root = tmp.join("target");
    let _ = std::fs::remove_dir_all(&tmp);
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
    r.update = true;
    r.deep = true;
    r.dynamic_deps = true;
    r.with_bdeps = Some(true);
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
    r.update = true;
    r.deep = true;
    r.usepkg = true;
    r.rebuilt_binaries = Some(true);
    let plan = Engine::resolve_loaded(&data, &r);
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    assert!(
        plan.actions.is_empty(),
        "unneeded speculative rebuild of consumer-1.0 must be pruned when 1.0 < highest_visible_ebuild 2.0, got: {:?}",
        plan.actions
    );
}
