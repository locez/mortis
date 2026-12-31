//! Regression tests directly exercising all 14 SAT & depclean Portage 3.0.83
//! parity findings (`SAT-1` through `SAT-14`).

mod common;

use std::path::PathBuf;

use mortis_plan::{
    ActionKind, ChangeKind, ConfigChange, ConflictReason, DepcleanRequest, ResolveStatus,
};
use mortis_solver::{Engine, SolverConfig};
use mortis_store::config::BinrepoConfig;

use common::{
    EcoBuilder, TempFsRoot, cpvs, req, setup_minimal_portage_root, write_file, write_vdb_pkg,
};

fn depclean_removed(eco: EcoBuilder) -> Vec<String> {
    let data = eco.build();
    let plan = Engine::depclean_loaded(&data.config, &data.vdb, &DepcleanRequest::default())
        .expect("depclean must succeed");
    plan.remove.into_iter().map(|e| e.cpv).collect()
}

fn on_disk_depclean(cfg_root: &std::path::Path, req: &DepcleanRequest) -> Vec<String> {
    let engine = Engine::new(SolverConfig {
        root: cfg_root.to_path_buf(),
        config_root: cfg_root.to_path_buf(),
        ..Default::default()
    });
    engine
        .depclean(req)
        .expect("on-disk depclean must succeed")
        .remove
        .into_iter()
        .map(|e| e.cpv)
        .collect()
}

fn write_md5_cache(repo: &std::path::Path, cat: &str, pf: &str, slot: &str, extra: &str) {
    let pn = pf.rsplit_once('-').unwrap().0;
    let eb_path = repo.join(cat).join(pn).join(format!("{pf}.ebuild"));
    let body = format!("EAPI=8\nSLOT=\"{slot}\"\nKEYWORDS=\"amd64\"\nLICENSE=\"MIT\"\n{extra}");
    write_file(&eb_path, &body);
    let md5 = mortis_store::digest::HashAlgo::Md5.hex_digest(body.as_bytes());
    let cache = format!("EAPI=8\nSLOT={slot}\nKEYWORDS=amd64\nLICENSE=MIT\n{extra}_md5_={md5}\n");
    write_file(&repo.join("metadata/md5-cache").join(cat).join(pf), &cache);
}

#[test]
fn sat1_depclean_three_tier_visibility_and_anyof_ranking() {
    // (a) Multi-slot @world with higher slot in package.mask -> remove masked slot 2.0.
    let mut eco_mask = EcoBuilder::new();
    eco_mask.vdb("app-misc/foo-1.0").slot("1");
    eco_mask.vdb("app-misc/foo-2.0").slot("2");
    eco_mask.world(&["app-misc/foo"]);
    eco_mask
        .config
        .user_package_mask
        .push(">=app-misc/foo-2.0".into());
    assert_eq!(depclean_removed(eco_mask), ["app-misc/foo-2.0"]);

    // (b) Higher slot masked by KEYWORDS="~amd64" -> remove masked slot 2.0.
    let mut eco_kw = EcoBuilder::new();
    eco_kw.vdb("app-misc/foo-1.0").slot("1");
    eco_kw.vdb("app-misc/foo-2.0").slot("2").0.keywords =
        mortis_pms::parse_keywords("~amd64").unwrap();
    eco_kw.world(&["app-misc/foo"]);
    assert_eq!(depclean_removed(eco_kw), ["app-misc/foo-2.0"]);

    // (c) Higher slot masked by unaccepted LICENSE -> remove masked slot 2.0.
    let mut eco_lic = EcoBuilder::new();
    eco_lic
        .config
        .vars
        .insert("ACCEPT_LICENSE".into(), "MIT".into());
    eco_lic.vdb("app-misc/foo-1.0").slot("1").license("MIT");
    eco_lic
        .vdb("app-misc/foo-2.0")
        .slot("2")
        .license("Proprietary-EULA");
    eco_lic.world(&["app-misc/foo"]);
    assert_eq!(depclean_removed(eco_lic), ["app-misc/foo-2.0"]);

    // (d) Tier 3 (`_equiv_ebuild_visible`): higher slot dropped from on-disk repo -> remove 2.0.
    let tmp = TempFsRoot::new("sat1-equiv");
    let cfg_root = tmp.path().join("cfg");
    let repo_dir = tmp.path().join("repo");
    setup_minimal_portage_root(&cfg_root, &repo_dir);
    write_file(
        &repo_dir.join("metadata/layout.conf"),
        "masters =\ncache-formats = md5-dict\n",
    );
    write_md5_cache(&repo_dir, "app-misc", "foo-1.0", "1", "");
    write_vdb_pkg(&cfg_root, "app-misc", "foo-1.0", "1", "");
    write_vdb_pkg(&cfg_root, "app-misc", "foo-2.0", "2", "");
    write_file(&cfg_root.join("var/lib/portage/world"), "app-misc/foo\n");
    let rm_t3 = on_disk_depclean(&cfg_root, &DepcleanRequest::default());
    assert_eq!(rm_t3, ["app-misc/foo-2.0"]);

    // (e) `|| ( app-misc/a app-misc/b )` with `a` in package.mask -> keep visible `b`, remove `a`.
    let mut eco_any = EcoBuilder::new();
    eco_any.vdb("app-misc/a-1.0");
    eco_any.vdb("app-misc/b-1.0");
    eco_any
        .vdb("app-misc/top-1.0")
        .rdepend("|| ( app-misc/a app-misc/b )");
    eco_any.world(&["app-misc/top"]);
    eco_any.config.user_package_mask.push("app-misc/a".into());
    assert_eq!(depclean_removed(eco_any), ["app-misc/a-1.0"]);

    // (f) `|| ( app-misc/a app-misc/b )` with both masked -> falls back to leftmost `a`, removes `b`.
    let mut eco_both = EcoBuilder::new();
    eco_both.vdb("app-misc/a-1.0");
    eco_both.vdb("app-misc/b-1.0");
    eco_both
        .vdb("app-misc/top-1.0")
        .rdepend("|| ( app-misc/a app-misc/b )");
    eco_both.world(&["app-misc/top"]);
    eco_both.config.user_package_mask.push("app-misc/a".into());
    eco_both.config.user_package_mask.push("app-misc/b".into());
    assert_eq!(depclean_removed(eco_both), ["app-misc/b-1.0"]);
}

#[test]
fn sat2_emptytree_partial_target_guards_kept_vdb_rdeps() {
    for with_consumer_eb in [true, false] {
        let mut eco = EcoBuilder::new();
        eco.vdb("app-misc/lib-1.0").slot("0/1");
        eco.vdb("app-misc/other-1.0");
        eco.vdb("app-misc/consumer-1.0")
            .rdepend("<app-misc/lib-2.0 app-misc/other");
        eco.repo("app-misc/lib-1.0").slot("0/1");
        eco.repo("app-misc/lib-2.0").slot("0/2");
        eco.repo("app-misc/other-1.0");
        if with_consumer_eb {
            eco.repo("app-misc/consumer-1.0")
                .rdepend("<app-misc/lib-2.0 app-misc/other");
            eco.repo("app-misc/consumer-2.0")
                .rdepend(">=app-misc/lib-2.0 app-misc/other");
        }
        eco.world(&["app-misc/consumer"]);
        let data = eco.build();

        for update in [false, true] {
            let mut r = req(&["app-misc/lib"]);
            r.upgrade.empty_tree = true;
            r.upgrade.deep = true;
            r.upgrade.update = update;
            let plan = Engine::resolve_loaded(&data, &r);
            assert!(
                plan.is_resolved(),
                "with_consumer_eb={with_consumer_eb}, update={update}: {:?}",
                plan.conflict
            );
            assert_eq!(
                cpvs(&plan),
                ["app-misc/lib-1.0"],
                "must protect kept consumer-1.0 and rebuild only lib-1.0 (with_consumer_eb={with_consumer_eb}, update={update})"
            );
            assert_eq!(plan.actions[0].change, ChangeKind::Reinstall);
        }
    }
}

#[test]
fn sat3_depclean_dynamic_deps_preserves_second_slot_bound_subslot() {
    let tmp = TempFsRoot::new("sat3-dyn-slot");
    let cfg_root = tmp.path().join("cfg");
    let repo_dir = tmp.path().join("repo");
    setup_minimal_portage_root(&cfg_root, &repo_dir);
    write_file(
        &repo_dir.join("metadata/layout.conf"),
        "masters =\ncache-formats = md5-dict\n",
    );
    write_md5_cache(&repo_dir, "app-misc", "lib-1.0", "1/1", "");
    write_md5_cache(&repo_dir, "app-misc", "lib-2.0", "2/2", "");
    // Live ebuild dropped `:2=` and kept only `:1=`.
    write_md5_cache(
        &repo_dir,
        "app-misc",
        "app-1.0",
        "0",
        "RDEPEND=app-misc/lib:1=\n",
    );

    write_vdb_pkg(&cfg_root, "app-misc", "lib-1.0", "1/1", "");
    write_vdb_pkg(&cfg_root, "app-misc", "lib-2.0", "2/2", "");
    write_vdb_pkg(
        &cfg_root,
        "app-misc",
        "app-1.0",
        "0",
        "app-misc/lib:1/1= app-misc/lib:2/2=",
    );
    write_file(&cfg_root.join("var/lib/portage/world"), "app-misc/app\n");

    let removed = on_disk_depclean(
        &cfg_root,
        &DepcleanRequest {
            dynamic_deps: true,
            ..Default::default()
        },
    );
    assert!(
        removed.is_empty(),
        "second bound sub-slot dep app-misc/lib:2/2= must be preserved: {removed:?}"
    );
}

#[test]
fn sat4_deferred_required_use_post_selection_and_autounmask() {
    // (a) Fresh install: higher version foo-2.0 violates REQUIRED_USE -> fail UNSAT on foo-2.0
    //     instead of silently downgrading to foo-1.0.
    let mut eco1 = EcoBuilder::new();
    eco1.make_use("a b");
    eco1.repo("app-misc/foo-1.0").iuse("a b");
    eco1.repo("app-misc/foo-2.0")
        .iuse("a b")
        .required_use("^^ ( a b )");
    let p1 = Engine::resolve_loaded(&eco1.build(), &req(&["app-misc/foo"]));
    assert_eq!(
        p1.status,
        ResolveStatus::Unsat,
        "got actions: {:?}",
        cpvs(&p1)
    );
    let c1 = p1.conflict.as_ref().unwrap();
    assert_eq!(c1.reason, ConflictReason::UseConflict);
    assert!(
        c1.explanation.contains("REQUIRED_USE"),
        "{}",
        c1.explanation
    );
    assert!(
        c1.config_changes.iter().any(|ch| matches!(
            ch,
            ConfigChange::Use { atom, flags, .. }
                if atom == "=app-misc/foo-2.0" && (flags == &["-b"] || flags == &["-a"])
        )),
        "expected USE fix for =app-misc/foo-2.0: {:?}",
        c1.config_changes
    );

    // (b) Upgrade (-uD @world): foo-1.0 installed, foo-2.0 violates REQUIRED_USE -> fail UNSAT
    //     instead of returning empty actions with zero diagnostic.
    let mut eco2 = EcoBuilder::new();
    eco2.make_use("a b");
    eco2.vdb("app-misc/foo-1.0")
        .iuse("a b")
        .use_flags(&["a", "b"]);
    eco2.repo("app-misc/foo-1.0").iuse("a b");
    eco2.repo("app-misc/foo-2.0")
        .iuse("a b")
        .required_use("^^ ( a b )");
    eco2.world(&["app-misc/foo"]);
    let mut r_ud = req(&["@world"]);
    r_ud.upgrade.update = true;
    r_ud.upgrade.deep = true;
    let p2 = Engine::resolve_loaded(&eco2.build(), &r_ud);
    assert_eq!(
        p2.status,
        ResolveStatus::Unsat,
        "got actions: {:?}",
        cpvs(&p2)
    );
    assert_eq!(
        p2.conflict.as_ref().unwrap().reason,
        ConflictReason::UseConflict
    );

    // (c) `|| ( foo bar )`: foo violates REQUIRED_USE -> select foo and report REQUIRED_USE
    //     rather than silently falling over to bar.
    let mut eco3 = EcoBuilder::new();
    eco3.make_use("a b");
    eco3.repo("app-misc/foo-1.0")
        .iuse("a b")
        .required_use("^^ ( a b )");
    eco3.repo("app-misc/bar-1.0");
    eco3.repo("app-misc/app-1.0")
        .rdepend("|| ( app-misc/foo app-misc/bar )");
    let p3 = Engine::resolve_loaded(&eco3.build(), &req(&["app-misc/app"]));
    assert_eq!(
        p3.status,
        ResolveStatus::Unsat,
        "got actions: {:?}",
        cpvs(&p3)
    );
    let c3 = p3.conflict.as_ref().unwrap();
    assert_eq!(c3.reason, ConflictReason::UseConflict);
    assert!(
        c3.explanation.contains("=app-misc/foo-1.0"),
        "{}",
        c3.explanation
    );

    // (d) Incoming USE-dep lock is honored during post-selection REQUIRED_USE autounmask.
    let mut eco4 = EcoBuilder::new();
    eco4.make_use("a b");
    eco4.repo("app-misc/foo-1.0")
        .iuse("a b")
        .required_use("^^ ( a b )");
    eco4.repo("app-misc/parent-1.0").rdepend("app-misc/foo[b]");
    let p4 = Engine::resolve_loaded(&eco4.build(), &req(&["app-misc/parent"]));
    assert_eq!(p4.status, ResolveStatus::Unsat);
    let c4 = p4.conflict.as_ref().unwrap();
    assert_eq!(
        c4.config_changes,
        vec![ConfigChange::Use {
            atom: "=app-misc/foo-1.0".into(),
            flags: vec!["-a".into()],
            reason: Some("satisfies REQUIRED_USE: ^^ ( a b )".into()),
        }]
    );
}

#[test]
fn sat5_installed_vdb_visibility_permits_visible_downgrades() {
    let mut r_ud = req(&["@world"]);
    r_ud.upgrade.update = true;
    r_ud.upgrade.deep = true;

    // (a) package.mask on installed foo-2.0 -> downgrade to visible foo-1.0.
    let mut eco_mask = EcoBuilder::new();
    eco_mask.vdb("app-misc/foo-2.0");
    eco_mask.repo("app-misc/foo-1.0");
    eco_mask.repo("app-misc/foo-2.0");
    eco_mask
        .config
        .user_package_mask
        .push(">=app-misc/foo-2.0".into());
    eco_mask.world(&["app-misc/foo"]);
    let pm = Engine::resolve_loaded(&eco_mask.build(), &r_ud);
    assert!(pm.is_resolved(), "{:?}", pm.conflict);
    assert_eq!(cpvs(&pm), ["app-misc/foo-1.0"]);
    assert_eq!(pm.actions[0].change, ChangeKind::Downgrade);

    // (b) unaccepted LICENSE on installed foo-2.0 -> downgrade to visible foo-1.0.
    let mut eco_lic = EcoBuilder::new();
    eco_lic
        .config
        .vars
        .insert("ACCEPT_LICENSE".into(), "MIT".into());
    eco_lic.vdb("app-misc/foo-2.0").license("Proprietary-EULA");
    eco_lic.repo("app-misc/foo-1.0").license("MIT");
    eco_lic.repo("app-misc/foo-2.0").license("Proprietary-EULA");
    eco_lic.world(&["app-misc/foo"]);
    let pl = Engine::resolve_loaded(&eco_lic.build(), &r_ud);
    assert!(pl.is_resolved(), "{:?}", pl.conflict);
    assert_eq!(cpvs(&pl), ["app-misc/foo-1.0"]);
    assert_eq!(pl.actions[0].change, ChangeKind::Downgrade);

    // (c) dropped KEYWORDS (~amd64) on foo-2.0 -> downgrade to visible foo-1.0.
    let mut eco_kw = EcoBuilder::new();
    eco_kw.vdb("app-misc/foo-2.0").0.keywords = mortis_pms::parse_keywords("~amd64").unwrap();
    eco_kw.repo("app-misc/foo-1.0").keywords("amd64");
    eco_kw.repo("app-misc/foo-2.0").keywords("~amd64");
    eco_kw.world(&["app-misc/foo"]);
    let pk = Engine::resolve_loaded(&eco_kw.build(), &r_ud);
    assert!(pk.is_resolved(), "{:?}", pk.conflict);
    assert_eq!(cpvs(&pk), ["app-misc/foo-1.0"]);
    assert_eq!(pk.actions[0].change, ChangeKind::Downgrade);

    // (d) foo-2.0 removed from repo -> downgrade to visible foo-1.0.
    let mut eco_rm = EcoBuilder::new();
    eco_rm.vdb("app-misc/foo-2.0");
    eco_rm.repo("app-misc/foo-1.0");
    eco_rm.world(&["app-misc/foo"]);
    let pr = Engine::resolve_loaded(&eco_rm.build(), &r_ud);
    assert!(pr.is_resolved(), "{:?}", pr.conflict);
    assert_eq!(cpvs(&pr), ["app-misc/foo-1.0"]);
    assert_eq!(pr.actions[0].change, ChangeKind::Downgrade);

    // (e) Portage bug #252167: VDB had KEYWORDS="~amd64" but repo stabilized foo-2.0 -> keep 2.0.
    let mut eco_stab = EcoBuilder::new();
    eco_stab.vdb("app-misc/foo-2.0").0.keywords = mortis_pms::parse_keywords("~amd64").unwrap();
    eco_stab.repo("app-misc/foo-1.0").keywords("amd64");
    eco_stab.repo("app-misc/foo-2.0").keywords("amd64");
    eco_stab.world(&["app-misc/foo"]);
    let ps = Engine::resolve_loaded(&eco_stab.build(), &r_ud);
    assert!(ps.is_resolved(), "{:?}", ps.conflict);
    assert!(ps.actions.is_empty(), "{:?}", cpvs(&ps));

    // (f) Multi-slot masked VDB (foo-2.0:2 masked, foo-1.0:1 visible) -> installs foo-1.0:1 [NS].
    let mut eco_ms = EcoBuilder::new();
    eco_ms.vdb("app-misc/foo-2.0").slot("2");
    eco_ms.repo("app-misc/foo-1.0").slot("1");
    eco_ms.repo("app-misc/foo-2.0").slot("2");
    eco_ms
        .config
        .user_package_mask
        .push(">=app-misc/foo-2.0".into());
    eco_ms.world(&["app-misc/foo"]);
    let pms = Engine::resolve_loaded(&eco_ms.build(), &r_ud);
    assert!(pms.is_resolved(), "{:?}", pms.conflict);
    assert_eq!(cpvs(&pms), ["app-misc/foo-1.0"]);
    assert_eq!(pms.actions[0].change, ChangeKind::NewSlot);
}

#[test]
fn sat6_prune_speculative_rebuilds_after_multislot_union_tightening() {
    for world_targets in [
        &["app-misc/consumer", "app-misc/app"][..],
        &["app-misc/consumer", "app-misc/ms"][..],
    ] {
        let mut eco = EcoBuilder::new();
        eco.vdb("app-misc/lib-1.0").slot("0/1");
        eco.vdb("app-misc/consumer-1.0")
            .rdepend("app-misc/lib:0/1=");
        eco.vdb("app-misc/ms-1.0")
            .slot("1")
            .rdepend("<app-misc/lib-2.0");
        eco.vdb("app-misc/app-1.0").rdepend("app-misc/ms");

        eco.repo("app-misc/lib-1.0").slot("0/1");
        eco.repo("app-misc/lib-2.0").slot("0/2");
        eco.repo("app-misc/consumer-1.0").rdepend("app-misc/lib:=");
        eco.repo("app-misc/ms-1.0")
            .slot("1")
            .rdepend("<app-misc/lib-2.0");
        eco.repo("app-misc/ms-2.0")
            .slot("2")
            .rdepend(">=app-misc/lib-2.0");
        eco.repo("app-misc/app-1.0").rdepend("app-misc/ms");
        eco.world(world_targets);

        let mut r = req(&["@world"]);
        r.upgrade.update = true;
        r.upgrade.deep = true;
        let plan = Engine::resolve_loaded(&eco.build(), &r);
        assert!(plan.is_resolved(), "{:?}", plan.conflict);
        let got = cpvs(&plan);
        assert!(
            got.contains(&"app-misc/lib-2.0")
                && got.contains(&"app-misc/consumer-1.0")
                && got.contains(&"app-misc/ms-2.0"),
            "expected lib-2.0 + consumer-1.0 subslot rebuild + ms-2.0 [NS] for world={world_targets:?}, got {got:?}"
        );
    }
}

#[test]
fn sat7_changed_deps_includes_depend_and_bdepend_under_bdeps_auto() {
    let mut eco = EcoBuilder::new();
    eco.vdb("app-misc/dep-a-1.0");
    eco.vdb("app-misc/bdep-a-1.0");
    eco.vdb("app-misc/foo-1.0")
        .depend("app-misc/dep-a")
        .bdepend("app-misc/bdep-a");
    eco.repo("app-misc/dep-a-1.0");
    eco.repo("app-misc/dep-b-1.0");
    eco.repo("app-misc/bdep-a-1.0");
    eco.repo("app-misc/bdep-b-1.0");
    eco.repo("app-misc/foo-1.0")
        .depend("app-misc/dep-b")
        .bdepend("app-misc/bdep-b");
    eco.world(&["app-misc/foo"]);
    let data = eco.build();

    for (update, deep, dyn_deps) in [
        (false, false, true),
        (true, true, true),
        (true, true, false),
    ] {
        let mut r = req(&["@world"]);
        r.upgrade.update = update;
        r.upgrade.deep = deep;
        r.graph.dynamic_deps = dyn_deps;
        r.upgrade.changed_deps = true;
        let plan = Engine::resolve_loaded(&data, &r);
        assert!(plan.is_resolved(), "{:?}", plan.conflict);
        let got = cpvs(&plan);
        assert!(
            got.contains(&"app-misc/foo-1.0")
                && got.contains(&"app-misc/dep-b-1.0")
                && got.contains(&"app-misc/bdep-b-1.0"),
            "update={update} deep={deep} dyn={dyn_deps}: expected foo-1.0 rebuild + dep-b + bdep-b, got {got:?}"
        );
    }

    // With explicit `--with-bdeps=n`, DEPEND/BDEPEND changes must NOT trigger rebuild.
    let mut r_no = req(&["@world"]);
    r_no.upgrade.changed_deps = true;
    r_no.graph.with_bdeps = Some(false);
    let p_no = Engine::resolve_loaded(&data, &r_no);
    assert!(p_no.is_resolved(), "{:?}", p_no.conflict);
    assert!(p_no.actions.is_empty(), "{:?}", cpvs(&p_no));
}

#[test]
fn sat8_local_pkgdir_shadows_remote_and_build_time_beats_binrepo_priority() {
    let mut eco = EcoBuilder::new();
    eco.config.binrepos.push(BinrepoConfig {
        name: "remote-hi".into(),
        sync_uri: "https://hi.example/bin".into(),
        location: None,
        priority: 10,
        verify_signature: None,
        frozen: false,
        ..Default::default()
    });
    eco.repo("app-misc/foo-1.0");
    // Local $PKGDIR build_id=1 (newer build_time=200) vs remote priority=10 build_id=1 & 2 (older 100).
    eco.binpkg("app-misc/foo-1.0", 1).build_time(1_700_000_200);
    eco.binpkg("app-misc/foo-1.0", 1)
        .build_time(1_700_000_100)
        .remote("remote-hi", "https://hi.example/bin", None);
    eco.binpkg("app-misc/foo-1.0", 2)
        .build_time(1_700_000_100)
        .remote("remote-hi", "https://hi.example/bin", None);
    let mut r = req(&["app-misc/foo"]);
    r.binpkg.usepkg = true;
    r.binpkg.getbinpkg = true;
    let plan = Engine::resolve_loaded(&eco.build(), &r);
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    assert_eq!(plan.actions[0].kind, ActionKind::Binpkg);
    assert!(!plan.actions[0].is_remote_binpkg);
    assert_eq!(plan.actions[0].binhost, None);
    assert_eq!(plan.actions[0].build_id, Some(1));

    // Portage H6 5-tuple deduplication `(cpv, build_id, size, build_time, mtime)`:
    // identical 5-tuple local $PKGDIR shadows remote, while distinct `build_time` does NOT.
    let mut eco_dup = EcoBuilder::new();
    eco_dup.config.binrepos.push(BinrepoConfig {
        name: "remote-hi".into(),
        sync_uri: "https://hi.example/bin".into(),
        location: None,
        priority: 50,
        verify_signature: None,
        frozen: false,
        ..Default::default()
    });
    eco_dup.repo("app-misc/foo-1.0");
    eco_dup
        .binpkg("app-misc/foo-1.0", 1)
        .build_time(1_700_000_100);
    eco_dup
        .binpkg("app-misc/foo-1.0", 1)
        .build_time(1_700_000_100)
        .remote("remote-hi", "https://hi.example/bin", None);
    let p_dup = Engine::resolve_loaded(&eco_dup.build(), &r);
    assert!(p_dup.is_resolved(), "{:?}", p_dup.conflict);
    assert!(!p_dup.actions[0].is_remote_binpkg);
    assert_eq!(p_dup.actions[0].binhost, None);

    // Distinct `build_time` (same cpv & build_id) is NOT shadowed -> newer remote wins.
    let mut eco_newer = EcoBuilder::new();
    eco_newer.config.binrepos.push(BinrepoConfig {
        name: "remote-hi".into(),
        sync_uri: "https://hi.example/bin".into(),
        location: None,
        priority: 50,
        verify_signature: None,
        frozen: false,
        ..Default::default()
    });
    eco_newer.repo("app-misc/foo-1.0");
    eco_newer
        .binpkg("app-misc/foo-1.0", 1)
        .build_time(1_700_000_100);
    eco_newer
        .binpkg("app-misc/foo-1.0", 1)
        .build_time(1_700_000_900)
        .remote("remote-hi", "https://hi.example/bin", None);
    let p_newer = Engine::resolve_loaded(&eco_newer.build(), &r);
    assert!(p_newer.is_resolved(), "{:?}", p_newer.conflict);
    assert!(p_newer.actions[0].is_remote_binpkg);
    assert_eq!(p_newer.actions[0].binhost.as_deref(), Some("remote-hi"));
}

#[test]
fn sat9_soft_blocker_chain_unblocks_mutually_blocked_orphans() {
    // (a) Orphans B and C (C -> B); A soft-blocks !B !C -> installs A and uninstalls B & C.
    let mut eco = EcoBuilder::new();
    eco.vdb("app-misc/b-1.0");
    eco.vdb("app-misc/c-1.0").rdepend("app-misc/b");
    eco.repo("app-misc/a-1.0")
        .rdepend("!app-misc/b !app-misc/c");
    let plan = Engine::resolve_loaded(&eco.build(), &req(&["app-misc/a"]));
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    assert!(
        plan.actions
            .iter()
            .any(|a| a.cpv == "app-misc/a-1.0" && a.kind == ActionKind::Ebuild)
    );
    assert!(
        plan.actions
            .iter()
            .any(|a| a.cpv == "app-misc/b-1.0" && a.kind == ActionKind::Uninstall)
    );
    assert!(
        plan.actions
            .iter()
            .any(|a| a.cpv == "app-misc/c-1.0" && a.kind == ActionKind::Uninstall)
    );

    // (b) If C is protected by @world, A must still fail UNSAT with Blocker.
    let mut eco_world = EcoBuilder::new();
    eco_world.vdb("app-misc/b-1.0");
    eco_world.vdb("app-misc/c-1.0").rdepend("app-misc/b");
    eco_world
        .repo("app-misc/a-1.0")
        .rdepend("!app-misc/b !app-misc/c");
    eco_world.world(&["app-misc/c"]);
    let pw = Engine::resolve_loaded(&eco_world.build(), &req(&["app-misc/a"]));
    assert_eq!(pw.status, ResolveStatus::Unsat);
    assert_eq!(
        pw.conflict.as_ref().unwrap().reason,
        ConflictReason::Blocker
    );

    // (c) If C is hard-blocked (`!!`), A must still fail UNSAT with Blocker.
    let mut eco_hard = EcoBuilder::new();
    eco_hard.vdb("app-misc/b-1.0");
    eco_hard.vdb("app-misc/c-1.0").rdepend("app-misc/b");
    eco_hard
        .repo("app-misc/a-1.0")
        .rdepend("!app-misc/b !!app-misc/c");
    let ph = Engine::resolve_loaded(&eco_hard.build(), &req(&["app-misc/a"]));
    assert_eq!(ph.status, ResolveStatus::Unsat);
    assert_eq!(
        ph.conflict.as_ref().unwrap().reason,
        ConflictReason::Blocker
    );

    // (d) 3-hop chain D -> C -> B with !B !C !D (all orphans) resolves cleanly.
    let mut eco3 = EcoBuilder::new();
    eco3.vdb("app-misc/b-1.0");
    eco3.vdb("app-misc/c-1.0").rdepend("app-misc/b");
    eco3.vdb("app-misc/d-1.0").rdepend("app-misc/c");
    eco3.repo("app-misc/a-1.0")
        .rdepend("!app-misc/b !app-misc/c !app-misc/d");
    let p3 = Engine::resolve_loaded(&eco3.build(), &req(&["app-misc/a"]));
    assert!(p3.is_resolved(), "{:?}", p3.conflict);
    assert_eq!(
        p3.actions
            .iter()
            .filter(|a| a.kind == ActionKind::Uninstall)
            .count(),
        3
    );
}

#[test]
fn sat10_changed_slot_without_update_requires_equiv_ebuild() {
    let mut eco = EcoBuilder::new();
    eco.vdb("app-misc/foo-1.0").slot("1/1");
    eco.repo("app-misc/foo-2.0").slot("2/2");
    eco.world(&["app-misc/foo"]);
    let data = eco.build();

    for target in ["@world", "app-misc/foo"] {
        let mut r = req(&[target]);
        r.upgrade.changed_slot = true;
        let plan = Engine::resolve_loaded(&data, &r);
        assert!(plan.is_resolved(), "{:?}", plan.conflict);
        assert!(
            plan.actions.is_empty(),
            "--changed-slot without -u must not upgrade when equiv CPV was dropped (target={target}): {:?}",
            cpvs(&plan)
        );
    }

    // When equivalent CPV foo-1.0 DOES move to slot 2/2, `--changed-slot @world` installs it.
    let mut eco_eq = EcoBuilder::new();
    eco_eq.vdb("app-misc/foo-1.0").slot("1/1");
    eco_eq.repo("app-misc/foo-1.0").slot("2/2");
    eco_eq.world(&["app-misc/foo"]);
    let mut r = req(&["@world"]);
    r.upgrade.changed_slot = true;
    let p_eq = Engine::resolve_loaded(&eco_eq.build(), &r);
    assert!(p_eq.is_resolved(), "{:?}", p_eq.conflict);
    assert_eq!(cpvs(&p_eq), ["app-misc/foo-1.0"]);
    assert_eq!(p_eq.actions[0].slot, "2");
}

#[test]
fn sat11_equal_priority_repo_tie_break_lexical_desc_no_main_repo_boost() {
    // (a) `alpha` (prio 50) vs `zeta` (prio 50) without --newrepo -> `::zeta` wins.
    let mut eco1 = EcoBuilder::new();
    eco1.add_repo_cfg("alpha", PathBuf::from("/nonexistent/alpha"), 50);
    eco1.add_repo_cfg("zeta", PathBuf::from("/nonexistent/zeta"), 50);
    eco1.repo("app-misc/pkg-1.0").repo_name("alpha");
    eco1.repo("app-misc/pkg-1.0").repo_name("zeta");
    let p1 = Engine::resolve_loaded(&eco1.build(), &req(&["app-misc/pkg"]));
    assert!(p1.is_resolved(), "{:?}", p1.conflict);
    assert_eq!(p1.actions[0].repo.as_deref(), Some("zeta"));

    // (b) `gentoo` (main-repo, prio 0) vs `local` (prio 0) without --newrepo -> `::local` wins.
    let mut eco2 = EcoBuilder::new();
    eco2.add_repo_cfg("gentoo", PathBuf::from("/nonexistent/gentoo"), 0);
    eco2.add_repo_cfg("local", PathBuf::from("/nonexistent/local"), 0);
    eco2.repo("app-misc/pkg-1.0").repo_name("gentoo");
    eco2.repo("app-misc/pkg-1.0").repo_name("local");
    let p2 = Engine::resolve_loaded(&eco2.build(), &req(&["app-misc/pkg"]));
    assert!(p2.is_resolved(), "{:?}", p2.conflict);
    assert_eq!(p2.actions[0].repo.as_deref(), Some("local"));
}

#[test]
fn sat12_required_use_active_usecond_with_inactive_nested_cond() {
    // (a) `^^ ( a? ( b? ( c ) ) d )` with `a` and `d` ON, `b` OFF: `a? ( b? ( c ) )` is vacuously
    //     true, so `^^` has 2 true items -> UNSAT, and autounmask MUST emit a real USE fix.
    let mut eco = EcoBuilder::new();
    eco.repo("app-misc/foo-1.0")
        .keywords("~amd64")
        .iuse("+a b c +d")
        .required_use("^^ ( a? ( b? ( c ) ) d )");
    let p = Engine::resolve_loaded(&eco.build(), &req(&["app-misc/foo"]));
    assert_eq!(p.status, ResolveStatus::Unsat);
    let c = p.conflict.as_ref().unwrap();
    assert!(!c.has_unfixable_conjunctive, "{c:?}");
    assert!(
        c.config_changes.iter().any(
            |ch| matches!(ch, ConfigChange::Keyword { atom, .. } if atom == "=app-misc/foo-1.0")
        ),
        "missing ~amd64 keyword fix: {:?}",
        c.config_changes
    );
    assert!(
        c.config_changes
            .iter()
            .any(|ch| matches!(ch, ConfigChange::Use { atom, flags, .. } if atom == "=app-misc/foo-1.0" && !flags.is_empty())),
        "must emit non-empty package.use fix for active UseCond with inactive nested cond: {:?}",
        c.config_changes
    );

    // (b) `|| ( baz qux )`: `baz` has `~amd64` + that REQUIRED_USE (2 fixes) while `qux` has
    //     only `~amd64` (1 fix) -> `or_results` picks `qux`, not a bogus empty FixPlan for `baz`.
    let mut eco_or = EcoBuilder::new();
    eco_or
        .repo("app-misc/baz-1.0")
        .keywords("~amd64")
        .iuse("+a b c +d")
        .required_use("^^ ( a? ( b? ( c ) ) d )");
    eco_or.repo("app-misc/qux-1.0").keywords("~amd64");
    eco_or
        .repo("app-misc/parent-1.0")
        .rdepend("|| ( app-misc/baz app-misc/qux )");
    let p_or = Engine::resolve_loaded(&eco_or.build(), &req(&["app-misc/parent"]));
    assert_eq!(p_or.status, ResolveStatus::Unsat);
    let c_or = p_or.conflict.as_ref().unwrap();
    assert!(!c_or.has_unfixable_conjunctive, "{c_or:?}");
    assert_eq!(
        c_or.config_changes,
        vec![ConfigChange::Keyword {
            atom: "=app-misc/qux-1.0".into(),
            keyword: "~amd64".into(),
            reason: Some("accept ~amd64 keyword".into()),
        }]
    );

    // (c) Combined SAT-4 + SAT-12: visible `amd64` package with that REQUIRED_USE fails
    //     post-selection with a concrete non-empty `package.use` fix.
    let mut eco_vis = EcoBuilder::new();
    eco_vis
        .repo("app-misc/foo-1.0")
        .iuse("+a b c +d")
        .required_use("^^ ( a? ( b? ( c ) ) d )");
    let p_vis = Engine::resolve_loaded(&eco_vis.build(), &req(&["app-misc/foo"]));
    assert_eq!(p_vis.status, ResolveStatus::Unsat);
    let c_vis = p_vis.conflict.as_ref().unwrap();
    assert!(!c_vis.has_unfixable_conjunctive, "{c_vis:?}");
    assert!(
        c_vis.config_changes.iter().any(|ch| matches!(
            ch,
            ConfigChange::Use { atom, flags, .. } if atom == "=app-misc/foo-1.0" && !flags.is_empty()
        )),
        "{:?}",
        c_vis.config_changes
    );
}

#[test]
fn sat13_non_update_anyof_slot_installed_cohort_parity() {
    // (a) `|| ( >=c-2.0 d )` without `-u` with c-1.0:0 and d-1.0:0 installed -> both in
    //     `preferred_installed` (`all_installed_slots=true`), so leftmost `>=c-2.0` wins.
    let mut eco = EcoBuilder::new();
    eco.vdb("app-misc/c-1.0").slot("0");
    eco.vdb("app-misc/d-1.0").slot("0");
    eco.repo("app-misc/c-1.0").slot("0");
    eco.repo("app-misc/c-2.0").slot("0");
    eco.repo("app-misc/d-1.0").slot("0");
    eco.repo("app-misc/app2-1.0")
        .rdepend("|| ( >=app-misc/c-2.0 app-misc/d )");
    let plan = Engine::resolve_loaded(&eco.build(), &req(&["app-misc/app2"]));
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    assert_eq!(cpvs(&plan), ["app-misc/c-2.0", "app-misc/app2-1.0"]);

    // (b) `|| ( foo:2 foo:1 )` without `-u` with foo:1 installed -> `all_installed_slots`
    //     promotes installed slot `foo:1` over uninstalled new slot `foo:2`.
    let mut eco2 = EcoBuilder::new();
    eco2.vdb("app-misc/foo-1.0").slot("1");
    eco2.repo("app-misc/foo-1.0").slot("1");
    eco2.repo("app-misc/foo-2.0").slot("2");
    eco2.repo("app-misc/app-1.0")
        .rdepend("|| ( app-misc/foo:2 app-misc/foo:1 )");
    let plan2 = Engine::resolve_loaded(&eco2.build(), &req(&["app-misc/app"]));
    assert!(plan2.is_resolved(), "{:?}", plan2.conflict);
    assert_eq!(cpvs(&plan2), ["app-misc/app-1.0"]);

    // (c) `|| ( foo:1 foo:2 )` without `-u` with foo:1 installed -> same-CPN upgrade
    //     promotion selects `foo:2` matching Portage `dep_check.py:797`.
    let mut eco3 = EcoBuilder::new();
    eco3.vdb("app-misc/foo-1.0").slot("1");
    eco3.repo("app-misc/foo-1.0").slot("1");
    eco3.repo("app-misc/foo-2.0").slot("2");
    eco3.repo("app-misc/app-1.0")
        .rdepend("|| ( app-misc/foo:1 app-misc/foo:2 )");
    let plan3 = Engine::resolve_loaded(&eco3.build(), &req(&["app-misc/app"]));
    assert!(plan3.is_resolved(), "{:?}", plan3.conflict);
    assert_eq!(cpvs(&plan3), ["app-misc/foo-2.0", "app-misc/app-1.0"]);
}

#[test]
fn sat14_unslotted_world_single_installed_slot_installs_only_new_slot() {
    let mut eco = EcoBuilder::new();
    eco.vdb("dev-lang/python-3.12.1").slot("3.12");
    eco.repo("dev-lang/python-3.12.5").slot("3.12");
    eco.repo("dev-lang/python-3.13.0").slot("3.13");
    eco.world(&["dev-lang/python"]);
    let data = eco.build();

    for (deep, newuse) in [(false, false), (true, false), (true, true)] {
        let mut r = req(&["@world"]);
        r.upgrade.update = true;
        r.upgrade.deep = deep;
        r.upgrade.newuse = newuse;
        let plan = Engine::resolve_loaded(&data, &r);
        assert!(plan.is_resolved(), "{:?}", plan.conflict);
        assert_eq!(
            cpvs(&plan),
            ["dev-lang/python-3.13.0"],
            "deep={deep}, newuse={newuse}: must install only [NS] 3.13.0 without upgrading superseded 3.12"
        );
        assert_eq!(plan.actions[0].change, ChangeKind::NewSlot);
    }
}
