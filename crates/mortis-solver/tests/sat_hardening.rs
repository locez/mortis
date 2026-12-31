//! Wave-1 regression suite for SAT/PMS/DAG/depclean hardening (`SAT-1..SAT-14`).

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use common::{EcoBuilder, TempFsRoot, cpvs, req};
use mortis_plan::{
    ActionKind, ConfigChange, ConflictReason, DepEdgeKind, DepcleanRequest, ResolveStatus,
};
use mortis_solver::Engine;
use mortis_store::config::{ConfiguredSet, RepoConfig, UpdateEntry};

// ---------------------------------------------------------------------------
// SAT-1: Depclean fail-closed on unsatisfied deps + depclean-lib-check
// ---------------------------------------------------------------------------

#[test]
fn sat_1_depclean_fails_closed_on_unsatisfied_deps_and_any_of() {
    // 1. Direct unsatisfied RDEPEND on a kept @world package must refuse depclean.
    let mut eco = EcoBuilder::new();
    eco.vdb("app-misc/app-1.0").rdepend("dev-libs/missing");
    eco.vdb("app-misc/orphan-1.0");
    eco.world(&["app-misc/app"]);
    let data = eco.build();

    let err = Engine::depclean_loaded(&data.config, &data.vdb, &DepcleanRequest::default())
        .expect_err("depclean must fail closed when a kept package has an unsatisfied RDEPEND");
    let msg = err.to_string();
    assert!(msg.contains("app-misc/app-1.0"), "unexpected error: {msg}");
    assert!(msg.contains("dev-libs/missing"), "unexpected error: {msg}");

    // 2. Unsatisfied `|| ( ... )` on a kept package must also refuse depclean.
    let mut eco2 = EcoBuilder::new();
    eco2.vdb("app-misc/app-1.0")
        .rdepend("|| ( dev-libs/missing-a dev-libs/missing-b )");
    eco2.vdb("app-misc/orphan-1.0");
    eco2.world(&["app-misc/app"]);
    let data2 = eco2.build();

    let err2 = Engine::depclean_loaded(&data2.config, &data2.vdb, &DepcleanRequest::default())
        .expect_err("depclean must fail closed on unsatisfied AnyOf");
    let msg2 = err2.to_string();
    assert!(msg2.contains("dev-libs/missing-a"), "{msg2}");
    assert!(msg2.contains("dev-libs/missing-b"), "{msg2}");

    // 3. Missing @world root itself (non-Package parent) must NOT block depclean.
    let mut eco3 = EcoBuilder::new();
    eco3.vdb("app-misc/kept-1.0");
    eco3.vdb("app-misc/orphan-1.0");
    eco3.world(&["app-misc/kept", "app-misc/not-installed"]);
    let data3 = eco3.build();

    let plan = Engine::depclean_loaded(&data3.config, &data3.vdb, &DepcleanRequest::default())
        .expect("missing @world root atom must not fail depclean");
    let removed: Vec<&str> = plan.remove.iter().map(|e| e.cpv.as_str()).collect();
    assert_eq!(removed, ["app-misc/orphan-1.0"]);
}

fn write_needed_elf2(eroot: &Path, cat: &str, pf: &str, content: &str) {
    let dir = eroot.join("var/db/pkg").join(cat).join(pf);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("NEEDED.ELF.2"), content).unwrap();
}

#[test]
fn sat_1_depclean_lib_check_protects_sole_soname_provider() {
    let tmp = std::env::temp_dir().join(format!("mortis-sat1-libcheck-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    write_needed_elf2(
        &tmp,
        "app-misc",
        "app-1.0",
        "ELF 64-bit LSB pie executable, x86-64;/usr/bin/app;;;libfoo.so.1,libc.so.6;x86_64\n",
    );
    write_needed_elf2(
        &tmp,
        "dev-libs",
        "libfoo-1.0",
        "ELF 64-bit LSB shared object, x86-64;/usr/lib64/libfoo.so.1;libfoo.so.1;;libc.so.6;x86_64\n",
    );
    write_needed_elf2(
        &tmp,
        "dev-libs",
        "libbar-1.0",
        "ELF 64-bit LSB shared object, x86-64;/usr/lib64/libbar.so.1;libbar.so.1;;libc.so.6;x86_64\n",
    );

    let build_eco = |preserve_libs: bool, restrict_libfoo: &str| {
        let mut eco = EcoBuilder::new();
        eco.config.root = tmp.clone();
        if preserve_libs {
            eco.config.features.insert("preserve-libs".into());
        } else {
            eco.config.features.remove("preserve-libs");
        }
        // `app` links against libfoo.so.1 without listing it in RDEPEND.
        eco.vdb("app-misc/app-1.0");
        eco.vdb("dev-libs/libfoo-1.0")
            .rdepend("dev-libs/libbar")
            .restrict(restrict_libfoo);
        eco.vdb("dev-libs/libbar-1.0");
        eco.vdb("app-misc/unrelated-1.0");
        eco.world(&["app-misc/app"]);
        eco.build()
    };

    // (a) Without FEATURES=preserve-libs: libfoo AND its dep libbar are protected!
    let data_no_pl = build_eco(false, "");
    let plan_no_pl = Engine::depclean_loaded(
        &data_no_pl.config,
        &data_no_pl.vdb,
        &DepcleanRequest::default(),
    )
    .expect("depclean should succeed");
    let rem_no_pl: Vec<&str> = plan_no_pl.remove.iter().map(|e| e.cpv.as_str()).collect();
    assert_eq!(rem_no_pl, ["app-misc/unrelated-1.0"]);
    assert!(
        plan_no_pl
            .warnings
            .iter()
            .any(|w| w.contains("depclean-lib-check") && w.contains("libfoo.so.1")),
        "expected depclean-lib-check warning, got {:?}",
        plan_no_pl.warnings
    );

    // (b) With FEATURES=preserve-libs and no RESTRICT: libfoo can be unmerged
    //     (Portage will preserve libfoo.so.1 during unmerge).
    let data_pl = build_eco(true, "");
    let plan_pl =
        Engine::depclean_loaded(&data_pl.config, &data_pl.vdb, &DepcleanRequest::default())
            .expect("depclean should succeed");
    let mut rem_pl: Vec<&str> = plan_pl.remove.iter().map(|e| e.cpv.as_str()).collect();
    rem_pl.sort();
    assert_eq!(
        rem_pl,
        [
            "app-misc/unrelated-1.0",
            "dev-libs/libbar-1.0",
            "dev-libs/libfoo-1.0",
        ]
    );

    // (c) With FEATURES=preserve-libs AND RESTRICT="preserve-libs" on libfoo:
    //     libfoo (and libbar) must be protected again!
    let data_restrict = build_eco(true, "preserve-libs");
    let plan_restrict = Engine::depclean_loaded(
        &data_restrict.config,
        &data_restrict.vdb,
        &DepcleanRequest::default(),
    )
    .expect("depclean should succeed");
    let rem_restrict: Vec<&str> = plan_restrict
        .remove
        .iter()
        .map(|e| e.cpv.as_str())
        .collect();
    assert_eq!(rem_restrict, ["app-misc/unrelated-1.0"]);

    let _ = fs::remove_dir_all(&tmp);
}

// ---------------------------------------------------------------------------
// SAT-2: Non-deep kept-VDB reverse-dependency protection
// ---------------------------------------------------------------------------

#[test]
fn sat_2_non_deep_protects_kept_vdb_version_ceiling_and_use_deps() {
    // (a) `-u1 dev-libs/libfoo` must hold back libfoo-1.0 when installed app-1.0
    //     requires `<dev-libs/libfoo-2.0` and no app-2.0 exists.
    let mut eco = EcoBuilder::new();
    eco.vdb("dev-libs/libfoo-1.0")
        .iuse("ssl")
        .use_flags(&["ssl"]);
    eco.vdb("app-misc/app-1.0")
        .rdepend("<dev-libs/libfoo-2.0 dev-libs/libfoo[ssl]");
    eco.repo("dev-libs/libfoo-1.0").iuse("ssl");
    eco.repo("dev-libs/libfoo-2.0").iuse("ssl");
    eco.repo("app-misc/app-1.0")
        .rdepend("<dev-libs/libfoo-2.0 dev-libs/libfoo[ssl]");
    eco.make_use("ssl");
    eco.world(&["app-misc/app"]);
    let data = eco.build();

    let mut r_u1 = req(&["dev-libs/libfoo"]);
    r_u1.upgrade.update = true;
    r_u1.selection.oneshot = true;
    let p_u1 = Engine::resolve_loaded(&data, &r_u1);
    assert!(p_u1.is_resolved(), "{:?}", p_u1.conflict);
    assert!(
        p_u1.actions.is_empty(),
        "must hold back libfoo-1.0 instead of breaking app-1.0: {:?}",
        cpvs(&p_u1)
    );

    // (b) Explicit `-1 =dev-libs/libfoo-2.0` without a compatible app-2.0 must
    //     return UNSAT rather than silently breaking installed app-1.0.
    let mut r_pin = req(&["=dev-libs/libfoo-2.0"]);
    r_pin.selection.oneshot = true;
    let p_pin = Engine::resolve_loaded(&data, &r_pin);
    assert_eq!(p_pin.status, ResolveStatus::Unsat);

    // (c) Explicit `-1 =dev-libs/libfoo-2.0` WITH app-2.0 supporting >=2.0
    //     co-upgrades app-2.0 alongside libfoo-2.0.
    let mut eco_co = EcoBuilder::new();
    eco_co.vdb("dev-libs/libfoo-1.0");
    eco_co
        .vdb("app-misc/app-1.0")
        .rdepend("<dev-libs/libfoo-2.0");
    eco_co.repo("dev-libs/libfoo-1.0");
    eco_co.repo("dev-libs/libfoo-2.0");
    eco_co
        .repo("app-misc/app-1.0")
        .rdepend("<dev-libs/libfoo-2.0");
    eco_co
        .repo("app-misc/app-2.0")
        .rdepend(">=dev-libs/libfoo-1.0");
    let data_co = eco_co.build();

    let mut r_co = req(&["=dev-libs/libfoo-2.0"]);
    r_co.selection.oneshot = true;
    let p_co = Engine::resolve_loaded(&data_co, &r_co);
    assert!(p_co.is_resolved(), "{:?}", p_co.conflict);
    let mut got_co = cpvs(&p_co);
    got_co.sort();
    assert_eq!(got_co, ["app-misc/app-2.0", "dev-libs/libfoo-2.0"]);

    // (d) Dropping USE="ssl" via `-1 dev-libs/libfoo` must refuse instead of
    //     breaking installed `app-1.0` needing `dev-libs/libfoo[ssl]`.
    let mut eco_use = EcoBuilder::new();
    eco_use
        .vdb("dev-libs/libfoo-1.0")
        .iuse("ssl")
        .use_flags(&["ssl"]);
    eco_use
        .vdb("app-misc/app-1.0")
        .rdepend("dev-libs/libfoo[ssl]");
    eco_use.repo("dev-libs/libfoo-1.0").iuse("ssl");
    eco_use
        .repo("app-misc/app-1.0")
        .rdepend("dev-libs/libfoo[ssl]");
    eco_use.make_use("-ssl");
    let data_use = eco_use.build();

    let mut r_use = req(&["dev-libs/libfoo"]);
    r_use.selection.oneshot = true;
    let p_use = Engine::resolve_loaded(&data_use, &r_use);
    assert_eq!(p_use.status, ResolveStatus::Unsat);
    assert_eq!(
        p_use.conflict.as_ref().map(|c| c.reason),
        Some(ConflictReason::UseConflict)
    );
}

// ---------------------------------------------------------------------------
// SAT-3: Binpkg CHOST / ACCEPT_CHOSTS validation
// ---------------------------------------------------------------------------

#[test]
fn sat_3_binpkg_chost_validation_and_non_autounmaskable() {
    let mut eco = EcoBuilder::new();
    eco.config
        .vars
        .insert("CHOST".into(), "x86_64-pc-linux-gnu".into());
    eco.repo("app-misc/foo-1.0");
    eco.binpkg("app-misc/foo-1.0", 1)
        .chost("aarch64-unknown-linux-gnu");
    let data = eco.build();

    // Under `-k`, incompatible CHOST binpkg is rejected and falls back to Ebuild.
    let mut rk = req(&["app-misc/foo"]);
    rk.binpkg.usepkg = true;
    let pk = Engine::resolve_loaded(&data, &rk);
    assert!(pk.is_resolved(), "{:?}", pk.conflict);
    assert_eq!(pk.actions[0].kind, ActionKind::Ebuild);

    // Under `-K` (usepkgonly), incompatible CHOST is UNSAT & non-autounmaskable.
    let mut rko = req(&["app-misc/foo"]);
    rko.binpkg.usepkg = true;
    rko.binpkg.usepkgonly = true;
    let pko = Engine::resolve_loaded(&data, &rko);
    assert_eq!(pko.status, ResolveStatus::Unsat);
    let conf = pko.conflict.as_ref().expect("conflict report");
    assert!(conf.has_unfixable_conjunctive);
    assert!(conf.config_changes.is_empty());

    // ACCEPT_CHOSTS regex pattern matches i686 and rejects musl.
    let mut eco2 = EcoBuilder::new();
    eco2.config.vars.insert(
        "ACCEPT_CHOSTS".into(),
        "x86_64-pc-linux-gnu i[3-6]86-pc-linux-gnu".into(),
    );
    eco2.binpkg("app-misc/ok32-1.0", 1)
        .chost("i686-pc-linux-gnu");
    eco2.binpkg("app-misc/musl-1.0", 1)
        .chost("x86_64-pc-linux-musl");
    let data2 = eco2.build();

    let mut r_ok = req(&["app-misc/ok32"]);
    r_ok.binpkg.usepkg = true;
    r_ok.binpkg.usepkgonly = true;
    let p_ok = Engine::resolve_loaded(&data2, &r_ok);
    assert!(p_ok.is_resolved(), "{:?}", p_ok.conflict);
    assert_eq!(p_ok.actions[0].kind, ActionKind::Binpkg);

    let mut r_bad = req(&["app-misc/musl"]);
    r_bad.binpkg.usepkg = true;
    r_bad.binpkg.usepkgonly = true;
    assert_eq!(
        Engine::resolve_loaded(&data2, &r_bad).status,
        ResolveStatus::Unsat
    );
}

// ---------------------------------------------------------------------------
// SAT-4: GroundedUseDep [!flag?] formatting & Portage EAPI <5 vs >=5 USE filtering
// ---------------------------------------------------------------------------

#[test]
fn sat_4_dynamic_deps_negated_use_dep_and_iuse_effective_filtering() {
    let run_case = |tag: &str, eapi: &str, vdb_rdep: &str, live_rdep: &str, stale_eff: bool| {
        let tmp = TempFsRoot::new(tag);
        let repo_dir = tmp.0.join("repo");
        tmp.write(
            "repo/metadata/md5-cache/app-misc/app-1.0",
            &format!("EAPI={eapi}\nSLOT=0\nIUSE=ssl\nKEYWORDS=amd64\nLICENSE=MIT\nRDEPEND={live_rdep}\n_md5_=deadbeef\n"),
        );
        let mut eco = EcoBuilder::new();
        eco.config.repos.push(RepoConfig {
            name: "gentoo".into(),
            location: repo_dir,
            ..Default::default()
        });
        let mut app = eco.vdb("app-misc/app-1.0");
        app.eapi(eapi)
            .iuse("ssl")
            .use_flags(&["ssl", "ghost"])
            .rdepend(vdb_rdep);
        if stale_eff {
            app.iuse_effective(&["ssl", "amd64"]);
        }
        eco.vdb("dev-libs/foo-1.0")
            .eapi(eapi)
            .slot("0/1")
            .iuse("ssl");
        eco.vdb("dev-libs/ghost-1.0").eapi(eapi);
        eco.world(&["app-misc/app"]);
        let data = eco.build();
        Engine::depclean_loaded(
            &data.config,
            &data.vdb,
            &DepcleanRequest {
                dynamic_deps: true,
                ..Default::default()
            },
        )
        .expect("depclean --dynamic-deps must succeed")
    };

    // 1. EAPI 4 (< 5): built `USE=ghost` not in explicit IUSE or profile implicit
    //    IUSE is filtered out (`dev-libs/ghost` removed), while `[!ssl?]` keeps `foo`.
    let plan4 = run_case(
        "sat4-eapi4",
        "4",
        "dev-libs/foo",
        "dev-libs/foo[!ssl?] ghost? ( dev-libs/ghost )",
        false,
    );
    let removed4: Vec<&str> = plan4.remove.iter().map(|e| e.cpv.as_str()).collect();
    assert_eq!(removed4, ["dev-libs/ghost-1.0"]);

    // 2. EAPI 8 (>= 5): Portage bug #640318 ignores stale on-disk VDB `IUSE_EFFECTIVE`;
    //    built `USE=ghost` stays valid (`dev-libs/ghost` kept) and `[!ssl?]` + `:0/1=` keep `foo`.
    let plan8 = run_case(
        "sat4-eapi8",
        "8",
        "dev-libs/foo:0/1=",
        "dev-libs/foo:=[!ssl?] ghost? ( dev-libs/ghost )",
        true,
    );
    assert!(plan8.remove.is_empty(), "got {:?}", plan8.remove);
}

// ---------------------------------------------------------------------------
// SAT-5: slotmove implicit subslot, versioned slotmove guard, binpkg updates
// ---------------------------------------------------------------------------

#[test]
fn sat_5_slotmove_implicit_subslot_versioned_guard_and_binpkg_updates() {
    let mut eco = EcoBuilder::new();
    // (1) Unversioned `slotmove dev-libs/foo 0 1` must rewrite VDB bound `:0/0=` to `:1/1=`
    //     so repo `dev-libs/foo-1.0:1` matches without triggering a false subslot rebuild.
    eco.config.updates.entries.push(UpdateEntry::SlotMove {
        atom: Box::new("dev-libs/foo".parse().unwrap()),
        old_slot: "0".parse().unwrap(),
        new_slot: "1".parse().unwrap(),
    });
    // (2) Versioned `slotmove >=dev-libs/bar-2.0 0 1` must NOT rewrite unversioned dep
    //     atom `dev-libs/bar:0` (installed bar-1.0:0 stays slot 0).
    eco.config.updates.entries.push(UpdateEntry::SlotMove {
        atom: Box::new(">=dev-libs/bar-2.0".parse().unwrap()),
        old_slot: "0".parse().unwrap(),
        new_slot: "1".parse().unwrap(),
    });
    // (3) Package move `dev-libs/old -> dev-libs/new` must also rewrite binpkgs!
    eco.config.updates.entries.push(UpdateEntry::Move {
        old: "dev-libs/old".parse().unwrap(),
        new: "dev-libs/new".parse().unwrap(),
    });

    eco.vdb("dev-libs/foo-1.0").slot("0");
    eco.vdb("dev-libs/bar-1.0").slot("0");
    eco.vdb("app-misc/app-1.0")
        .rdepend("dev-libs/foo:0/0= dev-libs/bar:0");
    eco.repo("dev-libs/foo-1.0").slot("1");
    eco.repo("dev-libs/bar-1.0").slot("0");
    eco.repo("app-misc/app-1.0")
        .rdepend("dev-libs/foo:1= dev-libs/bar:0");
    eco.binpkg("dev-libs/old-1.0", 1);
    eco.world(&["app-misc/app"]);
    let data = eco.build();

    // `-uD @world`: zero spurious rebuilds for `app-1.0`, `foo-1.0`, or `bar-1.0`!
    let mut r_world = req(&["@world"]);
    r_world.upgrade.update = true;
    r_world.upgrade.deep = true;
    let p_world = Engine::resolve_loaded(&data, &r_world);
    assert!(p_world.is_resolved(), "{:?}", p_world.conflict);
    assert!(
        p_world.actions.is_empty(),
        "expected 0 actions after slotmove, got {:?}",
        cpvs(&p_world)
    );

    // Installing moved `dev-libs/new` under `-K` finds the moved `dev-libs/old-1.0` binpkg!
    let mut r_bin = req(&["dev-libs/new"]);
    r_bin.binpkg.usepkg = true;
    r_bin.binpkg.usepkgonly = true;
    let p_bin = Engine::resolve_loaded(&data, &r_bin);
    assert!(p_bin.is_resolved(), "{:?}", p_bin.conflict);
    assert_eq!(cpvs(&p_bin), ["dev-libs/new-1.0"]);
    assert_eq!(p_bin.actions[0].kind, ActionKind::Binpkg);

    // Depclean targeted by post-update name `dev-libs/foo:1` finds installed `foo-1.0`!
    let dc = Engine::depclean_loaded(
        &data.config,
        &data.vdb,
        &DepcleanRequest {
            targets: vec!["dev-libs/foo:1".into()],
            ..Default::default()
        },
    )
    .expect("depclean target resolution with updates");
    assert!(
        dc.protected.iter().any(|p| p.cpv == "dev-libs/foo-1.0"),
        "expected foo-1.0 to match target dev-libs/foo:1: {:?}",
        dc.protected
    );
}

// ---------------------------------------------------------------------------
// SAT-6: Cycle breaking relaxes PDEPEND before VDB-satisfied DEPEND
// ---------------------------------------------------------------------------

#[test]
fn sat_6_cycle_breaking_relaxes_pdepend_before_vdb_satisfied_depend() {
    let mut eco = EcoBuilder::new();
    eco.vdb("cat/a-1.0");
    eco.vdb("cat/b-1.0");
    // a-2.0 DEPENDs on >=cat/b-1.0 (VDB-satisfied!) while b-2.0 PDEPENDs on >=cat/a-2.0 (not VDB-satisfied).
    eco.repo("cat/a-2.0").depend(">=cat/b-1.0");
    eco.repo("cat/b-2.0").pdepend(">=cat/a-2.0");
    eco.world(&["cat/a", "cat/b"]);
    let data = eco.build();

    let mut r = req(&["@world"]);
    r.upgrade.update = true;
    let plan = Engine::resolve_loaded(&data, &r);
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    assert_eq!(
        cpvs(&plan),
        ["cat/b-2.0", "cat/a-2.0"],
        "PDEPEND must relax before VDB-satisfied DEPEND so cat/b-2.0 merges before cat/a-2.0"
    );
}

// ---------------------------------------------------------------------------
// SAT-7: Ebuild RDEPEND(:=) emits DepEdgeKind::Depend to gate parallel builds
// ---------------------------------------------------------------------------

#[test]
fn sat_7_rdepend_slot_op_emits_depend_for_ebuild_and_rdepend_for_binpkg() {
    let mut eco = EcoBuilder::new();
    eco.vdb("dev-libs/liba-1.0").slot("0/1");
    eco.vdb("app-misc/app-1.0").rdepend("dev-libs/liba:0/1=");
    eco.repo("dev-libs/liba-2.0").slot("0/2");
    eco.repo("app-misc/app-1.0").rdepend("dev-libs/liba:=");
    eco.binpkg("dev-libs/liba-2.0", 1).slot("0/2");
    eco.binpkg("app-misc/app-1.0", 1)
        .rdepend("dev-libs/liba:0/2=");
    eco.world(&["dev-libs/liba", "app-misc/app"]);
    let data = eco.build();

    // Source Ebuild: RDEPEND(:=) must emit DepEdgeKind::Depend.
    let mut r_src = req(&["@world"]);
    r_src.upgrade.update = true;
    let p_src = Engine::resolve_loaded(&data, &r_src);
    assert!(p_src.is_resolved(), "{:?}", p_src.conflict);
    assert_eq!(cpvs(&p_src), ["dev-libs/liba-2.0", "app-misc/app-1.0"]);
    assert!(
        p_src.actions[1]
            .deps
            .iter()
            .any(|d| d.target_index == 0 && d.kind == DepEdgeKind::Depend),
        "expected DepEdgeKind::Depend for Ebuild RDEPEND(:=), got {:?}",
        p_src.actions[1].deps
    );

    // Binpkg: RDEPEND(:=) stays DepEdgeKind::Rdepend (no build phase).
    let mut r_bin = req(&["@world"]);
    r_bin.upgrade.update = true;
    r_bin.binpkg.usepkg = true;
    let p_bin = Engine::resolve_loaded(&data, &r_bin);
    assert!(p_bin.is_resolved(), "{:?}", p_bin.conflict);
    assert_eq!(cpvs(&p_bin), ["dev-libs/liba-2.0", "app-misc/app-1.0"]);
    assert_eq!(p_bin.actions[1].kind, ActionKind::Binpkg);
    assert!(
        p_bin.actions[1]
            .deps
            .iter()
            .any(|d| d.target_index == 0 && d.kind == DepEdgeKind::Rdepend),
        "expected DepEdgeKind::Rdepend for Binpkg, got {:?}",
        p_bin.actions[1].deps
    );
}

// ---------------------------------------------------------------------------
// SAT-8: Multi-slot unslotted @world installs new slot & unblocks obsolete slot
// ---------------------------------------------------------------------------

#[test]
fn sat_8_multi_slot_world_installs_new_slot_and_unblocks_obsolete_slot() {
    // (a) Unslotted @world with gcc:13 + gcc:14 installed and visible gcc:15 in repo.
    let mut eco = EcoBuilder::new();
    eco.vdb("sys-devel/gcc-13.2").slot("13");
    eco.vdb("sys-devel/gcc-14.2").slot("14");
    eco.repo("sys-devel/gcc-13.3").slot("13");
    eco.repo("sys-devel/gcc-14.3").slot("14");
    eco.repo("sys-devel/gcc-15.1").slot("15");
    eco.world(&["sys-devel/gcc"]);
    let data = eco.build();

    let mut r = req(&["@world"]);
    r.upgrade.update = true;
    let plan = Engine::resolve_loaded(&data, &r);
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    let mut got = cpvs(&plan);
    got.sort();
    assert_eq!(
        got,
        [
            "sys-devel/gcc-13.3",
            "sys-devel/gcc-14.3",
            "sys-devel/gcc-15.1"
        ]
    );

    // (b) When gcc:15 soft-blocks obsolete gcc:13, unslotted @world installs gcc:15,
    //     upgrades gcc:14, and cleanly auto-uninstalls gcc:13 without false UNSAT!
    let mut eco2 = EcoBuilder::new();
    eco2.vdb("sys-devel/gcc-13.2").slot("13");
    eco2.vdb("sys-devel/gcc-14.2").slot("14");
    eco2.repo("sys-devel/gcc-14.3").slot("14");
    eco2.repo("sys-devel/gcc-15.1")
        .slot("15")
        .rdepend("!sys-devel/gcc:13");
    eco2.world(&["sys-devel/gcc"]);
    let data2 = eco2.build();

    let plan2 = Engine::resolve_loaded(&data2, &r);
    assert!(plan2.is_resolved(), "{:?}", plan2.conflict);
    assert!(
        plan2
            .actions
            .iter()
            .any(|a| a.cpv == "sys-devel/gcc-15.1" && a.kind == ActionKind::Ebuild)
    );
    assert!(
        plan2
            .actions
            .iter()
            .any(|a| a.cpv == "sys-devel/gcc-13.2" && a.kind == ActionKind::Uninstall),
        "obsolete blocked slot gcc:13 should auto-uninstall when gcc:14/15 satisfy unslotted @world: {:?}",
        plan2.actions
    );

    // (c) Slotted @world `sys-devel/gcc:13` MUST still fail with Blocker conflict.
    let mut eco3 = EcoBuilder::new();
    eco3.vdb("sys-devel/gcc-13.2").slot("13");
    eco3.vdb("sys-devel/gcc-14.2").slot("14");
    eco3.repo("sys-devel/gcc-15.1")
        .slot("15")
        .rdepend("!sys-devel/gcc:13");
    eco3.world(&["sys-devel/gcc:13", "sys-devel/gcc:15"]);
    let data3 = eco3.build();
    let plan3 = Engine::resolve_loaded(&data3, &r);
    assert_eq!(plan3.status, ResolveStatus::Unsat);
    assert_eq!(
        plan3.conflict.as_ref().map(|c| c.reason),
        Some(ConflictReason::Blocker)
    );
}

// ---------------------------------------------------------------------------
// SAT-9: Never silently downgrade ahead of VDB on -N or speculative subslot
// ---------------------------------------------------------------------------

#[test]
fn sat_9_no_silent_downgrade_under_newuse_or_speculative_subslot() {
    // (a) Non-update `-N` with treecleaned foo-2.0 and only older foo-1.0 in repo
    //     must NOT downgrade, whereas `-uN` matches Portage 3.0.83 `_equiv_ebuild_visible`
    //     by downgrading treecleaned foo-2.0 -> visible foo-1.0 (`[ebuild UD]`).
    let mut eco = EcoBuilder::new();
    eco.vdb("app-misc/foo-2.0").iuse("ssl");
    eco.repo("app-misc/foo-1.0").iuse("ssl");
    eco.make_use("ssl");
    eco.world(&["app-misc/foo"]);
    let data = eco.build();

    let mut r_n = req(&["@world"]);
    r_n.upgrade.newuse = true;
    let p_n = Engine::resolve_loaded(&data, &r_n);
    assert!(p_n.is_resolved(), "{:?}", p_n.conflict);
    assert!(
        p_n.actions.is_empty(),
        "must not silently downgrade foo-2.0 -> foo-1.0 under -N without -u: {:?}",
        cpvs(&p_n)
    );

    let mut r_un = r_n.clone();
    r_un.upgrade.update = true;
    let p_un = Engine::resolve_loaded(&data, &r_un);
    assert!(p_un.is_resolved(), "{:?}", p_un.conflict);
    assert_eq!(cpvs(&p_un), ["app-misc/foo-1.0"]);
    assert_eq!(p_un.actions[0].change, mortis_plan::ChangeKind::Downgrade);

    // (b) Speculative subslot rebuild when upstream liba is held back and only older foo-1.0 exists
    //     (without `-u`, or when foo-2.0 is still visible in repo): must not downgrade foo-2.0 -> foo-1.0.
    let mut eco2 = EcoBuilder::new();
    eco2.vdb("dev-libs/liba-1.0").slot("0/1");
    eco2.vdb("app-misc/pin-1.0").rdepend("=dev-libs/liba-1.0");
    eco2.vdb("app-misc/foo-2.0").rdepend("dev-libs/liba:0/1=");
    eco2.repo("dev-libs/liba-1.0").slot("0/1");
    eco2.repo("dev-libs/liba-2.0").slot("0/2");
    eco2.repo("app-misc/pin-1.0").rdepend("=dev-libs/liba-1.0");
    eco2.repo("app-misc/foo-1.0").rdepend("dev-libs/liba:=");
    eco2.world(&["dev-libs/liba", "app-misc/pin", "app-misc/foo"]);
    let data2 = eco2.build();

    let mut r_d = req(&["@world"]);
    r_d.upgrade.deep = true;
    r_d.selection.noreplace = true;
    let p_d = Engine::resolve_loaded(&data2, &r_d);
    assert!(p_d.is_resolved(), "{:?}", p_d.conflict);
    assert!(
        p_d.actions.is_empty(),
        "must not silently downgrade foo-2.0 -> foo-1.0 on held-back subslot: {:?}",
        cpvs(&p_d)
    );
}

// ---------------------------------------------------------------------------
// SAT-10: Stale-slot binpkg under -k --changed-slot & _equiv_ebuild_visible
// ---------------------------------------------------------------------------

#[test]
fn sat_10_changed_slot_binpkg_no_loop_and_equiv_ebuild_visible() {
    // (a) Under `-k --changed-slot`, stale binpkg (0/1) must NOT beat live ebuild (0/2).
    let mut eco = EcoBuilder::new();
    eco.vdb("app-misc/foo-1.0").slot("0/1");
    eco.binpkg("app-misc/foo-1.0", 1).slot("0/1");
    eco.repo("app-misc/foo-1.0").slot("0/2");
    eco.world(&["app-misc/foo"]);
    let data = eco.build();

    let mut r_cs = req(&["@world"]);
    r_cs.binpkg.usepkg = true;
    r_cs.upgrade.changed_slot = true;
    let p_cs = Engine::resolve_loaded(&data, &r_cs);
    assert!(p_cs.is_resolved(), "{:?}", p_cs.conflict);
    assert_eq!(cpvs(&p_cs), ["app-misc/foo-1.0"]);
    assert_eq!(p_cs.actions[0].kind, ActionKind::Ebuild);
    assert_eq!(p_cs.actions[0].subslot.as_deref(), Some("2"));

    // (b) Atom-scoped `_equiv_ebuild_visible` parity (`_emerge/depgraph.py:8059-8076`):
    //     under default `-k` (`--use-ebuild-visibility=n`), a binpkg whose exact ebuild is
    //     unkeyworded/absent in repo is skipped when a visible repo ebuild already matches
    //     the queried atom (bare `demoted` picks visible `0.9`, bare `treecleaned` picks `2.0`,
    //     bare `ahead` picks repo `1.0` instead of binhost-ahead `2.0`), while exact atoms
    //     with zero matching visible repo ebuilds (`=demoted-1.0`, `=treecleaned-1.0`,
    //     `>=ahead-2.0`, and binpkg-only `binonly`) accept the visible binpkg.
    let mut eco2 = EcoBuilder::new();
    eco2.repo("app-misc/demoted-0.9").keywords("amd64");
    eco2.repo("app-misc/demoted-1.0").keywords("~amd64");
    eco2.binpkg("app-misc/demoted-1.0", 1).keywords("amd64");
    eco2.repo("app-misc/treecleaned-2.0");
    eco2.binpkg("app-misc/treecleaned-1.0", 1);
    eco2.repo("app-misc/ahead-1.0");
    eco2.binpkg("app-misc/ahead-2.0", 1);
    eco2.binpkg("app-misc/binonly-1.0", 1);
    let data2 = eco2.build();

    let mut rk_dem_bare = req(&["app-misc/demoted"]);
    rk_dem_bare.binpkg.usepkg = true;
    let p_dem_bare = Engine::resolve_loaded(&data2, &rk_dem_bare);
    assert!(p_dem_bare.is_resolved(), "{:?}", p_dem_bare.conflict);
    assert_eq!(cpvs(&p_dem_bare), ["app-misc/demoted-0.9"]);
    assert_eq!(p_dem_bare.actions[0].kind, ActionKind::Ebuild);

    let mut rk_dem_exact = req(&["=app-misc/demoted-1.0"]);
    rk_dem_exact.binpkg.usepkg = true;
    let p_dem_exact = Engine::resolve_loaded(&data2, &rk_dem_exact);
    assert!(p_dem_exact.is_resolved(), "{:?}", p_dem_exact.conflict);
    assert_eq!(cpvs(&p_dem_exact), ["app-misc/demoted-1.0"]);
    assert_eq!(p_dem_exact.actions[0].kind, ActionKind::Binpkg);

    let mut rko_dem = rk_dem_exact.clone();
    rko_dem.binpkg.usepkgonly = true;
    assert!(Engine::resolve_loaded(&data2, &rko_dem).is_resolved());

    let mut rk_tc_bare = req(&["app-misc/treecleaned"]);
    rk_tc_bare.binpkg.usepkg = true;
    let p_tc_bare = Engine::resolve_loaded(&data2, &rk_tc_bare);
    assert!(p_tc_bare.is_resolved(), "{:?}", p_tc_bare.conflict);
    assert_eq!(cpvs(&p_tc_bare), ["app-misc/treecleaned-2.0"]);
    assert_eq!(p_tc_bare.actions[0].kind, ActionKind::Ebuild);

    let mut rk_tc_exact = req(&["=app-misc/treecleaned-1.0"]);
    rk_tc_exact.binpkg.usepkg = true;
    let p_tc_exact = Engine::resolve_loaded(&data2, &rk_tc_exact);
    assert!(p_tc_exact.is_resolved(), "{:?}", p_tc_exact.conflict);
    assert_eq!(cpvs(&p_tc_exact), ["app-misc/treecleaned-1.0"]);
    assert_eq!(p_tc_exact.actions[0].kind, ActionKind::Binpkg);

    let mut rk_ahead_bare = req(&["app-misc/ahead"]);
    rk_ahead_bare.binpkg.usepkg = true;
    let p_ahead_bare = Engine::resolve_loaded(&data2, &rk_ahead_bare);
    assert!(p_ahead_bare.is_resolved(), "{:?}", p_ahead_bare.conflict);
    assert_eq!(cpvs(&p_ahead_bare), ["app-misc/ahead-1.0"]);
    assert_eq!(p_ahead_bare.actions[0].kind, ActionKind::Ebuild);

    let mut rk_ahead_ge2 = req(&[">=app-misc/ahead-2.0"]);
    rk_ahead_ge2.binpkg.usepkg = true;
    let p_ahead_ge2 = Engine::resolve_loaded(&data2, &rk_ahead_ge2);
    assert!(p_ahead_ge2.is_resolved(), "{:?}", p_ahead_ge2.conflict);
    assert_eq!(cpvs(&p_ahead_ge2), ["app-misc/ahead-2.0"]);
    assert_eq!(p_ahead_ge2.actions[0].kind, ActionKind::Binpkg);

    let mut rk_bo = req(&["app-misc/binonly"]);
    rk_bo.binpkg.usepkg = true;
    let p_bo = Engine::resolve_loaded(&data2, &rk_bo);
    assert!(p_bo.is_resolved(), "{:?}", p_bo.conflict);
    assert_eq!(p_bo.actions[0].kind, ActionKind::Binpkg);
}

// ---------------------------------------------------------------------------
// SAT-12: Tightened dep_blocks_vdb & consistent with_bdeps subslot gating
// ---------------------------------------------------------------------------

#[test]
fn sat_12_subslot_blocker_suppression_and_with_bdeps_gating() {
    // (a) `liba-3.0:0/3` blocks `consumer-1.0`, but `liba-2.0:0/2` does NOT block it.
    //     Upgrading to `=dev-libs/liba-2.0` must still trigger subslot rebuild of `consumer-1.0`!
    let mut eco = EcoBuilder::new();
    eco.vdb("dev-libs/liba-1.0").slot("0/1");
    eco.vdb("app-misc/consumer-1.0")
        .rdepend("dev-libs/liba:0/1=");
    eco.repo("dev-libs/liba-2.0").slot("0/2");
    eco.repo("dev-libs/liba-3.0")
        .slot("0/3")
        .rdepend("!app-misc/consumer");
    eco.repo("app-misc/consumer-1.0").rdepend("dev-libs/liba:=");
    let data = eco.build();

    let p = Engine::resolve_loaded(&data, &req(&["=dev-libs/liba-2.0"]));
    assert!(p.is_resolved(), "{:?}", p.conflict);
    assert_eq!(cpvs(&p), ["dev-libs/liba-2.0", "app-misc/consumer-1.0"]);

    // (b) VDB build-time-only DEPEND `:=` must respect `--with-bdeps=n` vs `=y`.
    let mut eco2 = EcoBuilder::new();
    eco2.vdb("dev-libs/liba-1.0").slot("0/1");
    eco2.vdb("app-misc/buildonly-1.0")
        .depend("dev-libs/liba:0/1=");
    eco2.repo("dev-libs/liba-2.0").slot("0/2");
    eco2.repo("app-misc/buildonly-1.0")
        .depend("dev-libs/liba:=");
    let data2 = eco2.build();

    let mut r_no_bdeps = req(&["dev-libs/liba"]);
    r_no_bdeps.upgrade.update = true;
    r_no_bdeps.graph.with_bdeps = Some(false);
    let p_no = Engine::resolve_loaded(&data2, &r_no_bdeps);
    assert!(p_no.is_resolved(), "{:?}", p_no.conflict);
    assert_eq!(cpvs(&p_no), ["dev-libs/liba-2.0"]);

    let mut r_yes_bdeps = r_no_bdeps;
    r_yes_bdeps.graph.with_bdeps = Some(true);
    let p_yes = Engine::resolve_loaded(&data2, &r_yes_bdeps);
    assert!(p_yes.is_resolved(), "{:?}", p_yes.conflict);
    assert_eq!(
        cpvs(&p_yes),
        ["dev-libs/liba-2.0", "app-misc/buildonly-1.0"]
    );
}

// ---------------------------------------------------------------------------
// SAT-13: Unfixable -arch, empty license || ( ), and missing IUSE diagnostics
// ---------------------------------------------------------------------------

#[test]
fn sat_13_conflict_diagnostics_minus_arch_empty_license_and_missing_iuse() {
    // (a) Per Portage `KeywordsManager.getKeywords`, incremental stacking reduces
    //     `KEYWORDS="-amd64"` to `[]` (`missing = ["**"]`), so autounmask proposes `**`
    //     (matching live `emerge -pv --autounmask=y`).
    let mut eco_kw = EcoBuilder::new();
    eco_kw.repo("app-misc/broken-1.0").keywords("-amd64");
    let data_kw = eco_kw.build();
    let p_kw = Engine::resolve_loaded(&data_kw, &req(&["app-misc/broken"]));
    assert_eq!(p_kw.status, ResolveStatus::Unsat);
    let c_kw = p_kw.conflict.as_ref().unwrap();
    assert_eq!(c_kw.reason, ConflictReason::Keyword);
    assert!(!c_kw.has_unfixable_conjunctive);
    assert!(
        c_kw.config_changes.iter().any(|ch| matches!(
            ch,
            ConfigChange::Keyword { keyword, .. } if keyword == "**"
        )),
        "expected ** autounmask proposal for KEYWORDS=-amd64 (Portage getKeywords == []): {:?}",
        c_kw.config_changes
    );

    // (b) Empty license `|| ( )` under explicit ACCEPT_LICENSE must be unfixable
    //     and never emit `__const__/empty-any-of`.
    let mut eco_lic = EcoBuilder::new();
    eco_lic
        .config
        .vars
        .insert("ACCEPT_LICENSE".into(), "-* MIT".into());
    eco_lic.repo("app-misc/emptylic-1.0").license("|| ( )");
    let data_lic = eco_lic.build();
    let p_lic = Engine::resolve_loaded(&data_lic, &req(&["app-misc/emptylic"]));
    assert_eq!(p_lic.status, ResolveStatus::Unsat);
    let c_lic = p_lic.conflict.as_ref().unwrap();
    assert!(c_lic.has_unfixable_conjunctive);
    assert!(
        !c_lic.config_changes.iter().any(|ch| matches!(
            ch,
            ConfigChange::License { licenses, .. }
                if licenses.iter().any(|l| l.contains("empty-any-of"))
        )),
        "must never emit __const__/empty-any-of to package.license: {:?}",
        c_lic.config_changes
    );

    // (c) Missing IUSE flag must explain missing IUSE, not suggest package.use.
    let mut eco_iuse = EcoBuilder::new();
    eco_iuse
        .repo("app-misc/app-1.0")
        .rdepend("dev-libs/foo[nonexistent]");
    eco_iuse.repo("dev-libs/foo-1.0").iuse("ssl");
    let data_iuse = eco_iuse.build();
    let p_iuse = Engine::resolve_loaded(&data_iuse, &req(&["app-misc/app"]));
    assert_eq!(p_iuse.status, ResolveStatus::Unsat);
    let c_iuse = p_iuse.conflict.as_ref().unwrap();
    assert!(
        c_iuse.hints.iter().any(|h| h.contains("IUSE")),
        "expected missing IUSE hint, got {:?}",
        c_iuse.hints
    );
    assert!(
        !c_iuse
            .config_changes
            .iter()
            .any(|ch| matches!(ch, ConfigChange::Use { .. })),
        "must not emit bogus package.use fix for missing IUSE: {:?}",
        c_iuse.config_changes
    );
}

// ---------------------------------------------------------------------------
// SAT-14: VariableSet checks excludes across all dep atoms
// ---------------------------------------------------------------------------

#[test]
fn sat_14_variable_set_excludes_checked_across_all_dep_atoms() {
    let mut eco = EcoBuilder::new();
    let mut opts = BTreeMap::new();
    opts.insert("variable".into(), "BDEPEND".into());
    opts.insert("includes".into(), "dev-build/cmake".into());
    opts.insert("excludes".into(), "dev-build/ninja".into());
    eco.config.sets.configured_sets.insert(
        "cmake-only".into(),
        ConfiguredSet {
            class: "portage.sets.dbapi.VariableSet".into(),
            fields: opts,
        },
    );

    // `both-1.0` matches `includes` FIRST (`dev-build/cmake`), then `excludes` (`dev-build/ninja`).
    eco.vdb("app-misc/both-1.0")
        .bdepend("dev-build/cmake dev-build/ninja");
    eco.vdb("app-misc/only-cmake-1.0")
        .bdepend("dev-build/cmake");
    eco.repo("app-misc/both-1.0")
        .bdepend("dev-build/cmake dev-build/ninja");
    eco.repo("app-misc/only-cmake-1.0")
        .bdepend("dev-build/cmake");
    eco.vdb("dev-build/cmake-1.0");
    eco.vdb("dev-build/ninja-1.0");
    let data = eco.build();

    let plan = Engine::resolve_loaded(&data, &req(&["@cmake-only"]));
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    assert_eq!(
        cpvs(&plan),
        ["app-misc/only-cmake-1.0"],
        "both-1.0 must be excluded even when `includes` matches before `excludes`"
    );
}

#[test]
fn rdep_guard_detects_broken_kept_vdb_referencing_moved_source_name() {
    let mut eco = EcoBuilder::new();
    eco.config
        .updates
        .entries
        .extend(mortis_store::config::RepoUpdates::parse_str(
            "move dev-libs/oldlib dev-libs/newlib\n",
        ));
    // `dev-libs/newlib-1.0` is already installed under its new name, while kept
    // `app-misc/consumer-1.0` still has an unrewritten VDB `RDEPEND` pinning
    // `=dev-libs/oldlib-1.0`. Upgrading `dev-libs/newlib` with `-u1` must NOT
    // skip `consumer` via the raw-string prefilter; it must co-upgrade `consumer`.
    eco.vdb("dev-libs/newlib-1.0");
    eco.vdb("app-misc/consumer-1.0")
        .rdepend("=dev-libs/oldlib-1.0");
    eco.world(&["app-misc/consumer"]);

    eco.repo("dev-libs/newlib-1.0");
    eco.repo("dev-libs/newlib-2.0");
    eco.repo("app-misc/consumer-1.0")
        .rdepend("=dev-libs/newlib-1.0");
    eco.repo("app-misc/consumer-2.0")
        .rdepend(">=dev-libs/newlib-2.0");

    let data = eco.build();
    let mut r = req(&["dev-libs/newlib"]);
    r.upgrade.update = true;
    r.selection.oneshot = true;
    let plan = Engine::resolve_loaded(&data, &r);
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    let planned = cpvs(&plan);
    assert!(
        planned.contains(&"dev-libs/newlib-2.0") && planned.contains(&"app-misc/consumer-2.0"),
        "rdep_guard must co-upgrade consumer whose unrewritten RDEPEND named oldlib: {planned:?}"
    );
}
