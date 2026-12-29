//! Regression tests for `--rebuilt-binaries[=y|n]` and
//! `--binpkg-changed-deps[=y|n]` Portage 3.0.83 parity.

mod common;

use common::{EcoBuilder, cpvs, req};
use mortis_plan::{ActionKind, ChangeKind, ResolveRequest, ResolveStatus};
use mortis_solver::Engine;

fn rebuilt_binaries_data() -> mortis_solver::SolverData {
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

    // (1) Same-version package with NEWER binpkg BUILD_TIME (1_700_000_500 vs 1_700_000_000).
    eco.vdb("app-misc/rebuilt-newer-1.0")
        .build_time(1_700_000_000);
    eco.repo("app-misc/rebuilt-newer-1.0");
    eco.binpkg("app-misc/rebuilt-newer-1.0", 1)
        .build_time(1_700_000_500)
        .remote("gentoobinhost", "https://binhost.example/amd64", None);

    // (2) Same-version package with OLDER binpkg BUILD_TIME (1_699_000_000 vs 1_700_000_000) —
    //     Portage depgraph.py:7653 compares `!=` for binhost tracking, not only `>`.
    eco.vdb("app-misc/rebuilt-older-1.0")
        .build_time(1_700_000_000);
    eco.repo("app-misc/rebuilt-older-1.0");
    eco.binpkg("app-misc/rebuilt-older-1.0", 1)
        .build_time(1_699_000_000)
        .remote("gentoobinhost", "https://binhost.example/amd64", None);

    // (3) Same-version package with IDENTICAL BUILD_TIME — must NOT reinstall.
    eco.vdb("app-misc/rebuilt-same-1.0")
        .build_time(1_700_000_000);
    eco.repo("app-misc/rebuilt-same-1.0");
    eco.binpkg("app-misc/rebuilt-same-1.0", 1)
        .build_time(1_700_000_000)
        .remote("gentoobinhost", "https://binhost.example/amd64", None);

    // (4) Same-version package whose binpkg omits BUILD_TIME (0) — bug #306659 guard.
    eco.vdb("app-misc/rebuilt-zero-1.0")
        .build_time(1_700_000_000);
    eco.repo("app-misc/rebuilt-zero-1.0");
    eco.binpkg("app-misc/rebuilt-zero-1.0", 1)
        .build_time(0)
        .remote("gentoobinhost", "https://binhost.example/amd64", None);

    eco.world(&[
        "app-misc/rebuilt-newer",
        "app-misc/rebuilt-older",
        "app-misc/rebuilt-same",
        "app-misc/rebuilt-zero",
    ]);
    eco.build()
}

#[test]
fn rebuilt_binaries_auto_and_explicit_overrides_match_portage() {
    let data = rebuilt_binaries_data();

    // (a) `-uDNG @world` (rebuilt_binaries = None -> auto ON):
    //     replaces both newer and older differing BUILD_TIME, skips matching & zero.
    let mut r_udng = req(&["@world"]);
    r_udng.update = true;
    r_udng.deep = true;
    r_udng.newuse = true;
    r_udng.getbinpkg = true;
    r_udng.usepkgonly = true;
    let p_udng = Engine::resolve_loaded(&data, &r_udng);
    assert!(p_udng.is_resolved(), "{:?}", p_udng.conflict);
    let mut got_udng = cpvs(&p_udng);
    got_udng.sort();
    assert_eq!(
        got_udng,
        ["app-misc/rebuilt-newer-1.0", "app-misc/rebuilt-older-1.0"]
    );
    assert!(p_udng.actions.iter().all(|a| a.kind == ActionKind::Binpkg));

    // (b) `-uDNG --rebuilt-binaries=n @world`: explicitly disabled -> 0 actions.
    let mut r_udng_n = r_udng.clone();
    r_udng_n.rebuilt_binaries = Some(false);
    let p_udng_n = Engine::resolve_loaded(&data, &r_udng_n);
    assert!(p_udng_n.is_resolved(), "{:?}", p_udng_n.conflict);
    assert!(p_udng_n.actions.is_empty(), "{:?}", cpvs(&p_udng_n));

    // (c) `-uDNg @world` (rebuilt_binaries = None -> auto OFF): 0 actions.
    let mut r_udng_soft = r_udng.clone();
    r_udng_soft.usepkgonly = false;
    let p_udng_soft = Engine::resolve_loaded(&data, &r_udng_soft);
    assert!(p_udng_soft.is_resolved(), "{:?}", p_udng_soft.conflict);
    assert!(p_udng_soft.actions.is_empty(), "{:?}", cpvs(&p_udng_soft));

    // (d) `-uDNg --rebuilt-binaries=y @world`: explicitly enabled -> replaces both via binpkg.
    let mut r_udng_soft_y = r_udng_soft;
    r_udng_soft_y.rebuilt_binaries = Some(true);
    let p_udng_soft_y = Engine::resolve_loaded(&data, &r_udng_soft_y);
    assert!(p_udng_soft_y.is_resolved(), "{:?}", p_udng_soft_y.conflict);
    let mut got_y = cpvs(&p_udng_soft_y);
    got_y.sort();
    assert_eq!(
        got_y,
        ["app-misc/rebuilt-newer-1.0", "app-misc/rebuilt-older-1.0"]
    );
    assert!(
        p_udng_soft_y
            .actions
            .iter()
            .all(|a| a.kind == ActionKind::Binpkg)
    );
}

#[test]
fn binpkg_changed_deps_auto_explicit_strip_slots_libc_and_bdeps() {
    let mut eco = EcoBuilder::new();
    // Installed virtual/libc -> sys-libs/glibc (for Portage `strip_libc_deps`).
    eco.vdb("virtual/libc-1").rdepend("sys-libs/glibc:2.2");
    eco.vdb("sys-libs/glibc-2.43-r4").slot("2.2");
    eco.vdb("dev-libs/liba-1.0").slot("0/1");
    eco.vdb("dev-libs/libb-1.0");
    eco.vdb("dev-build/tool-1.0");

    // (1) Drifted RDEPEND: live ebuild adds `dev-libs/libb`, binpkg only has `dev-libs/liba`.
    eco.repo("app-misc/drifted-1.0")
        .rdepend("dev-libs/liba dev-libs/libb");
    eco.binpkg("app-misc/drifted-1.0", 1)
        .rdepend("dev-libs/liba");

    // (2) Normalized match: live ebuild uses `:=` + conditional USE dep `[foo(+)?]` (foo off);
    //     binpkg has bound `:0/1=` + Portage-injected `>=sys-libs/glibc-2.43-r4` + stripped USE dep.
    eco.repo("app-misc/normalized-1.0")
        .iuse("foo")
        .rdepend("dev-libs/liba:=[foo(+)?]");
    eco.binpkg("app-misc/normalized-1.0", 1)
        .iuse("foo")
        .rdepend("dev-libs/liba:0/1= >=sys-libs/glibc-2.43-r4");

    // (3) BDEPEND-only drift: runtime deps identical, BDEPEND differs -> ignored unless `--with-bdeps=y`.
    eco.repo("app-misc/bdep-drift-1.0")
        .rdepend("dev-libs/liba")
        .bdepend("dev-build/tool");
    eco.binpkg("app-misc/bdep-drift-1.0", 1)
        .rdepend("dev-libs/liba")
        .bdepend("");

    let data = eco.build();

    // Auto under `-k` (both `--dynamic-deps=n` and `--dynamic-deps=y`): drifted binpkg rejected -> Ebuild.
    for dyn_deps in [false, true] {
        let mut rk = req(&["app-misc/drifted"]);
        rk.usepkg = true;
        rk.dynamic_deps = dyn_deps;
        let pk = Engine::resolve_loaded(&data, &rk);
        assert!(pk.is_resolved(), "{:?}", pk.conflict);
        assert_eq!(pk.actions[0].kind, ActionKind::Ebuild);
    }

    // Explicit `--binpkg-changed-deps=n` under `-k`: drifted binpkg accepted -> Binpkg.
    let mut rk_off = req(&["app-misc/drifted"]);
    rk_off.usepkg = true;
    rk_off.binpkg_changed_deps = Some(false);
    let pk_off = Engine::resolve_loaded(&data, &rk_off);
    assert!(pk_off.is_resolved(), "{:?}", pk_off.conflict);
    assert_eq!(pk_off.actions[0].kind, ActionKind::Binpkg);

    // Auto under `-K` (`usepkgonly`): off by default -> drifted binpkg accepted.
    let mut r_only = req(&["app-misc/drifted"]);
    r_only.usepkg = true;
    r_only.usepkgonly = true;
    let p_only = Engine::resolve_loaded(&data, &r_only);
    assert!(p_only.is_resolved(), "{:?}", p_only.conflict);
    assert_eq!(p_only.actions[0].kind, ActionKind::Binpkg);

    // Explicit `--binpkg-changed-deps=y` under `-K`: rejected -> Unsat with clear hint.
    let mut r_only_y = r_only;
    r_only_y.binpkg_changed_deps = Some(true);
    let p_only_y = Engine::resolve_loaded(&data, &r_only_y);
    assert_eq!(p_only_y.status, ResolveStatus::Unsat);
    let conflict = p_only_y.conflict.as_ref().unwrap();
    assert!(
        conflict
            .hints
            .iter()
            .any(|h| h.contains("--binpkg-changed-deps=n")),
        "{:?}",
        conflict.hints
    );

    // `strip_slots` + `strip_libc_deps` + inactive conditional USE dep drop -> Binpkg accepted!
    let mut r_norm = req(&["app-misc/normalized"]);
    r_norm.usepkg = true;
    let p_norm = Engine::resolve_loaded(&data, &r_norm);
    assert!(p_norm.is_resolved(), "{:?}", p_norm.conflict);
    assert_eq!(p_norm.actions[0].kind, ActionKind::Binpkg);

    // BDEPEND-only drift: accepted when `--with-bdeps` omitted/false, rejected when `--with-bdeps=y`.
    let mut r_bd = req(&["app-misc/bdep-drift"]);
    r_bd.usepkg = true;
    let p_bd_default = Engine::resolve_loaded(&data, &r_bd);
    assert!(p_bd_default.is_resolved(), "{:?}", p_bd_default.conflict);
    assert_eq!(p_bd_default.actions[0].kind, ActionKind::Binpkg);

    r_bd.with_bdeps = Some(true);
    let p_bd_y = Engine::resolve_loaded(&data, &r_bd);
    assert!(p_bd_y.is_resolved(), "{:?}", p_bd_y.conflict);
    assert_eq!(p_bd_y.actions[0].kind, ActionKind::Ebuild);
}

fn binhost_downgrade_eco(repo_versions: &[&str], binpkg_build_time: u64) -> EcoBuilder {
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
    eco.vdb("sys-apps/portage-3.0.84-r1").build_time(2000);
    for ver in repo_versions {
        eco.repo(&format!("sys-apps/portage-{ver}"));
    }
    eco.binpkg("sys-apps/portage-3.0.83-r2", 1)
        .build_time(binpkg_build_time)
        .remote("gentoobinhost", "https://binhost.example/amd64", None);
    eco.world(&["sys-apps/portage"]);
    eco
}

fn udng_request(usepkgonly: bool, rebuilt_binaries: Option<bool>) -> ResolveRequest {
    let mut r = req(&["@world"]);
    r.update = true;
    r.deep = true;
    r.newuse = true;
    r.getbinpkg = true;
    r.usepkgonly = usepkgonly;
    r.rebuilt_binaries = rebuilt_binaries;
    r
}

#[test]
fn rebuilt_binaries_downgrades_to_binhost_version_matching_portage() {
    // (1) `-uDNG`: installed VDB 3.0.84-r1 (bt=2000), binhost 3.0.83-r2 (bt=1000)
    //     -> plans ActionKind::Binpkg ChangeKind::Downgrade to 3.0.83-r2.
    let data_both_repos = binhost_downgrade_eco(&["3.0.84-r1", "3.0.83-r2"], 1000).build();
    let p_udng = Engine::resolve_loaded(&data_both_repos, &udng_request(true, None));
    assert!(p_udng.is_resolved(), "{:?}", p_udng.conflict);
    assert_eq!(p_udng.actions.len(), 1, "{:?}", cpvs(&p_udng));
    let act = &p_udng.actions[0];
    assert_eq!(act.cpv, "sys-apps/portage-3.0.83-r2");
    assert_eq!(act.kind, ActionKind::Binpkg);
    assert_eq!(act.change, ChangeKind::Downgrade);
    assert_eq!(act.old_cpv.as_deref(), Some("sys-apps/portage-3.0.84-r1"));

    // (2) `-uDNg` (`!usepkgonly`, source ebuild 3.0.84-r1 visible, auto rebuilt-binaries OFF):
    //     keeps installed 3.0.84-r1 (0 actions — no downgrade).
    let p_soft = Engine::resolve_loaded(&data_both_repos, &udng_request(false, None));
    assert!(p_soft.is_resolved(), "{:?}", p_soft.conflict);
    assert!(p_soft.actions.is_empty(), "{:?}", cpvs(&p_soft));

    // (3) `-uDNG` when binhost 3.0.83-r2 has build_time == 0 or == vdb.build_time (2000):
    //     keeps installed 3.0.84-r1 (0 actions).
    for bt in [0, 2000] {
        let data_skip = binhost_downgrade_eco(&["3.0.84-r1", "3.0.83-r2"], bt).build();
        let p_skip = Engine::resolve_loaded(&data_skip, &udng_request(true, None));
        assert!(p_skip.is_resolved(), "{:?}", p_skip.conflict);
        assert!(
            p_skip.actions.is_empty(),
            "bt={bt} should keep installed VDB, got {:?}",
            cpvs(&p_skip)
        );
    }

    // (4) `-uDNg --rebuilt-binaries` when higher visible source ebuild 3.0.84-r1 exists
    //     (`unbuilt_pkg > built_pkg`, Portage depgraph.py:8467): keeps 3.0.84-r1 (0 actions).
    let p_higher_src = Engine::resolve_loaded(&data_both_repos, &udng_request(false, Some(true)));
    assert!(p_higher_src.is_resolved(), "{:?}", p_higher_src.conflict);
    assert!(p_higher_src.actions.is_empty(), "{:?}", cpvs(&p_higher_src));

    // (5) `-uDNg --rebuilt-binaries` when NO source ebuild > built_pkg exists
    //     (only 3.0.83-r2 source + binpkg visible, while VDB has 3.0.84-r1):
    //     downgrades to binpkg 3.0.83-r2.
    let data_no_higher = binhost_downgrade_eco(&["3.0.83-r2"], 1000).build();
    let p_downgrade_src = Engine::resolve_loaded(&data_no_higher, &udng_request(false, Some(true)));
    assert!(
        p_downgrade_src.is_resolved(),
        "{:?}",
        p_downgrade_src.conflict
    );
    assert_eq!(
        p_downgrade_src.actions.len(),
        1,
        "{:?}",
        cpvs(&p_downgrade_src)
    );
    let act2 = &p_downgrade_src.actions[0];
    assert_eq!(act2.cpv, "sys-apps/portage-3.0.83-r2");
    assert_eq!(act2.kind, ActionKind::Binpkg);
    assert_eq!(act2.change, ChangeKind::Downgrade);
    assert_eq!(act2.old_cpv.as_deref(), Some("sys-apps/portage-3.0.84-r1"));
}

#[test]
fn rebuilt_binaries_fallback_never_downgrades_to_ebuild_or_below_visible_ebuild() {
    // VDB has 3.0.84-r1 (bt=2000); repo has visible 3.0.83-r2 & 3.0.82;
    // binpkg 3.0.83-r2 (bt=1000) is unsatisfiable due to a missing runtime dep,
    // while binpkg 3.0.82 (bt=900) and ebuild 3.0.83-r2 are satisfiable.
    let mut eco = binhost_downgrade_eco(&["3.0.83-r2", "3.0.82"], 1000);
    eco.binpkgs.last_mut().unwrap().rdepend = "app-misc/missing".into();
    eco.binpkg("sys-apps/portage-3.0.82", 1)
        .build_time(900)
        .remote("gentoobinhost", "https://binhost.example/amd64", None);
    let data = eco.build();

    // Under `-uDNg --rebuilt-binaries --binpkg-changed-deps=n`:
    // `top_meta` is binpkg 3.0.83-r2 (`rebuilt_binpkg_preferred = true`), which fails in SAT;
    // neither ebuild 3.0.83-r2 nor lower binpkg 3.0.82 (since visible ebuild 3.0.83-r2 > 3.0.82)
    // may beat installed VDB 3.0.84-r1.
    let mut r_soft = udng_request(false, Some(true));
    r_soft.binpkg_changed_deps = Some(false);
    let p_soft = Engine::resolve_loaded(&data, &r_soft);
    assert!(p_soft.is_resolved(), "{:?}", p_soft.conflict);
    assert!(p_soft.actions.is_empty(), "{:?}", cpvs(&p_soft));

    // Under `-uDNG` (no visible source ebuilds): once binpkg 3.0.83-r2 fails in SAT,
    // binpkg 3.0.82 (bt=900 != 2000) cleanly replaces VDB 3.0.84-r1.
    let p_only = Engine::resolve_loaded(&data, &udng_request(true, None));
    assert!(p_only.is_resolved(), "{:?}", p_only.conflict);
    assert_eq!(cpvs(&p_only), ["sys-apps/portage-3.0.82"]);
    assert_eq!(p_only.actions[0].kind, ActionKind::Binpkg);
    assert_eq!(p_only.actions[0].change, ChangeKind::Downgrade);
}

#[test]
fn preferred_visible_subslot_respects_vdb_and_noreplace_allows_rebuilt_binaries() {
    // S-03: Installed `libx86emu-3.7:0/3.7` > binhost `3.5-r1:0/3.5` with consumer `hwinfo`.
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
    eco.vdb("dev-libs/libx86emu-3.7")
        .slot("0/3.7")
        .build_time(2000);
    eco.vdb("sys-apps/hwinfo-23.0")
        .rdepend("dev-libs/libx86emu:0/3.7=")
        .build_time(2000);
    eco.repo("dev-libs/libx86emu-3.5-r1").slot("0/3.5");
    eco.repo("sys-apps/hwinfo-23.0")
        .rdepend("dev-libs/libx86emu:=");
    eco.binpkg("dev-libs/libx86emu-3.5-r1", 1)
        .slot("0/3.5")
        .build_time(1000)
        .remote("gentoobinhost", "https://binhost.example/amd64", None);
    eco.binpkg("sys-apps/hwinfo-23.0", 1)
        .rdepend("dev-libs/libx86emu:0/3.5=")
        .build_time(2000)
        .remote("gentoobinhost", "https://binhost.example/amd64", None);
    eco.world(&["sys-apps/hwinfo"]);
    let data = eco.build();

    // (1) `-uDNG --rebuilt-binaries=n @world`: installed libx86emu-3.7 stays -> 0 actions!
    let p_no_rb = Engine::resolve_loaded(&data, &udng_request(true, Some(false)));
    assert!(p_no_rb.is_resolved(), "{:?}", p_no_rb.conflict);
    assert!(
        p_no_rb.actions.is_empty(),
        "must not speculatively downgrade libx86emu or rebuild hwinfo: {:?}",
        cpvs(&p_no_rb)
    );

    // (2) `-uDNG @world` (auto `--rebuilt-binaries=y`): downgrades libx86emu & rebuilds hwinfo.
    let p_auto_rb = Engine::resolve_loaded(&data, &udng_request(true, None));
    assert!(p_auto_rb.is_resolved(), "{:?}", p_auto_rb.conflict);
    assert_eq!(
        cpvs(&p_auto_rb),
        ["dev-libs/libx86emu-3.5-r1", "sys-apps/hwinfo-23.0"]
    );

    // (3) `--emptytree` still forces both `libx86emu-3.5-r1` and `hwinfo-23.0`.
    let mut r_et = udng_request(true, Some(false));
    r_et.empty_tree = true;
    let p_et = Engine::resolve_loaded(&data, &r_et);
    assert!(p_et.is_resolved(), "{:?}", p_et.conflict);
    assert_eq!(
        cpvs(&p_et),
        ["dev-libs/libx86emu-3.5-r1", "sys-apps/hwinfo-23.0"]
    );

    // (4) Explicit hard-pin downgrade `=dev-libs/libx86emu-3.5-r1` still rebuilds `hwinfo`
    //     via lazy `NotSubslot` conditional requirement.
    let mut r_pin = req(&["=dev-libs/libx86emu-3.5-r1"]);
    r_pin.oneshot = true;
    r_pin.getbinpkg = true;
    r_pin.usepkgonly = true;
    r_pin.rebuilt_binaries = Some(false);
    let p_pin = Engine::resolve_loaded(&data, &r_pin);
    assert!(p_pin.is_resolved(), "{:?}", p_pin.conflict);
    assert_eq!(
        cpvs(&p_pin),
        ["dev-libs/libx86emu-3.5-r1", "sys-apps/hwinfo-23.0"]
    );

    // S-06: `--noreplace` (`-n`) must NOT disable `--rebuilt-binaries=y` (or auto `-uDNG`).
    let rb_data = rebuilt_binaries_data();
    for (usepkgonly, rb_opt) in [(false, Some(true)), (true, None)] {
        let mut r_nr = udng_request(usepkgonly, rb_opt);
        r_nr.noreplace = true;
        let p_nr = Engine::resolve_loaded(&rb_data, &r_nr);
        assert!(p_nr.is_resolved(), "{:?}", p_nr.conflict);
        let mut got = cpvs(&p_nr);
        got.sort();
        assert_eq!(
            got,
            ["app-misc/rebuilt-newer-1.0", "app-misc/rebuilt-older-1.0"],
            "usepkgonly={usepkgonly} rb={rb_opt:?} with --noreplace must still install rebuilt binpkgs"
        );
    }
}
