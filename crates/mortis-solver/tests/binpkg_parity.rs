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
            ..Default::default()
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
    r_udng.upgrade.update = true;
    r_udng.upgrade.deep = true;
    r_udng.upgrade.newuse = true;
    r_udng.binpkg.getbinpkg = true;
    r_udng.binpkg.usepkgonly = true;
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
    r_udng_n.binpkg.rebuilt_binaries = Some(false);
    let p_udng_n = Engine::resolve_loaded(&data, &r_udng_n);
    assert!(p_udng_n.is_resolved(), "{:?}", p_udng_n.conflict);
    assert!(p_udng_n.actions.is_empty(), "{:?}", cpvs(&p_udng_n));

    // (c) `-uDNg @world` (rebuilt_binaries = None -> auto OFF): 0 actions.
    let mut r_udng_soft = r_udng.clone();
    r_udng_soft.binpkg.usepkgonly = false;
    let p_udng_soft = Engine::resolve_loaded(&data, &r_udng_soft);
    assert!(p_udng_soft.is_resolved(), "{:?}", p_udng_soft.conflict);
    assert!(p_udng_soft.actions.is_empty(), "{:?}", cpvs(&p_udng_soft));

    // (d) `-uDNg --rebuilt-binaries=y @world`: explicitly enabled -> replaces both via binpkg.
    let mut r_udng_soft_y = r_udng_soft;
    r_udng_soft_y.binpkg.rebuilt_binaries = Some(true);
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
        rk.binpkg.usepkg = true;
        rk.graph.dynamic_deps = dyn_deps;
        let pk = Engine::resolve_loaded(&data, &rk);
        assert!(pk.is_resolved(), "{:?}", pk.conflict);
        assert_eq!(pk.actions[0].kind, ActionKind::Ebuild);
    }

    // Explicit `--binpkg-changed-deps=n` under `-k`: drifted binpkg accepted -> Binpkg.
    let mut rk_off = req(&["app-misc/drifted"]);
    rk_off.binpkg.usepkg = true;
    rk_off.binpkg.binpkg_changed_deps = Some(false);
    let pk_off = Engine::resolve_loaded(&data, &rk_off);
    assert!(pk_off.is_resolved(), "{:?}", pk_off.conflict);
    assert_eq!(pk_off.actions[0].kind, ActionKind::Binpkg);

    // Auto under `-K` (`usepkgonly`): off by default -> drifted binpkg accepted.
    let mut r_only = req(&["app-misc/drifted"]);
    r_only.binpkg.usepkg = true;
    r_only.binpkg.usepkgonly = true;
    let p_only = Engine::resolve_loaded(&data, &r_only);
    assert!(p_only.is_resolved(), "{:?}", p_only.conflict);
    assert_eq!(p_only.actions[0].kind, ActionKind::Binpkg);

    // Explicit `--binpkg-changed-deps=y` under `-K`: rejected -> Unsat with clear hint.
    let mut r_only_y = r_only;
    r_only_y.binpkg.binpkg_changed_deps = Some(true);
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
    r_norm.binpkg.usepkg = true;
    let p_norm = Engine::resolve_loaded(&data, &r_norm);
    assert!(p_norm.is_resolved(), "{:?}", p_norm.conflict);
    assert_eq!(p_norm.actions[0].kind, ActionKind::Binpkg);

    // BDEPEND-only drift: accepted when `--with-bdeps` omitted/false, rejected when `--with-bdeps=y`.
    let mut r_bd = req(&["app-misc/bdep-drift"]);
    r_bd.binpkg.usepkg = true;
    let p_bd_default = Engine::resolve_loaded(&data, &r_bd);
    assert!(p_bd_default.is_resolved(), "{:?}", p_bd_default.conflict);
    assert_eq!(p_bd_default.actions[0].kind, ActionKind::Binpkg);

    r_bd.graph.with_bdeps = Some(true);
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
            ..Default::default()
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
    r.upgrade.update = true;
    r.upgrade.deep = true;
    r.upgrade.newuse = true;
    r.binpkg.getbinpkg = true;
    r.binpkg.usepkgonly = usepkgonly;
    r.binpkg.rebuilt_binaries = rebuilt_binaries;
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

    // Without `-u` (`-DNg --rebuilt-binaries --binpkg-changed-deps=n`):
    // treecleaned VDB 3.0.84-r1 is not downgraded by `_equiv_ebuild_visible`,
    // `top_meta` is binpkg 3.0.83-r2 (`rebuilt_binpkg_preferred = true`), which fails in SAT;
    // neither ebuild 3.0.83-r2 nor lower binpkg 3.0.82 (since visible ebuild 3.0.83-r2 > 3.0.82)
    // may beat installed VDB 3.0.84-r1.
    let mut r_soft = udng_request(false, Some(true));
    r_soft.upgrade.update = false;
    r_soft.binpkg.binpkg_changed_deps = Some(false);
    let p_soft = Engine::resolve_loaded(&data, &r_soft);
    assert!(p_soft.is_resolved(), "{:?}", p_soft.conflict);
    assert!(p_soft.actions.is_empty(), "{:?}", cpvs(&p_soft));

    // Under `-uDNg --rebuilt-binaries --binpkg-changed-deps=n` (WITH `-u`):
    // `3.0.84-r1` has no visible equivalent repo ebuild (`_equiv_ebuild_visible == false`),
    // so Portage 3.0.83 downgrades to visible ebuild `3.0.83-r2` (`[ebuild UD]`).
    let mut r_soft_u = udng_request(false, Some(true));
    r_soft_u.binpkg.binpkg_changed_deps = Some(false);
    let p_soft_u = Engine::resolve_loaded(&data, &r_soft_u);
    assert!(p_soft_u.is_resolved(), "{:?}", p_soft_u.conflict);
    assert_eq!(cpvs(&p_soft_u), ["sys-apps/portage-3.0.83-r2"]);
    assert_eq!(p_soft_u.actions[0].kind, ActionKind::Ebuild);
    assert_eq!(p_soft_u.actions[0].change, ChangeKind::Downgrade);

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
            ..Default::default()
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
    r_et.upgrade.empty_tree = true;
    let p_et = Engine::resolve_loaded(&data, &r_et);
    assert!(p_et.is_resolved(), "{:?}", p_et.conflict);
    assert_eq!(
        cpvs(&p_et),
        ["dev-libs/libx86emu-3.5-r1", "sys-apps/hwinfo-23.0"]
    );

    // (4) Explicit hard-pin downgrade `=dev-libs/libx86emu-3.5-r1` still rebuilds `hwinfo`
    //     via lazy `NotSubslot` conditional requirement.
    let mut r_pin = req(&["=dev-libs/libx86emu-3.5-r1"]);
    r_pin.selection.oneshot = true;
    r_pin.binpkg.getbinpkg = true;
    r_pin.binpkg.usepkgonly = true;
    r_pin.binpkg.rebuilt_binaries = Some(false);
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
        r_nr.selection.noreplace = true;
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

fn automake_ahead_ci_eco(with_tilde_repo_ebuilds: bool, world: &[&str]) -> EcoBuilder {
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
    // Installed VDB + stable repo snapshot (older than live binhost).
    eco.vdb("dev-build/automake-wrapper-20260920");
    eco.repo("dev-build/automake-wrapper-20260920");
    eco.vdb("dev-build/automake-1.19")
        .slot("1.19")
        .rdepend(">=dev-build/automake-wrapper-20260920");
    eco.repo("dev-build/automake-1.19")
        .slot("1.19")
        .rdepend(">=dev-build/automake-wrapper-20260920");
    eco.vdb("sys-libs/zlib-1.4")
        .bdepend("|| ( >=dev-build/automake-1.20:1.20 >=dev-build/automake-1.19:1.19 )");
    eco.repo("sys-libs/zlib-1.4")
        .bdepend("|| ( >=dev-build/automake-1.20:1.20 >=dev-build/automake-1.19:1.19 )");
    eco.vdb("dev-build/libtool-2.5.4")
        .slot("2")
        .rdepend(">=dev-build/automake-1.13:*");
    eco.repo("dev-build/libtool-2.5.4")
        .slot("2")
        .rdepend(">=dev-build/automake-1.13:*");

    if with_tilde_repo_ebuilds {
        eco.repo("dev-build/automake-wrapper-20261107")
            .keywords("~amd64");
        eco.repo("dev-build/automake-1.20")
            .slot("1.20")
            .keywords("~amd64")
            .rdepend(">=dev-build/automake-wrapper-20261107");
    }

    // Live binhost has newly stabilized automake-1.20 + automake-wrapper-20261107.
    eco.binpkg("dev-build/automake-wrapper-20261107", 1)
        .keywords("amd64")
        .remote("gentoobinhost", "https://binhost.example/amd64", None);
    eco.binpkg("dev-build/automake-1.20", 1)
        .slot("1.20")
        .keywords("amd64")
        .rdepend(">=dev-build/automake-wrapper-20261107")
        .remote("gentoobinhost", "https://binhost.example/amd64", None);
    eco.world(world);
    eco
}

#[test]
fn binhost_ahead_of_repo_automake_ci_repro_and_atom_scoped_equiv_ebuild() {
    for with_tilde in [false, true] {
        let data = automake_ahead_ci_eco(with_tilde, &["sys-libs/zlib", "dev-build/automake:1.19"])
            .build();

        // `-uDNg --with-bdeps=y --dynamic-deps=n @world`:
        // atom `>=dev-build/automake-1.20:1.20` and `>=dev-build/automake-wrapper-20261107`
        // have zero matching visible repo ebuilds, so both binhost pkgs are accepted
        // (even while installed `automake:1.19` requires `>=automake-wrapper-20260920`).
        let mut r_y = udng_request(false, None);
        r_y.graph.with_bdeps = Some(true);
        r_y.graph.dynamic_deps = false;
        let p_y = Engine::resolve_loaded(&data, &r_y);
        assert!(p_y.is_resolved(), "tilde={with_tilde}: {:?}", p_y.conflict);
        assert_eq!(
            cpvs(&p_y),
            [
                "dev-build/automake-wrapper-20261107",
                "dev-build/automake-1.20",
            ],
            "tilde={with_tilde}"
        );
        assert!(p_y.actions.iter().all(|a| a.kind == ActionKind::Binpkg));
        assert_eq!(p_y.actions[0].change, ChangeKind::Upgrade);
        assert_eq!(p_y.actions[1].change, ChangeKind::NewSlot);

        // `-uDNg` default (`bdeps=n`) and explicit `--with-bdeps=n`: 0 actions.
        for bdeps in [None, Some(false)] {
            let mut r_off = udng_request(false, None);
            r_off.graph.with_bdeps = bdeps;
            r_off.graph.dynamic_deps = false;
            let p_off = Engine::resolve_loaded(&data, &r_off);
            assert!(p_off.is_resolved(), "{:?}", p_off.conflict);
            assert!(
                p_off.actions.is_empty(),
                "tilde={with_tilde} bdeps={bdeps:?}: {:?}",
                cpvs(&p_off)
            );
        }

        // Non-binhost `-uDN --with-bdeps=y`: 0 actions (no visible repo ebuild for 1.20).
        let mut r_src = req(&["@world"]);
        r_src.upgrade.update = true;
        r_src.upgrade.deep = true;
        r_src.upgrade.newuse = true;
        r_src.graph.with_bdeps = Some(true);
        r_src.graph.dynamic_deps = false;
        let p_src = Engine::resolve_loaded(&data, &r_src);
        assert!(p_src.is_resolved(), "{:?}", p_src.conflict);
        assert!(p_src.actions.is_empty(), "{:?}", cpvs(&p_src));
    }

    // Unslotted `>=dev-build/automake-1.13:*` matches visible repo `1.19` -> Portage
    // `matched_packages` is non-empty, so binhost-only `1.20` MUST NOT be pulled!
    let data_star = automake_ahead_ci_eco(false, &["dev-build/libtool"]).build();
    let mut r_star = udng_request(false, None);
    r_star.graph.with_bdeps = Some(true);
    r_star.graph.dynamic_deps = false;
    let p_star = Engine::resolve_loaded(&data_star, &r_star);
    assert!(p_star.is_resolved(), "{:?}", p_star.conflict);
    assert!(
        p_star.actions.is_empty(),
        "visible repo match on >=automake-1.13:* must block binhost-only 1.20: {:?}",
        cpvs(&p_star)
    );
}

fn multislot_anyof_eco(world: &[&str], with_guard: bool) -> EcoBuilder {
    let mut eco = EcoBuilder::new();
    eco.vdb("app-misc/am-1.0").slot("1");
    eco.repo("app-misc/am-1.0").slot("1");
    eco.repo("app-misc/am-2.0").slot("2");
    eco.repo("app-misc/extra-1.0");
    eco.vdb("app-misc/slotdown-2.0").slot("2");
    eco.repo("app-misc/slotdown-2.0").slot("2");
    eco.repo("app-misc/slotdown-1.0").slot("1");

    eco.vdb("app-misc/pkg-fwd-1.0")
        .rdepend("|| ( >=app-misc/am-2.0:2 >=app-misc/am-1.0:1 )");
    eco.repo("app-misc/pkg-fwd-1.0")
        .rdepend("|| ( >=app-misc/am-2.0:2 >=app-misc/am-1.0:1 )");
    eco.vdb("app-misc/pkg-rev-1.0")
        .rdepend("|| ( >=app-misc/am-1.0:1 >=app-misc/am-2.0:2 )");
    eco.repo("app-misc/pkg-rev-1.0")
        .rdepend("|| ( >=app-misc/am-1.0:1 >=app-misc/am-2.0:2 )");
    eco.vdb("app-misc/pkg-comp-1.0")
        .rdepend("|| ( ( app-misc/extra >=app-misc/am-2.0:2 ) >=app-misc/am-1.0:1 )");
    eco.repo("app-misc/pkg-comp-1.0")
        .rdepend("|| ( ( app-misc/extra >=app-misc/am-2.0:2 ) >=app-misc/am-1.0:1 )");
    eco.vdb("app-misc/pkg-sd-1.0")
        .rdepend("|| ( app-misc/slotdown:1 app-misc/slotdown:2 )");
    eco.repo("app-misc/pkg-sd-1.0")
        .rdepend("|| ( app-misc/slotdown:1 app-misc/slotdown:2 )");
    eco.vdb("app-misc/up-1.0");
    eco.repo("app-misc/up-1.0");
    eco.repo("app-misc/up-2.0")
        .rdepend("|| ( >=app-misc/am-2.0:2 >=app-misc/am-1.0:1 )");
    if with_guard {
        eco.vdb("app-misc/guard-1.0").rdepend("!app-misc/am:2");
        eco.repo("app-misc/guard-1.0").rdepend("!app-misc/am:2");
    }
    eco.world(world);
    eco
}

#[test]
fn any_of_same_cpn_multislot_upgrade_and_guards() {
    // (1) Both forward and reversed `|| ( )` (with or without `am:1` in `@world`) upgrade to `am-2.0:2` under `-uDN`.
    for world in [
        &["app-misc/pkg-fwd"][..],
        &["app-misc/pkg-fwd", "app-misc/am:1"][..],
        &["app-misc/pkg-rev"][..],
        &["app-misc/pkg-rev", "app-misc/am:1"][..],
    ] {
        let mut r = req(&["@world"]);
        r.upgrade.update = true;
        r.upgrade.deep = true;
        r.upgrade.newuse = true;
        let p = Engine::resolve_loaded(&multislot_anyof_eco(world, false).build(), &r);
        assert!(p.is_resolved(), "{world:?}: {:?}", p.conflict);
        assert_eq!(cpvs(&p), ["app-misc/am-2.0"], "{world:?}");
        assert_eq!(p.actions[0].change, ChangeKind::NewSlot);
    }

    // (2) Non-update `-1` and non-deep `-u1` keep installed `am-1.0:1`.
    let data = multislot_anyof_eco(&[], false).build();
    for update in [false, true] {
        let mut r = req(&["app-misc/up"]);
        r.selection.oneshot = true;
        r.upgrade.update = update;
        let p = Engine::resolve_loaded(&data, &r);
        assert!(p.is_resolved(), "{:?}", p.conflict);
        assert_eq!(cpvs(&p), ["app-misc/up-2.0"], "non-deep update={update}");
    }

    // (3) No downgrade (`slotdown:2` installed), compound uninstalled branch (`extra`),
    //     and `--exclude` on `app-misc/am` / `app-misc/am:2` keep installed slot;
    //     `--exclude app-misc/am:1` excludes only slot 1 so `am-2.0:2` still upgrades
    //     (Portage `dep_check.py:588` / `depgraph.py:7333` checks candidate `am-2.0:2`).
    for (world, excl) in [
        (&["app-misc/pkg-sd"][..], None),
        (&["app-misc/pkg-comp"][..], None),
        (&["app-misc/pkg-fwd"][..], Some("app-misc/am")),
        (&["app-misc/pkg-fwd"][..], Some("app-misc/am:2")),
    ] {
        let mut r = req(&["@world"]);
        r.upgrade.update = true;
        r.upgrade.deep = true;
        if let Some(ex) = excl {
            r.selection.exclude.push(ex.into());
        }
        let p = Engine::resolve_loaded(&multislot_anyof_eco(world, false).build(), &r);
        assert!(p.is_resolved(), "{world:?} excl={excl:?}: {:?}", p.conflict);
        assert!(
            p.actions.is_empty(),
            "{world:?} excl={excl:?}: {:?}",
            cpvs(&p)
        );
    }
    let mut r_ex1 = req(&["@world"]);
    r_ex1.upgrade.update = true;
    r_ex1.upgrade.deep = true;
    r_ex1.selection.exclude.push("app-misc/am:1".into());
    let p_ex1 = Engine::resolve_loaded(
        &multislot_anyof_eco(&["app-misc/pkg-fwd"], false).build(),
        &r_ex1,
    );
    assert!(p_ex1.is_resolved(), "{:?}", p_ex1.conflict);
    assert_eq!(cpvs(&p_ex1), ["app-misc/am-2.0"]);

    // (4) Blocked higher slot (`!app-misc/am:2`) keeps `up-2.0` upgrade and falls back to `am-1.0:1`.
    let mut r_blk = req(&["@world"]);
    r_blk.upgrade.update = true;
    r_blk.upgrade.deep = true;
    let p_blk = Engine::resolve_loaded(
        &multislot_anyof_eco(&["app-misc/up", "app-misc/guard"], true).build(),
        &r_blk,
    );
    assert!(p_blk.is_resolved(), "{:?}", p_blk.conflict);
    assert_eq!(cpvs(&p_blk), ["app-misc/up-2.0"]);

    // (5) Already-in-graph (`tier == 2`/`3`) beats orphan VDB & uninstalled slots of
    //     orphan-VDB CPNs regardless of branch order (Portage `dep_check.py:378-380, 678-690, 797`).
    let mut eco_ig = EcoBuilder::new();
    eco_ig.repo("app-misc/ingraph-1.0");
    eco_ig.vdb("app-misc/bar-1.0").slot("1");
    eco_ig.repo("app-misc/bar-1.0").slot("1");
    eco_ig.repo("app-misc/bar-1.5").slot("1");
    eco_ig.repo("app-misc/bar-2.0").slot("2");
    eco_ig
        .repo("app-misc/pfwd-1.0")
        .rdepend("|| ( app-misc/ingraph app-misc/bar:2 )");
    eco_ig
        .repo("app-misc/prev-1.0")
        .rdepend("|| ( app-misc/bar:2 app-misc/ingraph )");
    eco_ig
        .repo("app-misc/pupg-1.0")
        .rdepend("|| ( >=app-misc/bar-1.5:1 app-misc/ingraph )");
    let data_ig = eco_ig.build();
    for parent in ["app-misc/pfwd", "app-misc/prev", "app-misc/pupg"] {
        let mut r = req(&["app-misc/ingraph", parent]);
        r.upgrade.update = true;
        r.upgrade.deep = true;
        r.selection.oneshot = true;
        let p = Engine::resolve_loaded(&data_ig, &r);
        assert!(p.is_resolved(), "{parent}: {:?}", p.conflict);
        let mut got = cpvs(&p);
        got.sort();
        assert_eq!(
            got,
            ["app-misc/ingraph-1.0", &format!("{parent}-1.0")],
            "in-graph target must beat orphan-VDB slot/upgrade for {parent}"
        );
    }

    // (6) `virtual/*` multi-slot `|| ( )` upgrades under `-uDN` in both orders.
    for dep in [
        "|| ( >=virtual/am-2.0:2 >=virtual/am-1.0:1 )",
        "|| ( >=virtual/am-1.0:1 >=virtual/am-2.0:2 )",
    ] {
        let mut eco_v = EcoBuilder::new();
        eco_v.vdb("virtual/am-1.0").slot("1");
        eco_v.repo("virtual/am-1.0").slot("1");
        eco_v.repo("virtual/am-2.0").slot("2");
        eco_v.vdb("app-misc/vpar-1.0").rdepend(dep);
        eco_v.repo("app-misc/vpar-1.0").rdepend(dep);
        eco_v.world(&["app-misc/vpar"]);
        let mut r = req(&["@world"]);
        r.upgrade.update = true;
        r.upgrade.deep = true;
        r.upgrade.newuse = true;
        let p = Engine::resolve_loaded(&eco_v.build(), &r);
        assert!(p.is_resolved(), "{dep}: {:?}", p.conflict);
        assert_eq!(cpvs(&p), ["virtual/am-2.0"], "{dep}");
    }
}

#[test]
fn equiv_ebuild_visible_blocks_cdcl_fallback_to_unrequested_binpkg() {
    let mut eco = EcoBuilder::new();
    // Same-slot: foo-1.0 (amd64), foo-2.0 (~amd64 repo, amd64 binpkg), blk (!<=foo-1.0)
    eco.repo("app-misc/foo-1.0");
    eco.repo("app-misc/foo-2.0").keywords("~amd64");
    eco.binpkg("app-misc/foo-2.0", 1);
    eco.repo("app-misc/blk-1.0").rdepend("!<=app-misc/foo-1.0");
    eco.repo("app-misc/need2-1.0").rdepend(">=app-misc/foo-2.0");
    eco.repo("app-misc/alt-1.0");
    eco.repo("app-misc/anyof-par-1.0")
        .rdepend("|| ( app-misc/foo app-misc/alt )");

    // Multi-slot: ms-1.0:1 (amd64), ms-2.0:2 (~amd64 repo, amd64 binpkg), msblk (!ms:1)
    eco.repo("app-misc/ms-1.0").slot("1");
    eco.repo("app-misc/ms-2.0").slot("2").keywords("~amd64");
    eco.binpkg("app-misc/ms-2.0", 1).slot("2");
    eco.repo("app-misc/msblk-1.0").rdepend("!app-misc/ms:1");
    let data = eco.build();

    // (1) Same-slot blocked fallback must NOT silently pick unverified foo-2.0 binpkg.
    let mut r_same = req(&["app-misc/foo", "app-misc/blk"]);
    r_same.selection.oneshot = true;
    r_same.binpkg.usepkg = true;
    let p_same = Engine::resolve_loaded(&data, &r_same);
    assert!(
        !p_same.is_resolved(),
        "same-slot blocker must not silently fall back to unverified binpkg: {:?}",
        cpvs(&p_same)
    );

    // (2) Multi-slot blocked fallback must NOT silently pick unverified ms-2.0:2 binpkg.
    let mut r_ms = req(&["app-misc/ms", "app-misc/msblk"]);
    r_ms.selection.oneshot = true;
    r_ms.binpkg.usepkg = true;
    let p_ms = Engine::resolve_loaded(&data, &r_ms);
    assert!(
        !p_ms.is_resolved(),
        "multi-slot blocker must not silently fall back to unverified binpkg: {:?}",
        cpvs(&p_ms)
    );

    // (3) When another active atom has zero visible repo ebuilds (`need2` -> `>=foo-2.0`),
    //     foo-2.0 binpkg IS justified and satisfies the shared slot alongside `foo` & `blk`.
    let mut r_just = req(&["app-misc/foo", "app-misc/need2", "app-misc/blk"]);
    r_just.selection.oneshot = true;
    r_just.binpkg.usepkg = true;
    let p_just = Engine::resolve_loaded(&data, &r_just);
    assert!(p_just.is_resolved(), "{:?}", p_just.conflict);
    let mut got = cpvs(&p_just);
    got.sort();
    assert_eq!(
        got,
        ["app-misc/blk-1.0", "app-misc/foo-2.0", "app-misc/need2-1.0"]
    );
    assert_eq!(
        p_just
            .actions
            .iter()
            .find(|a| a.cpv == "app-misc/foo-2.0")
            .unwrap()
            .kind,
        ActionKind::Binpkg
    );

    // (4) In `|| ( app-misc/foo app-misc/alt )` with `blk` blocking `foo-1.0`, banning
    //     unjustified `foo-2.0` lets CDCL backtrack cleanly to `alt-1.0`.
    let mut r_alt = req(&["app-misc/anyof-par", "app-misc/blk"]);
    r_alt.selection.oneshot = true;
    r_alt.binpkg.usepkg = true;
    let p_alt = Engine::resolve_loaded(&data, &r_alt);
    assert!(p_alt.is_resolved(), "{:?}", p_alt.conflict);
    let mut alt_got = cpvs(&p_alt);
    alt_got.sort();
    assert_eq!(
        alt_got,
        [
            "app-misc/alt-1.0",
            "app-misc/anyof-par-1.0",
            "app-misc/blk-1.0"
        ]
    );
}

#[test]
fn binpkg_optional_bdeps_under_with_bdeps_y_and_cycle_relaxation() {
    let mut eco = EcoBuilder::new();
    eco.vdb("app-misc/blk-victim-1.0");
    eco.repo("app-misc/blk-victim-1.0");
    eco.vdb("app-misc/consumer-1.0");
    eco.repo("app-misc/consumer-1.0");
    eco.repo("app-misc/consumer-2.0")
        .depend("app-misc/dep-tool")
        .bdepend("app-misc/bdep-tool");
    eco.repo("app-misc/dep-tool-1.0");
    eco.repo("app-misc/bdep-tool-1.0");
    eco.binpkg("app-misc/consumer-2.0", 1)
        .depend("app-misc/dep-tool")
        .bdepend("app-misc/bdep-tool app-misc/ghost-missing !app-misc/blk-victim");
    eco.binpkg("app-misc/dep-tool-1.0", 1);
    eco.binpkg("app-misc/bdep-tool-1.0", 1);

    // Optional BDEPEND cycle on a binary package must relax cleanly in Stage B.
    eco.repo("app-misc/cyc-bin-1.0")
        .bdepend("app-misc/cyc-bdep");
    eco.repo("app-misc/cyc-bdep-1.0")
        .rdepend("app-misc/cyc-bin");
    eco.binpkg("app-misc/cyc-bin-1.0", 1)
        .bdepend("app-misc/cyc-bdep");
    eco.binpkg("app-misc/cyc-bdep-1.0", 1)
        .rdepend("app-misc/cyc-bin");

    eco.world(&["app-misc/consumer", "app-misc/blk-victim"]);
    let data = eco.build();

    // (1) Default `-uDNk` and `--with-bdeps=n`: binpkg DEPEND/BDEPEND omitted.
    for bdeps in [None, Some(false)] {
        let mut r = req(&["@world"]);
        r.upgrade.update = true;
        r.upgrade.deep = true;
        r.upgrade.newuse = true;
        r.binpkg.usepkg = true;
        r.binpkg.binpkg_changed_deps = Some(false);
        r.graph.with_bdeps = bdeps;
        let p = Engine::resolve_loaded(&data, &r);
        assert!(p.is_resolved(), "{:?}", p.conflict);
        assert_eq!(cpvs(&p), ["app-misc/consumer-2.0"], "bdeps={bdeps:?}");
        assert_eq!(p.actions[0].kind, ActionKind::Binpkg);
    }

    // (2) Explicit `--with-bdeps=y` under `-uDNk`, `-1k`, and `-1K`: pulls satisfiable
    //     DEPEND/BDEPEND while skipping unresolvable `ghost-missing` and ignoring `!blk-victim`.
    for (targets, deep, usepkgonly) in [
        (&["@world"][..], true, false),
        (&["app-misc/consumer"][..], false, false),
        (&["app-misc/consumer"][..], false, true),
    ] {
        let mut r = req(targets);
        r.upgrade.update = deep;
        r.upgrade.deep = deep;
        r.selection.oneshot = !deep;
        r.binpkg.usepkg = true;
        r.binpkg.usepkgonly = usepkgonly;
        r.binpkg.binpkg_changed_deps = Some(false);
        r.graph.with_bdeps = Some(true);
        let p = Engine::resolve_loaded(&data, &r);
        assert!(p.is_resolved(), "{:?}", p.conflict);
        let mut got = cpvs(&p);
        got.sort();
        assert_eq!(
            got,
            [
                "app-misc/bdep-tool-1.0",
                "app-misc/consumer-2.0",
                "app-misc/dep-tool-1.0",
            ],
            "targets={targets:?} deep={deep} usepkgonly={usepkgonly}"
        );
        assert!(p.actions.iter().all(|a| a.kind == ActionKind::Binpkg));
    }

    // (3) Binpkg optional BDEPEND cycle relaxes cleanly in Stage B.
    let mut r_cyc = req(&["app-misc/cyc-bin"]);
    r_cyc.selection.oneshot = true;
    r_cyc.binpkg.usepkg = true;
    r_cyc.graph.with_bdeps = Some(true);
    let p_cyc = Engine::resolve_loaded(&data, &r_cyc);
    assert!(
        p_cyc.is_resolved(),
        "optional binpkg BDEPEND cycle must relax cleanly: {:?}",
        p_cyc.conflict
    );
    let mut cyc_got = cpvs(&p_cyc);
    cyc_got.sort();
    assert_eq!(cyc_got, ["app-misc/cyc-bdep-1.0", "app-misc/cyc-bin-1.0"]);

    // (4) Cross-root (`ROOT != /`): binpkg `BDEPEND` is never merged into target `ROOT`
    //     under `--with-bdeps=y`, while target `DEPEND` still is.
    let mut eco_cr = EcoBuilder::new();
    eco_cr.config.root = std::path::PathBuf::from("/mnt/target-root");
    eco_cr.repo("app-misc/dep-tool-1.0");
    eco_cr.repo("app-misc/bdep-tool-1.0");
    eco_cr
        .repo("app-misc/consumer-2.0")
        .depend("app-misc/dep-tool")
        .bdepend("app-misc/bdep-tool");
    eco_cr.binpkg("app-misc/dep-tool-1.0", 1);
    eco_cr.binpkg("app-misc/bdep-tool-1.0", 1);
    eco_cr
        .binpkg("app-misc/consumer-2.0", 1)
        .depend("app-misc/dep-tool")
        .bdepend("app-misc/bdep-tool");
    let mut r_cr = req(&["app-misc/consumer"]);
    r_cr.selection.oneshot = true;
    r_cr.binpkg.usepkg = true;
    r_cr.graph.with_bdeps = Some(true);
    let p_cr = Engine::resolve_loaded(&eco_cr.build(), &r_cr);
    assert!(p_cr.is_resolved(), "{:?}", p_cr.conflict);
    let mut cr_got = cpvs(&p_cr);
    cr_got.sort();
    assert_eq!(cr_got, ["app-misc/consumer-2.0", "app-misc/dep-tool-1.0"]);
}
