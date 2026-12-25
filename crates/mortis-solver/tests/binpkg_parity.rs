//! Regression tests for `--rebuilt-binaries[=y|n]` and
//! `--binpkg-changed-deps[=y|n]` Portage 3.0.83 parity.

mod common;

use common::{EcoBuilder, cpvs, req};
use mortis_plan::{ActionKind, ResolveStatus};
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
