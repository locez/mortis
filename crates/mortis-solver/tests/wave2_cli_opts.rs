//! Regression tests for Wave 2 solver CLI/opts plumbing (`cli-opts-solver`):
//! - H5: `--getbinpkg=n` (`no_getbinpkg`) disabling `FEATURES="getbinpkg"` and restoring `--with-bdeps=auto`
//! - H3: `--rebuild-if-new-slot=y|n` wiring and `plan.rebuild_causes` for new-slot `[rR]`
//! - M17: `--usepkgonly` `Packages` header `_propagate_config`
//! - M7: `--ignore-built-slot-operator-deps=y` (VDB + binpkg) and finite `--deep=<N>` (plus auto `--rebuilt-binaries` gate)
//! - H13: cross-root EAPI 0–6 `DEPEND` -> `BROOT` consistency in `diagnostics/skipped.rs`, `dag/nomerge.rs`, and `graph_bfs.rs`

mod common;

use common::{EcoBuilder, TempFsRoot, cpvs, req, write_vdb_pkg};
use mortis_plan::{ActionKind, ChangeKind, ResolveRequest, ResolveStatus};
use mortis_solver::Engine;

fn req_ud(targets: &[&str]) -> ResolveRequest {
    let mut r = req(targets);
    r.upgrade.update = true;
    r.upgrade.deep = true;
    r
}

#[test]
fn h5_no_getbinpkg_blocks_features_getbinpkg_and_restores_with_bdeps_auto() {
    let mut eco = EcoBuilder::new();
    eco.config.features.insert("getbinpkg".into());
    eco.vdb("app-misc/installed-1.0").bdepend("dev-build/tool");
    eco.repo("dev-build/tool-1.0");
    eco.repo("app-misc/installed-1.0").bdepend("dev-build/tool");
    eco.repo("app-misc/target-1.0");
    eco.binpkg("app-misc/target-1.0", 1).remote(
        "binhost",
        "https://example.invalid/bin",
        Some(false),
    );
    eco.world(&["app-misc/installed", "app-misc/target"]);
    let data = eco.build();

    // (1) Default with FEATURES="getbinpkg" (and bare --usepkg=n without --getbinpkg=n):
    // uses remote binpkg and disables --with-bdeps=auto (so dev-build/tool is NOT pulled).
    let plan_on = Engine::resolve_loaded(&data, &req_ud(&["@world"]));
    assert!(plan_on.is_resolved(), "{:?}", plan_on.conflict);
    assert_eq!(cpvs(&plan_on), ["app-misc/target-1.0"]);
    assert_eq!(plan_on.actions[0].kind, ActionKind::Binpkg);

    // (2) Explicit --getbinpkg=n (`no_getbinpkg = true`): blocks FEATURES="getbinpkg",
    // builds target from source, AND restores --with-bdeps=auto (pulling dev-build/tool).
    let mut r_off = req_ud(&["@world"]);
    r_off.binpkg.no_getbinpkg = true;
    let plan_off = Engine::resolve_loaded(&data, &r_off);
    assert!(plan_off.is_resolved(), "{:?}", plan_off.conflict);
    assert_eq!(
        cpvs(&plan_off),
        ["app-misc/target-1.0", "dev-build/tool-1.0"]
    );
    assert!(
        plan_off
            .actions
            .iter()
            .all(|a| a.kind == ActionKind::Ebuild)
    );

    // (3) `--with-bdeps-auto=n` disables automatic bdeps when `--with-bdeps` is unset,
    // while explicit `--with-bdeps=y` overrides it (`create_depgraph_params.py:98-103`).
    let mut r_bdeps_auto_off = r_off.clone();
    r_bdeps_auto_off.graph.with_bdeps_auto = Some(false);
    let plan_no_auto = Engine::resolve_loaded(&data, &r_bdeps_auto_off);
    assert!(plan_no_auto.is_resolved(), "{:?}", plan_no_auto.conflict);
    assert_eq!(cpvs(&plan_no_auto), ["app-misc/target-1.0"]);

    let mut r_bdeps_y = r_bdeps_auto_off;
    r_bdeps_y.graph.with_bdeps = Some(true);
    let plan_explicit = Engine::resolve_loaded(&data, &r_bdeps_y);
    assert!(plan_explicit.is_resolved(), "{:?}", plan_explicit.conflict);
    assert_eq!(
        cpvs(&plan_explicit),
        ["app-misc/target-1.0", "dev-build/tool-1.0"]
    );
}

#[test]
fn h3_rebuild_if_new_slot_request_toggle_and_rebuild_causes() {
    let mut eco = EcoBuilder::new();
    eco.vdb("dev-libs/foo-1.0").slot("1/1");
    eco.vdb("app-misc/bar-1.0").rdepend("dev-libs/foo:1/1=");
    eco.repo("dev-libs/foo-1.0").slot("1/1");
    eco.repo("dev-libs/foo-2.0").slot("2/2");
    eco.repo("app-misc/bar-1.0").rdepend("dev-libs/foo:=");
    eco.world(&["app-misc/bar"]);
    let data = eco.build();

    // Default (`None` -> true): rebuilds bar onto foo:2/2 AND records RebuildCause.
    let plan_on = Engine::resolve_loaded(&data, &req_ud(&["@world"]));
    assert!(plan_on.is_resolved(), "{:?}", plan_on.conflict);
    assert_eq!(cpvs(&plan_on), ["dev-libs/foo-2.0", "app-misc/bar-1.0"]);
    assert_eq!(plan_on.actions[1].change, ChangeKind::SlotRebuild);
    assert_eq!(
        plan_on.rebuild_causes.len(),
        1,
        "{:?}",
        plan_on.rebuild_causes
    );
    assert_eq!(plan_on.rebuild_causes[0].trigger_cpv, "dev-libs/foo-2.0");
    assert_eq!(plan_on.rebuild_causes[0].trigger_slot, "2/2");
    assert_eq!(plan_on.rebuild_causes[0].rebuilt, vec!["app-misc/bar-1.0"]);

    // Explicit `--rebuild-if-new-slot=n` (`Some(false)`): suppresses the rebuild.
    let mut r_off = req_ud(&["@world"]);
    r_off.upgrade.rebuild_if_new_slot = Some(false);
    let plan_off = Engine::resolve_loaded(&data, &r_off);
    assert!(plan_off.is_resolved(), "{:?}", plan_off.conflict);
    assert!(plan_off.actions.is_empty(), "{:?}", plan_off.actions);
    assert!(plan_off.rebuild_causes.is_empty());
}

#[test]
fn m17_usepkgonly_propagates_packages_header_iuse_and_arch() {
    let mut eco = EcoBuilder::new();
    // Minimal root with no profile and no ARCH / IUSE_IMPLICIT / USE_EXPAND_VALUES_ELIBC.
    eco.config.profiles.clear();
    eco.config.vars.clear();
    eco.config
        .vars
        .insert("ACCEPT_KEYWORDS".into(), "amd64".into());
    eco.config.vars.insert("ACCEPT_LICENSE".into(), "*".into());

    // Binpkg references disabled implicit flag `elibc_musl` in RDEPEND (not in explicit
    // IUSE and not in built USE, so only propagated `USE_EXPAND_VALUES_ELIBC` makes it
    // valid under M16 upfront metadata validation).
    eco.binpkg("dev-libs/helper-1.0", 1).keywords("amd64");
    eco.binpkg("app-misc/app-1.0", 1)
        .keywords("amd64")
        .rdepend("!elibc_musl? ( dev-libs/helper )");

    let mut data = eco.build();
    let mut r_only = req(&["app-misc/app"]);
    r_only.binpkg.usepkg = true;
    r_only.binpkg.usepkgonly = true;

    // (1) Without propagated_header: `elibc_musl` is undeclared -> rejected as UNSAT.
    assert_eq!(
        Engine::resolve_loaded(&data, &r_only).status,
        ResolveStatus::Unsat
    );

    // Populate Packages header propagation fields (Portage bintree.py:2325-2359).
    data.binpkgs
        .propagated_header
        .insert("ARCH".into(), "amd64".into());
    data.binpkgs
        .propagated_header
        .insert("IUSE_IMPLICIT".into(), "abi_x86_64".into());
    data.binpkgs
        .propagated_header
        .insert("USE_EXPAND_IMPLICIT".into(), "ELIBC".into());
    data.binpkgs
        .propagated_header
        .insert("USE_EXPAND".into(), "ELIBC".into());
    data.binpkgs
        .propagated_header
        .insert("USE_EXPAND_VALUES_ELIBC".into(), "glibc musl".into());

    // (2) With `--usepkgonly` and propagated_header: resolves cleanly!
    let plan = Engine::resolve_loaded(&data, &r_only);
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    assert_eq!(cpvs(&plan), ["dev-libs/helper-1.0", "app-misc/app-1.0"]);

    // (3) Without `--usepkgonly` (`-k` only): header is NOT propagated -> still UNSAT.
    let mut r_usepkg = req(&["app-misc/app"]);
    r_usepkg.binpkg.usepkg = true;
    assert_eq!(
        Engine::resolve_loaded(&data, &r_usepkg).status,
        ResolveStatus::Unsat
    );
}

#[test]
fn ignore_built_slot_operator_deps_skips_vdb_and_binpkg_slot_operator_rebuilds() {
    // (1) Same-slot sub-slot change (0/1 -> 0/2): default rebuilds bar; flag skips rebuild.
    let mut eco = EcoBuilder::new();
    eco.vdb("dev-libs/foo-1.0").slot("0/1");
    eco.vdb("app-misc/bar-1.0").rdepend("dev-libs/foo:0/1=");
    eco.repo("dev-libs/foo-1.0").slot("0/1");
    eco.repo("dev-libs/foo-2.0").slot("0/2");
    eco.repo("app-misc/bar-1.0").rdepend("dev-libs/foo:=");
    eco.world(&["app-misc/bar"]);
    let data = eco.build();

    let p_def = Engine::resolve_loaded(&data, &req_ud(&["@world"]));
    assert!(p_def.is_resolved(), "{:?}", p_def.conflict);
    assert_eq!(cpvs(&p_def), ["dev-libs/foo-2.0", "app-misc/bar-1.0"]);

    let mut r_ign = req_ud(&["@world"]);
    r_ign.upgrade.ignore_built_slot_operator_deps = true;
    let p_ign = Engine::resolve_loaded(&data, &r_ign);
    assert!(p_ign.is_resolved(), "{:?}", p_ign.conflict);
    assert_eq!(cpvs(&p_ign), ["dev-libs/foo-2.0"]);

    // (2) Cross-slot (1/1 -> 2/2): Portage strips :1/1= to unslotted dev-libs/foo,
    // pulling foo-2.0 without rebuilding bar.
    let mut eco_ns = EcoBuilder::new();
    eco_ns.vdb("dev-libs/foo-1.0").slot("1/1");
    eco_ns.vdb("app-misc/bar-1.0").rdepend("dev-libs/foo:1/1=");
    eco_ns.repo("dev-libs/foo-1.0").slot("1/1");
    eco_ns.repo("dev-libs/foo-2.0").slot("2/2");
    eco_ns.repo("app-misc/bar-1.0").rdepend("dev-libs/foo:=");
    eco_ns.world(&["app-misc/bar"]);
    let p_ns_ign = Engine::resolve_loaded(&eco_ns.build(), &r_ign);
    assert!(p_ns_ign.is_resolved(), "{:?}", p_ns_ign.conflict);
    assert_eq!(cpvs(&p_ns_ign), ["dev-libs/foo-2.0"]);

    // (3) Binpkg built against dev-libs/foo:0/1= alongside foo:0/2 under -K:
    // fails UNSAT by default, succeeds with --ignore-built-slot-operator-deps=y.
    let mut eco_bin = EcoBuilder::new();
    eco_bin.vdb("dev-libs/foo-2.0").slot("0/2");
    eco_bin.binpkg("dev-libs/foo-2.0", 1).slot("0/2");
    eco_bin
        .binpkg("app-misc/consumer-1.0", 1)
        .rdepend("dev-libs/foo:0/1=");
    let data_bin = eco_bin.build();

    let mut r_bin = req(&["app-misc/consumer"]);
    r_bin.binpkg.usepkg = true;
    r_bin.binpkg.usepkgonly = true;
    assert_eq!(
        Engine::resolve_loaded(&data_bin, &r_bin).status,
        ResolveStatus::Unsat
    );

    r_bin.upgrade.ignore_built_slot_operator_deps = true;
    let p_bin_ok = Engine::resolve_loaded(&data_bin, &r_bin);
    assert!(p_bin_ok.is_resolved(), "{:?}", p_bin_ok.conflict);
    assert_eq!(cpvs(&p_bin_ok), ["app-misc/consumer-1.0"]);
}

#[test]
fn finite_deep_limit_matches_portage_depth_boundaries_and_rebuilt_binaries_gate() {
    // Chain: top (d=0) -> mid (d=1) -> leaf (d=2) -> sub (d=3)
    let mk_chain = |with_mid2: bool, mid2_dep: &str| {
        let mut eco = EcoBuilder::new();
        eco.vdb("app-misc/top-1.0").rdepend("app-misc/mid");
        eco.vdb("app-misc/mid-1.0").rdepend("app-misc/leaf");
        eco.vdb("app-misc/leaf-1.0").rdepend("app-misc/sub");
        eco.vdb("app-misc/sub-1.0");
        eco.repo("app-misc/top-1.0").rdepend("app-misc/mid");
        eco.repo("app-misc/mid-1.0").rdepend("app-misc/leaf");
        if with_mid2 {
            eco.repo("app-misc/mid-2.0").rdepend(mid2_dep);
        }
        eco.repo("app-misc/leaf-1.0").rdepend("app-misc/sub");
        eco.repo("app-misc/leaf-2.0").rdepend("app-misc/sub");
        eco.repo("app-misc/sub-1.0");
        eco.repo("app-misc/sub-2.0");
        eco.build()
    };

    // Case 1: mid upgrades (1.0 -> 2.0) with unversioned dep on leaf.
    let d1 = mk_chain(true, "app-misc/leaf");
    for (limit, expected) in [
        (Some(0), vec![]),
        (Some(1), vec!["app-misc/mid-2.0"]),
        (Some(2), vec!["app-misc/leaf-2.0", "app-misc/mid-2.0"]),
        (
            None,
            vec!["app-misc/sub-2.0", "app-misc/leaf-2.0", "app-misc/mid-2.0"],
        ),
    ] {
        let mut r = req_ud(&["app-misc/top"]);
        r.upgrade.deep_limit = limit;
        let plan = Engine::resolve_loaded(&d1, &r);
        assert!(plan.is_resolved(), "limit={limit:?}: {:?}", plan.conflict);
        assert_eq!(cpvs(&plan), expected, "limit={limit:?}");
        assert!(
            plan.skipped_updates.is_empty(),
            "out-of-depth packages must not appear as skipped updates: {:?}",
            plan.skipped_updates
        );
    }

    // Case 2: mid unchanged -> --deep=1 stops at mid (d=1), --deep=2 reaches leaf (d=2).
    let d2 = mk_chain(false, "");
    let mut r1 = req_ud(&["app-misc/top"]);
    r1.upgrade.deep_limit = Some(1);
    assert!(Engine::resolve_loaded(&d2, &r1).actions.is_empty());
    let mut r2 = req_ud(&["app-misc/top"]);
    r2.upgrade.deep_limit = Some(2);
    assert_eq!(
        cpvs(&Engine::resolve_loaded(&d2, &r2)),
        ["app-misc/leaf-2.0"]
    );

    // Case 3: mid-2.0 hard-requires >=leaf-2.0 under --deep=1 -> leaf-2.0 IS upgraded.
    let d3 = mk_chain(true, ">=app-misc/leaf-2.0");
    assert_eq!(
        cpvs(&Engine::resolve_loaded(&d3, &r1)),
        ["app-misc/leaf-2.0", "app-misc/mid-2.0"]
    );

    // Case 4: auto `--rebuilt-binaries` requires unlimited `--deep` (`deep_limit == None`).
    let mut eco_rb = EcoBuilder::new();
    eco_rb.vdb("app-misc/pkg-1.0").build_time(100);
    eco_rb.binpkg("app-misc/pkg-1.0", 2).build_time(200);
    eco_rb.world(&["app-misc/pkg"]);
    let d_rb = eco_rb.build();

    let mut r_unlim = req_ud(&["@world"]);
    r_unlim.binpkg.usepkg = true;
    r_unlim.binpkg.usepkgonly = true;
    assert_eq!(
        cpvs(&Engine::resolve_loaded(&d_rb, &r_unlim)),
        ["app-misc/pkg-1.0"]
    );
    let mut r_lim = r_unlim.clone();
    r_lim.upgrade.deep_limit = Some(1);
    assert!(
        Engine::resolve_loaded(&d_rb, &r_lim).actions.is_empty(),
        "finite --deep=1 must not auto-enable --rebuilt-binaries"
    );
}

#[test]
fn h13_cross_root_eapi6_depend_consistency_in_skipped_and_nomerge() {
    let tmp = TempFsRoot::new("h13-wave2-consistency");
    let target_root = tmp.path().join("target_root");
    let broot = tmp.path().join("broot");
    write_vdb_pkg(&broot, "dev-build", "present-host-1.0", "0", "");

    // (1) diagnostics/skipped.rs: EAPI 6 upgrade whose DEPEND is absent from BROOT
    // must diagnose "unsatisfied host BROOT DEPEND".
    let mut eco = EcoBuilder::new();
    eco.config.root = target_root.clone();
    eco.config.broot = Some(broot.clone());
    eco.vdb("app-misc/app-1.0").eapi("6");
    eco.repo("app-misc/app-1.0").eapi("6");
    eco.repo("app-misc/app-2.0")
        .eapi("6")
        .depend("dev-build/missing-host");
    eco.repo("dev-build/missing-host-1.0");
    eco.world(&["app-misc/app"]);

    let plan = Engine::resolve_loaded(&eco.build(), &req_ud(&["@world"]));
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    assert!(plan.actions.is_empty(), "{:?}", plan.actions);
    assert_eq!(plan.skipped_updates.len(), 1, "{:?}", plan.skipped_updates);
    assert!(
        plan.skipped_updates[0]
            .reason
            .contains("unsatisfied host BROOT DEPEND"),
        "expected BROOT DEPEND skipped diagnosis, got: {:?}",
        plan.skipped_updates[0]
    );

    // (2) dag/nomerge.rs: under --dynamic-deps=n + --with-bdeps=y, an installed
    // EAPI 6 package's live DEPEND targets BROOT (not target ROOT), so a target-ROOT
    // action matching that DEPEND must not be attributed as a non-vdb_only edge of
    // the EAPI 6 package when another EAPI 8 VDB package depends on it on target ROOT.
    let mut eco_nm = EcoBuilder::new();
    eco_nm.config.root = target_root;
    eco_nm.config.broot = Some(broot);
    eco_nm
        .vdb("app-misc/eapi6-root-1.0")
        .eapi("6")
        .depend("dev-build/present-host");
    eco_nm
        .repo("app-misc/eapi6-root-1.0")
        .eapi("6")
        .depend("dev-build/present-host");
    eco_nm
        .vdb("app-misc/eapi8-root-1.0")
        .eapi("8")
        .depend("dev-build/present-host");
    eco_nm
        .repo("app-misc/eapi8-root-1.0")
        .eapi("8")
        .depend("dev-build/present-host");
    eco_nm.repo("dev-build/present-host-1.0");
    eco_nm.world(&["app-misc/eapi6-root", "app-misc/eapi8-root"]);

    let mut r_nm = req_ud(&["@world"]);
    r_nm.graph.dynamic_deps = false;
    r_nm.graph.with_bdeps = Some(true);
    let plan_nm = Engine::resolve_loaded(&eco_nm.build(), &r_nm);
    assert!(plan_nm.is_resolved(), "{:?}", plan_nm.conflict);
    assert_eq!(cpvs(&plan_nm), ["dev-build/present-host-1.0"]);
    // Only eapi8-root-1.0 (not eapi6-root-1.0) should bridge to target-ROOT present-host-1.0.
    let nomerge_cpvs: Vec<&str> = plan_nm
        .nomerge_nodes
        .iter()
        .map(|n| n.cpv.as_str())
        .collect();
    assert!(
        nomerge_cpvs.contains(&"app-misc/eapi8-root-1.0"),
        "expected eapi8-root in nomerge_nodes: {nomerge_cpvs:?}"
    );
    assert!(
        !nomerge_cpvs.contains(&"app-misc/eapi6-root-1.0"),
        "eapi6-root DEPEND targets BROOT and must not bridge to target ROOT: {nomerge_cpvs:?}"
    );
}

#[test]
fn h7_binpkg_respect_user_patches_end_to_end() {
    let tmp = TempFsRoot::new("h7-user-patches-e2e");
    let patch_dir = tmp.path().join("etc/portage/patches/app-misc/foo");
    std::fs::create_dir_all(&patch_dir).unwrap();
    std::fs::write(patch_dir.join("01-fix.patch"), "diff --git a/a b/a\n").unwrap();

    let mut eco = EcoBuilder::new();
    eco.config.config_root = tmp.path().to_path_buf();
    eco.repo("app-misc/foo-1.0");
    eco.binpkg("app-misc/foo-1.0", 1);
    let data = eco.build();

    // 1. Default (`--binpkg-respect-user-patches=y`): unpatched binpkg is excluded; `-1k` falls back to ebuild.
    let mut r_k = req(&["app-misc/foo"]);
    r_k.binpkg.usepkg = true;
    let plan_k = Engine::resolve_loaded(&data, &r_k);
    assert!(plan_k.is_resolved(), "{:?}", plan_k.conflict);
    assert_eq!(plan_k.actions.len(), 1);
    assert_eq!(plan_k.actions[0].kind, ActionKind::Ebuild);

    // 2. Under `-1K` (`usepkgonly`), unpatched binpkg causes UNSAT citing `--binpkg-respect-user-patches`.
    let mut r_only = r_k.clone();
    r_only.binpkg.usepkgonly = true;
    let plan_unsat = Engine::resolve_loaded(&data, &r_only);
    assert_eq!(plan_unsat.status, ResolveStatus::Unsat);
    let conflict_txt = format!("{:?}", plan_unsat.conflict);
    assert!(
        conflict_txt.contains("binpkg-respect-user-patches"),
        "expected user-patches exclusion reason, got: {conflict_txt}"
    );

    // 3. Explicit `--binpkg-respect-user-patches=n`: unpatched binpkg IS selected.
    let mut r_off = r_k.clone();
    r_off.binpkg.binpkg_respect_user_patches = Some(false);
    let plan_off = Engine::resolve_loaded(&data, &r_off);
    assert!(plan_off.is_resolved(), "{:?}", plan_off.conflict);
    assert_eq!(plan_off.actions.len(), 1);
    assert_eq!(plan_off.actions[0].kind, ActionKind::Binpkg);

    // 4. Matching `USER_PATCHES` digest accepts the binpkg even with default `=y`.
    let mut cache = mortis_store::packages::UserPatchCache::from_config(&data.config);
    let cpv: mortis_pms::Cpv = "app-misc/foo-1.0".parse().unwrap();
    let expected = cache.digest(&cpv, "0").to_owned();
    assert!(!expected.is_empty());
    let mut data_matched = data;
    data_matched.binpkgs.set_user_patches(0, expected);
    let plan_ok = Engine::resolve_loaded(&data_matched, &r_k);
    assert!(plan_ok.is_resolved(), "{:?}", plan_ok.conflict);
    assert_eq!(plan_ok.actions.len(), 1);
    assert_eq!(plan_ok.actions[0].kind, ActionKind::Binpkg);
}
