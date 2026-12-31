//! Wave 3 Stage-B DAG runtime safety (`D2` / `DAG-05`) and bare-PN target
//! disambiguation (`D9`) regression tests.

mod common;

use std::path::PathBuf;

use common::{EcoBuilder, cpvs, req};
use mortis_plan::{
    ActionKind, ConflictReason, DepEdgeKind, DepcleanRequest, ResolvePlan, ResolveStatus,
};
use mortis_solver::{Engine, canonicalize_target, why};
use mortis_store::config::UpdateEntry;

fn assert_all_deps_acyclic(plan: &ResolvePlan) {
    for (idx, act) in plan.actions.iter().enumerate() {
        for dep in &act.deps {
            assert!(
                dep.target_index < idx,
                "action[{idx}] ({}) has non-forward dep {:?} -> {}",
                act.cpv,
                dep,
                plan.actions
                    .get(dep.target_index)
                    .map_or("<oob>", |a| a.cpv.as_str())
            );
        }
    }
}

fn action_index(plan: &ResolvePlan, cpv: &str) -> usize {
    plan.actions
        .iter()
        .position(|a| a.cpv == cpv)
        .unwrap_or_else(|| panic!("expected action {cpv} in {:?}", cpvs(plan)))
}

#[test]
fn d2_dynamic_os_headers_before_libc_and_implicit_ebuild_deps() {
    let mut eco = EcoBuilder::new();
    eco.config
        .vars
        .insert("USE_EXPAND_VALUES_ELIBC".into(), "glibc musl".into());
    eco.make_use("elibc_musl -elibc_glibc");

    // Non-hardcoded custom provider CPNs resolved dynamically via active USE
    // flags on `virtual/os-headers` and `virtual/libc` (installed in VDB).
    eco.vdb("virtual/os-headers-0")
        .rdepend("sys-kernel/custom-headers");
    eco.vdb("virtual/libc-1")
        .iuse("elibc_glibc elibc_musl")
        .use_flags(&["elibc_musl"])
        .rdepend("elibc_musl? ( sys-libs/custom-libc ) elibc_glibc? ( sys-libs/other-libc )");
    eco.vdb("sys-kernel/custom-headers-6.11");
    eco.vdb("sys-libs/custom-libc-1.0");
    eco.vdb("app-misc/aaa-app-1.0");
    eco.vdb("app-misc/bbb-bin-1.0");

    eco.repo("sys-kernel/custom-headers-6.12");
    eco.repo("sys-libs/custom-libc-2.0");
    eco.repo("app-misc/aaa-app-2.0");
    eco.repo("app-misc/bbb-bin-2.0");
    eco.binpkg("app-misc/bbb-bin-2.0", 1);

    eco.world(&[
        "sys-kernel/custom-headers",
        "sys-libs/custom-libc",
        "app-misc/aaa-app",
        "app-misc/bbb-bin",
    ]);

    let mut r = req(&["@world"]);
    r.upgrade.update = true;
    r.upgrade.deep = true;
    r.binpkg.usepkg = true;
    let plan = Engine::resolve_loaded(&eco.build(), &r);
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    assert_all_deps_acyclic(&plan);

    let idx_h = action_index(&plan, "sys-kernel/custom-headers-6.12");
    let idx_l = action_index(&plan, "sys-libs/custom-libc-2.0");
    let idx_eb = action_index(&plan, "app-misc/aaa-app-2.0");
    let idx_bp = action_index(&plan, "app-misc/bbb-bin-2.0");

    // os-headers merges before libc, and both merge before ordinary packages
    // even though `app-misc/aaa-app` sorts alphabetically before `sys-*`.
    assert!(idx_h < idx_l, "order: {:?}", cpvs(&plan));
    assert!(idx_l < idx_eb, "order: {:?}", cpvs(&plan));
    assert!(idx_l < idx_bp, "order: {:?}", cpvs(&plan));

    // libc carries explicit Depend on os-headers (`L -> H`).
    assert!(
        plan.actions[idx_l].deps.iter().any(|d| {
            d.target_index == idx_h && d.kind == DepEdgeKind::Depend && !d.satisfied_by_vdb
        }),
        "expected Depend from libc to os-headers, got {:?}",
        plan.actions[idx_l].deps
    );

    // Post-libc source Ebuild carries implicit Depend (`satisfied_by_vdb: false`) on libc.
    assert_eq!(plan.actions[idx_eb].kind, ActionKind::Ebuild);
    assert!(
        plan.actions[idx_eb].deps.iter().any(|d| {
            d.target_index == idx_l && d.kind == DepEdgeKind::Depend && !d.satisfied_by_vdb
        }),
        "expected implicit Depend from post-libc Ebuild to libc, got {:?}",
        plan.actions[idx_eb].deps
    );

    // Post-libc Binpkg does NOT get a spurious implicit build-time Depend on libc.
    assert_eq!(plan.actions[idx_bp].kind, ActionKind::Binpkg);
    assert!(
        !plan.actions[idx_bp]
            .deps
            .iter()
            .any(|d| d.target_index == idx_l),
        "binpkg should not get implicit build-time libc dep: {:?}",
        plan.actions[idx_bp].deps
    );
}

#[test]
fn d2_profiles_updates_honored_for_virtual_libc_provider() {
    let mut eco = EcoBuilder::new();
    eco.config.updates.entries.push(UpdateEntry::Move {
        old: "sys-libs/old-libc".parse().unwrap(),
        new: "sys-libs/moved-libc".parse().unwrap(),
    });
    eco.vdb("virtual/libc-1").rdepend("sys-libs/old-libc");
    eco.vdb("sys-libs/old-libc-1.0");
    eco.repo("sys-libs/moved-libc-2.0");
    eco.repo("app-misc/aaa-app-1.0");

    let plan = Engine::resolve_loaded(
        &eco.build(),
        &req(&["sys-libs/moved-libc", "app-misc/aaa-app"]),
    );
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    assert_all_deps_acyclic(&plan);

    let idx_l = action_index(&plan, "sys-libs/moved-libc-2.0");
    let idx_app = action_index(&plan, "app-misc/aaa-app-1.0");
    assert!(idx_l < idx_app, "order: {:?}", cpvs(&plan));
    assert!(
        plan.actions[idx_app].deps.iter().any(|d| {
            d.target_index == idx_l && d.kind == DepEdgeKind::Depend && !d.satisfied_by_vdb
        }),
        "expected implicit Depend on moved libc provider: {:?}",
        plan.actions[idx_app].deps
    );
}

#[test]
fn d2_libc_prereqs_before_libc_produce_zero_cycles() {
    let mut eco = EcoBuilder::new();
    eco.repo("virtual/os-headers-0")
        .rdepend("sys-kernel/custom-headers");
    eco.repo("virtual/libc-1").rdepend("sys-libs/custom-libc");
    eco.repo("dev-build/make-4.4");
    eco.repo("sys-devel/gcc-14.2").bdepend("dev-build/make");
    eco.repo("sys-kernel/custom-headers-6.12")
        .bdepend("dev-build/make");
    eco.repo("sys-libs/custom-libc-2.40")
        .bdepend("sys-devel/gcc")
        .depend("sys-kernel/custom-headers");
    eco.repo("app-misc/aaa-app-1.0");

    let plan = Engine::resolve_loaded(
        &eco.build(),
        &req(&["virtual/os-headers", "virtual/libc", "app-misc/aaa-app"]),
    );
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    assert_all_deps_acyclic(&plan);

    let idx_make = action_index(&plan, "dev-build/make-4.4");
    let idx_gcc = action_index(&plan, "sys-devel/gcc-14.2");
    let idx_h = action_index(&plan, "sys-kernel/custom-headers-6.12");
    let idx_l = action_index(&plan, "sys-libs/custom-libc-2.40");
    let idx_app = action_index(&plan, "app-misc/aaa-app-1.0");

    assert!(idx_make < idx_gcc, "order: {:?}", cpvs(&plan));
    assert!(idx_make < idx_h, "order: {:?}", cpvs(&plan));
    assert!(idx_h < idx_l, "order: {:?}", cpvs(&plan));
    assert!(idx_gcc < idx_l, "order: {:?}", cpvs(&plan));
    assert!(idx_l < idx_app, "order: {:?}", cpvs(&plan));

    // Prerequisites BEFORE libc never get an implicit dep on libc (zero cycle).
    for pre in [idx_make, idx_gcc, idx_h] {
        assert!(
            !plan.actions[pre]
                .deps
                .iter()
                .any(|d| d.target_index == idx_l),
            "prereq {} must not depend on libc",
            plan.actions[pre].cpv
        );
    }
    // Subsequent Ebuild AFTER libc gets implicit Depend (`satisfied_by_vdb: false`).
    assert!(plan.actions[idx_app].deps.iter().any(|d| {
        d.target_index == idx_l && d.kind == DepEdgeKind::Depend && !d.satisfied_by_vdb
    }));
}

#[test]
fn d2_os_headers_depending_on_libc_skips_back_edge_without_cycle() {
    let mut eco = EcoBuilder::new();
    eco.vdb("virtual/os-headers-0")
        .rdepend("sys-kernel/custom-headers");
    eco.vdb("virtual/libc-1").rdepend("sys-libs/custom-libc");
    eco.repo("sys-libs/custom-libc-2.0");
    eco.repo("sys-kernel/custom-headers-6.12")
        .depend("sys-libs/custom-libc");

    let plan = Engine::resolve_loaded(
        &eco.build(),
        &req(&["sys-kernel/custom-headers", "sys-libs/custom-libc"]),
    );
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    assert_all_deps_acyclic(&plan);
    assert_eq!(
        cpvs(&plan),
        ["sys-libs/custom-libc-2.0", "sys-kernel/custom-headers-6.12"]
    );
}

#[test]
fn d2_portage_rdepend_cycle_shield_running_root_vs_cross_root() {
    // 1. Portage RDEPEND <-> peer RDEPEND: breaks peer's RDEPEND, merging peer BEFORE portage.
    let mut eco_rdep = EcoBuilder::new();
    eco_rdep
        .repo("sys-apps/portage-3.0.84")
        .rdepend("app-portage/gemato");
    eco_rdep
        .repo("app-portage/gemato-20.0")
        .rdepend("sys-apps/portage");
    let plan_rdep = Engine::resolve_loaded(&eco_rdep.build(), &req(&["sys-apps/portage"]));
    assert!(plan_rdep.is_resolved(), "{:?}", plan_rdep.conflict);
    assert_all_deps_acyclic(&plan_rdep);
    assert_eq!(
        cpvs(&plan_rdep),
        ["app-portage/gemato-20.0", "sys-apps/portage-3.0.84"]
    );

    // 2. Portage RDEPEND <-> peer PDEPEND: breaks peer's PDEPEND, merging peer BEFORE portage.
    let mut eco_pdep = EcoBuilder::new();
    eco_pdep
        .repo("sys-apps/portage-3.0.84")
        .rdepend("app-portage/getuto");
    eco_pdep
        .repo("app-portage/getuto-1.15")
        .pdepend("sys-apps/portage");
    let plan_pdep = Engine::resolve_loaded(&eco_pdep.build(), &req(&["sys-apps/portage"]));
    assert!(plan_pdep.is_resolved(), "{:?}", plan_pdep.conflict);
    assert_all_deps_acyclic(&plan_pdep);
    assert_eq!(
        cpvs(&plan_pdep),
        ["app-portage/getuto-1.15", "sys-apps/portage-3.0.84"]
    );

    // 3. Portage unsatisfied RDEPEND <-> peer strict DEPEND: emits ConflictReason::Cycle
    //    instead of relaxing sys-apps/portage's unsatisfied RDEPEND.
    let mut eco_strict = EcoBuilder::new();
    eco_strict
        .repo("sys-apps/portage-3.0.84")
        .rdepend("dev-libs/portage-rt");
    eco_strict
        .repo("dev-libs/portage-rt-1.0")
        .depend("sys-apps/portage");
    let plan_strict = Engine::resolve_loaded(&eco_strict.build(), &req(&["sys-apps/portage"]));
    assert_eq!(plan_strict.status, ResolveStatus::Unsat);
    let conflict = plan_strict.conflict.expect("expected Cycle conflict");
    assert_eq!(conflict.reason, ConflictReason::Cycle);
    assert!(conflict.explanation.contains("sys-apps/portage-3.0.84"));
    assert!(conflict.explanation.contains("dev-libs/portage-rt-1.0"));

    // 4. Portage VDB-satisfied RDEPEND <-> peer strict unsatisfied DEPEND:
    //    because dev-libs/portage-rt-1.0 is already installed in VDB satisfying
    //    portage's RDEPEND, tier 7 allows portage-3.0.84 to merge safely first
    //    (matching Portage DepPrioritySatisfiedRange._ignore_satisfied_buildtime_slot_op).
    let mut eco_vdb_sat = EcoBuilder::new();
    eco_vdb_sat.vdb("sys-apps/portage-3.0.83");
    eco_vdb_sat.vdb("dev-libs/portage-rt-1.0");
    eco_vdb_sat
        .repo("sys-apps/portage-3.0.84")
        .rdepend(">=dev-libs/portage-rt-1.0");
    eco_vdb_sat
        .repo("dev-libs/portage-rt-2.0")
        .depend(">=sys-apps/portage-3.0.84");
    eco_vdb_sat.world(&["sys-apps/portage", "dev-libs/portage-rt"]);
    let mut r_up = req(&["@world"]);
    r_up.upgrade.update = true;
    r_up.upgrade.deep = true;
    let plan_vdb_sat = Engine::resolve_loaded(&eco_vdb_sat.build(), &r_up);
    assert!(plan_vdb_sat.is_resolved(), "{:?}", plan_vdb_sat.conflict);
    assert_all_deps_acyclic(&plan_vdb_sat);
    assert_eq!(
        cpvs(&plan_vdb_sat),
        ["sys-apps/portage-3.0.84", "dev-libs/portage-rt-2.0"]
    );

    // 5. Cross-root (ROOT != /): merging sys-apps/portage into a target root
    //    does NOT engage the running-root shield, so unsatisfied RDEPEND relaxes.
    let mut eco_xroot = EcoBuilder::new();
    eco_xroot.config.root = PathBuf::from("/mnt/target-root");
    eco_xroot
        .repo("sys-apps/portage-3.0.84")
        .rdepend("dev-libs/portage-rt");
    eco_xroot
        .repo("dev-libs/portage-rt-1.0")
        .depend("sys-apps/portage");
    let plan_xroot = Engine::resolve_loaded(&eco_xroot.build(), &req(&["sys-apps/portage"]));
    assert!(plan_xroot.is_resolved(), "{:?}", plan_xroot.conflict);
    assert_all_deps_acyclic(&plan_xroot);
    assert_eq!(
        cpvs(&plan_xroot),
        ["sys-apps/portage-3.0.84", "dev-libs/portage-rt-1.0"]
    );
}

#[test]
fn d9_bare_pn_deprioritizes_acct_and_virtual_in_solver_and_vdb() {
    let mut eco = EcoBuilder::new();
    // Case 1: nginx across www-servers + acct-user + acct-group.
    eco.repo("www-servers/nginx-1.26.0")
        .description("HTTP server");
    eco.repo("acct-user/nginx-0").description("Nginx user");
    eco.repo("acct-group/nginx-0").description("Nginx group");
    eco.vdb("www-servers/nginx-1.26.0")
        .description("HTTP server");
    eco.vdb("acct-user/nginx-0").description("Nginx user");
    eco.vdb("acct-group/nginx-0").description("Nginx group");

    // Case 2: editor across app-editors + virtual.
    eco.repo("app-editors/editor-2.0")
        .description("Real editor");
    eco.repo("virtual/editor-0").description("Virtual editor");
    eco.vdb("app-editors/editor-2.0").description("Real editor");
    eco.vdb("virtual/editor-0").description("Virtual editor");

    // Case 3: foo across 2 real categories + acct-user (stays ambiguous).
    eco.repo("app-a/foo-1.0").description("App A foo");
    eco.repo("app-b/foo-1.0").description("App B foo");
    eco.repo("acct-user/foo-0").description("User foo");
    eco.vdb("app-a/foo-1.0").description("App A foo");
    eco.vdb("app-b/foo-1.0").description("App B foo");
    eco.vdb("acct-user/foo-0").description("User foo");

    // Case 4: onlyacct across ONLY acct-user + acct-group (stays ambiguous).
    eco.repo("acct-user/onlyacct-0");
    eco.repo("acct-group/onlyacct-0");
    eco.vdb("acct-user/onlyacct-0");
    eco.vdb("acct-group/onlyacct-0");

    eco.world(&["www-servers/nginx", "app-editors/editor"]);
    let data = eco.build();

    // (1) Bare `nginx` resolves cleanly to `www-servers/nginx` across solver,
    //     canonicalize_target, why, and depclean.
    assert_eq!(
        canonicalize_target(&data, "nginx").unwrap(),
        "www-servers/nginx"
    );
    let p_nginx = Engine::resolve_loaded(&data, &req(&["nginx"]));
    assert!(p_nginx.is_resolved(), "{:?}", p_nginx.conflict);
    assert_eq!(cpvs(&p_nginx), ["www-servers/nginx-1.26.0"]);

    let why_nginx = why(&data.config, &data.vdb, "nginx").unwrap();
    assert_eq!(why_nginx.resolved_atom, "www-servers/nginx");

    let dc_nginx = Engine::depclean_loaded(
        &data.config,
        &data.vdb,
        &DepcleanRequest {
            targets: vec!["nginx".into()],
            ..Default::default()
        },
    )
    .unwrap();
    assert!(
        dc_nginx
            .remove
            .iter()
            .any(|e| e.cpv == "www-servers/nginx-1.26.0")
            || dc_nginx
                .protected
                .iter()
                .any(|p| p.cpv == "www-servers/nginx-1.26.0"),
        "expected bare `nginx` depclean target to resolve to www-servers/nginx: {dc_nginx:?}"
    );
    assert!(
        !dc_nginx.remove.iter().any(|e| e.cpv == "acct-user/nginx-0")
            && !dc_nginx
                .remove
                .iter()
                .any(|e| e.cpv == "acct-group/nginx-0"),
        "bare `nginx` must not target acct-user/acct-group: {dc_nginx:?}"
    );

    // Explicit acct-user / acct-group continue to work directly.
    assert_eq!(
        canonicalize_target(&data, "acct-user/nginx").unwrap(),
        "acct-user/nginx"
    );
    assert_eq!(
        canonicalize_target(&data, "acct-group/nginx").unwrap(),
        "acct-group/nginx"
    );
    let p_acct = Engine::resolve_loaded(&data, &req(&["acct-user/nginx"]));
    assert!(p_acct.is_resolved(), "{:?}", p_acct.conflict);
    assert_eq!(cpvs(&p_acct), ["acct-user/nginx-0"]);
    assert_eq!(
        why(&data.config, &data.vdb, "acct-group/nginx")
            .unwrap()
            .resolved_atom,
        "acct-group/nginx"
    );

    // (2) Bare `editor` resolves cleanly to `app-editors/editor`; explicit `virtual/editor` works.
    assert_eq!(
        canonicalize_target(&data, "editor").unwrap(),
        "app-editors/editor"
    );
    let p_ed = Engine::resolve_loaded(&data, &req(&["editor"]));
    assert!(p_ed.is_resolved(), "{:?}", p_ed.conflict);
    assert_eq!(cpvs(&p_ed), ["app-editors/editor-2.0"]);
    assert_eq!(
        why(&data.config, &data.vdb, "editor")
            .unwrap()
            .resolved_atom,
        "app-editors/editor"
    );
    assert_eq!(
        canonicalize_target(&data, "virtual/editor").unwrap(),
        "virtual/editor"
    );
    let p_virt = Engine::resolve_loaded(&data, &req(&["virtual/editor"]));
    assert!(p_virt.is_resolved(), "{:?}", p_virt.conflict);
    assert_eq!(cpvs(&p_virt), ["virtual/editor-0"]);

    // (3) Bare `foo` with two real packages + acct-user stays ambiguous in both solver & VDB.
    let err_solver_foo = canonicalize_target(&data, "foo").unwrap_err().to_string();
    assert!(
        err_solver_foo.contains("ambiguous target 'foo' matches 3 packages"),
        "{err_solver_foo}"
    );
    assert!(err_solver_foo.contains("app-a/foo") && err_solver_foo.contains("app-b/foo"));

    let err_why_foo = why(&data.config, &data.vdb, "foo").unwrap_err().to_string();
    assert!(
        err_why_foo.contains("ambiguous target 'foo' matches 3 installed packages"),
        "{err_why_foo}"
    );

    let err_dc_foo = Engine::depclean_loaded(
        &data.config,
        &data.vdb,
        &DepcleanRequest {
            targets: vec!["foo".into()],
            ..Default::default()
        },
    )
    .unwrap_err()
    .to_string();
    assert!(
        err_dc_foo.contains("ambiguous target 'foo' matches 3 installed packages"),
        "{err_dc_foo}"
    );

    // (4) Bare `onlyacct` with ONLY acct-user + acct-group (0 real packages) stays ambiguous.
    let err_solver_only = canonicalize_target(&data, "onlyacct")
        .unwrap_err()
        .to_string();
    assert!(
        err_solver_only.contains("ambiguous target 'onlyacct' matches 2 packages"),
        "{err_solver_only}"
    );
    let err_why_only = why(&data.config, &data.vdb, "onlyacct")
        .unwrap_err()
        .to_string();
    assert!(
        err_why_only.contains("ambiguous target 'onlyacct' matches 2 installed packages"),
        "{err_why_only}"
    );
}

#[test]
fn d2_portage_cycle_breaker_ignores_already_relaxed_vdb_rdepend() {
    // Major #6 regression: `sys-apps/portage` has BOTH an unsatisfied
    // USE-guarded `RDEPEND="extra? ( app-misc/cycle-a )"` AND a VDB-satisfied
    // `RDEPEND="app-misc/cycle-b"`. `break_cycles` relaxes `portage -> cycle-b`
    // at tier 7 (`vdb_satisfied == true`) and reports strict cycle
    // `portage -> cycle-a -> cycle-b -> portage`. `evaluate_use_breaker` must
    // NOT re-activate the already-relaxed `portage -> cycle-b` edge, so
    // `USE="-extra" mortis weave -1 sys-apps/portage` is emitted!
    let mut eco = EcoBuilder::new();
    eco.vdb("app-misc/cycle-b-1.0");
    eco.repo("app-misc/cycle-b-1.0");
    eco.repo("app-misc/cycle-b-2.0").depend("sys-apps/portage");
    eco.repo("app-misc/cycle-a-1.0")
        .depend(">=app-misc/cycle-b-2.0");
    eco.repo("sys-apps/portage-3.0.83")
        .iuse("+extra")
        .rdepend("extra? ( app-misc/cycle-a ) app-misc/cycle-b");

    let mut r = req(&["sys-apps/portage"]);
    r.upgrade.update = true;
    r.upgrade.deep = true;
    let plan = Engine::resolve_loaded(&eco.build(), &r);
    let conflict = plan.conflict.expect("expected strict cycle on portage");
    assert_eq!(conflict.reason, ConflictReason::Cycle);
    assert!(
        conflict
            .hints
            .iter()
            .any(|h| h.contains("USE=\"-extra\" mortis weave -1 sys-apps/portage")),
        "expected USE=\"-extra\" breaker hint (not suppressed by already-relaxed VDB RDEPEND): {conflict:?}"
    );
}

#[test]
fn d2_portage_shielded_rdepend_slot_op_omits_false_binpkg_hint() {
    // Should Fix 2: running-root `sys-apps/portage` `RdependSlotOp` stays
    // strictly unbreakable even as a binary package (`DAG-05`), so
    // `find_available_binpkgs` must NOT emit a false `retry with -k/-g` hint
    // when only `sys-apps/portage` has a binpkg available.
    let mut eco = EcoBuilder::new();
    eco.repo("sys-apps/portage-3.0.84")
        .rdepend("dev-libs/portage-rt:=");
    eco.binpkg("sys-apps/portage-3.0.84", 1)
        .rdepend("dev-libs/portage-rt:=");
    eco.repo("dev-libs/portage-rt-1.0")
        .depend("sys-apps/portage");
    let data = eco.build();

    let plan = Engine::resolve_loaded(&data, &req(&["sys-apps/portage"]));
    let conflict = plan
        .conflict
        .expect("expected Cycle on shielded portage RdependSlotOp");
    assert_eq!(conflict.reason, ConflictReason::Cycle);
    assert!(
        !conflict
            .hints
            .iter()
            .any(|h| h.contains("retry with -k/-g")),
        "shielded portage RdependSlotOp must NOT emit false binpkg -k/-g hint: {:?}",
        conflict.hints
    );

    // Retrying with `-k` confirms the cycle is genuinely NOT broken by portage's binpkg.
    let mut r_k = req(&["sys-apps/portage"]);
    r_k.binpkg.usepkg = true;
    let plan_k = Engine::resolve_loaded(&data, &r_k);
    assert_eq!(
        plan_k.conflict.as_ref().map(|c| c.reason),
        Some(ConflictReason::Cycle),
        "binpkg portage must still preserve shielded RdependSlotOp cycle"
    );
}

#[test]
fn dag_cycle_diag_binpkg_applies_profiles_updates_move_for_use_guard() {
    // Nit 3: `cycle_diag::analyze_and_format_edge` applies `rewrite_dep_expr`
    // (`profiles/updates`) on `Binpkg` `IDEPEND`/`RDEPEND` edges matching
    // `Ebuild`, so moved dependencies retain their active `USE="..."` guard
    // annotation instead of degrading to `(unconditional)`.
    let mut eco = EcoBuilder::new();
    eco.config.updates.entries.push(UpdateEntry::Move {
        old: "dev-libs/old-dep".parse().unwrap(),
        new: "dev-libs/new-dep".parse().unwrap(),
    });
    eco.repo("app-misc/bin-a-1.0")
        .iuse("+extra")
        .idepend("extra? ( dev-libs/new-dep )");
    eco.binpkg("app-misc/bin-a-1.0", 1)
        .iuse("+extra")
        .use_flags(&["extra"])
        .idepend("extra? ( dev-libs/old-dep )");
    eco.repo("dev-libs/new-dep-1.0").depend("app-misc/bin-a");

    let mut r = req(&["app-misc/bin-a"]);
    r.binpkg.usepkg = true;
    let plan = Engine::resolve_loaded(&eco.build(), &r);
    let conflict = plan.conflict.expect("expected IDEPEND <-> DEPEND cycle");
    assert_eq!(conflict.reason, ConflictReason::Cycle);
    assert!(
        conflict
            .explanation
            .contains("app-misc/bin-a-1.0 --[IDEPEND, USE=\"extra\"]--> dev-libs/new-dep-1.0"),
        "expected USE=\"extra\" guard on moved binpkg IDEPEND edge, got:\n{}",
        conflict.explanation
    );
}
