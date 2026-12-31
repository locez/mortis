//! Regression tests for multi-slot unslotted/`*` `Requirement::Union`
//! post-solve tightening (`-uD` / `-e` / root `-u`) and non-deep `-u1`
//! installed-slot preference (Portage `_want_update_pkg` / `depgraph.py:8203-8213, 8525`).

mod common;

use common::{EcoBuilder, cpvs, req};
use mortis_plan::ChangeKind;
use mortis_solver::Engine;

/// Shared `libtool`/`elfutils`/`automake`-shaped ecosystem:
/// - `dev-build/tool` has installed `1.0:1` (`vdb` + `repo`) and new uninstalled `2.0:2` (`repo`).
/// - `dev-build/libtool` upgrades `1.0 -> 2.0` with `RDEPEND=">=dev-build/tool-1.0:*"`
///   and `BDEPEND="|| ( >=dev-build/tool-2.0:2 >=dev-build/tool-1.0:1 )"`.
/// - `dev-libs/elfutils` upgrades `1.0 -> 2.0` with `BDEPEND` listing the
///   `|| ( tool:2 tool:1 )` disjunction *before* `>=dev-build/libtool-1.0` so CDCL
///   decides installed `tool-1.0:1` before inspecting `libtool`'s `Union`.
fn multislot_union_eco() -> EcoBuilder {
    let mut eco = EcoBuilder::new();
    eco.vdb("dev-build/tool-1.0").slot("1");
    eco.repo("dev-build/tool-1.0").slot("1");
    eco.repo("dev-build/tool-2.0")
        .slot("2")
        .rdepend("dev-build/tool-wrap");
    eco.vdb("dev-build/tool-wrap-1.0");
    eco.repo("dev-build/tool-wrap-2.0");

    eco.vdb("dev-build/libtool-1.0")
        .slot("2")
        .rdepend(">=dev-build/tool-1.0:*");
    eco.repo("dev-build/libtool-2.0")
        .slot("2")
        .rdepend(">=dev-build/tool-1.0:*")
        .bdepend("|| ( >=dev-build/tool-2.0:2 >=dev-build/tool-1.0:1 )");

    eco.vdb("dev-libs/elfutils-1.0")
        .bdepend("|| ( >=dev-build/tool-2.0:2 >=dev-build/tool-1.0:1 ) >=dev-build/libtool-1.0");
    eco.repo("dev-libs/elfutils-2.0")
        .bdepend("|| ( >=dev-build/tool-2.0:2 >=dev-build/tool-1.0:1 ) >=dev-build/libtool-1.0");

    eco.vdb("app-misc/app-1.0")
        .rdepend("dev-libs/elfutils")
        .bdepend("|| ( >=dev-build/tool-2.0:2 >=dev-build/tool-1.0:1 )");
    eco.repo("app-misc/app-1.0")
        .rdepend("dev-libs/elfutils")
        .bdepend("|| ( >=dev-build/tool-2.0:2 >=dev-build/tool-1.0:1 )");
    eco
}

#[test]
fn deep_update_tightens_multislot_union_regardless_of_decision_order() {
    let mut eco = multislot_union_eco();
    eco.world(&["app-misc/app"]);
    let data = eco.build();

    // (1) `@world` with `--with-bdeps=n`: `elfutils-2.0`'s BDEPEND decides
    //     VDB `tool-1.0:1` before `libtool-2.0`'s `>=dev-build/tool-1.0:*`.
    //     Tightening must still install `tool-2.0:2` [NS] and its dep `tool-wrap-2.0`.
    let mut r_world = req(&["@world"]);
    r_world.upgrade.update = true;
    r_world.upgrade.deep = true;
    r_world.graph.with_bdeps = Some(false);
    let plan_world = Engine::resolve_loaded(&data, &r_world);
    assert!(plan_world.is_resolved(), "{:?}", plan_world.conflict);
    let got_world = cpvs(&plan_world);
    assert!(
        got_world.contains(&"dev-build/tool-2.0"),
        "expected tool-2.0 [NS] under -uD --with-bdeps=n: {got_world:?}"
    );
    assert!(
        got_world.contains(&"dev-build/tool-wrap-2.0"),
        "expected tool-2.0 dep tool-wrap-2.0: {got_world:?}"
    );
    let tool_act = plan_world
        .actions
        .iter()
        .find(|a| a.cpv == "dev-build/tool-2.0")
        .unwrap();
    assert_eq!(tool_act.change, ChangeKind::NewSlot);

    // (2) Single-target `-uD1` on `dev-libs/elfutils` and `app-misc/app` (both
    //     with `--with-bdeps=n` and `--with-bdeps=y`) and reversed target order.
    for (targets, bdeps) in [
        (&["dev-libs/elfutils"][..], Some(false)),
        (&["dev-libs/elfutils"][..], Some(true)),
        (&["app-misc/app"][..], Some(true)),
        (&["app-misc/app", "dev-build/libtool"][..], Some(false)),
        (&["dev-build/libtool", "app-misc/app"][..], Some(false)),
    ] {
        let mut r = req(targets);
        r.selection.oneshot = true;
        r.upgrade.update = true;
        r.upgrade.deep = true;
        r.graph.with_bdeps = bdeps;
        let plan = Engine::resolve_loaded(&data, &r);
        assert!(plan.is_resolved(), "{:?}", plan.conflict);
        let got = cpvs(&plan);
        assert!(
            got.contains(&"dev-build/tool-2.0"),
            "targets={targets:?} bdeps={bdeps:?} missed tool-2.0: {got:?}"
        );
    }
}

#[test]
fn multislot_union_tightening_falls_back_cleanly_when_higher_slot_blocked() {
    // (1) Single higher slot `tool:2` blocked by `@world` package `!dev-build/tool:2`:
    //     tightening trial fails closed and keeps `libtool-2.0` + installed `tool-1.0:1`.
    let mut eco = multislot_union_eco();
    eco.vdb("app-misc/guard-1.0").rdepend("!dev-build/tool:2");
    eco.repo("app-misc/guard-1.0").rdepend("!dev-build/tool:2");
    eco.world(&["app-misc/app", "app-misc/guard"]);
    let data = eco.build();

    let mut r = req(&["@world"]);
    r.upgrade.update = true;
    r.upgrade.deep = true;
    r.graph.with_bdeps = Some(false);
    let plan = Engine::resolve_loaded(&data, &r);
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    let got = cpvs(&plan);
    assert!(
        got.contains(&"dev-build/libtool-2.0") && got.contains(&"dev-libs/elfutils-2.0"),
        "blocked higher slot must NOT revert/drop parent upgrades: {got:?}"
    );
    assert!(
        !got.contains(&"dev-build/tool-2.0"),
        "blocked tool-2.0 must fall back to installed tool-1.0:1: {got:?}"
    );

    // (2) 3-slot cascade: `tool:3` blocked, `tool:2` viable, `tool:1` installed ->
    //     falls back from blocked `3` to viable `2` cleanly!
    let mut eco3 = multislot_union_eco();
    eco3.repo("dev-build/tool-3.0").slot("3");
    eco3.vdb("app-misc/guard-1.0").rdepend("!dev-build/tool:3");
    eco3.repo("app-misc/guard-1.0").rdepend("!dev-build/tool:3");
    eco3.world(&["app-misc/app", "app-misc/guard"]);
    let plan3 = Engine::resolve_loaded(&eco3.build(), &r);
    assert!(plan3.is_resolved(), "{:?}", plan3.conflict);
    let got3 = cpvs(&plan3);
    assert!(
        got3.contains(&"dev-build/tool-2.0") && !got3.contains(&"dev-build/tool-3.0"),
        "expected fallback from blocked tool:3 to viable tool:2: {got3:?}"
    );
}

#[test]
fn multislot_union_respects_cli_exclude_on_installed_vdb() {
    let data = multislot_union_eco().build();

    // (1) `--exclude dev-build/tool` excludes repo `tool-2.0` and keeps VDB `tool-1.0:1`.
    let mut r_all = req(&["dev-libs/elfutils"]);
    r_all.selection.oneshot = true;
    r_all.upgrade.update = true;
    r_all.upgrade.deep = true;
    r_all.graph.with_bdeps = Some(false);
    r_all.selection.exclude = vec!["dev-build/tool".into()];
    let p_all = Engine::resolve_loaded(&data, &r_all);
    assert!(p_all.is_resolved(), "{:?}", p_all.conflict);
    assert!(
        !cpvs(&p_all).contains(&"dev-build/tool-2.0"),
        "--exclude dev-build/tool must keep tool-1.0:1: {:?}",
        cpvs(&p_all)
    );

    // (2) `--exclude dev-build/tool:1` on non-root dep `>=dev-build/tool-1.0:*`
    //     (without a competing `||` whose branch 1 is excluded): matches Portage
    //     `_want_update_pkg == False` by keeping excluded VDB `tool-1.0:1`.
    let mut eco_slot = EcoBuilder::new();
    eco_slot.vdb("dev-build/tool-1.0").slot("1");
    eco_slot.repo("dev-build/tool-1.0").slot("1");
    eco_slot.repo("dev-build/tool-2.0").slot("2");
    eco_slot
        .vdb("dev-build/consumer-1.0")
        .rdepend(">=dev-build/tool-1.0:*");
    eco_slot
        .repo("dev-build/consumer-2.0")
        .rdepend(">=dev-build/tool-1.0:*");
    let data_slot = eco_slot.build();

    let mut r_slot = req(&["dev-build/consumer"]);
    r_slot.selection.oneshot = true;
    r_slot.upgrade.update = true;
    r_slot.upgrade.deep = true;
    r_slot.selection.exclude = vec!["dev-build/tool:1".into()];
    let p_slot = Engine::resolve_loaded(&data_slot, &r_slot);
    assert!(p_slot.is_resolved(), "{:?}", p_slot.conflict);
    assert_eq!(
        cpvs(&p_slot),
        ["dev-build/consumer-2.0"],
        "--exclude dev-build/tool:1 must prevent upgrading non-root dep to tool-2.0: {:?}",
        cpvs(&p_slot)
    );
}

#[test]
fn non_deep_update_keeps_installed_slot_for_deps_while_upgrading_root_target() {
    let data = multislot_union_eco().build();

    // (1) Non-deep `-u1 dev-build/libtool`: `tool` is a depth-1 dep (not a root target),
    //     so installed `tool-1.0:1` is kept (matches `emerge -pv -u1 dev-build/libtool`).
    let mut r_dep = req(&["dev-build/libtool"]);
    r_dep.selection.oneshot = true;
    r_dep.upgrade.update = true;
    r_dep.upgrade.deep = false;
    let p_dep = Engine::resolve_loaded(&data, &r_dep);
    assert!(p_dep.is_resolved(), "{:?}", p_dep.conflict);
    assert_eq!(
        cpvs(&p_dep),
        ["dev-build/libtool-2.0"],
        "non-deep -u1 libtool must NOT pull tool-2.0: {:?}",
        cpvs(&p_dep)
    );

    // (2) Non-deep `-u1 dev-build/tool`: `tool` IS a root target, so it installs
    //     newer slot `tool-2.0:2` [NS] (matches `emerge -pv -u1 dev-build/tool`).
    let mut r_root = req(&["dev-build/tool"]);
    r_root.selection.oneshot = true;
    r_root.upgrade.update = true;
    r_root.upgrade.deep = false;
    let p_root = Engine::resolve_loaded(&data, &r_root);
    assert!(p_root.is_resolved(), "{:?}", p_root.conflict);
    let got_root = cpvs(&p_root);
    assert!(
        got_root.contains(&"dev-build/tool-2.0"),
        "non-deep -u1 root target dev-build/tool must install tool-2.0: {got_root:?}"
    );
}

#[test]
fn multislot_union_preserves_older_slot_rebuilt_binaries_ns_refusal() {
    // Guard AGENTS.md §1 / COMPATIBILITY.md §5: under `-uDNG`, when newer slot
    // `25` is installed in VDB and only older slot `21` has a binpkg with a
    // different BUILD_TIME, tightening MUST keep installed slot `25` and never
    // pull `[binary NS]` older slot `21`.
    let mut eco = EcoBuilder::new();
    eco.vdb("dev-java/openjdk-bin-25.0.1")
        .slot("25")
        .build_time(1_795_000_000);
    eco.repo("dev-java/openjdk-bin-25.0.1").slot("25");
    eco.repo("dev-java/openjdk-bin-21.0.1").slot("21");
    eco.binpkg("dev-java/openjdk-bin-21.0.1", 1)
        .slot("21")
        .build_time(1_796_000_000);
    eco.config.sets.profile.push("dev-java/openjdk-bin".into());
    let data = eco.build();

    let mut r = req(&["@world"]);
    r.upgrade.update = true;
    r.upgrade.deep = true;
    r.upgrade.newuse = true;
    r.binpkg.usepkg = true;
    r.binpkg.usepkgonly = true;
    let plan = Engine::resolve_loaded(&data, &r);
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    assert!(
        plan.actions.is_empty(),
        "must refuse cross-slot older-slot [binary NS] rebuilt-binaries oscillation: {:?}",
        cpvs(&plan)
    );
}

#[test]
fn multislot_union_preserves_changed_slot_target_priority() {
    // Installed `dev-libs/foo-1.0:0` moves to `:1` while a higher unrelated
    // slot `dev-libs/foo-2.0:2` also exists. Under `-uD --changed-slot`,
    // `viable_slots_for_multislot_atom` must keep the `--changed-slot` target
    // `:1` ahead of `:2` instead of pulling `foo-2.0:2`.
    let mut eco = EcoBuilder::new();
    eco.vdb("dev-libs/foo-1.0").slot("0");
    eco.repo("dev-libs/foo-1.0").slot("1");
    eco.repo("dev-libs/foo-2.0").slot("2");
    eco.vdb("app-misc/consumer-1.0").rdepend("dev-libs/foo");
    eco.repo("app-misc/consumer-1.0").rdepend("dev-libs/foo");
    eco.world(&["app-misc/consumer"]);
    let data = eco.build();

    let mut r = req(&["@world"]);
    r.upgrade.update = true;
    r.upgrade.deep = true;
    r.upgrade.changed_slot = true;
    let plan = Engine::resolve_loaded(&data, &r);
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    assert_eq!(
        cpvs(&plan),
        ["dev-libs/foo-1.0"],
        "--changed-slot target slot :1 must retain priority over higher slot :2: {:?}",
        cpvs(&plan)
    );
    assert_eq!(plan.actions[0].slot, "1");
}

#[test]
fn multislot_union_shared_blocked_atom_does_not_starve_later_atoms() {
    // 20 `@world` packages all share blocked `>=dev-build/tool-1.0:*` (`tool:2`
    // blocked by `@world` guard), plus one later package with an unrelated
    // tightenable multi-slot dep `>=dev-build/other-1.0:*`. Keying `tried_slots`
    // by `(atom, slot)` prevents burning `MAX_UNION_TIGHTEN_PASSES` on 16
    // parents of the same blocked atom and starving `other-2.0:2`.
    let mut eco = multislot_union_eco();
    eco.vdb("app-misc/guard-1.0").rdepend("!dev-build/tool:2");
    eco.repo("app-misc/guard-1.0").rdepend("!dev-build/tool:2");
    let mut world_entries: Vec<String> = vec!["app-misc/guard".into()];
    for i in 0..20 {
        let name = format!("app-misc/shared{i:02}");
        eco.vdb(&format!("{name}-1.0"))
            .rdepend(">=dev-build/tool-1.0:*");
        eco.repo(&format!("{name}-1.0"))
            .rdepend(">=dev-build/tool-1.0:*");
        world_entries.push(name);
    }

    eco.vdb("dev-build/other-1.0").slot("1");
    eco.repo("dev-build/other-1.0").slot("1");
    eco.repo("dev-build/other-2.0").slot("2");
    eco.vdb("app-misc/zzz-late-1.0")
        .rdepend("|| ( >=dev-build/other-2.0:2 >=dev-build/other-1.0:1 ) >=dev-build/other-1.0:*");
    eco.repo("app-misc/zzz-late-1.0")
        .rdepend("|| ( >=dev-build/other-2.0:2 >=dev-build/other-1.0:1 ) >=dev-build/other-1.0:*");
    world_entries.push("app-misc/zzz-late".into());

    let refs: Vec<&str> = world_entries.iter().map(String::as_str).collect();
    eco.world(&refs);
    let data = eco.build();

    let mut r = req(&["@world"]);
    r.upgrade.update = true;
    r.upgrade.deep = true;
    let plan = Engine::resolve_loaded(&data, &r);
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    let got = cpvs(&plan);
    assert!(
        !got.contains(&"dev-build/tool-2.0"),
        "blocked tool-2.0 must stay excluded: {got:?}"
    );
    assert!(
        got.contains(&"dev-build/other-2.0"),
        "shared blocked tool:2 must not starve tightening of unrelated other-2.0: {got:?}"
    );
}
