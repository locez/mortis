//! Regression tests for Wave 1 solver world/subslot/VDB/cross-root parity:
//! - H3: default `--rebuild-if-new-slot=y` (and reverse-dep pin / backtrack / exclude guards)
//! - H4: stale/missing `@world` and `@selected` atoms warn & continue while CLI targets fail
//! - M1: VDB `IUSE_EFFECTIVE` / EAPI 5+ `USE` consistency in `subslot.rs` and `broot.rs`
//! - M8: `--emptytree` implies deep traversal for `--exclude`'d VDB packages
//! - M9: corrupt VDB `*DEPEND` marks VDB invalid and triggers replacement
//! - H13: scoped cross-root EAPI 0–6 `DEPEND` routing to host `BrootResolver`

mod common;

use common::{EcoBuilder, TempFsRoot, cpvs, req, write_vdb_pkg};
use mortis_plan::{ChangeKind, ConflictReason, ResolveRequest, ResolveStatus};
use mortis_solver::Engine;

fn req_ud(targets: &[&str]) -> ResolveRequest {
    let mut r = req(targets);
    r.upgrade.update = true;
    r.upgrade.deep = true;
    r
}

fn new_slot_base_eco() -> EcoBuilder {
    let mut eco = EcoBuilder::new();
    eco.vdb("dev-libs/foo-1.0").slot("1/1");
    eco.vdb("app-misc/bar-1.0").rdepend("dev-libs/foo:1/1=");
    eco.repo("dev-libs/foo-1.0").slot("1/1");
    eco.repo("dev-libs/foo-2.0").slot("2/2");
    eco.repo("app-misc/bar-1.0").rdepend("dev-libs/foo:=");
    eco
}

#[test]
fn h3_rebuild_if_new_slot_rebuilds_slot_op_consumers_and_respects_pins_and_guards() {
    // (1) Basic -uD @world: foo:1 -> foo:2 triggers SlotRebuild [rR] of bar onto foo:2.
    let mut eco = new_slot_base_eco();
    eco.world(&["app-misc/bar"]);
    let plan = Engine::resolve_loaded(&eco.build(), &req_ud(&["@world"]));
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    assert_eq!(cpvs(&plan), ["dev-libs/foo-2.0", "app-misc/bar-1.0"]);
    assert_eq!(plan.actions[0].change, ChangeKind::NewSlot);
    assert_eq!(plan.actions[1].change, ChangeKind::SlotRebuild);

    // (2) Non-deep `-u @world` does NOT rebuild bar onto new slot (matching Portage).
    let mut eco_u = new_slot_base_eco();
    eco_u.world(&["app-misc/bar"]);
    let mut r_u = req(&["@world"]);
    r_u.upgrade.update = true;
    let plan_u = Engine::resolve_loaded(&eco_u.build(), &r_u);
    assert!(plan_u.is_resolved(), "{:?}", plan_u.conflict);
    assert!(plan_u.actions.is_empty(), "{:?}", plan_u.actions);

    // (3) foo:2 already installed alongside foo:1 -> rebuilds bar without re-merging foo:2.
    let mut eco_inst = new_slot_base_eco();
    eco_inst.vdb("dev-libs/foo-2.0").slot("2/2");
    eco_inst.world(&["app-misc/bar"]);
    let plan_inst = Engine::resolve_loaded(&eco_inst.build(), &req_ud(&["@world"]));
    assert!(plan_inst.is_resolved(), "{:?}", plan_inst.conflict);
    assert_eq!(cpvs(&plan_inst), ["app-misc/bar-1.0"]);
    assert_eq!(plan_inst.actions[0].change, ChangeKind::SlotRebuild);

    // (4) Live ebuild pinning `:1=` or `<dev-libs/foo-2:=` must NOT rebuild.
    let mut eco_pin_self = EcoBuilder::new();
    eco_pin_self.vdb("dev-libs/foo-1.0").slot("1/1");
    eco_pin_self
        .vdb("app-misc/pinned-1.0")
        .rdepend("dev-libs/foo:1/1=");
    eco_pin_self
        .vdb("app-misc/capped-1.0")
        .rdepend("<dev-libs/foo-2:1/1=");
    eco_pin_self.repo("dev-libs/foo-1.0").slot("1/1");
    eco_pin_self.repo("dev-libs/foo-2.0").slot("2/2");
    eco_pin_self
        .repo("app-misc/pinned-1.0")
        .rdepend("dev-libs/foo:1=");
    eco_pin_self
        .repo("app-misc/capped-1.0")
        .rdepend("<dev-libs/foo-2:=");
    eco_pin_self.world(&["app-misc/pinned", "app-misc/capped"]);
    let plan_pin_self = Engine::resolve_loaded(&eco_pin_self.build(), &req_ud(&["@world"]));
    assert!(plan_pin_self.is_resolved(), "{:?}", plan_pin_self.conflict);
    assert!(
        plan_pin_self.actions.is_empty(),
        "pinned/capped live ebuilds must not rebuild: {:?}",
        plan_pin_self.actions
    );

    // (5) In-scope `@world` package pinning `dev-libs/foo:1` suppresses bar's rebuild on
    //     `@world`, while targeting `app-misc/bar` alone (or leaving pinner as an orphan)
    //     still rebuilds `bar` (matching Portage `_slot_operator_check_reverse_dependencies`).
    let mut eco_pinner = new_slot_base_eco();
    eco_pinner
        .vdb("app-misc/pinner-1.0")
        .rdepend("dev-libs/foo:1");
    eco_pinner
        .repo("app-misc/pinner-1.0")
        .rdepend("dev-libs/foo:1");
    eco_pinner.world(&["app-misc/bar", "app-misc/pinner"]);
    let data_pinner = eco_pinner.build();
    let p_world = Engine::resolve_loaded(&data_pinner, &req_ud(&["@world"]));
    assert!(p_world.is_resolved(), "{:?}", p_world.conflict);
    assert!(
        p_world.actions.is_empty(),
        "in-scope pinner must suppress new-slot rebuild: {:?}",
        p_world.actions
    );
    let p_bar_only = Engine::resolve_loaded(&data_pinner, &req_ud(&["app-misc/bar"]));
    assert!(p_bar_only.is_resolved(), "{:?}", p_bar_only.conflict);
    assert_eq!(cpvs(&p_bar_only), ["dev-libs/foo-2.0", "app-misc/bar-1.0"]);

    let mut eco_orphan_pinner = new_slot_base_eco();
    eco_orphan_pinner
        .vdb("app-misc/orphan-pinner-1.0")
        .rdepend("dev-libs/foo:1");
    eco_orphan_pinner.world(&["app-misc/bar"]);
    let p_orphan = Engine::resolve_loaded(&eco_orphan_pinner.build(), &req_ud(&["@world"]));
    assert!(p_orphan.is_resolved(), "{:?}", p_orphan.conflict);
    assert_eq!(cpvs(&p_orphan), ["dev-libs/foo-2.0", "app-misc/bar-1.0"]);
}

#[test]
fn h3_rebuild_if_new_slot_guards_lower_ver_masked_excluded_and_blocked_backtrack() {
    // (1) Lower-version other slot (1.0 < 2.0) must NOT trigger rebuild.
    let mut eco_low = EcoBuilder::new();
    eco_low.vdb("dev-libs/foo-2.0").slot("2/2");
    eco_low.vdb("app-misc/bar-1.0").rdepend("dev-libs/foo:2/2=");
    eco_low.repo("dev-libs/foo-2.0").slot("2/2");
    eco_low.repo("dev-libs/foo-1.0").slot("1/1");
    eco_low.repo("app-misc/bar-1.0").rdepend("dev-libs/foo:=");
    eco_low.world(&["app-misc/bar"]);
    let p_low = Engine::resolve_loaded(&eco_low.build(), &req_ud(&["@world"]));
    assert!(p_low.is_resolved() && p_low.actions.is_empty());

    // (2) Unkeyworded foo:2 must NOT trigger rebuild.
    let mut eco_kw = EcoBuilder::new();
    eco_kw.vdb("dev-libs/foo-1.0").slot("1/1");
    eco_kw.vdb("app-misc/bar-1.0").rdepend("dev-libs/foo:1/1=");
    eco_kw.repo("dev-libs/foo-1.0").slot("1/1");
    eco_kw
        .repo("dev-libs/foo-2.0")
        .slot("2/2")
        .keywords("~amd64");
    eco_kw.repo("app-misc/bar-1.0").rdepend("dev-libs/foo:=");
    eco_kw.world(&["app-misc/bar"]);
    let p_kw = Engine::resolve_loaded(&eco_kw.build(), &req_ud(&["@world"]));
    assert!(p_kw.is_resolved() && p_kw.actions.is_empty());

    // (3) --exclude on child or parent suppresses rebuild; excluding a sibling := consumer
    //     still lets the non-excluded consumer rebuild (matching Portage).
    let mut eco_ex = new_slot_base_eco();
    eco_ex.vdb("app-misc/baz-1.0").rdepend("dev-libs/foo:1/1=");
    eco_ex.repo("app-misc/baz-1.0").rdepend("dev-libs/foo:=");
    eco_ex.world(&["app-misc/bar", "app-misc/baz"]);
    let data_ex = eco_ex.build();

    let mut r_ex_foo = req_ud(&["@world"]);
    r_ex_foo.selection.exclude.push("dev-libs/foo".into());
    let p_ex_foo = Engine::resolve_loaded(&data_ex, &r_ex_foo);
    assert!(p_ex_foo.is_resolved() && p_ex_foo.actions.is_empty());

    let mut r_ex_baz = req_ud(&["@world"]);
    r_ex_baz.selection.exclude.push("app-misc/baz".into());
    let p_ex_baz = Engine::resolve_loaded(&data_ex, &r_ex_baz);
    assert!(p_ex_baz.is_resolved(), "{:?}", p_ex_baz.conflict);
    assert_eq!(cpvs(&p_ex_baz), ["dev-libs/foo-2.0", "app-misc/bar-1.0"]);

    // (4) If foo:2 is blocked by another @world package, speculative rebuild pruning
    //     cleanly reverts bar back to VDB with zero spurious rebuilds.
    let mut eco_blk = new_slot_base_eco();
    eco_blk
        .vdb("app-misc/blocker-1.0")
        .rdepend("!dev-libs/foo:2");
    eco_blk
        .repo("app-misc/blocker-1.0")
        .rdepend("!dev-libs/foo:2");
    eco_blk.world(&["app-misc/bar", "app-misc/blocker"]);
    let p_blk = Engine::resolve_loaded(&eco_blk.build(), &req_ud(&["@world"]));
    assert!(p_blk.is_resolved(), "{:?}", p_blk.conflict);
    assert!(
        p_blk.actions.is_empty(),
        "blocked foo:2 must revert speculative rebuild: {:?}",
        p_blk.actions
    );
}

#[test]
fn h4_stale_world_and_selected_atoms_warn_and_continue_while_cli_and_masked_fail() {
    let mut eco = EcoBuilder::new();
    eco.vdb("app-misc/good-1.0");
    eco.repo("app-misc/good-1.0");
    eco.repo("app-misc/good-2.0");
    eco.repo("dev-libs/libfoo-2.0").slot("2");
    eco.world(&["app-misc/good", "app-misc/removed", "dev-libs/libfoo:1"]);
    let data = eco.build();

    // (1) @world warns on both missing atoms and still upgrades app-misc/good.
    let p_world = Engine::resolve_loaded(&data, &req_ud(&["@world"]));
    assert!(p_world.is_resolved(), "{:?}", p_world.conflict);
    assert_eq!(cpvs(&p_world), ["app-misc/good-2.0"]);
    assert!(
        p_world
            .warnings
            .iter()
            .any(|w| w.contains("app-misc/removed") && w.contains("@world")),
        "expected stale @world warning for app-misc/removed, got: {:?}",
        p_world.warnings
    );
    assert!(
        p_world
            .warnings
            .iter()
            .any(|w| w.contains("dev-libs/libfoo:1") && w.contains("@world")),
        "expected stale @world warning for dev-libs/libfoo:1, got: {:?}",
        p_world.warnings
    );

    // (2) @selected also warns and continues.
    let p_sel = Engine::resolve_loaded(&data, &req_ud(&["@selected"]));
    assert!(p_sel.is_resolved(), "{:?}", p_sel.conflict);
    assert_eq!(cpvs(&p_sel), ["app-misc/good-2.0"]);
    assert!(
        p_sel
            .warnings
            .iter()
            .any(|w| w.contains("app-misc/removed") && w.contains("@selected")),
        "expected stale @selected warning, got: {:?}",
        p_sel.warnings
    );

    // (3) Explicit CLI nonexistent target MUST still fail UNSAT.
    let p_cli = Engine::resolve_loaded(&data, &req(&["app-misc/removed"]));
    assert_eq!(p_cli.status, ResolveStatus::Unsat);

    // (4) Uninstalled masked/unkeyworded atom in @world MUST still fail UNSAT with
    //     autounmask fix (not silently dropped as missing).
    let mut eco_kw = EcoBuilder::new();
    eco_kw.vdb("app-misc/good-1.0");
    eco_kw.repo("app-misc/good-1.0");
    eco_kw.repo("app-misc/good-2.0");
    eco_kw.repo("app-misc/testing-1.0").keywords("~amd64");
    eco_kw.world(&["app-misc/good", "app-misc/testing"]);
    let p_kw = Engine::resolve_loaded(&eco_kw.build(), &req_ud(&["@world"]));
    assert_eq!(p_kw.status, ResolveStatus::Unsat);
    let c_kw = p_kw.conflict.as_ref().unwrap();
    assert!(
        !c_kw.config_changes.is_empty(),
        "expected autounmask keyword fix for @world testing pkg: {c_kw:?}"
    );

    // (5) Uninstalled `--exclude`'d atom in @world MUST still fail UNSAT citing `--exclude`.
    let mut eco_ex = EcoBuilder::new();
    eco_ex.repo("app-misc/excl-1.0");
    eco_ex.world(&["app-misc/excl"]);
    let mut r_ex = req_ud(&["@world"]);
    r_ex.selection.exclude.push("app-misc/excl".into());
    let p_ex = Engine::resolve_loaded(&eco_ex.build(), &r_ex);
    assert_eq!(p_ex.status, ResolveStatus::Unsat);
    let c_ex = p_ex.conflict.as_ref().unwrap();
    assert!(
        c_ex.explanation.contains("--exclude") || c_ex.summary.contains("--exclude"),
        "expected --exclude conflict, got: {c_ex:?}"
    );
}

#[test]
fn m8_emptytree_traverses_dependencies_of_excluded_vdb_without_deep_flag() {
    let mut eco = EcoBuilder::new();
    eco.vdb("app-misc/top-1.0").rdepend("app-misc/mid");
    eco.vdb("app-misc/mid-1.0").rdepend("dev-libs/leaf");
    eco.vdb("dev-libs/leaf-1.0");
    eco.repo("app-misc/top-1.0").rdepend("app-misc/mid");
    eco.repo("app-misc/mid-1.0").rdepend("dev-libs/leaf");
    eco.repo("dev-libs/leaf-1.0");

    let mut r = req(&["app-misc/top"]);
    r.upgrade.empty_tree = true;
    r.upgrade.deep = false;
    r.selection.exclude.push("app-misc/mid".into());

    let plan = Engine::resolve_loaded(&eco.build(), &r);
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    let mut got = cpvs(&plan);
    got.sort();
    assert_eq!(
        got,
        ["app-misc/top-1.0", "dev-libs/leaf-1.0"],
        "--emptytree must traverse through excluded VDB mid and rebuild leaf"
    );
}

#[test]
fn m9_corrupt_vdb_depend_marks_vdb_invalid_and_triggers_replacement() {
    let mut eco = EcoBuilder::new();
    eco.vdb("app-misc/corrupt-1.0").rdepend("((( invalid");
    eco.repo("app-misc/corrupt-1.0").rdepend("dev-libs/ok");
    eco.repo("dev-libs/ok-1.0");
    eco.world(&["app-misc/corrupt"]);
    let data = eco.build();

    // (1) Non-deep --noreplace --dynamic-deps=n: corrupt VDB is rejected and replaced.
    let mut r_nr = req(&["@world"]);
    r_nr.graph.dynamic_deps = false;
    r_nr.selection.noreplace = true;
    let p_nr = Engine::resolve_loaded(&data, &r_nr);
    assert!(p_nr.is_resolved(), "{:?}", p_nr.conflict);
    assert_eq!(
        cpvs(&p_nr),
        ["dev-libs/ok-1.0", "app-misc/corrupt-1.0"],
        "corrupt VDB under non-deep --noreplace must trigger replacement"
    );

    // (2) Deep -uD --dynamic-deps=n: also replaces corrupt VDB cleanly.
    let mut r_deep = req_ud(&["@world"]);
    r_deep.graph.dynamic_deps = false;
    let p_deep = Engine::resolve_loaded(&data, &r_deep);
    assert!(p_deep.is_resolved(), "{:?}", p_deep.conflict);
    assert_eq!(cpvs(&p_deep), ["dev-libs/ok-1.0", "app-misc/corrupt-1.0"]);

    // (3) Corrupt VDB with NO repo replacement fails cleanly instead of pretending empty deps.
    let mut eco_only = EcoBuilder::new();
    eco_only.vdb("app-misc/corrupt-1.0").rdepend("((( invalid");
    let mut r_only = req(&["app-misc/corrupt"]);
    r_only.graph.dynamic_deps = false;
    r_only.selection.noreplace = true;
    let p_only = Engine::resolve_loaded(&eco_only.build(), &r_only);
    assert_eq!(p_only.status, ResolveStatus::Unsat);
    let c = p_only.conflict.as_ref().unwrap();
    assert!(
        c.explanation.contains("invalid metadata") || c.summary.contains("invalid metadata"),
        "expected invalid metadata conflict, got: {c:?}"
    );
}

#[test]
fn h13_cross_root_eapi6_depend_routes_to_broot_while_eapi8_preserves_target_root() {
    let tmp = TempFsRoot::new("h13-cross-depend");
    let target_root = tmp.path().join("target_root");
    let broot = tmp.path().join("broot");
    write_vdb_pkg(&broot, "dev-build", "host-dep-1.0", "0", "");

    let mut eco = EcoBuilder::new();
    eco.config.root = target_root;
    eco.config.broot = Some(broot.clone());
    eco.repo("dev-build/host-dep-1.0");
    eco.repo("dev-build/missing-host-dep-1.0");
    eco.repo("dev-libs/target-lib-1.0");
    {
        let mut p = eco.repo("app-misc/eapi6-ok-1.0");
        p.0.eapi = "6".into();
        p.depend("dev-build/host-dep")
            .rdepend("dev-libs/target-lib");
    }
    {
        let mut p = eco.repo("app-misc/eapi6-missing-1.0");
        p.0.eapi = "6".into();
        p.depend("dev-build/missing-host-dep");
    }
    eco.repo("app-misc/eapi8-app-1.0")
        .depend("dev-libs/target-lib");
    let data = eco.build();

    // (1) EAPI 6 DEPEND satisfied on host BROOT is NOT merged into target ROOT.
    let p6_ok = Engine::resolve_loaded(&data, &req(&["app-misc/eapi6-ok"]));
    assert!(p6_ok.is_resolved(), "{:?}", p6_ok.conflict);
    assert_eq!(
        cpvs(&p6_ok),
        ["dev-libs/target-lib-1.0", "app-misc/eapi6-ok-1.0"]
    );

    // (2) EAPI 6 DEPEND missing on host BROOT fails cleanly with BrootUnsatisfied.
    let p6_miss = Engine::resolve_loaded(&data, &req(&["app-misc/eapi6-missing"]));
    assert_eq!(p6_miss.status, ResolveStatus::Unsat);
    let c = p6_miss.conflict.as_ref().unwrap();
    let msg = format!("{}\n{}", c.summary, c.explanation);
    assert!(
        msg.contains("BROOT") && msg.contains("DEPEND") && msg.contains("missing-host-dep"),
        "expected BROOT DEPEND unsatisfied conflict, got: {msg}"
    );
    assert_ne!(c.reason, ConflictReason::UseConflict);

    // (3) EAPI 8 DEPEND stays on target ROOT until full --sysroot / multi-root lands.
    let p8 = Engine::resolve_loaded(&data, &req(&["app-misc/eapi8-app"]));
    assert!(p8.is_resolved(), "{:?}", p8.conflict);
    assert_eq!(
        cpvs(&p8),
        ["dev-libs/target-lib-1.0", "app-misc/eapi8-app-1.0"]
    );
}

#[test]
fn m1_subslot_eapi5_built_use_flag_triggers_subslot_rebuild_without_iuse_effective() {
    // EAPI 8 VDB package has `implicit_opt` enabled in USE (not in explicit IUSE,
    // no on-disk IUSE_EFFECTIVE, not in current profile) guarding `dev-libs/foo:0/1=`.
    // Per Portage dbapi/__init__.py:261-279, built EAPI 5+ USE is valid in IUSE_EFFECTIVE,
    // so subslot.rs must collect the binding and rebuild consumer on foo 0/1 -> 0/2.
    let mut eco = EcoBuilder::new();
    eco.vdb("dev-libs/foo-1.0").slot("0/1");
    eco.vdb("app-misc/consumer-1.0")
        .use_flags(&["implicit_opt"])
        .rdepend("implicit_opt? ( dev-libs/foo:0/1= )");
    eco.repo("dev-libs/foo-2.0").slot("0/2");
    eco.repo("app-misc/consumer-1.0")
        .iuse("+implicit_opt")
        .rdepend("implicit_opt? ( dev-libs/foo:= )");
    eco.world(&["dev-libs/foo", "app-misc/consumer"]);

    let plan = Engine::resolve_loaded(&eco.build(), &req_ud(&["@world"]));
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    assert_eq!(cpvs(&plan), ["dev-libs/foo-2.0", "app-misc/consumer-1.0"]);
    assert_eq!(plan.actions[1].change, ChangeKind::SlotRebuild);
}
