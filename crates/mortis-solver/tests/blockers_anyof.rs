//! Regression tests for:
//! 1. Blocker safety: never silently auto-uninstall `@system`, `@profile`,
//!    `@selected`, `@world_sets`, kept reverse dependencies, or hard-blocked
//!    (`!!`) orphans, while preserving valid soft-orphan uninstalls and
//!    in-slot blocker upgrades (`!<` / `!!<`).
//! 2. Fresh-install / `--emptytree` `|| ( ... )` preference for alternatives
//!    already unconditionally pulled into the merge graph (`PDEPEND`/`RDEPEND`).

mod common;

use common::{EcoBuilder, cpvs, req};
use mortis_plan::{ActionKind, BlockerKind, ChangeKind, ConflictReason, ResolveStatus};
use mortis_solver::Engine;

fn assert_blocker_unsat(plan: &mortis_plan::ResolvePlan, expected_snippets: &[&str]) {
    assert_eq!(
        plan.status,
        ResolveStatus::Unsat,
        "expected UNSAT Blocker, got actions: {:?}",
        plan.actions
    );
    assert!(plan.actions.is_empty());
    let conflict = plan
        .conflict
        .as_ref()
        .expect("UNSAT carries ConflictReport");
    assert_eq!(conflict.reason, ConflictReason::Blocker, "{conflict:?}");
    let full = format!(
        "{}\n{}\n{}",
        conflict.summary,
        conflict.explanation,
        conflict.hints.join("\n")
    );
    for needle in expected_snippets {
        assert!(
            full.contains(needle),
            "expected '{needle}' in conflict report:\n{full}"
        );
    }
}

fn anyof_graph_ecosystem(with_heavy_in_vdb: bool, via_pdepend: bool) -> EcoBuilder {
    let mut eco = EcoBuilder::new();
    eco.repo("app-misc/anyof-heavy-1.0");
    eco.repo("app-misc/anyof-light-1.0");
    if with_heavy_in_vdb {
        eco.vdb("app-misc/anyof-heavy-1.0");
    }
    eco.repo("app-misc/anyof-theme-1.0")
        .rdepend("|| ( app-misc/anyof-heavy app-misc/anyof-light )");
    if via_pdepend {
        eco.repo("app-misc/anyof-top-1.0")
            .rdepend("app-misc/anyof-theme")
            .pdepend("app-misc/anyof-light");
    } else {
        eco.repo("app-misc/anyof-mid-1.0")
            .rdepend("app-misc/anyof-light");
        eco.repo("app-misc/anyof-top-1.0")
            .rdepend("app-misc/anyof-theme app-misc/anyof-mid");
    }
    eco
}

#[test]
fn blocker_refuses_to_uninstall_system_and_profile_packages() {
    // M27: hard blocker `!!` against installed `@system` package -> UNSAT Blocker.
    let mut eco = EcoBuilder::new();
    eco.config.sets.system.push("app-misc/base-sys".into());
    eco.vdb("app-misc/base-sys-1.0");
    eco.repo("app-misc/base-sys-1.0");
    eco.repo("app-misc/blk-hard-sys-1.0")
        .rdepend("!!app-misc/base-sys");
    eco.repo("app-misc/blk-soft-sys-1.0")
        .rdepend("!app-misc/base-sys");

    eco.config.sets.profile.push("app-misc/prof-pkg".into());
    eco.vdb("app-misc/prof-pkg-1.0");
    eco.repo("app-misc/prof-pkg-1.0");
    eco.repo("app-misc/blk-prof-1.0")
        .rdepend("!app-misc/prof-pkg");
    let data = eco.build();

    let mut r_hard = req(&["app-misc/blk-hard-sys"]);
    r_hard.oneshot = true;
    assert_blocker_unsat(
        &Engine::resolve_loaded(&data, &r_hard),
        &["!!app-misc/base-sys", "@system"],
    );

    let mut r_soft = req(&["app-misc/blk-soft-sys"]);
    r_soft.oneshot = true;
    assert_blocker_unsat(
        &Engine::resolve_loaded(&data, &r_soft),
        &["!app-misc/base-sys", "@system"],
    );

    let mut r_prof = req(&["app-misc/blk-prof"]);
    r_prof.oneshot = true;
    assert_blocker_unsat(
        &Engine::resolve_loaded(&data, &r_prof),
        &["!app-misc/prof-pkg", "@profile"],
    );
}

#[test]
fn blocker_refuses_to_uninstall_world_selected_and_world_sets() {
    // M28: soft blocker `!` against installed `@selected` (`@world`) -> UNSAT Blocker.
    let mut eco = EcoBuilder::new();
    eco.world(&["app-misc/app-target"]);
    eco.vdb("app-misc/app-target-1.0");
    eco.repo("app-misc/app-target-1.0");
    eco.repo("app-misc/blk-soft-world-1.0")
        .rdepend("!app-misc/app-target");

    // Package protected via `@world_sets` (custom set listed in `world_sets`).
    eco.config.sets.world_sets.push("desktop".into());
    eco.config
        .sets
        .custom
        .insert("desktop".into(), vec!["app-misc/set-member".into()]);
    eco.vdb("app-misc/set-member-1.0");
    eco.repo("app-misc/set-member-1.0");
    eco.repo("app-misc/blk-world-set-1.0")
        .rdepend("!app-misc/set-member");

    // Reverse blocker declared by installed `@world` package against new target.
    eco.vdb("app-misc/world-guard-1.0")
        .rdepend("!app-misc/forbidden-new");
    eco.world(&["app-misc/world-guard"]);
    eco.repo("app-misc/forbidden-new-1.0");

    let data = eco.build();

    let mut r_sel = req(&["app-misc/blk-soft-world"]);
    r_sel.oneshot = true;
    assert_blocker_unsat(
        &Engine::resolve_loaded(&data, &r_sel),
        &["!app-misc/app-target", "@world"],
    );

    let mut r_set = req(&["app-misc/blk-world-set"]);
    r_set.oneshot = true;
    assert_blocker_unsat(
        &Engine::resolve_loaded(&data, &r_set),
        &["!app-misc/set-member", "@desktop", "@world"],
    );

    let mut r_rev = req(&["app-misc/forbidden-new"]);
    r_rev.oneshot = true;
    assert_blocker_unsat(
        &Engine::resolve_loaded(&data, &r_rev),
        &["!app-misc/forbidden-new", "@world"],
    );
}

#[test]
fn blocker_hard_orphan_fails_while_soft_orphan_and_kept_rdep_are_handled_safely() {
    let mut eco = EcoBuilder::new();
    eco.vdb("app-misc/old-orphan-1.0");
    eco.repo("app-misc/old-orphan-1.0");
    eco.repo("app-misc/replaces-orphan-hard-1.0")
        .rdepend("!!app-misc/old-orphan");
    eco.repo("app-misc/replaces-orphan-soft-1.0")
        .rdepend("!app-misc/old-orphan");

    // Kept `@world` package depending unconditionally on `dev-libs/kept-dep`.
    eco.world(&["app-misc/kept-parent"]);
    eco.vdb("app-misc/kept-parent-1.0")
        .rdepend("dev-libs/kept-dep");
    eco.vdb("dev-libs/kept-dep-1.0");
    eco.repo("app-misc/breaks-parent-1.0")
        .rdepend("!dev-libs/kept-dep");

    // Kept `@world` package with `|| ( old-alt new-alt )` allows replacing `old-alt` with `new-alt`.
    eco.world(&["app-misc/flex-parent"]);
    eco.vdb("app-misc/flex-parent-1.0")
        .rdepend("|| ( dev-libs/old-alt dev-libs/new-alt )");
    eco.vdb("dev-libs/old-alt-1.0");
    eco.repo("dev-libs/new-alt-1.0")
        .rdepend("!dev-libs/old-alt");

    let data = eco.build();

    // M26: hard blocker `!!` on true orphan -> UNSAT Blocker (no silent uninstall).
    let mut r_hard = req(&["app-misc/replaces-orphan-hard"]);
    r_hard.oneshot = true;
    assert_blocker_unsat(
        &Engine::resolve_loaded(&data, &r_hard),
        &["!!app-misc/old-orphan", "cannot auto-uninstall"],
    );

    // M25: soft blocker `!` on true orphan -> PASS with `[uninstall]`.
    let mut r_soft = req(&["app-misc/replaces-orphan-soft"]);
    r_soft.oneshot = true;
    let plan_soft = Engine::resolve_loaded(&data, &r_soft);
    assert!(plan_soft.is_resolved(), "{:?}", plan_soft.conflict);
    assert_eq!(
        cpvs(&plan_soft),
        [
            "app-misc/replaces-orphan-soft-1.0",
            "app-misc/old-orphan-1.0"
        ]
    );
    assert_eq!(plan_soft.actions[1].kind, ActionKind::Uninstall);
    assert_eq!(plan_soft.blockers[0].kind, BlockerKind::Soft);

    // Soft blocker on non-world package required by kept `@world` parent -> UNSAT Blocker.
    let mut r_kept = req(&["app-misc/breaks-parent"]);
    r_kept.oneshot = true;
    assert_blocker_unsat(
        &Engine::resolve_loaded(&data, &r_kept),
        &["!dev-libs/kept-dep", "app-misc/kept-parent-1.0"],
    );

    // Soft blocker replacing one branch of a kept package's `|| ( old-alt new-alt )` -> PASS.
    let mut r_swap = req(&["dev-libs/new-alt"]);
    r_swap.oneshot = true;
    let plan_swap = Engine::resolve_loaded(&data, &r_swap);
    assert!(plan_swap.is_resolved(), "{:?}", plan_swap.conflict);
    assert_eq!(
        cpvs(&plan_swap),
        ["dev-libs/new-alt-1.0", "dev-libs/old-alt-1.0"]
    );
    assert_eq!(plan_swap.actions[1].kind, ActionKind::Uninstall);
}

#[test]
fn blocker_upgrade_replacements_and_any_of_backtracking_preserved() {
    let mut eco = EcoBuilder::new();
    eco.config.sets.system.push("app-misc/foo".into());
    eco.vdb("app-misc/foo-1.0");
    eco.repo("app-misc/foo-1.0");
    eco.repo("app-misc/foo-2.0");
    eco.repo("app-misc/hard-upgrader-1.0")
        .rdepend("!!<app-misc/foo-2.0 >=app-misc/foo-2.0");
    eco.repo("app-misc/soft-upgrader-1.0")
        .rdepend("!<app-misc/foo-2.0 app-misc/foo");

    // SAT backtracks `|| ( bad-branch safe-branch )` when `bad-branch` blocks `@system`.
    eco.config.sets.system.push("app-misc/core-sys".into());
    eco.vdb("app-misc/core-sys-1.0");
    eco.repo("app-misc/core-sys-1.0");
    eco.repo("app-misc/bad-branch-1.0")
        .rdepend("!!app-misc/core-sys");
    eco.repo("app-misc/safe-branch-1.0");
    eco.repo("app-misc/choice-top-1.0")
        .rdepend("|| ( app-misc/bad-branch app-misc/safe-branch )");

    let data = eco.build();

    let p_hard = Engine::resolve_loaded(&data, &req(&["app-misc/hard-upgrader"]));
    assert!(p_hard.is_resolved(), "{:?}", p_hard.conflict);
    assert_eq!(
        cpvs(&p_hard),
        ["app-misc/foo-2.0", "app-misc/hard-upgrader-1.0"]
    );
    assert_eq!(p_hard.actions[0].change, ChangeKind::Upgrade);
    assert!(
        p_hard
            .actions
            .iter()
            .all(|a| a.kind != ActionKind::Uninstall)
    );

    let p_soft = Engine::resolve_loaded(&data, &req(&["app-misc/soft-upgrader"]));
    assert!(p_soft.is_resolved(), "{:?}", p_soft.conflict);
    assert_eq!(
        cpvs(&p_soft),
        ["app-misc/foo-2.0", "app-misc/soft-upgrader-1.0"]
    );
    assert_eq!(p_soft.actions[0].change, ChangeKind::Upgrade);
    assert!(
        p_soft
            .actions
            .iter()
            .all(|a| a.kind != ActionKind::Uninstall)
    );

    let p_choice = Engine::resolve_loaded(&data, &req(&["app-misc/choice-top"]));
    assert!(p_choice.is_resolved(), "{:?}", p_choice.conflict);
    assert_eq!(
        cpvs(&p_choice),
        ["app-misc/safe-branch-1.0", "app-misc/choice-top-1.0"]
    );
}

#[test]
fn any_of_prefers_in_graph_pdepend_and_rdepend_on_fresh_and_emptytree() {
    // (1) M29 fresh install (empty VDB) with `PDEPEND="anyof-light"`:
    //     picks `anyof-light` ONLY, does NOT drag in `anyof-heavy`.
    let data_pdep = anyof_graph_ecosystem(false, true).build();
    let mut r_fresh = req(&["app-misc/anyof-top"]);
    r_fresh.oneshot = true;
    let plan_pdep = Engine::resolve_loaded(&data_pdep, &r_fresh);
    assert!(plan_pdep.is_resolved(), "{:?}", plan_pdep.conflict);
    let names = cpvs(&plan_pdep);
    assert_eq!(names.len(), 3, "{names:?}");
    assert!(names.contains(&"app-misc/anyof-light-1.0"));
    assert!(!names.contains(&"app-misc/anyof-heavy-1.0"));

    // (2) Transitive `RDEPEND` chain (`top -> mid -> light`, `top -> theme -> || ( heavy light )`):
    //     picks `anyof-light` ONLY, does NOT drag in `anyof-heavy`.
    let data_rdep = anyof_graph_ecosystem(false, false).build();
    let plan_rdep = Engine::resolve_loaded(&data_rdep, &r_fresh);
    assert!(plan_rdep.is_resolved(), "{:?}", plan_rdep.conflict);
    let names_rdep = cpvs(&plan_rdep);
    assert_eq!(names_rdep.len(), 4, "{names_rdep:?}");
    assert!(names_rdep.contains(&"app-misc/anyof-light-1.0"));
    assert!(!names_rdep.contains(&"app-misc/anyof-heavy-1.0"));

    // (3) `--emptytree` ignores VDB-installed `anyof-heavy` and picks in-graph `anyof-light`,
    //     while non-emptytree still prefers VDB-installed `anyof-heavy` (Tier 0).
    let data_vdb = anyof_graph_ecosystem(true, true).build();
    let mut r_empty = r_fresh.clone();
    r_empty.empty_tree = true;
    let plan_empty = Engine::resolve_loaded(&data_vdb, &r_empty);
    assert!(plan_empty.is_resolved(), "{:?}", plan_empty.conflict);
    let names_empty = cpvs(&plan_empty);
    assert!(names_empty.contains(&"app-misc/anyof-light-1.0"));
    assert!(
        !names_empty.contains(&"app-misc/anyof-heavy-1.0"),
        "expected --emptytree to avoid unpulled heavy branch: {names_empty:?}"
    );

    let plan_keep_vdb = Engine::resolve_loaded(&data_vdb, &r_fresh);
    assert!(plan_keep_vdb.is_resolved(), "{:?}", plan_keep_vdb.conflict);
    assert!(cpvs(&plan_keep_vdb).contains(&"app-misc/anyof-light-1.0"));
    assert!(!cpvs(&plan_keep_vdb).contains(&"app-misc/anyof-heavy-1.0"));
    // Without `--emptytree`, VDB-installed `anyof-heavy` wins Tier 0 for `anyof-theme`,
    // so `anyof-theme` has no planned action dependency on `anyof-light`, whereas under
    // `--emptytree`, `anyof-theme` picks in-graph `anyof-light` and depends on it directly.
    let theme_keep = plan_keep_vdb
        .actions
        .iter()
        .find(|a| a.cpv == "app-misc/anyof-theme-1.0")
        .unwrap();
    assert!(theme_keep.deps.is_empty(), "{:?}", theme_keep.deps);
    let theme_empty = plan_empty
        .actions
        .iter()
        .find(|a| a.cpv == "app-misc/anyof-theme-1.0")
        .unwrap();
    assert!(
        theme_empty
            .deps
            .iter()
            .any(|d| plan_empty.actions[d.target_index].cpv == "app-misc/anyof-light-1.0"),
        "{:?}",
        theme_empty.deps
    );

    // (4) Validity guard: if in-graph `anyof-light` does NOT satisfy the branch's
    //     USE/version constraint, `||` falls back to viable `anyof-heavy`.
    let mut eco_use = EcoBuilder::new();
    eco_use.repo("app-misc/anyof-heavy-1.0");
    eco_use.repo("app-misc/anyof-light-1.0").iuse("special");
    eco_use
        .repo("app-misc/anyof-theme-1.0")
        .rdepend("|| ( app-misc/anyof-heavy app-misc/anyof-light[special] )");
    eco_use
        .repo("app-misc/anyof-top-1.0")
        .rdepend("app-misc/anyof-theme")
        .pdepend("app-misc/anyof-light");
    let plan_fallback = Engine::resolve_loaded(&eco_use.build(), &r_fresh);
    assert!(plan_fallback.is_resolved(), "{:?}", plan_fallback.conflict);
    assert!(cpvs(&plan_fallback).contains(&"app-misc/anyof-heavy-1.0"));
}
