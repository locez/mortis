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
    r_hard.selection.oneshot = true;
    assert_blocker_unsat(
        &Engine::resolve_loaded(&data, &r_hard),
        &["!!app-misc/base-sys", "@system"],
    );

    let mut r_soft = req(&["app-misc/blk-soft-sys"]);
    r_soft.selection.oneshot = true;
    assert_blocker_unsat(
        &Engine::resolve_loaded(&data, &r_soft),
        &["!app-misc/base-sys", "@system"],
    );

    let mut r_prof = req(&["app-misc/blk-prof"]);
    r_prof.selection.oneshot = true;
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
    r_sel.selection.oneshot = true;
    assert_blocker_unsat(
        &Engine::resolve_loaded(&data, &r_sel),
        &["!app-misc/app-target", "@world"],
    );

    let mut r_set = req(&["app-misc/blk-world-set"]);
    r_set.selection.oneshot = true;
    assert_blocker_unsat(
        &Engine::resolve_loaded(&data, &r_set),
        &["!app-misc/set-member", "@desktop", "@world"],
    );

    let mut r_rev = req(&["app-misc/forbidden-new"]);
    r_rev.selection.oneshot = true;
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
    r_hard.selection.oneshot = true;
    assert_blocker_unsat(
        &Engine::resolve_loaded(&data, &r_hard),
        &["!!app-misc/old-orphan", "cannot auto-uninstall"],
    );

    // M25: soft blocker `!` on true orphan -> PASS with `[uninstall]`.
    let mut r_soft = req(&["app-misc/replaces-orphan-soft"]);
    r_soft.selection.oneshot = true;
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
    r_kept.selection.oneshot = true;
    assert_blocker_unsat(
        &Engine::resolve_loaded(&data, &r_kept),
        &["!dev-libs/kept-dep", "app-misc/kept-parent-1.0"],
    );

    // Soft blocker replacing one branch of a kept package's `|| ( old-alt new-alt )` -> PASS.
    let mut r_swap = req(&["dev-libs/new-alt"]);
    r_swap.selection.oneshot = true;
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
    r_fresh.selection.oneshot = true;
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
    r_empty.upgrade.empty_tree = true;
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

#[test]
fn any_of_prefers_in_graph_vdb_over_orphan_vdb_and_preserves_nested_blocker_tiers() {
    // (1) `virtual/secret-service` pattern: orphan VDB `gnome-keyring` (branch 0) vs
    //     in-graph VDB `kwallet-runtime[keyring]` (branch 1, pulled by `@world` `plasma-workspace`).
    let mut eco_ss = EcoBuilder::new();
    eco_ss.vdb("virtual/secret-service-0-r2").rdepend(
        "|| ( gnome-base/gnome-keyring >=kde-frameworks/kwallet-runtime-6.18.0[keyring] )",
    );
    eco_ss.repo("virtual/secret-service-0-r2").rdepend(
        "|| ( gnome-base/gnome-keyring >=kde-frameworks/kwallet-runtime-6.18.0[keyring] )",
    );
    eco_ss
        .binpkg("virtual/secret-service-0-r2", 1)
        .build_time(1_700_000_000)
        .rdepend(
            "|| ( gnome-base/gnome-keyring >=kde-frameworks/kwallet-runtime-6.18.0[keyring] )",
        );
    eco_ss
        .vdb("gnome-base/gnome-keyring-50.0")
        .build_time(1_700_000_000);
    eco_ss
        .repo("gnome-base/gnome-keyring-50.0")
        .rdepend("app-crypt/gcr");
    eco_ss
        .binpkg("gnome-base/gnome-keyring-50.0", 2)
        .build_time(1_700_000_900)
        .rdepend("app-crypt/gcr");
    eco_ss.repo("app-crypt/gcr-3.41.2-r2");
    eco_ss
        .binpkg("app-crypt/gcr-3.41.2-r2", 1)
        .build_time(1_700_000_900);
    eco_ss
        .vdb("kde-frameworks/kwallet-runtime-6.32.0")
        .iuse("+keyring")
        .use_flags(&["keyring"])
        .build_time(1_700_000_000);
    eco_ss
        .binpkg("kde-frameworks/kwallet-runtime-6.32.0", 1)
        .iuse("+keyring")
        .use_flags(&["keyring"])
        .build_time(1_700_000_000);
    eco_ss
        .vdb("kde-plasma/plasma-workspace-6.3.0")
        .rdepend("kde-frameworks/kwallet-runtime[keyring]")
        .build_time(1_700_000_000);
    eco_ss
        .binpkg("kde-plasma/plasma-workspace-6.3.0", 1)
        .rdepend("kde-frameworks/kwallet-runtime[keyring]")
        .build_time(1_700_000_000);
    eco_ss.world(&["virtual/secret-service", "kde-plasma/plasma-workspace"]);
    let data_ss = eco_ss.build();

    let mut r_world = req(&["@world"]);
    r_world.upgrade.update = true;
    r_world.upgrade.deep = true;
    r_world.upgrade.newuse = true;
    r_world.binpkg.usepkg = true;
    r_world.binpkg.usepkgonly = true;
    let p_world = Engine::resolve_loaded(&data_ss, &r_world);
    assert!(p_world.is_resolved(), "{:?}", p_world.conflict);
    assert!(
        p_world.actions.is_empty(),
        "in-graph kwallet-runtime (Tier 0) must beat orphan gnome-keyring (Tier 1): {:?}",
        cpvs(&p_world)
    );

    // Without `plasma-workspace` in the graph, neither branch is in-graph, so leftmost
    // VDB branch `gnome-keyring` (Tier 1) wins and pulls its rebuilt binpkg + `gcr`.
    let mut r_solo = r_world.clone();
    r_solo.targets = vec!["virtual/secret-service".into()];
    let p_solo = Engine::resolve_loaded(&data_ss, &r_solo);
    assert!(p_solo.is_resolved(), "{:?}", p_solo.conflict);
    let solo_cpvs = cpvs(&p_solo);
    assert!(
        solo_cpvs.contains(&"gnome-base/gnome-keyring-50.0")
            && solo_cpvs.contains(&"app-crypt/gcr-3.41.2-r2"),
        "expected leftmost VDB gnome-keyring when kwallet-runtime is not in graph: {solo_cpvs:?}"
    );

    // (2) `adwaita-icon-theme` pattern: orphan `gtk:4` vs in-graph `librsvg:2` (via `gtk+:3`).
    let mut eco_adw = EcoBuilder::new();
    eco_adw.vdb("gui-libs/gtk-4.22.0").slot("4");
    eco_adw.repo("gui-libs/gtk-4.22.1").slot("4");
    eco_adw.vdb("gnome-base/librsvg-2.50.0").slot("2");
    eco_adw.repo("gnome-base/librsvg-2.50.0").slot("2");
    eco_adw
        .vdb("x11-libs/gtk+-3.24.0")
        .slot("3")
        .rdepend(">=gnome-base/librsvg-2.48:2");
    eco_adw
        .repo("x11-libs/gtk+-3.24.0")
        .slot("3")
        .rdepend(">=gnome-base/librsvg-2.48:2");
    eco_adw
        .vdb("x11-themes/adwaita-icon-theme-50.0")
        .rdepend("|| ( >=gui-libs/gtk-4.22 >=gnome-base/librsvg-2.48:2 )");
    eco_adw
        .repo("x11-themes/adwaita-icon-theme-50.0")
        .rdepend("|| ( >=gui-libs/gtk-4.22 >=gnome-base/librsvg-2.48:2 )");
    eco_adw.world(&["x11-themes/adwaita-icon-theme", "x11-libs/gtk+:3"]);
    let mut r_adw = req(&["@world"]);
    r_adw.upgrade.update = true;
    r_adw.upgrade.deep = true;
    let p_adw = Engine::resolve_loaded(&eco_adw.build(), &r_adw);
    assert!(p_adw.is_resolved(), "{:?}", p_adw.conflict);
    assert!(
        p_adw.actions.is_empty(),
        "in-graph librsvg must beat orphan gtk:4 without pulling gtk-4.22.1: {:?}",
        cpvs(&p_adw)
    );

    // (3) Nested `AnyOf` + blocker-on-VDB tier cutoffs (shifted 0..=8):
    //     blocker branch (Tier 7) loses to viable branch (Tier 6), and nested orphan VDB
    //     (Tier 1) loses to in-graph VDB (Tier 0).
    let mut eco_nested = EcoBuilder::new();
    eco_nested.vdb("app-misc/installed-x-1.0");
    eco_nested.repo("app-misc/viable-y-1.0");
    eco_nested
        .repo("app-misc/nested-blk-1.0")
        .rdepend("|| ( || ( !app-misc/installed-x app-misc/nonexistent ) app-misc/viable-y )");
    let p_nblk = Engine::resolve_loaded(&eco_nested.build(), &req(&["app-misc/nested-blk"]));
    assert!(p_nblk.is_resolved(), "{:?}", p_nblk.conflict);
    assert!(
        !p_nblk
            .actions
            .iter()
            .any(|a| a.kind == ActionKind::Uninstall),
        "nested blocker branch must demote to Tier 7 behind viable branch: {:?}",
        p_nblk.actions
    );
    assert!(cpvs(&p_nblk).contains(&"app-misc/viable-y-1.0"));
}

fn overlapping_anyof_eco(bdepend: &str, enable_new: bool) -> EcoBuilder {
    let mut eco = EcoBuilder::new();
    eco.repo("app-misc/interp-1").slot("1");
    eco.repo("app-misc/interp-2").slot("2");
    eco.vdb("app-misc/interp-1").slot("1");

    eco.repo("app-misc/module-1").iuse("+old -new");
    if enable_new {
        eco.vdb("app-misc/module-1")
            .iuse("+old -new")
            .use_flags(&["new"]);
        eco.make_use("-old new");
    } else {
        eco.vdb("app-misc/module-1")
            .iuse("+old -new")
            .use_flags(&["old"]);
        eco.make_use("old -new");
    }

    eco.repo("app-misc/consumer-1").bdepend(bdepend);
    eco.vdb("app-misc/consumer-1").bdepend(bdepend);
    eco
}

/// Regression for issue #13 (`docs/COMPATIBILITY.md` §5): overlapping
/// `python-any-r1`-style `BDEPEND` `|| ( ... )` groups must reuse the installed
/// slot under `-1` when it satisfies both groups instead of pulling an unused
/// newer slot via Portage's `_overlap_dnf` + `minimize_slots` promotion quirk,
/// while still installing the newer slot when USE requires it or under `-uD`.
#[test]
fn overlapping_anyof_reuses_installed_slot_without_update() {
    let g1 = "|| ( app-misc/interp:2 app-misc/interp:1 )";
    let g2 = "|| ( ( app-misc/interp:2 app-misc/module[new] ) ( app-misc/interp:1 app-misc/module[old] ) )";
    let g1_then_g2 = format!("{g1} {g2}");
    let g2_then_g1 = format!("{g2} {g1}");

    // With `old` enabled and no `--update`, single groups and both overlapping
    // orders must only rebuild `consumer-1` without installing `interp:2`.
    for (label, bdepend) in [
        ("first-alone", g1),
        ("second-alone", g2),
        ("g1-then-g2", g1_then_g2.as_str()),
        ("g2-then-g1", g2_then_g1.as_str()),
    ] {
        let mut r = req(&["app-misc/consumer"]);
        r.selection.oneshot = true;
        let plan = Engine::resolve_loaded(&overlapping_anyof_eco(bdepend, false).build(), &r);
        assert!(plan.is_resolved(), "{label}: {:?}", plan.conflict);
        assert_eq!(
            cpvs(&plan),
            ["app-misc/consumer-1"],
            "{label}: must reuse installed interp:1 without pulling unused interp:2"
        );
    }

    // With `new` enabled instead of `old`, both orders must install `interp:2` `[NS]`.
    for (label, bdepend) in [
        ("g1-then-g2-new", g1_then_g2.as_str()),
        ("g2-then-g1-new", g2_then_g1.as_str()),
    ] {
        let mut r = req(&["app-misc/consumer"]);
        r.selection.oneshot = true;
        let plan = Engine::resolve_loaded(&overlapping_anyof_eco(bdepend, true).build(), &r);
        assert!(plan.is_resolved(), "{label}: {:?}", plan.conflict);
        assert_eq!(
            cpvs(&plan),
            ["app-misc/interp-2", "app-misc/consumer-1"],
            "{label}"
        );
        assert_eq!(plan.actions[0].change, ChangeKind::NewSlot, "{label}");
    }

    // With `-uD` (`want_update = true`), Portage parity stays intact and pulls `interp:2` `[NS]`.
    let mut r_ud = req(&["app-misc/consumer"]);
    r_ud.selection.oneshot = true;
    r_ud.upgrade.update = true;
    r_ud.upgrade.deep = true;
    let plan_ud = Engine::resolve_loaded(&overlapping_anyof_eco(&g1_then_g2, false).build(), &r_ud);
    assert!(plan_ud.is_resolved(), "{:?}", plan_ud.conflict);
    assert_eq!(cpvs(&plan_ud), ["app-misc/interp-2"]);
    assert_eq!(plan_ud.actions[0].change, ChangeKind::NewSlot);
}
