//! Wave 3 solver regression suite (`SOLVE-01..05`, `SOLVE-07`, D1/D3/D4):
//! - `SOLVE-01` / `SOLVE-02`: unified `ChoiceGroupKind::{AnyOf, MultiSlotAtom}`,
//!   depth/mode gating, `MultislotAtomRankKey` verified-viable ordering,
//!   nested `|| ()` non-evasion (`owner_kept` on `AnyOfBranch`), progress-cleared
//!   `evaded_groups` vs permanent `unsat_groups`, and UNSAT rendering (`atom`,
//!   never `one of (...)`) + `--autounmask-write`.
//! - `SOLVE-03..05`: warm `SolveEnv` + `SoundnessState` Layer-3A/3B convergence,
//!   single-emission `init_warnings`, and Layer-3B `--autounmask-write` parity.
//! - Layer 3B partial-`--emptytree` 2-round multi-dep bug fix (both `-e` and `-eD`).
//! - D3 new-slot rebuild guards (`--rebuild-if-new-slot=y` vs `=n`, exclusive
//!   new-slot chains guarded by `vdb_blockers + blocked_vdb_idxs`, non-blocking
//!   `:=` new-slot migration via `subslot_bindings + track_new_slots`, and
//!   `--complete-graph=n` unslotted multi-slot root target protection).
//! - D4 `_greedy_slots(..., blocker_lookahead=True)` verification for unslotted
//!   multi-slot root targets under soft (`!`) and hard (`!!`) blockers.
//! - D1 Layer-4B (`SOLVE-07`, `packages_with_invalid_use_config`) anti-downgrade
//!   guard, `--autounmask*` / `--binpkg-respect-use=y` `SkippedUpdate` surfacing,
//!   fixable `REQUIRED_USE` merging, and complete exclusion matrix.

mod common;

use std::path::PathBuf;

use common::{EcoBuilder, TempFsRoot, cpvs, req, write_vdb_pkg};
use mortis_plan::{ChangeKind, ConfigChange, ConflictReason, ResolveRequest};
use mortis_solver::{Engine, SolverData};

fn req_ud(targets: &[&str]) -> ResolveRequest {
    let mut r = req(targets);
    r.upgrade.update = true;
    r.upgrade.deep = true;
    r
}

fn apply_changes(data: &mut SolverData, changes: &[ConfigChange]) {
    for ch in changes {
        match ch {
            ConfigChange::Unmask { atom, .. } => {
                data.config.user_package_unmask.push(atom.clone());
            }
            ConfigChange::Keyword { atom, keyword, .. } => {
                data.config
                    .user_package_keywords
                    .push((atom.clone(), vec![keyword.clone()]));
            }
            ConfigChange::License { atom, licenses, .. } => {
                data.config
                    .user_package_license
                    .push((atom.clone(), licenses.clone()));
            }
            ConfigChange::Use { atom, flags, .. } => {
                data.config
                    .user_package_use
                    .push((atom.clone(), flags.clone()));
            }
        }
    }
}

/// Base ecosystem for D1 Layer-4B tests: `app-misc/consumer-1.0` requires
/// `dev-libs/lib[ssl]`, lower `dev-libs/lib-1.0` has `+ssl` (fixed-USE match),
/// higher visible unbuilt `dev-libs/lib-2.0` has `iuse="ssl"` (disabled by default).
fn d1_base_eco() -> EcoBuilder {
    let mut eco = EcoBuilder::new();
    eco.repo("dev-libs/lib-1.0").iuse("+ssl");
    eco.repo("dev-libs/lib-2.0").iuse("ssl");
    eco.repo("app-misc/consumer-1.0")
        .rdepend("dev-libs/lib[ssl]");
    eco
}

/// Base ecosystem for D4 multi-slot root blocker lookahead tests:
/// `dev-libs/foo-1.0:1` and `dev-libs/foo-2.0:2` both installed in VDB + repo.
fn d4_multislot_root_eco() -> EcoBuilder {
    let mut eco = EcoBuilder::new();
    eco.vdb("dev-libs/foo-1.0").slot("1");
    eco.vdb("dev-libs/foo-2.0").slot("2");
    eco.repo("dev-libs/foo-1.0").slot("1");
    eco.repo("dev-libs/foo-2.0").slot("2");
    eco.world(&["dev-libs/foo"]);
    eco
}

/// Base ecosystem for the Layer-3B partial-`--emptytree` 2-round multi-dep fix:
/// - Kept VDB `app-misc/keeper-1.0` (not targeted) has two distinct runtime deps
///   `=dev-libs/liba-1.0` and `=dev-libs/libb-1.0`, plus unrelated `dev-libs/libc`.
/// - Round 0 (`-e app-misc/target`): `driver-2.0` requires `=dev-libs/liba-2.0`,
///   breaking ONLY `keeper`'s first dep (`=dev-libs/liba-1.0`).
/// - Round 1: `keeper`'s first guard holds `liba` at `1.0`, forcing `driver-1.0`,
///   which depends on `dev-libs/libb` and upgrades `libb` `1.0 -> 2.0`, breaking
///   `keeper`'s second dep (`=dev-libs/libb-1.0`)!
/// - Round 2: both guards hold `liba-1.0` and `libb-1.0`, while `dev-libs/libc`
///   remains completely untouched outside the `--emptytree` target graph.
fn partial_emptytree_two_round_eco() -> EcoBuilder {
    let mut eco = EcoBuilder::new();
    eco.vdb("dev-libs/liba-1.0");
    eco.repo("dev-libs/liba-1.0");
    eco.repo("dev-libs/liba-2.0");

    eco.vdb("dev-libs/libb-1.0");
    eco.repo("dev-libs/libb-1.0");
    eco.repo("dev-libs/libb-2.0");

    eco.vdb("dev-libs/libc-1.0");
    eco.repo("dev-libs/libc-1.0");

    eco.vdb("app-misc/keeper-1.0")
        .rdepend("=dev-libs/liba-1.0 =dev-libs/libb-1.0 dev-libs/libc");
    eco.repo("app-misc/keeper-1.0")
        .rdepend("=dev-libs/liba-1.0 =dev-libs/libb-1.0 dev-libs/libc");

    eco.vdb("dev-libs/driver-1.0").rdepend("dev-libs/libb");
    eco.repo("dev-libs/driver-1.0").rdepend("dev-libs/libb");
    eco.repo("dev-libs/driver-2.0")
        .rdepend("=dev-libs/liba-2.0");

    eco.vdb("app-misc/target-1.0")
        .rdepend("dev-libs/liba dev-libs/driver");
    eco.repo("app-misc/target-1.0")
        .rdepend("dev-libs/liba dev-libs/driver");
    eco.world(&["app-misc/keeper", "app-misc/target"]);
    eco
}

// ---------------------------------------------------------------------------
// SOLVE-01 & SOLVE-02: ChoiceGroupKind::MultiSlotAtom + tighten_choice_groups
// ---------------------------------------------------------------------------

#[test]
fn solve01_multislot_atom_mode_and_finite_deep_gating() {
    let mut eco = EcoBuilder::new();
    eco.vdb("dev-libs/ms-1.0").slot("1");
    eco.repo("dev-libs/ms-1.0").slot("1");
    eco.repo("dev-libs/ms-2.0").slot("2");

    // Depth-1 package (`mid`) owns unslotted multi-slot dep `dev-libs/ms`.
    eco.vdb("app-misc/mid-1.0").rdepend("dev-libs/ms");
    eco.repo("app-misc/mid-1.0").rdepend("dev-libs/ms");

    // Depth-0 root target (`top`) depends on `mid`.
    eco.vdb("app-misc/top-1.0").rdepend("app-misc/mid");
    eco.repo("app-misc/top-1.0").rdepend("app-misc/mid");
    eco.world(&["app-misc/top"]);
    let data = eco.build();

    // (1) Non-update install keeps installed slot `ms:1` (Requirement::Union).
    let p_nonupdate = Engine::resolve_loaded(&data, &req(&["app-misc/mid"]));
    assert!(p_nonupdate.is_resolved(), "{:?}", p_nonupdate.conflict);
    assert!(
        !cpvs(&p_nonupdate).contains(&"dev-libs/ms-2.0"),
        "non-update mode must keep installed slot ms:1: {:?}",
        cpvs(&p_nonupdate)
    );

    // (2) Finite `--deep=1` on `top`: `mid` is at depth 1 (NOT `< 1`), so its
    //     dep `dev-libs/ms` must NOT emit `MultiSlotAtom` -> keeps `ms-1.0:1`.
    let mut r_d1 = req_ud(&["app-misc/top"]);
    r_d1.selection.oneshot = true;
    r_d1.upgrade.deep_limit = Some(1);
    let p_d1 = Engine::resolve_loaded(&data, &r_d1);
    assert!(p_d1.is_resolved(), "{:?}", p_d1.conflict);
    assert!(
        p_d1.actions.is_empty(),
        "--deep=1 must not upgrade depth-2 multi-slot dep ms: {:?}",
        cpvs(&p_d1)
    );

    // (3) Finite `--deep=2` on `top`: `mid` is at depth 1 (`< 2`), so it emits
    //     `MultiSlotAtom` and upgrades to `ms-2.0:2` [NS]!
    let mut r_d2 = req_ud(&["app-misc/top"]);
    r_d2.selection.oneshot = true;
    r_d2.upgrade.deep_limit = Some(2);
    let p_d2 = Engine::resolve_loaded(&data, &r_d2);
    assert!(p_d2.is_resolved(), "{:?}", p_d2.conflict);
    assert_eq!(cpvs(&p_d2), ["dev-libs/ms-2.0"]);
    assert_eq!(p_d2.actions[0].change, ChangeKind::NewSlot);

    // (4) `--emptytree` (even with `deep = false`) emits `MultiSlotAtom` and
    //     selects `ms-2.0:2`.
    let mut r_e = req(&["app-misc/top"]);
    r_e.selection.oneshot = true;
    r_e.upgrade.empty_tree = true;
    let p_e = Engine::resolve_loaded(&data, &r_e);
    assert!(p_e.is_resolved(), "{:?}", p_e.conflict);
    let got_e = cpvs(&p_e);
    assert!(
        got_e.contains(&"dev-libs/ms-2.0") && !got_e.contains(&"dev-libs/ms-1.0"),
        "-e must select ms-2.0:2: {got_e:?}"
    );

    // (5) Non-root `--exclude` (`highest_matching_vdb_excluded_slot`): excluding
    //     only `dev-libs/ms:1` leaves `dev-libs/ms:2` visible, yet keeping the
    //     highest matching VDB slot excluded must gate off `MultiSlotAtom`!
    let mut r_excl = req_ud(&["app-misc/top"]);
    r_excl.selection.oneshot = true;
    r_excl.selection.exclude = vec!["dev-libs/ms:1".into()];
    let p_excl = Engine::resolve_loaded(&data, &r_excl);
    assert!(p_excl.is_resolved(), "{:?}", p_excl.conflict);
    assert!(
        !cpvs(&p_excl).contains(&"dev-libs/ms-2.0"),
        "non-root --exclude must gate off MultiSlotAtom upgrade to ms-2.0: {:?}",
        cpvs(&p_excl)
    );

    // (6) `--changed-slot` on `MultiSlotAtom`: installed `ms-1.0` whose live
    //     same-CPV ebuild moved to slot `2` prioritizes slot `2`.
    let mut eco_cs = EcoBuilder::new();
    eco_cs.vdb("dev-libs/ms-1.0").slot("1");
    eco_cs.repo("dev-libs/ms-1.0").slot("2");
    eco_cs.repo("dev-libs/ms-0.9").slot("1");
    eco_cs.vdb("app-misc/mid-1.0").rdepend("dev-libs/ms:=");
    eco_cs.repo("app-misc/mid-1.0").rdepend("dev-libs/ms:=");
    eco_cs.world(&["app-misc/mid"]);
    let mut r_cs = req_ud(&["@world"]);
    r_cs.upgrade.changed_slot = true;
    let p_cs = Engine::resolve_loaded(&eco_cs.build(), &r_cs);
    assert!(p_cs.is_resolved(), "{:?}", p_cs.conflict);
    assert!(
        p_cs.actions
            .iter()
            .any(|a| a.cpv == "dev-libs/ms-1.0" && a.slot == "2"),
        "--changed-slot + := MultiSlotAtom must select moved slot 2: {:?}",
        p_cs.actions
    );
}

#[test]
fn solve02_nested_anyof_multislot_prevents_branch_flip_evasion_and_tightens_viable() {
    // (1) Outer `|| ( app-misc/primary app-misc/fallback )`: `primary` requires
    //     `dev-libs/tool` (multi-slot: `1.0:1` installed, `2.0:2` available) AND
    //     blocks `!dev-libs/tool:2` (so tightening `tool` to `:2` could only
    //     succeed by flipping the outer `||` to `fallback`).
    //     Because `AnyOfBranch` passes its own `SolvableId` as `owner_sid`,
    //     Layer 2A `owner_kept` MUST forbid flipping the outer `||` branch!
    let mut eco_no_flip = EcoBuilder::new();
    eco_no_flip.vdb("dev-libs/tool-1.0").slot("1");
    eco_no_flip.repo("dev-libs/tool-1.0").slot("1");
    eco_no_flip.repo("dev-libs/tool-2.0").slot("2");
    eco_no_flip
        .vdb("app-misc/primary-1.0")
        .rdepend("dev-libs/tool !dev-libs/tool:2");
    eco_no_flip
        .repo("app-misc/primary-1.0")
        .rdepend("dev-libs/tool !dev-libs/tool:2");
    eco_no_flip.repo("app-misc/fallback-1.0");
    eco_no_flip
        .vdb("app-misc/root-1.0")
        .rdepend("|| ( ( app-misc/primary dev-libs/tool ) app-misc/fallback )");
    eco_no_flip
        .repo("app-misc/root-1.0")
        .rdepend("|| ( ( app-misc/primary dev-libs/tool ) app-misc/fallback )");
    eco_no_flip.world(&["app-misc/root"]);

    let plan_no_flip = Engine::resolve_loaded(&eco_no_flip.build(), &req_ud(&["@world"]));
    assert!(plan_no_flip.is_resolved(), "{:?}", plan_no_flip.conflict);
    assert!(
        plan_no_flip.actions.is_empty(),
        "tightening MultiSlotAtom inside AnyOfBranch must NOT flip outer || () to fallback: {:?}",
        cpvs(&plan_no_flip)
    );

    // (2) When `primary` does NOT block `tool:2`, even if an earlier sibling
    //     decides `tool-1.0:1` first, unified `tighten_choice_groups` tightens
    //     the nested `MultiSlotAtom` to `tool-2.0:2` while keeping `primary`.
    let mut eco_ok = EcoBuilder::new();
    eco_ok.vdb("dev-libs/tool-1.0").slot("1");
    eco_ok.repo("dev-libs/tool-1.0").slot("1");
    eco_ok.repo("dev-libs/tool-2.0").slot("2");
    eco_ok.vdb("app-misc/primary-1.0");
    eco_ok.repo("app-misc/primary-1.0");
    eco_ok.repo("app-misc/fallback-1.0");
    eco_ok
        .vdb("app-misc/root-1.0")
        .rdepend("|| ( >=dev-libs/tool-2.0:2 >=dev-libs/tool-1.0:1 ) || ( ( app-misc/primary >=dev-libs/tool-1.0:* ) app-misc/fallback )");
    eco_ok
        .repo("app-misc/root-2.0")
        .rdepend("|| ( >=dev-libs/tool-2.0:2 >=dev-libs/tool-1.0:1 ) || ( ( app-misc/primary >=dev-libs/tool-1.0:* ) app-misc/fallback )");
    eco_ok.world(&["app-misc/root"]);

    let plan_ok = Engine::resolve_loaded(&eco_ok.build(), &req_ud(&["@world"]));
    assert!(plan_ok.is_resolved(), "{:?}", plan_ok.conflict);
    let got_ok = cpvs(&plan_ok);
    assert!(
        got_ok.contains(&"dev-libs/tool-2.0") && !got_ok.contains(&"app-misc/fallback-1.0"),
        "expected tool-2.0 tightened without flipping to fallback: {got_ok:?}"
    );

    // (3) `evaded_groups` progress-clearing: Group 1 (`tool` inside `|| ( a b )`)
    //     cannot tighten to `tool:2` while Group 2 still holds `c-1.0` (which
    //     blocks `!dev-libs/tool:2`), so Pass 0 evades by flipping `a -> b`
    //     (`!owner_kept` -> recorded in `evaded_groups`). Once Group 2 commits
    //     `c-2.0`, `evaded_groups` is cleared and Group 1 retries and tightens
    //     to `tool-2.0` while keeping `a`!
    let mut eco_evade = EcoBuilder::new();
    eco_evade.vdb("dev-libs/tool-1.0").slot("1");
    eco_evade.repo("dev-libs/tool-1.0").slot("1");
    eco_evade.repo("dev-libs/tool-2.0").slot("2");
    eco_evade.vdb("app-misc/a-1.0");
    eco_evade.repo("app-misc/a-1.0");
    eco_evade.repo("app-misc/b-1.0");
    eco_evade
        .vdb("app-misc/c-1.0")
        .slot("1")
        .rdepend("!dev-libs/tool:2");
    eco_evade
        .repo("app-misc/c-1.0")
        .slot("1")
        .rdepend("!dev-libs/tool:2");
    eco_evade.repo("app-misc/c-2.0").slot("2");
    eco_evade
        .vdb("app-misc/root-1.0")
        .rdepend("|| ( ( app-misc/a dev-libs/tool ) app-misc/b ) || ( app-misc/c:2 app-misc/c:1 )");
    eco_evade
        .repo("app-misc/root-1.0")
        .rdepend("|| ( ( app-misc/a dev-libs/tool ) app-misc/b ) || ( app-misc/c:2 app-misc/c:1 )");
    eco_evade.world(&["app-misc/root"]);

    let plan_evade = Engine::resolve_loaded(&eco_evade.build(), &req_ud(&["@world"]));
    assert!(plan_evade.is_resolved(), "{:?}", plan_evade.conflict);
    let got_evade = cpvs(&plan_evade);
    assert!(
        got_evade.contains(&"app-misc/c-2.0")
            && got_evade.contains(&"dev-libs/tool-2.0")
            && !got_evade.contains(&"app-misc/b-1.0"),
        "clearing evaded_groups after Group 2 commits c-2.0 must tighten tool-2.0 while keeping a: {got_evade:?}"
    );
}

#[test]
fn solve01_multislot_rank_demotes_unverified_binpkg_without_equiv_ebuild() {
    // Verified repo slot `dev-libs/foo-1.0:1` vs higher-slot local binpkg
    // `dev-libs/foo-2.0:2` with NO equivalent ebuild under `--usepkg`.
    // `MultislotAtomRankKey` (`has_verified_viable`) must prefer verified `:1`
    // over unverified `binpkg_no_equiv_ebuild` `:2`!
    let mut eco = EcoBuilder::new();
    eco.repo("dev-libs/foo-1.0").slot("1");
    eco.binpkg("dev-libs/foo-1.0", 1).slot("1");
    eco.binpkg("dev-libs/foo-2.0", 1).slot("2");
    eco.repo("app-misc/app-1.0").rdepend("dev-libs/foo");

    let mut r = req_ud(&["app-misc/app"]);
    r.selection.oneshot = true;
    r.binpkg.usepkg = true;
    let plan = Engine::resolve_loaded(&eco.build(), &r);
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    let got = cpvs(&plan);
    assert!(
        got.contains(&"dev-libs/foo-1.0") && !got.contains(&"dev-libs/foo-2.0"),
        "verified slot :1 must outrank unverified binpkg_no_equiv_ebuild slot :2: {got:?}"
    );
}

#[test]
fn solve01_multislot_unsat_renders_atom_never_one_of_and_autounmask_succeeds() {
    let mut eco = EcoBuilder::new();
    eco.repo("dev-libs/ms-1.0")
        .slot("1")
        .keywords("~amd64")
        .iuse("ssl");
    eco.repo("dev-libs/ms-2.0")
        .slot("2")
        .keywords("~amd64")
        .iuse("ssl");
    eco.repo("app-misc/app-1.0")
        .rdepend(">=dev-libs/ms-1.0[ssl]");

    let mut r = req_ud(&["app-misc/app"]);
    r.selection.oneshot = true;
    let mut data = eco.build();
    let plan = Engine::resolve_loaded(&data, &r);
    let conflict = plan.conflict.expect("expected UNSAT on MultiSlotAtom");

    // Rendering MUST strictly display the atom, NEVER `one of (...)`!
    assert!(
        !conflict.summary.contains("one of (")
            && !conflict.explanation.contains("one of (")
            && !conflict.hints.iter().any(|h| h.contains("one of (")),
        "MultiSlotAtom UNSAT must never render 'one of (...)': summary={:?} explanation={:?}",
        conflict.summary,
        conflict.explanation
    );
    assert!(
        conflict.summary.contains("dev-libs/ms") || conflict.explanation.contains("dev-libs/ms"),
        "MultiSlotAtom UNSAT should reference atom: summary={:?} explanation={:?}",
        conflict.summary,
        conflict.explanation
    );

    // `--autounmask-write` proposals must fix BOTH keyword + USE cleanly!
    assert!(
        conflict.is_purely_fixable(),
        "expected purely fixable MultiSlotAtom conflict: {conflict:?}"
    );
    assert!(
        conflict
            .config_changes
            .iter()
            .any(|c| matches!(c, ConfigChange::Keyword { atom, .. } if atom == "=dev-libs/ms-2.0")),
        "expected keyword fix for =dev-libs/ms-2.0: {:?}",
        conflict.config_changes
    );
    assert!(
        conflict.config_changes.iter().any(
            |c| matches!(c, ConfigChange::Use { atom, flags, .. } if atom == "=dev-libs/ms-2.0" && flags.contains(&"ssl".to_owned()))
        ),
        "expected USE fix for =dev-libs/ms-2.0: {:?}",
        conflict.config_changes
    );

    apply_changes(&mut data, &conflict.config_changes);
    let plan2 = Engine::resolve_loaded(&data, &r);
    assert!(plan2.is_resolved(), "{:?}", plan2.conflict);
    assert_eq!(cpvs(&plan2), ["dev-libs/ms-2.0", "app-misc/app-1.0"]);
}

// ---------------------------------------------------------------------------
// SOLVE-03..05: Warm SolveEnv + Layer 3A/3B + partial-emptytree 2-round fix
// ---------------------------------------------------------------------------

#[test]
fn solve03_layer3a_and_layer3b_preserve_single_init_warnings_and_autounmask() {
    // (1) Layer 3A unverified binpkg ban genuinely fires (`binpkg_ban_passes >= 1`):
    //     `dev-libs/lib-1.0` (visible repo ebuild) conflicts with `@world`'s
    //     `app-misc/blocker-1.0`, while `dev-libs/lib-2.0` is an unverified local
    //     binpkg (no equiv ebuild, valid deps). Layer 1 selects the demoted
    //     binpkg `lib-2.0` for `|| ( dev-libs/lib dev-libs/alt )`; Layer 3A sees
    //     `dev-libs/lib` has visible ebuild `lib-1.0`, bans `lib-2.0`, resets
    //     ONLY `SolverSession`, and Pass 2 cleanly selects `dev-libs/alt-1.0`!
    //     Meanwhile `@world`'s stale warning computed ONCE in Layer 0 `SolveEnv`
    //     must NEVER duplicate across Layer 3A resets.
    let mut eco = EcoBuilder::new();
    eco.repo("dev-libs/lib-1.0").rdepend("!app-misc/blocker");
    eco.binpkg("dev-libs/lib-2.0", 1); // no equiv ebuild, clean deps -> picked in Layer 1!
    eco.repo("dev-libs/alt-1.0");
    eco.repo("app-misc/blocker-1.0");
    eco.repo("app-misc/app-1.0")
        .rdepend("|| ( dev-libs/lib dev-libs/alt )");
    eco.world(&[
        "app-misc/app",
        "app-misc/blocker",
        "app-misc/stale-missing-pkg",
    ]);

    let mut r = req_ud(&["@world"]);
    r.binpkg.usepkg = true;
    let plan = Engine::resolve_loaded(&eco.build(), &r);
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    let got = cpvs(&plan);
    assert!(
        got.contains(&"dev-libs/alt-1.0") && !got.contains(&"dev-libs/lib-2.0"),
        "Layer 3A must ban unjustified lib-2.0 and fall back to alt-1.0: {got:?}"
    );
    let stale_warns = plan
        .warnings
        .iter()
        .filter(|w| w.contains("app-misc/stale-missing-pkg"))
        .count();
    assert_eq!(
        stale_warns, 1,
        "SolveEnv init_warnings must not duplicate across Layer-3A resets: {:?}",
        plan.warnings
    );

    // (2) Layer 3B `rdep_guard` pulls kept VDB package whose replacement needs
    //     a fixable keyword -> `--autounmask-write` still works cleanly!
    let mut eco_b = EcoBuilder::new();
    eco_b.vdb("dev-libs/core-1.0");
    eco_b.repo("dev-libs/core-1.0");
    eco_b.repo("dev-libs/core-2.0");
    eco_b
        .vdb("app-misc/keeper-1.0")
        .rdepend("=dev-libs/core-1.0");
    eco_b
        .repo("app-misc/keeper-1.0")
        .rdepend("=dev-libs/core-1.0");
    eco_b
        .repo("app-misc/keeper-2.0")
        .keywords("~amd64")
        .rdepend("=dev-libs/core-2.0");
    eco_b.world(&["app-misc/keeper"]);

    let mut r_b = req(&["=dev-libs/core-2.0"]);
    r_b.selection.oneshot = true;
    let mut data_b = eco_b.build();
    let p_b = Engine::resolve_loaded(&data_b, &r_b);
    let c_b = p_b
        .conflict
        .expect("expected fixable UNSAT after Layer 3B pulls keeper");
    assert!(c_b.is_purely_fixable(), "{c_b:?}");
    assert!(
        c_b.config_changes.iter().any(
            |c| matches!(c, ConfigChange::Keyword { atom, .. } if atom == "=app-misc/keeper-2.0")
        ),
        "Layer 3B must preserve autounmask keyword fix for keeper-2.0: {:?}",
        c_b.config_changes
    );
    apply_changes(&mut data_b, &c_b.config_changes);
    let p_b2 = Engine::resolve_loaded(&data_b, &r_b);
    assert!(p_b2.is_resolved(), "{:?}", p_b2.conflict);
    assert_eq!(cpvs(&p_b2), ["dev-libs/core-2.0", "app-misc/keeper-2.0"]);
}

#[test]
fn layer3b_partial_emptytree_catches_two_distinct_broken_deps_across_two_rounds() {
    let data = partial_emptytree_two_round_eco().build();

    // Test BOTH partial `-e` (`empty_tree=true, deep=false`) AND `-eD`
    // (`empty_tree=true, deep=true`)!
    for deep in [false, true] {
        let mut r = req(&["app-misc/target"]);
        r.selection.oneshot = true;
        r.upgrade.empty_tree = true;
        r.upgrade.deep = deep;
        let plan = Engine::resolve_loaded(&data, &r);
        assert!(plan.is_resolved(), "deep={deep}: {:?}", plan.conflict);
        let got = cpvs(&plan);
        assert!(
            got.contains(&"dev-libs/liba-1.0") && !got.contains(&"dev-libs/liba-2.0"),
            "deep={deep}: round 1 guard must hold liba at 1.0: {got:?}"
        );
        assert!(
            got.contains(&"dev-libs/libb-1.0") && !got.contains(&"dev-libs/libb-2.0"),
            "deep={deep}: round 2 guard must catch keeper's 2nd broken dep and hold libb at 1.0: {got:?}"
        );
        assert!(
            !got.contains(&"app-misc/keeper-1.0") && !got.contains(&"dev-libs/libc-1.0"),
            "deep={deep}: partial --emptytree must NOT drag kept keeper or its unrelated dep libc into merges: {got:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// D3: New-slot rebuild guards (`vdb_blockers + blocked_vdb_idxs` &
//     `subslot_bindings + track_new_slots`, `--rebuild-if-new-slot=y` vs `=n`)
// ---------------------------------------------------------------------------

#[test]
fn d3_complete_if_new_slot_exclusive_chain_and_nonblocking_slot() {
    // (1) Exclusive new slot (`libfoo:2` blocks `!dev-libs/libfoo:1`) with a
    //     3-package chain `top -> mid (:=) -> libfoo:1`:
    //     - `-uD @world` / `-uD1 top` with `--rebuild-if-new-slot=y` (default):
    //       installs `libfoo-2.0`, `[uninstall] libfoo-1.0`, rebuilds `mid-1.0`.
    //     - `--rebuild-if-new-slot=n`: 0 actions.
    //     - `-1 dev-libs/libfoo:2` (consumer not targeted): UNSAT Blocker.
    let mut eco = EcoBuilder::new();
    eco.vdb("dev-libs/libfoo-1.0").slot("1/1");
    eco.repo("dev-libs/libfoo-1.0").slot("1/1");
    eco.repo("dev-libs/libfoo-2.0")
        .slot("2/2")
        .rdepend("!dev-libs/libfoo:1");
    eco.vdb("app-misc/mid-1.0").rdepend("dev-libs/libfoo:1/1=");
    eco.repo("app-misc/mid-1.0").rdepend("dev-libs/libfoo:=");
    eco.vdb("app-misc/top-1.0").rdepend("app-misc/mid");
    eco.repo("app-misc/top-1.0").rdepend("app-misc/mid");
    eco.world(&["app-misc/top"]);
    let data = eco.build();

    for target in ["@world", "app-misc/top"] {
        let mut r_y = req_ud(&[target]);
        r_y.selection.oneshot = target != "@world";
        let p_y = Engine::resolve_loaded(&data, &r_y);
        assert!(p_y.is_resolved(), "target={target}: {:?}", p_y.conflict);
        let got_y = cpvs(&p_y);
        assert!(
            got_y.contains(&"dev-libs/libfoo-2.0") && got_y.contains(&"app-misc/mid-1.0"),
            "target={target}: expected libfoo-2.0 + mid-1.0 rebuild: {got_y:?}"
        );
        assert!(
            p_y.actions
                .iter()
                .any(|a| a.cpv == "dev-libs/libfoo-1.0" && a.change == ChangeKind::Uninstall),
            "target={target}: expected [uninstall] libfoo-1.0: {:?}",
            p_y.actions
        );

        let mut r_n = r_y.clone();
        r_n.upgrade.rebuild_if_new_slot = Some(false);
        let p_n = Engine::resolve_loaded(&data, &r_n);
        assert!(p_n.is_resolved(), "target={target} n: {:?}", p_n.conflict);
        assert!(
            p_n.actions.is_empty(),
            "target={target} --rebuild-if-new-slot=n must leave 0 actions: {:?}",
            cpvs(&p_n)
        );
    }

    let mut r_direct = req(&["dev-libs/libfoo:2"]);
    r_direct.selection.oneshot = true;
    let p_direct = Engine::resolve_loaded(&data, &r_direct);
    assert!(
        !p_direct.is_resolved(),
        "non-targeted -1 libfoo:2 must refuse breaking kept consumer mid-1.0"
    );
    assert_eq!(
        p_direct.conflict.as_ref().unwrap().reason,
        ConflictReason::Blocker
    );

    // (2) Non-blocking brand-new slot (`libbar:2` alongside `libbar:1`):
    //     `-1 dev-libs/libbar:2` installs ONLY `libbar-2.0` [NS] without
    //     spuriously rebuilding kept `consumer-1.0` (Portage `test_slot_abi.py`).
    let mut eco_nb = EcoBuilder::new();
    eco_nb.vdb("dev-libs/libbar-1.0").slot("1/1");
    eco_nb.repo("dev-libs/libbar-1.0").slot("1/1");
    eco_nb.repo("dev-libs/libbar-2.0").slot("2/2");
    eco_nb
        .vdb("app-misc/consumer-1.0")
        .rdepend("dev-libs/libbar:1/1=");
    eco_nb
        .repo("app-misc/consumer-1.0")
        .rdepend("dev-libs/libbar:=");
    eco_nb.world(&["app-misc/consumer"]);
    let mut r_nb = req(&["dev-libs/libbar:2"]);
    r_nb.selection.oneshot = true;
    let p_nb = Engine::resolve_loaded(&eco_nb.build(), &r_nb);
    assert!(p_nb.is_resolved(), "{:?}", p_nb.conflict);
    assert_eq!(cpvs(&p_nb), ["dev-libs/libbar-2.0"]);
    assert_eq!(p_nb.actions[0].change, ChangeKind::NewSlot);

    // (3) Layer-3B `rdep_guard` (`vdb_blockers + blocked_vdb_idxs`):
    //     `top-2.0` (preferred in BFS) depends on `mid`, so `mid` is in
    //     `required_graph_slots`, but `guard` blocks `top-2.0` so SAT keeps
    //     `top-1.0` (which does NOT depend on `mid`), leaving `mid-1.0` kept
    //     in VDB with `RDEPEND="dev-libs/libx:1/1="`. Under
    //     `--rebuild-if-new-slot=y`, `vdb_blockers` exempts rebuildable `mid-1.0`
    //     from static `ProtectedSlot(libx:1)` and Layer-3B `rdep_guard` catches
    //     `mid-1.0` via `blocked_vdb_idxs`, rebuilding `mid-1.0` onto `libx-2.0`
    //     (whereas `--rebuild-if-new-slot=n` keeps `ProtectedSlot(libx:1)` so
    //     blocker safety refuses breaking `mid-1.0`; non-mutually-exclusive `:=`
    //     new-slot migration is handled by `subslot_bindings + track_new_slots`).
    let mut eco_rg = EcoBuilder::new();
    eco_rg.vdb("dev-libs/libx-1.0").slot("1/1");
    eco_rg.repo("dev-libs/libx-1.0").slot("1/1");
    eco_rg
        .repo("dev-libs/libx-2.0")
        .slot("2/2")
        .rdepend("!dev-libs/libx:1");
    eco_rg.vdb("app-misc/mid-1.0").rdepend("dev-libs/libx:1/1=");
    eco_rg.repo("app-misc/mid-1.0").rdepend("dev-libs/libx:=");
    eco_rg.vdb("app-misc/top-1.0");
    eco_rg.repo("app-misc/top-1.0");
    eco_rg
        .repo("app-misc/top-2.0")
        .rdepend("app-misc/mid !app-misc/guard");
    eco_rg.vdb("app-misc/guard-1.0");
    eco_rg.repo("app-misc/guard-1.0");
    eco_rg.world(&["app-misc/guard"]);
    let data_rg = eco_rg.build();

    let mut r_rg_y = req_ud(&["app-misc/top", "dev-libs/libx:2", "app-misc/guard"]);
    r_rg_y.selection.oneshot = true;
    let p_rg_y = Engine::resolve_loaded(&data_rg, &r_rg_y);
    assert!(p_rg_y.is_resolved(), "{:?}", p_rg_y.conflict);
    assert!(
        cpvs(&p_rg_y).contains(&"app-misc/mid-1.0"),
        "vdb_blockers + blocked_vdb_idxs must catch kept mid-1.0 broken by blocked libx:1: {:?}",
        cpvs(&p_rg_y)
    );

    let mut r_rg_n = r_rg_y;
    r_rg_n.upgrade.rebuild_if_new_slot = Some(false);
    let p_rg_n = Engine::resolve_loaded(&data_rg, &r_rg_n);
    assert!(
        !p_rg_n.is_resolved(),
        "--rebuild-if-new-slot=n keeps ProtectedSlot(libx:1) so kept mid-1.0 is NOT rebuilt and blocker safety refuses breaking it"
    );
    // (4) Critical #1 regressions (`BLK-03` + `rdep_guard`):
    //     (a) `-uD @world` where `top-2.0` (blocked by `guard`) pulls `mid-1.0`
    //         (`RDEPEND="=dev-libs/libx-1.0"`, NOT rebuildable onto `libx-2.0`)
    //         in BFS: must hold back `libx-2.0` cleanly (zero Stage-B crash!).
    let mut eco_w = EcoBuilder::new();
    eco_w.vdb("dev-libs/libx-1.0").slot("1/1");
    eco_w.repo("dev-libs/libx-1.0").slot("1/1");
    eco_w
        .repo("dev-libs/libx-2.0")
        .slot("2/2")
        .rdepend("!dev-libs/libx:1");
    eco_w.vdb("app-misc/mid-1.0").rdepend("=dev-libs/libx-1.0");
    eco_w.repo("app-misc/mid-1.0").rdepend("=dev-libs/libx-1.0");
    eco_w.vdb("app-misc/top-1.0");
    eco_w.repo("app-misc/top-1.0");
    eco_w
        .repo("app-misc/top-2.0")
        .rdepend("app-misc/mid !app-misc/guard");
    eco_w.vdb("app-misc/guard-1.0");
    eco_w.repo("app-misc/guard-1.0");
    eco_w.world(&["app-misc/top", "app-misc/guard", "dev-libs/libx"]);
    let p_w = Engine::resolve_loaded(&eco_w.build(), &req_ud(&["@world"]));
    assert!(p_w.is_resolved(), "{:?}", p_w.conflict);
    assert!(
        p_w.actions.is_empty(),
        "-uD @world must hold back libx-2.0 when non-rebuildable mid-1.0 pins =libx-1.0: {:?}",
        p_w.actions
    );

    //     (b) Unslotted `-uD1 dev-libs/libx` with `--rebuild-if-new-slot=n` on
    //         `eco_rg`: must cleanly keep `libx-1.0` instead of crashing in Stage B!
    let mut r_unslotted_n = req_ud(&["app-misc/top", "dev-libs/libx", "app-misc/guard"]);
    r_unslotted_n.selection.oneshot = true;
    r_unslotted_n.upgrade.rebuild_if_new_slot = Some(false);
    let p_unslotted_n = Engine::resolve_loaded(&data_rg, &r_unslotted_n);
    assert!(
        p_unslotted_n.is_resolved(),
        "unslotted --rebuild-if-new-slot=n must keep libx-1.0 without Stage-B crash: {:?}",
        p_unslotted_n.conflict
    );
    assert!(
        !cpvs(&p_unslotted_n).contains(&"dev-libs/libx-2.0"),
        "must not merge libx-2.0 under --rebuild-if-new-slot=n: {:?}",
        cpvs(&p_unslotted_n)
    );
}

// ---------------------------------------------------------------------------
// D4: _greedy_slots(..., blocker_lookahead=True)
// ---------------------------------------------------------------------------

#[test]
fn d4_multislot_root_blocker_lookahead_soft_and_hard() {
    // (1) Soft `!dev-libs/foo:1` from brand-new slot `:3` drops `:1` cleanly
    //     under BOTH `-u @world` and CLI `-u1 dev-libs/foo`.
    let mut eco_s3 = d4_multislot_root_eco();
    eco_s3
        .repo("dev-libs/foo-3.0")
        .slot("3")
        .rdepend("!dev-libs/foo:1");
    let data_s3 = eco_s3.build();
    for (targets, oneshot) in [(&["@world"][..], false), (&["dev-libs/foo"][..], true)] {
        let mut r = req(targets);
        r.upgrade.update = true;
        r.selection.oneshot = oneshot;
        let plan = Engine::resolve_loaded(&data_s3, &r);
        assert!(
            plan.is_resolved(),
            "targets={targets:?}: {:?}",
            plan.conflict
        );
        assert!(
            plan.actions
                .iter()
                .any(|a| a.cpv == "dev-libs/foo-3.0" && a.change == ChangeKind::NewSlot),
            "targets={targets:?}: expected foo-3.0 [NS]: {:?}",
            plan.actions
        );
        assert!(
            plan.actions
                .iter()
                .any(|a| a.cpv == "dev-libs/foo-1.0" && a.change == ChangeKind::Uninstall),
            "targets={targets:?}: expected [uninstall] foo-1.0: {:?}",
            plan.actions
        );
    }

    // (2) Soft `!dev-libs/foo:1` from higher installed slot upgrade `foo-2.1:2`
    //     upgrades `:2` and cleanly uninstalls `:1`.
    let mut eco_s2 = d4_multislot_root_eco();
    eco_s2
        .repo("dev-libs/foo-2.1")
        .slot("2")
        .rdepend("!dev-libs/foo:1");
    let mut r_w = req(&["@world"]);
    r_w.upgrade.update = true;
    let p_s2 = Engine::resolve_loaded(&eco_s2.build(), &r_w);
    assert!(p_s2.is_resolved(), "{:?}", p_s2.conflict);
    assert!(p_s2.actions.iter().any(|a| a.cpv == "dev-libs/foo-2.1"));
    assert!(
        p_s2.actions
            .iter()
            .any(|a| a.cpv == "dev-libs/foo-1.0" && a.change == ChangeKind::Uninstall),
        "expected [uninstall] foo-1.0: {:?}",
        p_s2.actions
    );

    // (3) External `@world` package `app-misc/bar-2.0` softly blocks `!foo:1`:
    //     upgrades `bar-2.0` and cleanly uninstalls `foo-1.0:1` while keeping `:2`.
    let mut eco_ext = d4_multislot_root_eco();
    eco_ext.vdb("app-misc/bar-1.0");
    eco_ext.repo("app-misc/bar-1.0");
    eco_ext.repo("app-misc/bar-2.0").rdepend("!dev-libs/foo:1");
    eco_ext.world(&["app-misc/bar"]);
    let p_ext = Engine::resolve_loaded(&eco_ext.build(), &r_w);
    assert!(p_ext.is_resolved(), "{:?}", p_ext.conflict);
    assert!(p_ext.actions.iter().any(|a| a.cpv == "app-misc/bar-2.0"));
    assert!(
        p_ext
            .actions
            .iter()
            .any(|a| a.cpv == "dev-libs/foo-1.0" && a.change == ChangeKind::Uninstall),
        "external soft blocker must uninstall foo-1.0:1: {:?}",
        p_ext.actions
    );

    // (4) Reverse soft blocker on older slot upgrade (`foo-1.1:1` blocks
    //     `!dev-libs/foo:2`): keeps `foo-1.0:1` while upgrading `foo-2.1:2`.
    let mut eco_rev = d4_multislot_root_eco();
    eco_rev
        .repo("dev-libs/foo-1.1")
        .slot("1")
        .rdepend("!dev-libs/foo:2");
    eco_rev.repo("dev-libs/foo-2.1").slot("2");
    let p_rev = Engine::resolve_loaded(&eco_rev.build(), &r_w);
    assert!(p_rev.is_resolved(), "{:?}", p_rev.conflict);
    assert_eq!(cpvs(&p_rev), ["dev-libs/foo-2.1"]);

    // (5) Hard blocker `!!dev-libs/foo:1` (`BLK-02`/`BLK-03`): NEVER auto-uninstalls
    //     `foo-1.0:1` — unslotted `-u @world` holds back `foo-3.0:3`, and explicit
    //     `-1 dev-libs/foo:3` fails UNSAT `ConflictReason::Blocker`.
    let mut eco_hard = d4_multislot_root_eco();
    eco_hard
        .repo("dev-libs/foo-3.0")
        .slot("3")
        .rdepend("!!dev-libs/foo:1");
    let data_hard = eco_hard.build();

    let p_hard_u = Engine::resolve_loaded(&data_hard, &r_w);
    assert!(p_hard_u.is_resolved(), "{:?}", p_hard_u.conflict);
    assert!(
        p_hard_u.actions.is_empty(),
        "hard blocker !!foo:1 must hold back foo-3.0 instead of auto-uninstalling foo:1: {:?}",
        p_hard_u.actions
    );

    let mut r_hard_exp = req(&["dev-libs/foo:3"]);
    r_hard_exp.selection.oneshot = true;
    let p_hard_exp = Engine::resolve_loaded(&data_hard, &r_hard_exp);
    assert!(!p_hard_exp.is_resolved());
    assert_eq!(
        p_hard_exp.conflict.as_ref().unwrap().reason,
        ConflictReason::Blocker
    );
}

// ---------------------------------------------------------------------------
// D1 Layer-4B (SOLVE-07): packages_with_invalid_use_config anti-downgrade guard
// ---------------------------------------------------------------------------

#[test]
fn d1_invalid_use_guard_autounmask_vs_skipped_update_modes() {
    // Test BOTH fresh install (`!update`) AND `-uD`!
    for update_deep in [false, true] {
        let mut r = if update_deep {
            req_ud(&["app-misc/consumer"])
        } else {
            req(&["app-misc/consumer"])
        };
        r.selection.oneshot = true;

        // (1) Default `--autounmask=y --autounmask-use=y`: refuses silent
        //     downgrade to `lib-1.0`, emits `ConflictReason::UseConflict` +
        //     `ConfigChange::Use` for `=dev-libs/lib-2.0`.
        let mut data = d1_base_eco().build();
        let p_def = Engine::resolve_loaded(&data, &r);
        let conflict = p_def
            .conflict
            .expect("default autounmask must refuse silent downgrade");
        assert_eq!(conflict.reason, ConflictReason::UseConflict);
        assert!(conflict.is_purely_fixable(), "{conflict:?}");
        assert!(
            conflict.config_changes.iter().any(|c| matches!(
                c,
                ConfigChange::Use { atom, flags, .. }
                    if atom == "=dev-libs/lib-2.0" && flags == &vec!["ssl".to_owned()]
            )),
            "expected package.use proposal for =dev-libs/lib-2.0 ssl: {:?}",
            conflict.config_changes
        );

        // Applying the proposed USE change resolves cleanly to `lib-2.0`!
        apply_changes(&mut data, &conflict.config_changes);
        let p_fixed = Engine::resolve_loaded(&data, &r);
        assert!(p_fixed.is_resolved(), "{:?}", p_fixed.conflict);
        assert_eq!(
            cpvs(&p_fixed),
            ["dev-libs/lib-2.0", "app-misc/consumer-1.0"]
        );

        // (2) `--autounmask=n`, `--autounmask-use=n`, and explicit
        //     `--binpkg-respect-use=y`: keep valid fixed-USE plan (`lib-1.0`)
        //     AND surface highlighted `SkippedUpdate` (even when `!update`!).
        let base_data = d1_base_eco().build();
        let mut r_no_au = r.clone();
        r_no_au.autounmask.enabled = Some(false);
        let mut r_no_au_use = r.clone();
        r_no_au_use.autounmask.allow_use = Some(false);
        let mut r_binpkg_use = r.clone();
        r_binpkg_use.binpkg.binpkg_respect_use = Some(true);

        for (label, req_var) in [
            ("--autounmask=n", r_no_au),
            ("--autounmask-use=n", r_no_au_use),
            ("--binpkg-respect-use=y", r_binpkg_use),
        ] {
            let plan = Engine::resolve_loaded(&base_data, &req_var);
            assert!(
                plan.is_resolved(),
                "update_deep={update_deep} {label}: {:?}",
                plan.conflict
            );
            assert_eq!(cpvs(&plan), ["dev-libs/lib-1.0", "app-misc/consumer-1.0"]);
            assert!(
                plan.skipped_updates
                    .iter()
                    .any(|s| s.selected == "dev-libs/lib-1.0" && s.skipped == "dev-libs/lib-2.0"),
                "update_deep={update_deep} {label}: expected SkippedUpdate for lib-2.0: {:?}",
                plan.skipped_updates
            );
        }
    }
}

#[test]
fn d1_invalid_use_guard_combines_fixable_required_use() {
    let mut eco = EcoBuilder::new();
    eco.repo("dev-libs/lib-1.0").iuse("+ssl gnutls");
    eco.repo("dev-libs/lib-2.0")
        .iuse("ssl +gnutls")
        .required_use("^^ ( ssl gnutls )");
    eco.repo("app-misc/consumer-1.0")
        .rdepend("dev-libs/lib[ssl]");

    let r = req(&["app-misc/consumer"]);
    let mut data = eco.build();
    let conflict = Engine::resolve_loaded(&data, &r)
        .conflict
        .expect("expected D1 UseConflict with combined REQUIRED_USE flip");
    assert_eq!(conflict.reason, ConflictReason::UseConflict);
    assert!(conflict.is_purely_fixable(), "{conflict:?}");

    apply_changes(&mut data, &conflict.config_changes);
    let plan2 = Engine::resolve_loaded(&data, &r);
    assert!(plan2.is_resolved(), "{:?}", plan2.conflict);
    assert_eq!(cpvs(&plan2), ["dev-libs/lib-2.0", "app-misc/consumer-1.0"]);
}

#[test]
fn d1_invalid_use_guard_exclusion_matrix() {
    let assert_keeps_lib1 =
        |label: &str, eco: EcoBuilder, r: ResolveRequest, expect_lib1_merged: bool| {
            let plan = Engine::resolve_loaded(&eco.build(), &r);
            assert!(
                plan.is_resolved(),
                "{label}: D1 must NOT reject lower S: {:?}",
                plan.conflict
            );
            let got = cpvs(&plan);
            assert!(
                !got.contains(&"dev-libs/lib-2.0"),
                "{label}: must not select lib-2.0: {got:?}"
            );
            if expect_lib1_merged {
                assert!(
                    got.contains(&"dev-libs/lib-1.0"),
                    "{label}: expected lib-1.0 selected: {got:?}"
                );
            }
            assert!(
                !plan
                    .skipped_updates
                    .iter()
                    .any(|s| s.skipped == "dev-libs/lib-2.0"
                        && s.reason.contains("USE configuration")),
                "{label}: must not emit D1 USE SkippedUpdate: {:?}",
                plan.skipped_updates
            );
        };

    // 1. `--usepkgonly`
    {
        let mut eco = d1_base_eco();
        eco.binpkg("dev-libs/lib-1.0", 1)
            .iuse("+ssl")
            .use_flags(&["ssl"]);
        eco.binpkg("app-misc/consumer-1.0", 1)
            .rdepend("dev-libs/lib[ssl]");
        let mut r = req(&["app-misc/consumer"]);
        r.binpkg.usepkg = true;
        r.binpkg.usepkgonly = true;
        assert_keeps_lib1("usepkgonly", eco, r, true);
    }

    // 2. Kept VDB when `!prefers_upgrade_ver()` (non-update install of consumer)
    {
        let mut eco = d1_base_eco();
        eco.vdb("dev-libs/lib-1.0").iuse("+ssl").use_flags(&["ssl"]);
        assert_keeps_lib1(
            "kept-vdb-non-update",
            eco,
            req(&["app-misc/consumer"]),
            false,
        );
    }

    // 3. Missing IUSE on `H` (uncovered by USE-dep default)
    {
        let mut eco = EcoBuilder::new();
        eco.repo("dev-libs/lib-1.0").iuse("+ssl");
        eco.repo("dev-libs/lib-2.0"); // no `ssl` in IUSE!
        eco.repo("app-misc/consumer-1.0")
            .rdepend("dev-libs/lib[ssl]");
        assert_keeps_lib1("missing-iuse", eco, req(&["app-misc/consumer"]), true);
    }

    // 4. `use.mask` blocking required `+ssl` on `H`
    {
        let mut eco = d1_base_eco();
        eco.config.profiles[0]
            .package_use_mask
            .push(("=dev-libs/lib-2.0".into(), vec!["ssl".into()]));
        assert_keeps_lib1("use-mask", eco, req(&["app-misc/consumer"]), true);
    }

    // 5. `use.force` blocking required `-ssl` on `H`
    {
        let mut eco = EcoBuilder::new();
        eco.repo("dev-libs/lib-1.0").iuse("ssl");
        eco.repo("dev-libs/lib-2.0").iuse("+ssl");
        eco.repo("app-misc/consumer-1.0")
            .rdepend("dev-libs/lib[-ssl]");
        eco.config.profiles[0]
            .package_use_force
            .push(("=dev-libs/lib-2.0".into(), vec!["ssl".into()]));
        assert_keeps_lib1("use-force", eco, req(&["app-misc/consumer"]), true);
    }

    // 6. Contradictory required USE polarity on `H`: `lib-1.0` lacks `ssl` in
    //    IUSE (satisfying BOTH `[ssl(+)]` and `[-ssl(-)]`), whereas `lib-2.0`
    //    declares `ssl` in IUSE and faces contradictory `+ssl` AND `-ssl`!
    {
        let mut eco_contra = EcoBuilder::new();
        eco_contra.repo("dev-libs/lib-1.0");
        eco_contra.repo("dev-libs/lib-2.0").iuse("ssl");
        eco_contra
            .repo("app-misc/consumer-1.0")
            .rdepend("dev-libs/lib[ssl(+)] dev-libs/lib[-ssl(-)]");
        assert_keeps_lib1(
            "contradictory-use",
            eco_contra,
            req(&["app-misc/consumer"]),
            true,
        );
    }

    // 7a. `package.mask` on `H`
    {
        let mut eco = d1_base_eco();
        eco.config
            .user_package_mask
            .push("=dev-libs/lib-2.0".into());
        assert_keeps_lib1("package-mask", eco, req(&["app-misc/consumer"]), true);
    }

    // 7b. Unaccepted `~amd64` keyword on `H`
    {
        let mut eco = d1_base_eco();
        eco.repos[1].keywords = mortis_pms::parse_keywords("~amd64").unwrap();
        assert_keeps_lib1("unkeyworded", eco, req(&["app-misc/consumer"]), true);
    }

    // 7c. Conditional unaccepted license under post-flip USE (`ssl? ( Proprietary-EULA )`)
    {
        let mut eco = d1_base_eco();
        eco.repos[1].license = "MIT ssl? ( Proprietary-EULA )".into();
        assert_keeps_lib1(
            "post-flip-unaccepted-license",
            eco,
            req(&["app-misc/consumer"]),
            true,
        );
    }

    // 8. Unfixable `REQUIRED_USE` (`ssl? ( masked_flag )`)
    {
        let mut eco = d1_base_eco();
        eco.repos[1].iuse = mortis_pms::parse_iuse("ssl secret").unwrap();
        eco.repos[1].required_use = "ssl? ( secret )".into();
        eco.config.profiles[0].use_mask.push("secret".into());
        assert_keeps_lib1(
            "unfixable-required-use",
            eco,
            req(&["app-misc/consumer"]),
            true,
        );
    }

    // 9a. Active forward blocker (`H` blocks `consumer`)
    {
        let mut eco = d1_base_eco();
        eco.repos[1].rdepend = "!app-misc/consumer".into();
        assert_keeps_lib1("forward-blocker", eco, req(&["app-misc/consumer"]), true);
    }

    // 9b. Active reverse blocker (`consumer` blocks `>=dev-libs/lib-2.0`)
    {
        let mut eco = d1_base_eco();
        eco.repos[2].rdepend = "dev-libs/lib[ssl] !>=dev-libs/lib-2.0".into();
        assert_keeps_lib1("reverse-blocker", eco, req(&["app-misc/consumer"]), true);
    }

    // 10a. Unrebuildable kept-VDB sub-slot holdback (orphaned `keeper-1.0`
    //      with NO repo ebuild binds `lib:0/1=`, `H` is `0/2`)
    {
        let mut eco = EcoBuilder::new();
        eco.vdb("dev-libs/lib-1.0")
            .slot("0/1")
            .iuse("+ssl")
            .use_flags(&["ssl"]);
        eco.repo("dev-libs/lib-1.0").slot("0/1").iuse("+ssl");
        eco.repo("dev-libs/lib-2.0").slot("0/2").iuse("ssl");
        eco.vdb("app-misc/keeper-1.0").rdepend("dev-libs/lib:0/1=");
        eco.repo("app-misc/consumer-1.0")
            .rdepend("dev-libs/lib[ssl]");
        eco.world(&["app-misc/keeper"]);
        assert_keeps_lib1(
            "orphan-subslot-holdback",
            eco,
            req_ud(&["app-misc/consumer"]),
            false,
        );
    }

    // 10b. `--exclude`d kept-VDB sub-slot holdback (`keeper-1.0` has repo `:=`
    //      ebuild, but `--exclude app-misc/keeper` forbids rebuilding it)
    {
        let mut eco = EcoBuilder::new();
        eco.vdb("dev-libs/lib-1.0")
            .slot("0/1")
            .iuse("+ssl")
            .use_flags(&["ssl"]);
        eco.repo("dev-libs/lib-1.0").slot("0/1").iuse("+ssl");
        eco.repo("dev-libs/lib-2.0").slot("0/2").iuse("ssl");
        eco.vdb("app-misc/keeper-1.0").rdepend("dev-libs/lib:0/1=");
        eco.repo("app-misc/keeper-1.0").rdepend("dev-libs/lib:=");
        eco.repo("app-misc/consumer-1.0")
            .rdepend("dev-libs/lib[ssl]");
        eco.world(&["app-misc/keeper"]);
        let mut r = req_ud(&["app-misc/consumer"]);
        r.selection.exclude = vec!["app-misc/keeper".into()];
        assert_keeps_lib1("excluded-subslot-holdback", eco, r, false);
    }

    // 10c. Unselected kept-VDB USE-dep holdback (Critical #3): `keeper-1.0`
    //      (not in `solved`) requires `dev-libs/lib[bar]`, while `lib-2.0`
    //      dropped `bar` -> D1 MUST NOT trigger an autounmask loop!
    {
        let mut eco = EcoBuilder::new();
        eco.vdb("dev-libs/lib-1.0")
            .iuse("+ssl +bar")
            .use_flags(&["ssl", "bar"]);
        eco.repo("dev-libs/lib-1.0").iuse("+ssl +bar");
        eco.repo("dev-libs/lib-2.0").iuse("ssl");
        eco.vdb("app-misc/keeper-1.0").rdepend("dev-libs/lib[bar]");
        eco.repo("app-misc/keeper-1.0").rdepend("dev-libs/lib[bar]");
        eco.repo("app-misc/consumer-1.0")
            .rdepend("dev-libs/lib[ssl]");
        let mut r = req(&["app-misc/consumer"]);
        r.upgrade.update = true;
        r.upgrade.deep = true;
        assert_keeps_lib1("unselected-vdb-use-holdback", eco, r, false);
    }

    // 10d. Unselected kept-VDB `AnyOf` holdback (Critical #3): `keeper-1.0`
    //      requires `|| ( =dev-libs/lib-1.0 dev-libs/uninstalled-alt )`.
    {
        let mut eco = EcoBuilder::new();
        eco.vdb("dev-libs/lib-1.0").iuse("+ssl").use_flags(&["ssl"]);
        eco.repo("dev-libs/lib-1.0").iuse("+ssl");
        eco.repo("dev-libs/lib-2.0").iuse("ssl");
        eco.vdb("app-misc/keeper-1.0")
            .rdepend("|| ( =dev-libs/lib-1.0 dev-libs/uninstalled-alt )");
        eco.repo("app-misc/consumer-1.0")
            .rdepend("dev-libs/lib[ssl]");
        let mut r = req(&["app-misc/consumer"]);
        r.upgrade.update = true;
        r.upgrade.deep = true;
        assert_keeps_lib1("unselected-vdb-anyof-holdback", eco, r, false);
    }

    // 12c. Direct dep backed ONLY by unjustified `binpkg_no_equiv_ebuild`
    //      (Major #5B / VIS-09): `lib-2.0` needs `ssl? ( dev-libs/sub )`;
    //      `sub-1.0` is a visible repo ebuild (so `atom_has_visible_ebuild` is
    //      true!) whose deferred `REQUIRED_USE="a"` fails, while `sub-2.0` is
    //      an unverified local binpkg with NO equiv ebuild -> `VIS-09` must
    //      NOT let `sub-2.0` validate `lib-2.0`!
    {
        let mut eco = d1_base_eco();
        eco.repos[1].rdepend = "ssl? ( dev-libs/sub )".into();
        eco.repo("dev-libs/sub-1.0").iuse("a").required_use("a");
        eco.binpkg("dev-libs/sub-2.0", 1);
        let mut r = req(&["app-misc/consumer"]);
        r.binpkg.usepkg = true;
        assert_keeps_lib1("unverified-binpkg-direct-dep", eco, r, true);
    }

    // 11a. Explicit target version pin (`=dev-libs/lib-1.0`)
    {
        let eco = d1_base_eco();
        assert_keeps_lib1(
            "explicit-ver-pin",
            eco,
            req(&["=dev-libs/lib-1.0", "app-misc/consumer"]),
            true,
        );
    }

    // 11b. Explicit target repo pin (`dev-libs/lib::overlay`)
    {
        let mut eco = EcoBuilder::new();
        eco.add_repo_cfg("overlay", PathBuf::from("/nonexistent/repo/overlay"), 10);
        eco.repo("dev-libs/lib-1.0")
            .repo_name("overlay")
            .iuse("+ssl");
        eco.repo("dev-libs/lib-2.0").iuse("ssl"); // in ::gentoo, not ::overlay
        eco.repo("app-misc/consumer-1.0")
            .rdepend("dev-libs/lib[ssl]");
        assert_keeps_lib1(
            "explicit-repo-pin",
            eco,
            req(&["dev-libs/lib::overlay", "app-misc/consumer"]),
            true,
        );
    }

    // 12a. Unsatisfiable post-flip conditional direct dep (`ssl? ( dev-libs/missing )`)
    {
        let mut eco = d1_base_eco();
        eco.repos[1].rdepend = "ssl? ( dev-libs/missing-dep )".into();
        assert_keeps_lib1(
            "post-flip-unsat-rdepend",
            eco,
            req(&["app-misc/consumer"]),
            true,
        );
    }

    // 12b. Cross-root `BROOT` missing `BDEPEND` under post-flip USE
    {
        let broot_dir = TempFsRoot::new("d1-broot");
        let target_dir = TempFsRoot::new("d1-target");
        // Populate an unrelated package in BROOT so BROOT VDB loads cleanly,
        // without `dev-build/host-tool`.
        write_vdb_pkg(broot_dir.path(), "app-misc", "dummy-1.0", "0", "");

        let mut eco = d1_base_eco();
        eco.config.root = target_dir.path().to_path_buf();
        eco.config.broot = Some(broot_dir.path().to_path_buf());
        eco.repos[1].bdepend = "ssl? ( dev-build/host-tool )".into();
        assert_keeps_lib1(
            "cross-root-missing-bdepend",
            eco,
            req(&["app-misc/consumer"]),
            true,
        );
    }
}

#[test]
fn d1_rebuildable_subslot_consumer_still_triggers_d1_and_contradictory_hit_isolated() {
    // (1) Critical #2: Rebuildable unselected `:=` VDB consumer (`keeper-1.0`
    //     has VDB `dev-libs/lib:0/1=`, repo `dev-libs/lib:=`) MUST NOT suppress
    //     D1 on a sub-slot-bumped library upgrade `lib-1.0:0/1 -> lib-2.0:0/2`!
    let mut eco = EcoBuilder::new();
    eco.vdb("dev-libs/lib-1.0")
        .slot("0/1")
        .iuse("+ssl")
        .use_flags(&["ssl"]);
    eco.repo("dev-libs/lib-1.0").slot("0/1").iuse("+ssl");
    eco.repo("dev-libs/lib-2.0").slot("0/2").iuse("ssl");
    eco.vdb("app-misc/keeper-1.0").rdepend("dev-libs/lib:0/1=");
    eco.repo("app-misc/keeper-1.0").rdepend("dev-libs/lib:=");
    eco.repo("app-misc/consumer-1.0")
        .rdepend("dev-libs/lib[ssl]");
    eco.world(&["app-misc/keeper"]);

    let r = req_ud(&["app-misc/consumer"]);
    let mut data = eco.build();
    let conflict = Engine::resolve_loaded(&data, &r)
        .conflict
        .expect("rebuildable := consumer must NOT suppress D1 on sub-slot-bumped lib-2.0");
    assert_eq!(conflict.reason, ConflictReason::UseConflict);
    assert!(conflict.is_purely_fixable(), "{conflict:?}");
    assert!(conflict.config_changes.iter().any(|c| matches!(
        c,
        ConfigChange::Use { atom, flags, .. }
            if atom == "=dev-libs/lib-2.0" && flags == &vec!["ssl".to_owned()]
    )));

    apply_changes(&mut data, &conflict.config_changes);
    let plan2 = Engine::resolve_loaded(&data, &r);
    assert!(plan2.is_resolved(), "{:?}", plan2.conflict);
    let got2 = cpvs(&plan2);
    assert!(
        got2.contains(&"dev-libs/lib-2.0") && got2.contains(&"app-misc/keeper-1.0"),
        "applying D1 fix must upgrade lib-2.0:0/2 and rebuild keeper-1.0: {got2:?}"
    );

    // (2) Should Fix 4: Genuine `hit_is_sibling_consistent` filtering +
    //     fallback from rejected `H_high` to compatible `H_mid`.
    //     Under `--autounmask-unrestricted-atoms=y`, `pkg-2.0:1` is latest
    //     overall (tied with `pkg-2.0:2::overlay`), so `evaluate_higher_candidate`
    //     genuinely succeeds and proposes unslotted `>=dev-libs/pkg-2.0 flag`,
    //     which collides with selected `pkg-2.0:2[-flag]` and is rejected by
    //     `hit_is_sibling_consistent` — preserving unrelated `dev-libs/good-2.0`
    //     under both `--autounmask=y` and `--autounmask=n`.
    let mut eco_c = EcoBuilder::new();
    eco_c.add_repo_cfg("overlay", PathBuf::from("/nonexistent/repo/overlay"), 10);
    eco_c.repo("dev-libs/good-1.0").iuse("+ssl");
    eco_c.repo("dev-libs/good-2.0").iuse("ssl");
    eco_c.repo("dev-libs/pkg-1.0").slot("1").iuse("+flag");
    eco_c.repo("dev-libs/pkg-2.0").slot("1").iuse("flag");
    eco_c
        .repo("dev-libs/pkg-2.0")
        .repo_name("overlay")
        .slot("2")
        .iuse("flag");
    eco_c
        .repo("app-misc/app-1.0")
        .rdepend("dev-libs/good[ssl] dev-libs/pkg:1[flag] dev-libs/pkg:2[-flag]");
    let data_c = eco_c.build();

    let mut r_unr = req(&["app-misc/app"]);
    r_unr.autounmask.unrestricted_atoms = Some(true);
    let c_au = Engine::resolve_loaded(&data_c, &r_unr)
        .conflict
        .expect("valid D1 hit on good-2.0 must survive alongside sibling-inconsistent pkg-2.0:1");
    assert_eq!(c_au.reason, ConflictReason::UseConflict);
    assert!(
        c_au.config_changes.iter().any(
            |c| matches!(c, ConfigChange::Use { atom, .. } if atom.contains("dev-libs/good-2.0"))
        ),
        "valid good-2.0 USE fix must survive: {:?}",
        c_au.config_changes
    );
    assert!(
        !c_au
            .config_changes
            .iter()
            .any(|c| matches!(c, ConfigChange::Use { atom, .. } if atom.contains("dev-libs/pkg"))),
        "sibling-inconsistent pkg-2.0:1 must be filtered out: {:?}",
        c_au.config_changes
    );

    let mut r_no_au = r_unr.clone();
    r_no_au.autounmask.enabled = Some(false);
    let p_no_au = Engine::resolve_loaded(&data_c, &r_no_au);
    assert!(p_no_au.is_resolved(), "{:?}", p_no_au.conflict);
    assert!(
        p_no_au
            .skipped_updates
            .iter()
            .any(|s| s.skipped == "dev-libs/good-2.0"),
        "expected SkippedUpdate for good-2.0: {:?}",
        p_no_au.skipped_updates
    );
    assert!(
        !p_no_au
            .skipped_updates
            .iter()
            .any(|s| s.skipped == "dev-libs/pkg-2.0"),
        "sibling-inconsistent pkg-2.0:1 must NEVER emit a bogus SkippedUpdate: {:?}",
        p_no_au.skipped_updates
    );

    // (3) Should Fix 4 fallback: when `H_high` (`pkg-2.0:1`, `>=dev-libs/pkg-2.0 flag`)
    //     fails `hit_is_sibling_consistent`, D1 continues searching `higher` and
    //     falls back to compatible `H_mid` (`pkg-1.5:1`, `=dev-libs/pkg-1.5 flag`).
    let mut eco_fb = EcoBuilder::new();
    eco_fb.add_repo_cfg("overlay", PathBuf::from("/nonexistent/repo/overlay"), 10);
    eco_fb.repo("dev-libs/pkg-1.0").slot("1").iuse("+flag");
    eco_fb.repo("dev-libs/pkg-1.5").slot("1").iuse("flag");
    eco_fb.repo("dev-libs/pkg-2.0").slot("1").iuse("flag");
    eco_fb
        .repo("dev-libs/pkg-2.0")
        .repo_name("overlay")
        .slot("2")
        .iuse("flag");
    eco_fb
        .repo("app-misc/app-1.0")
        .rdepend("dev-libs/pkg:1[flag] dev-libs/pkg:2[-flag]");
    let mut data_fb = eco_fb.build();
    let c_fb = Engine::resolve_loaded(&data_fb, &r_unr)
        .conflict
        .expect("D1 must fall back from rejected H_high pkg-2.0:1 to compatible H_mid pkg-1.5:1");
    assert_eq!(c_fb.reason, ConflictReason::UseConflict);
    assert!(
        c_fb.config_changes.iter().any(|c| matches!(
            c,
            ConfigChange::Use { atom, flags, .. }
                if atom == "=dev-libs/pkg-1.5" && flags == &vec!["flag".to_owned()]
        )),
        "expected fallback fix =dev-libs/pkg-1.5 flag: {:?}",
        c_fb.config_changes
    );
    apply_changes(&mut data_fb, &c_fb.config_changes);
    let p_fb = Engine::resolve_loaded(&data_fb, &r_unr);
    assert!(p_fb.is_resolved(), "{:?}", p_fb.conflict);
    let got_fb = cpvs(&p_fb);
    assert!(
        got_fb.contains(&"dev-libs/pkg-1.5") && got_fb.contains(&"dev-libs/pkg-2.0"),
        "applying H_mid fallback fix must install pkg-1.5:1 alongside pkg-2.0:2: {got_fb:?}"
    );
}

// ---------------------------------------------------------------------------
// Wave 3 independent-review regressions (Blockers 1-5 & Nit 1)
// ---------------------------------------------------------------------------

#[test]
fn w3_blocker1_d1_world_kept_selected_vdb_subslot_consumer() {
    // Under `-uD @world`, kept `keeper-1.0` stays in `selected_by_slot` as a
    // `Vdb` carrying `dev-libs/lib:0/1=` in `resolved_deps` while `consumer-1.0`
    // wants `dev-libs/lib[ssl]` and `lib-2.0:0/2` has `ssl` disabled.
    let build_eco = |keeper_has_repo: bool| {
        let mut eco = EcoBuilder::new();
        eco.vdb("dev-libs/lib-1.0")
            .slot("0/1")
            .iuse("+ssl")
            .use_flags(&["ssl"]);
        eco.repo("dev-libs/lib-1.0").slot("0/1").iuse("+ssl");
        eco.repo("dev-libs/lib-2.0").slot("0/2").iuse("ssl");
        eco.vdb("app-misc/keeper-1.0").rdepend("dev-libs/lib:0/1=");
        if keeper_has_repo {
            eco.repo("app-misc/keeper-1.0").rdepend("dev-libs/lib:=");
        }
        eco.vdb("app-misc/consumer-1.0")
            .rdepend("dev-libs/lib[ssl]");
        eco.repo("app-misc/consumer-1.0")
            .rdepend("dev-libs/lib[ssl]");
        eco.world(&["app-misc/keeper", "app-misc/consumer"]);
        eco.build()
    };

    // (1) Rebuildable selected `Vdb` consumer -> D1 MUST catch the downgrade!
    let mut data = build_eco(true);
    let r = req_ud(&["@world"]);
    let conflict = Engine::resolve_loaded(&data, &r)
        .conflict
        .expect("-uD @world with rebuildable selected VDB := consumer must trigger D1");
    assert_eq!(conflict.reason, ConflictReason::UseConflict);
    assert!(conflict.config_changes.iter().any(|c| matches!(
        c,
        ConfigChange::Use { atom, flags, .. }
            if atom == "=dev-libs/lib-2.0" && flags == &vec!["ssl".to_owned()]
    )));
    apply_changes(&mut data, &conflict.config_changes);
    let plan = Engine::resolve_loaded(&data, &r);
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    let got = cpvs(&plan);
    assert!(
        got.contains(&"dev-libs/lib-2.0") && got.contains(&"app-misc/keeper-1.0"),
        "applying D1 fix under -uD @world must upgrade lib-2.0:0/2 and rebuild keeper-1.0: {got:?}"
    );

    // (2) Orphaned (non-rebuildable) selected `Vdb` consumer -> D1 MUST NOT false-positive.
    let p_orphan = Engine::resolve_loaded(&build_eco(false), &r);
    assert!(
        p_orphan.is_resolved(),
        "orphaned selected VDB := consumer must hold back lib-2.0 cleanly: {:?}",
        p_orphan.conflict
    );
    assert!(p_orphan.actions.is_empty(), "{:?}", cpvs(&p_orphan));
}

#[test]
fn w3_blocker2_d1_partial_emptytree_guarded_vdb_holdbacks() {
    // Under partial `-e app-misc/target`, Layer-3B `rdep_guard` pulls kept
    // `keeper-1.0` into SAT with ONLY `=dev-libs/liba-1.0` in
    // `complete_graph_guard_exprs` (because `lib-1.0` was selected in round 0).
    // D1 MUST still scan `keeper-1.0`'s remaining runtime deps (`=lib-1.0`,
    // `lib[bar]`, `!>=lib-2.0`) and NOT false-positive on `lib-2.0`.
    for (label, extra_holdback) in [
        ("version-pin", "=dev-libs/lib-1.0"),
        ("use-pin", "dev-libs/lib[bar]"),
        ("reverse-blocker", "!>=dev-libs/lib-2.0"),
    ] {
        let mut eco = EcoBuilder::new();
        eco.vdb("dev-libs/liba-1.0");
        eco.repo("dev-libs/liba-1.0");
        eco.repo("dev-libs/liba-2.0");
        eco.vdb("dev-libs/lib-1.0")
            .iuse("+ssl +bar")
            .use_flags(&["ssl", "bar"]);
        eco.repo("dev-libs/lib-1.0").iuse("+ssl +bar");
        eco.repo("dev-libs/lib-2.0").iuse("ssl");
        let keeper_rdep = format!("=dev-libs/liba-1.0 {extra_holdback}");
        eco.vdb("app-misc/keeper-1.0").rdepend(&keeper_rdep);
        eco.repo("app-misc/keeper-1.0").rdepend(&keeper_rdep);
        eco.vdb("app-misc/target-1.0")
            .rdepend("dev-libs/liba dev-libs/lib[ssl]");
        eco.repo("app-misc/target-1.0")
            .rdepend("dev-libs/liba dev-libs/lib[ssl]");
        eco.world(&["app-misc/keeper", "app-misc/target"]);

        let mut r = req(&["app-misc/target"]);
        r.upgrade.empty_tree = true;
        r.selection.oneshot = true;
        let plan = Engine::resolve_loaded(&eco.build(), &r);
        assert!(
            plan.is_resolved(),
            "{label}: partial --emptytree guarded VDB holdback must NOT trigger D1: {:?}",
            plan.conflict
        );
        let got = cpvs(&plan);
        assert!(
            got.contains(&"dev-libs/lib-1.0") && !got.contains(&"dev-libs/lib-2.0"),
            "{label}: expected lib-1.0 kept without upgrading to lib-2.0: {got:?}"
        );
        assert!(
            !plan
                .skipped_updates
                .iter()
                .any(|s| s.skipped == "dev-libs/lib-2.0"),
            "{label}: must not emit bogus D1 SkippedUpdate: {:?}",
            plan.skipped_updates
        );
    }
}

#[test]
fn w3_blocker3_d1_direct_dep_blockers_multislot_siblings_and_cross_slot_self_dep() {
    // (a1) Active blocker on `H`'s post-flip direct dep -> D1 must NOT false-positive.
    {
        let mut eco = d1_base_eco();
        eco.repo("dev-libs/dep-1.0");
        eco.repos[1].rdepend = "ssl? ( dev-libs/dep )".into();
        eco.repos[2].rdepend = "dev-libs/lib[ssl] !dev-libs/dep".into();
        let plan = Engine::resolve_loaded(&eco.build(), &req(&["app-misc/consumer"]));
        assert!(
            plan.is_resolved(),
            "active blocker on H's direct dep must suppress D1: {:?}",
            plan.conflict
        );
        assert_eq!(cpvs(&plan), ["dev-libs/lib-1.0", "app-misc/consumer-1.0"]);
    }

    // (a2) Kept-VDB reverse blocker on `H`'s post-flip direct dep -> D1 must NOT false-positive.
    {
        let mut eco = d1_base_eco();
        eco.repo("dev-libs/dep-1.0");
        eco.vdb("app-misc/keeper-1.0").rdepend("!dev-libs/dep");
        eco.repos[1].rdepend = "ssl? ( dev-libs/dep )".into();
        let plan = Engine::resolve_loaded(&eco.build(), &req(&["app-misc/consumer"]));
        assert!(
            plan.is_resolved(),
            "kept-VDB reverse blocker on H's direct dep must suppress D1: {:?}",
            plan.conflict
        );
        assert_eq!(cpvs(&plan), ["dev-libs/lib-1.0", "app-misc/consumer-1.0"]);
    }

    // (b) Multi-slot CPN (`bar` has slots `:1` and `:2`): unslotted direct dep
    //     `=dev-libs/bar-1.5` landing in `:1` conflicts with sibling `=dev-libs/bar-1.0`
    //     pinning `:1` -> D1 must NOT false-positive!
    {
        let mut eco = d1_base_eco();
        eco.repo("dev-libs/bar-1.0").slot("1");
        eco.repo("dev-libs/bar-1.5").slot("1");
        eco.repo("dev-libs/bar-2.0").slot("2");
        eco.repos[1].rdepend = "ssl? ( =dev-libs/bar-1.5 )".into();
        eco.repos[2].rdepend = "dev-libs/lib[ssl] =dev-libs/bar-1.0".into();
        let plan = Engine::resolve_loaded(&eco.build(), &req(&["app-misc/consumer"]));
        assert!(
            plan.is_resolved(),
            "multi-slot sibling pin on :1 must suppress D1 on =bar-1.5: {:?}",
            plan.conflict
        );
        assert!(
            cpvs(&plan).contains(&"dev-libs/lib-1.0") && !cpvs(&plan).contains(&"dev-libs/lib-2.0")
        );
    }

    // (c1) Cross-slot self-dependency: `lib-2.0:2` depends on `<dev-libs/lib-2.0`
    //      which is satisfied by `lib-1.0:1` -> D1 MUST catch `lib-2.0:2`!
    {
        let mut eco = EcoBuilder::new();
        eco.repo("dev-libs/lib-1.0").slot("1");
        eco.repo("dev-libs/lib-1.5").slot("2").iuse("+ssl");
        eco.repo("dev-libs/lib-2.0")
            .slot("2")
            .iuse("ssl")
            .rdepend("<dev-libs/lib-2.0");
        eco.repo("app-misc/consumer-1.0")
            .rdepend("dev-libs/lib:2[ssl]");
        let mut data = eco.build();
        let r = req(&["app-misc/consumer"]);
        let conflict = Engine::resolve_loaded(&data, &r)
            .conflict
            .expect("cross-slot self-dep satisfied by lib-1.0:1 must NOT suppress D1");
        assert_eq!(conflict.reason, ConflictReason::UseConflict);
        assert!(conflict.config_changes.iter().any(|c| matches!(
            c,
            ConfigChange::Use { atom, flags, .. }
                if atom == "=dev-libs/lib-2.0" && flags == &vec!["ssl".to_owned()]
        )));
        apply_changes(&mut data, &conflict.config_changes);
        let plan = Engine::resolve_loaded(&data, &r);
        assert!(plan.is_resolved(), "{:?}", plan.conflict);
        let got = cpvs(&plan);
        assert!(
            got.contains(&"dev-libs/lib-1.0") && got.contains(&"dev-libs/lib-2.0"),
            "expected lib-1.0:1 + lib-2.0:2 after applying D1 fix: {got:?}"
        );
    }

    // (c2) Cross-slot self-dep negative guard: if ONLY slot `:2` has `<2.0`
    //      (`lib-1.5:2`), `H = lib-2.0:2` replacing slot `:2` cannot use `lib-1.5:2`
    //      to satisfy `<dev-libs/lib-2.0` -> D1 must NOT false-positive.
    {
        let mut eco = EcoBuilder::new();
        eco.repo("dev-libs/lib-1.5").slot("2").iuse("+ssl");
        eco.repo("dev-libs/lib-2.0")
            .slot("2")
            .iuse("ssl")
            .rdepend("<dev-libs/lib-2.0");
        eco.repo("dev-libs/lib-3.0").slot("3");
        eco.repo("app-misc/consumer-1.0")
            .rdepend("dev-libs/lib:2[ssl]");
        let plan = Engine::resolve_loaded(&eco.build(), &req(&["app-misc/consumer"]));
        assert!(
            plan.is_resolved(),
            "unsatisfiable same-slot self-dep must suppress D1: {:?}",
            plan.conflict
        );
        assert_eq!(cpvs(&plan), ["dev-libs/lib-1.5", "app-misc/consumer-1.0"]);
    }
}

#[test]
fn w3_blocker4_replacement_dropped_dep_with_substring_package_name() {
    // (1) D1 `rebuildable_subslot_vdbs`: `mid-1.0` binds `dev-libs/lib:0/1=`,
    //     while `mid-2.0` drops `dev-libs/lib` and depends on `dev-libs/zlib`
    //     (substring `"lib"` matches `"zlib"`!). D1 must still treat `mid` as
    //     rebuildable and catch the `lib-2.0:0/2` USE downgrade.
    {
        let mut eco = EcoBuilder::new();
        eco.vdb("dev-libs/lib-1.0")
            .slot("0/1")
            .iuse("+ssl")
            .use_flags(&["ssl"]);
        eco.repo("dev-libs/lib-1.0").slot("0/1").iuse("+ssl");
        eco.repo("dev-libs/lib-2.0").slot("0/2").iuse("ssl");
        eco.repo("dev-libs/zlib-1.0");
        eco.vdb("app-misc/mid-1.0").rdepend("dev-libs/lib:0/1=");
        eco.repo("app-misc/mid-2.0").rdepend("dev-libs/zlib");
        eco.repo("app-misc/consumer-1.0")
            .rdepend("dev-libs/lib[ssl]");
        eco.world(&["app-misc/mid"]);
        let mut data = eco.build();

        let r = req_ud(&["app-misc/consumer"]);
        let conflict = Engine::resolve_loaded(&data, &r)
            .conflict
            .expect("mid-2.0 dropping dev-libs/lib (with dev-libs/zlib dep) must NOT suppress D1");
        assert_eq!(conflict.reason, ConflictReason::UseConflict);
        apply_changes(&mut data, &conflict.config_changes);
        let plan = Engine::resolve_loaded(&data, &r);
        assert!(plan.is_resolved(), "{:?}", plan.conflict);
        let got = cpvs(&plan);
        assert!(
            got.contains(&"dev-libs/lib-2.0") && got.contains(&"app-misc/mid-2.0"),
            "expected lib-2.0 + mid-2.0 after D1 fix: {got:?}"
        );
    }

    // (2) `vdb_blockers` new-slot migration: `mid-1.0` binds `dev-libs/lib:1/1=`,
    //     `mid-2.0` drops `dev-libs/lib` and depends on `dev-libs/zlib`, and
    //     exclusive `lib-2.0:2/2` blocks `!dev-libs/lib:1`. `-uD` must allow
    //     migrating `lib-2.0:2/2` and upgrading `mid-2.0`.
    {
        let mut eco = EcoBuilder::new();
        eco.vdb("dev-libs/lib-1.0").slot("1/1");
        eco.repo("dev-libs/lib-1.0").slot("1/1");
        eco.repo("dev-libs/lib-2.0")
            .slot("2/2")
            .rdepend("!dev-libs/lib:1");
        eco.repo("dev-libs/zlib-1.0");
        eco.vdb("app-misc/mid-1.0").rdepend("dev-libs/lib:1/1=");
        eco.repo("app-misc/mid-2.0").rdepend("dev-libs/zlib");
        eco.world(&["dev-libs/lib"]);

        let mut r = req_ud(&["dev-libs/lib:2"]);
        r.selection.oneshot = true;
        let plan = Engine::resolve_loaded(&eco.build(), &r);
        assert!(
            plan.is_resolved(),
            "mid-2.0 dropping dev-libs/lib (with dev-libs/zlib dep) must allow exclusive lib:2 migration: {:?}",
            plan.conflict
        );
        let got = cpvs(&plan);
        assert!(
            got.contains(&"dev-libs/lib-2.0")
                && got.contains(&"app-misc/mid-2.0")
                && got.contains(&"dev-libs/zlib-1.0"),
            "expected lib-2.0 + mid-2.0 + zlib-1.0: {got:?}"
        );
        assert!(
            plan.actions
                .iter()
                .any(|a| a.cpv == "dev-libs/lib-1.0" && a.change == ChangeKind::Uninstall),
            "expected [uninstall] lib-1.0: {:?}",
            plan.actions
        );
    }

    // (3) Red-team Counterexample 1A: `|| ( <dev-libs/lib-2.0:= dev-libs/missing-alt )`
    //     has an incompatible positive `dev-libs/lib` branch alongside an unverified
    //     alternative -> `vdb_replacement_accepts_candidate` MUST fail closed so D1
    //     does NOT emit a bogus `UseConflict` on `lib-2.0`. Conversely, matching
    //     `|| ( >=dev-libs/lib-2.0:= dev-libs/missing-alt )` MUST still accept and trigger D1!
    for (label, keeper_new_rdep, expect_d1) in [
        (
            "incompatible-anyof-missing-alt",
            "|| ( <dev-libs/lib-2.0:= dev-libs/missing-alt )",
            false,
        ),
        (
            "allof-plus-incompatible-anyof",
            "dev-libs/lib:= || ( <dev-libs/lib-2.0 dev-libs/missing-alt )",
            false,
        ),
        (
            "matching-anyof-branch",
            "|| ( >=dev-libs/lib-2.0:= dev-libs/missing-alt )",
            true,
        ),
    ] {
        let mut eco = EcoBuilder::new();
        eco.vdb("dev-libs/lib-1.0")
            .slot("0/1")
            .iuse("+ssl")
            .use_flags(&["ssl"]);
        eco.repo("dev-libs/lib-1.0").slot("0/1").iuse("+ssl");
        eco.repo("dev-libs/lib-2.0").slot("0/2").iuse("ssl");
        eco.vdb("app-misc/keeper-1.0").rdepend("dev-libs/lib:0/1=");
        eco.repo("app-misc/keeper-2.0").rdepend(keeper_new_rdep);
        eco.repo("app-misc/consumer-1.0")
            .rdepend("dev-libs/lib[ssl]");
        eco.world(&["app-misc/keeper"]);
        let plan = Engine::resolve_loaded(&eco.build(), &req_ud(&["app-misc/consumer"]));
        if expect_d1 {
            let c = plan
                .conflict
                .unwrap_or_else(|| panic!("{label}: expected D1 UseConflict"));
            assert_eq!(c.reason, ConflictReason::UseConflict, "{label}");
        } else {
            assert!(
                plan.is_resolved(),
                "{label}: incompatible || () replacement must NOT false-positive D1: {:?}",
                plan.conflict
            );
            assert!(
                !cpvs(&plan).contains(&"dev-libs/lib-2.0"),
                "{label}: {:?}",
                cpvs(&plan)
            );
        }
    }

    // (4) Red-team Counterexample 1B (`TRG-09` `is_old_slot_pinned_by_in_scope_vdb`):
    //     in-scope VDB `other-1.0` binds `dev-libs/foo:1/1=` and its live ebuild
    //     has `|| ( dev-libs/foo:1= dev-libs/missing-alt )` -> must stay pinned
    //     so `consumer-1.0` (`dev-libs/foo:=`) does NOT spuriously migrate to `foo:2`!
    {
        let mut eco = EcoBuilder::new();
        eco.vdb("dev-libs/foo-1.0").slot("1/1");
        eco.repo("dev-libs/foo-1.0").slot("1/1");
        eco.repo("dev-libs/foo-2.0").slot("2/2");
        eco.vdb("app-misc/other-1.0").rdepend("dev-libs/foo:1/1=");
        eco.repo("app-misc/other-1.0")
            .rdepend("|| ( dev-libs/foo:1= dev-libs/missing-alt )");
        eco.vdb("app-misc/consumer-1.0")
            .rdepend("dev-libs/foo:1/1=");
        eco.repo("app-misc/consumer-1.0").rdepend("dev-libs/foo:=");
        eco.world(&["app-misc/other", "app-misc/consumer"]);
        let plan = Engine::resolve_loaded(&eco.build(), &req_ud(&["@world"]));
        assert!(plan.is_resolved(), "{:?}", plan.conflict);
        assert!(
            plan.actions.is_empty(),
            "in-scope other-1.0 with || ( foo:1= missing-alt ) must pin foo:1 and block TRG-09 migration: {:?}",
            cpvs(&plan)
        );
    }
}

#[test]
fn w3_blocker5_complete_graph_disabled_unslotted_multislot_root_protects_kept_slot() {
    // `@world` contains unslotted `app-misc/foo` (only `:1` installed, new `:2`
    // in repo) and `dev-libs/bar` (`:1` installed, exclusive `:2` blocking
    // `!dev-libs/bar:1`). Under `-uD --complete-graph=n @world`, `encode.rs`
    // does NOT pull `foo:1` into SAT (only installs `foo-2.0:2`), so
    // `vdb_blockers` MUST keep `ProtectedSlot(bar:1)` and hold back `bar-2.0:2`
    // instead of crashing in Stage B `verify_no_kept_vdb_broken`!
    let mut eco = EcoBuilder::new();
    eco.vdb("dev-libs/bar-1.0").slot("1");
    eco.repo("dev-libs/bar-1.0").slot("1");
    eco.repo("dev-libs/bar-2.0")
        .slot("2")
        .rdepend("!dev-libs/bar:1");
    eco.vdb("app-misc/foo-1.0")
        .slot("1")
        .rdepend("=dev-libs/bar-1.0");
    eco.repo("app-misc/foo-1.0")
        .slot("1")
        .rdepend("=dev-libs/bar-1.0");
    eco.repo("app-misc/foo-2.0").slot("2");
    eco.world(&["app-misc/foo", "dev-libs/bar"]);

    let mut r = req_ud(&["@world"]);
    r.graph.complete_graph = Some(false);
    let plan = Engine::resolve_loaded(&eco.build(), &r);
    assert!(
        plan.is_resolved(),
        "--complete-graph=n must protect bar:1 for kept foo:1 without Stage-B crash: {:?}",
        plan.conflict
    );
    let got = cpvs(&plan);
    assert!(
        got.contains(&"app-misc/foo-2.0"),
        "expected foo-2.0 [NS]: {got:?}"
    );
    assert!(
        !got.contains(&"dev-libs/bar-2.0"),
        "bar-2.0:2 must be held back so kept foo-1.0:1's =bar-1.0 stays intact: {got:?}"
    );
}

#[test]
fn w3_nit1_d1_same_version_repo_priority_and_newrepo_gating() {
    // Portage bug #350254 (`_wrapped_select_pkg_highest_available_imp`):
    // `gentoo` (priority -1000) has `lib-1.0 +ssl`; `overlay` (priority 10)
    // has `lib-1.0 ssl` (disabled).
    let build_eco = |installed: bool| {
        let mut eco = EcoBuilder::new();
        eco.add_repo_cfg("overlay", PathBuf::from("/nonexistent/repo/overlay"), 10);
        eco.repo("dev-libs/lib-1.0").iuse("+ssl");
        eco.repo("dev-libs/lib-1.0")
            .repo_name("overlay")
            .iuse("ssl");
        eco.repo("app-misc/consumer-1.0")
            .rdepend("dev-libs/lib[ssl]");
        if installed {
            eco.vdb("dev-libs/lib-1.0")
                .repo_name("gentoo")
                .iuse("+ssl")
                .use_flags(&["ssl"]);
            eco.vdb("app-misc/consumer-1.0")
                .repo_name("gentoo")
                .rdepend("dev-libs/lib[ssl]");
            eco.world(&["app-misc/consumer"]);
        }
        eco.build()
    };

    // (1) Fresh unbuilt selection (`Ebuild(lib-1.0::gentoo)`) -> triggers D1
    //     for higher-priority same-version `lib-1.0::overlay`!
    let mut data_fresh = build_eco(false);
    let r_fresh = req(&["app-misc/consumer"]);
    let c_fresh = Engine::resolve_loaded(&data_fresh, &r_fresh)
        .conflict
        .expect("fresh install must trigger D1 for same-version higher-priority repo");
    assert_eq!(c_fresh.reason, ConflictReason::UseConflict);
    assert!(c_fresh.config_changes.iter().any(|c| matches!(
        c,
        ConfigChange::Use { atom, flags, .. }
            if atom == "=dev-libs/lib-1.0" && flags == &vec!["ssl".to_owned()]
    )));
    apply_changes(&mut data_fresh, &c_fresh.config_changes);
    let p_fresh = Engine::resolve_loaded(&data_fresh, &r_fresh);
    assert!(p_fresh.is_resolved(), "{:?}", p_fresh.conflict);
    assert!(
        p_fresh
            .actions
            .iter()
            .any(|a| a.cpv == "dev-libs/lib-1.0" && a.repo.as_deref() == Some("overlay")),
        "applying D1 fix must install lib-1.0::overlay: {:?}",
        p_fresh.actions
    );

    // (2) Already-installed VDB `lib-1.0::gentoo` under `-uD` with `--newrepo=n`:
    //     must NOT trigger same-version repo-switch D1!
    let data_vdb = build_eco(true);
    let r_no_newrepo = req_ud(&["@world"]);
    let p_no_newrepo = Engine::resolve_loaded(&data_vdb, &r_no_newrepo);
    assert!(
        p_no_newrepo.is_resolved(),
        "-uD without --newrepo must NOT trigger D1 on installed VDB: {:?}",
        p_no_newrepo.conflict
    );
    assert!(p_no_newrepo.actions.is_empty());
    assert!(p_no_newrepo.skipped_updates.is_empty());

    // (3) Already-installed VDB `lib-1.0::gentoo` under `-uD --newrepo`:
    //     DOES trigger D1 for higher-priority `lib-1.0::overlay`, and applying
    //     the fix switches to `lib-1.0::overlay`!
    let mut data_vdb_nr = build_eco(true);
    let mut r_newrepo = req_ud(&["@world"]);
    r_newrepo.upgrade.newrepo = true;
    let c_nr = Engine::resolve_loaded(&data_vdb_nr, &r_newrepo)
        .conflict
        .expect("-uD --newrepo must trigger D1 on installed VDB for higher-priority repo");
    assert_eq!(c_nr.reason, ConflictReason::UseConflict);
    apply_changes(&mut data_vdb_nr, &c_nr.config_changes);
    let p_nr = Engine::resolve_loaded(&data_vdb_nr, &r_newrepo);
    assert!(p_nr.is_resolved(), "{:?}", p_nr.conflict);
    assert!(
        p_nr.actions
            .iter()
            .any(|a| a.cpv == "dev-libs/lib-1.0" && a.repo.as_deref() == Some("overlay")),
        "applying D1 fix under -uD --newrepo must switch to lib-1.0::overlay: {:?}",
        p_nr.actions
    );

    // (4) Fresh `-k` binpkg `lib-1.0::gentoo`: without `--newrepo`, `is_binpkg`
    //     beats `repo_priority` so D1 does NOT trigger; with `--newrepo`, D1
    //     triggers for higher-priority `lib-1.0::overlay`.
    let mut eco_bp = EcoBuilder::new();
    eco_bp.add_repo_cfg("overlay", PathBuf::from("/nonexistent/repo/overlay"), 10);
    eco_bp.repo("dev-libs/lib-1.0").iuse("+ssl");
    eco_bp
        .repo("dev-libs/lib-1.0")
        .repo_name("overlay")
        .iuse("ssl");
    eco_bp
        .binpkg("dev-libs/lib-1.0", 1)
        .repo_name("gentoo")
        .iuse("+ssl")
        .use_flags(&["ssl"]);
    eco_bp
        .repo("app-misc/consumer-1.0")
        .rdepend("dev-libs/lib[ssl]");
    let data_bp = eco_bp.build();

    let mut r_bp = req(&["app-misc/consumer"]);
    r_bp.binpkg.usepkg = true;
    let p_bp = Engine::resolve_loaded(&data_bp, &r_bp);
    assert!(
        p_bp.is_resolved(),
        "-k without --newrepo must keep same-version binpkg over higher-prio ebuild: {:?}",
        p_bp.conflict
    );
    let mut r_bp_nr = r_bp;
    r_bp_nr.upgrade.newrepo = true;
    let c_bp_nr = Engine::resolve_loaded(&data_bp, &r_bp_nr)
        .conflict
        .expect("-k --newrepo must trigger D1 for higher-priority same-version ebuild");
    assert_eq!(c_bp_nr.reason, ConflictReason::UseConflict);

    // (5) Red-team Counterexample 2A: remote binhost (`binrepo_priority = -2000`)
    //     hosting `Binpkg(lib-1.0::overlay +ssl)` (`overlay` source priority 50)
    //     vs lower-priority `Ebuild(lib-1.0::gentoo ssl)` (`gentoo` priority -1000).
    //     Under `-g --newrepo`, D1 MUST compare source-repo priority (50 vs -1000),
    //     NOT binrepo priority (-2000), and MUST NOT false-positive!
    {
        let mut eco = EcoBuilder::new();
        eco.add_repo_cfg("overlay", PathBuf::from("/nonexistent/repo/overlay"), 50);
        eco.config
            .binrepos
            .push(mortis_store::config::BinrepoConfig {
                name: "lowbin".into(),
                sync_uri: "https://binhost.example/pkgs".into(),
                priority: -2000,
                ..Default::default()
            });
        eco.repo("dev-libs/lib-1.0").iuse("ssl");
        eco.repo("dev-libs/lib-1.0")
            .repo_name("overlay")
            .iuse("+ssl");
        eco.binpkg("dev-libs/lib-1.0", 1)
            .repo_name("overlay")
            .iuse("+ssl")
            .use_flags(&["ssl"])
            .remote("lowbin", "https://binhost.example/pkgs", None);
        eco.repo("app-misc/consumer-1.0")
            .rdepend("dev-libs/lib[ssl]");
        let mut r = req(&["app-misc/consumer"]);
        r.binpkg.getbinpkg = true;
        r.upgrade.newrepo = true;
        let plan = Engine::resolve_loaded(&eco.build(), &r);
        assert!(
            plan.is_resolved(),
            "remote binpkg from higher-prio overlay must NOT false-positive against lower-prio gentoo: {:?}",
            plan.conflict
        );
        assert!(
            plan.actions
                .iter()
                .any(|a| a.cpv == "dev-libs/lib-1.0" && a.repo.as_deref() == Some("overlay")),
            "expected overlay binpkg selected: {:?}",
            plan.actions
        );
    }

    // (6) Red-team Counterexample 2B: `gentoo` (-1000), `overlay` (-50), local
    //     `Binpkg(lib-1.0::gentoo +ssl)` (binrepo prio 0, source prio -1000) vs
    //     `Ebuild(lib-1.0::overlay ssl)` (source prio -50 > -1000): under
    //     `-k --newrepo`, D1 MUST fire for `overlay`!
    {
        let mut eco = EcoBuilder::new();
        eco.add_repo_cfg("overlay", PathBuf::from("/nonexistent/repo/overlay"), -50);
        eco.repo("dev-libs/lib-1.0").iuse("+ssl");
        eco.repo("dev-libs/lib-1.0")
            .repo_name("overlay")
            .iuse("ssl");
        eco.binpkg("dev-libs/lib-1.0", 1)
            .repo_name("gentoo")
            .iuse("+ssl")
            .use_flags(&["ssl"]);
        eco.repo("app-misc/consumer-1.0")
            .rdepend("dev-libs/lib[ssl]");
        let mut r = req(&["app-misc/consumer"]);
        r.binpkg.usepkg = true;
        r.upgrade.newrepo = true;
        let c = Engine::resolve_loaded(&eco.build(), &r)
            .conflict
            .expect("local gentoo binpkg must compare source prio (-1000) against overlay (-50)");
        assert_eq!(c.reason, ConflictReason::UseConflict);
    }

    // (7) Red-team Counterexample 2C: installed `Vdb(lib-1.0::deleted_repo +ssl)`
    //     (deleted repo has `None` priority, NOT `0`) vs `Ebuild(lib-1.0::gentoo ssl)`
    //     (`-1000`): under `-uD --newrepo @world`, D1 MUST fire!
    {
        let mut eco = EcoBuilder::new();
        eco.vdb("dev-libs/lib-1.0")
            .repo_name("deleted_repo")
            .iuse("+ssl")
            .use_flags(&["ssl"]);
        eco.repo("dev-libs/lib-1.0").iuse("ssl");
        eco.vdb("app-misc/consumer-1.0")
            .repo_name("gentoo")
            .rdepend("dev-libs/lib[ssl]");
        eco.repo("app-misc/consumer-1.0")
            .rdepend("dev-libs/lib[ssl]");
        eco.world(&["app-misc/consumer"]);
        let mut r = req_ud(&["@world"]);
        r.upgrade.newrepo = true;
        let c = Engine::resolve_loaded(&eco.build(), &r)
            .conflict
            .expect("deleted-repo VDB must have None priority and trigger D1 under -uD --newrepo");
        assert_eq!(c.reason, ConflictReason::UseConflict);
    }

    // (8) Red-team Finding #3: when SAT replaces an installed VDB with a
    //     `Binpkg` WITHOUT `-u` — both `-ek --newrepo` (VDB installed) and
    //     `-k --newrepo` (VDB `[-ssl]` replaced by `Binpkg[+ssl]`) — D1 MUST
    //     still fire for higher-priority same-version `lib-1.0::overlay`!
    for (label, vdb_use, empty_tree) in [
        ("emptytree-k-newrepo", &["ssl"][..], true),
        ("vdb-use-mismatch-k-newrepo", &[][..], false),
    ] {
        let mut eco = EcoBuilder::new();
        eco.add_repo_cfg("overlay", PathBuf::from("/nonexistent/repo/overlay"), 10);
        eco.vdb("dev-libs/lib-1.0")
            .repo_name("gentoo")
            .iuse("+ssl")
            .use_flags(vdb_use);
        eco.repo("dev-libs/lib-1.0").iuse("+ssl");
        eco.repo("dev-libs/lib-1.0")
            .repo_name("overlay")
            .iuse("ssl");
        eco.binpkg("dev-libs/lib-1.0", 1)
            .repo_name("gentoo")
            .iuse("+ssl")
            .use_flags(&["ssl"]);
        eco.repo("app-misc/consumer-1.0")
            .rdepend("dev-libs/lib[ssl]");
        let mut r = req(&["app-misc/consumer"]);
        r.binpkg.usepkg = true;
        r.upgrade.newrepo = true;
        r.upgrade.empty_tree = empty_tree;
        let c = Engine::resolve_loaded(&eco.build(), &r)
            .conflict
            .unwrap_or_else(|| panic!("{label}: expected D1 UseConflict for lib-1.0::overlay"));
        assert_eq!(c.reason, ConflictReason::UseConflict, "{label}");
    }
}
