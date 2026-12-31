//! Integration tests for Stage B build-time circular dependency (`ConflictReason::Cycle`)
//! USE-flag breaker analysis, `REQUIRED_USE` / `use.force` / `use.mask` validation,
//! incoming USE-dep conflict filtering, binpkg detection, and ordered cycle rendering.

mod common;

use mortis_plan::{ConflictReason, ConflictReport, ResolveStatus};
use mortis_solver::Engine;

use common::{EcoBuilder, req};

/// Resolves `targets` expecting a `ConflictReason::Cycle` conflict and returns it.
fn expect_cycle(eco: EcoBuilder, targets: &[&str]) -> ConflictReport {
    let plan = Engine::resolve_loaded(&eco.build(), &req(targets));
    assert_eq!(plan.status, ResolveStatus::Unsat, "expected UNSAT cycle");
    let conflict = plan.conflict.expect("UNSAT plan must carry ConflictReport");
    assert_eq!(conflict.reason, ConflictReason::Cycle, "{conflict:?}");
    assert!(conflict.has_unfixable_conjunctive);
    assert!(!conflict.is_purely_fixable());
    conflict
}

#[test]
fn classic_freetype_harfbuzz_cycle_annotates_edges_and_suggests_bootstrap_commands() {
    let mut eco = EcoBuilder::new();
    eco.make_use("harfbuzz truetype");
    eco.repo("media-libs/freetype-2.13.3")
        .iuse("harfbuzz")
        .depend("harfbuzz? ( media-libs/harfbuzz )");
    eco.repo("media-libs/harfbuzz-10.0.0")
        .iuse("truetype")
        .depend("truetype? ( media-libs/freetype )");

    let c = expect_cycle(eco, &["media-libs/freetype"]);
    assert_eq!(
        c.summary,
        "unbreakable build-time circular dependency: media-libs/freetype-2.13.3 <-> media-libs/harfbuzz-10.0.0"
    );
    assert_eq!(
        c.explanation,
        concat!(
            "  media-libs/freetype-2.13.3 --[DEPEND, USE=\"harfbuzz\"]--> media-libs/harfbuzz-10.0.0\n",
            "  media-libs/harfbuzz-10.0.0 --[DEPEND, USE=\"truetype\"]--> media-libs/freetype-2.13.3",
        )
    );
    let hint_text = c.hints.join("\n");
    assert!(
        hint_text.contains("USE=\"-harfbuzz\" mortis weave -1 media-libs/freetype"),
        "expected freetype bootstrap command, got:\n{hint_text}"
    );
    assert!(
        hint_text.contains("USE=\"-truetype\" mortis weave -1 media-libs/harfbuzz"),
        "expected harfbuzz bootstrap command, got:\n{hint_text}"
    );
    assert!(
        hint_text.contains("re-run your original command"),
        "expected rebuild follow-up guidance, got:\n{hint_text}"
    );

    // End-to-end verification: applying the suggested USE="-harfbuzz" bootstrap
    // lets freetype merge, and once freetype is in VDB, full USE="harfbuzz truetype" resolves!
    let mut eco_step1 = EcoBuilder::new();
    eco_step1.make_use("-harfbuzz truetype");
    eco_step1
        .repo("media-libs/freetype-2.13.3")
        .iuse("harfbuzz")
        .depend("harfbuzz? ( media-libs/harfbuzz )");
    eco_step1
        .repo("media-libs/harfbuzz-10.0.0")
        .iuse("truetype")
        .depend("truetype? ( media-libs/freetype )");
    let step1 = Engine::resolve_loaded(&eco_step1.build(), &req(&["media-libs/freetype"]));
    assert!(step1.is_resolved(), "{:?}", step1.conflict);

    let mut eco_step2 = EcoBuilder::new();
    eco_step2.make_use("harfbuzz truetype");
    eco_step2
        .repo("media-libs/freetype-2.13.3")
        .iuse("harfbuzz")
        .depend("harfbuzz? ( media-libs/harfbuzz )");
    eco_step2
        .repo("media-libs/harfbuzz-10.0.0")
        .iuse("truetype")
        .depend("truetype? ( media-libs/freetype )");
    eco_step2.vdb("media-libs/freetype-2.13.3").iuse("harfbuzz");
    let step2 = Engine::resolve_loaded(&eco_step2.build(), &req(&["media-libs/freetype"]));
    assert!(step2.is_resolved(), "{:?}", step2.conflict);
}

#[test]
fn negated_use_guard_suggests_enabling_flag_unless_masked() {
    let mut eco = EcoBuilder::new();
    eco.repo("cat/a-1.0")
        .iuse("minimal")
        .depend("!minimal? ( cat/b )");
    eco.repo("cat/b-1.0").depend("cat/a");

    let c = expect_cycle(eco, &["cat/a"]);
    assert!(
        c.explanation
            .contains("cat/a-1.0 --[DEPEND, USE=\"-minimal\"]--> cat/b-1.0"),
        "{}",
        c.explanation
    );
    assert!(
        c.explanation
            .contains("cat/b-1.0 --[DEPEND (unconditional)]--> cat/a-1.0"),
        "{}",
        c.explanation
    );
    let hint_text = c.hints.join("\n");
    assert!(
        hint_text.contains("USE=\"minimal\" mortis weave -1 cat/a"),
        "expected USE=\"minimal\" suggestion, got:\n{hint_text}"
    );

    // If `minimal` is masked by profile `use.mask`, it cannot be enabled!
    let mut eco_masked = EcoBuilder::new();
    eco_masked.config.profiles[0]
        .use_mask
        .push("minimal".into());
    eco_masked
        .repo("cat/a-1.0")
        .iuse("minimal")
        .depend("!minimal? ( cat/b )");
    eco_masked.repo("cat/b-1.0").depend("cat/a");

    let c_masked = expect_cycle(eco_masked, &["cat/a"]);
    let masked_hints = c_masked.hints.join("\n");
    assert!(
        !masked_hints.contains("USE=\"minimal\""),
        "must not suggest masked flag flip, got:\n{masked_hints}"
    );
    assert!(
        masked_hints.contains("No single toggleable USE flag"),
        "expected clean fallback hint, got:\n{masked_hints}"
    );
}

#[test]
fn mixed_unconditional_dual_branch_and_mirror_guards_do_not_falsely_suggest_flips() {
    // 1. Mixed unconditional + conditional: `cat/b doc? ( cat/b )`.
    let mut eco_mixed = EcoBuilder::new();
    eco_mixed.make_use("doc");
    eco_mixed
        .repo("cat/a-1.0")
        .iuse("doc")
        .depend("cat/b doc? ( cat/b )");
    eco_mixed.repo("cat/b-1.0").depend("cat/a");

    let c_mixed = expect_cycle(eco_mixed, &["cat/a"]);
    assert!(
        c_mixed
            .explanation
            .contains("cat/a-1.0 --[DEPEND (unconditional)]--> cat/b-1.0"),
        "{}",
        c_mixed.explanation
    );
    let mixed_hints = c_mixed.hints.join("\n");
    assert!(
        !mixed_hints.contains("-doc"),
        "must not falsely suggest -doc when cat/b is also unconditional:\n{mixed_hints}"
    );

    // 2. Dual separate USE guards: `foo? ( cat/b ) bar? ( cat/b )` (no single flag removes it).
    let mut eco_dual = EcoBuilder::new();
    eco_dual.make_use("foo bar");
    eco_dual
        .repo("cat/a-1.0")
        .iuse("foo bar")
        .depend("foo? ( cat/b ) bar? ( cat/b )");
    eco_dual.repo("cat/b-1.0").depend("cat/a");

    let c_dual = expect_cycle(eco_dual, &["cat/a"]);
    let dual_hints = c_dual.hints.join("\n");
    assert!(
        !dual_hints.contains("USE=\"-foo\"") && !dual_hints.contains("USE=\"-bar\""),
        "must not suggest single flag when two separate branches require cat/b:\n{dual_hints}"
    );

    // 3. Mirror branch `foo? ( cat/b ) !foo? ( cat/b )`: flipping foo activates `!foo?`.
    let mut eco_mirror = EcoBuilder::new();
    eco_mirror.make_use("foo");
    eco_mirror
        .repo("cat/a-1.0")
        .iuse("foo")
        .depend("foo? ( cat/b ) !foo? ( cat/b )");
    eco_mirror.repo("cat/b-1.0").depend("cat/a");

    let c_mirror = expect_cycle(eco_mirror, &["cat/a"]);
    let mirror_hints = c_mirror.hints.join("\n");
    assert!(
        !mirror_hints.contains("USE=\"-foo\""),
        "must reject flip that activates !foo? ( cat/b ):\n{mirror_hints}"
    );

    // 4. Unconditional BDEPEND alongside conditional DEPEND on the same prereq.
    let mut eco_multi_class = EcoBuilder::new();
    eco_multi_class.make_use("doc");
    eco_multi_class
        .repo("cat/a-1.0")
        .iuse("doc")
        .bdepend("cat/b")
        .depend("doc? ( cat/b )");
    eco_multi_class.repo("cat/b-1.0").depend("cat/a");

    let c_multi = expect_cycle(eco_multi_class, &["cat/a"]);
    let multi_hints = c_multi.hints.join("\n");
    assert!(
        !multi_hints.contains("USE=\"-doc\""),
        "must reject -doc when unconditional BDEPEND remains:\n{multi_hints}"
    );
}

#[test]
fn forced_use_and_required_use_violations_are_rejected() {
    // 1. Profile `use.force` blocks `-forced_flag`, while `opt` on cat/b remains valid.
    let mut eco_force = EcoBuilder::new();
    eco_force.config.profiles[0]
        .use_force
        .push("forced_flag".into());
    eco_force.make_use("opt");
    eco_force
        .repo("cat/a-1.0")
        .iuse("forced_flag")
        .depend("forced_flag? ( cat/b )");
    eco_force
        .repo("cat/b-1.0")
        .iuse("opt")
        .depend("opt? ( cat/a )");

    let c_force = expect_cycle(eco_force, &["cat/a"]);
    let force_hints = c_force.hints.join("\n");
    assert!(
        !force_hints.contains("-forced_flag"),
        "must not suggest disabling use.force flag:\n{force_hints}"
    );
    assert!(
        force_hints.contains("USE=\"-opt\" mortis weave -1 cat/b"),
        "should still suggest legal flip on cat/b:\n{force_hints}"
    );

    // 2. `REQUIRED_USE="^^ ( feat fallback )"` blocks disabling `feat` when `fallback` is off.
    let mut eco_xor = EcoBuilder::new();
    eco_xor.make_use("feat");
    eco_xor
        .repo("cat/a-1.0")
        .iuse("feat fallback")
        .required_use("^^ ( feat fallback )")
        .depend("feat? ( cat/b )");
    eco_xor.repo("cat/b-1.0").depend("cat/a");

    let c_xor = expect_cycle(eco_xor, &["cat/a"]);
    let xor_hints = c_xor.hints.join("\n");
    assert!(
        !xor_hints.contains("-feat"),
        "must not suggest flip that violates ^^ ( feat fallback ):\n{xor_hints}"
    );
    assert!(xor_hints.contains("No single toggleable USE flag"));

    // 3. `REQUIRED_USE="outer? ( inner )"` blocks `-inner` when `outer` is enabled,
    //    but allows `-outer` in `outer? ( inner? ( cat/b ) )`!
    let mut eco_imp = EcoBuilder::new();
    eco_imp.make_use("outer inner");
    eco_imp
        .repo("cat/a-1.0")
        .iuse("outer inner")
        .required_use("outer? ( inner )")
        .depend("outer? ( inner? ( cat/b ) )");
    eco_imp.repo("cat/b-1.0").depend("cat/a");

    let c_imp = expect_cycle(eco_imp, &["cat/a"]);
    let imp_hints = c_imp.hints.join("\n");
    assert!(
        !imp_hints.contains("-inner"),
        "must reject -inner (violates outer? ( inner )):\n{imp_hints}"
    );
    assert!(
        imp_hints.contains("USE=\"-outer\" mortis weave -1 cat/a"),
        "should allow legal -outer flip:\n{imp_hints}"
    );
}

#[test]
fn incoming_use_dep_conflicts_are_skipped_or_deprioritized() {
    // `freetype` requires `harfbuzz[truetype]` in strict DEPEND -> flipping
    // `harfbuzz[-truetype]` won't satisfy freetype's DEPEND on re-run, so only
    // `freetype[-harfbuzz]` should be suggested!
    let mut eco = EcoBuilder::new();
    eco.make_use("harfbuzz truetype");
    eco.repo("media-libs/freetype-2.13.3")
        .iuse("harfbuzz")
        .depend("harfbuzz? ( media-libs/harfbuzz[truetype] )");
    eco.repo("media-libs/harfbuzz-10.0.0")
        .iuse("truetype")
        .depend("truetype? ( media-libs/freetype )");

    let c = expect_cycle(eco, &["media-libs/freetype"]);
    let hints = c.hints.join("\n");
    assert!(
        hints.contains("USE=\"-harfbuzz\" mortis weave -1 media-libs/freetype"),
        "{hints}"
    );
    assert!(
        !hints.contains("-truetype"),
        "must skip flip conflicting with SCC strict incoming USE dep:\n{hints}"
    );

    // Non-SCC parent `app-misc/viewer` requires `harfbuzz[truetype]`: clean flip
    // on `freetype` must be preferred over the conflicting flip on `harfbuzz`.
    let mut eco_ext = EcoBuilder::new();
    eco_ext.make_use("harfbuzz truetype");
    eco_ext
        .repo("app-misc/viewer-1.0")
        .rdepend("media-libs/freetype media-libs/harfbuzz[truetype]");
    eco_ext
        .repo("media-libs/freetype-2.13.3")
        .iuse("harfbuzz")
        .depend("harfbuzz? ( media-libs/harfbuzz )");
    eco_ext
        .repo("media-libs/harfbuzz-10.0.0")
        .iuse("truetype")
        .depend("truetype? ( media-libs/freetype )");

    let c_ext = expect_cycle(eco_ext, &["app-misc/viewer"]);
    let ext_hints = c_ext.hints.join("\n");
    assert!(
        ext_hints.contains("USE=\"-harfbuzz\" mortis weave -1 media-libs/freetype"),
        "{ext_hints}"
    );
    assert!(
        !ext_hints.contains("-truetype"),
        "clean flip should suppress conflicting flip when a clean flip exists:\n{ext_hints}"
    );
}

#[test]
fn available_binpkg_hint_emitted_when_binpkg_breaks_build_cycle() {
    let mut eco = EcoBuilder::new();
    eco.repo("cat/a-1.0").depend("cat/b");
    eco.repo("cat/b-1.0").depend("cat/a");
    eco.binpkg("cat/a-1.0", 1);

    let c = expect_cycle(eco, &["cat/a"]);
    let hints = c.hints.join("\n");
    assert!(
        hints.contains(
            "Binary package available for cat/a-1.0: retry with -k/-g to break this build-time cycle automatically"
        ),
        "expected concrete binpkg hint for cat/a-1.0, got:\n{hints}"
    );
    assert!(
        !hints.contains("USE="),
        "unconditional cycle should not suggest bogus USE flips:\n{hints}"
    );

    // An `IDEPEND <-> IDEPEND` cycle is NOT broken by a binary package (binpkgs
    // still require IDEPEND), so do not emit the automatic-break binpkg hint.
    let mut eco_idep = EcoBuilder::new();
    eco_idep.repo("cat/a-1.0").idepend("cat/b");
    eco_idep.repo("cat/b-1.0").idepend("cat/a");
    eco_idep.binpkg("cat/a-1.0", 1).idepend("cat/b");

    let c_idep = expect_cycle(eco_idep, &["cat/a"]);
    let idep_hints = c_idep.hints.join("\n");
    assert!(
        !idep_hints.contains("Binary package available for cat/a-1.0"),
        "binpkg cannot break an IDEPEND-only cycle:\n{idep_hints}"
    );
}

#[test]
fn pure_unconditional_cycle_and_three_node_ordered_rendering() {
    // Pure 2-node unconditional DEPEND <-> DEPEND cycle.
    let mut eco2 = EcoBuilder::new();
    eco2.repo("cat/a-1.0").depend("cat/b");
    eco2.repo("cat/b-1.0").depend("cat/a");

    let c2 = expect_cycle(eco2, &["cat/a"]);
    assert_eq!(
        c2.summary,
        "unbreakable build-time circular dependency: cat/a-1.0 <-> cat/b-1.0"
    );
    assert_eq!(
        c2.explanation,
        concat!(
            "  cat/a-1.0 --[DEPEND (unconditional)]--> cat/b-1.0\n",
            "  cat/b-1.0 --[DEPEND (unconditional)]--> cat/a-1.0",
        )
    );
    let hints2 = c2.hints.join("\n");
    assert!(
        hints2.contains("No single toggleable USE flag") && hints2.contains("-k/-g"),
        "expected clean unconditional fallback hint, got:\n{hints2}"
    );
    assert!(!hints2.contains("USE="), "{hints2}");

    // 3-node cycle `cat/a -> cat/c -> cat/b -> cat/a` renders in chain order,
    // with `|| ( ... )` USE-guarded edge detected on `cat/c`.
    let mut eco3 = EcoBuilder::new();
    eco3.make_use("extra");
    eco3.repo("cat/a-1.0").bdepend("cat/c");
    eco3.repo("cat/c-1.0")
        .iuse("extra")
        .depend("extra? ( || ( cat/b cat/other ) )");
    eco3.repo("cat/b-1.0").depend("cat/a");

    let c3 = expect_cycle(eco3, &["cat/a"]);
    assert_eq!(
        c3.summary,
        "unbreakable build-time circular dependency: cat/a-1.0 <-> cat/c-1.0 <-> cat/b-1.0"
    );
    assert_eq!(
        c3.explanation,
        concat!(
            "  cat/a-1.0 --[BDEPEND (unconditional)]--> cat/c-1.0\n",
            "  cat/c-1.0 --[DEPEND, USE=\"extra\"]--> cat/b-1.0\n",
            "  cat/b-1.0 --[DEPEND (unconditional)]--> cat/a-1.0",
        )
    );
    let hints3 = c3.hints.join("\n");
    assert!(
        hints3.contains("USE=\"-extra\" mortis weave -1 cat/c"),
        "expected -extra breaker on cat/c, got:\n{hints3}"
    );
}

#[test]
fn graph_verification_ranks_full_scc_breakers_rejects_chords_and_handles_anyof_and_hard_blockers() {
    // 1. Figure-8 SCC: `master` breaks BOTH loops while `x` and `y` only shrink
    //    the SCC from 3 to 2 -> full breaker `master` strictly wins!
    let mut eco_fig8 = EcoBuilder::new();
    eco_fig8.make_use("master x y");
    eco_fig8
        .repo("cat/a-1.0")
        .iuse("master x y")
        .depend("master? ( x? ( cat/b ) y? ( cat/c ) )");
    eco_fig8.repo("cat/b-1.0").depend("cat/a");
    eco_fig8.repo("cat/c-1.0").depend("cat/a");

    let c_fig8 = expect_cycle(eco_fig8, &["cat/a"]);
    let fig8_hints = c_fig8.hints.join("\n");
    assert!(
        fig8_hints.contains("USE=\"-master\" mortis weave -1 cat/a"),
        "{fig8_hints}"
    );
    assert!(
        !fig8_hints.contains("-x") && !fig8_hints.contains("-y"),
        "full SCC breaker must suppress partial reducers:\n{fig8_hints}"
    );

    // 2. Useless conditional chord on an unconditional 3-node cycle must be rejected!
    let mut eco_chord = EcoBuilder::new();
    eco_chord.make_use("chord");
    eco_chord
        .repo("cat/a-1.0")
        .iuse("chord")
        .depend("cat/b chord? ( cat/c )");
    eco_chord.repo("cat/b-1.0").depend("cat/c");
    eco_chord.repo("cat/c-1.0").depend("cat/a");

    let c_chord = expect_cycle(eco_chord, &["cat/a"]);
    let chord_hints = c_chord.hints.join("\n");
    assert!(
        !chord_hints.contains("-chord"),
        "removing a non-breaking chord must not be suggested:\n{chord_hints}"
    );

    // 3. Conditional inside `|| ( foo? ( cat/b ) cat/other )` + implicit `amd64?` rejection.
    let mut eco_anyof = EcoBuilder::new();
    eco_anyof.make_use("foo");
    eco_anyof.repo("cat/other-1.0");
    eco_anyof
        .repo("cat/a-1.0")
        .iuse("foo")
        .depend("|| ( foo? ( cat/b ) cat/other )");
    eco_anyof.repo("cat/b-1.0").depend("amd64? ( cat/a )");

    let c_anyof = expect_cycle(eco_anyof, &["cat/a"]);
    let anyof_hints = c_anyof.hints.join("\n");
    assert!(
        anyof_hints.contains("USE=\"-foo\" mortis weave -1 cat/a"),
        "{anyof_hints}"
    );
    assert!(
        !anyof_hints.contains("-amd64"),
        "implicit ARCH flag must never be suggested:\n{anyof_hints}"
    );

    // 4. Hard-blocker cycle: `cat/a-2.0` hard-blocks installed `cat/b-1.0` (being
    //    upgraded to `cat/b-2.0`), while `cat/b-2.0` unconditionally `DEPEND`s on `cat/a`.
    let mut eco_blk = EcoBuilder::new();
    eco_blk.vdb("cat/b-1.0");
    eco_blk.repo("cat/a-2.0").rdepend("!!<cat/b-2.0");
    eco_blk.repo("cat/b-2.0").depend("cat/a");
    let mut r = req(&["cat/a", "cat/b"]);
    r.upgrade.update = true;
    let plan_blk = Engine::resolve_loaded(&eco_blk.build(), &r);
    assert_eq!(plan_blk.status, ResolveStatus::Unsat);
    let c_blk = plan_blk.conflict.unwrap();
    assert_eq!(c_blk.reason, ConflictReason::Cycle);
    assert!(c_blk.explanation.contains("--[!!blocker]-->"), "{c_blk:?}");
    assert!(
        c_blk.hints.join("\n").contains("hard !!blocker"),
        "{c_blk:?}"
    );
}
