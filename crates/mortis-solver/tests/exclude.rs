//! Integration tests for Portage 3.0.83 `--exclude`, `--usepkg-exclude`,
//! `--usepkg-include`, `--getbinpkg-exclude`, `--getbinpkg-include`, and
//! `--usepkg-exclude-live` semantics in `mortis-solver`.

mod common;

use common::{EcoBuilder, cpvs, req};
use mortis_plan::{
    ActionKind, DepcleanRequest, ResolvePlan, ResolveRequest, ResolveStatus, Resolver,
};
use mortis_solver::{Engine, SolverConfig, SolverData, validate_resolve_filters};

fn kind_of(plan: &ResolvePlan, cpv: &str) -> ActionKind {
    plan.actions
        .iter()
        .find(|a| a.cpv == cpv)
        .unwrap_or_else(|| panic!("expected action for {cpv}, got {:?}", cpvs(plan)))
        .kind
}

fn is_remote_of(plan: &ResolvePlan, cpv: &str) -> bool {
    plan.actions
        .iter()
        .find(|a| a.cpv == cpv)
        .unwrap_or_else(|| panic!("expected action for {cpv}, got {:?}", cpvs(plan)))
        .is_remote_binpkg
}

fn assert_unfixable_unsat(plan: &ResolvePlan, expected_needle: &str) {
    assert_eq!(plan.status, ResolveStatus::Unsat);
    let conflict = plan.conflict.as_ref().expect("UNSAT carries conflict");
    let combined = format!(
        "{}\n{}\n{}",
        conflict.summary,
        conflict.explanation,
        conflict.hints.join("\n")
    );
    assert!(
        combined.contains(expected_needle),
        "expected conflict to contain {expected_needle:?}, got:\n{combined}"
    );
    assert!(
        conflict.config_changes.is_empty(),
        "exclude conflict must produce zero config_changes, got {:?}",
        conflict.config_changes
    );
    assert!(
        conflict.config_fixes.is_empty(),
        "exclude conflict must produce zero config_fixes, got {:?}",
        conflict.config_fixes
    );
    assert!(conflict.has_unfixable_conjunctive);
    assert!(!conflict.is_purely_fixable());
}

fn build_three_pkg_binpkg_eco(remote_only: bool) -> SolverData {
    let mut eco = EcoBuilder::new();
    for pkg in ["app-misc/foo-1.0", "app-misc/bar-1.0", "dev-libs/baz-1.0"] {
        eco.repo(pkg);
        if remote_only {
            eco.binpkg(pkg, 10)
                .remote("gentoo-binhost", "https://binhost.example/", None);
        } else {
            eco.binpkg(pkg, 1);
        }
    }
    eco.build()
}

#[test]
fn udn_world_skips_excluded_installed_while_upgrading_others() {
    let mut eco = EcoBuilder::new();
    eco.vdb("app-misc/foo-1.0");
    eco.vdb("app-misc/bar-1.0");
    eco.vdb("app-misc/baz-1.0");
    eco.repo("app-misc/foo-1.0");
    eco.repo("app-misc/foo-2.0");
    eco.repo("app-misc/bar-1.0");
    eco.repo("app-misc/bar-2.0");
    eco.repo("app-misc/baz-1.0");
    eco.repo("app-misc/baz-2.0");
    eco.world(&["app-misc/foo", "app-misc/bar", "app-misc/baz"]);
    let data = eco.build();

    let mut r = req(&["@world"]);
    r.upgrade.update = true;
    r.upgrade.deep = true;
    r.upgrade.newuse = true;
    // Space-separated list mirrors Portage `--exclude "app-misc/foo app-misc/baz"`.
    r.selection.exclude = vec!["app-misc/foo app-misc/baz".into()];

    let plan = Engine::resolve_loaded(&data, &r);
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    assert_eq!(cpvs(&plan), ["app-misc/bar-2.0"]);
}

#[test]
fn emptytree_newuse_changed_use_rebuilt_binpkg_and_explicit_target_keep_excluded_vdb() {
    let mut eco = EcoBuilder::new();
    eco.make_use("ssl");
    eco.vdb("app-misc/foo-1.0").iuse("ssl").build_time(100);
    eco.vdb("app-misc/bar-1.0").iuse("ssl").build_time(100);
    eco.repo("app-misc/foo-1.0").iuse("ssl");
    eco.repo("app-misc/bar-1.0").iuse("ssl");
    eco.binpkg("app-misc/foo-1.0", 2)
        .iuse("ssl")
        .use_flags(&["ssl"])
        .build_time(999);
    eco.binpkg("app-misc/bar-1.0", 2)
        .iuse("ssl")
        .use_flags(&["ssl"])
        .build_time(999);
    eco.world(&["app-misc/foo", "app-misc/bar"]);
    let data = eco.build();

    // 1. --emptytree: keeps excluded installed foo untouched, rebuilds bar.
    let mut r_e = req(&["@world"]);
    r_e.upgrade.empty_tree = true;
    r_e.selection.exclude = vec!["app-misc/foo".into()];
    let p_e = Engine::resolve_loaded(&data, &r_e);
    assert!(p_e.is_resolved(), "{:?}", p_e.conflict);
    assert_eq!(cpvs(&p_e), ["app-misc/bar-1.0"]);

    // 2. -N (--newuse): keeps excluded installed foo untouched, rebuilds bar.
    let mut r_n = req(&["@world"]);
    r_n.upgrade.newuse = true;
    r_n.selection.exclude = vec!["foo".into()];
    let p_n = Engine::resolve_loaded(&data, &r_n);
    assert!(p_n.is_resolved(), "{:?}", p_n.conflict);
    assert_eq!(cpvs(&p_n), ["app-misc/bar-1.0"]);

    // 3. -U (--changed-use): keeps excluded installed foo untouched, rebuilds bar.
    let mut r_u = req(&["@world"]);
    r_u.upgrade.changed_use = true;
    r_u.selection.exclude = vec!["app-misc/foo".into()];
    let p_u = Engine::resolve_loaded(&data, &r_u);
    assert!(p_u.is_resolved(), "{:?}", p_u.conflict);
    assert_eq!(cpvs(&p_u), ["app-misc/bar-1.0"]);

    // 4. --rebuilt-binaries=y -k: skips rebuilt binpkg for excluded foo, replaces bar.
    let mut r_rb = req(&["@world"]);
    r_rb.binpkg.usepkg = true;
    r_rb.binpkg.rebuilt_binaries = Some(true);
    r_rb.selection.exclude = vec!["app-misc/foo".into()];
    let p_rb = Engine::resolve_loaded(&data, &r_rb);
    assert!(p_rb.is_resolved(), "{:?}", p_rb.conflict);
    assert_eq!(cpvs(&p_rb), ["app-misc/bar-1.0"]);
    assert_eq!(kind_of(&p_rb, "app-misc/bar-1.0"), ActionKind::Binpkg);

    // 5. Explicit non-set CLI target matching --exclude when installed -> no-op merge.
    let mut r_exp = req(&["app-misc/foo"]);
    r_exp.selection.exclude = vec!["app-misc/foo".into()];
    let p_exp = Engine::resolve_loaded(&data, &r_exp);
    assert!(p_exp.is_resolved(), "{:?}", p_exp.conflict);
    assert!(p_exp.actions.is_empty());
}

#[test]
fn portage_emptytree_reinstall_unsatisfiability_parity() {
    // Mirrors Portage `test_emptytree_reinstall_unsatisfiability.py`:
    // A -> B -> C[foo]; installed C-1 has USE=foo while repo C-1 defaults to -foo.
    // `--emptytree --exclude dev-libs/C dev-libs/A` keeps installed C-1 intact and
    // rebuilds only B-1 and A-1.
    let mut eco = EcoBuilder::new();
    eco.repo("dev-libs/A-1")
        .rdepend("dev-libs/B")
        .depend("dev-libs/B");
    eco.repo("dev-libs/B-1")
        .rdepend("dev-libs/C[foo]")
        .depend("dev-libs/C[foo]");
    eco.repo("dev-libs/C-1").iuse("foo");

    eco.vdb("dev-libs/A-1")
        .rdepend("dev-libs/B")
        .depend("dev-libs/B");
    eco.vdb("dev-libs/B-1")
        .rdepend("dev-libs/C[foo]")
        .depend("dev-libs/C[foo]");
    eco.vdb("dev-libs/C-1").iuse("foo").use_flags(&["foo"]);
    let data = eco.build();

    let mut r = req(&["dev-libs/A"]);
    r.upgrade.empty_tree = true;
    r.selection.exclude = vec!["dev-libs/C".into()];
    let plan = Engine::resolve_loaded(&data, &r);
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    assert_eq!(cpvs(&plan), ["dev-libs/B-1", "dev-libs/A-1"]);
}

#[test]
fn versioned_exclude_selects_non_excluded_satisfying_version() {
    let mut eco = EcoBuilder::new();
    eco.vdb("app-misc/foo-1.0");
    eco.repo("app-misc/foo-1.0");
    eco.repo("app-misc/foo-1.5");
    eco.repo("app-misc/foo-2.0");
    eco.world(&["app-misc/foo"]);
    let data = eco.build();

    // Bare versioned exclude `--exclude '>=foo-2.0'` lets `-u` pick foo-1.5.
    let mut r_bare = req(&["@world"]);
    r_bare.upgrade.update = true;
    r_bare.selection.exclude = vec![">=foo-2.0".into()];
    let p_bare = Engine::resolve_loaded(&data, &r_bare);
    assert!(p_bare.is_resolved(), "{:?}", p_bare.conflict);
    assert_eq!(cpvs(&p_bare), ["app-misc/foo-1.5"]);

    // Full versioned exclude `--exclude '>=app-misc/foo-2.0'` lets `-u` pick foo-1.5.
    let mut r_full = req(&["@world"]);
    r_full.upgrade.update = true;
    r_full.selection.exclude = vec![">=app-misc/foo-2.0".into()];
    let p_full = Engine::resolve_loaded(&data, &r_full);
    assert!(p_full.is_resolved(), "{:?}", p_full.conflict);
    assert_eq!(cpvs(&p_full), ["app-misc/foo-1.5"]);

    // Fresh install excluding older version (`<app-misc/foo-2.0`) selects 2.0.
    let mut eco_fresh = EcoBuilder::new();
    eco_fresh.repo("app-misc/foo-1.5");
    eco_fresh.repo("app-misc/foo-2.0");
    let data_fresh = eco_fresh.build();

    let mut r_old = req(&["app-misc/foo"]);
    r_old.selection.exclude = vec!["<app-misc/foo-2.0".into()];
    let p_old = Engine::resolve_loaded(&data_fresh, &r_old);
    assert!(p_old.is_resolved(), "{:?}", p_old.conflict);
    assert_eq!(cpvs(&p_old), ["app-misc/foo-2.0"]);

    // Fresh install excluding newer version (`>=app-misc/foo-2.0`) selects 1.5.
    let mut r_new = req(&["app-misc/foo"]);
    r_new.selection.exclude = vec![">=app-misc/foo-2.0".into()];
    let p_new = Engine::resolve_loaded(&data_fresh, &r_new);
    assert!(p_new.is_resolved(), "{:?}", p_new.conflict);
    assert_eq!(cpvs(&p_new), ["app-misc/foo-1.5"]);
}

#[test]
fn slotted_repo_bare_and_wildcard_exclude_atoms() {
    let mut eco = EcoBuilder::new();
    eco.add_repo_cfg("overlay", "/nonexistent/repo/overlay".into(), 50);

    // Multi-slot python: exclude 3.12 only, upgrade 3.13.
    eco.vdb("dev-lang/python-3.12.5").slot("3.12");
    eco.vdb("dev-lang/python-3.13.1").slot("3.13");
    eco.repo("dev-lang/python-3.12.9").slot("3.12");
    eco.repo("dev-lang/python-3.13.5").slot("3.13");

    // Multi-repo foo: exclude ::overlay, upgrade to gentoo 1.5 instead of overlay 2.0.
    eco.vdb("app-misc/foo-1.0").repo_name("gentoo");
    eco.repo("app-misc/foo-1.5").repo_name("gentoo");
    eco.repo("app-misc/foo-2.0").repo_name("overlay");

    // Multi-category bare name `rust`: exclude `rust` matches both dev-lang/rust and virtual/rust.
    eco.vdb("dev-lang/rust-1.84.0");
    eco.vdb("virtual/rust-1.84.0");
    eco.repo("dev-lang/rust-1.85.0");
    eco.repo("virtual/rust-1.85.0");

    // Category wildcard target.
    eco.vdb("media-libs/alpha-1.0");
    eco.repo("media-libs/alpha-2.0");

    eco.world(&[
        "dev-lang/python:3.12",
        "dev-lang/python:3.13",
        "app-misc/foo",
        "dev-lang/rust",
        "virtual/rust",
        "media-libs/alpha",
    ]);
    let data = eco.build();

    let mut r = req(&["@world"]);
    r.upgrade.update = true;
    r.upgrade.deep = true;
    r.selection.exclude = vec![
        "dev-lang/python:3.12".into(),
        "app-misc/foo::overlay".into(),
        "rust".into(),
        "media-libs/*".into(),
    ];
    let plan = Engine::resolve_loaded(&data, &r);
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    assert_eq!(cpvs(&plan), ["app-misc/foo-1.5", "dev-lang/python-3.13.5"]);

    // Verify `*/*::overlay` and bare `foo::overlay` also exclude overlay candidates.
    for pat in ["*/*::overlay", "foo::overlay"] {
        let mut r_repo = req(&["app-misc/foo"]);
        r_repo.upgrade.update = true;
        r_repo.selection.exclude = vec![pat.into()];
        let p_repo = Engine::resolve_loaded(&data, &r_repo);
        assert!(p_repo.is_resolved(), "{pat}: {:?}", p_repo.conflict);
        assert_eq!(cpvs(&p_repo), ["app-misc/foo-1.5"]);
    }
}

#[test]
fn uninstalled_target_and_required_dep_fail_cleanly_unfixable() {
    let mut eco = EcoBuilder::new();
    eco.vdb("dev-libs/bar-1.0");
    eco.repo("app-misc/foo-1.0");
    eco.repo("app-misc/app-1.0").rdepend(">=dev-libs/bar-2.0");
    // Also mark bar-2.0 as ~amd64 to verify --autounmask-write never proposes
    // a bogus keyword change for a package excluded by --exclude.
    eco.repo("dev-libs/bar-2.0").keywords("~amd64");
    eco.repo("app-misc/use-app-1.0")
        .rdepend("dev-libs/use-dep[ssl]");
    eco.repo("dev-libs/use-dep-1.0").iuse("ssl");
    let data = eco.build();

    // 1. Explicit uninstalled CLI target matching --exclude -> UNSAT + unfixable.
    let mut r_target = req(&["app-misc/foo"]);
    r_target.selection.exclude = vec!["app-misc/foo".into()];
    let p_target = Engine::resolve_loaded(&data, &r_target);
    assert_unfixable_unsat(&p_target, "excluded by --exclude 'app-misc/foo'");

    // 2. Required uninstalled version matching --exclude (even with ~amd64) -> UNSAT + unfixable.
    let mut r_dep = req(&["app-misc/app"]);
    r_dep.selection.exclude = vec!["dev-libs/bar".into()];
    let p_dep = Engine::resolve_loaded(&data, &r_dep);
    assert_unfixable_unsat(&p_dep, "excluded by --exclude 'dev-libs/bar'");

    // 3. Required uninstalled dep with USE-dep mismatch + --exclude -> UNSAT + unfixable.
    let mut r_use = req(&["app-misc/use-app"]);
    r_use.selection.exclude = vec!["dev-libs/use-dep".into()];
    let p_use = Engine::resolve_loaded(&data, &r_use);
    assert_unfixable_unsat(&p_use, "excluded by --exclude 'dev-libs/use-dep'");
}

#[test]
fn invalid_and_unsupported_filter_atoms_rejected_cleanly() {
    let bad_atoms = [
        "@world",
        "@system",
        "invalid//atom",
        "dev-lang/rust-1.0",
        "foo-1.0",
        "!dev-lang/rust",
        "!!dev-lang/rust",
        "dev-lang/rust[lto]",
        ">=dev-lang/rust",
        "dev-lang/rust::",
        "dev-lang/rust:",
    ];

    let eco = EcoBuilder::new();
    let data = eco.build();
    let engine = Engine::new(SolverConfig::default());

    for bad in bad_atoms {
        let mut r = req(&[]);
        r.selection.exclude = vec![bad.into()];

        // 1. Public validator returns PlanError::Source.
        let err = validate_resolve_filters(&r)
            .expect_err(&format!("expected --exclude '{bad}' to be rejected"));
        let msg = err.to_string();
        assert!(
            msg.contains("--exclude"),
            "unexpected error for {bad}: {msg}"
        );
        if bad.starts_with('@') {
            assert!(
                msg.contains("not supported"),
                "expected clear @set rejection for {bad}: {msg}"
            );
        }

        // 2. Resolver::resolve returns Err(PlanError) before touching disk.
        assert!(engine.resolve(&r).is_err());

        // 3. Engine::build_manifest_loaded returns Err(PlanError).
        assert!(Engine::build_manifest_loaded(&data, &r).is_err());

        // 4. Engine::resolve_loaded never silently ignores invalid atoms (even with empty targets).
        let plan = Engine::resolve_loaded(&data, &r);
        assert_eq!(plan.status, ResolveStatus::Unsat);
        assert!(plan.conflict.as_ref().unwrap().has_unfixable_conjunctive);
    }

    // Invalid atoms in binpkg filter flags are also rejected via PlanError.
    for mut r in [
        ResolveRequest {
            selection: mortis_plan::SelectionPolicy {
                usepkg_exclude: vec!["@world".into()],
                ..Default::default()
            },
            ..Default::default()
        },
        ResolveRequest {
            selection: mortis_plan::SelectionPolicy {
                usepkg_include: vec!["bad//atom".into()],
                ..Default::default()
            },
            ..Default::default()
        },
        ResolveRequest {
            selection: mortis_plan::SelectionPolicy {
                getbinpkg_exclude: vec!["!cat/pkg".into()],
                ..Default::default()
            },
            ..Default::default()
        },
        ResolveRequest {
            selection: mortis_plan::SelectionPolicy {
                getbinpkg_include: vec!["cat/pkg[ssl]".into()],
                ..Default::default()
            },
            ..Default::default()
        },
    ] {
        r.targets = vec!["app-misc/foo".into()];
        assert!(validate_resolve_filters(&r).is_err());
    }
}

#[test]
fn usepkg_exclude_and_include_precedence_wildcards_and_fallback() {
    let data = build_three_pkg_binpkg_eco(false);
    let targets = ["app-misc/foo", "app-misc/bar", "dev-libs/baz"];

    // 1. Without -k/-g/-G, --usepkg-exclude has no effect (source ebuilds chosen).
    let mut r_no_k = req(&targets);
    r_no_k.selection.usepkg_exclude = vec!["foo".into()];
    let p_no_k = Engine::resolve_loaded(&data, &r_no_k);
    assert!(p_no_k.is_resolved());
    assert_eq!(kind_of(&p_no_k, "app-misc/foo-1.0"), ActionKind::Ebuild);

    // 2. --usepkg-exclude single bare atom falls back to source ebuild for foo only.
    let mut r_excl = req(&targets);
    r_excl.binpkg.usepkg = true;
    r_excl.selection.usepkg_exclude = vec!["foo".into()];
    let p_excl = Engine::resolve_loaded(&data, &r_excl);
    assert!(p_excl.is_resolved());
    assert_eq!(kind_of(&p_excl, "app-misc/foo-1.0"), ActionKind::Ebuild);
    assert_eq!(kind_of(&p_excl, "app-misc/bar-1.0"), ActionKind::Binpkg);
    assert_eq!(kind_of(&p_excl, "dev-libs/baz-1.0"), ActionKind::Binpkg);

    // 3. --usepkg-include whitelist uses binpkg ONLY for matching atoms.
    let mut r_incl = req(&targets);
    r_incl.binpkg.usepkg = true;
    r_incl.selection.usepkg_include = vec!["foo".into()];
    let p_incl = Engine::resolve_loaded(&data, &r_incl);
    assert!(p_incl.is_resolved());
    assert_eq!(kind_of(&p_incl, "app-misc/foo-1.0"), ActionKind::Binpkg);
    assert_eq!(kind_of(&p_incl, "app-misc/bar-1.0"), ActionKind::Ebuild);
    assert_eq!(kind_of(&p_incl, "dev-libs/baz-1.0"), ActionKind::Ebuild);

    // 4. Category wildcard include + specific exclude.
    let mut r_combo = req(&targets);
    r_combo.binpkg.usepkg = true;
    r_combo.selection.usepkg_include = vec!["app-misc/*".into()];
    r_combo.selection.usepkg_exclude = vec!["app-misc/bar".into()];
    let p_combo = Engine::resolve_loaded(&data, &r_combo);
    assert!(p_combo.is_resolved());
    assert_eq!(kind_of(&p_combo, "app-misc/foo-1.0"), ActionKind::Binpkg);
    assert_eq!(kind_of(&p_combo, "app-misc/bar-1.0"), ActionKind::Ebuild);
    assert_eq!(kind_of(&p_combo, "dev-libs/baz-1.0"), ActionKind::Ebuild);

    // 5. Portage 3.0.83 exact precedence (`depgraph.py:7953`):
    //    `--usepkg-exclude '*/*' --usepkg-include foo` excludes ALL binpkgs because
    //    `*/*` and `*/foo` are distinct atoms (not cancelled out) and `in_exclude` wins.
    let mut r_star = req(&targets);
    r_star.binpkg.usepkg = true;
    r_star.selection.usepkg_exclude = vec!["*/*".into()];
    r_star.selection.usepkg_include = vec!["foo".into()];
    let p_star = Engine::resolve_loaded(&data, &r_star);
    assert!(p_star.is_resolved());
    assert_eq!(kind_of(&p_star, "app-misc/foo-1.0"), ActionKind::Ebuild);
    assert_eq!(kind_of(&p_star, "app-misc/bar-1.0"), ActionKind::Ebuild);
    assert_eq!(kind_of(&p_star, "dev-libs/baz-1.0"), ActionKind::Ebuild);

    // 6. Portage 3.0.83 exact overlap cancellation (`actions.py:3120-3129`):
    //    identical canonical atoms in both lists cancel out with a warning.
    let mut r_overlap = req(&targets);
    r_overlap.binpkg.usepkg = true;
    r_overlap.selection.usepkg_exclude = vec!["foo".into(), "bar".into()];
    r_overlap.selection.usepkg_include = vec!["*/foo".into()];
    let p_overlap = Engine::resolve_loaded(&data, &r_overlap);
    assert!(p_overlap.is_resolved());
    assert_eq!(kind_of(&p_overlap, "app-misc/foo-1.0"), ActionKind::Binpkg);
    assert_eq!(kind_of(&p_overlap, "app-misc/bar-1.0"), ActionKind::Ebuild);
    assert_eq!(kind_of(&p_overlap, "dev-libs/baz-1.0"), ActionKind::Binpkg);
    assert!(
        p_overlap
            .warnings
            .iter()
            .any(|w| w.contains("--usepkg-exclude") && w.contains("--usepkg-include")),
        "expected overlap warning, got {:?}",
        p_overlap.warnings
    );

    // 7. Under --usepkgonly (-G), excluding a required package's binpkg fails UNSAT.
    let mut r_only = req(&["app-misc/foo"]);
    r_only.binpkg.usepkgonly = true;
    r_only.selection.usepkg_exclude = vec!["app-misc/foo".into()];
    let p_only = Engine::resolve_loaded(&data, &r_only);
    assert_unfixable_unsat(&p_only, "--usepkg-exclude");
}

#[test]
fn getbinpkg_exclude_and_include_gate_remote_binpkgs_only() {
    let mut eco = EcoBuilder::new();
    // foo has BOTH a local $PKGDIR binpkg and a newer remote binpkg.
    eco.repo("app-misc/foo-1.0");
    eco.binpkg("app-misc/foo-1.0", 1).build_time(100);
    eco.binpkg("app-misc/foo-1.0", 2).build_time(200).remote(
        "gentoo-binhost",
        "https://binhost.example/",
        None,
    );

    // bar and baz have ONLY remote binpkgs + source ebuilds.
    eco.repo("app-misc/bar-1.0");
    eco.binpkg("app-misc/bar-1.0", 10)
        .remote("gentoo-binhost", "https://binhost.example/", None);
    eco.repo("dev-libs/baz-1.0");
    eco.binpkg("dev-libs/baz-1.0", 10)
        .remote("gentoo-binhost", "https://binhost.example/", None);
    let data = eco.build();
    let targets = ["app-misc/foo", "app-misc/bar", "dev-libs/baz"];

    // 1. --getbinpkg-exclude foo bar: foo falls back to local binpkg, bar falls back
    //    to source ebuild, baz still uses remote binpkg.
    let mut r_excl = req(&targets);
    r_excl.binpkg.getbinpkg = true;
    r_excl.selection.getbinpkg_exclude = vec!["foo".into(), "bar".into()];
    let p_excl = Engine::resolve_loaded(&data, &r_excl);
    assert!(p_excl.is_resolved());
    assert_eq!(kind_of(&p_excl, "app-misc/foo-1.0"), ActionKind::Binpkg);
    assert!(!is_remote_of(&p_excl, "app-misc/foo-1.0"));
    assert_eq!(kind_of(&p_excl, "app-misc/bar-1.0"), ActionKind::Ebuild);
    assert_eq!(kind_of(&p_excl, "dev-libs/baz-1.0"), ActionKind::Binpkg);
    assert!(is_remote_of(&p_excl, "dev-libs/baz-1.0"));

    // 2. --getbinpkg-include bar: bar uses remote binpkg, foo STILL uses local binpkg
    //    (local $PKGDIR unaffected), baz falls back to source ebuild.
    let mut r_incl = req(&targets);
    r_incl.binpkg.getbinpkg = true;
    r_incl.selection.getbinpkg_include = vec!["bar".into()];
    let p_incl = Engine::resolve_loaded(&data, &r_incl);
    assert!(p_incl.is_resolved());
    assert_eq!(kind_of(&p_incl, "app-misc/foo-1.0"), ActionKind::Binpkg);
    assert!(!is_remote_of(&p_incl, "app-misc/foo-1.0"));
    assert_eq!(kind_of(&p_incl, "app-misc/bar-1.0"), ActionKind::Binpkg);
    assert!(is_remote_of(&p_incl, "app-misc/bar-1.0"));
    assert_eq!(kind_of(&p_incl, "dev-libs/baz-1.0"), ActionKind::Ebuild);

    // 3. Exact overlap cancellation in --getbinpkg-exclude / --getbinpkg-include.
    let mut r_ov = req(&["app-misc/bar"]);
    r_ov.binpkg.getbinpkg = true;
    r_ov.selection.getbinpkg_exclude = vec!["bar".into()];
    r_ov.selection.getbinpkg_include = vec!["bar".into()];
    let p_ov = Engine::resolve_loaded(&data, &r_ov);
    assert!(p_ov.is_resolved());
    assert_eq!(kind_of(&p_ov, "app-misc/bar-1.0"), ActionKind::Binpkg);
    assert!(is_remote_of(&p_ov, "app-misc/bar-1.0"));
    assert!(
        p_ov.warnings
            .iter()
            .any(|w| w.contains("--getbinpkg-exclude") && w.contains("--getbinpkg-include"))
    );

    // 4. Remote-only package excluded under -g -G -> UNSAT + unfixable.
    let remote_data = build_three_pkg_binpkg_eco(true);
    let mut r_only = req(&["app-misc/bar"]);
    r_only.binpkg.getbinpkg = true;
    r_only.binpkg.usepkgonly = true;
    r_only.selection.getbinpkg_exclude = vec!["app-misc/bar".into()];
    let p_only = Engine::resolve_loaded(&remote_data, &r_only);
    assert_unfixable_unsat(&p_only, "--getbinpkg-exclude");
}

#[test]
fn par2_binrepos_conf_getbinpkg_exclude_include_and_cli_overrides() {
    let mut eco = EcoBuilder::new();
    eco.config
        .binrepos
        .push(mortis_store::config::BinrepoConfig {
            name: "host-excl".into(),
            sync_uri: "https://excl.example/amd64".into(),
            priority: 20,
            getbinpkg_exclude: vec!["sys-kernel/*".into()],
            ..Default::default()
        });
    eco.config
        .binrepos
        .push(mortis_store::config::BinrepoConfig {
            name: "host-incl".into(),
            sync_uri: "https://incl.example/amd64".into(),
            priority: 10,
            getbinpkg_include: vec!["dev-libs/*".into()],
            ..Default::default()
        });

    eco.repo("sys-kernel/gentoo-kernel-6.12.0");
    eco.binpkg("sys-kernel/gentoo-kernel-6.12.0", 1).remote(
        "host-excl",
        "https://excl.example/amd64",
        None,
    );
    eco.repo("dev-libs/libfoo-1.0");
    eco.binpkg("dev-libs/libfoo-1.0", 1)
        .remote("host-incl", "https://incl.example/amd64", None);
    eco.repo("app-misc/other-1.0");
    eco.binpkg("app-misc/other-1.0", 1)
        .remote("host-incl", "https://incl.example/amd64", None);
    let data = eco.build();

    // 1. No CLI flags: host-excl excludes sys-kernel/* -> source ebuild;
    //    host-incl includes only dev-libs/* -> libfoo uses remote binpkg, other falls back to ebuild.
    let mut r1 = req(&[
        "sys-kernel/gentoo-kernel",
        "dev-libs/libfoo",
        "app-misc/other",
    ]);
    r1.binpkg.getbinpkg = true;
    let p1 = Engine::resolve_loaded(&data, &r1);
    assert!(p1.is_resolved(), "{:?}", p1.conflict);
    assert_eq!(
        kind_of(&p1, "sys-kernel/gentoo-kernel-6.12.0"),
        ActionKind::Ebuild
    );
    assert_eq!(kind_of(&p1, "dev-libs/libfoo-1.0"), ActionKind::Binpkg);
    assert_eq!(kind_of(&p1, "app-misc/other-1.0"), ActionKind::Ebuild);

    // 2. CLI `--getbinpkg-include sys-kernel/*` overrides binrepos.conf `getbinpkg-exclude = sys-kernel/*`
    //    (Portage bintree.py:1408-1419).
    let mut r2 = req(&["sys-kernel/gentoo-kernel"]);
    r2.binpkg.getbinpkg = true;
    r2.selection.getbinpkg_include = vec!["sys-kernel/*".into()];
    let p2 = Engine::resolve_loaded(&data, &r2);
    assert!(p2.is_resolved(), "{:?}", p2.conflict);
    assert_eq!(
        kind_of(&p2, "sys-kernel/gentoo-kernel-6.12.0"),
        ActionKind::Binpkg
    );

    // 3. CLI `--getbinpkg-exclude dev-libs/*` overrides binrepos.conf `getbinpkg-include = dev-libs/*`
    //    (Portage bintree.py:1421-1433).
    let mut r3 = req(&["dev-libs/libfoo"]);
    r3.binpkg.getbinpkg = true;
    r3.selection.getbinpkg_exclude = vec!["dev-libs/*".into()];
    let p3 = Engine::resolve_loaded(&data, &r3);
    assert!(p3.is_resolved(), "{:?}", p3.conflict);
    assert_eq!(kind_of(&p3, "dev-libs/libfoo-1.0"), ActionKind::Ebuild);
}

#[test]
fn usepkg_exclude_live_respects_properties_and_portage_default() {
    let mut eco = EcoBuilder::new();
    eco.repo("app-misc/live-9999").properties("live");
    eco.binpkg("app-misc/live-9999", 1).0.properties = "live".into();
    eco.repo("app-misc/normal-1.0");
    eco.binpkg("app-misc/normal-1.0", 1);
    let data = eco.build();
    let targets = ["app-misc/live", "app-misc/normal"];

    // 1. Portage 3.0.83 default (`usepkg_exclude_live: None`): disabled -> uses binpkg.
    let mut r_def = req(&targets);
    r_def.binpkg.usepkg = true;
    let p_def = Engine::resolve_loaded(&data, &r_def);
    assert!(p_def.is_resolved());
    assert_eq!(kind_of(&p_def, "app-misc/live-9999"), ActionKind::Binpkg);
    assert_eq!(kind_of(&p_def, "app-misc/normal-1.0"), ActionKind::Binpkg);

    // 2. Explicit `Some(false)`: uses binpkg.
    let mut r_off = req(&targets);
    r_off.binpkg.usepkg = true;
    r_off.selection.usepkg_exclude_live = Some(false);
    let p_off = Engine::resolve_loaded(&data, &r_off);
    assert!(p_off.is_resolved());
    assert_eq!(kind_of(&p_off, "app-misc/live-9999"), ActionKind::Binpkg);

    // 3. Explicit `Some(true)`: excludes PROPERTIES=live binpkg, falls back to source ebuild;
    //    non-live package still uses binpkg.
    let mut r_on = req(&targets);
    r_on.binpkg.usepkg = true;
    r_on.selection.usepkg_exclude_live = Some(true);
    let p_on = Engine::resolve_loaded(&data, &r_on);
    assert!(p_on.is_resolved());
    assert_eq!(kind_of(&p_on, "app-misc/live-9999"), ActionKind::Ebuild);
    assert_eq!(kind_of(&p_on, "app-misc/normal-1.0"), ActionKind::Binpkg);

    // 4. `Some(true)` + `--usepkgonly`: UNSAT + unfixable.
    let mut r_only = req(&["app-misc/live"]);
    r_only.binpkg.usepkgonly = true;
    r_only.selection.usepkg_exclude_live = Some(true);
    let p_only = Engine::resolve_loaded(&data, &r_only);
    assert_unfixable_unsat(&p_only, "--usepkg-exclude-live");
}

#[test]
fn skipped_update_reports_excluded_dependency_reason() {
    let mut eco = EcoBuilder::new();
    eco.vdb("app-misc/foo-1.0").rdepend("dev-libs/bar");
    eco.vdb("dev-libs/bar-1.0");
    eco.repo("app-misc/foo-1.0").rdepend("dev-libs/bar");
    eco.repo("app-misc/foo-2.0").rdepend(">=dev-libs/bar-2.0");
    eco.repo("dev-libs/bar-1.0");
    eco.repo("dev-libs/bar-2.0");
    eco.world(&["app-misc/foo"]);
    let data = eco.build();

    let mut r = req(&["@world"]);
    r.upgrade.update = true;
    r.upgrade.deep = true;
    r.selection.exclude = vec!["dev-libs/bar".into()];
    let plan = Engine::resolve_loaded(&data, &r);
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    assert!(plan.actions.is_empty());
    assert_eq!(plan.skipped_updates.len(), 1);
    let skip = &plan.skipped_updates[0];
    assert_eq!(skip.skipped, "app-misc/foo-2.0");
    assert!(
        skip.candidates
            .iter()
            .any(|c| c.contains("--exclude 'dev-libs/bar'")),
        "expected skipped_update candidate detail to name --exclude, got {:?}",
        skip.candidates
    );
}

#[test]
fn depclean_reuses_shared_wildcard_exclude_matcher() {
    let mut eco = EcoBuilder::new();
    eco.vdb("app-misc/keep-1.0");
    eco.vdb("dev-libs/orphan-a-1.0");
    eco.vdb("dev-libs/orphan-b-1.0");
    eco.vdb("app-misc/removable-1.0");
    eco.world(&["app-misc/keep"]);
    let data = eco.build();

    let plan = Engine::depclean_loaded(
        &data.config,
        &data.vdb,
        &DepcleanRequest {
            exclude: vec!["dev-libs/*".into()],
            ..DepcleanRequest::default()
        },
    )
    .unwrap();
    let removed: Vec<&str> = plan.remove.iter().map(|e| e.cpv.as_str()).collect();
    assert_eq!(removed, ["app-misc/removable-1.0"]);
}
