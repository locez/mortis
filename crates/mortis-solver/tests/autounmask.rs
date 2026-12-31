//! Integration tests for v0.4.0 structured `--autounmask-write` conflict
//! extraction, single-pass multi-gap analysis, `|| ( LicA LicB )` license
//! choice, `--autounmask-license=n`, conjunctive/disjunctive Mixed UNSAT
//! fixability guards, `zz-mortis` path unification, and warm `PortageConfig`
//! reload.

mod common;

use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use common::{EcoBuilder, cpvs, req};
use mortis_plan::{
    AutounmaskPolicy, ConfigChange, ConflictReason, LicenseAlternative, ResolveRequest,
};
use mortis_solver::{Engine, SolverConfig};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn fresh_tempdir(tag: &str) -> std::path::PathBuf {
    let id = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "mortis-solver-autounmask-{tag}-{}-{id}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn req_no_license(targets: &[&str]) -> ResolveRequest {
    ResolveRequest {
        autounmask: AutounmaskPolicy {
            allow_license: Some(false),
            ..Default::default()
        },
        ..req(targets)
    }
}

/// Applies structured `ConfigChange`s in-memory to an `EcoBuilder` (mirroring
/// `zz-mortis` writes) to verify round-2 resolution succeeds cleanly.
fn apply_changes_in_memory(eco: &mut EcoBuilder, changes: &[ConfigChange]) {
    for ch in changes {
        match ch {
            ConfigChange::Unmask { atom, .. } => {
                eco.config.user_package_unmask.push(atom.clone());
            }
            ConfigChange::Keyword { atom, keyword, .. } => {
                eco.config
                    .user_package_keywords
                    .push((atom.clone(), vec![keyword.clone()]));
            }
            ConfigChange::License { atom, licenses, .. } => {
                eco.config
                    .user_package_license
                    .push((atom.clone(), licenses.clone()));
            }
            ConfigChange::Use { atom, flags, .. } => {
                eco.config
                    .user_package_use
                    .push((atom.clone(), flags.clone()));
            }
        }
    }
}

fn build_quad_gap_eco() -> EcoBuilder {
    let mut eco = EcoBuilder::new();
    eco.make_use("foo bar");
    eco.config
        .user_package_mask
        .push(">=app-misc/quad-1.0".into());
    eco.repo("app-misc/quad-1.0")
        .keywords("~amd64 ~arm64")
        .license("Proprietary-EULA")
        .iuse("foo bar")
        .required_use("^^ ( foo bar )");
    eco
}

#[test]
fn zz_mortis_paths_and_structured_changes_match_without_unmasking_9999() {
    let mut eco = EcoBuilder::new();
    eco.config
        .user_package_mask
        .push("=app-i18n/librime-9999".into());
    eco.repo("app-i18n/librime-1.18.0")
        .keywords("~amd64 ~arm64");
    eco.repo("app-i18n/librime-9999").keywords("");

    let conflict = Engine::resolve_loaded(&eco.build(), &req(&["app-i18n/librime"]))
        .conflict
        .unwrap();
    assert!(conflict.is_purely_fixable(), "{conflict:?}");
    assert!(!conflict.has_unfixable_conjunctive);
    assert!(!conflict.withheld_license_conflict);
    assert_eq!(conflict.config_changes.len(), 1);
    assert_eq!(
        conflict.config_changes[0],
        ConfigChange::Keyword {
            atom: "=app-i18n/librime-1.18.0".into(),
            keyword: "~amd64".into(),
            reason: Some("accept ~amd64 keyword".into()),
        }
    );
    assert_eq!(conflict.config_fixes.len(), 1);
    assert_eq!(
        conflict.config_fixes[0].file,
        "/etc/portage/package.accept_keywords/zz-mortis"
    );
    assert_eq!(
        conflict.config_fixes[0].line,
        "=app-i18n/librime-1.18.0 ~amd64"
    );
}

#[test]
fn multi_gap_single_candidate_extracts_all_visibility_and_use_gaps_in_one_pass() {
    // 1. Masked + Keyword + License + RequiredUse on one candidate in 1 pass.
    let eco = build_quad_gap_eco();
    let plan1 = Engine::resolve_loaded(&eco.build(), &req(&["app-misc/quad"]));
    let c1 = plan1.conflict.expect("round 1 must be UNSAT");
    assert!(c1.is_purely_fixable(), "{c1:?}");
    assert_eq!(c1.config_changes.len(), 4, "{:?}", c1.config_changes);
    assert_eq!(c1.config_changes[0].kind_rank(), 0);
    assert_eq!(c1.config_changes[1].kind_rank(), 1);
    assert_eq!(c1.config_changes[2].kind_rank(), 2);
    assert_eq!(c1.config_changes[3].kind_rank(), 3);
    assert_eq!(
        c1.config_changes,
        vec![
            ConfigChange::Unmask {
                atom: "=app-misc/quad-1.0".into(),
                reason: Some("masked by >=app-misc/quad-1.0".into()),
            },
            ConfigChange::Keyword {
                atom: "=app-misc/quad-1.0".into(),
                keyword: "~amd64".into(),
                reason: Some("accept ~amd64 keyword".into()),
            },
            ConfigChange::License {
                atom: "=app-misc/quad-1.0".into(),
                licenses: vec!["Proprietary-EULA".into()],
                reason: Some("accept required license(s)".into()),
            },
            ConfigChange::Use {
                atom: "=app-misc/quad-1.0".into(),
                flags: vec!["-bar".into()],
                reason: Some("satisfies REQUIRED_USE: ^^ ( foo bar )".into()),
            },
        ]
    );
    let fix_files: Vec<&str> = c1.config_fixes.iter().map(|f| f.file.as_str()).collect();
    for expected in [
        "/etc/portage/package.accept_keywords/zz-mortis",
        "/etc/portage/package.license/zz-mortis",
        "/etc/portage/package.unmask/zz-mortis",
        "/etc/portage/package.use/zz-mortis",
    ] {
        assert!(
            fix_files.contains(&expected),
            "missing {expected} in {fix_files:?}"
        );
    }

    // Applying all 4 changes resolves in round 2 immediately.
    let mut eco2 = build_quad_gap_eco();
    apply_changes_in_memory(&mut eco2, &c1.config_changes);
    let plan2 = Engine::resolve_loaded(&eco2.build(), &req(&["app-misc/quad"]));
    assert!(plan2.is_resolved(), "{:?}", plan2.conflict);
    assert_eq!(cpvs(&plan2), ["app-misc/quad-1.0"]);

    // 2. Masked + Keyword + License + USE-dep + cascading REQUIRED_USE (`ssl? ( gmp )`) in 1 pass.
    let build_multi_dep = || {
        let mut e = EcoBuilder::new();
        e.config
            .user_package_mask
            .push(">=dev-libs/multi-1.0".into());
        e.repo("dev-libs/multi-1.0")
            .keywords("~amd64")
            .license("Proprietary-EULA")
            .iuse("ssl gmp")
            .required_use("ssl? ( gmp )");
        e.repo("app-misc/parent-1.0").rdepend("dev-libs/multi[ssl]");
        e
    };
    let c_dep = Engine::resolve_loaded(&build_multi_dep().build(), &req(&["app-misc/parent"]))
        .conflict
        .unwrap();
    assert!(c_dep.is_purely_fixable(), "{c_dep:?}");
    assert_eq!(c_dep.config_changes.len(), 4, "{:?}", c_dep.config_changes);
    assert!(matches!(
        &c_dep.config_changes[3],
        ConfigChange::Use { atom, flags, .. }
            if atom == "=dev-libs/multi-1.0" && flags == &vec!["gmp".to_owned(), "ssl".to_owned()]
    ));
    let mut e_fixed = build_multi_dep();
    apply_changes_in_memory(&mut e_fixed, &c_dep.config_changes);
    let p_fixed = Engine::resolve_loaded(&e_fixed.build(), &req(&["app-misc/parent"]));
    assert!(p_fixed.is_resolved(), "{:?}", p_fixed.conflict);
    assert_eq!(
        cpvs(&p_fixed),
        ["dev-libs/multi-1.0", "app-misc/parent-1.0"]
    );

    // 3. Incoming USE-dep `[bar]` locks `bar` ON when solving `REQUIRED_USE="^^ ( foo bar )"`.
    let build_locked_ru = || {
        let mut e = EcoBuilder::new();
        e.make_use("foo bar");
        e.repo("dev-libs/xor-1.0")
            .iuse("foo bar")
            .required_use("^^ ( foo bar )");
        e.repo("app-misc/need-bar-1.0").rdepend("dev-libs/xor[bar]");
        e
    };
    let c_lock = Engine::resolve_loaded(&build_locked_ru().build(), &req(&["app-misc/need-bar"]))
        .conflict
        .unwrap();
    assert!(c_lock.is_purely_fixable(), "{c_lock:?}");
    assert_eq!(
        c_lock.config_changes,
        vec![ConfigChange::Use {
            atom: "=dev-libs/xor-1.0".into(),
            flags: vec!["-foo".into()],
            reason: Some("satisfies REQUIRED_USE: ^^ ( foo bar )".into()),
        }]
    );
    let mut e_lock_fixed = build_locked_ru();
    apply_changes_in_memory(&mut e_lock_fixed, &c_lock.config_changes);
    assert!(
        Engine::resolve_loaded(&e_lock_fixed.build(), &req(&["app-misc/need-bar"])).is_resolved()
    );
}

#[test]
fn same_atom_use_merging_deterministic_order_and_contradiction_rejection() {
    // 1. Two sibling USE requirements on the same atom merge into one sorted Use entry.
    let mut eco = EcoBuilder::new();
    eco.repo("dev-libs/lib-1.0").iuse("ssl zlib");
    eco.repo("app-misc/parent-1.0")
        .rdepend("dev-libs/lib[zlib] dev-libs/lib[ssl]");
    let c_merge = Engine::resolve_loaded(&eco.build(), &req(&["app-misc/parent"]))
        .conflict
        .unwrap();
    assert!(c_merge.is_purely_fixable(), "{c_merge:?}");
    assert_eq!(c_merge.config_changes.len(), 1);
    assert_eq!(
        c_merge.config_changes[0],
        ConfigChange::Use {
            atom: "dev-libs/lib".into(),
            flags: vec!["ssl".into(), "zlib".into()],
            reason: Some("required by dev-libs/lib[ssl]; required by dev-libs/lib[zlib]".into()),
        }
    );

    // 1b. Multiple targets across all 4 kinds sort deterministically by `(kind_rank, atom)`,
    //     and multi-license conjunctions sort license tokens deterministically.
    let mut eco_sort = EcoBuilder::new();
    eco_sort
        .config
        .vars
        .insert("ACCEPT_LICENSE".into(), "-*".into());
    eco_sort
        .config
        .user_package_mask
        .push("=app-misc/z-mask-1.0".into());
    eco_sort.repo("app-misc/z-mask-1.0").license("");
    eco_sort
        .repo("app-misc/a-kw-1.0")
        .keywords("~amd64")
        .license("");
    eco_sort
        .repo("app-misc/m-lic-1.0")
        .license("ZetaLic AlphaLic");
    eco_sort.repo("dev-libs/u-lib-1.0").iuse("ssl").license("");
    eco_sort
        .repo("app-misc/b-use-1.0")
        .license("")
        .rdepend("dev-libs/u-lib[ssl]");
    let c_sort = Engine::resolve_loaded(
        &eco_sort.build(),
        &req(&[
            "app-misc/b-use",
            "app-misc/m-lic",
            "app-misc/a-kw",
            "app-misc/z-mask",
        ]),
    )
    .conflict
    .unwrap();
    assert!(c_sort.is_purely_fixable(), "{c_sort:?}");
    let kinds: Vec<(u8, &str)> = c_sort
        .config_changes
        .iter()
        .map(|c| (c.kind_rank(), c.atom()))
        .collect();
    assert_eq!(
        kinds,
        vec![
            (0, "=app-misc/z-mask-1.0"),
            (1, "=app-misc/a-kw-1.0"),
            (2, "=app-misc/m-lic-1.0"),
            (3, "dev-libs/u-lib"),
        ]
    );
    assert_eq!(
        c_sort.config_changes[2],
        ConfigChange::License {
            atom: "=app-misc/m-lic-1.0".into(),
            licenses: vec!["AlphaLic".into(), "ZetaLic".into()],
            reason: Some("accept required license(s)".into()),
        }
    );

    // 2. Contradictory USE flags (`[ssl]` + `[-ssl]`) on a visible dependency -> unfixable!
    let mut eco_c1 = EcoBuilder::new();
    eco_c1.repo("dev-libs/lib-1.0").iuse("ssl");
    eco_c1
        .repo("app-misc/parent-1.0")
        .rdepend("dev-libs/lib[ssl] dev-libs/lib[-ssl]");
    let c1 = Engine::resolve_loaded(&eco_c1.build(), &req(&["app-misc/parent"]))
        .conflict
        .unwrap();
    assert!(!c1.is_purely_fixable(), "{c1:?}");
    assert!(c1.has_unfixable_conjunctive);
    assert!(c1.config_changes.is_empty(), "{:?}", c1.config_changes);
    assert!(
        c1.hints
            .iter()
            .any(|h| h.contains("contradictory USE flags") && h.contains("ssl")),
        "{:?}",
        c1.hints
    );

    // 3. Contradictory USE flags (`[ssl]` + `[-ssl]`) on an excluded (~amd64) dependency.
    let mut eco_c2 = EcoBuilder::new();
    eco_c2
        .repo("dev-libs/lib-1.0")
        .keywords("~amd64")
        .iuse("ssl");
    eco_c2
        .repo("app-misc/parent-1.0")
        .rdepend("=dev-libs/lib-1.0[ssl] =dev-libs/lib-1.0[-ssl]");
    let c2 = Engine::resolve_loaded(&eco_c2.build(), &req(&["app-misc/parent"]))
        .conflict
        .unwrap();
    assert!(!c2.is_purely_fixable(), "{c2:?}");
    assert!(c2.has_unfixable_conjunctive);
    assert!(c2.config_changes.is_empty(), "{:?}", c2.config_changes);

    // 4. Contradictory USE flags across two separate root targets (`app-a` vs `app-b`).
    let mut eco_c3 = EcoBuilder::new();
    eco_c3.repo("dev-libs/lib-1.0").iuse("ssl");
    eco_c3
        .repo("app-misc/app-a-1.0")
        .rdepend("dev-libs/lib[ssl]");
    eco_c3
        .repo("app-misc/app-b-1.0")
        .rdepend("dev-libs/lib[-ssl]");
    let c3 = Engine::resolve_loaded(&eco_c3.build(), &req(&["app-misc/app-a", "app-misc/app-b"]))
        .conflict
        .unwrap();
    assert!(!c3.is_purely_fixable(), "{c3:?}");
    assert!(c3.has_unfixable_conjunctive);
    assert!(c3.config_changes.is_empty(), "{:?}", c3.config_changes);

    // 5. USE-dep requiring a flag forbidden by REQUIRED_USE (`!ssl`) -> unfixable.
    let mut eco_c4 = EcoBuilder::new();
    eco_c4
        .repo("dev-libs/lib-1.0")
        .iuse("ssl")
        .required_use("!ssl");
    eco_c4
        .repo("app-misc/parent-1.0")
        .rdepend("dev-libs/lib[ssl]");
    let c4 = Engine::resolve_loaded(&eco_c4.build(), &req(&["app-misc/parent"]))
        .conflict
        .unwrap();
    assert!(!c4.is_purely_fixable(), "{c4:?}");
    assert!(c4.has_unfixable_conjunctive);

    // 6. USE-dep requiring a profile-masked flag -> unfixable.
    let mut eco_c5 = EcoBuilder::new();
    eco_c5.config.profiles[0]
        .use_mask
        .push("masked_flag".into());
    eco_c5.repo("dev-libs/lib-1.0").iuse("masked_flag");
    eco_c5
        .repo("app-misc/parent-1.0")
        .rdepend("dev-libs/lib[masked_flag]");
    let c5 = Engine::resolve_loaded(&eco_c5.build(), &req(&["app-misc/parent"]))
        .conflict
        .unwrap();
    assert!(!c5.is_purely_fixable(), "{c5:?}");
    assert!(c5.has_unfixable_conjunctive);
}

#[test]
fn license_disjunction_selects_single_preferred_branch_and_records_alternatives() {
    // 1. Prefers non-EULA / @FREE branch over @EULA even when EULA appears first.
    let mut eco = EcoBuilder::new();
    eco.config.vars.insert("ACCEPT_LICENSE".into(), "-*".into());
    eco.config
        .license_groups
        .insert("FREE".into(), vec!["MIT".into()]);
    eco.repo("app-misc/dual-1.0")
        .license("|| ( Proprietary-EULA MIT )");

    let c1 = Engine::resolve_loaded(&eco.build(), &req(&["app-misc/dual"]))
        .conflict
        .unwrap();
    assert_eq!(c1.reason, ConflictReason::License);
    assert!(c1.is_purely_fixable(), "{c1:?}");
    assert_eq!(
        c1.config_changes,
        vec![ConfigChange::License {
            atom: "=app-misc/dual-1.0".into(),
            licenses: vec!["MIT".into()],
            reason: Some("accept required license(s)".into()),
        }]
    );
    assert_eq!(
        c1.license_alternatives,
        vec![LicenseAlternative {
            atom: "=app-misc/dual-1.0".into(),
            chosen: vec!["MIT".into()],
            alternatives: vec![vec!["Proprietary-EULA".into()], vec!["MIT".into()]],
        }]
    );
    assert!(
        c1.hints
            .iter()
            .any(|h| h.contains("MIT") && h.contains("Proprietary-EULA")),
        "{:?}",
        c1.hints
    );

    // 2. Indistinguishable branches fall back deterministically to the first branch.
    let mut eco2 = EcoBuilder::new();
    eco2.config
        .vars
        .insert("ACCEPT_LICENSE".into(), "-*".into());
    eco2.repo("app-misc/custom-1.0")
        .license("|| ( Custom-A Custom-B )");
    let c2 = Engine::resolve_loaded(&eco2.build(), &req(&["app-misc/custom"]))
        .conflict
        .unwrap();
    assert!(c2.is_purely_fixable(), "{c2:?}");
    assert_eq!(
        c2.config_changes,
        vec![ConfigChange::License {
            atom: "=app-misc/custom-1.0".into(),
            licenses: vec!["Custom-A".into()],
            reason: Some("accept required license(s)".into()),
        }]
    );
    assert_eq!(
        c2.license_alternatives,
        vec![LicenseAlternative {
            atom: "=app-misc/custom-1.0".into(),
            chosen: vec!["Custom-A".into()],
            alternatives: vec![vec!["Custom-A".into()], vec!["Custom-B".into()]],
        }]
    );

    // 3. Conjunction + disjunction: keeps required common license + preferred single branch.
    let mut eco3 = EcoBuilder::new();
    eco3.config
        .vars
        .insert("ACCEPT_LICENSE".into(), "-*".into());
    eco3.config
        .license_groups
        .insert("FREE".into(), vec!["FreeAlt".into()]);
    eco3.repo("app-misc/combo-1.0")
        .license("CommonLic || ( ( PropA PropB ) FreeAlt )");
    let c3 = Engine::resolve_loaded(&eco3.build(), &req(&["app-misc/combo"]))
        .conflict
        .unwrap();
    assert!(c3.is_purely_fixable(), "{c3:?}");
    assert_eq!(
        c3.config_changes,
        vec![ConfigChange::License {
            atom: "=app-misc/combo-1.0".into(),
            licenses: vec!["CommonLic".into(), "FreeAlt".into()],
            reason: Some("accept required license(s)".into()),
        }]
    );
    assert_eq!(
        c3.license_alternatives,
        vec![LicenseAlternative {
            atom: "=app-misc/combo-1.0".into(),
            chosen: vec!["FreeAlt".into()],
            alternatives: vec![vec!["PropA".into(), "PropB".into()], vec!["FreeAlt".into()],],
        }]
    );
}

#[test]
fn autounmask_license_false_withholds_license_and_prevents_partial_writes() {
    // 1. License-only conflict under --autounmask-license=n.
    let mut eco1 = EcoBuilder::new();
    eco1.repo("app-misc/eula-1.0").license("Proprietary-EULA");
    let c1 = Engine::resolve_loaded(&eco1.build(), &req_no_license(&["app-misc/eula"]))
        .conflict
        .unwrap();
    assert!(!c1.is_purely_fixable(), "{c1:?}");
    assert!(c1.withheld_license_conflict);
    assert!(!c1.has_unfixable_conjunctive);
    assert!(c1.config_changes.is_empty(), "{:?}", c1.config_changes);
    assert!(
        c1.config_fixes
            .iter()
            .any(|f| f.file == "/etc/portage/package.license/zz-mortis"
                && f.line == "=app-misc/eula-1.0 Proprietary-EULA"),
        "manual hint should still be emitted: {:?}",
        c1.config_fixes
    );

    // 2. Multi-gap candidate (Masked + Keyword + License + RequiredUse) under --autounmask-license=n:
    //    License is excluded from config_changes AND withheld_license_conflict blocks partial writes!
    let c2 = Engine::resolve_loaded(
        &build_quad_gap_eco().build(),
        &req_no_license(&["app-misc/quad"]),
    )
    .conflict
    .unwrap();
    assert!(!c2.is_purely_fixable(), "{c2:?}");
    assert!(c2.withheld_license_conflict);
    assert!(
        !c2.config_changes
            .iter()
            .any(|c| matches!(c, ConfigChange::License { .. })),
        "License must be excluded from config_changes: {:?}",
        c2.config_changes
    );

    // 3. Conjunctive targets (keyword-only + EULA-only) under --autounmask-license=n in BOTH orders.
    for targets in [
        ["app-misc/testing", "app-misc/eula"],
        ["app-misc/eula", "app-misc/testing"],
    ] {
        let mut eco3 = EcoBuilder::new();
        eco3.repo("app-misc/testing-1.0").keywords("~amd64");
        eco3.repo("app-misc/eula-1.0").license("Proprietary-EULA");
        let c3 = Engine::resolve_loaded(&eco3.build(), &req_no_license(&targets))
            .conflict
            .unwrap();
        assert!(
            !c3.is_purely_fixable(),
            "targets={targets:?} must refuse partial write: {c3:?}"
        );
        assert!(c3.withheld_license_conflict, "targets={targets:?}: {c3:?}");
        assert!(
            !c3.config_changes
                .iter()
                .any(|c| matches!(c, ConfigChange::License { .. })),
            "{:?}",
            c3.config_changes
        );
    }

    // 4. Disjunctive `|| ( app-eula app-testing )` under --autounmask-license=n IS fixable via branch 2!
    let mut eco4 = EcoBuilder::new();
    eco4.repo("app-misc/eula-1.0").license("Proprietary-EULA");
    eco4.repo("app-misc/testing-1.0").keywords("~amd64");
    eco4.repo("app-misc/parent-1.0")
        .rdepend("|| ( app-misc/eula app-misc/testing )");
    let c4 = Engine::resolve_loaded(&eco4.build(), &req_no_license(&["app-misc/parent"]))
        .conflict
        .unwrap();
    assert!(c4.is_purely_fixable(), "{c4:?}");
    assert!(!c4.withheld_license_conflict);
    assert!(!c4.has_unfixable_conjunctive);
    assert_eq!(
        c4.config_changes,
        vec![ConfigChange::Keyword {
            atom: "=app-misc/testing-1.0".into(),
            keyword: "~amd64".into(),
            reason: Some("accept ~amd64 keyword".into()),
        }]
    );
}

#[test]
fn mixed_unsat_guard_distinguishes_conjunctive_vs_disjunctive_fixability() {
    // 1. Root conjunctive Missing + fixable Keyword (tested in BOTH orders!).
    for targets in [
        ["app-misc/testing", "app-misc/nonexistent"],
        ["app-misc/nonexistent", "app-misc/testing"],
    ] {
        let mut eco = EcoBuilder::new();
        eco.repo("app-misc/testing-1.0").keywords("~amd64");
        let c = Engine::resolve_loaded(&eco.build(), &req(&targets))
            .conflict
            .unwrap();
        assert!(
            !c.is_purely_fixable(),
            "Mixed UNSAT for {targets:?} must refuse write: {c:?}"
        );
        assert!(c.has_unfixable_conjunctive, "targets={targets:?}: {c:?}");
    }

    // 2. Parent conjunctive RDEPEND="app-misc/testing app-misc/nonexistent".
    let mut eco_parent = EcoBuilder::new();
    eco_parent.repo("app-misc/testing-1.0").keywords("~amd64");
    eco_parent
        .repo("app-misc/parent-1.0")
        .rdepend("app-misc/testing app-misc/nonexistent");
    let c_parent = Engine::resolve_loaded(&eco_parent.build(), &req(&["app-misc/parent"]))
        .conflict
        .unwrap();
    assert!(!c_parent.is_purely_fixable(), "{c_parent:?}");
    assert!(c_parent.has_unfixable_conjunctive);

    // 3. Conjunctive hard Blocker + fixable Keyword -> unfixable.
    let mut eco_blk = EcoBuilder::new();
    eco_blk.vdb("app-misc/installed-1.0");
    eco_blk.repo("app-misc/testing-1.0").keywords("~amd64");
    eco_blk
        .repo("app-misc/parent-1.0")
        .rdepend("app-misc/testing !!app-misc/installed");
    let c_blk = Engine::resolve_loaded(&eco_blk.build(), &req(&["app-misc/parent"]))
        .conflict
        .unwrap();
    assert!(!c_blk.is_purely_fixable(), "{c_blk:?}");
    assert!(c_blk.has_unfixable_conjunctive);

    // 4. Conjunctive SlotConflict + fixable Keyword -> unfixable.
    let mut eco_slot = EcoBuilder::new();
    eco_slot.repo("dev-libs/lib-1.0");
    eco_slot.repo("dev-libs/lib-2.0");
    eco_slot.repo("app-misc/testing-1.0").keywords("~amd64");
    eco_slot
        .repo("app-misc/a-1.0")
        .rdepend("=dev-libs/lib-1.0 app-misc/testing");
    eco_slot.repo("app-misc/b-1.0").rdepend("=dev-libs/lib-2.0");
    let c_slot = Engine::resolve_loaded(&eco_slot.build(), &req(&["app-misc/a", "app-misc/b"]))
        .conflict
        .unwrap();
    assert!(!c_slot.is_purely_fixable(), "{c_slot:?}");
    assert!(c_slot.has_unfixable_conjunctive);

    // 5. Stage B unbreakable build Cycle -> unfixable.
    let mut eco_cyc = EcoBuilder::new();
    eco_cyc.repo("app-misc/cyc-a-1.0").bdepend("app-misc/cyc-b");
    eco_cyc.repo("app-misc/cyc-b-1.0").bdepend("app-misc/cyc-a");
    let c_cyc = Engine::resolve_loaded(&eco_cyc.build(), &req(&["app-misc/cyc-a"]))
        .conflict
        .unwrap();
    assert_eq!(c_cyc.reason, ConflictReason::Cycle);
    assert!(!c_cyc.is_purely_fixable());
    assert!(c_cyc.has_unfixable_conjunctive);

    // 6. Disjunctive `|| ( old-removed new-testing )`: branch 1 Missing MUST NOT poison branch 2!
    let mut eco_or = EcoBuilder::new();
    eco_or.repo("app-misc/new-testing-1.0").keywords("~amd64");
    eco_or
        .repo("app-misc/parent-1.0")
        .rdepend("|| ( app-misc/old-removed app-misc/new-testing )");
    let c_or = Engine::resolve_loaded(&eco_or.build(), &req(&["app-misc/parent"]))
        .conflict
        .unwrap();
    assert!(c_or.is_purely_fixable(), "{c_or:?}");
    assert!(!c_or.has_unfixable_conjunctive);
    assert!(!c_or.withheld_license_conflict);
    assert_eq!(
        c_or.config_changes,
        vec![ConfigChange::Keyword {
            atom: "=app-misc/new-testing-1.0".into(),
            keyword: "~amd64".into(),
            reason: Some("accept ~amd64 keyword".into()),
        }]
    );

    // 7. Nested `|| ( ( dead-a testing-x ) ( ok-b testing-y ) )`: skips dead branch 1 cleanly!
    let mut eco_nested = EcoBuilder::new();
    eco_nested.repo("app-misc/testing-x-1.0").keywords("~amd64");
    eco_nested.repo("app-misc/ok-b-1.0");
    eco_nested.repo("app-misc/testing-y-1.0").keywords("~amd64");
    eco_nested.repo("app-misc/parent-1.0").rdepend(
        "|| ( ( app-misc/dead-a app-misc/testing-x ) ( app-misc/ok-b app-misc/testing-y ) )",
    );
    let c_nested = Engine::resolve_loaded(&eco_nested.build(), &req(&["app-misc/parent"]))
        .conflict
        .unwrap();
    assert!(c_nested.is_purely_fixable(), "{c_nested:?}");
    assert!(!c_nested.has_unfixable_conjunctive);
    assert_eq!(
        c_nested.config_changes,
        vec![ConfigChange::Keyword {
            atom: "=app-misc/testing-y-1.0".into(),
            keyword: "~amd64".into(),
            reason: Some("accept ~amd64 keyword".into()),
        }]
    );

    // 8. All-branches-unfixable disjunctions -> unfixable!
    let mut eco_all_dead = EcoBuilder::new();
    eco_all_dead
        .repo("app-misc/parent-1.0")
        .rdepend("|| ( app-misc/dead-a app-misc/dead-b )");
    let c_dead = Engine::resolve_loaded(&eco_all_dead.build(), &req(&["app-misc/parent"]))
        .conflict
        .unwrap();
    assert!(!c_dead.is_purely_fixable(), "{c_dead:?}");
    assert!(c_dead.has_unfixable_conjunctive);

    let mut eco_all_dead2 = EcoBuilder::new();
    eco_all_dead2
        .repo("app-misc/testing-x-1.0")
        .keywords("~amd64");
    eco_all_dead2
        .repo("app-misc/parent-1.0")
        .rdepend("|| ( ( app-misc/testing-x app-misc/dead-a ) app-misc/dead-b )");
    let c_dead2 = Engine::resolve_loaded(&eco_all_dead2.build(), &req(&["app-misc/parent"]))
        .conflict
        .unwrap();
    assert!(!c_dead2.is_purely_fixable(), "{c_dead2:?}");
    assert!(c_dead2.has_unfixable_conjunctive);

    // 9. Disjunctive `|| ( slot-conflict-branch keyword-branch )` alongside `=dev-libs/lib-1.0`.
    let mut eco_or_slot = EcoBuilder::new();
    eco_or_slot.repo("dev-libs/lib-1.0");
    eco_or_slot.repo("dev-libs/lib-2.0");
    eco_or_slot
        .repo("app-misc/alt-testing-1.0")
        .keywords("~amd64");
    eco_or_slot
        .repo("app-misc/root-1.0")
        .rdepend("=dev-libs/lib-1.0 || ( =dev-libs/lib-2.0 app-misc/alt-testing )");
    let c_or_slot = Engine::resolve_loaded(&eco_or_slot.build(), &req(&["app-misc/root"]))
        .conflict
        .unwrap();
    assert!(c_or_slot.is_purely_fixable(), "{c_or_slot:?}");
    assert_eq!(
        c_or_slot.config_changes,
        vec![ConfigChange::Keyword {
            atom: "=app-misc/alt-testing-1.0".into(),
            keyword: "~amd64".into(),
            reason: Some("accept ~amd64 keyword".into()),
        }]
    );

    // 10. Multi-slot coexistence (`python:3.12` visible + `python:3.13` testing) MUST NOT
    //     false-positive as a same-slot conflict.
    let mut eco_ms = EcoBuilder::new();
    eco_ms.repo("dev-lang/python-3.12.5").slot("3.12");
    eco_ms
        .repo("dev-lang/python-3.13.1")
        .slot("3.13")
        .keywords("~amd64");
    let c_ms = Engine::resolve_loaded(
        &eco_ms.build(),
        &req(&["dev-lang/python:3.12", "dev-lang/python:3.13"]),
    )
    .conflict
    .unwrap();
    assert!(c_ms.is_purely_fixable(), "{c_ms:?}");
    assert!(!c_ms.has_unfixable_conjunctive);
    assert_eq!(
        c_ms.config_changes,
        vec![ConfigChange::Keyword {
            atom: "=dev-lang/python-3.13.1".into(),
            keyword: "~amd64".into(),
            reason: Some("accept ~amd64 keyword".into()),
        }]
    );

    // 11. Conjunctive same-slot conflict where one version is visible and the other is ~amd64
    //     is caught upfront instead of writing a doomed keyword change.
    let mut eco_excl_slot = EcoBuilder::new();
    eco_excl_slot.repo("dev-libs/lib-1.0");
    eco_excl_slot.repo("dev-libs/lib-2.0").keywords("~amd64");
    eco_excl_slot
        .repo("app-misc/a-1.0")
        .rdepend("=dev-libs/lib-1.0");
    eco_excl_slot
        .repo("app-misc/b-1.0")
        .rdepend("=dev-libs/lib-2.0");
    let c_excl_slot =
        Engine::resolve_loaded(&eco_excl_slot.build(), &req(&["app-misc/a", "app-misc/b"]))
            .conflict
            .unwrap();
    assert!(!c_excl_slot.is_purely_fixable(), "{c_excl_slot:?}");
    assert!(c_excl_slot.has_unfixable_conjunctive);
}

fn write_file(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
}

#[test]
fn warm_reload_config_reuses_indexes_and_resolves_cleanly_in_round_two() {
    let root = fresh_tempdir("warm-reload");
    let repo_dir = root.join("var/db/repos/gentoo");
    let profile_dir = repo_dir.join("profiles/default/amd64");

    // Minimal repo + profile + license_groups + md5-cache + VDB entry.
    write_file(&repo_dir.join("profiles/repo_name"), "gentoo\n");
    write_file(
        &repo_dir.join("profiles/license_groups"),
        "EULA Proprietary-EULA\nFREE MIT\n",
    );
    write_file(&profile_dir.join("eapi"), "8\n");
    write_file(
        &profile_dir.join("make.defaults"),
        "ARCH=\"amd64\"\nACCEPT_KEYWORDS=\"amd64\"\nACCEPT_LICENSE=\"* -@EULA\"\n",
    );
    write_file(
        &repo_dir.join("metadata/md5-cache/app-misc/warmpkg-1.0"),
        "EAPI=8\nSLOT=0\nKEYWORDS=~amd64\nLICENSE=Proprietary-EULA\nIUSE=foo bar\nREQUIRED_USE=^^ ( foo bar )\n",
    );
    write_file(&root.join("var/db/pkg/app-misc/kept-1.0/SLOT"), "0\n");
    write_file(&root.join("var/db/pkg/app-misc/kept-1.0/EAPI"), "8\n");
    write_file(
        &root.join("var/db/pkg/app-misc/kept-1.0/repository"),
        "gentoo\n",
    );

    let etc_portage = root.join("etc/portage");
    write_file(
        &etc_portage.join("repos.conf/gentoo.conf"),
        &format!(
            "[DEFAULT]\nmain-repo = gentoo\n\n[gentoo]\nlocation = {}\n",
            repo_dir.display()
        ),
    );
    write_file(
        &etc_portage.join("make.conf"),
        "USE=\"foo bar\"\nACCEPT_KEYWORDS=\"amd64\"\nACCEPT_LICENSE=\"* -@EULA\"\n",
    );
    write_file(
        &etc_portage.join("package.mask/local"),
        ">=app-misc/warmpkg-1.0\n",
    );
    std::os::unix::fs::symlink(&profile_dir, etc_portage.join("make.profile")).unwrap();

    let engine = Engine::new(SolverConfig {
        config_root: root.clone(),
        root: root.clone(),
        ..Default::default()
    })
    .with_host_env(false);

    // Verify load_config + load_data_with_config startup path as well.
    let initial_cfg = engine.load_config().unwrap();
    let (mut data, _) = Engine::load_data_with_config(initial_cfg).unwrap();
    assert_eq!(data.repos.len(), 1);
    assert_eq!(data.vdb.len(), 1);

    // Round 1: UNSAT with all 4 gaps extracted in a single pass.
    let target_req = req(&["app-misc/warmpkg"]);
    let plan1 = Engine::resolve_loaded(&data, &target_req);
    let c1 = plan1.conflict.expect("round 1 must be UNSAT");
    assert!(c1.is_purely_fixable(), "{c1:?}");
    assert_eq!(c1.config_changes.len(), 4, "{:?}", c1.config_changes);

    // Delete on-disk md5-cache AND VDB before calling `reload_config` to PROVE
    // RepoIndex and VdbIndex stay warm in memory and are NEVER re-read from disk!
    fs::remove_dir_all(repo_dir.join("metadata")).unwrap();
    fs::remove_dir_all(root.join("var/db/pkg")).unwrap();

    // Materialize all 4 structured changes under `<config_root>/etc/portage/package.*/zz-mortis`.
    for ch in &c1.config_changes {
        match ch {
            ConfigChange::Unmask { atom, .. } => {
                write_file(
                    &etc_portage.join("package.unmask/zz-mortis"),
                    &format!("{atom}\n"),
                );
            }
            ConfigChange::Keyword { atom, keyword, .. } => {
                write_file(
                    &etc_portage.join("package.accept_keywords/zz-mortis"),
                    &format!("{atom} {keyword}\n"),
                );
            }
            ConfigChange::License { atom, licenses, .. } => {
                write_file(
                    &etc_portage.join("package.license/zz-mortis"),
                    &format!("{atom} {}\n", licenses.join(" ")),
                );
            }
            ConfigChange::Use { atom, flags, .. } => {
                write_file(
                    &etc_portage.join("package.use/zz-mortis"),
                    &format!("{atom} {}\n", flags.join(" ")),
                );
            }
        }
    }

    // Warm reload: reloads ONLY PortageConfig, keeping RepoIndex & VdbIndex intact!
    let _reload_ms = engine.reload_config(&mut data).unwrap();
    assert_eq!(data.repos.len(), 1, "RepoIndex must remain warm");
    assert_eq!(data.vdb.len(), 1, "VdbIndex must remain warm");

    // Round 2: resolves cleanly in one pass!
    let plan2 = Engine::resolve_loaded(&data, &target_req);
    assert!(plan2.is_resolved(), "{:?}", plan2.conflict);
    assert_eq!(cpvs(&plan2), ["app-misc/warmpkg-1.0"]);
    let action = &plan2.actions[0];
    assert!(
        action
            .use_flags
            .iter()
            .any(|u| u.name == "foo" && u.enabled),
        "{:?}",
        action.use_flags
    );
    assert!(
        action
            .use_flags
            .iter()
            .any(|u| u.name == "bar" && !u.enabled),
        "{:?}",
        action.use_flags
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn autounmask_use_and_keyword_atoms_upgrade_specificity_when_shadowed_by_user_rules() {
    // Under Portage `ordered_by_atom_specificity`, an unversioned `dev-libs/au-ov feat`
    // is shadowed by pre-existing `>=`, `:slot`, `::repo`, or `=` user rules; emitting
    // `=cpv` (plus `:slot` / `::repo` when a tier-6 user rule specifies them) guarantees
    // round-2 resolution while keeping unshadowed cases clean (`dev-libs/au-ov`).
    let cases = [
        ("dev-libs/au-ov", "dev-libs/au-ov"),
        (">=dev-libs/au-ov-1.0", "=dev-libs/au-ov-1.0"),
        ("dev-libs/au-ov:0", "=dev-libs/au-ov-1.0"),
        ("dev-libs/au-ov::gentoo", "=dev-libs/au-ov-1.0"),
        ("=dev-libs/au-ov-1.0", "=dev-libs/au-ov-1.0"),
        ("=dev-libs/au-ov-1.0:0", "=dev-libs/au-ov-1.0:0"),
        ("=dev-libs/au-ov-1.0::gentoo", "=dev-libs/au-ov-1.0::gentoo"),
        (
            "=dev-libs/au-ov-1.0:0::gentoo",
            "=dev-libs/au-ov-1.0:0::gentoo",
        ),
    ];

    for (existing_atom, expected_atom) in cases {
        let build = || {
            let mut e = EcoBuilder::new();
            e.config
                .user_package_use
                .push((existing_atom.into(), vec!["-feat".into()]));
            e.repo("dev-libs/au-ov-1.0").iuse("+feat");
            e.repo("app-misc/au-top-1.0")
                .rdepend("dev-libs/au-ov[feat]");
            e
        };
        let c = Engine::resolve_loaded(&build().build(), &req(&["app-misc/au-top"]))
            .conflict
            .unwrap_or_else(|| panic!("expected UNSAT for existing rule {existing_atom}"));
        assert!(c.is_purely_fixable(), "{existing_atom}: {c:?}");
        assert_eq!(
            c.config_changes,
            vec![ConfigChange::Use {
                atom: expected_atom.into(),
                flags: vec!["feat".into()],
                reason: Some("required by dev-libs/au-ov[feat]".into()),
            }],
            "existing rule: {existing_atom}"
        );
        let mut e2 = build();
        apply_changes_in_memory(&mut e2, &c.config_changes);
        let p2 = Engine::resolve_loaded(&e2.build(), &req(&["app-misc/au-top"]));
        assert!(
            p2.is_resolved(),
            "round 2 failed for {existing_atom} -> {expected_atom}: {:?}",
            p2.conflict
        );
    }

    // Tier-6 repo-qualified user `package.accept_keywords` negation `-~amd64` is
    // also overridden with matching `::gentoo` specificity so round 2 resolves.
    let build_kw = || {
        let mut e = EcoBuilder::new();
        e.config
            .user_package_keywords
            .push(("=dev-libs/kw-ov-1.0::gentoo".into(), vec!["-~amd64".into()]));
        e.repo("dev-libs/kw-ov-1.0").keywords("~amd64");
        e
    };
    let c_kw = Engine::resolve_loaded(&build_kw().build(), &req(&["dev-libs/kw-ov"]))
        .conflict
        .unwrap();
    assert!(c_kw.is_purely_fixable(), "{c_kw:?}");
    assert_eq!(
        c_kw.config_changes,
        vec![ConfigChange::Keyword {
            atom: "=dev-libs/kw-ov-1.0::gentoo".into(),
            keyword: "~amd64".into(),
            reason: Some("accept ~amd64 keyword".into()),
        }]
    );
    let mut e_kw2 = build_kw();
    apply_changes_in_memory(&mut e_kw2, &c_kw.config_changes);
    assert!(Engine::resolve_loaded(&e_kw2.build(), &req(&["dev-libs/kw-ov"])).is_resolved());
}

#[test]
fn usepkgonly_mixed_unsat_blocker_with_unblocked_binpkg_replacement_stays_fixable() {
    let build = || {
        let mut eco = EcoBuilder::new();
        eco.world(&["dev-libs/old"]);
        eco.vdb("dev-libs/old-1.0");
        eco.binpkg("dev-libs/old-2.0", 1);
        eco.binpkg("dev-libs/kw-dep-1.0", 1).keywords("~amd64");
        eco.binpkg("app-misc/top-1.0", 1)
            .rdepend("!<dev-libs/old-2.0 dev-libs/kw-dep");
        eco
    };
    let mut r = req(&["app-misc/top"]);
    r.selection.oneshot = true;
    r.binpkg.usepkg = true;
    r.binpkg.usepkgonly = true;

    let c = Engine::resolve_loaded(&build().build(), &r)
        .conflict
        .expect("expected keyword UNSAT under --usepkgonly");
    assert!(
        c.is_purely_fixable(),
        "unblocked binpkg replacement dev-libs/old-2.0 must keep sibling keyword fixable: {c:?}"
    );
    assert_eq!(
        c.config_changes,
        vec![ConfigChange::Keyword {
            atom: "=dev-libs/kw-dep-1.0".into(),
            keyword: "~amd64".into(),
            reason: Some("accept ~amd64 keyword".into()),
        }]
    );

    let mut eco2 = build();
    apply_changes_in_memory(&mut eco2, &c.config_changes);
    let p2 = Engine::resolve_loaded(&eco2.build(), &r);
    assert!(p2.is_resolved(), "{:?}", p2.conflict);
    let mut got = cpvs(&p2);
    got.sort();
    assert_eq!(
        got,
        [
            "app-misc/top-1.0",
            "dev-libs/kw-dep-1.0",
            "dev-libs/old-2.0"
        ]
    );
}
