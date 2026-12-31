//! Unit tests for `policy::{visibility, disposition, routing, rank}` and
//! direct regression tests for `preferred_visible_subslot` VDB drift fixes.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;

use mortis_plan::ResolveRequest;
use mortis_pms::{Cpn, Cpv, Version, parse_iuse, parse_keywords};
use mortis_store::cache::{RepoIndex, RepoPkg, parse_md5_cache_entry};
use mortis_store::config::{PortageConfig, PortageSetExpander, ProfileNode, RepoConfig};
use mortis_store::packages::{BinpkgEntry, BinpkgIndex};
use mortis_store::use_eval::{PkgMeta, UseEvaluator};
use mortis_store::vdb::{VdbIndex, VdbPkg};
use resolvo::{DenseIndex, SolvableId};

use super::disposition::{
    BeatsVdbQuery, VdbDisposition, VdbDispositionCtx, VdbForceCtx, VdbTriggers,
    binpkg_matches_rebuilt_time, eval_vdb_disposition,
};
use super::rank::{
    AnyOfBranchKey, AnyOfBranchTier, AnyOfCohortEntry, CandidateBucket, CandidateRankInput,
    CandidateRankKey, CandidateRankPolicy, classify_candidate_bucket, promote_any_of_cohort,
};
use super::routing::{DepRouteCtx, DepRouting, SolvableKind, route_dep_class};
use super::visibility::{
    BinpkgVisibilityInput, EbuildVisibilityInput, VdbVisibilityInput, VisibilityCtx,
    VisibilityMode, VisibilityOutcome, VisibilityTarget, eval_visibility,
};
use crate::SolverData;
use crate::model::{DepClass, ExclusionTag};
use crate::provider::exclude::ResolveFilters;
use crate::provider::{PortageProvider, SolveEnv, SoundnessState};
use crate::sets::SetExpansionCache;

fn test_config() -> PortageConfig {
    let mut profile = ProfileNode {
        eapi: "8".into(),
        ..Default::default()
    };
    profile.make_defaults.insert("ARCH".into(), "amd64".into());
    profile
        .make_defaults
        .insert("ACCEPT_KEYWORDS".into(), "amd64".into());
    PortageConfig {
        vars: BTreeMap::from([
            ("ARCH".into(), "amd64".into()),
            ("ACCEPT_KEYWORDS".into(), "amd64".into()),
            ("ACCEPT_LICENSE".into(), "*".into()),
            ("ACCEPT_PROPERTIES".into(), "*".into()),
            ("ACCEPT_RESTRICT".into(), "*".into()),
            ("CHOST".into(), "x86_64-pc-linux-gnu".into()),
        ]),
        profiles: vec![profile],
        repos: vec![RepoConfig {
            name: "gentoo".into(),
            location: PathBuf::from("/nonexistent/gentoo"),
            priority: -1000,
            ..RepoConfig::default()
        }],
        ..Default::default()
    }
}

fn ver(s: &str) -> Version {
    s.parse().unwrap()
}

fn make_repo_pkg(cpv: &str, slot: &str, iuse: &str, required_use: &str) -> RepoPkg {
    let cpv: Cpv = cpv.parse().unwrap();
    parse_md5_cache_entry(
        &cpv,
        "gentoo",
        &format!(
            "EAPI=8\nSLOT={slot}\nKEYWORDS=amd64\nLICENSE=MIT\nIUSE={iuse}\nREQUIRED_USE={required_use}\n"
        ),
    )
    .unwrap()
}

fn make_vdb_pkg(cpv: &str, slot: &str, build_time: u64, iuse: &str, use_on: &[&str]) -> VdbPkg {
    let cpv: Cpv = cpv.parse().unwrap();
    let mut use_enabled: BTreeSet<String> = use_on.iter().map(|s| (*s).to_owned()).collect();
    use_enabled.insert("amd64".into());
    VdbPkg {
        cpn: cpv.cpn(),
        cpv,
        slot: slot.parse().unwrap(),
        eapi: "8".into(),
        repo: "gentoo".into(),
        depend: String::new(),
        rdepend: String::new(),
        bdepend: String::new(),
        idepend: String::new(),
        pdepend: String::new(),
        license: "MIT".into(),
        keywords: parse_keywords("amd64").unwrap(),
        use_enabled,
        iuse: parse_iuse(iuse).unwrap(),
        iuse_effective: None,
        chost: "x86_64-pc-linux-gnu".into(),
        counter: 1,
        build_time,
        build_id: None,
        binpkg_md5: None,
        size: 1024,
        defined_phases: Vec::new(),
        restrict: String::new(),
        properties: String::new(),
        description: String::new(),
        homepage: String::new(),
    }
}

fn make_binpkg(cpv: &str, slot: &str, build_id: u64, build_time: u64) -> BinpkgEntry {
    let cpv: Cpv = cpv.parse().unwrap();
    BinpkgEntry {
        cpn: cpv.cpn(),
        cpv,
        slot: slot.parse().unwrap(),
        build_id: Some(build_id),
        build_time,
        mtime: Some(build_time as i64),
        size: Some(1024),
        digests: Default::default(),
        path: PathBuf::from(format!("pkg-{build_id}.gpkg.tar")),
        base_uri: None,
        cross_origin_uri: false,
        binhost: None,
        is_remote: false,
        verify_signature: None,
        chost: Some("x86_64-pc-linux-gnu".into()),
        repo: "gentoo".into(),
        eapi: "8".into(),
        keywords: parse_keywords("amd64").unwrap(),
        iuse: Vec::new(),
        iuse_effective: None,
        use_enabled: BTreeSet::from(["amd64".into()]),
        rdepend: String::new(),
        idepend: String::new(),
        pdepend: String::new(),
        depend: String::new(),
        bdepend: String::new(),
        license: "MIT".into(),
        restrict: String::new(),
        properties: String::new(),
        defined_phases: Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// VIS-01..10: Visibility unit tests
// ---------------------------------------------------------------------------

#[test]
fn vis04_vis06_vdb_no_masks_checks_keywords_and_chost_identically() {
    let cfg = test_config();
    let eval = UseEvaluator::new(&cfg);
    let accept_chosts = vec!["x86_64-pc-linux-gnu".to_owned()];
    let ctx = VisibilityCtx {
        evaluator: &eval,
        filters: None,
        accept_chosts: &accept_chosts,
        usepkgonly: false,
        changed_slot: false,
        check_binpkg_use: false,
        check_binpkg_changed_deps: false,
    };

    // Unkeyworded (~amd64) VDB: passes tier-1 Sat, fails tier-2 VdbNoMasks (VIS-04).
    let mut vdb_kw = make_vdb_pkg("app-misc/kw-1.0", "0", 100, "", &[]);
    vdb_kw.keywords = parse_keywords("~amd64").unwrap();
    let pm_kw = PkgMeta::from(&vdb_kw);
    assert!(
        eval_visibility(
            &ctx,
            VisibilityTarget::Vdb(VdbVisibilityInput {
                pkg_meta: pm_kw,
                raw_eapi: &vdb_kw.eapi,
                chost: &vdb_kw.chost,
                enabled: &vdb_kw.use_enabled,
            }),
            VisibilityMode::Sat,
        )
        .is_visible()
    );
    assert!(matches!(
        eval_visibility(
            &ctx,
            VisibilityTarget::Vdb(VdbVisibilityInput {
                pkg_meta: pm_kw,
                raw_eapi: &vdb_kw.eapi,
                chost: &vdb_kw.chost,
                enabled: &vdb_kw.use_enabled,
            }),
            VisibilityMode::VdbNoMasks,
        ),
        super::visibility::VisibilityOutcome::Excluded(ExclusionTag::Keyword { .. })
    ));

    // Foreign CHOST VDB: passes tier-1 Sat, fails tier-2 VdbNoMasks (VIS-06).
    let mut vdb_chost = make_vdb_pkg("app-misc/ch-1.0", "0", 100, "", &[]);
    vdb_chost.chost = "aarch64-unknown-linux-gnu".into();
    let pm_ch = PkgMeta::from(&vdb_chost);
    assert!(
        eval_visibility(
            &ctx,
            VisibilityTarget::Vdb(VdbVisibilityInput {
                pkg_meta: pm_ch,
                raw_eapi: &vdb_chost.eapi,
                chost: &vdb_chost.chost,
                enabled: &vdb_chost.use_enabled,
            }),
            VisibilityMode::Sat,
        )
        .is_visible()
    );
    assert!(matches!(
        eval_visibility(
            &ctx,
            VisibilityTarget::Vdb(VdbVisibilityInput {
                pkg_meta: pm_ch,
                raw_eapi: &vdb_chost.eapi,
                chost: &vdb_chost.chost,
                enabled: &vdb_chost.use_enabled,
            }),
            VisibilityMode::VdbNoMasks,
        ),
        super::visibility::VisibilityOutcome::Excluded(ExclusionTag::ChostMismatch { .. })
    ));
}

#[test]
fn vis10_defers_unsatisfied_required_use_but_vis07_excludes_undeclared_flag() {
    let cfg = test_config();
    let eval = UseEvaluator::new(&cfg);
    let ctx = VisibilityCtx {
        evaluator: &eval,
        filters: None,
        accept_chosts: &[],
        usepkgonly: false,
        changed_slot: false,
        check_binpkg_use: false,
        check_binpkg_changed_deps: false,
    };

    // Unsatisfied REQUIRED_USE (`^^ ( a b )` with neither enabled) MUST stay Visible
    // upfront with `deferred_required_use: Some(...)` (VIS-10).
    let pkg_unsat = make_repo_pkg("app-misc/req-1.0", "0", "a b", "^^ ( a b )");
    let eff = eval.eval_use(&PkgMeta::from(&pkg_unsat));
    let out = eval_visibility(
        &ctx,
        VisibilityTarget::Ebuild(EbuildVisibilityInput {
            pkg: &pkg_unsat,
            pkg_meta: PkgMeta::from(&pkg_unsat),
            iuse_effective: &eff.iuse_effective,
            enabled: &eff.enabled,
        }),
        VisibilityMode::Sat,
    );
    assert!(out.is_visible(), "VIS-10 must not exclude upfront: {out:?}");
    let (excl, req_fail) = out.into_parts();
    assert!(excl.is_none());
    assert!(req_fail.is_some());

    // Undeclared flag in REQUIRED_USE (`ghost`) MUST be excluded upfront under VIS-07.
    let pkg_bad = make_repo_pkg("app-misc/req-2.0", "0", "a", "^^ ( a ghost )");
    let eff_bad = eval.eval_use(&PkgMeta::from(&pkg_bad));
    let out_bad = eval_visibility(
        &ctx,
        VisibilityTarget::Ebuild(EbuildVisibilityInput {
            pkg: &pkg_bad,
            pkg_meta: PkgMeta::from(&pkg_bad),
            iuse_effective: &eff_bad.iuse_effective,
            enabled: &eff_bad.enabled,
        }),
        VisibilityMode::RepoVisibleOnly,
    );
    assert!(matches!(
        out_bad,
        super::visibility::VisibilityOutcome::Excluded(ExclusionTag::InvalidMetadata { .. })
    ));
}

// ---------------------------------------------------------------------------
// TRG-01..09: VdbDisposition unit tests
// ---------------------------------------------------------------------------

#[test]
fn emptytree_without_replacement_forces_exclude_unconditionally() {
    let disp = eval_vdb_disposition(&VdbDispositionCtx {
        force: VdbForceCtx {
            vdb_cli_excluded: false,
            is_emptytree_guard: false,
            empty_tree: true,
            is_preserved: false,
            is_reinstall_target: false,
            is_selective: true,
            has_replacement: false,
        },
        want_check: true,
        within_deep_limit: true,
        can_rebuild: false,
        masked_downgrade: false,
        exact_origin: None,
        same_ver_rebuild: false,
        upgrade_ver: false,
        rebuilt_binpkg: false,
        speculative_subslot: false,
    });
    assert_eq!(
        disp,
        VdbDisposition::ForceExclude(ExclusionTag::ForceRebuild { why: "--emptytree" })
    );

    // Level 1 hard shield (`is_emptytree_guard`) overrides Level 2 `--emptytree`.
    let guarded = eval_vdb_disposition(&VdbDispositionCtx {
        force: VdbForceCtx {
            vdb_cli_excluded: false,
            is_emptytree_guard: true,
            empty_tree: true,
            is_preserved: false,
            is_reinstall_target: false,
            is_selective: true,
            has_replacement: false,
        },
        want_check: true,
        within_deep_limit: true,
        can_rebuild: false,
        masked_downgrade: false,
        exact_origin: None,
        same_ver_rebuild: false,
        upgrade_ver: false,
        rebuilt_binpkg: false,
        speculative_subslot: false,
    });
    assert_eq!(guarded, VdbDisposition::Keep);
}

#[test]
fn trg08_rebuilt_binaries_timestamp_strict_bounds() {
    // Timestamp set: strictly `bt > vdb_bt && bt >= ts`.
    assert!(binpkg_matches_rebuilt_time(200, 150, Some(200)));
    assert!(binpkg_matches_rebuilt_time(250, 150, Some(200)));
    // Negative case 1: `bt < vdb_bt && bt >= ts` -> MUST be false!
    assert!(!binpkg_matches_rebuilt_time(200, 250, Some(150)));
    // Negative case 2: `bt == vdb_bt && bt >= ts` -> MUST be false!
    assert!(!binpkg_matches_rebuilt_time(200, 200, Some(150)));
    // Negative case 3: `bt > vdb_bt && bt < ts` -> MUST be false!
    assert!(!binpkg_matches_rebuilt_time(199, 150, Some(200)));
    // Negative case 4: `bt == 0` -> MUST be false!
    assert!(!binpkg_matches_rebuilt_time(0, 0, Some(0)));

    // Timestamp unset: `bt != 0 && bt != vdb_bt`.
    assert!(binpkg_matches_rebuilt_time(100, 200, None));
    assert!(!binpkg_matches_rebuilt_time(200, 200, None));
    assert!(!binpkg_matches_rebuilt_time(0, 200, None));
}

#[test]
fn trg02_and_trg07_compose_under_newrepo_update() {
    let origin_sid = SolvableId::from_index(10);
    let other_sid = SolvableId::from_index(11);
    let disp = eval_vdb_disposition(&VdbDispositionCtx {
        force: VdbForceCtx {
            vdb_cli_excluded: false,
            is_emptytree_guard: false,
            empty_tree: false,
            is_preserved: false,
            is_reinstall_target: false,
            is_selective: true,
            has_replacement: true,
        },
        want_check: true,
        within_deep_limit: true,
        can_rebuild: true,
        masked_downgrade: false,
        exact_origin: Some(origin_sid),
        same_ver_rebuild: false,
        upgrade_ver: true,
        rebuilt_binpkg: false,
        speculative_subslot: false,
    });
    assert_eq!(
        disp,
        VdbDisposition::PreferReplacement {
            triggers: VdbTriggers {
                upgrade_ver: true,
                ..Default::default()
            },
            exact_origin: Some(origin_sid),
        }
    );

    let v1 = ver("1.0");
    let v2 = ver("2.0");
    // Exact origin wins.
    assert!(disp.beats_vdb(&BeatsVdbQuery {
        cand_sid: Some(origin_sid),
        cand_version: &v1,
        cand_is_binpkg: false,
        cand_build_time: 0,
        vdb_version: &v1,
        vdb_build_time: 100,
        highest_visible_ebuild: None,
        rebuilt_binaries_timestamp: None,
    }));
    // Strictly higher version from another candidate still beats VDB when exact_origin fails.
    assert!(disp.beats_vdb(&BeatsVdbQuery {
        cand_sid: Some(other_sid),
        cand_version: &v2,
        cand_is_binpkg: false,
        cand_build_time: 0,
        vdb_version: &v1,
        vdb_build_time: 100,
        highest_visible_ebuild: None,
        rebuilt_binaries_timestamp: None,
    }));
    // Same-version foreign repo candidate does NOT inherit origin priority over VDB.
    assert!(!disp.beats_vdb(&BeatsVdbQuery {
        cand_sid: Some(other_sid),
        cand_version: &v1,
        cand_is_binpkg: false,
        cand_build_time: 0,
        vdb_version: &v1,
        vdb_build_time: 100,
        highest_visible_ebuild: None,
        rebuilt_binaries_timestamp: None,
    }));
}

#[test]
fn preferred_visible_subslot_matches_disposition_on_same_ver_ge_and_rebuilt_want_check() {
    // Drift fix 1: `-N` (without `-u`) when higher version changes subslot (`>=`, not `==`).
    let mut cfg = test_config();
    cfg.make_conf.insert("USE".into(), "ssl".into());
    let vdb = make_vdb_pkg("dev-libs/liba-1.0", "0/1", 100, "ssl", &[]);
    let eb1 = make_repo_pkg("dev-libs/liba-1.0", "0/1", "ssl", "");
    let eb2 = make_repo_pkg("dev-libs/liba-2.0", "0/2", "ssl", "");
    let data = SolverData {
        config: cfg,
        vdb: VdbIndex::from_packages(vec![vdb]),
        repos: RepoIndex::from_packages(vec![eb1, eb2]),
        binpkgs: BinpkgIndex::default(),
    };
    let req = ResolveRequest {
        targets: vec!["dev-libs/liba".into()],
        upgrade: mortis_plan::UpgradePolicy {
            newuse: true,
            ..Default::default()
        },
        // Note: `update: false`!
        ..Default::default()
    };
    let (filters, _) = ResolveFilters::from_request(&req).unwrap();
    let mut set_cache = SetExpansionCache::new(&PortageSetExpander);
    let uni = crate::universe::PortageUniverse::from_parts(
        &data.config,
        &data.repos,
        &data.vdb,
        None,
        &data.binpkgs,
        None,
        None,
        crate::universe::UniverseOptions::default(),
    );
    let env = SolveEnv::build(&uni, &req, filters, &mut set_cache).unwrap();
    let soundness = SoundnessState::default();
    let provider = PortageProvider::new(&env, &soundness);
    let cpn: Cpn = "dev-libs/liba".parse().unwrap();
    assert_eq!(
        provider.preferred_visible_subslot(&cpn, "0").as_deref(),
        Some("2"),
        "same_ver_rebuild trigger with top.ver > vdb.ver must predict new subslot '2'"
    );
    // Verify `vdb_has_pending_subslot_upgrade` (`subslot.rs:499` `dep_will_upgrade`)
    // genuinely invokes `preferred_visible_subslot` under `-N` (`newuse`, `update: false`).
    let mut data_sub = data;
    data_sub
        .vdb
        .packages
        .push(make_vdb_pkg("app-misc/consumer-1.0", "0", 100, "", &[]));
    data_sub.vdb.packages[1].rdepend = "dev-libs/liba:0/1=".into();
    data_sub.vdb = VdbIndex::from_packages(data_sub.vdb.packages);
    let uni_sub = crate::universe::PortageUniverse::from_parts(
        &data_sub.config,
        &data_sub.repos,
        &data_sub.vdb,
        None,
        &data_sub.binpkgs,
        None,
        None,
        crate::universe::UniverseOptions::default(),
    );
    let (filters_sub, _) = ResolveFilters::from_request(&req).unwrap();
    let env_sub = SolveEnv::build(&uni_sub, &req, filters_sub, &mut set_cache).unwrap();
    let provider_sub = PortageProvider::new(&env_sub, &soundness);
    assert!(
        provider_sub.vdb_has_pending_subslot_upgrade(1),
        "dep_will_upgrade under -N (without -u) must predict consumer-1.0 subslot rebuild"
    );

    // Drift fix 2: non-root without `--deep` + `--rebuilt-binaries=y` must NOT
    // predict rebuilt binpkg's new subslot because `want_check == false`.
    let vdb_b = make_vdb_pkg("dev-libs/libb-1.0", "0/1", 100, "", &[]);
    let bin_b = make_binpkg("dev-libs/libb-1.0", "0/2", 2, 200);
    let data_b = SolverData {
        config: test_config(),
        vdb: VdbIndex::from_packages(vec![vdb_b]),
        repos: RepoIndex::default(),
        binpkgs: BinpkgIndex::from_packages(vec![bin_b]),
    };
    let req_b = ResolveRequest {
        targets: vec!["app-misc/unrelated".into()],
        binpkg: mortis_plan::BinpkgPolicy {
            usepkg: true,
            rebuilt_binaries: Some(true),
            ..Default::default()
        },
        upgrade: mortis_plan::UpgradePolicy {
            deep: false,
            ..Default::default()
        },
        ..Default::default()
    };
    let (filters_b, _) = ResolveFilters::from_request(&req_b).unwrap();
    let uni_b = crate::universe::PortageUniverse::from_parts(
        &data_b.config,
        &data_b.repos,
        &data_b.vdb,
        None,
        &data_b.binpkgs,
        None,
        None,
        crate::universe::UniverseOptions::default(),
    );
    let env_b = SolveEnv::build(&uni_b, &req_b, filters_b, &mut set_cache).unwrap();
    let provider_b = PortageProvider::new(&env_b, &soundness);
    let cpn_b: Cpn = "dev-libs/libb".parse().unwrap();
    assert_eq!(
        provider_b.preferred_visible_subslot(&cpn_b, "0").as_deref(),
        Some("1"),
        "rebuilt_binpkg must respect want_check == false and keep VDB subslot '1'"
    );
    // Verify `build_pkg_slot_candidates` itself evaluates VDB disposition to
    // `Keep` and favors the installed VDB solvable for the non-root non-deep
    // slot (no drift between subslot probe & real candidate construction).
    let name_b = provider_b
        .state
        .borrow_mut()
        .arena
        .intern_pkg_slot(cpn_b, "0".into());
    let cands_b =
        provider_b.build_pkg_slot_candidates(name_b, &"dev-libs/libb".parse().unwrap(), "0");
    let vdb_sid_b = cands_b
        .candidates
        .iter()
        .copied()
        .find(|&sid| provider_b.solvable_meta(sid).is_some_and(|m| m.is_vdb))
        .expect("installed VDB candidate present");
    assert_eq!(cands_b.favored, Some(vdb_sid_b));
    assert_eq!(
        provider_b.solvable_meta(vdb_sid_b).unwrap().vdb_disposition,
        VdbDisposition::Keep
    );
}

#[test]
fn vis08_binpkg_visibility_changed_slot_in_proactive_and_lazy_deps_differ() {
    use std::cell::Cell;

    let mut cfg = test_config();
    cfg.user_package_mask.push("=app-misc/masked-1.0".into());
    let eval = UseEvaluator::new(&cfg);
    let accept_chosts = vec!["x86_64-pc-linux-gnu".to_owned()];
    let ctx = VisibilityCtx {
        evaluator: &eval,
        filters: None,
        accept_chosts: &accept_chosts,
        usepkgonly: false,
        changed_slot: true,
        check_binpkg_use: true,
        check_binpkg_changed_deps: true,
    };

    // 1. VisibilityMode::BinpkgProactive enforces --changed-slot drift (not only Sat).
    let bin = make_binpkg("app-misc/foo-1.0", "0/1", 1, 100);
    let live_slot: mortis_pms::Slot = "0/2".parse().unwrap();
    let deps_called = Cell::new(false);
    let deps_cb = || {
        deps_called.set(true);
        false
    };
    let iuse_eff = BTreeSet::from(["amd64".to_owned()]);
    let out_slot = eval_visibility(
        &ctx,
        VisibilityTarget::Binpkg(BinpkgVisibilityInput {
            pkg: &bin,
            eff_cpv: &bin.cpv,
            eff_slot: &bin.slot,
            pkg_meta: PkgMeta::from(&bin),
            iuse_effective: &iuse_eff,
            enabled: &bin.use_enabled,
            is_live: false,
            user_patches_exclusion: None,
            live_ebuild_slot: Some(&live_slot),
            use_diff: Vec::new(),
            deps_differ: &deps_cb,
        }),
        VisibilityMode::BinpkgProactive,
    );
    assert!(
        matches!(
            out_slot,
            VisibilityOutcome::Excluded(ExclusionTag::BinpkgExcluded { .. })
        ),
        "BinpkgProactive must exclude slot-drifted binpkg under --changed-slot: {out_slot:?}"
    );
    assert!(
        !deps_called.get(),
        "lazy deps_differ must NOT run when --changed-slot already excluded the binpkg"
    );

    // 2. Masked binpkg exits early without invoking lazy `deps_differ`.
    let masked_bin = make_binpkg("app-misc/masked-1.0", "0", 2, 100);
    let out_masked = eval_visibility(
        &ctx,
        VisibilityTarget::Binpkg(BinpkgVisibilityInput {
            pkg: &masked_bin,
            eff_cpv: &masked_bin.cpv,
            eff_slot: &masked_bin.slot,
            pkg_meta: PkgMeta::from(&masked_bin),
            iuse_effective: &iuse_eff,
            enabled: &masked_bin.use_enabled,
            is_live: false,
            user_patches_exclusion: None,
            live_ebuild_slot: None,
            use_diff: Vec::new(),
            deps_differ: &deps_cb,
        }),
        VisibilityMode::Sat,
    );
    assert!(matches!(
        out_masked,
        VisibilityOutcome::Excluded(ExclusionTag::Masked { .. })
    ));
    assert!(
        !deps_called.get(),
        "lazy deps_differ must NOT run when package.mask already excluded the binpkg"
    );

    // 3. Passing all cheap checks DOES invoke lazy `deps_differ` and excludes on true.
    let ok_bin = make_binpkg("app-misc/ok-1.0", "0/1", 3, 100);
    let same_slot: mortis_pms::Slot = "0/1".parse().unwrap();
    let deps_true = || {
        deps_called.set(true);
        true
    };
    let out_deps = eval_visibility(
        &ctx,
        VisibilityTarget::Binpkg(BinpkgVisibilityInput {
            pkg: &ok_bin,
            eff_cpv: &ok_bin.cpv,
            eff_slot: &ok_bin.slot,
            pkg_meta: PkgMeta::from(&ok_bin),
            iuse_effective: &iuse_eff,
            enabled: &ok_bin.use_enabled,
            is_live: false,
            user_patches_exclusion: None,
            live_ebuild_slot: Some(&same_slot),
            use_diff: Vec::new(),
            deps_differ: &deps_true,
        }),
        VisibilityMode::Sat,
    );
    assert!(deps_called.get());
    assert!(matches!(
        out_deps,
        VisibilityOutcome::Excluded(ExclusionTag::BinpkgChangedDeps)
    ));
}

// ---------------------------------------------------------------------------
// DEP-01..06: Dependency routing truth table tests
// ---------------------------------------------------------------------------

#[test]
fn dep01_dep02_cross_root_binpkg_drops_bdepend_even_with_bdeps_and_checks_idepend() {
    let base = DepRouteCtx {
        kind: SolvableKind::Binpkg,
        class: DepClass::Bdepend,
        eapi_num: 8,
        cross_root: true,
        include_vdb_bdeps: true, // `--with-bdeps=y`
        deep_active: false,
        in_complete_graph: false,
        full_complete_graph: false,
        removal_action: false,
    };
    // DEP-01: cross-root Binpkg ALWAYS drops BDEPEND even under --with-bdeps=y.
    assert_eq!(route_dep_class(base), DepRouting::Drop);
    // DEP-01: cross-root Binpkg checks IDEPEND against host BROOT.
    assert_eq!(
        route_dep_class(DepRouteCtx {
            class: DepClass::Idepend,
            ..base
        }),
        DepRouting::CheckHostBroot
    );
    // DEP-02: cross-root Binpkg EAPI < 7 drops DEPEND even under --with-bdeps=y.
    assert_eq!(
        route_dep_class(DepRouteCtx {
            class: DepClass::Depend,
            eapi_num: 6,
            ..base
        }),
        DepRouting::Drop
    );
    // DEP-05: cross-root Binpkg EAPI 8 DEPEND stays OptionalSatisfiable under --with-bdeps=y.
    assert_eq!(
        route_dep_class(DepRouteCtx {
            class: DepClass::Depend,
            eapi_num: 8,
            ..base
        }),
        DepRouting::OptionalSatisfiable
    );
    // DEP-01 + DEP-02 for Ebuild: BDEPEND, IDEPEND, and EAPI < 7 DEPEND all check host BROOT.
    for (class, eapi_num, expected) in [
        (DepClass::Bdepend, 8, DepRouting::CheckHostBroot),
        (DepClass::Idepend, 8, DepRouting::CheckHostBroot),
        (DepClass::Depend, 6, DepRouting::CheckHostBroot),
        (DepClass::Depend, 7, DepRouting::FullRequire),
        (DepClass::Rdepend, 8, DepRouting::FullRequire),
    ] {
        assert_eq!(
            route_dep_class(DepRouteCtx {
                kind: SolvableKind::Ebuild,
                class,
                eapi_num,
                cross_root: true,
                include_vdb_bdeps: false,
                deep_active: false,
                in_complete_graph: false,
                full_complete_graph: false,
                removal_action: false,
            }),
            expected
        );
    }
}

#[test]
fn dep02_dep06_vdb_routing_table_and_cross_root_eapi6_removal_action() {
    let vdb_base = DepRouteCtx {
        kind: SolvableKind::Vdb,
        class: DepClass::Depend,
        eapi_num: 6,
        cross_root: true,
        include_vdb_bdeps: true,
        deep_active: true,
        in_complete_graph: false,
        full_complete_graph: false,
        removal_action: false,
    };
    // Cross-root EAPI 6 VDB DEPEND: SAT drops it (`removal_action: false`),
    // while depclean / depclean_order (`removal_action: true`) keeps it protected.
    assert_eq!(route_dep_class(vdb_base), DepRouting::Drop);
    assert_eq!(
        route_dep_class(DepRouteCtx {
            removal_action: true,
            ..vdb_base
        }),
        DepRouting::OptionalSatisfiable
    );
    // Cross-root EAPI 6 VDB DEPEND with `--with-bdeps=n` stays Drop even on removal.
    assert_eq!(
        route_dep_class(DepRouteCtx {
            include_vdb_bdeps: false,
            removal_action: true,
            ..vdb_base
        }),
        DepRouting::Drop
    );
    // Cross-root VDB IDEPEND and BDEPEND remain Drop even on removal_action.
    for class in [DepClass::Idepend, DepClass::Bdepend] {
        assert_eq!(
            route_dep_class(DepRouteCtx {
                class,
                eapi_num: 8,
                removal_action: true,
                ..vdb_base
            }),
            DepRouting::Drop
        );
    }
    // Cross-root EAPI 7+ VDB DEPEND stays OptionalSatisfiable in both SAT and removal.
    for removal_action in [false, true] {
        assert_eq!(
            route_dep_class(DepRouteCtx {
                eapi_num: 7,
                removal_action,
                ..vdb_base
            }),
            DepRouting::OptionalSatisfiable
        );
    }
    // Single-root VDB non-deep runtime & build routing (DEP-06).
    let sr = DepRouteCtx {
        kind: SolvableKind::Vdb,
        class: DepClass::Rdepend,
        eapi_num: 8,
        cross_root: false,
        include_vdb_bdeps: true,
        deep_active: false,
        in_complete_graph: false,
        full_complete_graph: false,
        removal_action: false,
    };
    assert_eq!(route_dep_class(sr), DepRouting::VdbSubslotAndBlockers);
    assert_eq!(
        route_dep_class(DepRouteCtx {
            in_complete_graph: true,
            ..sr
        }),
        DepRouting::VdbSatisfiedOnly
    );
    assert_eq!(
        route_dep_class(DepRouteCtx {
            in_complete_graph: true,
            full_complete_graph: true,
            ..sr
        }),
        DepRouting::FullRequire
    );
    assert_eq!(
        route_dep_class(DepRouteCtx {
            class: DepClass::Depend,
            ..sr
        }),
        DepRouting::VdbSubslotOnly
    );
    assert_eq!(
        route_dep_class(DepRouteCtx {
            class: DepClass::Idepend,
            deep_active: true,
            ..sr
        }),
        DepRouting::FullRequire
    );
}

// ---------------------------------------------------------------------------
// RANK-01 & RANK-02: Ranking key tests
// ---------------------------------------------------------------------------

#[test]
fn rank01_candidate_rank_key_and_bucket_ordering() {
    let v1 = ver("1.0");
    let v2 = ver("2.0");
    let policy_newrepo = CandidateRankPolicy {
        newrepo: true,
        usepkgonly: false,
        check_binpkg_use: true,
    };

    // Higher version wins over lower version.
    let eb_v2 = CandidateRankKey::from_input(
        CandidateRankInput {
            binpkg_no_equiv_ebuild: false,
            version: &v2,
            is_binpkg: false,
            repo: "gentoo",
            repo_priority: -1000,
            source_repo_priority: -1000,
            build_time: 0,
            build_id: None,
            is_remote: false,
            binpkg_use_mismatch: 0,
        },
        policy_newrepo,
    );
    let bin_v1 = CandidateRankKey::from_input(
        CandidateRankInput {
            binpkg_no_equiv_ebuild: false,
            version: &v1,
            is_binpkg: true,
            repo: "gentoo",
            repo_priority: 100,
            source_repo_priority: -1000,
            build_time: 500,
            build_id: Some(1),
            is_remote: false,
            binpkg_use_mismatch: 0,
        },
        policy_newrepo,
    );
    assert!(eb_v2 < bin_v1);

    // Under `--newrepo`, higher-priority source repo ebuild beats lower-priority
    // source repo's binpkg at the same version.
    let eb_ovl = CandidateRankKey::from_input(
        CandidateRankInput {
            binpkg_no_equiv_ebuild: false,
            version: &v2,
            is_binpkg: false,
            repo: "ovl",
            repo_priority: 50,
            source_repo_priority: 50,
            build_time: 0,
            build_id: None,
            is_remote: false,
            binpkg_use_mismatch: 0,
        },
        policy_newrepo,
    );
    let bin_gentoo = CandidateRankKey::from_input(
        CandidateRankInput {
            binpkg_no_equiv_ebuild: false,
            version: &v2,
            is_binpkg: true,
            repo: "gentoo",
            repo_priority: 100,
            source_repo_priority: -1000,
            build_time: 500,
            build_id: Some(1),
            is_remote: false,
            binpkg_use_mismatch: 0,
        },
        policy_newrepo,
    );
    assert!(eb_ovl < bin_gentoo);

    // Unverified binpkg (`binpkg_no_equiv_ebuild == true`) is demoted when verified exists.
    assert_eq!(
        classify_candidate_bucket(false, false, true, true, None, None),
        CandidateBucket::Demoted
    );
    assert_eq!(
        classify_candidate_bucket(false, false, false, true, None, None),
        CandidateBucket::Preferred
    );
    // ForceExclude marks VDB itself as Excluded while replacements stay Preferred.
    let force_disp =
        VdbDisposition::ForceExclude(ExclusionTag::ForceRebuild { why: "--emptytree" });
    assert_eq!(
        classify_candidate_bucket(false, true, false, true, Some(&force_disp), None),
        CandidateBucket::Excluded
    );
    assert_eq!(
        classify_candidate_bucket(false, false, false, true, Some(&force_disp), None),
        CandidateBucket::Preferred
    );
}

#[test]
fn rank02_any_of_branch_key_and_cohort_promotion() {
    let in_graph = AnyOfBranchKey {
        tier: AnyOfBranchTier::InGraph,
        branch_idx: 2,
    };
    let upgradable = AnyOfBranchKey {
        tier: AnyOfBranchTier::UpgradableVdb,
        branch_idx: 0,
    };
    assert!(
        in_graph < upgradable,
        "InGraph tier must outrank UpgradableVdb under --emptytree"
    );

    let cpn: Cpn = "dev-libs/foo".parse().unwrap();
    let s_new = SolvableId::from_index(1);
    let s_inst = SolvableId::from_index(2);
    let mut cohort = vec![
        AnyOfCohortEntry {
            sid: s_new,
            all_in_graph: false,
            all_installed_slots: false,
            cp_best_ver: HashMap::from([(cpn.clone(), ver("2.0"))]),
        },
        AnyOfCohortEntry {
            sid: s_inst,
            all_in_graph: false,
            all_installed_slots: true,
            cp_best_ver: HashMap::from([(cpn, ver("1.0"))]),
        },
    ];
    // Without `-u`, installed-slot branch promotes ahead of new-slot branch.
    promote_any_of_cohort(&mut cohort, false);
    assert_eq!(cohort[0].sid, s_inst);
}
