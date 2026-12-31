//! Pure-Rust integration tests for Phase 2.1 UX metadata (`keyword_tag`,
//! `old_repo`, enabled-first USE sorting, `use_expand`, `in_world`/`in_system`,
//! `skipped_updates`, `rebuild_causes`) and Phase 3A DAG export
//! (`defined_phases`, `ebuild_path`, `PlannedAction.deps`).

mod common;

use std::path::PathBuf;

use common::{EcoBuilder, req};
use mortis_plan::{
    ActionKind, ChangeKind, ConfigFixHint, ConflictReason, DepEdgeKind, KeywordTag, ResolveStatus,
};
use mortis_solver::{Engine, canonicalize_target};

#[test]
fn keyword_tag_priority_unmasked_missing_testing_and_accepted() {
    let mut eco = EcoBuilder::new();
    // Package A: masked in repo AND unmasked by user AND ~amd64 -> `#` (Unmasked) wins over `~`!
    eco.config
        .user_package_mask
        .push("=dev-libs/alpha-1.0".into());
    eco.config
        .user_package_unmask
        .push("=dev-libs/alpha-1.0".into());
    eco.config
        .user_package_keywords
        .push(("dev-libs/alpha".into(), vec!["~amd64".into()]));
    eco.repo("dev-libs/alpha-1.0").keywords("~amd64");

    // Package B: live ebuild (no keywords) accepted via `**` -> `*` (MissingKeyword).
    eco.config
        .user_package_keywords
        .push(("dev-libs/live-9999".into(), vec!["**".into()]));
    eco.config
        .user_package_keywords
        .push(("=dev-libs/live-9999".into(), vec!["**".into()]));
    eco.repo("dev-libs/live-9999").keywords("");

    // Package C: ~amd64 accepted via package.accept_keywords -> `~` (Testing).
    eco.config
        .user_package_keywords
        .push(("dev-libs/testing".into(), vec!["~amd64".into()]));
    eco.repo("dev-libs/testing-2.0").keywords("~amd64");

    // Package D: stable amd64 -> `None` (Accepted).
    eco.repo("dev-libs/stable-1.0").keywords("amd64");

    let data = eco.build();
    let plan = Engine::resolve_loaded(
        &data,
        &req(&[
            "dev-libs/alpha",
            "dev-libs/live",
            "dev-libs/testing",
            "dev-libs/stable",
        ]),
    );
    assert_eq!(plan.status, ResolveStatus::Resolved);

    let tag = |cpv: &str| {
        plan.actions
            .iter()
            .find(|a| a.cpv == cpv)
            .unwrap()
            .keyword_tag
    };
    assert_eq!(tag("dev-libs/alpha-1.0"), Some(KeywordTag::Unmasked));
    assert_eq!(tag("dev-libs/live-9999"), Some(KeywordTag::MissingKeyword));
    assert_eq!(tag("dev-libs/testing-2.0"), Some(KeywordTag::Testing));
    assert_eq!(tag("dev-libs/stable-1.0"), None);
}

#[test]
fn old_repo_enabled_first_use_sort_and_use_expand_metadata() {
    let mut eco = EcoBuilder::new();
    eco.add_repo_cfg("overlay", PathBuf::from("/nonexistent/repo/overlay"), 50);
    eco.config.vars.insert(
        "USE_EXPAND".into(),
        "KERNEL ELIBC L10N PYTHON_TARGETS".into(),
    );
    eco.config
        .vars
        .insert("USE_EXPAND_HIDDEN".into(), "KERNEL ELIBC".into());
    eco.make_use("zlib alpha");

    eco.vdb("app-misc/tool-1.0")
        .repo_name("overlay")
        .iuse("alpha beta gamma zlib")
        .use_flags(&["alpha"]);
    eco.repo("app-misc/tool-2.0")
        .repo_name("gentoo")
        .iuse("alpha beta gamma zlib");

    let data = eco.build();
    let mut r = req(&["app-misc/tool"]);
    r.upgrade.update = true;
    let plan = Engine::resolve_loaded(&data, &r);
    assert_eq!(plan.status, ResolveStatus::Resolved);
    assert_eq!(
        plan.use_expand,
        ["KERNEL", "ELIBC", "L10N", "PYTHON_TARGETS"]
    );
    assert_eq!(plan.use_expand_hidden, ["KERNEL", "ELIBC"]);

    let act = plan
        .actions
        .iter()
        .find(|a| a.cpv == "app-misc/tool-2.0")
        .unwrap();
    assert_eq!(act.old_cpv.as_deref(), Some("app-misc/tool-1.0"));
    assert_eq!(act.old_repo.as_deref(), Some("overlay"));
    assert_eq!(act.repo.as_deref(), Some("gentoo"));

    // Enabled flags FIRST (A-Z), then disabled flags (A-Z).
    let names_and_states: Vec<(&str, bool)> = act
        .use_flags
        .iter()
        .map(|u| (u.name.as_str(), u.enabled))
        .collect();
    assert_eq!(
        names_and_states,
        [
            ("alpha", true),
            ("zlib", true),
            ("beta", false),
            ("gamma", false),
        ]
    );
}

#[test]
fn world_system_membership_and_oneshot_behavior() {
    let mut eco = EcoBuilder::new();
    eco.config.sets.system.push("sys-libs/core".into());
    eco.config.sets.profile.push("app-misc/prof-pkg".into());
    eco.config.sets.selected.push("app-misc/world-pkg".into());

    eco.repo("sys-libs/core-1.0");
    eco.repo("app-misc/prof-pkg-1.0");
    eco.repo("app-misc/world-pkg-1.0").rdepend("dev-libs/dep");
    eco.repo("dev-libs/dep-1.0");
    eco.repo("app-misc/explicit-1.0").rdepend("dev-libs/dep");

    let data = eco.build();

    // Default (non-oneshot): explicit target counts as `in_world`, transitive dep does not.
    let plan = Engine::resolve_loaded(&data, &req(&["@world", "app-misc/explicit"]));
    assert_eq!(plan.status, ResolveStatus::Resolved);

    let flags = |cpv: &str| {
        let a = plan.actions.iter().find(|a| a.cpv == cpv).unwrap();
        (a.in_system, a.in_world)
    };
    assert_eq!(flags("sys-libs/core-1.0"), (true, true));
    assert_eq!(flags("app-misc/prof-pkg-1.0"), (false, true));
    assert_eq!(flags("app-misc/world-pkg-1.0"), (false, true));
    assert_eq!(flags("app-misc/explicit-1.0"), (false, true));
    assert_eq!(flags("dev-libs/dep-1.0"), (false, false));

    // With `-1` / `--oneshot`: explicit target NOT in `@world` has `in_world == false`.
    let mut r1 = req(&["app-misc/explicit"]);
    r1.selection.oneshot = true;
    let plan1 = Engine::resolve_loaded(&data, &r1);
    let exp = plan1
        .actions
        .iter()
        .find(|a| a.cpv == "app-misc/explicit-1.0")
        .unwrap();
    assert!(!exp.in_world);
    assert!(!exp.in_system);
}

#[test]
fn defined_phases_ebuild_path_and_strictly_acyclic_planned_deps() {
    let mut eco = EcoBuilder::new();
    eco.add_repo_cfg("gentoo", PathBuf::from("/var/db/repos/gentoo"), -1000);

    // Installed VDB tool is upgrading too, so `app`'s BDEPEND is VDB-satisfied!
    eco.vdb("dev-build/tool-1.0");
    eco.repo("dev-build/tool-2.0")
        .defined_phases(&["compile", "install"]);
    eco.repo("dev-libs/liba-1.0")
        .defined_phases(&["configure", "compile", "install"])
        .rdepend("dev-libs/libb");
    eco.repo("dev-libs/libb-1.0")
        .defined_phases(&["compile", "install"])
        .rdepend("dev-libs/liba"); // RDEPEND cycle -> broken cleanly!
    eco.binpkg("dev-libs/binonly-1.0", 7)
        .defined_phases(&["postinst"]);
    eco.repo("app-misc/app-1.0")
        .defined_phases(&["pretend", "compile", "install", "postinst"])
        .bdepend("dev-build/tool")
        .depend("dev-libs/liba")
        .rdepend("dev-libs/binonly");

    let data = eco.build();
    let mut r = req(&["app-misc/app", "dev-build/tool"]);
    r.upgrade.update = true;
    r.binpkg.usepkg = true;
    let plan = Engine::resolve_loaded(&data, &r);
    assert_eq!(plan.status, ResolveStatus::Resolved);

    // Every exported `PlannedDep` edge MUST strictly precede its owner in topological order!
    for (idx, act) in plan.actions.iter().enumerate() {
        for dep in &act.deps {
            assert!(
                dep.target_index < idx,
                "action {} ({idx}) has non-topological dep target_index={}",
                act.cpv,
                dep.target_index
            );
        }
    }

    let idx_of = |cpv: &str| plan.actions.iter().position(|a| a.cpv == cpv).unwrap();
    let tool_idx = idx_of("dev-build/tool-2.0");
    let liba_idx = idx_of("dev-libs/liba-1.0");
    let bin_idx = idx_of("dev-libs/binonly-1.0");
    let app_idx = idx_of("app-misc/app-1.0");

    let app = &plan.actions[app_idx];
    assert_eq!(
        app.defined_phases,
        ["pretend", "compile", "install", "postinst"]
    );
    assert_eq!(
        app.ebuild_path,
        Some(PathBuf::from(
            "/var/db/repos/gentoo/app-misc/app/app-1.0.ebuild"
        ))
    );
    assert!(app.deps.iter().any(|d| {
        d.target_index == tool_idx && d.kind == DepEdgeKind::Bdepend && d.satisfied_by_vdb
    }));
    assert!(app.deps.iter().any(|d| {
        d.target_index == liba_idx && d.kind == DepEdgeKind::Depend && !d.satisfied_by_vdb
    }));
    assert!(app.deps.iter().any(|d| {
        d.target_index == bin_idx && d.kind == DepEdgeKind::Rdepend && !d.satisfied_by_vdb
    }));

    // Binpkg keeps `defined_phases` and has `ebuild_path == None`.
    let bin = &plan.actions[bin_idx];
    assert_eq!(bin.kind, ActionKind::Binpkg);
    assert_eq!(bin.defined_phases, ["postinst"]);
    assert_eq!(bin.ebuild_path, None);
}

#[test]
fn skipped_updates_pinpoints_masked_dep_and_reverse_holdback() {
    let mut eco = EcoBuilder::new();
    // Exact `librime-lua` scenario:
    // Installed librime-lua-20250707 + librime-1.16.1-r1; higher visible
    // librime-lua-20261129 requires >=app-i18n/librime-1.18:0=, whose only
    // matching candidate librime-1.18.0::gentoo is ~amd64 masked!
    eco.vdb("app-i18n/librime-1.16.1-r1").slot("0/1");
    eco.vdb("app-i18n/librime-lua-20250707")
        .rdepend(">=app-i18n/librime-1.16:0/1=");
    eco.repo("app-i18n/librime-1.16.1-r1").slot("0/1");
    eco.repo("app-i18n/librime-1.18.0")
        .slot("0/1")
        .keywords("~amd64 ~arm64 ~ppc64");
    eco.repo("app-i18n/librime-lua-20250707")
        .rdepend(">=app-i18n/librime-1.16:0=");
    eco.repo("app-i18n/librime-lua-20261129")
        .rdepend(">=app-i18n/librime-1.18:0=");

    // Reverse sub-slot holdback scenario: orphaned VDB holds back dev-libs/icu-76.1!
    eco.vdb("dev-libs/icu-75.1").slot("0/75");
    eco.vdb("app-misc/orphan-1.0").rdepend("dev-libs/icu:0/75=");
    eco.repo("dev-libs/icu-75.1").slot("0/75");
    eco.repo("dev-libs/icu-76.1").slot("0/76");

    // Reverse VDB version pin (e.g. tigervnc pinning <x11-libs/fltk-1.4:1).
    eco.vdb("x11-libs/fltk-1.3.8").slot("1");
    eco.vdb("net-misc/viewer-1.0")
        .rdepend("<x11-libs/fltk-1.4:1");
    eco.repo("x11-libs/fltk-1.3.8").slot("1");
    eco.repo("x11-libs/fltk-1.4.5").slot("1");
    eco.repo("net-misc/viewer-1.0")
        .rdepend("<x11-libs/fltk-1.4:1");

    eco.world(&[
        "app-i18n/librime-lua",
        "dev-libs/icu",
        "app-misc/orphan",
        "x11-libs/fltk:1",
        "net-misc/viewer",
    ]);

    let data = eco.build();
    let mut r = req(&["@world"]);
    r.upgrade.update = true;
    r.upgrade.deep = true;
    let plan = Engine::resolve_loaded(&data, &r);
    assert_eq!(plan.status, ResolveStatus::Resolved);
    assert!(plan.actions.is_empty(), "both updates should be held back");

    let rime_skip = plan
        .skipped_updates
        .iter()
        .find(|s| s.cp_slot == "app-i18n/librime-lua:0")
        .expect("expected librime-lua in skipped_updates");
    assert_eq!(rime_skip.selected, "app-i18n/librime-lua-20250707");
    assert_eq!(rime_skip.skipped, "app-i18n/librime-lua-20261129");
    assert_eq!(
        rime_skip.required_atom.as_deref(),
        Some(">=app-i18n/librime-1.18:0=")
    );
    assert!(
        rime_skip
            .candidates
            .iter()
            .any(|c| c == "app-i18n/librime-1.18.0::gentoo (masked by: ~amd64 keyword)"),
        "unexpected candidates: {:?}",
        rime_skip.candidates
    );

    let icu_skip = plan
        .skipped_updates
        .iter()
        .find(|s| s.cp_slot == "dev-libs/icu:0")
        .expect("expected icu in skipped_updates");
    assert_eq!(icu_skip.selected, "dev-libs/icu-75.1");
    assert_eq!(icu_skip.skipped, "dev-libs/icu-76.1");
    assert!(
        icu_skip
            .candidates
            .iter()
            .any(|c| c.contains("app-misc/orphan-1.0") && c.contains("75")),
        "unexpected icu holdback candidates: {:?}",
        icu_skip.candidates
    );

    let fltk_skip = plan
        .skipped_updates
        .iter()
        .find(|s| s.cp_slot == "x11-libs/fltk:1")
        .expect("expected fltk:1 in skipped_updates");
    assert_eq!(fltk_skip.selected, "x11-libs/fltk-1.3.8");
    assert_eq!(fltk_skip.skipped, "x11-libs/fltk-1.4.5");
    assert_eq!(
        fltk_skip.required_atom.as_deref(),
        Some("<x11-libs/fltk-1.4:1")
    );
    assert!(
        fltk_skip
            .candidates
            .iter()
            .any(|c| c.contains("net-misc/viewer-1.0")),
        "unexpected fltk holdback candidates: {:?}",
        fltk_skip.candidates
    );

    // Without `-u`, `skipped_updates` is empty.
    let plan_no_u = Engine::resolve_loaded(&data, &req(&["@world"]));
    assert!(plan_no_u.skipped_updates.is_empty());
}

#[test]
fn rebuild_causes_groups_slot_rebuilds_by_upstream_trigger() {
    let mut eco = EcoBuilder::new();
    eco.vdb("app-i18n/opencc-1.1.9").slot("0/1.1");
    eco.vdb("app-i18n/librime-1.16.1-r1")
        .rdepend("app-i18n/opencc:0/1.1=");
    eco.vdb("app-i18n/fcitx-rime-5.1.0")
        .rdepend("app-i18n/opencc:0/1.1=");

    eco.repo("app-i18n/opencc-1.4.2").slot("0/1.4");
    eco.repo("app-i18n/librime-1.16.1-r1")
        .rdepend("app-i18n/opencc:0=");
    eco.repo("app-i18n/fcitx-rime-5.1.0")
        .rdepend("app-i18n/opencc:0=");

    eco.world(&["app-i18n/opencc", "app-i18n/librime", "app-i18n/fcitx-rime"]);

    let data = eco.build();
    let mut r = req(&["@world"]);
    r.upgrade.update = true;
    r.upgrade.deep = true;
    let plan = Engine::resolve_loaded(&data, &r);
    assert_eq!(plan.status, ResolveStatus::Resolved);

    assert!(
        plan.actions.iter().any(|a| {
            a.cpv == "app-i18n/librime-1.16.1-r1" && a.change == ChangeKind::SlotRebuild
        })
    );
    assert!(
        plan.actions.iter().any(|a| {
            a.cpv == "app-i18n/fcitx-rime-5.1.0" && a.change == ChangeKind::SlotRebuild
        })
    );

    assert_eq!(plan.rebuild_causes.len(), 1);
    let cause = &plan.rebuild_causes[0];
    assert_eq!(cause.trigger_cpv, "app-i18n/opencc-1.4.2");
    assert_eq!(cause.trigger_slot, "0/1.4");
    assert_eq!(
        cause.rebuilt,
        ["app-i18n/fcitx-rime-5.1.0", "app-i18n/librime-1.16.1-r1"]
    );
}

#[test]
fn preserved_rebuild_error_warns_lazily_only_when_set_queried() {
    let err_msg = "cannot read /var/lib/portage/preserved_libs_registry: Permission denied \
                   (run as root or join the 'portage' group to query @preserved-rebuild)";
    let mut eco = EcoBuilder::new();
    eco.repo("app-misc/hello-1.0");
    eco.world(&["app-misc/hello"]);
    eco.config.sets.preserved_rebuild_error = Some(err_msg.into());
    eco.config
        .sets
        .custom
        .insert("maint".into(), vec!["@preserved-rebuild".into()]);
    let data = eco.build();

    // Resolving `@world` does NOT query `@preserved-rebuild` -> zero warnings!
    let world_plan = Engine::resolve_loaded(&data, &req(&["@world"]));
    assert_eq!(world_plan.status, ResolveStatus::Resolved);
    assert!(
        world_plan.warnings.is_empty(),
        "unexpected warnings on @world: {:?}",
        world_plan.warnings
    );

    // Explicitly querying `@preserved-rebuild` emits the lazy warning.
    let pres_plan = Engine::resolve_loaded(&data, &req(&["@preserved-rebuild"]));
    assert_eq!(pres_plan.status, ResolveStatus::Resolved);
    assert!(pres_plan.actions.is_empty());
    assert_eq!(pres_plan.warnings, [err_msg]);

    // Indirect expansion via custom set + duplicate target still warns once.
    let indirect_plan = Engine::resolve_loaded(&data, &req(&["@maint", "@preserved-rebuild"]));
    assert_eq!(indirect_plan.status, ResolveStatus::Resolved);
    assert_eq!(indirect_plan.warnings, [err_msg]);

    // When `preserved-rebuild` is listed in `world_sets`, `@world` and `@selected`
    // both expand it and surface the lazy warning.
    let mut eco_ws = EcoBuilder::new();
    eco_ws.repo("app-misc/hello-1.0");
    eco_ws.world(&["app-misc/hello"]);
    eco_ws
        .config
        .sets
        .world_sets
        .push("preserved-rebuild".into());
    eco_ws.config.sets.preserved_rebuild_error = Some(err_msg.into());
    let ws_data = eco_ws.build();

    let ws_world = Engine::resolve_loaded(&ws_data, &req(&["@world"]));
    assert_eq!(ws_world.status, ResolveStatus::Resolved);
    assert_eq!(ws_world.warnings, [err_msg]);

    let ws_selected = Engine::resolve_loaded(&ws_data, &req(&["@selected"]));
    assert_eq!(ws_selected.status, ResolveStatus::Resolved);
    assert_eq!(ws_selected.warnings, [err_msg]);
}

#[test]
fn planned_action_populates_binhost_and_is_remote_binpkg_provenance() {
    let mut eco = EcoBuilder::new();
    eco.config
        .binrepos
        .push(mortis_store::config::BinrepoConfig {
            name: "gentoobinhost".into(),
            sync_uri: "https://binhost.example/amd64".into(),
            location: None,
            priority: 10,
            verify_signature: None,
            frozen: false,
            ..Default::default()
        });
    eco.vdb("app-misc/blocked-1.0");
    eco.repo("app-misc/src-only-1.0");
    eco.binpkg("app-misc/local-bin-1.0", 1);
    eco.binpkg("app-misc/remote-bin-1.0", 2).remote(
        "gentoobinhost",
        "https://binhost.example/amd64",
        None,
    );
    eco.repo("app-misc/blocker-owner-1.0")
        .rdepend("!app-misc/blocked");

    let mut r = req(&[
        "app-misc/src-only",
        "app-misc/local-bin",
        "app-misc/remote-bin",
        "app-misc/blocker-owner",
    ]);
    r.binpkg.usepkg = true;
    r.binpkg.getbinpkg = true;

    let plan = Engine::resolve_loaded(&eco.build(), &r);
    assert!(plan.is_resolved(), "{:?}", plan.conflict);

    let act = |cpv: &str| plan.actions.iter().find(|a| a.cpv == cpv).unwrap();

    let remote = act("app-misc/remote-bin-1.0");
    assert_eq!(remote.kind, ActionKind::Binpkg);
    assert_eq!(remote.binhost.as_deref(), Some("gentoobinhost"));
    assert!(remote.is_remote_binpkg);

    let local = act("app-misc/local-bin-1.0");
    assert_eq!(local.kind, ActionKind::Binpkg);
    assert_eq!(local.binhost, None);
    assert!(!local.is_remote_binpkg);

    let src = act("app-misc/src-only-1.0");
    assert_eq!(src.kind, ActionKind::Ebuild);
    assert_eq!(src.binhost, None);
    assert!(!src.is_remote_binpkg);

    let uninst = act("app-misc/blocked-1.0");
    assert_eq!(uninst.kind, ActionKind::Uninstall);
    assert_eq!(uninst.binhost, None);
    assert!(!uninst.is_remote_binpkg);
}

#[test]
fn bare_slot_repo_targets_canonicalization_ambiguity_and_fuzzy_hints() {
    let mut eco = EcoBuilder::new();
    eco.add_repo_cfg("locez", PathBuf::from("/nonexistent/repo/locez"), 50);
    eco.repo("dev-lang/python-3.12.7").slot("3.12");
    eco.repo("dev-lang/python-3.13.2")
        .slot("3.13")
        .repo_name("gentoo");
    eco.repo("app-portage/mortis-bin-0.2.0").repo_name("locez");
    eco.repo("sys-apps/ripgrep-14.1.1")
        .description("Fast line-oriented regex search tool");
    eco.vdb("app-misc/foo-1.0")
        .slot("1")
        .description("Installed foo CLI");
    eco.repo("app-misc/foo-1.0")
        .slot("1")
        .description("Installed foo CLI");
    eco.repo("dev-libs/foo-2.0")
        .slot("2")
        .description("Shared foo library");
    let data = eco.build();

    // Bare `pkg:slot`, `pkg::repo`, `pkg:slot::repo` resolve directly.
    let plan = Engine::resolve_loaded(
        &data,
        &req(&["python:3.13", "mortis-bin::locez", "python:3.13::gentoo"]),
    );
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    let cpvs: Vec<&str> = plan.actions.iter().map(|a| a.cpv.as_str()).collect();
    assert!(cpvs.contains(&"dev-lang/python-3.13.2"), "{cpvs:?}");
    assert!(cpvs.contains(&"app-portage/mortis-bin-0.2.0"), "{cpvs:?}");
    assert!(!cpvs.contains(&"dev-lang/python-3.12.7"), "{cpvs:?}");

    // `canonicalize_target` resolves bare targets while keeping `@set` unchanged.
    assert_eq!(canonicalize_target(&data, "@world").unwrap(), "@world");
    assert_eq!(
        canonicalize_target(&data, "python:3.13").unwrap(),
        "dev-lang/python:3.13"
    );
    assert_eq!(
        canonicalize_target(&data, "mortis-bin::locez").unwrap(),
        "app-portage/mortis-bin::locez"
    );
    assert_eq!(
        canonicalize_target(&data, "foo:2").unwrap(),
        "dev-libs/foo:2"
    );

    // Ambiguous bare target shows `[installed]` + 1-line `DESCRIPTION` and never repeats `summary`.
    let amb = Engine::resolve_loaded(&data, &req(&["foo"]));
    assert_eq!(amb.status, ResolveStatus::Unsat);
    let c_amb = amb.conflict.unwrap();
    assert_eq!(c_amb.reason, ConflictReason::Missing);
    assert_ne!(c_amb.summary, c_amb.explanation);
    assert!(
        c_amb
            .explanation
            .contains("app-misc/foo [installed] - Installed foo CLI"),
        "{}",
        c_amb.explanation
    );
    assert!(
        c_amb
            .explanation
            .contains("dev-libs/foo - Shared foo library"),
        "{}",
        c_amb.explanation
    );

    // Missing bare target: fuzzy suggestion + non-duplicated summary/explanation.
    let miss_bare = Engine::resolve_loaded(&data, &req(&["ripgrp"]));
    let c_bare = miss_bare.conflict.unwrap();
    assert_eq!(c_bare.reason, ConflictReason::Missing);
    assert!(c_bare.explanation.is_empty(), "got: {}", c_bare.explanation);
    assert!(
        c_bare
            .hints
            .iter()
            .any(|h| h.contains("did you mean: sys-apps/ripgrep?")),
        "{:?}",
        c_bare.hints
    );

    // Missing qualified target (package typo & wrong category): fuzzy suggestion in conflict hints.
    for query in ["sys-apps/ripgrp", "app-misc/ripgrep"] {
        let miss_q = Engine::resolve_loaded(&data, &req(&[query]));
        let c_q = miss_q.conflict.unwrap();
        assert_eq!(c_q.reason, ConflictReason::Missing);
        assert!(
            c_q.hints
                .iter()
                .any(|h| h.contains("did you mean: sys-apps/ripgrep?")),
            "query={query} hints={:?}",
            c_q.hints
        );
    }

    // Unknown `@set` suggests `@world`, no double-printed explanation.
    let bad_set = Engine::resolve_loaded(&data, &req(&["@wrld"]));
    let c_set = bad_set.conflict.unwrap();
    assert!(c_set.explanation.is_empty());
    assert!(
        c_set
            .hints
            .iter()
            .any(|h| h.contains("did you mean: @world?")),
        "{:?}",
        c_set.hints
    );

    // Versioned atom missing `=` operator gets an actionable hint, and `build_manifest_loaded`
    // surfaces conflict hints without duplicating summary.
    let bad_ver = Engine::resolve_loaded(&data, &req(&["sys-apps/ripgrep-14.1.1"]));
    let c_ver = bad_ver.conflict.unwrap();
    assert!(c_ver.explanation.is_empty());
    assert!(
        c_ver
            .hints
            .iter()
            .any(|h| h.contains("=sys-apps/ripgrep-14.1.1")),
        "{:?}",
        c_ver.hints
    );
    let manifest_err = Engine::build_manifest_loaded(&data, &req(&["ripgrp"]))
        .unwrap_err()
        .to_string();
    assert!(
        manifest_err.contains("did you mean: sys-apps/ripgrep?"),
        "{manifest_err}"
    );
}

#[test]
fn unsat_conflicts_emit_host_arch_config_fixes_humanized_tree_and_no_dup_summary() {
    // 1. Multi-arch ~keyword on amd64 host filters to ONLY ~amd64 (never ~arm64/~ppc64),
    //    and prefers highest ~amd64 release over 9999 live ebuild.
    let mut eco = EcoBuilder::new();
    eco.repo("app-i18n/librime-1.18.0")
        .keywords("~amd64 ~arm64 ~ppc64");
    eco.repo("app-i18n/librime-9999").keywords("");
    let c_kw = Engine::resolve_loaded(&eco.build(), &req(&["app-i18n/librime"]))
        .conflict
        .unwrap();
    assert_eq!(c_kw.reason, ConflictReason::Keyword);
    assert_ne!(c_kw.summary, c_kw.explanation);
    assert_ne!(
        c_kw.explanation.lines().next().map(str::trim),
        Some(c_kw.summary.as_str())
    );
    assert!(
        !c_kw.explanation.contains("~arm64") && !c_kw.explanation.contains("~ppc64"),
        "foreign arches leaked into explanation: {}",
        c_kw.explanation
    );
    assert_eq!(
        c_kw.config_fixes,
        vec![ConfigFixHint {
            file: "/etc/portage/package.accept_keywords/zz-mortis".into(),
            line: "=app-i18n/librime-1.18.0 ~amd64".into(),
            note: Some("accept ~amd64 keyword".into()),
        }]
    );
    assert!(
        c_kw.hints
            .iter()
            .any(|h| h.contains("=app-i18n/librime-1.18.0 ~amd64")),
        "{:?}",
        c_kw.hints
    );

    // 1b. Non-amd64 host ARCH (`arm64`) filters dynamically to `~arm64`.
    let mut eco_arm = EcoBuilder::new();
    eco_arm.config.vars.insert("ARCH".into(), "arm64".into());
    eco_arm
        .config
        .vars
        .insert("ACCEPT_KEYWORDS".into(), "arm64".into());
    eco_arm
        .repo("app-i18n/librime-1.18.0")
        .keywords("~amd64 ~arm64 ~ppc64");
    let c_arm = Engine::resolve_loaded(&eco_arm.build(), &req(&["app-i18n/librime"]))
        .conflict
        .unwrap();
    assert_eq!(c_arm.reason, ConflictReason::Keyword);
    assert_eq!(
        c_arm.config_fixes[0].line,
        "=app-i18n/librime-1.18.0 ~arm64"
    );

    // 2. Live/unkeyworded ebuild emits `**`.
    let mut eco_live = EcoBuilder::new();
    eco_live.repo("app-misc/live-9999").keywords("");
    let c_live = Engine::resolve_loaded(&eco_live.build(), &req(&["app-misc/live"]))
        .conflict
        .unwrap();
    assert_eq!(c_live.reason, ConflictReason::Keyword);
    assert_eq!(c_live.config_fixes[0].line, "=app-misc/live-9999 **");
    assert_eq!(
        c_live.config_fixes[0].file,
        "/etc/portage/package.accept_keywords/zz-mortis"
    );

    // 3. Masked by package.mask -> package.unmask/zz-mortis + `=<cpv>`.
    let mut eco_mask = EcoBuilder::new();
    eco_mask
        .config
        .user_package_mask
        .push(">=app-misc/masked-1.0".into());
    eco_mask.repo("app-misc/masked-1.0");
    let c_mask = Engine::resolve_loaded(&eco_mask.build(), &req(&["app-misc/masked"]))
        .conflict
        .unwrap();
    assert_eq!(c_mask.reason, ConflictReason::Masked);
    assert_eq!(
        c_mask.config_fixes[0].file,
        "/etc/portage/package.unmask/zz-mortis"
    );
    assert_eq!(c_mask.config_fixes[0].line, "=app-misc/masked-1.0");

    // 4. Unaccepted license -> package.license/zz-mortis + `=<cpv> <license>`.
    let mut eco_lic = EcoBuilder::new();
    eco_lic
        .repo("app-misc/eula-1.0")
        .license("Proprietary-EULA");
    let c_lic = Engine::resolve_loaded(&eco_lic.build(), &req(&["app-misc/eula"]))
        .conflict
        .unwrap();
    assert_eq!(c_lic.reason, ConflictReason::License);
    assert_eq!(
        c_lic.config_fixes[0].file,
        "/etc/portage/package.license/zz-mortis"
    );
    assert_eq!(
        c_lic.config_fixes[0].line,
        "=app-misc/eula-1.0 Proprietary-EULA"
    );

    // 5. REQUIRED_USE (`^^ ( foo bar )`) -> concrete package.use/zz-mortis fix.
    let mut eco_ru = EcoBuilder::new();
    eco_ru.make_use("foo bar");
    eco_ru
        .repo("app-misc/xor-1.0")
        .iuse("foo bar")
        .required_use("^^ ( foo bar )");
    let c_ru = Engine::resolve_loaded(&eco_ru.build(), &req(&["app-misc/xor"]))
        .conflict
        .unwrap();
    assert_eq!(c_ru.reason, ConflictReason::UseConflict);
    assert_eq!(c_ru.config_fixes.len(), 1);
    assert_eq!(
        c_ru.config_fixes[0].file,
        "/etc/portage/package.use/zz-mortis"
    );
    assert_eq!(c_ru.config_fixes[0].line, "=app-misc/xor-1.0 -bar");

    // 6. Unsatisfied USE dependency -> concrete package.use/zz-mortis fix.
    let mut eco_ud = EcoBuilder::new();
    eco_ud.make_use("ssl");
    eco_ud.repo("dev-libs/lib-1.0").iuse("ssl");
    eco_ud
        .config
        .user_package_use
        .push(("dev-libs/lib".into(), vec!["-ssl".into()]));
    eco_ud
        .repo("app-misc/needs-ssl-1.0")
        .iuse("+ssl")
        .rdepend("dev-libs/lib[ssl=]");
    let c_ud = Engine::resolve_loaded(&eco_ud.build(), &req(&["app-misc/needs-ssl"]))
        .conflict
        .unwrap();
    assert_eq!(c_ud.reason, ConflictReason::UseConflict);
    assert_eq!(c_ud.config_fixes.len(), 1);
    assert_eq!(
        c_ud.config_fixes[0].file,
        "/etc/portage/package.use/zz-mortis"
    );
    assert_eq!(c_ud.config_fixes[0].line, "dev-libs/lib ssl");

    // 7. Humanized `|| ( ... )` and `subslot != ...` syntax (never leaked raw).
    let mut eco_any = EcoBuilder::new();
    eco_any.repo("dev-libs/a-1.0").keywords("~amd64");
    eco_any.repo("dev-libs/b-1.0").keywords("~amd64");
    eco_any
        .repo("app-misc/any-fail-1.0")
        .rdepend("|| ( dev-libs/a dev-libs/b )");
    let c_any = Engine::resolve_loaded(&eco_any.build(), &req(&["app-misc/any-fail"]))
        .conflict
        .unwrap();
    assert!(!c_any.explanation.contains("|| ("), "{}", c_any.explanation);
    assert!(
        !c_any.explanation.contains("(preferred branch)"),
        "{}",
        c_any.explanation
    );
    assert!(
        c_any.explanation.contains("one of ("),
        "{}",
        c_any.explanation
    );

    let mut eco_ss = EcoBuilder::new();
    eco_ss.vdb("dev-libs/icu-75.1").slot("0/75");
    eco_ss.repo("dev-libs/icu-75.1").slot("0/75");
    eco_ss.repo("dev-libs/icu-76.1").slot("0/76");
    eco_ss
        .vdb("app-misc/orphan-1.0")
        .rdepend("dev-libs/icu:0/75=");
    let c_ss = Engine::resolve_loaded(&eco_ss.build(), &req(&["=dev-libs/icu-76.1"]))
        .conflict
        .unwrap();
    assert!(
        !c_ss.explanation.contains("subslot !="),
        "raw subslot != leaked: {}",
        c_ss.explanation
    );
    assert_ne!(
        c_ss.explanation.lines().next().map(str::trim),
        Some(c_ss.summary.as_str())
    );
}

#[test]
fn verbose_conflicts_expands_skipped_updates_unsat_candidates_and_cycles() {
    // 1. Skipped updates: >5 rejected candidates AND multiple installed holdbacks.
    let mut eco = EcoBuilder::new();
    eco.vdb("app-misc/app-1.0").rdepend("dev-libs/dep");
    eco.repo("app-misc/app-1.0").rdepend("dev-libs/dep");
    eco.repo("app-misc/app-2.0").rdepend(">=dev-libs/dep-2.0");
    eco.vdb("dev-libs/dep-1.0");
    eco.repo("dev-libs/dep-1.0");
    for minor in 0..7 {
        eco.repo(&format!("dev-libs/dep-2.{minor}"))
            .keywords("~amd64");
    }

    // Multiple installed VDB orphans holding back a sub-slot upgrade.
    eco.vdb("dev-libs/icu-75.1").slot("0/75");
    eco.repo("dev-libs/icu-75.1").slot("0/75");
    eco.repo("dev-libs/icu-76.1").slot("0/76");
    for tag in ['a', 'b', 'c'] {
        eco.vdb(&format!("app-misc/orphan-{tag}-1.0"))
            .rdepend("dev-libs/icu:0/75=");
    }
    eco.world(&[
        "app-misc/app",
        "dev-libs/icu",
        "app-misc/orphan-a",
        "app-misc/orphan-b",
        "app-misc/orphan-c",
    ]);
    let data = eco.build();

    let mut r_compact = req(&["@world"]);
    r_compact.upgrade.update = true;
    r_compact.upgrade.deep = true;
    let p_compact = Engine::resolve_loaded(&data, &r_compact);
    assert_eq!(p_compact.status, ResolveStatus::Resolved);

    let app_compact = p_compact
        .skipped_updates
        .iter()
        .find(|s| s.cp_slot == "app-misc/app:0")
        .unwrap();
    assert_eq!(
        app_compact.candidates.len(),
        6,
        "{:?}",
        app_compact.candidates
    );
    assert!(
        app_compact.candidates[5].contains("... and 2 more (use --verbose-conflicts"),
        "{:?}",
        app_compact.candidates
    );
    let icu_compact = p_compact
        .skipped_updates
        .iter()
        .find(|s| s.cp_slot == "dev-libs/icu:0")
        .unwrap();
    assert_eq!(
        icu_compact.candidates.len(),
        2,
        "{:?}",
        icu_compact.candidates
    );
    assert!(
        icu_compact.candidates[1].contains("... and 2 more (use --verbose-conflicts"),
        "{:?}",
        icu_compact.candidates
    );

    let mut r_verbose = r_compact;
    r_verbose.graph.verbose_conflicts = true;
    let p_verbose = Engine::resolve_loaded(&data, &r_verbose);
    assert_eq!(p_verbose.status, ResolveStatus::Resolved);

    let app_verbose = p_verbose
        .skipped_updates
        .iter()
        .find(|s| s.cp_slot == "app-misc/app:0")
        .unwrap();
    assert_eq!(
        app_verbose.candidates.len(),
        7,
        "{:?}",
        app_verbose.candidates
    );
    assert!(
        app_verbose
            .candidates
            .iter()
            .all(|c| !c.contains("... and")),
        "{:?}",
        app_verbose.candidates
    );
    assert!(
        app_verbose
            .candidates
            .iter()
            .any(|c| c.contains("dev-libs/dep-2.0::gentoo")),
        "{:?}",
        app_verbose.candidates
    );
    let icu_verbose = p_verbose
        .skipped_updates
        .iter()
        .find(|s| s.cp_slot == "dev-libs/icu:0")
        .unwrap();
    assert_eq!(
        icu_verbose.candidates.len(),
        3,
        "{:?}",
        icu_verbose.candidates
    );
    for tag in ['a', 'b', 'c'] {
        assert!(
            icu_verbose
                .candidates
                .iter()
                .any(|c| c.contains(&format!("app-misc/orphan-{tag}-1.0"))),
            "missing orphan-{tag}: {:?}",
            icu_verbose.candidates
        );
    }

    // 3. UNSAT conflict: `--verbose-conflicts` appends full candidate breakdown (all keywords, USE, parents).
    let mut eco_unsat = EcoBuilder::new();
    eco_unsat.make_use("ssl");
    eco_unsat
        .repo("dev-libs/foo-2.0")
        .keywords("~amd64 ~arm64 ~ppc64")
        .iuse("ssl debug");
    eco_unsat.repo("dev-libs/foo-1.0").iuse("ssl debug");
    eco_unsat
        .config
        .user_package_mask
        .push("=dev-libs/foo-1.0".into());
    eco_unsat
        .repo("app-misc/bar-1.0")
        .rdepend("dev-libs/foo[ssl]");
    let unsat_data = eco_unsat.build();

    let c_norm = Engine::resolve_loaded(&unsat_data, &req(&["app-misc/bar"]))
        .conflict
        .unwrap();
    assert!(
        !c_norm.explanation.contains("Detailed conflict candidates:"),
        "{}",
        c_norm.explanation
    );
    assert!(
        !c_norm.explanation.contains("~arm64"),
        "{}",
        c_norm.explanation
    );

    let mut req_vc = req(&["app-misc/bar"]);
    req_vc.graph.verbose_conflicts = true;
    let c_vc = Engine::resolve_loaded(&unsat_data, &req_vc)
        .conflict
        .unwrap();
    assert!(
        c_vc.explanation.contains("Detailed conflict candidates:"),
        "{}",
        c_vc.explanation
    );
    assert!(
        c_vc.explanation.contains("required by:") && c_vc.explanation.contains("dev-libs/foo[ssl]"),
        "{}",
        c_vc.explanation
    );
    assert!(
        c_vc.explanation.contains("dev-libs/foo-2.0:0::gentoo")
            && c_vc.explanation.contains("~arm64")
            && c_vc.explanation.contains("USE=\"ssl -debug\""),
        "{}",
        c_vc.explanation
    );
    assert!(
        c_vc.explanation.contains("dev-libs/foo-1.0:0::gentoo")
            && c_vc.explanation.contains("package.mask"),
        "{}",
        c_vc.explanation
    );

    // 4. Build-time cycle with 4 single-flag USE breakers: default caps at 3, verbose shows all 4.
    let mut eco_cyc = EcoBuilder::new();
    eco_cyc.make_use("f1 f2 f3 f4");
    eco_cyc.repo("cat/a-1.0").iuse("f1").depend("f1? ( cat/b )");
    eco_cyc.repo("cat/b-1.0").iuse("f2").depend("f2? ( cat/c )");
    eco_cyc.repo("cat/c-1.0").iuse("f3").depend("f3? ( cat/d )");
    eco_cyc.repo("cat/d-1.0").iuse("f4").depend("f4? ( cat/a )");
    let cyc_data = eco_cyc.build();

    let cyc_norm = Engine::resolve_loaded(&cyc_data, &req(&["cat/a"]))
        .conflict
        .unwrap();
    assert_eq!(cyc_norm.reason, ConflictReason::Cycle);
    let cyc_norm_hints = cyc_norm.hints.join("\n");
    assert!(
        cyc_norm_hints.contains("... and 1 more (use --verbose-conflicts"),
        "{cyc_norm_hints}"
    );
    assert_eq!(cyc_norm_hints.matches("mortis weave -1").count(), 3);

    let mut req_cyc_vc = req(&["cat/a"]);
    req_cyc_vc.graph.verbose_conflicts = true;
    let cyc_vc = Engine::resolve_loaded(&cyc_data, &req_cyc_vc)
        .conflict
        .unwrap();
    let cyc_vc_hints = cyc_vc.hints.join("\n");
    assert!(!cyc_vc_hints.contains("... and"), "{cyc_vc_hints}");
    assert_eq!(cyc_vc_hints.matches("mortis weave -1").count(), 4);
}

#[test]
fn skipped_updates_respect_cross_root_broot_and_include_idepend_in_single_root() {
    // (1) Single-root 1-hop deeper skipped-update inspection includes `IDEPEND`.
    let mut eco_single = EcoBuilder::new();
    eco_single.vdb("app-misc/app-1.0");
    eco_single.repo("app-misc/app-1.0");
    eco_single.repo("app-misc/app-2.0").rdepend("dev-libs/mid");
    eco_single
        .repo("dev-libs/mid-1.0")
        .idepend("dev-build/masked-itool");
    eco_single
        .repo("dev-build/masked-itool-1.0")
        .keywords("~amd64");
    eco_single.world(&["app-misc/app"]);
    let mut r_single = req(&["@world"]);
    r_single.upgrade.update = true;
    r_single.upgrade.deep = true;
    let p_single = Engine::resolve_loaded(&eco_single.build(), &r_single);
    assert_eq!(p_single.status, ResolveStatus::Resolved);
    let sk_single = p_single
        .skipped_updates
        .iter()
        .find(|s| s.cp_slot == "app-misc/app:0")
        .expect("expected skipped update for app-misc/app");
    assert_eq!(sk_single.required_atom.as_deref(), Some("dev-libs/mid"));
    assert!(
        sk_single
            .candidates
            .iter()
            .any(|c| c.contains("dev-build/masked-itool")),
        "expected 1-hop IDEPEND root cause, got: {sk_single:?}"
    );

    // (2) Cross-root: satisfied host BROOT BDEPEND/IDEPEND and kept target VDB IDEPEND
    //     must NOT misattribute skipped updates; missing BROOT BDEPEND IS diagnosed cleanly.
    let tmp = common::TempFsRoot::new("s07-skipped");
    let target_root = tmp.path().join("target_root");
    let broot = tmp.path().join("broot");
    common::write_vdb_pkg(&broot, "dev-build", "host-tool-1.0", "0", "");

    let mut eco_cr = EcoBuilder::new();
    eco_cr.config.root = target_root;
    eco_cr.config.broot = Some(broot);
    eco_cr.vdb("app-misc/kept-1.0").idepend("<app-misc/app-2.0");
    eco_cr.vdb("app-misc/app-1.0");
    eco_cr.repo("app-misc/app-1.0");
    eco_cr
        .repo("app-misc/app-2.0")
        .bdepend("dev-build/host-tool")
        .rdepend("dev-libs/missing-target");
    // Masked in target repo so a naive target-ROOT BDEPEND check would falsely blame it.
    eco_cr.repo("dev-build/host-tool-1.0").keywords("~amd64");
    eco_cr.vdb("app-misc/broot-held-1.0");
    eco_cr.repo("app-misc/broot-held-1.0");
    eco_cr
        .repo("app-misc/broot-held-2.0")
        .bdepend("dev-build/not-on-broot");
    eco_cr.world(&["app-misc/kept", "app-misc/app", "app-misc/broot-held"]);

    let p_cr = Engine::resolve_loaded(&eco_cr.build(), &r_single);
    assert_eq!(p_cr.status, ResolveStatus::Resolved, "{:?}", p_cr.conflict);
    let sk_app = p_cr
        .skipped_updates
        .iter()
        .find(|s| s.cp_slot == "app-misc/app:0")
        .expect("expected skipped update for app-misc/app");
    assert_eq!(
        sk_app.required_atom.as_deref(),
        Some("dev-libs/missing-target"),
        "must blame target RDEPEND rather than satisfied BROOT BDEPEND or kept IDEPEND: {sk_app:?}"
    );
    let sk_bh = p_cr
        .skipped_updates
        .iter()
        .find(|s| s.cp_slot == "app-misc/broot-held:0")
        .expect("expected skipped update for app-misc/broot-held");
    assert!(
        sk_bh.reason.contains("BROOT BDEPEND")
            && sk_bh.required_atom.as_deref() == Some("dev-build/not-on-broot"),
        "expected BROOT BDEPEND diagnosis, got: {sk_bh:?}"
    );
}
