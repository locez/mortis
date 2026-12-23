//! Pure-Rust integration tests for Phase 2.1 UX metadata (`keyword_tag`,
//! `old_repo`, enabled-first USE sorting, `use_expand`, `in_world`/`in_system`,
//! `skipped_updates`, `rebuild_causes`) and Phase 3A DAG export
//! (`defined_phases`, `ebuild_path`, `PlannedAction.deps`).

mod common;

use std::path::PathBuf;

use common::{EcoBuilder, req};
use mortis_plan::{ActionKind, ChangeKind, DepEdgeKind, KeywordTag, ResolveStatus};
use mortis_solver::Engine;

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
    r.update = true;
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
    r1.oneshot = true;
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
    r.update = true;
    r.usepkg = true;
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
    r.update = true;
    r.deep = true;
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
    r.update = true;
    r.deep = true;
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
