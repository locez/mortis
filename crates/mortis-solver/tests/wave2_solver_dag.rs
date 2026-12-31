//! Wave 2 solver & DAG hardening regression tests covering D-01, D-02, D-03,
//! D-04, D-05, D-06, D-07, D-08, D-13, D-14, D-15, and D-17.

mod common;

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use common::{
    EcoBuilder, TempFsRoot, configured_set, cpvs, req, setup_minimal_portage_root, write_file,
    write_vdb_pkg,
};
use mortis_plan::{
    ActionKind, BlockerKind, ConflictReason, DepEdgeKind, DepcleanRequest, ResolveStatus,
};
use mortis_solver::{Engine, SolverConfig};
use mortis_store::config::{BinrepoConfig, SetPluginExpander};

#[derive(Debug)]
struct CountingPluginExpander {
    calls: Arc<AtomicUsize>,
    result: Result<Vec<String>, String>,
}

impl SetPluginExpander for CountingPluginExpander {
    fn expand_set(
        &self,
        _config_root: &Path,
        _root: &Path,
        _set_name: &str,
    ) -> Result<Vec<String>, String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.result.clone()
    }
}

fn write_md5_cache_pkg(repo_dir: &Path, cat: &str, pf: &str, extra_kv: &str) {
    let path = repo_dir.join("metadata/md5-cache").join(cat).join(pf);
    let body = format!("EAPI=8\nSLOT=0\nKEYWORDS=amd64\nLICENSE=MIT\n{extra_kv}");
    write_file(&path, &body);
}

#[test]
fn d02_world_matcher_uses_active_plugin_cache_and_fails_closed_on_plugin_error() {
    // Part A: Plugin @world_sets protects installed package against soft blocker
    // AND shares the active SetExpansionCache with build_root_requirements (<= 1 call).
    let mut eco = EcoBuilder::new();
    eco.vdb("app-misc/plugin-prot-1.0");
    eco.repo("app-misc/plugin-prot-1.0");
    eco.repo("app-misc/blocker-1.0")
        .rdepend("!app-misc/plugin-prot");
    eco.config.sets.world_sets.push("myplugin".into());
    eco.config.sets.configured_sets.insert(
        "myplugin".into(),
        configured_set("portage.sets.files.CustomPluginSet", &[]),
    );
    let mut data = eco.build();

    let calls = Arc::new(AtomicUsize::new(0));
    let expander = Arc::new(CountingPluginExpander {
        calls: Arc::clone(&calls),
        result: Ok(vec!["app-misc/plugin-prot".into()]),
    });
    let engine = Engine::new(SolverConfig::default()).with_set_expander(expander);
    let plan = engine.resolve_with_hydration(&mut data, &req(&["@world", "app-misc/blocker"]), 0);
    assert_eq!(plan.status, ResolveStatus::Unsat);
    let c = plan.conflict.as_ref().expect("expected blocker conflict");
    assert_eq!(c.reason, ConflictReason::Blocker);
    assert!(
        c.summary.contains("myplugin") || c.explanation.contains("myplugin"),
        "expected @myplugin protection in conflict: {c:?}"
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "WorldMatcher and build_root_requirements must share SetExpansionCache"
    );

    // Part B: Failing plugin in @world_sets must fail closed on soft blocker
    // against any installed package rather than silently uninstalling it.
    let mut eco_err = EcoBuilder::new();
    eco_err.vdb("app-misc/victim-1.0");
    eco_err
        .repo("app-misc/blocker-1.0")
        .rdepend("!app-misc/victim");
    eco_err.config.sets.world_sets.push("broken".into());
    eco_err.config.sets.configured_sets.insert(
        "broken".into(),
        configured_set("portage.sets.files.CustomPluginSet", &[]),
    );
    let err_expander = Arc::new(CountingPluginExpander {
        calls: Arc::new(AtomicUsize::new(0)),
        result: Err("plugin process crashed".into()),
    });
    let mut data_err = eco_err.build();
    let engine_err = Engine::new(SolverConfig::default()).with_set_expander(err_expander);
    let plan_err = engine_err.resolve_with_hydration(&mut data_err, &req(&["app-misc/blocker"]), 0);
    assert_eq!(plan_err.status, ResolveStatus::Unsat);
    let ce = plan_err
        .conflict
        .as_ref()
        .expect("expected fail-closed blocker conflict");
    assert_eq!(ce.reason, ConflictReason::Blocker);
    assert!(
        ce.explanation.contains("broken") || ce.explanation.contains("plugin"),
        "expected plugin failure context: {ce:?}"
    );
}

#[test]
fn d01_depclean_fails_closed_on_unparseable_or_wildcard_root_atoms() {
    let base_eco = || {
        let mut eco = EcoBuilder::new();
        eco.vdb("sys-apps/keep-1.0");
        eco.vdb("app-misc/orphan-1.0");
        eco.world(&["sys-apps/keep"]);
        eco
    };

    // 1. Unparseable @system entry
    let mut eco_sys = base_eco();
    eco_sys.config.sets.system.push("not-a-valid-atom".into());
    let d_sys = eco_sys.build();
    let err = Engine::depclean_loaded(&d_sys.config, &d_sys.vdb, &DepcleanRequest::default())
        .unwrap_err();
    assert!(err.to_string().contains("@system"), "got: {err}");

    // 2. Unparseable @profile entry
    let mut eco_prof = base_eco();
    eco_prof.config.sets.profile.push("broken//profile".into());
    let d_prof = eco_prof.build();
    let err = Engine::depclean_loaded(&d_prof.config, &d_prof.vdb, &DepcleanRequest::default())
        .unwrap_err();
    assert!(err.to_string().contains("@profile"), "got: {err}");

    // 3. Unparseable @selected entry
    let mut eco_sel = base_eco();
    eco_sel.config.sets.selected.push("bad-world-entry".into());
    let d_sel = eco_sel.build();
    let err = Engine::depclean_loaded(&d_sel.config, &d_sel.vdb, &DepcleanRequest::default())
        .unwrap_err();
    assert!(err.to_string().contains("@selected"), "got: {err}");

    // 4. Unparseable @world_sets static file entry
    let tmp = TempFsRoot::new("d01");
    let set_file = tmp.path().join("custom.set");
    write_file(&set_file, "sys-apps/keep\ninvalid//entry\n");
    let mut eco_ws = base_eco();
    eco_ws.config.sets.world_sets.push("myset".into());
    eco_ws.config.sets.configured_sets.insert(
        "myset".into(),
        configured_set(
            "portage.sets.files.StaticFileSet",
            &[("filename", &set_file.to_string_lossy())],
        ),
    );
    let d_ws = eco_ws.build();
    let err =
        Engine::depclean_loaded(&d_ws.config, &d_ws.vdb, &DepcleanRequest::default()).unwrap_err();
    assert!(err.to_string().contains("invalid//entry"), "got: {err}");

    // 5. Wildcard / invalid atom returned by plugin @world_sets via Engine::depclean
    let plug_root = tmp.path().join("plug_root");
    let repo_dir = tmp.path().join("plug_repo");
    setup_minimal_portage_root(&plug_root, &repo_dir);
    write_file(
        &plug_root.join("etc/portage/sets.conf"),
        "[plugwild]\nclass = portage.sets.files.CustomPluginSet\n",
    );
    write_file(&plug_root.join("var/lib/portage/world"), "sys-apps/keep\n");
    write_file(&plug_root.join("var/lib/portage/world_sets"), "@plugwild\n");
    write_vdb_pkg(&plug_root, "sys-apps", "keep-1.0", "0", "");
    write_vdb_pkg(&plug_root, "app-misc", "orphan-1.0", "0", "");

    let wild_expander = Arc::new(CountingPluginExpander {
        calls: Arc::new(AtomicUsize::new(0)),
        result: Ok(vec!["dev-libs/*".into()]),
    });
    let plug_engine = Engine::new(SolverConfig {
        config_root: plug_root.clone(),
        root: plug_root,
        ..Default::default()
    })
    .with_host_env(false)
    .with_set_expander(wild_expander);
    let err = plug_engine
        .depclean(&DepcleanRequest::default())
        .unwrap_err();
    assert!(err.to_string().contains("dev-libs/*"), "got: {err}");
}

#[test]
fn d03_cross_root_broot_separation_and_depclean_excludes_bdepend() {
    let tmp = TempFsRoot::new("d03");
    let cfg_root = tmp.path().join("cfgroot");
    let target_root = tmp.path().join("target_root");
    let broot = tmp.path().join("broot");
    let repo_dir = tmp.path().join("gentoo");

    setup_minimal_portage_root(&cfg_root, &repo_dir);
    write_file(
        &cfg_root.join("etc/portage/make.conf"),
        &format!("BROOT=\"{}\"\n", broot.display()),
    );

    // Host BROOT VDB has build tools installed; target ROOT VDB does NOT.
    write_vdb_pkg(&broot, "dev-build", "host-tool-1.0", "0", "");
    write_vdb_pkg(&broot, "dev-build", "host-itool-1.0", "0", "");
    write_vdb_pkg(&target_root, "sys-apps", "existing-1.0", "0", "");

    write_md5_cache_pkg(&repo_dir, "dev-build", "host-tool-1.0", "");
    write_md5_cache_pkg(&repo_dir, "dev-build", "host-itool-1.0", "");
    write_md5_cache_pkg(&repo_dir, "dev-build", "missing-host-tool-1.0", "");
    write_md5_cache_pkg(&repo_dir, "dev-libs", "target-lib-1.0", "");
    write_md5_cache_pkg(
        &repo_dir,
        "app-misc",
        "cross-app-1.0",
        "BDEPEND=dev-build/host-tool\nIDEPEND=dev-build/host-itool\nRDEPEND=dev-libs/target-lib\n",
    );
    write_md5_cache_pkg(
        &repo_dir,
        "app-misc",
        "needs-missing-1.0",
        "BDEPEND=dev-build/missing-host-tool\n",
    );

    let engine = Engine::new(SolverConfig {
        config_root: cfg_root,
        root: target_root.clone(),
        ..Default::default()
    })
    .with_host_env(false);
    let mut cfg = engine.load_config().unwrap();
    cfg.broot = Some(broot.clone());
    // S-08: Target `package.provided` must NEVER satisfy host `BROOT` checks!
    cfg.package_provided
        .push("dev-build/missing-host-tool-1.0".into());
    let (data, _) = Engine::load_data_with_config(cfg).unwrap();

    // Part A: Satisfied BDEPEND/IDEPEND in host BROOT are NOT merged into target ROOT.
    let plan = Engine::resolve_loaded(&data, &req(&["app-misc/cross-app"]));
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    assert_eq!(
        cpvs(&plan),
        ["dev-libs/target-lib-1.0", "app-misc/cross-app-1.0"],
        "host BROOT tools must not be scheduled into target ROOT"
    );

    // Part B: Missing BDEPEND in host BROOT fails cleanly (even when listed in target
    // `package.provided`) instead of merging into target ROOT.
    let unsat = Engine::resolve_loaded(&data, &req(&["app-misc/needs-missing"]));
    assert_eq!(unsat.status, ResolveStatus::Unsat);
    let c = unsat.conflict.as_ref().unwrap();
    let msg = format!("{}\n{}", c.summary, c.explanation);
    assert!(
        msg.contains("BROOT") && msg.contains("dev-build/missing-host-tool"),
        "expected BROOT unsatisfied diagnostic, got: {msg}"
    );

    // S-08: Fresh host BROOT VDB reload (no stale process-global BROOT_VDB_CACHE):
    // once `missing-host-tool-1.0` is installed into host BROOT on disk, re-solving
    // with the same `SolverData` succeeds immediately.
    write_vdb_pkg(&broot, "dev-build", "missing-host-tool-1.0", "0", "");
    let after_broot_install = Engine::resolve_loaded(&data, &req(&["app-misc/needs-missing"]));
    assert!(
        after_broot_install.is_resolved(),
        "expected fresh BROOT VDB load without stale cache: {:?}",
        after_broot_install.conflict
    );
    assert_eq!(cpvs(&after_broot_install), ["app-misc/needs-missing-1.0"]);

    // Part C (S-04): cross-root depclean excludes both BDEPEND and IDEPEND (does not fail
    // on missing host IDEPEND, prunes orphan target IDEPEND, and drops IDEPEND removal edge).
    let mut eco_dc = EcoBuilder::new();
    eco_dc.config.root = target_root.clone();
    eco_dc.config.broot = Some(broot.clone());
    eco_dc
        .vdb("app-misc/kept-1.0")
        .bdepend("dev-build/orphan-bdep")
        .idepend("dev-build/orphan-idep dev-build/host-only-missing-idep")
        .rdepend("dev-libs/kept-rdep");
    eco_dc.vdb("dev-build/orphan-bdep-1.0");
    eco_dc
        .vdb("dev-build/orphan-idep-1.0")
        .idepend("dev-build/orphan-bdep");
    eco_dc.vdb("dev-libs/kept-rdep-1.0");
    eco_dc.world(&["app-misc/kept"]);
    let d_dc = eco_dc.build();
    let dc_plan = Engine::depclean_loaded(
        &d_dc.config,
        &d_dc.vdb,
        &DepcleanRequest {
            with_bdeps: Some(true),
            ..Default::default()
        },
    )
    .unwrap();
    let mut removed: Vec<&str> = dc_plan.remove.iter().map(|e| e.cpv.as_str()).collect();
    removed.sort();
    assert_eq!(
        removed,
        ["dev-build/orphan-bdep-1.0", "dev-build/orphan-idep-1.0"],
        "cross-root depclean must prune orphan BDEPEND and IDEPEND and ignore missing host IDEPEND"
    );
    assert!(
        dc_plan
            .remove
            .iter()
            .all(|e| e.deps.as_deref().unwrap_or(&[]).is_empty()),
        "cross-root depclean_order must not add IDEPEND removal prerequisites: {:?}",
        dc_plan.remove
    );

    // Part D (S-05 + S-08):
    // (D1) Explicit single-root (`broot = Some(eroot)`) resolves BDEPEND/IDEPEND in-root.
    let same_root = tmp.path().join("same_root");
    setup_minimal_portage_root(&same_root, &repo_dir);
    let same_engine = Engine::new(SolverConfig {
        config_root: same_root.clone(),
        root: same_root.clone(),
        ..Default::default()
    })
    .with_host_env(false);
    let mut same_cfg = same_engine.load_config().unwrap();
    same_cfg.broot = Some(same_cfg.eroot());
    let (same_data, _) = Engine::load_data_with_config(same_cfg).unwrap();
    let same_plan = Engine::resolve_loaded(&same_data, &req(&["app-misc/cross-app"]));
    assert!(same_plan.is_resolved(), "{:?}", same_plan.conflict);
    assert_eq!(
        cpvs(&same_plan),
        [
            "dev-build/host-itool-1.0",
            "dev-build/host-tool-1.0",
            "dev-libs/target-lib-1.0",
            "app-misc/cross-app-1.0",
        ],
        "explicit single-root (`broot == eroot`) must resolve BDEPEND/IDEPEND in-root"
    );

    // (D2) Canonical `--root /tmp/x --config-root /tmp/x` (without explicit `broot` or
    // `PORTAGE_OVERRIDE_EPREFIX`) IS cross-root against host `/` — even when target `eprefix`
    // is set, host `broot_eroot` remains `/` (decoupled from target `eprefix`).
    write_md5_cache_pkg(
        &repo_dir,
        "dev-build",
        "mortis-unique-absent-host-tool-99.0",
        "",
    );
    write_md5_cache_pkg(
        &repo_dir,
        "app-misc",
        "cross-same-cfgroot-1.0",
        "BDEPEND=dev-build/mortis-unique-absent-host-tool\n",
    );
    let mut cross_same_cfg = same_engine.load_config().unwrap();
    cross_same_cfg.eprefix = "/opt/target-only-prefix".into();
    let (cross_same_data, _) = Engine::load_data_with_config(cross_same_cfg).unwrap();
    let cross_same_unsat =
        Engine::resolve_loaded(&cross_same_data, &req(&["app-misc/cross-same-cfgroot"]));
    assert_eq!(cross_same_unsat.status, ResolveStatus::Unsat);
    let cs_c = cross_same_unsat.conflict.as_ref().unwrap();
    let cs_msg = format!("{}\n{}", cs_c.summary, cs_c.explanation);
    assert!(
        cs_msg.contains("BROOT (/)")
            && cs_msg.contains("dev-build/mortis-unique-absent-host-tool")
            && !cs_msg.contains("/opt/target-only-prefix"),
        "expected cross-root against host BROOT `/` decoupled from target eprefix, got: {cs_msg}"
    );

    // Part E (S-07): Cross-root kept target VDB `IDEPEND` must neither block uninstall of
    // an orphan target package nor inject a false reverse blocker into target `ROOT`.
    let mut eco_blk = EcoBuilder::new();
    eco_blk.config.root = target_root;
    eco_blk.config.broot = Some(broot);
    eco_blk.world(&["app-misc/kept-idep"]);
    eco_blk
        .vdb("app-misc/kept-idep-1.0")
        .idepend("dev-build/orphan-tool !app-misc/target-new");
    eco_blk.vdb("dev-build/orphan-tool-1.0");
    eco_blk
        .repo("app-misc/target-new-1.0")
        .rdepend("!dev-build/orphan-tool");
    let mut r_blk = req(&["app-misc/target-new"]);
    r_blk.selection.oneshot = true;
    let p_blk = Engine::resolve_loaded(&eco_blk.build(), &r_blk);
    assert!(
        p_blk.is_resolved(),
        "cross-root kept VDB IDEPEND must not block target soft-blocker or trigger reverse blocker: {:?}",
        p_blk.conflict
    );
    assert_eq!(
        cpvs(&p_blk),
        ["app-misc/target-new-1.0", "dev-build/orphan-tool-1.0"]
    );
    assert_eq!(p_blk.actions[1].kind, ActionKind::Uninstall);
}

#[test]
fn d04_multi_slot_unslotted_dep_avoids_spurious_cycle_and_redundant_edges() {
    let mut eco = EcoBuilder::new();
    eco.repo("dev-libs/lib-1.0").slot("1");
    eco.repo("dev-libs/lib-2.0")
        .slot("2")
        .depend("app-misc/app");
    eco.repo("app-misc/app-1.0").bdepend("dev-libs/lib");
    let plan = Engine::resolve_loaded(
        &eco.build(),
        &req(&["dev-libs/lib:1", "dev-libs/lib:2", "app-misc/app"]),
    );
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    assert!(
        plan.warnings.is_empty(),
        "expected zero cycle warnings, got: {:?}",
        plan.warnings
    );
    assert_eq!(
        cpvs(&plan),
        ["dev-libs/lib-1.0", "app-misc/app-1.0", "dev-libs/lib-2.0"]
    );
    let app_action = &plan.actions[1];
    assert_eq!(app_action.deps.len(), 1);
    assert_eq!(app_action.deps[0].target_index, 0);
}

#[test]
fn d05_rdepend_slot_op_unbreakable_for_ebuild_but_relaxable_for_binpkg() {
    // Ebuild cycle: a RDEPEND="b:=", b DEPEND="a" (neither in VDB) -> MUST fail with Cycle.
    let mut eco_eb = EcoBuilder::new();
    eco_eb.repo("app-misc/a-1.0").rdepend("app-misc/b:=");
    eco_eb.repo("app-misc/b-1.0").depend("app-misc/a");
    let plan_eb = Engine::resolve_loaded(&eco_eb.build(), &req(&["app-misc/a"]));
    assert_eq!(plan_eb.status, ResolveStatus::Unsat);
    assert_eq!(
        plan_eb.conflict.as_ref().unwrap().reason,
        ConflictReason::Cycle
    );

    // Pre-bound Binpkg for `a` allows tier-6 relaxation and resolves cleanly.
    let mut eco_bin = EcoBuilder::new();
    eco_bin.repo("app-misc/a-1.0").rdepend("app-misc/b:=");
    eco_bin.repo("app-misc/b-1.0").depend("app-misc/a");
    eco_bin
        .binpkg("app-misc/a-1.0", 1)
        .rdepend("app-misc/b:0/0=");
    let mut r = req(&["app-misc/a"]);
    r.binpkg.usepkg = true;
    let plan_bin = Engine::resolve_loaded(&eco_bin.build(), &r);
    assert!(plan_bin.is_resolved(), "{:?}", plan_bin.conflict);
    assert!(
        plan_bin
            .actions
            .iter()
            .any(|a| a.cpv == "app-misc/a-1.0" && a.kind == ActionKind::Binpkg)
    );
    assert!(
        plan_bin
            .warnings
            .iter()
            .any(|w| w.contains("circular runtime dependency")),
        "{:?}",
        plan_bin.warnings
    );
}

#[test]
fn d06_same_slot_hard_blocker_and_build_time_soft_blocker_orientation() {
    // Part A: Same-slot hard blocker `!!<app-misc/pkg-2.0` emits pre-merge Uninstall + PlannedBlocker.
    let mut eco_hard = EcoBuilder::new();
    eco_hard.vdb("app-misc/pkg-1.0").slot("0");
    eco_hard
        .repo("app-misc/pkg-2.0")
        .slot("0")
        .rdepend("!!<app-misc/pkg-2.0");
    let mut r = req(&["app-misc/pkg"]);
    r.upgrade.update = true;
    let plan_hard = Engine::resolve_loaded(&eco_hard.build(), &r);
    assert!(plan_hard.is_resolved(), "{:?}", plan_hard.conflict);
    assert_eq!(plan_hard.actions.len(), 2);
    assert_eq!(plan_hard.actions[0].kind, ActionKind::Uninstall);
    assert_eq!(plan_hard.actions[0].cpv, "app-misc/pkg-1.0");
    assert_eq!(plan_hard.actions[1].kind, ActionKind::Ebuild);
    assert_eq!(plan_hard.actions[1].cpv, "app-misc/pkg-2.0");
    assert!(
        plan_hard.actions[1]
            .deps
            .iter()
            .any(|d| d.target_index == 0 && d.kind == DepEdgeKind::HardBlocker),
        "expected HardBlocker dep edge on upgrade: {:?}",
        plan_hard.actions[1].deps
    );
    assert!(
        plan_hard.blockers.iter().any(|b| {
            b.kind == BlockerKind::Hard && b.blocked.iter().any(|x| x == "app-misc/pkg-1.0")
        }),
        "expected PlannedBlocker(Hard): {:?}",
        plan_hard.blockers
    );

    // Part B: DEPEND/BDEPEND soft blocker unmerges BEFORE owner compiles; RDEPEND after.
    for (use_bdep, expected_kind) in [(false, DepEdgeKind::Depend), (true, DepEdgeKind::Bdepend)] {
        let mut eco = EcoBuilder::new();
        eco.vdb("app-misc/old-1.0");
        if use_bdep {
            eco.repo("app-misc/owner-1.0").bdepend("!app-misc/old");
        } else {
            eco.repo("app-misc/owner-1.0").depend("!app-misc/old");
        }
        let plan = Engine::resolve_loaded(&eco.build(), &req(&["app-misc/owner"]));
        assert!(plan.is_resolved(), "{:?}", plan.conflict);
        assert_eq!(plan.actions.len(), 2);
        assert_eq!(plan.actions[0].kind, ActionKind::Uninstall);
        assert_eq!(plan.actions[0].cpv, "app-misc/old-1.0");
        assert_eq!(plan.actions[1].cpv, "app-misc/owner-1.0");
        assert!(
            plan.actions[1]
                .deps
                .iter()
                .any(|d| d.target_index == 0 && d.kind == expected_kind),
            "expected {expected_kind:?} pre-build uninstall edge: {:?}",
            plan.actions[1].deps
        );
    }

    let mut eco_rdep = EcoBuilder::new();
    eco_rdep.vdb("app-misc/old-1.0");
    eco_rdep.repo("app-misc/owner-1.0").rdepend("!app-misc/old");
    let plan_rdep = Engine::resolve_loaded(&eco_rdep.build(), &req(&["app-misc/owner"]));
    assert!(plan_rdep.is_resolved(), "{:?}", plan_rdep.conflict);
    assert_eq!(plan_rdep.actions[0].cpv, "app-misc/owner-1.0");
    assert_eq!(plan_rdep.actions[1].kind, ActionKind::Uninstall);
    assert_eq!(plan_rdep.actions[1].cpv, "app-misc/old-1.0");
    assert!(
        plan_rdep.actions[1]
            .deps
            .iter()
            .any(|d| d.target_index == 0 && d.kind == DepEdgeKind::SoftBlocker)
    );

    // Part C: DEPEND hard blocker (`!!<app-misc/hb-old-2.0`) against an in-slot
    // replacement upgrade MUST emit `DepEdgeKind::HardBlocker` so the scheduler
    // marks the replacement as a merge barrier (`M94d-hard-blocker-barrier`).
    let mut eco_hb = EcoBuilder::new();
    eco_hb.vdb("app-misc/hb-old-1.0");
    eco_hb.repo("app-misc/hb-old-2.0");
    eco_hb
        .repo("app-misc/hb-new-1.0")
        .depend("!!<app-misc/hb-old-2.0");
    let plan_hb = Engine::resolve_loaded(&eco_hb.build(), &req(&["app-misc/hb-new"]));
    assert!(plan_hb.is_resolved(), "{:?}", plan_hb.conflict);
    assert_eq!(
        cpvs(&plan_hb),
        ["app-misc/hb-old-2.0", "app-misc/hb-new-1.0"]
    );
    assert!(
        plan_hb.actions[1]
            .deps
            .iter()
            .any(|d| d.target_index == 0 && d.kind == DepEdgeKind::HardBlocker),
        "DEPEND hard blocker replacement must keep HardBlocker edge for barrier: {:?}",
        plan_hb.actions[1].deps
    );
}

#[test]
fn d07_single_installed_slot_superseded_by_newer_slot_matches_portage() {
    let mut eco = EcoBuilder::new();
    eco.vdb("dev-lang/python-3.12.1").slot("3.12");
    eco.repo("dev-lang/python-3.12.5").slot("3.12");
    eco.repo("dev-lang/python-3.13.0").slot("3.13");
    eco.world(&["dev-lang/python"]);
    let mut r = req(&["@world"]);
    r.upgrade.update = true;
    r.upgrade.deep = true;
    r.upgrade.newuse = true;
    let plan = Engine::resolve_loaded(&eco.build(), &r);
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    // Portage 3.0.83 (`emerge -pvuDN @world`) installs ONLY the new slot
    // `[NS] python-3.13.0:3.13` without wastefully upgrading superseded `:3.12`.
    assert_eq!(cpvs(&plan), ["dev-lang/python-3.13.0"]);
    assert_eq!(plan.actions[0].slot, "3.13");
    assert_eq!(plan.actions[0].change, mortis_plan::ChangeKind::NewSlot);
}

#[test]
fn d08_slot_implicit_vs_explicit_same_subslot_equivalence() {
    // 1. No infinite --changed-slot rebuild loop between Slot("0") and Slot("0/0").
    let mut eco = EcoBuilder::new();
    eco.vdb("dev-libs/foo-1.0").slot("0");
    eco.repo("dev-libs/foo-1.0").slot("0/0");
    eco.world(&["dev-libs/foo"]);
    let mut r = req(&["@world"]);
    r.upgrade.update = true;
    r.upgrade.deep = true;
    r.upgrade.changed_slot = true;
    let plan = Engine::resolve_loaded(&eco.build(), &r);
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    assert!(
        plan.actions.is_empty(),
        "0 and 0/0 are equivalent slots; must not loop under --changed-slot: {:?}",
        cpvs(&plan)
    );

    // 2. Binpkg with Slot("0") matches ebuild Slot("0/0") under --usepkg --changed-slot.
    let mut eco_bin = EcoBuilder::new();
    eco_bin.repo("dev-libs/foo-1.0").slot("0/0");
    eco_bin.binpkg("dev-libs/foo-1.0", 1).slot("0");
    let mut rb = req(&["dev-libs/foo"]);
    rb.binpkg.usepkg = true;
    rb.upgrade.changed_slot = true;
    let plan_bin = Engine::resolve_loaded(&eco_bin.build(), &rb);
    assert!(plan_bin.is_resolved(), "{:?}", plan_bin.conflict);
    assert_eq!(plan_bin.actions[0].kind, ActionKind::Binpkg);
}

#[test]
fn d13_binpkg_tie_breaker_ordering() {
    // 1. Newer remote binpkg beats stale local binpkg of same version (`build_time desc`).
    let mut eco = EcoBuilder::new();
    eco.repo("app-misc/pkg-1.0");
    eco.binpkg("app-misc/pkg-1.0", 1).build_time(100);
    eco.binpkg("app-misc/pkg-1.0", 2).build_time(200).remote(
        "main",
        "https://binhost.example",
        None,
    );
    let mut r = req(&["app-misc/pkg"]);
    r.binpkg.getbinpkg = true;
    let plan = Engine::resolve_loaded(&eco.build(), &r);
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    assert_eq!(plan.actions[0].build_id, Some(2));
    assert!(plan.actions[0].is_remote_binpkg);

    // 2. Portage 3.0.83 parity: under `--binpkg-respect-use=n`, newest `build_time`
    //    wins even if its USE differs from config; under `--binpkg-respect-use=y`,
    //    the mismatched newer binpkg is excluded so the older matching binpkg wins.
    let mut eco_use = EcoBuilder::new();
    eco_use.make_use("ssl");
    eco_use.repo("app-misc/pkg-1.0").iuse("ssl");
    eco_use
        .binpkg("app-misc/pkg-1.0", 1)
        .iuse("ssl")
        .use_flags(&["ssl"])
        .build_time(100);
    eco_use
        .binpkg("app-misc/pkg-1.0", 2)
        .iuse("ssl")
        .build_time(500)
        .remote("main", "https://binhost.example", None);
    let built_use = eco_use.build();
    let mut ru_n = req(&["app-misc/pkg"]);
    ru_n.binpkg.getbinpkg = true;
    ru_n.binpkg.binpkg_respect_use = Some(false);
    let plan_use_n = Engine::resolve_loaded(&built_use, &ru_n);
    assert!(plan_use_n.is_resolved(), "{:?}", plan_use_n.conflict);
    assert_eq!(plan_use_n.actions[0].build_id, Some(2));

    let mut ru_y = req(&["app-misc/pkg"]);
    ru_y.binpkg.getbinpkg = true;
    ru_y.binpkg.binpkg_respect_use = Some(true);
    let plan_use_y = Engine::resolve_loaded(&built_use, &ru_y);
    assert!(plan_use_y.is_resolved(), "{:?}", plan_use_y.conflict);
    assert_eq!(plan_use_y.actions[0].build_id, Some(1));

    // 3. Newer `build_time` beats older higher-priority binhost; equal `(build_time, build_id)`
    //    breaks ties by higher binhost priority; identical local copy beats remote.
    let mut eco_prio = EcoBuilder::new();
    eco_prio.config.binrepos.push(BinrepoConfig {
        name: "low".into(),
        sync_uri: "https://low.example".into(),
        priority: 1,
        location: None,
        verify_signature: None,
        frozen: false,
        ..Default::default()
    });
    eco_prio.config.binrepos.push(BinrepoConfig {
        name: "high".into(),
        sync_uri: "https://high.example".into(),
        priority: 50,
        location: None,
        verify_signature: None,
        frozen: false,
        ..Default::default()
    });
    eco_prio.repo("app-misc/pkg-1.0");
    eco_prio
        .binpkg("app-misc/pkg-1.0", 2)
        .build_time(500)
        .remote("low", "https://low.example", None);
    eco_prio
        .binpkg("app-misc/pkg-1.0", 2)
        .build_time(500)
        .remote("high", "https://high.example", None);
    let plan_prio = Engine::resolve_loaded(&eco_prio.build(), &r);
    assert!(plan_prio.is_resolved(), "{:?}", plan_prio.conflict);
    assert_eq!(plan_prio.actions[0].binhost.as_deref(), Some("high"));

    // Identical metadata -> local beats remote (`is_remote asc`).
    let mut eco_loc = EcoBuilder::new();
    eco_loc.repo("app-misc/pkg-1.0");
    eco_loc
        .binpkg("app-misc/pkg-1.0", 5)
        .build_time(500)
        .remote("main", "https://binhost.example", None);
    eco_loc.binpkg("app-misc/pkg-1.0", 5).build_time(500);
    let plan_loc = Engine::resolve_loaded(&eco_loc.build(), &r);
    assert!(plan_loc.is_resolved(), "{:?}", plan_loc.conflict);
    assert!(!plan_loc.actions[0].is_remote_binpkg);
}

#[test]
fn d14_changed_deps_selective_complete_graph_and_pass_limit_fail_closed() {
    // 1. --changed-deps rebuilds installed package whose RDEPEND changed vs live ebuild.
    let mut eco_cd = EcoBuilder::new();
    eco_cd.vdb("dev-libs/a-1.0");
    eco_cd.vdb("app-misc/app-1.0").rdepend("dev-libs/a");
    eco_cd.repo("dev-libs/a-1.0");
    eco_cd.repo("dev-libs/b-1.0");
    eco_cd
        .repo("app-misc/app-1.0")
        .rdepend("dev-libs/a dev-libs/b");
    eco_cd.world(&["app-misc/app"]);
    let data_cd = eco_cd.build();

    let mut r_no = req(&["@world"]);
    r_no.upgrade.update = true;
    r_no.upgrade.deep = true;
    r_no.graph.dynamic_deps = false;
    assert!(Engine::resolve_loaded(&data_cd, &r_no).actions.is_empty());

    let mut r_yes = r_no.clone();
    r_yes.upgrade.changed_deps = true;
    let plan_cd = Engine::resolve_loaded(&data_cd, &r_yes);
    assert!(plan_cd.is_resolved(), "{:?}", plan_cd.conflict);
    assert_eq!(cpvs(&plan_cd), ["dev-libs/b-1.0", "app-misc/app-1.0"]);

    // 2. --selective=y skips reinstall of up-to-date target; --selective=n forces reinstall under -u.
    let mut eco_sel = EcoBuilder::new();
    eco_sel.vdb("app-misc/app-1.0");
    eco_sel.repo("app-misc/app-1.0");
    let data_sel = eco_sel.build();

    let mut r_sel_y = req(&["app-misc/app"]);
    r_sel_y.selection.selective = Some(true);
    assert!(
        Engine::resolve_loaded(&data_sel, &r_sel_y)
            .actions
            .is_empty()
    );

    let mut r_sel_n = req(&["app-misc/app"]);
    r_sel_n.upgrade.update = true;
    r_sel_n.selection.selective = Some(false);
    assert_eq!(
        cpvs(&Engine::resolve_loaded(&data_sel, &r_sel_n)),
        ["app-misc/app-1.0"]
    );

    // 3. --complete-graph=n disables kept-VDB rdep protection; --complete-graph=y enforces it.
    let mut eco_cg = EcoBuilder::new();
    eco_cg.vdb("dev-libs/lib-1.0");
    eco_cg.vdb("app-misc/kept-1.0").rdepend("=dev-libs/lib-1.0");
    eco_cg.repo("dev-libs/lib-1.0");
    eco_cg.repo("dev-libs/lib-2.0");
    eco_cg
        .repo("app-misc/kept-1.0")
        .rdepend("=dev-libs/lib-1.0");
    eco_cg.world(&["app-misc/kept"]);
    let data_cg = eco_cg.build();

    let mut r_cg_off = req(&["=dev-libs/lib-2.0"]);
    r_cg_off.graph.complete_graph = Some(false);
    let plan_off = Engine::resolve_loaded(&data_cg, &r_cg_off);
    assert!(plan_off.is_resolved(), "{:?}", plan_off.conflict);

    let mut r_cg_on = req(&["=dev-libs/lib-2.0"]);
    r_cg_on.graph.complete_graph = Some(true);
    let plan_on = Engine::resolve_loaded(&data_cg, &r_cg_on);
    assert_eq!(plan_on.status, ResolveStatus::Unsat);

    // 4. MAX_COMPLETE_GRAPH_PASSES (8) exhaustion fails closed on a 10-hop cascade.
    let mut eco_lim = EcoBuilder::new();
    for i in 0..=10 {
        let name = format!("dev-libs/hop{i}");
        let v1 = format!("{name}-1.0");
        let v2 = format!("{name}-2.0");
        if i == 0 {
            eco_lim.vdb(&v1);
            eco_lim.repo(&v1);
            eco_lim.repo(&v2);
        } else {
            let prev = format!("dev-libs/hop{}", i - 1);
            eco_lim.vdb(&v1).rdepend(&format!("={prev}-1.0"));
            eco_lim.repo(&v1).rdepend(&format!("={prev}-1.0"));
            eco_lim.repo(&v2).rdepend(&format!("={prev}-2.0"));
        }
    }
    let mut r_lim = req(&["=dev-libs/hop0-2.0"]);
    r_lim.upgrade.update = true;
    let plan_lim = Engine::resolve_loaded(&eco_lim.build(), &r_lim);
    assert_eq!(plan_lim.status, ResolveStatus::Unsat);
    let clim = plan_lim.conflict.as_ref().unwrap();
    assert!(
        clim.summary.contains("complete-graph pass limit"),
        "expected fail-closed pass-limit conflict, got: {clim:?}"
    );
}

#[test]
fn d15_four_node_rdepend_cycle_relaxes_single_edge_preserving_other_three() {
    let mut eco = EcoBuilder::new();
    eco.repo("app-misc/a-1.0").rdepend("app-misc/b");
    eco.repo("app-misc/b-1.0").rdepend("app-misc/c");
    eco.repo("app-misc/c-1.0").rdepend("app-misc/d");
    eco.repo("app-misc/d-1.0").rdepend("app-misc/a");

    let plan = Engine::resolve_loaded(&eco.build(), &req(&["app-misc/a"]));
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    assert_eq!(plan.actions.len(), 4);
    let total_edges: usize = plan.actions.iter().map(|a| a.deps.len()).sum();
    assert_eq!(
        total_edges, 3,
        "4-node cycle must relax exactly 1 edge and preserve the other 3 ordering edges: {:?}",
        plan.actions
    );
    let warn = plan
        .warnings
        .iter()
        .find(|w| w.contains("circular runtime dependency"))
        .expect("expected cycle relaxation warning");
    assert!(
        !warn.contains(','),
        "expected single relaxed edge in warning, got: {warn}"
    );
}

#[test]
fn d17_any_of_demotes_installed_blocker_branch_and_prefers_upgradable_installed_slot() {
    // Part A: `|| ( !installed_a installed_b )` chooses installed_b and does NOT uninstall installed_a.
    let mut eco_blk = EcoBuilder::new();
    eco_blk.vdb("app-misc/a-1.0");
    eco_blk.vdb("app-misc/b-1.0");
    eco_blk
        .repo("app-misc/app-1.0")
        .rdepend("|| ( !app-misc/a app-misc/b )");
    let plan_blk = Engine::resolve_loaded(&eco_blk.build(), &req(&["app-misc/app"]));
    assert!(plan_blk.is_resolved(), "{:?}", plan_blk.conflict);
    assert!(
        !plan_blk
            .actions
            .iter()
            .any(|a| a.kind == ActionKind::Uninstall),
        "must not uninstall app-misc/a when installed app-misc/b satisfies || ( ): {:?}",
        plan_blk.actions
    );
    assert_eq!(cpvs(&plan_blk), ["app-misc/app-1.0"]);

    // Part B: `|| ( uninstalled_new >=installed_old-2.0 )` upgrades installed_old instead of pulling uninstalled_new.
    let mut eco_upg = EcoBuilder::new();
    eco_upg.vdb("dev-libs/old-1.0");
    eco_upg.repo("dev-libs/old-1.0");
    eco_upg.repo("dev-libs/old-2.0");
    eco_upg.repo("dev-libs/other-1.0");
    eco_upg
        .repo("app-misc/app-1.0")
        .rdepend("|| ( dev-libs/other >=dev-libs/old-2.0 )");
    let plan_upg = Engine::resolve_loaded(&eco_upg.build(), &req(&["app-misc/app"]));
    assert!(plan_upg.is_resolved(), "{:?}", plan_upg.conflict);
    assert_eq!(cpvs(&plan_upg), ["dev-libs/old-2.0", "app-misc/app-1.0"]);
}
