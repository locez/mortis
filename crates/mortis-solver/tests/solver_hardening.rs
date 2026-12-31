//! Regression tests for P0/P1 solver hardening:
//! - `depclean` plugin `@world_sets` fail-closed protection, unparseable VDB
//!   dep fail-closed rejection, non-truncating nested `|| ( )` evaluation, and
//!   `@selected` vs `@world_sets` separation
//! - `--changed-slot` main-slot upgrades without slot-0 holdback or downgrade
//! - Disjunctive `|| ( a:0/1= b )` bound sub-slot preservation (dynamic deps & SAT)
//! - Duplicate same-slot VDB canonicalization (zero ghost `SolvableId`s)
//! - Multi-slot `-uD @world` / `-e @world` + visible-filtered slot ranking
//! - Cross-atom `:slot` USE contradiction rejection in `--autounmask-write`
//! - Non-deep reverse/forward soft blockers upgrading needed non-world VDB pkgs
//! - `EPREFIX` (`eroot`), `VariableSet` VDB `USE`, `|| ( )` self-block exemption,
//!   and `profiles/updates` (`move` / `slotmove`) rewriting.

mod common;

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use common::{EcoBuilder, cpvs, req};
use mortis_plan::{ChangeKind, ConflictReason, DepcleanRequest, ResolveStatus};
use mortis_solver::{Engine, SolverConfig, WhyRoot, why};
use mortis_store::config::{
    ConfiguredSet, LoadOptions, PortageConfig, RepoUpdates, SetPluginExpander,
};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempFsRoot(PathBuf);

impl TempFsRoot {
    fn new(label: &str) -> Self {
        let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "mortis-solver-hardening-{label}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn write(&self, rel: &str, body: &str) {
        let path = self.0.join(rel.trim_start_matches('/'));
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, body).unwrap();
    }
}

impl Drop for TempFsRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Debug)]
struct MockPluginExpander {
    responses: HashMap<String, Result<Vec<String>, String>>,
}

impl MockPluginExpander {
    fn new(pairs: impl IntoIterator<Item = (&'static str, Result<Vec<String>, String>)>) -> Self {
        Self {
            responses: pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect(),
        }
    }
}

impl SetPluginExpander for MockPluginExpander {
    fn expand_set(
        &self,
        _config_root: &Path,
        _root: &Path,
        set_name: &str,
    ) -> Result<Vec<String>, String> {
        let name = set_name.trim().trim_start_matches('@');
        self.responses
            .get(name)
            .cloned()
            .unwrap_or_else(|| Err(format!("unexpected plugin set '@{name}'")))
    }
}

fn configured_set(class: &str, fields: &[(&str, &str)]) -> ConfiguredSet {
    let mut map = BTreeMap::new();
    for (k, v) in fields {
        map.insert((*k).to_owned(), (*v).to_owned());
    }
    ConfiguredSet {
        class: class.to_owned(),
        fields: map,
    }
}

fn write_vdb_pkg(tmp: &TempFsRoot, prefix: &str, cpv: &str, slot: &str, rdepend: &str) {
    let base = format!("{prefix}/var/db/pkg/{cpv}");
    tmp.write(&format!("{base}/EAPI"), "8\n");
    tmp.write(&format!("{base}/SLOT"), &format!("{slot}\n"));
    tmp.write(&format!("{base}/repository"), "gentoo\n");
    if !rdepend.is_empty() {
        tmp.write(&format!("{base}/RDEPEND"), &format!("{rdepend}\n"));
    }
}

#[test]
fn p0_depclean_plugin_world_sets_protection_and_fail_closed() {
    let tmp = TempFsRoot::new("plugin-world-sets");
    tmp.write("usr/share/portage/config/repos.conf", "");
    tmp.write("usr/share/portage/config/sets/portage.conf", "");
    tmp.write(
        "etc/portage/sets.conf",
        "[my-plugin]\nclass = example.MyPluginSet\n",
    );
    tmp.write("var/lib/portage/world", "app-misc/world-pkg\n");
    tmp.write("var/lib/portage/world_sets", "@my-plugin\n");
    write_vdb_pkg(&tmp, "", "app-misc/world-pkg-1.0", "0", "");
    write_vdb_pkg(&tmp, "", "app-misc/plugin-kept-1.0", "0", "");
    write_vdb_pkg(&tmp, "", "app-misc/orphan-1.0", "0", "");

    let solver_cfg = SolverConfig {
        config_root: tmp.0.clone(),
        root: tmp.0.clone(),
        ..Default::default()
    };

    // Working plugin expander protects plugin-set members in depclean and why.
    let ok_exp = Arc::new(MockPluginExpander::new([(
        "my-plugin",
        Ok(vec!["app-misc/plugin-kept".to_owned()]),
    )]));
    let ok_engine = Engine::new(solver_cfg.clone())
        .with_host_env(false)
        .with_set_expander(ok_exp);
    let plan = ok_engine.depclean(&DepcleanRequest::default()).unwrap();
    let removed: Vec<&str> = plan.remove.iter().map(|e| e.cpv.as_str()).collect();
    assert_eq!(removed, ["app-misc/orphan-1.0"]);
    assert_eq!(plan.world_count, 1);

    let why_rep = ok_engine.why("app-misc/plugin-kept").unwrap();
    assert!(why_rep.targets[0].protected);
    assert_eq!(
        why_rep.targets[0].direct_roots,
        [WhyRoot::WorldSet("my-plugin".into())]
    );

    // Failing plugin expander MUST fail closed (refuse depclean rather than unmerging members!).
    let bad_exp = Arc::new(MockPluginExpander::new([(
        "my-plugin",
        Err("RuntimeError: plugin database unreachable".to_owned()),
    )]));
    let bad_engine = Engine::new(solver_cfg.clone())
        .with_host_env(false)
        .with_set_expander(bad_exp);
    let err = bad_engine
        .depclean(&DepcleanRequest::default())
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("@my-plugin") && err.contains("plugin database unreachable"),
        "expected fail-closed plugin error, got: {err}"
    );

    // Unknown set in world_sets MUST also fail closed.
    tmp.write("var/lib/portage/world_sets", "@nonexistent-set\n");
    let err_missing = ok_engine
        .depclean(&DepcleanRequest::default())
        .unwrap_err()
        .to_string();
    assert!(
        err_missing.contains("@nonexistent-set"),
        "expected fail-closed unknown set error, got: {err_missing}"
    );
}

#[test]
fn p0_depclean_unparseable_vdb_deps_fail_closed_and_large_anyof_no_truncation() {
    // 1. Corrupt VDB RDEPEND must fail closed instead of dropping dependency protection.
    let mut eco_bad = EcoBuilder::new();
    eco_bad.world(&["app-misc/app"]);
    eco_bad
        .vdb("app-misc/app-1.0")
        .rdepend("(( dev-libs/corrupt");
    eco_bad.vdb("dev-libs/corrupt-1.0");
    let data_bad = eco_bad.build();
    let err = Engine::depclean_loaded(&data_bad.config, &data_bad.vdb, &DepcleanRequest::default())
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("unparseable RDEPEND") && err.contains("app-misc/app-1.0"),
        "expected fail-closed parse error, got: {err}"
    );

    // 2. 8 nested `|| ( a_i b_i )` inside an outer `|| ( (...) fallback )` yields
    //    2^8 = 256 DNF branches (far beyond old 64-branch cap). Installing ONLY
    //    `b0..b7` (the 256th combination!) must keep all 8 protected!
    let mut eco = EcoBuilder::new();
    let mut inner = Vec::new();
    for i in 0..8 {
        inner.push(format!("|| ( dev-libs/a{i} dev-libs/b{i} )"));
        eco.vdb(&format!("dev-libs/b{i}-1.0"));
    }
    let expr = format!("|| ( ( {} ) dev-libs/fallback )", inner.join(" "));
    eco.vdb("app-misc/deep-anyof-1.0").rdepend(&expr);
    eco.vdb("app-misc/real-orphan-1.0");
    eco.world(&["app-misc/deep-anyof"]);
    let data = eco.build();

    let plan =
        Engine::depclean_loaded(&data.config, &data.vdb, &DepcleanRequest::default()).unwrap();
    let removed: Vec<&str> = plan.remove.iter().map(|e| e.cpv.as_str()).collect();
    assert_eq!(removed, ["app-misc/real-orphan-1.0"]);
}

#[test]
fn p0_depclean_and_why_distinguish_selected_packages_vs_world_sets() {
    let tmp = TempFsRoot::new("selected-vs-world-sets");
    tmp.write("usr/share/portage/config/repos.conf", "");
    tmp.write("usr/share/portage/config/sets/portage.conf", "");
    tmp.write("var/lib/portage/world", "app-misc/world-only\n");
    tmp.write("var/lib/portage/world_sets", "@desktop\n");
    tmp.write("etc/portage/sets/desktop", "x11-wm/sway\n");
    write_vdb_pkg(&tmp, "", "app-misc/world-only-1.0", "0", "");
    write_vdb_pkg(&tmp, "", "x11-wm/sway-1.10", "0", "");

    let cfg = PortageConfig::load(&LoadOptions {
        config_root: tmp.0.clone(),
        root: tmp.0.clone(),
        ..Default::default()
    })
    .unwrap();
    let vdb = mortis_store::vdb::load_vdb(&cfg.eroot()).unwrap();

    // `world_count` counts strictly `/var/lib/portage/world` (1, NOT 2).
    let plan = Engine::depclean_loaded(&cfg, &vdb, &DepcleanRequest::default()).unwrap();
    assert!(plan.remove.is_empty());
    assert_eq!(plan.world_count, 1);

    // Targeted depclean with `--deselect` on a `@world_sets` member keeps it
    // protected by `@desktop` and does not emit bogus `deselect_atoms`.
    let targ = Engine::depclean_loaded(
        &cfg,
        &vdb,
        &DepcleanRequest {
            targets: vec!["x11-wm/sway".into()],
            deselect: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(targ.remove.is_empty());
    assert!(targ.deselect_atoms.is_empty());
    assert_eq!(targ.protected.len(), 1);
    assert!(
        targ.protected[0]
            .pulled_by
            .iter()
            .all(|r| r.parent == "@desktop"),
        "{:?}",
        targ.protected[0].pulled_by
    );

    // `why` distinguishes `@desktop` from `@selected`.
    let why_sway = why(&cfg, &vdb, "x11-wm/sway").unwrap();
    assert_eq!(
        why_sway.targets[0].direct_roots,
        [WhyRoot::WorldSet("desktop".into())]
    );
    let why_world = why(&cfg, &vdb, "app-misc/world-only").unwrap();
    assert_eq!(why_world.targets[0].direct_roots, [WhyRoot::Selected]);
}

#[test]
fn p0_changed_slot_main_slot_upgrades_and_never_downgrades() {
    // (a) VDB `foo-1.0:0`, repo moved `foo-1.0` to `SLOT="1"` AND keeps older `foo-0.9:0`.
    let mut eco = EcoBuilder::new();
    eco.vdb("app-misc/foo-1.0").slot("0");
    eco.repo("app-misc/foo-0.9").slot("0");
    eco.repo("app-misc/foo-1.0").slot("1");
    eco.world(&["app-misc/foo"]);
    let data = eco.build();

    let mut r_direct = req(&["app-misc/foo"]);
    r_direct.upgrade.changed_slot = true;
    let p_direct = Engine::resolve_loaded(&data, &r_direct);
    assert!(p_direct.is_resolved(), "{:?}", p_direct.conflict);
    assert_eq!(cpvs(&p_direct), ["app-misc/foo-1.0"]);
    assert_eq!(p_direct.actions[0].slot, "1");
    assert_eq!(p_direct.actions[0].change, ChangeKind::NewSlot);

    let mut r_world = req(&["@world"]);
    r_world.upgrade.update = true;
    r_world.upgrade.deep = true;
    r_world.upgrade.changed_slot = true;
    let p_world = Engine::resolve_loaded(&data, &r_world);
    assert!(p_world.is_resolved(), "{:?}", p_world.conflict);
    assert_eq!(cpvs(&p_world), ["app-misc/foo-1.0"]);
    assert_eq!(p_world.actions[0].slot, "1");
    assert_eq!(p_world.actions[0].change, ChangeKind::NewSlot);

    // (b) Even if a pinned slotted target `app-misc/foo:0` exists, `--changed-slot`
    //     must NEVER downgrade `foo-1.0:0` to `foo-0.9:0`.
    let mut r_pinned = req(&["app-misc/foo:0"]);
    r_pinned.upgrade.changed_slot = true;
    let p_pinned = Engine::resolve_loaded(&data, &r_pinned);
    assert!(p_pinned.is_resolved(), "{:?}", p_pinned.conflict);
    assert!(
        p_pinned.actions.is_empty(),
        "unexpected downgrade: {:?}",
        p_pinned.actions
    );

    // (c) Repo dropped `foo-1.0`, kept `foo-0.9:0`, and moved latest to `foo-2.0:1`,
    //     referenced transitively from `app-misc/top` in `@world`.
    let mut eco2 = EcoBuilder::new();
    eco2.vdb("app-misc/top-1.0").rdepend("dev-libs/foo");
    eco2.repo("app-misc/top-1.0").rdepend("dev-libs/foo");
    eco2.vdb("dev-libs/foo-1.0").slot("0");
    eco2.repo("dev-libs/foo-0.9").slot("0");
    eco2.repo("dev-libs/foo-2.0").slot("1");
    eco2.world(&["app-misc/top"]);
    let p_deep = Engine::resolve_loaded(&eco2.build(), &r_world);
    assert!(p_deep.is_resolved(), "{:?}", p_deep.conflict);
    assert_eq!(cpvs(&p_deep), ["dev-libs/foo-2.0"]);
    assert_eq!(p_deep.actions[0].slot, "1");
    assert_eq!(p_deep.actions[0].change, ChangeKind::NewSlot);
}

#[test]
fn p0_disjunctive_anyof_bound_subslots_not_flattened() {
    // (a) `|| ( a:0/1= b )` with `b` installed (and `app-1.0` orphaned from repos):
    //     dynamic-deps depclean & SAT must NOT flatten `a:0/1=` into a conjunction!
    let tmp = TempFsRoot::new("anyof-subslot");
    let repo_dir = tmp.0.join("gentoo");
    tmp.write(
        "gentoo/metadata/md5-cache/app-misc/app-1.0",
        "EAPI=8\nSLOT=0\nKEYWORDS=amd64\nRDEPEND=|| ( dev-libs/a:= dev-libs/b )\n",
    );

    let mut eco = EcoBuilder::new();
    eco.add_repo_cfg("gentoo", repo_dir, -1000);
    eco.vdb("app-misc/app-1.0")
        .rdepend("|| ( dev-libs/a:0/1= dev-libs/b )");
    eco.vdb("dev-libs/a-1.0").slot("0/1");
    eco.repo("dev-libs/a-1.0").slot("0/1");
    eco.repo("dev-libs/a-2.0").slot("0/2");
    eco.vdb("dev-libs/b-1.0");
    eco.repo("dev-libs/b-1.0");
    // Pin `dev-libs/b` via `@world` so `b` is kept while `a` is an orphan for depclean.
    eco.world(&["app-misc/app", "dev-libs/b"]);
    let data = eco.build();

    // Dynamic-deps depclean keeps `b` and cleans `a` (does NOT force `a:0/1=`!).
    let dc = Engine::depclean_loaded(&data.config, &data.vdb, &DepcleanRequest::default()).unwrap();
    let dc_rm: Vec<&str> = dc.remove.iter().map(|e| e.cpv.as_str()).collect();
    assert_eq!(dc_rm, ["dev-libs/a-1.0"]);

    // Non-deep `-u dev-libs/a` upgrades `a` to `2.0:0/2` without failing on orphaned `app-1.0`!
    let mut r_a = req(&["dev-libs/a"]);
    r_a.upgrade.update = true;
    r_a.graph.dynamic_deps = true;
    let p_a = Engine::resolve_loaded(&data, &r_a);
    assert!(p_a.is_resolved(), "{:?}", p_a.conflict);
    assert_eq!(cpvs(&p_a), ["dev-libs/a-2.0"]);

    // (b) When `b` is NOT installed, `a:0/1=` IS the active VDB branch -> upgrading
    //     `a` to `2.0:0/2` MUST trigger a `SlotRebuild` of `app-1.0`.
    let mut eco_active = EcoBuilder::new();
    eco_active
        .vdb("app-misc/app-1.0")
        .rdepend("|| ( dev-libs/a:0/1= dev-libs/b )");
    eco_active
        .repo("app-misc/app-1.0")
        .rdepend("|| ( dev-libs/a:= dev-libs/b )");
    eco_active.vdb("dev-libs/a-1.0").slot("0/1");
    eco_active.repo("dev-libs/a-1.0").slot("0/1");
    eco_active.repo("dev-libs/a-2.0").slot("0/2");
    eco_active.repo("dev-libs/b-1.0");
    let mut r_active = req(&["dev-libs/a"]);
    r_active.upgrade.update = true;
    let p_active = Engine::resolve_loaded(&eco_active.build(), &r_active);
    assert!(p_active.is_resolved(), "{:?}", p_active.conflict);
    assert_eq!(cpvs(&p_active), ["dev-libs/a-2.0", "app-misc/app-1.0"]);
    assert_eq!(p_active.actions[1].change, ChangeKind::SlotRebuild);

    // (c) Dual bound `|| ( a:0/1= b:0/1= )` with BOTH installed:
    //     upgrading only `a` keeps `app-1.0`; upgrading both `a` and `b` rebuilds `app-1.0`.
    let mut eco_dual = EcoBuilder::new();
    eco_dual
        .vdb("app-misc/app-1.0")
        .rdepend("|| ( dev-libs/a:0/1= dev-libs/b:0/1= )");
    eco_dual
        .repo("app-misc/app-1.0")
        .rdepend("|| ( dev-libs/a:= dev-libs/b:= )");
    eco_dual.vdb("dev-libs/a-1.0").slot("0/1");
    eco_dual.repo("dev-libs/a-1.0").slot("0/1");
    eco_dual.repo("dev-libs/a-2.0").slot("0/2");
    eco_dual.vdb("dev-libs/b-1.0").slot("0/1");
    eco_dual.repo("dev-libs/b-1.0").slot("0/1");
    eco_dual.repo("dev-libs/b-2.0").slot("0/2");
    let dual_data = eco_dual.build();

    let p_only_a = Engine::resolve_loaded(&dual_data, &r_active);
    assert!(p_only_a.is_resolved(), "{:?}", p_only_a.conflict);
    assert_eq!(cpvs(&p_only_a), ["dev-libs/a-2.0"]);

    let mut r_both = req(&["dev-libs/a", "dev-libs/b"]);
    r_both.upgrade.update = true;
    let p_both = Engine::resolve_loaded(&dual_data, &r_both);
    assert!(p_both.is_resolved(), "{:?}", p_both.conflict);
    let got_both = cpvs(&p_both);
    assert!(got_both.contains(&"dev-libs/a-2.0"), "{got_both:?}");
    assert!(got_both.contains(&"dev-libs/b-2.0"), "{got_both:?}");
    assert!(got_both.contains(&"app-misc/app-1.0"), "{got_both:?}");
}

#[test]
fn p0_duplicate_same_slot_vdb_no_ghost_solvables() {
    let mut eco = EcoBuilder::new();
    eco.vdb("app-misc/dup-1.0").slot("0").0.counter = 1;
    eco.vdb("app-misc/dup-2.0").slot("0").0.counter = 2;
    eco.repo("app-misc/blocker-1.0").rdepend("!app-misc/dup");
    eco.world(&["app-misc/dup"]);
    let data = eco.build();

    // Protected duplicate-slot VDB must be properly blocked (never bypassed by a
    // metadata-less ghost solvable!).
    let plan = Engine::resolve_loaded(&data, &req(&["app-misc/blocker"]));
    assert_eq!(plan.status, ResolveStatus::Unsat, "{:?}", plan.actions);
    assert_eq!(
        plan.conflict.as_ref().unwrap().reason,
        ConflictReason::Blocker
    );

    // Upgrading a duplicate-slot VDB package resolves cleanly to the new version
    // with a duplicate-VDB warning.
    let mut eco2 = EcoBuilder::new();
    eco2.vdb("app-misc/dup-1.0").slot("0").0.counter = 1;
    eco2.vdb("app-misc/dup-2.0").slot("0").0.counter = 2;
    eco2.repo("app-misc/dup-3.0").slot("0");
    eco2.world(&["app-misc/dup"]);
    let mut ru = req(&["@world"]);
    ru.upgrade.update = true;
    let p_up = Engine::resolve_loaded(&eco2.build(), &ru);
    assert!(p_up.is_resolved(), "{:?}", p_up.conflict);
    assert_eq!(cpvs(&p_up), ["app-misc/dup-3.0"]);
    assert_eq!(p_up.actions[0].old_cpv.as_deref(), Some("app-misc/dup-2.0"));
    assert!(
        p_up.warnings
            .iter()
            .any(|w| w.contains("duplicate VDB entries")),
        "{:?}",
        p_up.warnings
    );
}

#[test]
fn p1_multi_slot_world_and_emptytree_upgrade_every_installed_slot_and_filter_masked() {
    let mut eco = EcoBuilder::new();
    eco.config.sets.system.push("sys-devel/gcc".into());
    eco.config.sets.profile.push("dev-lang/python".into());
    eco.world(&["sys-kernel/gentoo-sources"]);

    eco.vdb("sys-devel/gcc-13.2.0").slot("13");
    eco.vdb("sys-devel/gcc-14.1.0").slot("14");
    eco.repo("sys-devel/gcc-13.2.0").slot("13");
    eco.repo("sys-devel/gcc-13.3.0").slot("13");
    eco.repo("sys-devel/gcc-14.1.0").slot("14");
    eco.repo("sys-devel/gcc-14.2.0").slot("14");
    // Higher unkeyworded/masked slot must NOT hijack slot ranking!
    eco.repo("sys-devel/gcc-15.0.0")
        .slot("15")
        .keywords("~amd64");

    eco.vdb("dev-lang/python-3.12.7").slot("3.12");
    eco.vdb("dev-lang/python-3.13.1").slot("3.13");
    eco.repo("dev-lang/python-3.12.7").slot("3.12");
    eco.repo("dev-lang/python-3.12.8").slot("3.12");
    eco.repo("dev-lang/python-3.13.1").slot("3.13");
    eco.repo("dev-lang/python-3.13.2").slot("3.13");

    eco.vdb("sys-kernel/gentoo-sources-6.6.10").slot("6.6");
    eco.vdb("sys-kernel/gentoo-sources-6.12.1").slot("6.12");
    eco.repo("sys-kernel/gentoo-sources-6.6.10").slot("6.6");
    eco.repo("sys-kernel/gentoo-sources-6.6.20").slot("6.6");
    eco.repo("sys-kernel/gentoo-sources-6.12.1").slot("6.12");
    eco.repo("sys-kernel/gentoo-sources-6.12.5").slot("6.12");
    let data = eco.build();

    // `-uD @world` upgrades EVERY installed slot across @system, @profile, and @selected.
    let mut r_ud = req(&["@world"]);
    r_ud.upgrade.update = true;
    r_ud.upgrade.deep = true;
    let p_ud = Engine::resolve_loaded(&data, &r_ud);
    assert!(p_ud.is_resolved(), "{:?}", p_ud.conflict);
    let mut got_ud = cpvs(&p_ud);
    got_ud.sort();
    assert_eq!(
        got_ud,
        [
            "dev-lang/python-3.12.8",
            "dev-lang/python-3.13.2",
            "sys-devel/gcc-13.3.0",
            "sys-devel/gcc-14.2.0",
            "sys-kernel/gentoo-sources-6.12.5",
            "sys-kernel/gentoo-sources-6.6.20",
        ]
    );

    // `-e @world` rebuilds EVERY installed slot too.
    let mut r_e = req(&["@world"]);
    r_e.upgrade.empty_tree = true;
    let p_e = Engine::resolve_loaded(&data, &r_e);
    assert!(p_e.is_resolved(), "{:?}", p_e.conflict);
    assert_eq!(p_e.actions.len(), 6, "{:?}", cpvs(&p_e));

    // Fresh unslotted install prefers visible slot 14 over unkeyworded slot 15.
    let mut eco_fresh = EcoBuilder::new();
    eco_fresh.repo("sys-devel/gcc-14.2.0").slot("14");
    eco_fresh
        .repo("sys-devel/gcc-15.0.0")
        .slot("15")
        .keywords("~amd64");
    let p_fresh = Engine::resolve_loaded(&eco_fresh.build(), &req(&["sys-devel/gcc"]));
    assert!(p_fresh.is_resolved(), "{:?}", p_fresh.conflict);
    assert_eq!(cpvs(&p_fresh), ["sys-devel/gcc-14.2.0"]);
}

#[test]
fn p1_autounmask_cross_atom_slot_use_contradiction_rejected() {
    // (a) `dev-libs/lib:0[ssl]` (emits `dev-libs/lib:0 ssl`) + `=dev-libs/lib-1.0[-ssl]`
    //     on a ~amd64 candidate: exercises `detect_cross_atom_use_contradiction` directly
    //     with a `:slot` pattern against a CPV!
    let mut eco = EcoBuilder::new();
    eco.repo("dev-libs/lib-1.0")
        .slot("0")
        .keywords("~amd64")
        .iuse("ssl");
    eco.repo("app-misc/a-1.0").rdepend("dev-libs/lib:0[ssl]");
    eco.repo("app-misc/b-1.0")
        .rdepend("=dev-libs/lib-1.0[-ssl]");
    let plan = Engine::resolve_loaded(&eco.build(), &req(&["app-misc/a", "app-misc/b"]));
    assert_eq!(plan.status, ResolveStatus::Unsat);
    let conflict = plan.conflict.as_ref().unwrap();
    assert!(
        conflict.config_changes.is_empty(),
        "contradictory USE changes should be rejected: {:?}",
        conflict.config_changes
    );
    assert!(conflict.has_unfixable_conjunctive);
    assert!(
        conflict
            .hints
            .iter()
            .any(|h| h.contains("contradictory USE") && h.contains("ssl")),
        "expected USE contradiction hint, got: {:?}",
        conflict.hints
    );

    // (b) Same contradiction when `lib-1.0` is visible `amd64` (sibling active USE check).
    let mut eco_vis = EcoBuilder::new();
    eco_vis.repo("dev-libs/lib-1.0").slot("0").iuse("ssl");
    eco_vis
        .repo("app-misc/a-1.0")
        .rdepend("dev-libs/lib:0[ssl]");
    eco_vis
        .repo("app-misc/b-1.0")
        .rdepend(">=dev-libs/lib-1.0[-ssl]");
    let p_vis = Engine::resolve_loaded(&eco_vis.build(), &req(&["app-misc/a", "app-misc/b"]));
    assert_eq!(p_vis.status, ResolveStatus::Unsat);
    let c_vis = p_vis.conflict.as_ref().unwrap();
    assert!(
        c_vis.config_changes.is_empty(),
        "contradictory USE changes should be rejected: {:?}",
        c_vis.config_changes
    );
    assert!(c_vis.has_unfixable_conjunctive);

    // (c) Distinct slots (`:0` vs `:2`) with opposite USE flags must NOT false-positive!
    let mut eco_ok = EcoBuilder::new();
    eco_ok.repo("dev-libs/lib-1.0").slot("0").iuse("ssl");
    eco_ok.repo("dev-libs/lib-2.0").slot("2").iuse("+ssl");
    eco_ok.repo("app-misc/a-1.0").rdepend("dev-libs/lib:0[ssl]");
    eco_ok
        .repo("app-misc/b-1.0")
        .rdepend("=dev-libs/lib-2.0[-ssl]");
    let p_ok = Engine::resolve_loaded(&eco_ok.build(), &req(&["app-misc/a", "app-misc/b"]));
    assert_eq!(p_ok.status, ResolveStatus::Unsat);
    let c_ok = p_ok.conflict.as_ref().unwrap();
    assert!(
        c_ok.is_purely_fixable() && c_ok.config_changes.len() == 2,
        "distinct slots should stay fixable: {c_ok:?}"
    );
}

#[test]
fn p1_non_deep_soft_blockers_upgrade_needed_non_world_vdb() {
    // (a) Non-deep reverse soft blocker: non-world `A-1.0` (needed by kept `C-1.0`)
    //     declares `!dev-libs/B`, while `A-2.0` drops the blocker -> upgrades `A` then installs `B`.
    let mut eco_rev = EcoBuilder::new();
    eco_rev.vdb("app-misc/c-1.0").rdepend("app-misc/a");
    eco_rev.vdb("app-misc/a-1.0").rdepend("!dev-libs/b");
    eco_rev.repo("app-misc/a-2.0");
    eco_rev.repo("dev-libs/b-1.0");
    let p_rev = Engine::resolve_loaded(&eco_rev.build(), &req(&["dev-libs/b"]));
    assert!(p_rev.is_resolved(), "{:?}", p_rev.conflict);
    assert_eq!(cpvs(&p_rev), ["app-misc/a-2.0", "dev-libs/b-1.0"]);
    assert_eq!(p_rev.actions[0].change, ChangeKind::Upgrade);

    // (b) Non-deep forward soft blocker: `B-1.0` declares `!<app-misc/a-2.0`,
    //     non-world `A-1.0` is required by kept `C-1.0` -> upgrades `A-1.0 -> A-2.0`!
    let mut eco_fwd = EcoBuilder::new();
    eco_fwd.vdb("app-misc/c-1.0").rdepend("app-misc/a");
    eco_fwd.vdb("app-misc/a-1.0");
    eco_fwd.repo("app-misc/a-2.0");
    eco_fwd.repo("dev-libs/b-1.0").rdepend("!<app-misc/a-2.0");
    let p_fwd = Engine::resolve_loaded(&eco_fwd.build(), &req(&["dev-libs/b"]));
    assert!(p_fwd.is_resolved(), "{:?}", p_fwd.conflict);
    let got = cpvs(&p_fwd);
    assert!(got.contains(&"app-misc/a-2.0"), "{got:?}");
    assert!(got.contains(&"dev-libs/b-1.0"), "{got:?}");
}

#[test]
fn p1_eprefix_variable_set_use_anyof_self_block_and_profiles_updates() {
    // 1. EPREFIX (`config.eroot()`): VDB, world, and OwnerSet CONTENTS under `<root>/opt/gentoo`.
    let tmp = TempFsRoot::new("eprefix");
    tmp.write("usr/share/portage/config/repos.conf", "");
    tmp.write("usr/share/portage/config/sets/portage.conf", "");
    tmp.write("etc/portage/make.conf", "");
    tmp.write("opt/gentoo/var/lib/portage/world", "app-misc/prefixed\n");
    write_vdb_pkg(&tmp, "opt/gentoo", "app-misc/prefixed-1.0", "0", "");
    write_vdb_pkg(&tmp, "opt/gentoo", "sys-fs/zfs-2.4.0", "0", "");
    tmp.write(
        "opt/gentoo/var/db/pkg/sys-fs/zfs-2.4.0/CONTENTS",
        "obj /opt/gentoo/lib/modules/6.12/zfs.ko deadbeef 1700000000\n",
    );

    let mut env_overrides = BTreeMap::new();
    env_overrides.insert("EPREFIX".into(), "/opt/gentoo".into());
    let cfg = PortageConfig::load(&LoadOptions {
        config_root: tmp.0.clone(),
        root: tmp.0.clone(),
        env_overrides,
        ..Default::default()
    })
    .unwrap();
    let (mut data, _) = Engine::load_data_with_config(cfg).unwrap();
    data.config.vars.insert("ARCH".into(), "amd64".into());
    data.config
        .vars
        .insert("ACCEPT_KEYWORDS".into(), "amd64".into());
    data.config.vars.insert("ACCEPT_LICENSE".into(), "*".into());
    assert_eq!(data.vdb.len(), 2);

    // `@module-rebuild` reads CONTENTS from `<eroot>/var/db/pkg`.
    let mut eco_mod = EcoBuilder::new();
    eco_mod.config = data.config.clone();
    eco_mod.vdb = data.vdb.packages.clone();
    eco_mod.repo("sys-fs/zfs-2.4.0");
    let p_mod = Engine::resolve_loaded(&eco_mod.build(), &req(&["@module-rebuild"]));
    assert!(p_mod.is_resolved(), "{:?}", p_mod.conflict);
    assert_eq!(cpvs(&p_mod), ["sys-fs/zfs-2.4.0"]);

    // `depclean` & `why` respect `<eroot>`.
    let dc = Engine::depclean_loaded(&data.config, &data.vdb, &DepcleanRequest::default()).unwrap();
    assert_eq!(
        dc.remove.iter().map(|e| e.cpv.as_str()).collect::<Vec<_>>(),
        ["sys-fs/zfs-2.4.0"]
    );
    let w = why(&data.config, &data.vdb, "app-misc/prefixed").unwrap();
    assert_eq!(w.targets[0].direct_roots, [WhyRoot::Selected]);

    // 2. `eval_variable_set` evaluates VDB `*DEPEND` against each VDB pkg's active `USE`.
    let mut eco_var = EcoBuilder::new();
    eco_var.config.sets.configured_sets.insert(
        "rust-rebuild".into(),
        configured_set(
            "portage.sets.dbapi.VariableSet",
            &[
                ("variable", "BDEPEND"),
                ("includes", "dev-lang/rust dev-lang/rust-bin"),
                ("excludes_output", "dev-lang/rust dev-lang/rust-bin"),
            ],
        ),
    );
    eco_var
        .vdb("app-misc/with-rust-1.0")
        .iuse("rust")
        .use_flags(&["rust"])
        .bdepend("rust? ( dev-lang/rust )");
    eco_var.repo("app-misc/with-rust-1.0");
    eco_var
        .vdb("app-misc/without-rust-1.0")
        .iuse("rust")
        .bdepend("rust? ( dev-lang/rust )");
    eco_var.repo("app-misc/without-rust-1.0");
    eco_var
        .vdb("app-misc/neg-skip-1.0")
        .iuse("bootstrap")
        .use_flags(&["bootstrap"])
        .bdepend("!bootstrap? ( dev-lang/rust )");
    eco_var.repo("app-misc/neg-skip-1.0");
    let p_rust = Engine::resolve_loaded(&eco_var.build(), &req(&["@rust-rebuild"]));
    assert!(p_rust.is_resolved(), "{:?}", p_rust.conflict);
    assert_eq!(cpvs(&p_rust), ["app-misc/with-rust-1.0"]);

    // 3. Blocker inside `|| ( ... )` honors self-block exemption via real `owner_meta`.
    let mut eco_self = EcoBuilder::new();
    eco_self.repo("dev-libs/a-1.0");
    eco_self.repo("dev-libs/b-1.0");
    eco_self
        .repo("app-misc/selfblk-2.0")
        .rdepend("|| ( ( !app-misc/selfblk dev-libs/a ) dev-libs/b )");
    let p_self = Engine::resolve_loaded(&eco_self.build(), &req(&["app-misc/selfblk"]));
    assert!(p_self.is_resolved(), "{:?}", p_self.conflict);
    assert_eq!(cpvs(&p_self), ["dev-libs/a-1.0", "app-misc/selfblk-2.0"]);

    // 4. `profiles/updates` (`move` + `slotmove`) rewrites `@world` & VDB atoms cleanly.
    let mut eco_upd = EcoBuilder::new();
    eco_upd.config.updates = RepoUpdates {
        entries: RepoUpdates::parse_str(
            "move dev-libs/old-foo dev-libs/new-foo\nslotmove dev-libs/new-foo 0 1\n",
        ),
    };
    eco_upd.world(&["dev-libs/old-foo:0"]);
    eco_upd.vdb("dev-libs/old-foo-1.0").slot("0");
    eco_upd
        .vdb("app-misc/consumer-1.0")
        .rdepend("dev-libs/old-foo:0");
    eco_upd.repo("dev-libs/new-foo-2.0").slot("1");
    let upd_data = eco_upd.build();

    let mut r_upd = req(&["@world"]);
    r_upd.upgrade.update = true;
    r_upd.upgrade.deep = true;
    let p_upd = Engine::resolve_loaded(&upd_data, &r_upd);
    assert!(p_upd.is_resolved(), "{:?}", p_upd.conflict);
    assert_eq!(cpvs(&p_upd), ["dev-libs/new-foo-2.0"]);
    assert_eq!(p_upd.actions[0].change, ChangeKind::Upgrade);
    assert_eq!(
        p_upd.actions[0].old_cpv.as_deref(),
        Some("dev-libs/old-foo-1.0")
    );
    assert!(p_upd.actions[0].in_world);

    // Depclean protects moved/slotmoved `@world` package too.
    let dc_upd =
        Engine::depclean_loaded(&upd_data.config, &upd_data.vdb, &DepcleanRequest::default())
            .unwrap();
    assert_eq!(
        dc_upd
            .remove
            .iter()
            .map(|e| e.cpv.as_str())
            .collect::<Vec<_>>(),
        ["app-misc/consumer-1.0"]
    );
}
