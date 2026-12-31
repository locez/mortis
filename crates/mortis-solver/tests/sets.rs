//! Pure-Rust (zero-Python) tests for native Portage package sets
//! (`@module-rebuild`, `@live-rebuild`, `@x11-module-rebuild`,
//! `@golang-rebuild`, `@rust-rebuild`, `@selected-packages`,
//! `@selected-sets`), on-demand [`SetPluginExpander`] fallback
//! (`@smart-live-rebuild` + overlay hydration + error path), and fuzzy set
//! suggestions.

mod common;

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use common::{EcoBuilder, cpvs, req};
use mortis_plan::{ChangeKind, DepcleanRequest, ResolveStatus};
use mortis_pms::{Cpv, parse_keywords};
use mortis_solver::{Engine, SolverConfig, SolverData};
use mortis_store::StoreError;
use mortis_store::cache::{EbuildHydrator, HydrateOutput, RepoPkg, UncachedEbuild};
use mortis_store::config::{ConfiguredSet, LoadOptions, PortageConfig, SetPluginExpander};
use mortis_store::vdb::load_vdb;

struct TempFsRoot(PathBuf);

impl TempFsRoot {
    fn new(tag: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "mortis-solver-sets-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn write(&self, rel: &str, content: &str) {
        let p = self.0.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, content).unwrap();
    }
}

impl Drop for TempFsRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn configured_set(class: &str, pairs: &[(&str, &str)]) -> ConfiguredSet {
    let fields: BTreeMap<String, String> = pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    ConfiguredSet {
        class: class.to_owned(),
        fields,
    }
}

#[derive(Debug)]
struct MockSetExpander {
    responses: HashMap<String, Result<Vec<String>, String>>,
    calls: Mutex<Vec<String>>,
}

impl MockSetExpander {
    fn new(
        responses: impl IntoIterator<Item = (&'static str, Result<Vec<String>, String>)>,
    ) -> Self {
        Self {
            responses: responses
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v))
                .collect(),
            calls: Mutex::new(Vec::new()),
        }
    }

    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
}

impl SetPluginExpander for MockSetExpander {
    fn expand_set(
        &self,
        _config_root: &Path,
        _root: &Path,
        set_name: &str,
    ) -> Result<Vec<String>, String> {
        let bare = set_name.trim().trim_start_matches('@').to_owned();
        self.calls.lock().unwrap().push(bare.clone());
        self.responses
            .get(&bare)
            .cloned()
            .unwrap_or_else(|| Err(format!("unexpected plugin call for '@{bare}'")))
    }
}

#[derive(Debug)]
struct MockHydrator {
    catalog: HashMap<String, RepoPkg>,
    hydrated: Mutex<Vec<String>>,
}

impl MockHydrator {
    fn new(packages: Vec<RepoPkg>) -> Self {
        Self {
            catalog: packages
                .into_iter()
                .map(|p| (p.cpv.to_string(), p))
                .collect(),
            hydrated: Mutex::new(Vec::new()),
        }
    }

    fn hydrated_cpvs(&self) -> Vec<String> {
        self.hydrated.lock().unwrap().clone()
    }
}

impl EbuildHydrator for MockHydrator {
    fn hydrate(
        &self,
        _config: &PortageConfig,
        items: &[UncachedEbuild],
    ) -> Result<HydrateOutput, StoreError> {
        let mut out = HydrateOutput::default();
        for item in items {
            let key = item.cpv.to_string();
            self.hydrated.lock().unwrap().push(key.clone());
            if let Some(pkg) = self.catalog.get(&key) {
                out.packages.push(pkg.clone());
            }
        }
        Ok(out)
    }
}

fn overlay_pkg(cpv_str: &str, rdepend: &str, properties: &str) -> RepoPkg {
    let cpv: Cpv = cpv_str.parse().unwrap();
    RepoPkg {
        cpn: cpv.cpn(),
        cpv,
        repo: "locez".into(),
        eapi: "8".into(),
        slot: "0".parse().unwrap(),
        keywords: parse_keywords("amd64").unwrap(),
        iuse: Vec::new(),
        depend: String::new(),
        rdepend: rdepend.into(),
        bdepend: String::new(),
        idepend: String::new(),
        pdepend: String::new(),
        src_uri: String::new(),
        license: "MIT".into(),
        required_use: String::new(),
        restrict: String::new(),
        properties: properties.into(),
        defined_phases: Vec::new(),
        description: String::new(),
        homepage: String::new(),
        ebuild_md5: None,
    }
}

#[test]
fn owner_set_module_rebuild_and_portage_conf_x11_module_rebuild() {
    let tmp = TempFsRoot::new("owner-sets");
    for (cat_pf, slot, contents) in [
        (
            "sys-fs/zfs-2.4.4",
            "0/7",
            "obj /lib/modules/6.12/zfs.ko 00000000000000000000000000000001 100\n",
        ),
        (
            "x11-drivers/nvidia-drivers-595.0",
            "0/595",
            concat!(
                "obj /usr/lib/modules/6.12/nvidia.ko 00000000000000000000000000000002 100\n",
                "obj /usr/lib64/xorg/modules/drivers/nvidia_drv.so 00000000000000000000000000000003 100\n",
            ),
        ),
        (
            "sys-kernel/gentoo-kernel-6.12.0",
            "6.12.0",
            concat!(
                "obj /usr/lib/modules/6.12.0/vmlinuz 00000000000000000000000000000004 100\n",
                "obj /usr/src/linux-6.12.0-gentoo/Makefile 00000000000000000000000000000005 100\n",
            ),
        ),
        (
            "sys-apps/systemd-257",
            "0",
            "obj /usr/lib/modules-load.d/base.conf 00000000000000000000000000000006 100\n",
        ),
        (
            "x11-base/xorg-server-21.1",
            "0",
            concat!(
                "obj /usr/bin/Xorg 00000000000000000000000000000007 100\n",
                "obj /usr/lib64/xorg/modules/libwfb.so 00000000000000000000000000000008 100\n",
            ),
        ),
    ] {
        tmp.write(&format!("var/db/pkg/{cat_pf}/SLOT"), &format!("{slot}\n"));
        tmp.write(
            &format!("var/db/pkg/{cat_pf}/USE"),
            "amd64 kernel_linux elibc_glibc\n",
        );
        tmp.write(&format!("var/db/pkg/{cat_pf}/CONTENTS"), contents);
    }

    let mut eco = EcoBuilder::new();
    eco.config.root = tmp.0.clone();
    eco.repo("sys-fs/zfs-2.4.4").slot("0/7");
    eco.repo("x11-drivers/nvidia-drivers-595.0").slot("0/595");
    eco.repo("sys-kernel/gentoo-kernel-6.12.0").slot("6.12.0");
    eco.repo("sys-apps/systemd-257");
    eco.repo("x11-base/xorg-server-21.1");

    let mut data = eco.build();
    data.vdb = load_vdb(&tmp.0).unwrap();

    let expander = Arc::new(MockSetExpander::new([]));
    let engine = Engine::new(SolverConfig::default()).with_set_expander(expander.clone());

    // Bare `@module-rebuild` reinstalls zfs + nvidia-drivers (merged-usr),
    // excludes gentoo-kernel (/usr/src/linux*) and systemd (/usr/lib/modules-load.d),
    // and never marks expanded set members as `@world`.
    let plan = engine.resolve_with_hydration(&mut data, &req(&["@module-rebuild"]), 0);
    assert_eq!(plan.status, ResolveStatus::Resolved, "{:?}", plan.conflict);
    assert_eq!(
        cpvs(&plan),
        ["sys-fs/zfs-2.4.4", "x11-drivers/nvidia-drivers-595.0"]
    );
    for a in &plan.actions {
        assert_eq!(a.change, ChangeKind::Reinstall);
        assert!(!a.in_world, "rebuild set must not add {} to @world", a.cpv);
    }

    // `-1` (`--oneshot`) still reinstalls both kernel module packages.
    let mut r_one = req(&["@module-rebuild"]);
    r_one.selection.oneshot = true;
    let plan_one = engine.resolve_with_hydration(&mut data, &r_one, 0);
    assert_eq!(
        cpvs(&plan_one),
        ["sys-fs/zfs-2.4.4", "x11-drivers/nvidia-drivers-595.0"]
    );

    // Selective `-uDN` / `-n` suppresses same-version reinstalls (matching `emerge -pvuDN`).
    let mut r_udn = req(&["@module-rebuild"]);
    r_udn.upgrade.update = true;
    r_udn.upgrade.deep = true;
    r_udn.upgrade.newuse = true;
    assert!(
        engine
            .resolve_with_hydration(&mut data, &r_udn, 0)
            .actions
            .is_empty()
    );
    let mut r_nr = req(&["@module-rebuild"]);
    r_nr.selection.noreplace = true;
    assert!(
        engine
            .resolve_with_hydration(&mut data, &r_nr, 0)
            .actions
            .is_empty()
    );

    // `portage.conf` OwnerSet `@x11-module-rebuild` matches nvidia-drivers and excludes xorg-server.
    let plan_x11 = engine.resolve_with_hydration(&mut data, &req(&["@x11-module-rebuild"]), 0);
    assert_eq!(plan_x11.status, ResolveStatus::Resolved);
    assert_eq!(cpvs(&plan_x11), ["x11-drivers/nvidia-drivers-595.0"]);

    // Pure-Rust OwnerSet evaluation must never invoke the Python plugin expander.
    assert!(expander.calls().is_empty(), "{:?}", expander.calls());
}

#[test]
fn variable_set_live_xorg_golang_rust_and_custom_excludes() {
    let mut eco = EcoBuilder::new();
    // Override x11-module-rebuild with xorg.conf's `VariableSet(CATEGORY=x11-drivers)`.
    eco.config.sets.configured_sets.insert(
        "x11-module-rebuild".into(),
        configured_set(
            "portage.sets.dbapi.VariableSet",
            &[("variable", "CATEGORY"), ("includes", "x11-drivers")],
        ),
    );
    // Custom VariableSet exercising `excludes` within `RDEPEND`.
    eco.config.sets.configured_sets.insert(
        "ssl-no-legacy".into(),
        configured_set(
            "portage.sets.dbapi.VariableSet",
            &[
                ("variable", "RDEPEND"),
                ("includes", "dev-libs/openssl"),
                ("excludes", "dev-libs/legacy-ssl"),
            ],
        ),
    );

    eco.vdb("app-misc/live-app-9999").properties("live");
    eco.repo("app-misc/live-app-9999").properties("live");
    eco.vdb("app-misc/normal-1.0").properties("interactive");
    eco.repo("app-misc/normal-1.0");

    eco.vdb("x11-drivers/xf86-video-amdgpu-25.0");
    eco.repo("x11-drivers/xf86-video-amdgpu-25.0");
    eco.vdb("x11-base/xorg-server-21.1");
    eco.repo("x11-base/xorg-server-21.1");

    // Go packages: `go` and `go-bootstrap` excluded via `excludes_output`;
    // `gobject` depends on `go-bootstrap` (must NOT match `dev-lang/go`).
    eco.vdb("dev-lang/go-1.24.0")
        .bdepend("dev-lang/go-bootstrap");
    eco.repo("dev-lang/go-1.24.0");
    eco.vdb("dev-lang/go-bootstrap-1.22.0")
        .bdepend("dev-lang/go");
    eco.repo("dev-lang/go-bootstrap-1.22.0");
    eco.vdb("app-admin/helm-4.0")
        .bdepend(">=dev-lang/go-1.23:0/1.23");
    eco.repo("app-admin/helm-4.0");
    eco.vdb("dev-libs/gobject-1.0")
        .bdepend("dev-lang/go-bootstrap dev-lang/gobject-introspection");
    eco.repo("dev-libs/gobject-1.0");

    // Rust packages: `rust` and `rust-bin` excluded via `excludes_output`;
    // `rust-common` must NOT match `dev-lang/rust`.
    eco.vdb("dev-lang/rust-1.85.0").bdepend("dev-lang/rust-bin");
    eco.repo("dev-lang/rust-1.85.0");
    eco.vdb("dev-lang/rust-bin-1.85.0").bdepend("dev-lang/rust");
    eco.repo("dev-lang/rust-bin-1.85.0");
    eco.vdb("sys-apps/ripgrep-15.0")
        .bdepend("|| ( >=dev-lang/rust-1.80:stable >=dev-lang/rust-bin-1.80 )");
    eco.repo("sys-apps/ripgrep-15.0");
    eco.vdb("app-misc/bin-rust-app-1.0")
        .bdepend("dev-lang/rust-bin:stable/1.85");
    eco.repo("app-misc/bin-rust-app-1.0");
    eco.vdb("app-misc/not-rust-1.0")
        .bdepend("dev-lang/rust-common");
    eco.repo("app-misc/not-rust-1.0");

    // Custom `RDEPEND` excludes test.
    eco.vdb("dev-libs/openssl-3.0");
    eco.vdb("dev-libs/legacy-ssl-1.0");
    eco.vdb("net-misc/modern-1.0")
        .rdepend(">=dev-libs/openssl-3.0:0/3=");
    eco.repo("net-misc/modern-1.0");
    eco.vdb("net-misc/hybrid-1.0")
        .rdepend("dev-libs/legacy-ssl dev-libs/openssl");
    eco.repo("net-misc/hybrid-1.0");

    let mut data = eco.build();
    let expander = Arc::new(MockSetExpander::new([]));
    let engine = Engine::new(SolverConfig::default()).with_set_expander(expander.clone());

    assert_eq!(
        cpvs(&engine.resolve_with_hydration(&mut data, &req(&["@live-rebuild"]), 0)),
        ["app-misc/live-app-9999"]
    );
    assert_eq!(
        cpvs(&engine.resolve_with_hydration(&mut data, &req(&["@x11-module-rebuild"]), 0)),
        ["x11-drivers/xf86-video-amdgpu-25.0"]
    );
    assert_eq!(
        cpvs(&engine.resolve_with_hydration(&mut data, &req(&["@golang-rebuild"]), 0)),
        ["app-admin/helm-4.0"]
    );
    assert_eq!(
        cpvs(&engine.resolve_with_hydration(&mut data, &req(&["@rust-rebuild"]), 0)),
        ["app-misc/bin-rust-app-1.0", "sys-apps/ripgrep-15.0"]
    );
    assert_eq!(
        cpvs(&engine.resolve_with_hydration(&mut data, &req(&["@ssl-no-legacy"]), 0)),
        ["net-misc/modern-1.0"]
    );

    // Selective `-uDN` on `@live-rebuild` produces 0 actions when up to date.
    let mut r_udn = req(&["@live-rebuild"]);
    r_udn.upgrade.update = true;
    r_udn.upgrade.deep = true;
    r_udn.upgrade.newuse = true;
    assert!(
        engine
            .resolve_with_hydration(&mut data, &r_udn, 0)
            .actions
            .is_empty()
    );
    assert!(expander.calls().is_empty(), "{:?}", expander.calls());
}

#[test]
fn selected_packages_selected_sets_and_depclean_native_set() {
    let tmp = TempFsRoot::new("selected-sets");
    tmp.write("usr/share/portage/config/repos.conf", "");
    tmp.write("usr/share/portage/config/sets/portage.conf", "");
    tmp.write("var/lib/portage/world", "app-misc/world-pkg\n");
    tmp.write("var/lib/portage/world_sets", "@desktop\n");
    tmp.write("etc/portage/sets/desktop", "app-misc/set-pkg\n");

    let mut cfg = PortageConfig::load(&LoadOptions {
        config_root: tmp.0.clone(),
        root: tmp.0.clone(),
        ..Default::default()
    })
    .unwrap();
    cfg.vars.insert("ARCH".into(), "amd64".into());
    cfg.vars.insert("ACCEPT_KEYWORDS".into(), "amd64".into());
    cfg.vars.insert("ACCEPT_LICENSE".into(), "*".into());
    cfg.sets.system.push("sys-apps/base-sys".into());

    let mut eco = EcoBuilder::new();
    eco.config = cfg;
    eco.vdb("sys-apps/base-sys-1.0");
    eco.repo("sys-apps/base-sys-2.0");
    eco.vdb("app-misc/world-pkg-1.0");
    eco.repo("app-misc/world-pkg-2.0");
    eco.vdb("app-misc/set-pkg-1.0");
    eco.repo("app-misc/set-pkg-2.0");
    eco.vdb("app-misc/live-orphan-9999").properties("live");
    let data = eco.build();

    let mut r_pkgs = req(&["@selected-packages"]);
    r_pkgs.upgrade.update = true;
    assert_eq!(
        cpvs(&Engine::resolve_loaded(&data, &r_pkgs)),
        ["app-misc/world-pkg-2.0"]
    );

    let mut r_sets = req(&["@selected-sets"]);
    r_sets.upgrade.update = true;
    assert_eq!(
        cpvs(&Engine::resolve_loaded(&data, &r_sets)),
        ["app-misc/set-pkg-2.0"]
    );

    let mut r_sel = req(&["@selected"]);
    r_sel.upgrade.update = true;
    assert_eq!(
        cpvs(&Engine::resolve_loaded(&data, &r_sel)),
        ["app-misc/set-pkg-2.0", "app-misc/world-pkg-2.0"]
    );

    // Depclean expands native `@live-rebuild` in pure Rust too.
    let dc = Engine::depclean_loaded(
        &data.config,
        &data.vdb,
        &DepcleanRequest {
            targets: vec!["@live-rebuild".into()],
            ..Default::default()
        },
    )
    .unwrap();
    let removed: Vec<&str> = dc.remove.iter().map(|e| e.cpv.as_str()).collect();
    assert_eq!(removed, ["app-misc/live-orphan-9999"]);
}

#[test]
fn plugin_set_hydrates_overlay_caches_once_and_surfaces_errors() {
    let mut eco = EcoBuilder::new();
    eco.add_repo_cfg("locez", PathBuf::from("/var/db/repos/locez"), 50);
    eco.config.sets.configured_sets.insert(
        "smart-live-rebuild".into(),
        configured_set("smartliverebuild.sets.SmartLiveRebuildSet", &[]),
    );
    eco.config.sets.configured_sets.insert(
        "empty-plugin".into(),
        configured_set("example.EmptyPluginSet", &[]),
    );
    eco.config.sets.configured_sets.insert(
        "broken-plugin".into(),
        configured_set("example.BrokenPluginSet", &[]),
    );
    eco.config.sets.configured_sets.insert(
        "deprecated-live-rebuild".into(),
        configured_set(
            "portage.sets.dbapi.VariableSet",
            &[("variable", "INHERITED"), ("includes", "git-r3")],
        ),
    );

    eco.vdb("app-misc/bilihud-9999")
        .repo_name("locez")
        .properties("live");
    eco.world(&["app-misc/stable"]);
    eco.vdb("app-misc/stable-1.0");
    eco.repo("app-misc/stable-1.0");

    let mut data: SolverData = eco.build();
    // Register uncached overlay ebuilds (NOT yet in `data.repos.packages`).
    let bilihud = overlay_pkg("app-misc/bilihud-9999", "dev-libs/overlay-dep", "live");
    let dep = overlay_pkg("dev-libs/overlay-dep-1.0", "", "");
    for pkg in [&bilihud, &dep] {
        data.repos
            .uncached_by_cpn
            .entry(pkg.cpn.clone())
            .or_default()
            .push(UncachedEbuild {
                cpv: pkg.cpv.clone(),
                repo: "locez".into(),
                repo_location: PathBuf::from("/var/db/repos/locez"),
                ebuild_path: PathBuf::from(format!("/var/db/repos/locez/{}.ebuild", pkg.cpv)),
            });
    }

    let hydrator = Arc::new(MockHydrator::new(vec![bilihud, dep]));
    let expander = Arc::new(MockSetExpander::new([
        (
            "smart-live-rebuild",
            Ok(vec!["app-misc/bilihud:0".to_owned()]),
        ),
        ("empty-plugin", Ok(Vec::new())),
        (
            "broken-plugin",
            Err("RuntimeError: git ls-remote failed (network offline)".to_owned()),
        ),
        (
            "deprecated-live-rebuild",
            Ok(vec!["app-misc/bilihud:0".to_owned()]),
        ),
    ]));
    let engine = Engine::new(SolverConfig::default())
        .with_hydrator(hydrator.clone())
        .with_set_expander(expander.clone());

    // 1. Native sets (`@world`) never invoke the plugin expander.
    let mut r_world = req(&["@world"]);
    r_world.upgrade.update = true;
    let p_world = engine.resolve_with_hydration(&mut data, &r_world, 0);
    assert_eq!(p_world.status, ResolveStatus::Resolved);
    assert!(expander.calls().is_empty());

    // 2. `@smart-live-rebuild` invokes the plugin ONCE (cached across Stage 1
    //    hydration + Stage 2 SAT solve) and hydrates both the 9999 ebuild and
    //    its transitive uncached overlay dependency!
    let p_smart = engine.resolve_with_hydration(&mut data, &req(&["@smart-live-rebuild"]), 0);
    assert_eq!(
        p_smart.status,
        ResolveStatus::Resolved,
        "{:?}",
        p_smart.conflict
    );
    assert_eq!(
        cpvs(&p_smart),
        ["dev-libs/overlay-dep-1.0", "app-misc/bilihud-9999"]
    );
    let bilihud_act = p_smart
        .actions
        .iter()
        .find(|a| a.cpv == "app-misc/bilihud-9999")
        .unwrap();
    assert_eq!(bilihud_act.change, ChangeKind::Reinstall);
    assert!(!bilihud_act.in_world);
    assert_eq!(expander.calls(), ["smart-live-rebuild"]);
    let hydrated = hydrator.hydrated_cpvs();
    assert!(hydrated.contains(&"app-misc/bilihud-9999".to_owned()));
    assert!(hydrated.contains(&"dev-libs/overlay-dep-1.0".to_owned()));

    // 3. Empty plugin expansion resolves cleanly with 0 actions.
    let p_empty = engine.resolve_with_hydration(&mut data, &req(&["@empty-plugin"]), 0);
    assert_eq!(p_empty.status, ResolveStatus::Resolved);
    assert!(p_empty.actions.is_empty());

    // 4. Failing plugin returns a clear UNSAT conflict report without panicking.
    let p_err = engine.resolve_with_hydration(&mut data, &req(&["@broken-plugin"]), 0);
    assert_eq!(p_err.status, ResolveStatus::Unsat);
    let conflict = p_err.conflict.as_ref().expect("expected conflict report");
    assert!(
        conflict
            .summary
            .contains("failed to expand package set '@broken-plugin'"),
        "{conflict:?}"
    );
    assert!(
        conflict.explanation.contains("git ls-remote failed"),
        "{conflict:?}"
    );

    // 5. VariableSet referencing an uncached VDB variable (`INHERITED`) falls
    //    back cleanly to the plugin expander.
    let p_dep_live =
        engine.resolve_with_hydration(&mut data, &req(&["@deprecated-live-rebuild"]), 0);
    assert_eq!(p_dep_live.status, ResolveStatus::Resolved);
    assert_eq!(
        cpvs(&p_dep_live),
        ["dev-libs/overlay-dep-1.0", "app-misc/bilihud-9999"]
    );
}

#[test]
fn fuzzy_set_suggestions_include_native_and_configured_sets() {
    let mut eco = EcoBuilder::new();
    eco.config.sets.configured_sets.insert(
        "smart-live-rebuild".into(),
        configured_set("smartliverebuild.sets.SmartLiveRebuildSet", &[]),
    );
    let data = eco.build();

    let bad_mod = Engine::resolve_loaded(&data, &req(&["@modul-rebuild"]));
    assert_eq!(bad_mod.status, ResolveStatus::Unsat);
    let c_mod = bad_mod.conflict.as_ref().unwrap();
    assert!(
        c_mod.hints.iter().any(|h| h.contains("@module-rebuild")),
        "{c_mod:?}"
    );

    let bad_smart = Engine::resolve_loaded(&data, &req(&["@smart-live-rebuld"]));
    assert_eq!(bad_smart.status, ResolveStatus::Unsat);
    let c_smart = bad_smart.conflict.as_ref().unwrap();
    assert!(
        c_smart
            .hints
            .iter()
            .any(|h| h.contains("@smart-live-rebuild")),
        "{c_smart:?}"
    );

    let bad_rust = Engine::resolve_loaded(&data, &req(&["@rust-rebuld"]));
    assert_eq!(bad_rust.status, ResolveStatus::Unsat);
    let c_rust = bad_rust.conflict.as_ref().unwrap();
    assert!(
        c_rust.hints.iter().any(|h| h.contains("@rust-rebuild")),
        "{c_rust:?}"
    );
}

#[test]
fn module_rebuild_owner_set_resolves_prefix_eroot_contents() {
    let dir = std::env::temp_dir().join(format!("mortis-sets-prefix-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let root = dir.join("sys");
    let eroot = root.join("opt/gentoo");
    let vdb_pkg = eroot.join("var/db/pkg/sys-fs/zfs-2.4.4");
    fs::create_dir_all(&vdb_pkg).unwrap();
    fs::write(vdb_pkg.join("SLOT"), "0\n").unwrap();
    fs::write(
        vdb_pkg.join("CONTENTS"),
        "obj /opt/gentoo/usr/lib/modules/6.12/zfs.ko 00000000000000000000000000000001 100\n",
    )
    .unwrap();

    let mut eco = EcoBuilder::new();
    eco.config.root = root;
    eco.config.eprefix = "/opt/gentoo".into();
    eco.vdb("sys-fs/zfs-2.4.4");
    eco.repo("sys-fs/zfs-2.4.4");
    let data = eco.build();

    let plan = Engine::resolve_loaded(&data, &req(&["@module-rebuild"]));
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    assert_eq!(cpvs(&plan), ["sys-fs/zfs-2.4.4"]);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn preserved_rebuild_resolves_elf_consumers_not_providers_and_honors_shadow_and_live_providers() {
    use mortis_store::config::PreservedLib;
    use std::os::unix::fs::symlink;

    let tmp = TempFsRoot::new("preserved-rebuild-elf");
    tmp.write("etc/ld.so.conf", "/usr/lib64\n");

    // Preserved libraries on disk:
    // - `/usr/lib64/libplib.so.1`: active preserved library consumed by `app-misc/plib-consumer`
    // - `/usr/lib64/libchain.so.1`: another preserved library (whose own ELF entry must NOT cause
    //   a spurious rebuild of its provider when it links `libplib.so.1`)
    // - `/usr/lib64/libshadow.so.1.0` (DT_SONAME = libshadow.so.1) shadowed by a live symlink
    //   `libshadow.so.1 -> libshadow.so.1.1` (different inode)
    // - `/opt/priv/lib/libpriv.so.1`: private dir reached via consumer `$ORIGIN/../lib` DT_RUNPATH
    let write_so = |rel: &str, soname: &str| {
        let p = tmp.0.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, common::build_minimal_elf64_so(soname)).unwrap();
    };
    write_so("usr/lib64/libplib.so.1", "libplib.so.1");
    write_so("usr/lib64/libchain.so.1", "libchain.so.1");
    write_so("usr/lib64/libshadow.so.1.0", "libshadow.so.1");
    write_so("usr/lib64/libshadow.so.1.1", "libshadow.so.1");
    symlink("libshadow.so.1.1", tmp.0.join("usr/lib64/libshadow.so.1")).unwrap();
    write_so("opt/priv/lib/libpriv.so.1", "libpriv.so.1");

    // VDB packages:
    // 1. `dev-libs/plib-lib-2.0`: upgraded provider (must NOT be rebuilt!)
    tmp.write(
        "var/db/pkg/dev-libs/plib-lib-2.0/NEEDED.ELF.2",
        "X86_64;/usr/lib64/libplib.so.2;libplib.so.2;;libc.so.6;x86_64\n",
    );
    // 2. `dev-libs/chain-lib-2.0`: lists a preserved lib path in NEEDED.ELF.2 linking `libplib.so.1`
    //    -> Portage excludes preserved paths themselves from consumers!
    tmp.write(
        "var/db/pkg/dev-libs/chain-lib-2.0/NEEDED.ELF.2",
        "X86_64;/usr/lib64/libchain.so.1;libchain.so.1;;libplib.so.1;x86_64\n",
    );
    // 3. `app-misc/plib-consumer-1.0`: true unsatisfied consumer of `libplib.so.1` -> MUST rebuild!
    tmp.write(
        "var/db/pkg/app-misc/plib-consumer-1.0/NEEDED.ELF.2",
        "X86_64;/usr/bin/plib-consumer;;;libplib.so.1,libc.so.6;x86_64\n",
    );
    // 4. `app-misc/shadow-consumer-1.0`: links `libshadow.so.1`, which is shadowed by `1.1` -> skip!
    tmp.write(
        "var/db/pkg/app-misc/shadow-consumer-1.0/NEEDED.ELF.2",
        "X86_64;/usr/bin/shadow-consumer;;;libshadow.so.1;x86_64\n",
    );
    // 5. `app-misc/rpath-consumer-1.0`: links `/opt/priv/lib/libpriv.so.1` via `$ORIGIN/../lib` -> rebuild!
    tmp.write(
        "var/db/pkg/app-misc/rpath-consumer-1.0/NEEDED.ELF.2",
        "X86_64;/opt/priv/bin/tool;;$ORIGIN/../lib;libpriv.so.1;x86_64\n",
    );

    let build_eco = |with_compat: bool| {
        let mut eco = EcoBuilder::new();
        eco.config.root = tmp.0.clone();
        eco.config.sets.preserved_rebuild = vec![
            PreservedLib {
                key: "dev-libs/plib-lib:0".into(),
                cpv: "dev-libs/plib-lib-1.0".into(),
                counter: "1".into(),
                paths: vec![
                    "/usr/lib64/libplib.so.1".into(),
                    "/usr/lib64/libmissing.so.1".into(),
                ],
            },
            PreservedLib {
                key: "dev-libs/chain-lib:0".into(),
                cpv: "dev-libs/chain-lib-1.0".into(),
                counter: "2".into(),
                paths: vec!["/usr/lib64/libchain.so.1".into()],
            },
            PreservedLib {
                key: "dev-libs/shadow-lib:0".into(),
                cpv: "dev-libs/shadow-lib-1.0".into(),
                counter: "3".into(),
                paths: vec!["/usr/lib64/libshadow.so.1.0".into()],
            },
            PreservedLib {
                key: "dev-libs/priv-lib:0".into(),
                cpv: "dev-libs/priv-lib-1.0".into(),
                counter: "4".into(),
                paths: vec!["/opt/priv/lib/libpriv.so.1".into()],
            },
        ];
        for c in [
            "dev-libs/plib-lib-2.0",
            "dev-libs/chain-lib-2.0",
            "app-misc/plib-consumer-1.0",
            "app-misc/shadow-consumer-1.0",
            "app-misc/rpath-consumer-1.0",
        ] {
            eco.vdb(c);
            eco.repo(c);
        }
        if with_compat {
            eco.vdb("dev-libs/compat-plib-1.0");
            eco.repo("dev-libs/compat-plib-1.0");
        }
        eco.build()
    };

    let plan = Engine::resolve_loaded(&build_eco(false), &req(&["@preserved-rebuild"]));
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    assert_eq!(
        cpvs(&plan),
        ["app-misc/plib-consumer-1.0", "app-misc/rpath-consumer-1.0"]
    );
    assert!(
        plan.actions
            .iter()
            .all(|a| a.change == ChangeKind::Reinstall),
        "{:?}",
        plan.actions
    );

    // Adding a live non-preserved VDB provider of `(x86_64, libplib.so.1)` in
    // `/usr/lib64` satisfies `plib-consumer` (`greedy=False`), leaving only `rpath-consumer`.
    tmp.write(
        "var/db/pkg/dev-libs/compat-plib-1.0/NEEDED.ELF.2",
        "X86_64;/usr/lib64/libplib.so.1.compat;libplib.so.1;;libc.so.6;x86_64\n",
    );
    let plan_live = Engine::resolve_loaded(&build_eco(true), &req(&["@preserved-rebuild"]));
    assert!(plan_live.is_resolved(), "{:?}", plan_live.conflict);
    assert_eq!(cpvs(&plan_live), ["app-misc/rpath-consumer-1.0"]);

    // Gentoo Prefix (`EPREFIX=/opt/gentoo`) consumer resolution.
    let pfx = TempFsRoot::new("preserved-rebuild-prefix");
    let pfx_so = pfx.0.join("opt/gentoo/usr/lib64/libplib.so.1");
    fs::create_dir_all(pfx_so.parent().unwrap()).unwrap();
    fs::write(&pfx_so, common::build_minimal_elf64_so("libplib.so.1")).unwrap();
    pfx.write(
        "opt/gentoo/var/db/pkg/app-misc/pfx-app-1.0/NEEDED.ELF.2",
        "X86_64;/opt/gentoo/usr/bin/pfx-app;;;libplib.so.1;x86_64\n",
    );
    let mut eco_pfx = EcoBuilder::new();
    eco_pfx.config.root = pfx.0.clone();
    eco_pfx.config.eprefix = "/opt/gentoo".into();
    eco_pfx.config.sets.preserved_rebuild.push(PreservedLib {
        key: "dev-libs/plib:0".into(),
        cpv: "dev-libs/plib-1.0".into(),
        counter: "1".into(),
        paths: vec!["/opt/gentoo/usr/lib64/libplib.so.1".into()],
    });
    eco_pfx.vdb("app-misc/pfx-app-1.0");
    eco_pfx.repo("app-misc/pfx-app-1.0");
    let plan_pfx = Engine::resolve_loaded(&eco_pfx.build(), &req(&["@preserved-rebuild"]));
    assert!(plan_pfx.is_resolved(), "{:?}", plan_pfx.conflict);
    assert_eq!(cpvs(&plan_pfx), ["app-misc/pfx-app-1.0"]);
}
