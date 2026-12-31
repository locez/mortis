//! Pure-Rust (zero-Python) tests for demand-driven lazy overlay hydration
//! (`mortis-solver` Stage 1 BFS closure + Stage 2 safety-net re-solve).

mod common;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use common::{EcoBuilder, cpvs, req};
use mortis_plan::{ChangeKind, ResolveStatus};
use mortis_pms::{Cpv, parse_keywords};
use mortis_solver::{Engine, SolverConfig, SolverData};
use mortis_store::StoreError;
use mortis_store::cache::{EbuildHydrator, HydrateOutput, RepoPkg, UncachedEbuild};
use mortis_store::config::PortageConfig;

#[derive(Debug)]
struct MockHydrator {
    catalog: HashMap<String, RepoPkg>,
    item_warnings: HashMap<String, String>,
    fail_with: Option<String>,
    batches: Mutex<Vec<Vec<String>>>,
}

impl MockHydrator {
    fn new(packages: Vec<RepoPkg>) -> Self {
        let catalog = packages
            .into_iter()
            .map(|p| (p.cpv.to_string(), p))
            .collect();
        Self {
            catalog,
            item_warnings: HashMap::new(),
            fail_with: None,
            batches: Mutex::new(Vec::new()),
        }
    }

    fn failing(msg: &str) -> Self {
        Self {
            catalog: HashMap::new(),
            item_warnings: HashMap::new(),
            fail_with: Some(msg.to_owned()),
            batches: Mutex::new(Vec::new()),
        }
    }

    fn with_item_warning(mut self, cpv: &str, msg: &str) -> Self {
        self.item_warnings.insert(cpv.to_owned(), msg.to_owned());
        self
    }

    fn calls(&self) -> usize {
        self.batches.lock().unwrap().len()
    }

    fn hydrated_cpvs(&self) -> Vec<String> {
        self.batches
            .lock()
            .unwrap()
            .iter()
            .flatten()
            .cloned()
            .collect()
    }
}

impl EbuildHydrator for MockHydrator {
    fn hydrate(
        &self,
        _config: &PortageConfig,
        items: &[UncachedEbuild],
    ) -> Result<HydrateOutput, StoreError> {
        let batch_cpvs: Vec<String> = items.iter().map(|i| i.cpv.to_string()).collect();
        self.batches.lock().unwrap().push(batch_cpvs);

        if let Some(msg) = &self.fail_with {
            return Err(StoreError::Parse {
                what: "mock hydrator".to_owned(),
                line: None,
                reason: msg.clone(),
            });
        }

        let mut out = HydrateOutput::default();
        for item in items {
            let key = item.cpv.to_string();
            if let Some(w) = self.item_warnings.get(&key) {
                out.warnings.push(w.clone());
            }
            if let Some(pkg) = self.catalog.get(&key) {
                out.packages.push(pkg.clone());
            }
        }
        Ok(out)
    }
}

fn overlay_pkg(cpv_str: &str, rdepend: &str) -> RepoPkg {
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
        properties: String::new(),
        defined_phases: Vec::new(),
        description: String::new(),
        homepage: String::new(),
        ebuild_md5: None,
    }
}

fn register_uncached(data: &mut SolverData, repo: &str, cpv_str: &str) {
    let cpv: Cpv = cpv_str.parse().unwrap();
    let repo_loc = PathBuf::from(format!("/nonexistent/repo/{repo}"));
    let ebuild_path = repo_loc
        .join(&cpv.category)
        .join(&cpv.package)
        .join(format!("{}.ebuild", cpv.pf()));
    data.repos
        .uncached_by_cpn
        .entry(cpv.cpn())
        .or_default()
        .push(UncachedEbuild {
            repo: repo.into(),
            repo_location: repo_loc,
            cpv,
            ebuild_path,
        });
}

fn engine_with(hydrator: Arc<MockHydrator>) -> Engine {
    Engine::new(SolverConfig::default()).with_hydrator(hydrator)
}

#[test]
fn explicit_and_bare_uncached_target_hydrates_only_needed_package() {
    let build_data = || {
        let mut eco = EcoBuilder::new();
        eco.add_repo_cfg("locez", PathBuf::from("/nonexistent/repo/locez"), 50);
        let mut data = eco.build();
        register_uncached(&mut data, "locez", "app-portage/mortis-bin-0.2.0");
        register_uncached(&mut data, "locez", "app-misc/unrelated-1.0");
        data
    };

    for target in ["app-portage/mortis-bin", "mortis-bin", "mortis-bin::locez"] {
        let mut data = build_data();
        let hydrator = Arc::new(MockHydrator::new(vec![
            overlay_pkg("app-portage/mortis-bin-0.2.0", ""),
            overlay_pkg("app-misc/unrelated-1.0", ""),
        ]));
        let engine = engine_with(Arc::clone(&hydrator));
        let plan = engine.resolve_with_hydration(&mut data, &req(&[target]), 12);

        assert!(plan.is_resolved(), "target={target}: {:?}", plan.conflict);
        assert_eq!(cpvs(&plan), ["app-portage/mortis-bin-0.2.0"]);
        assert_eq!(hydrator.calls(), 1);
        assert_eq!(hydrator.hydrated_cpvs(), ["app-portage/mortis-bin-0.2.0"]);
        assert!(
            data.repos
                .has_uncached(&"app-misc/unrelated".parse().unwrap())
        );
        assert_eq!(plan.stats.repo_pkgs, 1);
        assert!(plan.stats.load_ms >= 12);
    }
}

#[test]
fn world_update_hydrates_installed_vdb_overlay_upgrade() {
    let mut eco = EcoBuilder::new();
    eco.add_repo_cfg("locez", PathBuf::from("/nonexistent/repo/locez"), 50);
    eco.vdb("app-misc/parent-1.0")
        .rdepend("dev-util/magpie-bin");
    eco.repo("app-misc/parent-1.0")
        .rdepend("dev-util/magpie-bin");
    eco.vdb("dev-util/magpie-bin-0.1.5893").repo_name("locez");
    eco.world(&["app-misc/parent"]);
    let mut data = eco.build();
    register_uncached(&mut data, "locez", "dev-util/magpie-bin-0.1.6465");
    register_uncached(&mut data, "locez", "app-misc/unused-9.9");

    let hydrator = Arc::new(MockHydrator::new(vec![
        overlay_pkg("dev-util/magpie-bin-0.1.6465", ""),
        overlay_pkg("app-misc/unused-9.9", ""),
    ]));
    let engine = engine_with(Arc::clone(&hydrator));

    let mut r = req(&["@world"]);
    r.upgrade.update = true;
    r.upgrade.deep = true;
    r.upgrade.newuse = true;
    let plan = engine.resolve_with_hydration(&mut data, &r, 5);

    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    assert_eq!(cpvs(&plan), ["dev-util/magpie-bin-0.1.6465"]);
    assert_eq!(plan.actions[0].change, ChangeKind::Upgrade);
    assert_eq!(hydrator.calls(), 1);
    assert_eq!(hydrator.hydrated_cpvs(), ["dev-util/magpie-bin-0.1.6465"]);
    assert!(data.repos.has_uncached(&"app-misc/unused".parse().unwrap()));
}

#[test]
fn transitive_overlay_dependency_closure_skips_unrelated_packages() {
    let mut eco = EcoBuilder::new();
    eco.add_repo_cfg("locez", PathBuf::from("/nonexistent/repo/locez"), 50);
    let mut data = eco.build();
    register_uncached(&mut data, "locez", "overlay/top-1.0");
    register_uncached(&mut data, "locez", "overlay/mid-1.0");
    register_uncached(&mut data, "locez", "overlay/unused-1.0");

    let hydrator = Arc::new(
        MockHydrator::new(vec![
            overlay_pkg("overlay/top-1.0", "amd64? ( overlay/mid )"),
            overlay_pkg("overlay/mid-1.0", ""),
            overlay_pkg("overlay/unused-1.0", ""),
        ])
        .with_item_warning("overlay/mid-1.0", "overlay/mid-1.0: synthetic qa note"),
    );
    let engine = engine_with(Arc::clone(&hydrator));

    let plan = engine.resolve_with_hydration(&mut data, &req(&["overlay/top"]), 0);
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    assert_eq!(cpvs(&plan), ["overlay/mid-1.0", "overlay/top-1.0"]);
    assert_eq!(hydrator.calls(), 2);
    assert_eq!(
        hydrator.hydrated_cpvs(),
        ["overlay/top-1.0", "overlay/mid-1.0"]
    );
    assert!(data.repos.has_uncached(&"overlay/unused".parse().unwrap()));
    assert!(
        plan.warnings
            .iter()
            .any(|w| w.contains("synthetic qa note")),
        "missing propagated hydrator warning: {:?}",
        plan.warnings
    );
}

#[test]
fn stage2_safety_net_catches_deep_cached_to_uncached_dependencies() {
    let mut eco = EcoBuilder::new();
    eco.add_repo_cfg("locez", PathBuf::from("/nonexistent/repo/locez"), 50);
    eco.repo("gentoo/app-1.0").rdepend("overlay/dep");
    let mut data = eco.build();
    register_uncached(&mut data, "locez", "overlay/dep-1.0");
    register_uncached(&mut data, "locez", "overlay/leaf-1.0");
    register_uncached(&mut data, "locez", "overlay/unrelated-1.0");

    let hydrator = Arc::new(MockHydrator::new(vec![
        overlay_pkg("overlay/dep-1.0", "overlay/leaf"),
        overlay_pkg("overlay/leaf-1.0", ""),
        overlay_pkg("overlay/unrelated-1.0", ""),
    ]));
    let engine = engine_with(Arc::clone(&hydrator));

    let plan = engine.resolve_with_hydration(&mut data, &req(&["gentoo/app"]), 0);
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    assert_eq!(
        cpvs(&plan),
        ["overlay/leaf-1.0", "overlay/dep-1.0", "gentoo/app-1.0"]
    );
    assert_eq!(hydrator.calls(), 2);
    assert_eq!(
        hydrator.hydrated_cpvs(),
        ["overlay/dep-1.0", "overlay/leaf-1.0"]
    );
    assert!(
        data.repos
            .has_uncached(&"overlay/unrelated".parse().unwrap())
    );
    assert_eq!(plan.stats.repo_pkgs, 3);

    // Also verify cached-older + uncached-newer dep discovered in Stage 2 re-solves to newer!
    let mut eco2 = EcoBuilder::new();
    eco2.add_repo_cfg("locez", PathBuf::from("/nonexistent/repo/locez"), 50);
    eco2.repo("gentoo/app-1.0").rdepend("overlay/dep");
    eco2.repo("overlay/dep-1.0").repo_name("locez");
    let mut data2 = eco2.build();
    register_uncached(&mut data2, "locez", "overlay/dep-2.0");

    let hydrator2 = Arc::new(MockHydrator::new(vec![overlay_pkg("overlay/dep-2.0", "")]));
    let plan2 = engine_with(Arc::clone(&hydrator2)).resolve_with_hydration(
        &mut data2,
        &req(&["gentoo/app"]),
        0,
    );
    assert!(plan2.is_resolved(), "{:?}", plan2.conflict);
    assert_eq!(cpvs(&plan2), ["overlay/dep-2.0", "gentoo/app-1.0"]);
    assert_eq!(hydrator2.calls(), 1);
}

#[test]
fn cached_target_with_unrelated_uncached_overlay_makes_zero_hydrator_calls() {
    let mut eco = EcoBuilder::new();
    eco.add_repo_cfg("locez", PathBuf::from("/nonexistent/repo/locez"), 50);
    eco.repo("gentoo/hello-1.0");
    let mut data = eco.build();
    register_uncached(&mut data, "locez", "overlay/unused-1.0");

    let hydrator = Arc::new(MockHydrator::new(vec![overlay_pkg(
        "overlay/unused-1.0",
        "",
    )]));
    let engine = engine_with(Arc::clone(&hydrator));

    let plan = engine.resolve_with_hydration(&mut data, &req(&["gentoo/hello"]), 0);
    assert!(plan.is_resolved(), "{:?}", plan.conflict);
    assert_eq!(cpvs(&plan), ["gentoo/hello-1.0"]);
    assert_eq!(hydrator.calls(), 0);
    assert_eq!(data.repos.uncached_len(), 1);
}

#[test]
fn hydrator_errors_degrade_cleanly_to_warnings_without_panicking() {
    // Stage 1 hydrator error (direct uncached target).
    let mut eco = EcoBuilder::new();
    eco.add_repo_cfg("locez", PathBuf::from("/nonexistent/repo/locez"), 50);
    let mut data = eco.build();
    register_uncached(&mut data, "locez", "overlay/broken-1.0");

    let hydrator = Arc::new(MockHydrator::failing("python3 unavailable"));
    let plan = engine_with(Arc::clone(&hydrator)).resolve_with_hydration(
        &mut data,
        &req(&["overlay/broken"]),
        0,
    );
    assert_eq!(plan.status, ResolveStatus::Unsat);
    assert_eq!(hydrator.calls(), 1);
    assert!(
        plan.warnings
            .iter()
            .any(|w| w.contains("overlay metadata hydration failed")
                && w.contains("python3 unavailable")),
        "expected hydration error warning, got {:?}",
        plan.warnings
    );

    // Stage 2 hydrator error (deep cached -> uncached dep).
    let mut eco2 = EcoBuilder::new();
    eco2.add_repo_cfg("locez", PathBuf::from("/nonexistent/repo/locez"), 50);
    eco2.repo("gentoo/app-1.0").rdepend("overlay/dep");
    let mut data2 = eco2.build();
    register_uncached(&mut data2, "locez", "overlay/dep-1.0");

    let hydrator2 = Arc::new(MockHydrator::failing("portage aux_get boom"));
    let plan2 = engine_with(Arc::clone(&hydrator2)).resolve_with_hydration(
        &mut data2,
        &req(&["gentoo/app"]),
        0,
    );
    assert_eq!(plan2.status, ResolveStatus::Unsat);
    assert_eq!(hydrator2.calls(), 1);
    assert!(
        plan2.warnings.iter().any(|w| {
            w.contains("overlay metadata hydration failed") && w.contains("portage aux_get boom")
        }),
        "expected Stage 2 hydration error warning, got {:?}",
        plan2.warnings
    );
}
