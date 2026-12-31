//! Post-Phase-1 distfile download-size enrichment over final selected ebuilds.
//!
//! Keeps Phase-1 resolution (`resolve(&ResolveSnapshot, &ResolveRequest)`) 100%
//! free of `Manifest` / `$DISTDIR` filesystem I/O while allowing live Phase-2
//! callers (`Engine::resolve_with_hydration`, `Engine::resolve_loaded`, CLI)
//! to compute missing distfile sizes only for the final selected `Ebuild`s.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use mortis_plan::{ActionKind, ResolvePlan};
use mortis_pms::{Cpn, Cpv};
use mortis_store::cache::RepoIndex;
use mortis_store::config::PortageConfig;
use mortis_store::use_eval::{PkgMeta, UseEvaluator};

/// Enriches `ActionKind::Ebuild` actions in `plan` with estimated missing
/// distfile download sizes by reading `Manifest` files and checking
/// `config.distdir` ONLY for the final selected ebuilds.
///
/// Remote `ActionKind::Binpkg` download sizes are already populated purely in
/// Phase 1 from `ResolveSnapshot::binpkgs` and are left untouched.
pub fn enrich_plan_download_sizes(
    plan: &mut ResolvePlan,
    config: &PortageConfig,
    repos: &RepoIndex,
) {
    if !plan.actions.iter().any(|a| a.kind == ActionKind::Ebuild) {
        return;
    }

    let evaluator = UseEvaluator::new(config);
    let ro_distdirs = config.effective_ro_distdirs();
    let mut manifest_sizes: HashMap<(String, Cpn), BTreeMap<String, u64>> = HashMap::new();

    for action in &mut plan.actions {
        if action.kind != ActionKind::Ebuild {
            continue;
        }
        let Ok(cpv) = action.cpv.parse::<Cpv>() else {
            continue;
        };
        let Some(pkg) = repos
            .find(&cpv, action.repo.as_deref())
            .or_else(|| repos.find(&cpv, None))
        else {
            continue;
        };
        if pkg.src_uri.trim().is_empty() {
            action.download_size = 0;
            continue;
        }
        let Ok(expr) = pkg.parse_src_uri() else {
            action.download_size = 0;
            continue;
        };

        let eff_use = evaluator.eval_use(&PkgMeta::from(pkg));
        let mut filenames = BTreeSet::new();
        crate::fetch_bridge::collect_src_uri_filenames(&expr, &eff_use.enabled, &mut filenames);
        if filenames.is_empty() {
            action.download_size = 0;
            continue;
        }

        let key = (pkg.repo.clone(), pkg.cpn.clone());
        let sizes = manifest_sizes.entry(key).or_insert_with(|| {
            let Some(repo_cfg) = config.repos.iter().find(|r| r.name == pkg.repo) else {
                return BTreeMap::new();
            };
            let path = repo_cfg
                .location
                .join(&pkg.cpn.category)
                .join(&pkg.cpn.package)
                .join("Manifest");
            mortis_store::manifest::load_manifest(&path)
                .unwrap_or_default()
                .into_iter()
                .map(|d| (d.filename, d.size))
                .collect()
        });

        action.download_size = filenames
            .into_iter()
            .filter(|name| {
                !config.distdir.join(name).is_file()
                    && !ro_distdirs.iter().any(|dir| dir.join(name).is_file())
            })
            .filter_map(|name| sizes.get(&name).copied())
            .sum();
    }
}
