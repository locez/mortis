//! Demand-driven lazy overlay metadata hydration and `_md5_` freshness
//! validation for `mortis-solver`.
//!
//! Avoids evaluating uncached/stale `.ebuild` files unless they are reachable
//! from the current [`ResolveRequest`] targets, installed VDB update
//! candidates, transitive dependencies of hydrated/refreshed packages
//! (Stage 1), or deep cached->uncached / unvalidated dependencies touched
//! during SAT resolution (Stage 2 safety net).

use std::collections::{BTreeSet, HashSet};
use std::fs;

use mortis_plan::ResolveRequest;
use mortis_pms::{Cpn, DepAtom, DepExpr, parse_dep_expr};
use mortis_store::cache::{EbuildHydrator, RepoPkg, load_configured_categories};

use crate::provider::SolverData;
use crate::sets::{ExpandedSet, SetExpansionCache, expand_set};
use crate::target::parse_bare_template;
use crate::updates::{ScopedUpdates, rewrite_dep_expr};

/// Maximum BFS expansion rounds per hydration closure call.
pub(crate) const MAX_HYDRATE_ROUNDS: usize = 8;

/// Maximum Stage 2 solve->hydrate re-solve passes for deep cached->uncached
/// or stale `_md5_` dependencies.
pub(crate) const MAX_RESOLVE_HYDRATE_PASSES: usize = 4;

/// Summary of one demand-driven validation & hydration closure pass.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HydrateSummary {
    /// Total number of `RepoPkg` entries refreshed from `/var/cache/edb/dep`
    /// or hydrated and inserted into `data.repos`.
    pub(crate) updated: usize,
    /// Whether any new warnings were appended to `data.repos.warnings`.
    pub(crate) added_warnings: bool,
}

fn needs_work(data: &SolverData, cpn: &Cpn) -> bool {
    data.repos.has_uncached(cpn) || data.repos.has_unvalidated_md5(cpn)
}

/// Stage 1: collects initial seed [`Cpn`]s (uncached overlays or unvalidated
/// `_md5_` entries) referenced by `request.targets` (sets, explicit atoms,
/// bare package names) and, when upgrade/traversal flags are active, by
/// installed VDB packages.
pub(crate) fn collect_initial_seeds(
    data: &SolverData,
    request: &ResolveRequest,
    set_cache: &mut SetExpansionCache<'_>,
) -> BTreeSet<Cpn> {
    let mut seeds = BTreeSet::new();
    if data.repos.uncached_by_cpn.is_empty() && !data.repos.has_md5_entries() {
        return seeds;
    }

    let updates = ScopedUpdates::from_config(&data.config);
    let mut visited_sets = HashSet::new();
    let mut expanded = ExpandedSet::default();
    let mut configured_cats: Option<Option<BTreeSet<String>>> = None;
    for raw in &request.targets {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(set_name) = trimmed.strip_prefix('@') {
            // Errors (unknown set or plugin failure) are cached and reported
            // cleanly during Stage A `build_root_requirements`.
            let _ = expand_set(
                &data.config,
                &data.vdb,
                set_name,
                &mut visited_sets,
                set_cache,
                false,
                &mut expanded,
            );
        } else {
            add_atom_or_bare_seed(data, &updates, trimmed, &mut configured_cats, &mut seeds);
        }
    }
    for atom in expanded.atoms {
        if needs_work(data, &atom.cpn) {
            seeds.insert(atom.cpn);
        }
    }

    if request.upgrade.update
        || request.upgrade.deep
        || request.upgrade.newuse
        || request.upgrade.newrepo
        || request.upgrade.changed_use
        || request.upgrade.changed_deps
        || request.upgrade.changed_slot
        || request.upgrade.empty_tree
    {
        for vdb in &data.vdb.packages {
            let repo = (!vdb.repo.is_empty()).then_some(vdb.repo.as_str());
            let eff_cpn = updates.for_repo(repo).rewrite_cpn(&vdb.cpn);
            if needs_work(data, &eff_cpn) {
                seeds.insert(eff_cpn);
            }
        }
    }

    seeds
}

/// Runs a bounded BFS validation + hydration closure starting from `initial`,
/// checking `_md5_` freshness against on-disk `.ebuild` files, invoking
/// `hydrator` in batched calls for uncached/stale ebuilds, and scanning
/// hydrated dependency strings for further pending packages.
pub(crate) fn hydrate_closure(
    data: &mut SolverData,
    hydrator: &dyn EbuildHydrator,
    mut pending: BTreeSet<Cpn>,
) -> HydrateSummary {
    let mut summary = HydrateSummary::default();
    if pending.is_empty()
        || (data.repos.uncached_by_cpn.is_empty() && !data.repos.has_md5_entries())
    {
        return summary;
    }

    let updates = ScopedUpdates::from_config(&data.config);
    for _ in 0..MAX_HYDRATE_ROUNDS {
        pending.retain(|cpn| needs_work(data, cpn));
        if pending.is_empty() {
            break;
        }
        let cpns: Vec<Cpn> = pending.into_iter().collect();
        pending = BTreeSet::new();

        let stale = data
            .repos
            .validate_stale_ebuilds_for_cpns(&data.config, &cpns);
        let stale_changes = stale.refreshed_from_dep_cache + stale.removed_ghosts;
        if stale_changes > 0 {
            summary.updated += stale_changes;
            for cpn in &cpns {
                for pkg in data.repos.get(cpn) {
                    collect_pkg_pending_deps(pkg, &updates, data, &mut pending);
                }
            }
        }

        let batch = data.repos.take_uncached(&cpns);
        if !batch.is_empty() {
            match hydrator.hydrate(&data.config, &batch) {
                Ok(out) => {
                    if !out.warnings.is_empty() {
                        summary.added_warnings = true;
                        data.repos.warnings.extend(out.warnings);
                    }
                    for pkg in &out.packages {
                        collect_pkg_pending_deps(pkg, &updates, data, &mut pending);
                    }
                    summary.updated += out.packages.len();
                    data.repos.insert_packages(out.packages);
                }
                Err(err) => {
                    summary.added_warnings = true;
                    data.repos
                        .warnings
                        .push(format!("overlay metadata hydration failed: {err}"));
                    break;
                }
            }
        }
    }

    summary
}

fn collect_pkg_pending_deps(
    pkg: &RepoPkg,
    updates: &ScopedUpdates,
    data: &SolverData,
    out: &mut BTreeSet<Cpn>,
) {
    let pkg_updates = updates.for_repo(Some(pkg.repo.as_str()));
    for raw in [
        &pkg.depend,
        &pkg.rdepend,
        &pkg.bdepend,
        &pkg.idepend,
        &pkg.pdepend,
    ] {
        if raw.trim().is_empty() {
            continue;
        }
        if let Ok(mut expr) = parse_dep_expr(raw) {
            rewrite_dep_expr(pkg_updates, &mut expr);
            collect_expr_pending(&expr, data, out);
        }
    }
}

fn add_atom_or_bare_seed(
    data: &SolverData,
    updates: &ScopedUpdates,
    raw: &str,
    configured_cats: &mut Option<Option<BTreeSet<String>>>,
    seeds: &mut BTreeSet<Cpn>,
) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return;
    }
    if let Ok(atom) = trimmed.parse::<DepAtom>() {
        let rewritten = updates.rewrite_root_atom(&data.vdb, &atom);
        if needs_work(data, &rewritten.cpn) {
            seeds.insert(rewritten.cpn);
        }
    } else if let Some((pkg_name, template)) = parse_bare_template(trimmed) {
        let want_repo = template.repo.as_deref();
        let mut found_known = false;
        for (cpn, items) in &data.repos.uncached_by_cpn {
            if cpn.package != pkg_name {
                continue;
            }
            if let Some(repo) = want_repo
                && !items.iter().any(|u| u.repo == repo)
            {
                continue;
            }
            found_known = true;
            seeds.insert(cpn.clone());
        }
        for (cpn, idxs) in &data.repos.by_cpn {
            if cpn.package != pkg_name {
                continue;
            }
            if let Some(repo) = want_repo
                && !idxs.iter().any(|&i| data.repos.packages[i].repo == repo)
            {
                continue;
            }
            found_known = true;
            if data.repos.has_unvalidated_md5(cpn) {
                seeds.insert(cpn.clone());
            }
        }
        if !found_known && data.repos.has_md5_entries() {
            probe_new_bare_cpn(data, &pkg_name, want_repo, configured_cats, seeds);
        }
    }
}

/// Probes on-disk fast-path repositories for a brand-new uncached package
/// matching a bare target (`pkg` without category) ONLY when no matching CPN
/// exists anywhere in `data.repos` (zero syscalls on the common path).
fn probe_new_bare_cpn(
    data: &SolverData,
    pkg_name: &str,
    want_repo: Option<&str>,
    configured_cats: &mut Option<Option<BTreeSet<String>>>,
    seeds: &mut BTreeSet<Cpn>,
) {
    let cats = configured_cats
        .get_or_insert_with(|| load_configured_categories(&data.config).ok().flatten());
    for repo in &data.config.repos {
        if let Some(want) = want_repo
            && repo.name != want
            && !repo.aliases.iter().any(|a| a == want)
        {
            continue;
        }
        if !repo.location.is_dir() {
            continue;
        }
        if let Some(allowed) = cats.as_ref() {
            for cat in allowed {
                if repo.location.join(cat).join(pkg_name).is_dir() {
                    let cpn = Cpn {
                        category: cat.clone(),
                        package: pkg_name.to_owned(),
                    };
                    if needs_work(data, &cpn) {
                        seeds.insert(cpn);
                    }
                }
            }
        } else if let Ok(rd) = fs::read_dir(&repo.location) {
            for entry in rd.flatten() {
                let Ok(cat) = entry.file_name().into_string() else {
                    continue;
                };
                if cat.starts_with('.')
                    || matches!(
                        cat.as_str(),
                        "metadata" | "profiles" | "eclass" | "licenses" | "scripts"
                    )
                {
                    continue;
                }
                if entry.path().join(pkg_name).is_dir() {
                    let cpn = Cpn {
                        category: cat,
                        package: pkg_name.to_owned(),
                    };
                    if needs_work(data, &cpn) {
                        seeds.insert(cpn);
                    }
                }
            }
        }
    }
}

fn collect_expr_pending(expr: &DepExpr<DepAtom>, data: &SolverData, out: &mut BTreeSet<Cpn>) {
    match expr {
        DepExpr::Item(atom) => {
            if needs_work(data, &atom.cpn) {
                out.insert(atom.cpn.clone());
            }
        }
        DepExpr::AllOf(items) | DepExpr::AnyOf(items) => {
            for item in items {
                collect_expr_pending(item, data, out);
            }
        }
        DepExpr::UseCond { body, .. } => {
            for item in body {
                collect_expr_pending(item, data, out);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use mortis_plan::{ResolveRequest, ResolveStatus};
    use mortis_pms::parse_keywords;
    use mortis_store::StoreError;
    use mortis_store::cache::{EbuildHydrator, HydrateOutput, RepoPkg, UncachedEbuild, load_repos};
    use mortis_store::config::{PortageConfig, RepoConfig};
    use mortis_store::digest::HashAlgo;
    use mortis_store::vdb::VdbIndex;

    use crate::{Engine, SolverConfig, SolverData};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            static N: AtomicU64 = AtomicU64::new(0);
            let dir = std::env::temp_dir().join(format!(
                "mortis-hydrate-unit-{tag}-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn write(&self, rel: &str, content: &str) -> PathBuf {
            let p = self.0.join(rel);
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(&p, content).unwrap();
            p
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[derive(Debug)]
    struct MockHydrator;

    impl EbuildHydrator for MockHydrator {
        fn hydrate(
            &self,
            _config: &PortageConfig,
            batch: &[UncachedEbuild],
        ) -> Result<HydrateOutput, StoreError> {
            let mut packages = Vec::new();
            for item in batch {
                packages.push(RepoPkg {
                    cpv: item.cpv.clone(),
                    cpn: item.cpv.cpn(),
                    repo: item.repo.clone(),
                    eapi: "8".into(),
                    slot: "0".parse().unwrap(),
                    keywords: parse_keywords("amd64").unwrap(),
                    iuse: Vec::new(),
                    depend: String::new(),
                    rdepend: String::new(),
                    bdepend: String::new(),
                    idepend: String::new(),
                    pdepend: String::new(),
                    src_uri: String::new(),
                    license: "MIT".into(),
                    description: String::new(),
                    homepage: String::new(),
                    required_use: String::new(),
                    restrict: String::new(),
                    properties: String::new(),
                    defined_phases: Vec::new(),
                    ebuild_md5: None,
                });
            }
            Ok(HydrateOutput {
                packages,
                warnings: Vec::new(),
            })
        }
    }

    fn write_md5_pkg(tmp: &TempDir, cat: &str, pf: &str, rdepend: &str, create_ebuild: bool) {
        let pn = pf.rsplit_once('-').unwrap().0;
        let body = format!(
            "EAPI=8\nSLOT=\"0\"\nKEYWORDS=\"amd64\"\nLICENSE=\"MIT\"\nRDEPEND=\"{rdepend}\"\n"
        );
        if create_ebuild {
            tmp.write(&format!("repo/{cat}/{pn}/{pf}.ebuild"), &body);
        }
        let md5 = HashAlgo::Md5.hex_digest(body.as_bytes());
        let mut cache = format!("EAPI=8\nSLOT=0\nKEYWORDS=amd64\nLICENSE=MIT\n_md5_={md5}\n");
        if !rdepend.is_empty() {
            cache.push_str(&format!("RDEPEND={rdepend}\n"));
        }
        tmp.write(&format!("repo/metadata/md5-cache/{cat}/{pf}"), &cache);
    }

    fn make_fast_repo_cfg(tmp: &TempDir) -> PortageConfig {
        tmp.write("repo/profiles/categories", "app-misc\ndev-libs\n");
        tmp.write(
            "repo/metadata/layout.conf",
            "masters =\ncache-formats = md5-dict\n",
        );
        tmp.write(
            "repo/metadata/timestamp.chk",
            "Mon, 01 Jan 2026 00:00:00 +0000\n",
        );

        let mut vars = BTreeMap::new();
        vars.insert("ARCH".into(), "amd64".into());
        vars.insert("ACCEPT_KEYWORDS".into(), "amd64".into());
        vars.insert("ACCEPT_LICENSE".into(), "*".into());
        PortageConfig {
            config_root: tmp.0.clone(),
            root: tmp.0.clone(),
            main_repo: "gentoo".into(),
            repos: vec![RepoConfig {
                name: "gentoo".into(),
                location: tmp.0.join("repo"),
                cache_formats: vec!["md5-dict".into()],
                ..Default::default()
            }],
            vars,
            ..Default::default()
        }
    }

    #[test]
    fn stage2_ghost_removal_triggers_resolve_and_avoids_deleted_ebuild() {
        let tmp = TempDir::new("ghost-stage2");
        let cfg = make_fast_repo_cfg(&tmp);
        write_md5_pkg(&tmp, "app-misc", "rootpkg-1.0", "dev-libs/dep", true);
        // `dep-1.0` exists on disk; `dep-2.0` is a ghost (only in md5-cache).
        write_md5_pkg(&tmp, "dev-libs", "dep-1.0", "", true);
        write_md5_pkg(&tmp, "dev-libs", "dep-2.0", "", false);

        let repos = load_repos(&cfg).unwrap();
        let mut data = SolverData {
            config: cfg,
            vdb: VdbIndex::default(),
            repos,
            binpkgs: Default::default(),
        };
        let engine =
            Engine::new(SolverConfig::default()).with_hydrator(std::sync::Arc::new(MockHydrator));
        let req = ResolveRequest {
            targets: vec!["app-misc/rootpkg".into()],
            ..Default::default()
        };
        let plan = engine.resolve_with_hydration(&mut data, &req, 0);
        assert_eq!(plan.status, ResolveStatus::Resolved, "{:?}", plan.conflict);
        let cpvs: Vec<&str> = plan.actions.iter().map(|a| a.cpv.as_str()).collect();
        assert_eq!(
            cpvs,
            ["dev-libs/dep-1.0", "app-misc/rootpkg-1.0"],
            "Stage 2 ghost removal must trigger re-solve and drop deleted dep-2.0"
        );
    }

    #[test]
    fn bare_name_target_probes_brand_new_uncached_cpn_in_fast_repo() {
        let tmp = TempDir::new("bare-new-cpn");
        let cfg = make_fast_repo_cfg(&tmp);
        // Existing cached package so the repo has an md5-cache tree.
        write_md5_pkg(&tmp, "app-misc", "existing-1.0", "", true);
        // Brand-new package with `.ebuild` on disk but NO `md5-cache` entry.
        tmp.write(
            "repo/dev-libs/brandnew/brandnew-1.0.ebuild",
            "EAPI=8\nSLOT=\"0\"\nKEYWORDS=\"amd64\"\nLICENSE=\"MIT\"\n",
        );

        let repos = load_repos(&cfg).unwrap();
        assert!(
            repos
                .get(&"dev-libs/brandnew".parse().unwrap())
                .next()
                .is_none(),
            "brandnew must not be preloaded before hydration"
        );
        let mut data = SolverData {
            config: cfg,
            vdb: VdbIndex::default(),
            repos,
            binpkgs: Default::default(),
        };
        let engine =
            Engine::new(SolverConfig::default()).with_hydrator(std::sync::Arc::new(MockHydrator));
        let req = ResolveRequest {
            targets: vec!["brandnew".into()],
            ..Default::default()
        };
        let plan = engine.resolve_with_hydration(&mut data, &req, 0);
        assert_eq!(plan.status, ResolveStatus::Resolved, "{:?}", plan.conflict);
        let cpvs: Vec<&str> = plan.actions.iter().map(|a| a.cpv.as_str()).collect();
        assert_eq!(cpvs, ["dev-libs/brandnew-1.0"]);
    }
}
