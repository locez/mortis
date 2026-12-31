//! Cross-root (`ROOT != /`) build-host `BROOT` VDB loader (Phase 0) and pure
//! Phase-1 `BDEPEND`/`IDEPEND` satisfaction checks (`PROJ-04`, `DEP-01..02`).

use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};

use mortis_plan::PlanError;
use mortis_pms::Cpn;
use mortis_store::config::PortageConfig;
use mortis_store::use_eval::UseEvaluator;
use mortis_store::vdb::{VdbIndex, load_vdb};

use crate::model::{DepClass, GroundedAtom, GroundedExpr};
use crate::policy::routing::{DepRouteCtx, SolvableKind, parse_eapi_num, route_dep_class};
use crate::universe::compute_built_use_sets;
use crate::updates::{ScopedUpdates, build_effective_vdb_index, vdb_indices_for_effective_cpn};

fn normalize_path(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return PathBuf::from("/");
    }
    let mut out = PathBuf::new();
    for comp in Path::new(trimmed).components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push("/"),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(seg) => out.push(seg),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from("/")
    } else {
        out
    }
}

/// Resolves the build-host `BROOT` path for `config`: uses explicit
/// `config.broot` when set, otherwise `/` joined with any host Prefix offset
/// (`PORTAGE_OVERRIDE_EPREFIX`) — decoupled from target `config.eprefix`.
pub(crate) fn broot_eroot(config: &PortageConfig) -> PathBuf {
    if let Some(explicit) = config
        .broot
        .as_deref()
        .filter(|p| !p.as_os_str().is_empty())
    {
        return normalize_path(explicit);
    }
    if let Some(host_ep) = config
        .env_overrides
        .get("PORTAGE_OVERRIDE_EPREFIX")
        .map(|s| s.trim().trim_matches('/'))
        .filter(|s| !s.is_empty())
    {
        return normalize_path(&Path::new("/").join(host_ep));
    }
    PathBuf::from("/")
}

/// Returns `true` when `config` targets a cross-root whose build host
/// [`broot_eroot`] differs from `config.eroot()` (`PROJ-04`).
pub(crate) fn is_cross_root(config: &PortageConfig) -> bool {
    let eroot = normalize_path(&config.eroot());
    if let Some(explicit) = config
        .broot
        .as_deref()
        .filter(|p| !p.as_os_str().is_empty())
    {
        return normalize_path(explicit) != eroot;
    }
    if normalize_path(&config.root) == Path::new("/") {
        return false;
    }
    broot_eroot(config) != eroot
}

/// Returns `true` when build-time `DEPEND` for an `eapi` ebuild targets host
/// `BROOT` rather than target `ROOT` under cross-root (`DEP-02`).
pub(crate) fn depend_targets_broot(config: &PortageConfig, eapi: &str) -> bool {
    route_dep_class(DepRouteCtx {
        kind: SolvableKind::Ebuild,
        class: DepClass::Depend,
        eapi_num: parse_eapi_num(eapi),
        cross_root: is_cross_root(config),
        include_vdb_bdeps: false,
        deep_active: false,
        in_complete_graph: false,
        full_complete_graph: false,
    })
    .is_host_broot()
}

/// Phase-0 loader: loads a fresh host `BROOT` VDB snapshot for `config` when
/// cross-root is active, returning `None` for single-root resolutions (`PROJ-04`).
pub(crate) fn resolve_broot_vdb(config: &PortageConfig) -> Result<Option<VdbIndex>, PlanError> {
    if !is_cross_root(config) {
        return Ok(None);
    }
    let path = broot_eroot(config);
    let loaded = load_vdb(&path).map_err(|e| PlanError::Source(format!("broot vdb: {e}")))?;
    Ok(Some(loaded))
}

/// Pre-indexed pure Phase-1 view over host `BROOT` VDB (`snap.broot_vdb`) used
/// to check `BDEPEND`/`IDEPEND` during cross-root resolution without touching
/// disk or merging build tools into target `ROOT` (`PROJ-04`).
#[derive(Debug)]
pub(crate) struct BrootResolver<'a> {
    broot_path: PathBuf,
    vdb: &'a VdbIndex,
    effective_by_cpn: Option<HashMap<Cpn, Vec<usize>>>,
}

impl<'a> BrootResolver<'a> {
    pub(crate) fn new(broot_path: PathBuf, vdb: &'a VdbIndex, updates: &ScopedUpdates) -> Self {
        let effective_by_cpn = build_effective_vdb_index(updates, vdb);
        Self {
            broot_path,
            vdb,
            effective_by_cpn,
        }
    }

    pub(crate) fn broot_path(&self) -> &Path {
        &self.broot_path
    }

    /// Returns the first grounded expression in `exprs` not satisfied by host
    /// `BROOT` VDB (or `None` if all expressions are satisfied on `BROOT`).
    pub(crate) fn first_unsatisfied(
        &self,
        exprs: &[GroundedExpr],
        config: &PortageConfig,
        updates: &ScopedUpdates,
        evaluator: &UseEvaluator,
    ) -> Option<String> {
        for expr in exprs {
            if !self.satisfies_expr(expr, config, updates, evaluator) {
                return Some(format_grounded_expr(expr));
            }
        }
        None
    }

    fn satisfies_expr(
        &self,
        expr: &GroundedExpr,
        config: &PortageConfig,
        updates: &ScopedUpdates,
        evaluator: &UseEvaluator,
    ) -> bool {
        match expr {
            GroundedExpr::Atom(atom) => self.satisfies_atom(atom, config, updates, evaluator),
            GroundedExpr::AllOf(items) => items
                .iter()
                .all(|e| self.satisfies_expr(e, config, updates, evaluator)),
            GroundedExpr::AnyOf(branches) => branches
                .iter()
                .any(|e| self.satisfies_expr(e, config, updates, evaluator)),
        }
    }

    fn satisfies_atom(
        &self,
        atom: &GroundedAtom,
        config: &PortageConfig,
        updates: &ScopedUpdates,
        evaluator: &UseEvaluator,
    ) -> bool {
        let matched = self.matches_any_broot_pkg(atom, config, updates, evaluator);
        if atom.blocker.is_blocker() {
            // Blocker in BDEPEND/IDEPEND fails if a conflicting host package is installed.
            !matched
        } else {
            // Do not apply target `ROOT`'s `package.provided` to host `BROOT`.
            matched
        }
    }

    fn matches_any_broot_pkg(
        &self,
        atom: &GroundedAtom,
        config: &PortageConfig,
        updates: &ScopedUpdates,
        evaluator: &UseEvaluator,
    ) -> bool {
        vdb_indices_for_effective_cpn(self.vdb, self.effective_by_cpn.as_ref(), &atom.cpn)
            .iter()
            .any(|&vi| {
                let pkg = &self.vdb.packages[vi];
                let (eff_cpv, eff_slot) = updates.effective_vdb_cpv_slot(pkg);
                let built = compute_built_use_sets(
                    config,
                    evaluator,
                    parse_eapi_num(&pkg.eapi),
                    &pkg.iuse,
                    &pkg.use_enabled,
                );
                atom.matches_full(
                    &eff_cpv,
                    &eff_slot,
                    (!pkg.repo.is_empty()).then_some(pkg.repo.as_str()),
                    &built.iuse_effective,
                    &built.enabled,
                )
            })
    }
}

fn format_grounded_expr(expr: &GroundedExpr) -> String {
    match expr {
        GroundedExpr::Atom(a) => a.to_string(),
        GroundedExpr::AllOf(items) => {
            let parts: Vec<String> = items.iter().map(format_grounded_expr).collect();
            format!("( {} )", parts.join(" "))
        }
        GroundedExpr::AnyOf(branches) => {
            let parts: Vec<String> = branches.iter().map(format_grounded_expr).collect();
            format!("|| ( {} )", parts.join(" "))
        }
    }
}
