//! Cross-root (`ROOT != /`) build-host `BROOT` VDB loader and
//! `BDEPEND`/`IDEPEND` satisfaction checks (D-03).

use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use mortis_plan::PlanError;
use mortis_pms::Cpn;
use mortis_store::config::PortageConfig;
use mortis_store::use_eval::UseEvaluator;
use mortis_store::vdb::{VdbIndex, load_vdb};

use super::subslot::built_vdb_use_sets;
use crate::model::{GroundedAtom, GroundedExpr};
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
/// [`broot_eroot`] differs from `config.eroot()`.
///
/// - When `config.broot` is explicitly set, cross-root is active iff
///   `normalize(config.broot) != normalize(config.eroot())`.
/// - When `config.broot` is `None`, `ROOT == /` (including single-root Gentoo
///   Prefix via `PORTAGE_OVERRIDE_EPREFIX` / `EPREFIX`) is NOT cross-root,
///   whereas any `ROOT != /` (even when `config.root == config.config_root`)
///   IS cross-root whenever host `broot_eroot(config) != config.eroot()`.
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

/// Returns `true` when build-time `DEPEND` for an `eapi` package targets host
/// `BROOT` rather than target `ROOT` under cross-root (`ROOT != /`).
///
/// - Single-root (`!is_cross_root(config)`): always `false`.
/// - Cross-root EAPI 0–6 (no `BDEPEND` in PMS; Portage `_emerge/depgraph.py:4238-4241`):
///   `DEPEND` always targets host `BROOT` regardless of `SYSROOT`.
/// - Cross-root EAPI 7+: kept on target `ROOT` until full `--sysroot` / `ESYSROOT`
///   and multi-root `BROOT`/`SYSROOT` merge planning lands (`docs/COMPATIBILITY.md` §5;
///   see `crates/mortis-solver/tests/binpkg_parity.rs`).
pub(crate) fn depend_targets_broot(config: &PortageConfig, eapi: &str) -> bool {
    is_cross_root(config) && eapi.parse::<u32>().unwrap_or(0) < 7
}

/// Loads a fresh host `BROOT` VDB snapshot for `config` when cross-root is
/// active, returning `None` for single-root resolutions.
pub(crate) fn resolve_broot_vdb(
    config: &PortageConfig,
) -> Result<Option<Arc<VdbIndex>>, PlanError> {
    if !is_cross_root(config) {
        return Ok(None);
    }
    let path = broot_eroot(config);
    let loaded = load_vdb(&path).map_err(|e| PlanError::Source(format!("broot vdb: {e}")))?;
    Ok(Some(Arc::new(loaded)))
}

/// Pre-indexed view over host `BROOT` VDB used to check `BDEPEND`/`IDEPEND`
/// during cross-root resolution without merging build tools into target `ROOT`.
#[derive(Debug)]
pub(crate) struct BrootResolver {
    broot_path: PathBuf,
    vdb: Arc<VdbIndex>,
    effective_by_cpn: Option<HashMap<Cpn, Vec<usize>>>,
}

impl BrootResolver {
    pub(crate) fn new(broot_path: PathBuf, vdb: Arc<VdbIndex>, updates: &ScopedUpdates) -> Self {
        let effective_by_cpn = build_effective_vdb_index(updates, &vdb);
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
        updates: &ScopedUpdates,
        evaluator: &UseEvaluator,
    ) -> Option<String> {
        for expr in exprs {
            if !self.satisfies_expr(expr, updates, evaluator) {
                return Some(format_grounded_expr(expr));
            }
        }
        None
    }

    fn satisfies_expr(
        &self,
        expr: &GroundedExpr,
        updates: &ScopedUpdates,
        evaluator: &UseEvaluator,
    ) -> bool {
        match expr {
            GroundedExpr::Atom(atom) => self.satisfies_atom(atom, updates, evaluator),
            GroundedExpr::AllOf(items) => items
                .iter()
                .all(|e| self.satisfies_expr(e, updates, evaluator)),
            GroundedExpr::AnyOf(branches) => branches
                .iter()
                .any(|e| self.satisfies_expr(e, updates, evaluator)),
        }
    }

    fn satisfies_atom(
        &self,
        atom: &GroundedAtom,
        updates: &ScopedUpdates,
        evaluator: &UseEvaluator,
    ) -> bool {
        let matched = self.matches_any_broot_pkg(atom, updates, evaluator);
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
        updates: &ScopedUpdates,
        evaluator: &UseEvaluator,
    ) -> bool {
        let profile_iuse = evaluator.profile_iuse_effective();
        vdb_indices_for_effective_cpn(&self.vdb, self.effective_by_cpn.as_ref(), &atom.cpn)
            .iter()
            .any(|&vi| {
                let pkg = &self.vdb.packages[vi];
                let (eff_cpv, eff_slot) = updates.effective_vdb_cpv_slot(pkg);
                let (eff_iuse, enabled) = built_vdb_use_sets(pkg, profile_iuse);
                atom.matches_full(
                    &eff_cpv,
                    &eff_slot,
                    (!pkg.repo.is_empty()).then_some(pkg.repo.as_str()),
                    &eff_iuse,
                    &enabled,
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
