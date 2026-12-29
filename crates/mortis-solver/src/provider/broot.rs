//! Cross-root (`ROOT != /`) build-host `BROOT` VDB loader, bounded cache,
//! and `BDEPEND`/`IDEPEND` satisfaction checks (D-03).

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use mortis_plan::PlanError;
use mortis_pms::Cpn;
use mortis_store::config::PortageConfig;
use mortis_store::use_eval::UseEvaluator;
use mortis_store::vdb::{VdbIndex, VdbPkg, load_vdb};

use crate::model::{GroundedAtom, GroundedExpr};
use crate::updates::{ScopedUpdates, build_effective_vdb_index, vdb_indices_for_effective_cpn};

const MAX_CACHED_BROOT_VDBS: usize = 8;

static BROOT_VDB_CACHE: OnceLock<Mutex<HashMap<PathBuf, Arc<VdbIndex>>>> = OnceLock::new();

fn broot_cache() -> &'static Mutex<HashMap<PathBuf, Arc<VdbIndex>>> {
    BROOT_VDB_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Resolves the build-host `BROOT` path for `config`: uses `BROOT` from config
/// variables when non-empty, otherwise `/` joined with any non-empty `EPREFIX`.
pub(crate) fn broot_eroot(config: &PortageConfig) -> PathBuf {
    if let Some(raw) = config.var("BROOT").map(str::trim).filter(|s| !s.is_empty()) {
        return PathBuf::from(raw);
    }
    let eprefix = if !config.eprefix.is_empty() {
        config.eprefix.as_str()
    } else {
        config.var("EPREFIX").unwrap_or("")
    };
    let trimmed = eprefix.trim().trim_matches('/');
    if trimmed.is_empty() {
        PathBuf::from("/")
    } else {
        Path::new("/").join(trimmed)
    }
}

/// Returns `true` when `config` targets an alternate cross-root `ROOT != /`
/// whose build host [`broot_eroot`] differs from `config.eroot()`.
///
/// An isolated self-contained prefix/fixture where `config.root == config.config_root`
/// (without an explicit differing `BROOT`) represents a single-root environment
/// (`BROOT == ROOT`, like `PORTAGE_OVERRIDE_EPREFIX`) and is NOT cross-root.
pub(crate) fn is_cross_root(config: &PortageConfig) -> bool {
    if config.root.as_os_str().is_empty() || config.root == Path::new("/") {
        return false;
    }
    if let Some(broot) = config
        .var("BROOT")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
    {
        return broot != config.eroot();
    }
    if !config.config_root.as_os_str().is_empty() && config.root == config.config_root {
        return false;
    }
    broot_eroot(config) != config.eroot()
}

/// Stores a freshly loaded `BROOT` VDB snapshot for `broot_path`, evicting old
/// entries if the small cache exceeds [`MAX_CACHED_BROOT_VDBS`].
pub(crate) fn cache_broot_vdb(broot_path: PathBuf, vdb: VdbIndex) -> Arc<VdbIndex> {
    let arc = Arc::new(vdb);
    if let Ok(mut guard) = broot_cache().lock() {
        if guard.len() >= MAX_CACHED_BROOT_VDBS && !guard.contains_key(&broot_path) {
            guard.clear();
        }
        guard.insert(broot_path, Arc::clone(&arc));
    }
    arc
}

/// Returns the cached `BROOT` VDB for `config` (or loads it lazily when
/// `SolverData` was constructed directly without `load_data_with_config`),
/// returning `None` when `config` is not cross-root.
pub(crate) fn resolve_broot_vdb(
    config: &PortageConfig,
) -> Result<Option<Arc<VdbIndex>>, PlanError> {
    if !is_cross_root(config) {
        return Ok(None);
    }
    let path = broot_eroot(config);
    if let Ok(guard) = broot_cache().lock()
        && let Some(cached) = guard.get(&path)
    {
        return Ok(Some(Arc::clone(cached)));
    }
    let loaded = load_vdb(&path).map_err(|e| PlanError::Source(format!("broot vdb: {e}")))?;
    Ok(Some(cache_broot_vdb(path, loaded)))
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
        is_provided: &impl Fn(&GroundedAtom) -> bool,
    ) -> Option<String> {
        for expr in exprs {
            if !self.satisfies_expr(expr, updates, evaluator, is_provided) {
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
        is_provided: &impl Fn(&GroundedAtom) -> bool,
    ) -> bool {
        match expr {
            GroundedExpr::Atom(atom) => self.satisfies_atom(atom, updates, evaluator, is_provided),
            GroundedExpr::AllOf(items) => items
                .iter()
                .all(|e| self.satisfies_expr(e, updates, evaluator, is_provided)),
            GroundedExpr::AnyOf(branches) => branches
                .iter()
                .any(|e| self.satisfies_expr(e, updates, evaluator, is_provided)),
        }
    }

    fn satisfies_atom(
        &self,
        atom: &GroundedAtom,
        updates: &ScopedUpdates,
        evaluator: &UseEvaluator,
        is_provided: &impl Fn(&GroundedAtom) -> bool,
    ) -> bool {
        let matched = self.matches_any_broot_pkg(atom, updates, evaluator);
        if atom.blocker.is_blocker() {
            // Blocker in BDEPEND/IDEPEND fails if a conflicting host package is installed.
            !matched
        } else {
            is_provided(atom) || matched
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
                let (eff_iuse, enabled) = broot_vdb_use_sets(pkg, profile_iuse);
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

fn broot_vdb_use_sets(
    vdb: &VdbPkg,
    profile_iuse: &BTreeSet<String>,
) -> (BTreeSet<String>, BTreeSet<String>) {
    let explicit: BTreeSet<String> = vdb.iuse.iter().map(|e| e.flag.clone()).collect();
    let mut eff_iuse = vdb.iuse_effective.clone().unwrap_or_else(|| {
        let mut s = explicit.clone();
        s.extend(profile_iuse.iter().cloned());
        if vdb.eapi.parse::<u32>().unwrap_or(0) >= 5 {
            s.extend(vdb.use_enabled.iter().cloned());
        }
        s
    });
    eff_iuse.extend(explicit);
    let enabled: BTreeSet<String> = vdb
        .use_enabled
        .iter()
        .filter(|f| eff_iuse.contains(*f))
        .cloned()
        .collect();
    (eff_iuse, enabled)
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
