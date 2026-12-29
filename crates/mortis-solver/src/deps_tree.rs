//! Forward dependency tree builder (`deps_tree`, replacing `equery g`).
//!
//! Evaluates real effective USE flags via [`UseEvaluator`], prefers installed
//! VDB packages over repository ebuilds, handles `|| ( )` disjunctions cleanly,
//! guards against cyclic and diamond blowups, and honors `--depth` and
//! `--with-bdeps`.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::time::Instant;

use mortis_plan::PlanError;
use mortis_pms::{Cpn, SlotDep, parse_dep_expr};
use mortis_store::use_eval::{EffectiveUse, PkgMeta, UseEvaluator};
use serde::Serialize;

use crate::model::{DepClass, GroundedAtom, GroundedExpr, ground_dep_expr};
use crate::provider::SolverData;
use crate::target::{format_did_you_mean, resolve_solver_target};
use crate::updates::{
    ScopedUpdates, build_effective_vdb_index, rewrite_dep_atom, rewrite_dep_expr,
    vdb_indices_for_effective_cpn,
};

/// Options controlling forward dependency tree expansion in [`deps_tree`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DepsTreeOptions {
    /// Maximum tree recursion depth from the root (`None` = unlimited,
    /// `Some(0)` = root only, `Some(1)` = root + direct dependencies).
    pub max_depth: Option<usize>,
    /// Whether to include `BDEPEND` (build-host build-time dependencies).
    pub with_bdeps: bool,
}

/// One node in a forward dependency tree returned by [`deps_tree`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DepsTreeNode {
    /// Package `category/package`.
    pub cpn: String,
    /// Resolved concrete CPV (`None` when [`Self::unresolved`] is `true`).
    pub cpv: Option<String>,
    /// Resolved `SLOT[/SUBSLOT]` (or requested slot / empty when unresolved).
    pub slot: String,
    /// Originating repository name (empty if unknown or unresolved).
    pub repo: String,
    /// Dependency atom that pulled in this node (or canonical target for root).
    pub atom: String,
    /// Portage dependency class (`"RDEPEND"`, `"IDEPEND"`, `"DEPEND"`,
    /// `"BDEPEND"`, or `"PDEPEND"`), or `None` for the root node.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dep_class: Option<String>,
    /// True when resolved from an installed VDB package.
    pub installed: bool,
    /// True when this CPV's subtree was already expanded earlier in the tree.
    pub already_shown: bool,
    /// True when this CPV is already on the active ancestor stack (cycle break).
    pub cycle: bool,
    /// True when this node has children beyond [`DepsTreeOptions::max_depth`].
    pub depth_truncated: bool,
    /// True when no installed VDB entry or repository ebuild satisfied `atom`.
    pub unresolved: bool,
    /// True when resolved via a masked repository ebuild fallback.
    pub masked: bool,
    /// True when resolved via a testing (`~arch`) or unkeyworded repo ebuild.
    pub testing: bool,
    /// True when selected as a branch of a `|| ( ... )` disjunction.
    pub any_of: bool,
    /// Alternative package CPNs from other branches of a `|| ( ... )` disjunction.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub any_of_alternatives: Vec<String>,
    /// Direct child dependency nodes.
    pub children: Vec<DepsTreeNode>,
}

/// Complete forward dependency tree report returned by [`deps_tree`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DepsTreeReport {
    /// Original (trimmed) user target query string.
    pub target: String,
    /// Root package node and its recursively expanded dependency tree.
    pub root: DepsTreeNode,
    /// Total count of unique packages in the tree (including root).
    pub total_unique: usize,
    /// Count of unique packages in the tree that are installed (including root).
    pub installed_unique: usize,
    /// Deterministic sorted deduplicated list of all unique CPNs in the tree
    /// (suitable for quiet `-q` output).
    pub flat_cpns: Vec<String>,
    /// Wall-clock tree build time in milliseconds.
    pub elapsed_ms: u64,
}

/// Builds the forward dependency tree for `target` against loaded [`SolverData`].
///
/// Accepts `cat/pkg`, `=cat/pkg-ver`, `cat/pkg:slot`, `cat/pkg::repo`, or bare
/// package names (`pkg`, `pkg:slot`, `pkg::repo`), resolving ambiguous bare
/// names and providing fuzzy `"did you mean?"` errors on unknown targets.
pub fn deps_tree(
    data: &SolverData,
    target: &str,
    opts: DepsTreeOptions,
) -> Result<DepsTreeReport, PlanError> {
    let t0 = Instant::now();
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return Err(PlanError::Source(
            "deps_tree query target must not be empty".into(),
        ));
    }

    let updates = ScopedUpdates::from_config(&data.config);
    let vdb_eff = build_effective_vdb_index(&updates, &data.vdb);

    let known_cpns = data
        .vdb
        .by_cpn
        .keys()
        .chain(vdb_eff.iter().flat_map(|m| m.keys()))
        .chain(data.repos.by_cpn.keys())
        .chain(data.binpkgs.by_cpn.keys());
    let target_atom = resolve_solver_target(data, known_cpns, trimmed)
        .map_err(|err| PlanError::Source(err.format_flat()))?;
    if target_atom.blocker.is_blocker() {
        return Err(PlanError::Source(format!(
            "invalid target atom '{trimmed}': blockers are not supported"
        )));
    }
    let target_atom = rewrite_dep_atom(updates.for_repo(target_atom.repo.as_deref()), &target_atom);

    let empty_use = BTreeSet::new();
    let root_grounded = GroundedAtom::from_dep_atom(&target_atom, &empty_use);

    let mut ctx = TreeCtx::new(data, opts, updates, vdb_eff);
    let Some(root_pkg) = ctx.select_candidate(&root_grounded) else {
        let all_cpns = data
            .vdb
            .by_cpn
            .keys()
            .chain(ctx.vdb_eff.iter().flat_map(|m| m.keys()))
            .chain(data.repos.by_cpn.keys())
            .chain(data.repos.uncached_by_cpn.keys())
            .chain(data.binpkgs.by_cpn.keys());
        let msg = match format_did_you_mean(all_cpns, trimmed) {
            Some(dym) => format!("no package matching target '{trimmed}' ({dym})"),
            None => format!("no package matching target '{trimmed}'"),
        };
        return Err(PlanError::Source(msg));
    };

    let mut ancestors = HashSet::new();
    let mut expanded = HashSet::new();
    let root = ctx.build_resolved_node(
        root_pkg,
        root_grounded.to_string(),
        None,
        false,
        Vec::new(),
        0,
        &mut ancestors,
        &mut expanded,
    );

    let mut unique_cpns: BTreeSet<String> = BTreeSet::new();
    let mut unique_pkgs: BTreeMap<String, bool> = BTreeMap::new();
    collect_summary(&root, &mut unique_cpns, &mut unique_pkgs);

    let total_unique = unique_pkgs.len();
    let installed_unique = unique_pkgs.values().filter(|&&inst| inst).count();

    Ok(DepsTreeReport {
        target: trimmed.to_owned(),
        root,
        total_unique,
        installed_unique,
        flat_cpns: unique_cpns.into_iter().collect(),
        elapsed_ms: t0.elapsed().as_millis() as u64,
    })
}

fn collect_summary(
    node: &DepsTreeNode,
    unique_cpns: &mut BTreeSet<String>,
    unique_pkgs: &mut BTreeMap<String, bool>,
) {
    unique_cpns.insert(node.cpn.clone());
    let pkg_key = node.cpv.clone().unwrap_or_else(|| node.cpn.clone());
    unique_pkgs
        .entry(pkg_key)
        .and_modify(|inst| *inst |= node.installed)
        .or_insert(node.installed);
    for child in &node.children {
        collect_summary(child, unique_cpns, unique_pkgs);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ResolvedPkg {
    Vdb(usize),
    Repo {
        idx: usize,
        masked: bool,
        testing: bool,
    },
}

impl ResolvedPkg {
    fn key(self) -> ResolvedKey {
        match self {
            Self::Vdb(i) => ResolvedKey::Vdb(i),
            Self::Repo { idx, .. } => ResolvedKey::Repo(idx),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ResolvedKey {
    Vdb(usize),
    Repo(usize),
}

struct CachedVdbEval {
    iuse_effective: BTreeSet<String>,
    enabled: BTreeSet<String>,
}

struct CachedRepoEval {
    eff_use: EffectiveUse,
    masked: bool,
    keyword_ok: bool,
    testing_badge: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum BranchQuality {
    Installed = 0,
    Visible = 1,
    Fallback = 2,
    Unresolved = 3,
}

struct DirectDep {
    dep_class: DepClass,
    atom: GroundedAtom,
    any_of: bool,
    any_of_alternatives: Vec<String>,
}

struct TreeCtx<'a> {
    data: &'a SolverData,
    opts: DepsTreeOptions,
    updates: ScopedUpdates,
    vdb_eff: Option<HashMap<Cpn, Vec<usize>>>,
    evaluator: UseEvaluator,
    repo_priorities: HashMap<&'a str, i32>,
    vdb_cache: HashMap<usize, CachedVdbEval>,
    repo_cache: HashMap<usize, CachedRepoEval>,
}

impl<'a> TreeCtx<'a> {
    fn new(
        data: &'a SolverData,
        opts: DepsTreeOptions,
        updates: ScopedUpdates,
        vdb_eff: Option<HashMap<Cpn, Vec<usize>>>,
    ) -> Self {
        let evaluator = UseEvaluator::new(&data.config);
        let repo_priorities = data
            .config
            .repos
            .iter()
            .map(|r| (r.name.as_str(), r.priority))
            .collect();
        Self {
            data,
            opts,
            updates,
            vdb_eff,
            evaluator,
            repo_priorities,
            vdb_cache: HashMap::new(),
            repo_cache: HashMap::new(),
        }
    }

    fn vdb_eval(&mut self, idx: usize) -> &CachedVdbEval {
        self.vdb_cache.entry(idx).or_insert_with(|| {
            let vdb = &self.data.vdb.packages[idx];
            let explicit: BTreeSet<String> = vdb.iuse.iter().map(|e| e.flag.clone()).collect();
            let mut iuse_effective = match &vdb.iuse_effective {
                Some(s) => s.clone(),
                None => {
                    let mut s = explicit.clone();
                    s.extend(self.evaluator.profile_iuse_effective().iter().cloned());
                    s.extend(vdb.use_enabled.iter().cloned());
                    s
                }
            };
            iuse_effective.extend(explicit);
            let enabled: BTreeSet<String> = vdb
                .use_enabled
                .iter()
                .filter(|f| iuse_effective.contains(*f))
                .cloned()
                .collect();
            CachedVdbEval {
                iuse_effective,
                enabled,
            }
        })
    }

    fn repo_eval(&mut self, idx: usize) -> &CachedRepoEval {
        self.repo_cache.entry(idx).or_insert_with(|| {
            let pkg = &self.data.repos.packages[idx];
            let meta = PkgMeta::from(pkg);
            let eff_use = self.evaluator.eval_use(&meta);
            let masked = self.evaluator.check_mask(&meta).is_some();
            let keyword_ok = self.evaluator.check_keywords(&meta).is_ok();
            let testing_badge = !keyword_ok || self.evaluator.is_testing_keyword(&meta);
            CachedRepoEval {
                eff_use,
                masked,
                keyword_ok,
                testing_badge,
            }
        })
    }

    fn select_candidate(&mut self, atom: &GroundedAtom) -> Option<ResolvedPkg> {
        let mut best: Option<(u8, &mortis_pms::Version, i32, &str, ResolvedPkg)> = None;

        // Tier ranks (lower is preferred):
        // 0: installed VDB full match (CPV + slot + repo + USE)
        // 1: visible repo full match
        // 2: installed VDB match ignoring USE deps
        // 3: visible repo match ignoring USE deps
        // 4: unmasked repo (testing/unkeyworded) full match
        // 5: unmasked repo (testing/unkeyworded) ignoring USE deps
        // 6: masked repo fallback full match
        // 7: masked repo fallback ignoring USE deps
        let vdb_idxs: Vec<usize> =
            vdb_indices_for_effective_cpn(&self.data.vdb, self.vdb_eff.as_ref(), &atom.cpn)
                .to_vec();
        for vi in vdb_idxs {
            let p = &self.data.vdb.packages[vi];
            let (eff_cpv, eff_slot) = if self.updates.is_empty() {
                (Cow::Borrowed(&p.cpv), Cow::Borrowed(&p.slot))
            } else {
                let (c, s) = self.updates.effective_vdb_cpv_slot(p);
                (Cow::Owned(c), Cow::Owned(s))
            };
            let repo_opt = (!p.repo.is_empty()).then_some(p.repo.as_str());
            if !atom.matches_cpv(eff_cpv.as_ref())
                || !atom.matches_slot(eff_slot.as_ref())
                || !atom.matches_repo(repo_opt)
            {
                continue;
            }
            let use_ok = {
                let ev = self.vdb_eval(vi);
                atom.matches_use(&ev.iuse_effective, &ev.enabled)
            };
            let tier = if use_ok { 0 } else { 2 };
            let prio = self
                .repo_priorities
                .get(p.repo.as_str())
                .copied()
                .unwrap_or(0);
            let cand = ResolvedPkg::Vdb(vi);
            update_best(&mut best, tier, &p.cpv.version, prio, p.repo.as_str(), cand);
        }

        if let Some(repo_idxs) = self.data.repos.by_cpn.get(&atom.cpn) {
            for &ri in repo_idxs {
                let p = &self.data.repos.packages[ri];
                if !atom.matches_cpv(&p.cpv)
                    || !atom.matches_slot(&p.slot)
                    || !atom.matches_repo(Some(p.repo.as_str()))
                {
                    continue;
                }
                let (masked, keyword_ok, testing_badge, use_ok) = {
                    let ev = self.repo_eval(ri);
                    (
                        ev.masked,
                        ev.keyword_ok,
                        ev.testing_badge,
                        atom.matches_use(&ev.eff_use.iuse_effective, &ev.eff_use.enabled),
                    )
                };
                let tier = match (masked, keyword_ok, use_ok) {
                    (false, true, true) => 1,
                    (false, true, false) => 3,
                    (false, false, true) => 4,
                    (false, false, false) => 5,
                    (true, _, true) => 6,
                    (true, _, false) => 7,
                };
                let prio = self
                    .repo_priorities
                    .get(p.repo.as_str())
                    .copied()
                    .unwrap_or(0);
                let cand = ResolvedPkg::Repo {
                    idx: ri,
                    masked,
                    testing: testing_badge,
                };
                update_best(&mut best, tier, &p.cpv.version, prio, p.repo.as_str(), cand);
            }
        }

        best.map(|(_, _, _, _, cand)| cand)
    }

    fn atom_quality(&mut self, atom: &GroundedAtom) -> BranchQuality {
        match self.select_candidate(atom) {
            Some(ResolvedPkg::Vdb(_)) => BranchQuality::Installed,
            Some(ResolvedPkg::Repo {
                masked: false, idx, ..
            }) => {
                if self.repo_eval(idx).keyword_ok {
                    BranchQuality::Visible
                } else {
                    BranchQuality::Fallback
                }
            }
            Some(ResolvedPkg::Repo { .. }) => BranchQuality::Fallback,
            None => BranchQuality::Unresolved,
        }
    }

    fn score_branch(&mut self, expr: &GroundedExpr) -> Option<BranchQuality> {
        match expr {
            GroundedExpr::Atom(atom) => {
                if atom.blocker.is_blocker() {
                    None
                } else {
                    Some(self.atom_quality(atom))
                }
            }
            GroundedExpr::AllOf(items) => {
                let mut worst: Option<BranchQuality> = None;
                for item in items {
                    if let Some(q) = self.score_branch(item) {
                        worst = Some(worst.map_or(q, |cur| cur.max(q)));
                    }
                }
                worst
            }
            GroundedExpr::AnyOf(branches) => {
                let mut best: Option<BranchQuality> = None;
                for branch in branches {
                    if let Some(q) = self.score_branch(branch) {
                        best = Some(best.map_or(q, |cur| cur.min(q)));
                    }
                }
                best
            }
        }
    }

    fn collect_expr_deps(
        &mut self,
        expr: &GroundedExpr,
        dep_class: DepClass,
        in_any_of: bool,
        inherited_alts: &[String],
        out: &mut Vec<DirectDep>,
    ) {
        match expr {
            GroundedExpr::Atom(atom) => {
                if !atom.blocker.is_blocker() {
                    let self_cpn = atom.cpn.to_string();
                    let any_of_alternatives = inherited_alts
                        .iter()
                        .filter(|cpn| *cpn != &self_cpn)
                        .cloned()
                        .collect();
                    out.push(DirectDep {
                        dep_class,
                        atom: (**atom).clone(),
                        any_of: in_any_of,
                        any_of_alternatives,
                    });
                }
            }
            GroundedExpr::AllOf(items) => {
                for item in items {
                    self.collect_expr_deps(item, dep_class, in_any_of, inherited_alts, out);
                }
            }
            GroundedExpr::AnyOf(branches) => {
                let mut best_idx: Option<(usize, BranchQuality)> = None;
                for (i, branch) in branches.iter().enumerate() {
                    let Some(q) = self.score_branch(branch) else {
                        continue;
                    };
                    if best_idx.is_none_or(|(_, cur)| q < cur) {
                        best_idx = Some((i, q));
                        if q == BranchQuality::Installed {
                            break;
                        }
                    }
                }
                if let Some((idx, _)) = best_idx {
                    let mut chosen_cpns = Vec::new();
                    collect_expr_cpns(&branches[idx], &mut chosen_cpns);
                    let mut alts = Vec::new();
                    for (i, branch) in branches.iter().enumerate() {
                        if i != idx {
                            collect_expr_cpns(branch, &mut alts);
                        }
                    }
                    for prev in inherited_alts {
                        if !alts.contains(prev) {
                            alts.push(prev.clone());
                        }
                    }
                    alts.retain(|cpn| !chosen_cpns.contains(cpn));
                    self.collect_expr_deps(&branches[idx], dep_class, true, &alts, out);
                }
            }
        }
    }

    fn extract_direct_deps(&mut self, pkg: ResolvedPkg) -> Vec<DirectDep> {
        let (enabled, pkg_repo, raw_deps) = match pkg {
            ResolvedPkg::Vdb(idx) => {
                let enabled = self.vdb_eval(idx).enabled.clone();
                let p = &self.data.vdb.packages[idx];
                (
                    enabled,
                    (!p.repo.is_empty()).then_some(p.repo.as_str()),
                    [
                        (DepClass::Rdepend, p.rdepend.as_str()),
                        (DepClass::Idepend, p.idepend.as_str()),
                        (DepClass::Depend, p.depend.as_str()),
                        (DepClass::Bdepend, p.bdepend.as_str()),
                        (DepClass::Pdepend, p.pdepend.as_str()),
                    ],
                )
            }
            ResolvedPkg::Repo { idx, .. } => {
                let enabled = self.repo_eval(idx).eff_use.enabled.clone();
                let p = &self.data.repos.packages[idx];
                (
                    enabled,
                    Some(p.repo.as_str()),
                    [
                        (DepClass::Rdepend, p.rdepend.as_str()),
                        (DepClass::Idepend, p.idepend.as_str()),
                        (DepClass::Depend, p.depend.as_str()),
                        (DepClass::Bdepend, p.bdepend.as_str()),
                        (DepClass::Pdepend, p.pdepend.as_str()),
                    ],
                )
            }
        };

        let mut out = Vec::new();
        for (class, raw) in raw_deps {
            if class == DepClass::Bdepend && !self.opts.with_bdeps {
                continue;
            }
            if raw.trim().is_empty() {
                continue;
            }
            let Ok(mut parsed) = parse_dep_expr(raw) else {
                continue;
            };
            rewrite_dep_expr(self.updates.for_repo(pkg_repo), &mut parsed);
            let grounded = ground_dep_expr(&parsed, &enabled);
            for expr in &grounded {
                self.collect_expr_deps(expr, class, false, &[], &mut out);
            }
        }
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn build_resolved_node(
        &mut self,
        pkg: ResolvedPkg,
        atom: String,
        dep_class: Option<String>,
        any_of: bool,
        any_of_alternatives: Vec<String>,
        depth: usize,
        ancestors: &mut HashSet<String>,
        expanded: &mut HashSet<String>,
    ) -> DepsTreeNode {
        let (cpn, cpv, slot, repo, installed, masked, testing) = match pkg {
            ResolvedPkg::Vdb(idx) => {
                let p = &self.data.vdb.packages[idx];
                let (eff_cpv, eff_slot) = self.updates.effective_vdb_cpv_slot(p);
                (
                    eff_cpv.cpn().to_string(),
                    eff_cpv.to_string(),
                    eff_slot.to_string(),
                    p.repo.clone(),
                    true,
                    false,
                    false,
                )
            }
            ResolvedPkg::Repo {
                idx,
                masked,
                testing,
            } => {
                let p = &self.data.repos.packages[idx];
                (
                    p.cpn.to_string(),
                    p.cpv.to_string(),
                    p.slot.to_string(),
                    p.repo.clone(),
                    false,
                    masked,
                    testing,
                )
            }
        };

        let mut node = DepsTreeNode {
            cpn,
            cpv: Some(cpv.clone()),
            slot,
            repo,
            atom,
            dep_class,
            installed,
            already_shown: false,
            cycle: false,
            depth_truncated: false,
            unresolved: false,
            masked,
            testing,
            any_of,
            any_of_alternatives,
            children: Vec::new(),
        };

        if ancestors.contains(&cpv) {
            node.cycle = true;
            return node;
        }

        if expanded.contains(&cpv) {
            node.already_shown = true;
            return node;
        }

        let direct_deps = self.extract_direct_deps(pkg);
        if self.opts.max_depth.is_some_and(|limit| depth >= limit) {
            node.depth_truncated = !direct_deps.is_empty();
            return node;
        }

        expanded.insert(cpv.clone());
        ancestors.insert(cpv.clone());

        let mut seen_resolved: HashSet<ResolvedKey> = HashSet::new();
        let mut seen_unresolved: HashSet<String> = HashSet::new();

        for dep in direct_deps {
            let dep_atom_str = dep.atom.to_string();
            let dep_class_str = Some(dep.dep_class.as_str().to_owned());
            if let Some(child_pkg) = self.select_candidate(&dep.atom) {
                if !seen_resolved.insert(child_pkg.key()) {
                    continue;
                }
                let child = self.build_resolved_node(
                    child_pkg,
                    dep_atom_str,
                    dep_class_str,
                    dep.any_of,
                    dep.any_of_alternatives,
                    depth + 1,
                    ancestors,
                    expanded,
                );
                node.children.push(child);
            } else {
                if !seen_unresolved.insert(dep_atom_str.clone()) {
                    continue;
                }
                let req_slot = dep
                    .atom
                    .slot
                    .as_ref()
                    .and_then(SlotDep::slot)
                    .unwrap_or_default()
                    .to_owned();
                node.children.push(DepsTreeNode {
                    cpn: dep.atom.cpn.to_string(),
                    cpv: None,
                    slot: req_slot,
                    repo: dep.atom.repo.unwrap_or_default(),
                    atom: dep_atom_str,
                    dep_class: dep_class_str,
                    installed: false,
                    already_shown: false,
                    cycle: false,
                    depth_truncated: false,
                    unresolved: true,
                    masked: false,
                    testing: false,
                    any_of: dep.any_of,
                    any_of_alternatives: dep.any_of_alternatives,
                    children: Vec::new(),
                });
            }
        }

        ancestors.remove(&cpv);
        node
    }
}

fn collect_expr_cpns(expr: &GroundedExpr, out: &mut Vec<String>) {
    match expr {
        GroundedExpr::Atom(atom) => {
            if !atom.blocker.is_blocker() {
                let cpn = atom.cpn.to_string();
                if !out.contains(&cpn) {
                    out.push(cpn);
                }
            }
        }
        GroundedExpr::AllOf(items) | GroundedExpr::AnyOf(items) => {
            for item in items {
                collect_expr_cpns(item, out);
            }
        }
    }
}

fn update_best<'a>(
    best: &mut Option<(u8, &'a mortis_pms::Version, i32, &'a str, ResolvedPkg)>,
    tier: u8,
    version: &'a mortis_pms::Version,
    prio: i32,
    repo: &'a str,
    cand: ResolvedPkg,
) {
    let better = match best {
        None => true,
        Some((cur_tier, cur_ver, cur_prio, cur_repo, _)) => {
            tier < *cur_tier
                || (tier == *cur_tier
                    && (version > *cur_ver
                        || (version == *cur_ver
                            && (prio > *cur_prio || (prio == *cur_prio && repo < *cur_repo)))))
        }
    };
    if better {
        *best = Some((tier, version, prio, repo, cand));
    }
}
