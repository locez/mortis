//! VDB-only safe `depclean` reachability engine and reverse-dependency
//! unmerge scheduler matching Portage 3.0.83 `_calc_depclean` semantics.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::time::Instant;

use mortis_plan::{
    DepcleanEntry, DepcleanPlan, DepcleanRequest, PlanError, ProtectedTarget, ReverseDep,
    SCHEMA_VERSION,
};
use mortis_pms::{Cpv, DepAtom, parse_dep_expr};
use mortis_store::config::PortageConfig;
use mortis_store::use_eval::UseEvaluator;
use mortis_store::vdb::{VdbIndex, VdbPkg};

use crate::depclean_dynamic::apply_dynamic_deps;
use crate::model::{DepClass, GroundedAtom, GroundedExpr, ground_dep_expr};
use crate::target::{
    VdbTargetResult, format_did_you_mean, format_set_did_you_mean, resolve_vdb_target,
};

/// Origin of a reverse-dependency protection edge in [`DepcleanCtx`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum RevSource {
    /// Listed in `/var/lib/portage/world` (`@selected`).
    Selected,
    /// Listed in profile `@system`.
    System,
    /// Listed in profile `@profile`.
    Profile,
    /// Included via `/var/lib/portage/world_sets` (set name without `@`).
    WorldSet(String),
    /// Explicitly excluded via `--exclude`.
    Exclude,
    /// Depended on by an installed VDB package (`vdb.packages[idx]`).
    Pkg { idx: usize, class: DepClass },
}

/// One incoming reverse-dependency protection edge into an installed VDB package.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct RevEdge {
    pub(crate) source: RevSource,
    pub(crate) atom: String,
}

struct VdbMeta {
    iuse_effective: BTreeSet<String>,
    enabled: BTreeSet<String>,
}

struct PendingAnyOf {
    parent: RevSource,
    branches: Vec<Vec<GroundedAtom>>,
    resolved: bool,
}

pub(crate) struct DepcleanCtx<'a> {
    vdb: &'a VdbIndex,
    metas: Vec<VdbMeta>,
    provided_cpvs: Vec<Cpv>,
    targeted_vdb: HashSet<usize>,
    kept: Vec<bool>,
    expanded: Vec<bool>,
    queue: VecDeque<usize>,
    reverse_edges: Vec<BTreeSet<RevEdge>>,
    pending_any_of: Vec<PendingAnyOf>,
    with_bdeps: bool,
}

/// Computes a safe [`DepcleanPlan`] purely from `config` and `vdb` (no repo
/// `md5-cache` or binpkg index required).
pub(crate) fn compute_depclean(
    config: &PortageConfig,
    vdb: &VdbIndex,
    req: &DepcleanRequest,
) -> Result<DepcleanPlan, PlanError> {
    let t0 = Instant::now();
    if config.sets.system.is_empty()
        && config.sets.profile.is_empty()
        && config.sets.selected.is_empty()
        && config.sets.world_sets.is_empty()
    {
        return Err(PlanError::Source(
            "your @world set is empty; refusing depclean".into(),
        ));
    }

    let effective_vdb = if req.dynamic_deps {
        apply_dynamic_deps(config, vdb)
    } else {
        Cow::Borrowed(vdb)
    };
    let vdb = effective_vdb.as_ref();

    let mut warnings = config.warnings.clone();
    warnings.extend(vdb.warnings.iter().cloned());

    let mut ctx = DepcleanCtx::new(config, vdb, req.with_bdeps.unwrap_or(true));

    let target_atoms = parse_atom_list(config, vdb, &req.targets, &mut warnings, "target")?;
    let empty_use = BTreeSet::new();
    for (raw, atom) in &target_atoms {
        let g = GroundedAtom::from_dep_atom(atom, &empty_use);
        let hits = ctx.matching_vdb_indices(&g);
        if hits.is_empty() && !raw.starts_with('@') {
            warnings.push(format_not_installed_warning(vdb, raw));
        }
        ctx.targeted_vdb.extend(hits);
    }

    let exclude_atoms = parse_atom_list(config, vdb, &req.exclude, &mut warnings, "exclude")?;
    let mut excluded_vdb: HashSet<usize> = HashSet::new();
    for (_, atom) in &exclude_atoms {
        let g = GroundedAtom::from_dep_atom(atom, &empty_use);
        excluded_vdb.extend(ctx.matching_vdb_indices(&g));
    }

    let targeted_mode = !req.targets.is_empty();
    ctx.seed_world_roots(config, targeted_mode && req.deselect);

    for &idx in &excluded_vdb {
        ctx.mark_kept(idx);
        ctx.record_rdep(
            idx,
            RevSource::Exclude,
            format!("={}", vdb.packages[idx].cpv),
        );
    }

    if targeted_mode {
        for idx in 0..vdb.packages.len() {
            if !ctx.targeted_vdb.contains(&idx) {
                // Non-targeted installed packages stay protected (no synthetic
                // parent recorded in `pulled_by`, matching Portage).
                ctx.mark_kept(idx);
            }
        }
    }

    // Fixed-point reachability: settle unconditional atoms before `|| ( )`.
    ctx.run_fixed_point();

    let clean_set: HashSet<usize> = if targeted_mode {
        ctx.targeted_vdb
            .iter()
            .copied()
            .filter(|&idx| !ctx.kept[idx])
            .collect()
    } else {
        (0..vdb.packages.len())
            .filter(|&idx| !ctx.kept[idx])
            .collect()
    };

    let ordered_clean = order_removals(&ctx, &clean_set);
    let remove: Vec<DepcleanEntry> = ordered_clean
        .into_iter()
        .map(|idx| {
            let pkg = &vdb.packages[idx];
            let mut protected_versions = Vec::new();
            let mut omitted_versions = Vec::new();
            if let Some(siblings) = vdb.by_cpn.get(&pkg.cpn) {
                for &sib in siblings {
                    if clean_set.contains(&sib) {
                        continue;
                    }
                    let ver = vdb.packages[sib].cpv.version.to_string();
                    if excluded_vdb.contains(&sib) {
                        protected_versions.push(ver);
                    } else {
                        omitted_versions.push(ver);
                    }
                }
            }
            protected_versions.sort();
            omitted_versions.sort();
            DepcleanEntry {
                cpv: pkg.cpv.to_string(),
                slot: pkg.slot.slot.clone(),
                repo: pkg.repo.clone(),
                protected_versions,
                omitted_versions,
                size_bytes: pkg.size,
            }
        })
        .collect();

    let mut protected: Vec<ProtectedTarget> = ctx
        .targeted_vdb
        .iter()
        .copied()
        .filter(|&idx| ctx.kept[idx])
        .map(|idx| {
            let pkg = &vdb.packages[idx];
            ProtectedTarget {
                cpv: pkg.cpv.to_string(),
                slot: pkg.slot.slot.clone(),
                pulled_by: ctx.reverse_deps_for(idx),
            }
        })
        .collect();
    protected.sort_by(|a, b| a.cpv.cmp(&b.cpv));

    let mut deselect_atoms = Vec::new();
    if targeted_mode && req.deselect && !clean_set.is_empty() {
        let mut seen = HashSet::new();
        for raw in &config.sets.selected {
            let Ok(atom) = raw.parse::<DepAtom>() else {
                continue;
            };
            let g = GroundedAtom::from_dep_atom(&atom, &empty_use);
            let hits = ctx.matching_vdb_indices(&g);
            if !hits.is_empty()
                && hits.iter().any(|i| clean_set.contains(i))
                && hits.iter().all(|i| clean_set.contains(i))
                && seen.insert(raw.clone())
            {
                deselect_atoms.push(raw.clone());
            }
        }
    }

    let installed_count = vdb.len();
    let required_count = installed_count.saturating_sub(remove.len());
    let total_size_bytes = remove
        .iter()
        .map(|e| e.size_bytes)
        .fold(0u64, u64::saturating_add);
    Ok(DepcleanPlan {
        schema_version: SCHEMA_VERSION,
        remove,
        protected,
        deselect_atoms,
        installed_count,
        world_count: config.sets.selected.len(),
        system_count: config.sets.system.len(),
        profile_count: config.sets.profile.len(),
        required_count,
        total_size_bytes,
        warnings,
        elapsed_ms: t0.elapsed().as_millis() as u64,
    })
}

impl<'a> DepcleanCtx<'a> {
    /// Initializes a VDB-only reverse-dependency context for `depclean` or `why`.
    pub(crate) fn new(config: &PortageConfig, vdb: &'a VdbIndex, with_bdeps: bool) -> Self {
        let profile_iuse_eff = UseEvaluator::new(config).profile_iuse_effective().clone();
        let metas: Vec<VdbMeta> = vdb
            .packages
            .iter()
            .map(|p| build_vdb_meta(p, &profile_iuse_eff))
            .collect();
        let provided_cpvs: Vec<Cpv> = config
            .package_provided
            .iter()
            .filter_map(|s| s.parse::<Cpv>().ok())
            .collect();
        let n = vdb.packages.len();
        Self {
            vdb,
            metas,
            provided_cpvs,
            targeted_vdb: HashSet::new(),
            kept: vec![false; n],
            expanded: vec![false; n],
            queue: VecDeque::new(),
            reverse_edges: vec![BTreeSet::new(); n],
            pending_any_of: Vec::new(),
            with_bdeps,
        }
    }

    /// Seeds the four Portage world protection roots: `@system`, `@profile`,
    /// `@world_sets`, and `@selected` (skipping `@selected` atoms that match
    /// targeted packages when `deselect_targeted` is `true`).
    pub(crate) fn seed_world_roots(&mut self, config: &PortageConfig, deselect_targeted: bool) {
        let empty_use = BTreeSet::new();
        for raw in &config.sets.system {
            if let Ok(atom) = raw.parse::<DepAtom>() {
                let g = GroundedAtom::from_dep_atom(&atom, &empty_use);
                self.protect_atom(&RevSource::System, &g);
            }
        }
        for raw in &config.sets.profile {
            if let Ok(atom) = raw.parse::<DepAtom>() {
                let g = GroundedAtom::from_dep_atom(&atom, &empty_use);
                self.protect_atom(&RevSource::Profile, &g);
            }
        }
        for set_name in &config.sets.world_sets {
            let mut visited = HashSet::new();
            let mut set_atoms = Vec::new();
            if expand_set_atoms(config, self.vdb, set_name, &mut visited, &mut set_atoms).is_ok() {
                let source = RevSource::WorldSet(set_name.clone());
                for atom in set_atoms {
                    let g = GroundedAtom::from_dep_atom(&atom, &empty_use);
                    self.protect_atom(&source, &g);
                }
            }
        }
        for raw in &config.sets.selected {
            let Ok(atom) = raw.parse::<DepAtom>() else {
                continue;
            };
            let g = GroundedAtom::from_dep_atom(&atom, &empty_use);
            if deselect_targeted
                && self
                    .matching_vdb_indices(&g)
                    .into_iter()
                    .any(|idx| self.targeted_vdb.contains(&idx))
            {
                continue;
            }
            self.protect_atom(&RevSource::Selected, &g);
        }
    }

    /// Returns `true` if `vdb.packages[idx]` is reachable from the seeded roots.
    pub(crate) fn is_kept(&self, idx: usize) -> bool {
        self.kept[idx]
    }

    /// Returns all structured reverse-dependency protection edges for `idx`.
    pub(crate) fn reverse_edges(&self, idx: usize) -> &BTreeSet<RevEdge> {
        &self.reverse_edges[idx]
    }

    /// Formats `reverse_edges[idx]` as deduplicated `mortis_plan::ReverseDep`s.
    fn reverse_deps_for(&self, idx: usize) -> Vec<ReverseDep> {
        let mut set: BTreeSet<ReverseDep> = BTreeSet::new();
        for edge in &self.reverse_edges[idx] {
            let parent = match &edge.source {
                RevSource::Selected => "@selected".to_owned(),
                RevSource::System => "@system".to_owned(),
                RevSource::Profile => "@profile".to_owned(),
                RevSource::WorldSet(name) => format!("@{name}"),
                RevSource::Exclude => "--exclude".to_owned(),
                RevSource::Pkg { idx: p, .. } => self.vdb.packages[*p].cpv.to_string(),
            };
            set.insert(ReverseDep {
                parent,
                atom: edge.atom.clone(),
            });
        }
        set.into_iter().collect()
    }

    fn is_provided(&self, atom: &GroundedAtom) -> bool {
        self.provided_cpvs.iter().any(|cpv| atom.matches_cpv(cpv))
    }

    /// Returns all installed VDB indices matching `atom`, sorted ascending by
    /// `(version, counter)` so `.last()` matches Portage `vardb.match_pkgs(atom)[-1]`.
    pub(crate) fn matching_vdb_indices(&self, atom: &GroundedAtom) -> Vec<usize> {
        let Some(idxs) = self.vdb.by_cpn.get(&atom.cpn) else {
            return Vec::new();
        };
        let mut out: Vec<usize> = idxs
            .iter()
            .copied()
            .filter(|&i| {
                let p = &self.vdb.packages[i];
                let m = &self.metas[i];
                atom.matches_full(
                    &p.cpv,
                    &p.slot,
                    (!p.repo.is_empty()).then_some(p.repo.as_str()),
                    &m.iuse_effective,
                    &m.enabled,
                )
            })
            .collect();
        out.sort_by(|&a, &b| {
            let pa = &self.vdb.packages[a];
            let pb = &self.vdb.packages[b];
            pa.cpv
                .version
                .cmp(&pb.cpv.version)
                .then_with(|| pa.counter.cmp(&pb.counter))
        });
        out
    }

    /// Selects the preferred installed match for `atom`: highest non-targeted
    /// match if any exists (so targeted removal of one slot succeeds when
    /// another kept slot satisfies an unslotted dep), otherwise highest match
    /// (`matches.last()`).
    fn pick_best_match(&self, atom: &GroundedAtom) -> Option<usize> {
        let matches = self.matching_vdb_indices(atom);
        if matches.is_empty() {
            return None;
        }
        if !self.targeted_vdb.is_empty()
            && let Some(&kept_hit) = matches
                .iter()
                .rev()
                .find(|&&i| !self.targeted_vdb.contains(&i))
        {
            return Some(kept_hit);
        }
        matches.last().copied()
    }

    fn mark_kept(&mut self, idx: usize) {
        if !self.kept[idx] {
            self.kept[idx] = true;
            self.queue.push_back(idx);
        }
    }

    fn record_rdep(&mut self, idx: usize, source: RevSource, atom: String) {
        self.reverse_edges[idx].insert(RevEdge { source, atom });
    }

    fn protect_atom(&mut self, source: &RevSource, atom: &GroundedAtom) {
        if atom.blocker.is_blocker() || self.is_provided(atom) {
            return;
        }
        if let Some(best) = self.pick_best_match(atom) {
            self.mark_kept(best);
            self.record_rdep(best, source.clone(), atom.to_string());
        }
    }

    pub(crate) fn run_fixed_point(&mut self) {
        loop {
            while let Some(idx) = self.queue.pop_front() {
                if self.expanded[idx] {
                    continue;
                }
                self.expanded[idx] = true;
                self.expand_pkg_deps(idx);
            }

            // Phase B1: settle any `|| ( )` already satisfied by currently-kept packages.
            for i in 0..self.pending_any_of.len() {
                if self.pending_any_of[i].resolved {
                    continue;
                }
                let satisfied_branch = self.pending_any_of[i]
                    .branches
                    .iter()
                    .position(|atoms| self.branch_satisfied_by_kept(atoms));
                if let Some(bi) = satisfied_branch {
                    self.pending_any_of[i].resolved = true;
                    let parent = self.pending_any_of[i].parent.clone();
                    let atoms = self.pending_any_of[i].branches[bi].clone();
                    for atom in &atoms {
                        if atom.blocker.is_blocker() || self.is_provided(atom) {
                            continue;
                        }
                        if let Some(hit) = self
                            .matching_vdb_indices(atom)
                            .into_iter()
                            .rev()
                            .find(|&idx| self.kept[idx])
                        {
                            self.record_rdep(hit, parent.clone(), atom.to_string());
                        }
                    }
                }
            }

            // Phase B2: resolve the first still-unsatisfied `|| ( )` by picking
            // the leftmost branch fully satisfied by installed VDB packages.
            let mut pulled = false;
            for i in 0..self.pending_any_of.len() {
                if self.pending_any_of[i].resolved {
                    continue;
                }
                let chosen = self.pending_any_of[i]
                    .branches
                    .iter()
                    .position(|atoms| self.branch_satisfied_by_vdb(atoms));
                self.pending_any_of[i].resolved = true;
                if let Some(bi) = chosen {
                    let parent = self.pending_any_of[i].parent.clone();
                    let atoms = self.pending_any_of[i].branches[bi].clone();
                    for atom in &atoms {
                        self.protect_atom(&parent, atom);
                    }
                    if !self.queue.is_empty() {
                        pulled = true;
                        break;
                    }
                }
            }

            if !pulled && self.queue.is_empty() {
                break;
            }
        }
    }

    fn expand_pkg_deps(&mut self, idx: usize) {
        let pkg = &self.vdb.packages[idx];
        let enabled = self.metas[idx].enabled.clone();
        let mut raws: Vec<(DepClass, &str)> = vec![
            (DepClass::Rdepend, &pkg.rdepend),
            (DepClass::Pdepend, &pkg.pdepend),
            (DepClass::Idepend, &pkg.idepend),
        ];
        if self.with_bdeps {
            raws.push((DepClass::Depend, &pkg.depend));
            raws.push((DepClass::Bdepend, &pkg.bdepend));
        }
        for (class, raw) in raws {
            if raw.trim().is_empty() {
                continue;
            }
            if let Ok(parsed) = parse_dep_expr(raw) {
                let grounded = ground_dep_expr(&parsed, &enabled);
                let source = RevSource::Pkg { idx, class };
                self.apply_grounded_exprs(&source, &grounded);
            }
        }
    }

    fn apply_grounded_exprs(&mut self, source: &RevSource, exprs: &[GroundedExpr]) {
        for expr in exprs {
            match expr {
                GroundedExpr::Atom(atom) => self.protect_atom(source, atom),
                GroundedExpr::AllOf(inner) => self.apply_grounded_exprs(source, inner),
                GroundedExpr::AnyOf(branches) => {
                    let flat_branches: Vec<Vec<GroundedAtom>> =
                        branches.iter().flat_map(flatten_branch_options).collect();
                    if !flat_branches.is_empty() {
                        self.pending_any_of.push(PendingAnyOf {
                            parent: source.clone(),
                            branches: flat_branches,
                            resolved: false,
                        });
                    }
                }
            }
        }
    }

    fn branch_satisfied_by_kept(&self, atoms: &[GroundedAtom]) -> bool {
        atoms.iter().all(|a| {
            a.blocker.is_blocker()
                || self.is_provided(a)
                || self
                    .matching_vdb_indices(a)
                    .into_iter()
                    .any(|idx| self.kept[idx])
        })
    }

    fn branch_satisfied_by_vdb(&self, atoms: &[GroundedAtom]) -> bool {
        atoms.iter().all(|a| {
            a.blocker.is_blocker()
                || self.is_provided(a)
                || !self.matching_vdb_indices(a).is_empty()
        })
    }
}

/// Expands a grounded branch expression into DNF conjunctions of atoms so
/// nested `|| ( ( a b ) c )` and `|| ( || ( a b ) c )` evaluate cleanly.
fn flatten_branch_options(expr: &GroundedExpr) -> Vec<Vec<GroundedAtom>> {
    match expr {
        GroundedExpr::Atom(a) => vec![vec![(**a).clone()]],
        GroundedExpr::AllOf(items) => {
            let mut acc: Vec<Vec<GroundedAtom>> = vec![Vec::new()];
            for item in items {
                let sub = flatten_branch_options(item);
                let mut next = Vec::new();
                for prefix in &acc {
                    for tail in &sub {
                        let mut combined = prefix.clone();
                        combined.extend(tail.iter().cloned());
                        next.push(combined);
                    }
                }
                acc = next;
                if acc.len() > 64 {
                    acc.truncate(64);
                }
            }
            acc
        }
        GroundedExpr::AnyOf(branches) => branches.iter().flat_map(flatten_branch_options).collect(),
    }
}

fn build_vdb_meta(vdb: &VdbPkg, profile_iuse_eff: &BTreeSet<String>) -> VdbMeta {
    let explicit: BTreeSet<String> = vdb.iuse.iter().map(|e| e.flag.clone()).collect();
    let mut iuse_effective = match &vdb.iuse_effective {
        Some(s) => s.clone(),
        None => {
            let mut s = explicit.clone();
            s.extend(profile_iuse_eff.iter().cloned());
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
    VdbMeta {
        iuse_effective,
        enabled,
    }
}

fn format_not_installed_warning(vdb: &VdbIndex, raw: &str) -> String {
    match format_did_you_mean(vdb.by_cpn.keys(), raw) {
        Some(dym) => format!("no installed package matching '{raw}' ({dym})"),
        None => format!("no installed package matching '{raw}'"),
    }
}

fn parse_atom_list(
    config: &PortageConfig,
    vdb: &VdbIndex,
    raws: &[String],
    warnings: &mut Vec<String>,
    label: &str,
) -> Result<Vec<(String, DepAtom)>, PlanError> {
    let mut out = Vec::new();
    for raw in raws {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(set_name) = trimmed.strip_prefix('@') {
            let mut visited = HashSet::new();
            let mut atoms = Vec::new();
            expand_set_atoms(config, vdb, set_name, &mut visited, &mut atoms)?;
            for atom in atoms {
                out.push((trimmed.to_owned(), atom));
            }
            continue;
        }
        match resolve_vdb_target(vdb, trimmed, label) {
            VdbTargetResult::Atom(atom) => out.push((trimmed.to_owned(), atom)),
            VdbTargetResult::NotInstalled { suggestion } => {
                let msg = match suggestion {
                    Some(dym) => format!("no installed package matching '{trimmed}' ({dym})"),
                    None => format!("no installed package matching '{trimmed}'"),
                };
                warnings.push(msg);
            }
            VdbTargetResult::Ambiguous(err) | VdbTargetResult::Invalid(err) => {
                return Err(PlanError::Source(err.format_flat()));
            }
        }
    }
    Ok(out)
}

fn push_parsed_atoms<'a>(raws: impl IntoIterator<Item = &'a str>, out: &mut Vec<DepAtom>) {
    for raw in raws {
        if let Ok(atom) = raw.parse::<DepAtom>() {
            out.push(atom);
        }
    }
}

fn expand_set_atoms(
    config: &PortageConfig,
    vdb: &VdbIndex,
    name: &str,
    visited: &mut HashSet<String>,
    out: &mut Vec<DepAtom>,
) -> Result<(), PlanError> {
    if !visited.insert(name.to_owned()) {
        return Ok(());
    }
    let sets = &config.sets;
    let has_world_preserved = sets.world_sets.iter().any(|s| s == "preserved-rebuild");
    match name {
        "world" => {
            let world = sets.world_atoms();
            push_parsed_atoms(world.iter().map(String::as_str), out);
            if has_world_preserved {
                expand_set_atoms(config, vdb, "preserved-rebuild", visited, out)?;
            }
        }
        "system" => push_parsed_atoms(sets.system.iter().map(String::as_str), out),
        "profile" => push_parsed_atoms(sets.profile.iter().map(String::as_str), out),
        "selected" => {
            push_parsed_atoms(sets.selected.iter().map(String::as_str), out);
            if has_world_preserved {
                expand_set_atoms(config, vdb, "preserved-rebuild", visited, out)?;
            }
        }
        "installed" => {
            for pkg in &vdb.packages {
                if let Ok(atom) = format!("={}", pkg.cpv).parse::<DepAtom>() {
                    out.push(atom);
                }
            }
        }
        "preserved-rebuild" => {
            for entry in &sets.preserved_rebuild {
                if let Ok(cpv) = entry.cpv.parse::<Cpv>()
                    && let Ok(atom) = format!("={cpv}").parse::<DepAtom>()
                {
                    out.push(atom);
                }
            }
        }
        other => {
            let Some(entries) = sets.custom.get(other) else {
                let msg = match format_set_did_you_mean(config, other) {
                    Some(dym) => format!("unknown package set '@{other}' ({dym})"),
                    None => format!("unknown package set '@{other}'"),
                };
                return Err(PlanError::Source(msg));
            };
            for raw in entries {
                let t = raw.trim();
                if let Some(sub) = t.strip_prefix('@') {
                    expand_set_atoms(config, vdb, sub, visited, out)?;
                } else if let Ok(atom) = t.parse::<DepAtom>() {
                    out.push(atom);
                }
            }
        }
    }
    Ok(())
}

/// Topologically orders `clean_set` so dependents are unmerged BEFORE their
/// dependencies (`u -> v` means `u` depends on `v`, so `u` is removed first).
/// Cycles break in priority order `PDEPEND(0) -> DEPEND/BDEPEND(1) -> RDEPEND(2) -> IDEPEND(3)`.
fn order_removals(ctx: &DepcleanCtx<'_>, clean_set: &HashSet<usize>) -> Vec<usize> {
    if clean_set.is_empty() {
        return Vec::new();
    }
    // Map (parent u, dep v) -> highest priority edge between u and v.
    let mut edges: BTreeMap<(usize, usize), u8> = BTreeMap::new();
    for &u in clean_set {
        let pkg = &ctx.vdb.packages[u];
        let enabled = &ctx.metas[u].enabled;
        let classes: [(&str, u8); 5] = [
            (&pkg.pdepend, 0),
            (&pkg.depend, 1),
            (&pkg.bdepend, 1),
            (&pkg.rdepend, 2),
            (&pkg.idepend, 3),
        ];
        for (raw, prio) in classes {
            if raw.trim().is_empty() {
                continue;
            }
            let Ok(parsed) = parse_dep_expr(raw) else {
                continue;
            };
            let grounded = ground_dep_expr(&parsed, enabled);
            collect_removal_edges(ctx, clean_set, u, prio, &grounded, &mut edges);
        }
    }

    let mut remaining: BTreeSet<usize> = clean_set.iter().copied().collect();
    let mut order = Vec::with_capacity(clean_set.len());

    while !remaining.is_empty() {
        let mut chosen_tier: Option<u8> = None;
        let mut ready: Vec<usize> = Vec::new();
        for tier in [None, Some(0u8), Some(1), Some(2), Some(3)] {
            let mut in_deg: HashMap<usize, usize> =
                remaining.iter().map(|&n| (n, 0usize)).collect();
            for (&(u, v), &prio) in &edges {
                if !remaining.contains(&u) || !remaining.contains(&v) {
                    continue;
                }
                if tier.is_some_and(|drop_max| prio <= drop_max) {
                    continue;
                }
                *in_deg.get_mut(&v).unwrap() += 1;
            }
            let roots: Vec<usize> = in_deg
                .into_iter()
                .filter_map(|(n, deg)| (deg == 0).then_some(n))
                .collect();
            if !roots.is_empty() {
                chosen_tier = tier;
                ready = roots;
                break;
            }
        }

        if chosen_tier.is_some() {
            // Cycle-breaking tier: pop only one node (lowest full in-degree)
            // to minimize broken edges (matching Portage `actions.py:1995`).
            let mut full_in: HashMap<usize, usize> = ready.iter().map(|&n| (n, 0usize)).collect();
            for &(u, v) in edges.keys() {
                if remaining.contains(&u)
                    && let Some(d) = full_in.get_mut(&v)
                {
                    *d += 1;
                }
            }
            ready.sort_by(|&a, &b| {
                full_in[&a]
                    .cmp(&full_in[&b])
                    .then_with(|| ctx.vdb.packages[a].cpv.cmp(&ctx.vdb.packages[b].cpv))
            });
            ready.truncate(1);
        } else {
            ready.sort_by(|&a, &b| ctx.vdb.packages[a].cpv.cmp(&ctx.vdb.packages[b].cpv));
        }

        for node in ready {
            remaining.remove(&node);
            order.push(node);
        }
    }

    order
}

fn collect_removal_edges(
    ctx: &DepcleanCtx<'_>,
    clean_set: &HashSet<usize>,
    u: usize,
    prio: u8,
    exprs: &[GroundedExpr],
    edges: &mut BTreeMap<(usize, usize), u8>,
) {
    for expr in exprs {
        match expr {
            GroundedExpr::Atom(atom) => {
                if atom.blocker.is_blocker() {
                    continue;
                }
                for v in ctx.matching_vdb_indices(atom) {
                    if v != u && clean_set.contains(&v) {
                        edges
                            .entry((u, v))
                            .and_modify(|p| *p = (*p).max(prio))
                            .or_insert(prio);
                    }
                }
            }
            GroundedExpr::AllOf(inner) | GroundedExpr::AnyOf(inner) => {
                collect_removal_edges(ctx, clean_set, u, prio, inner, edges);
            }
        }
    }
}
