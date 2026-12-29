//! Post-solve Phase 2.1 diagnostics and Portage metadata enrichment:
//! - [`WorldMatcher`]: `@system` / `@world` (+ non-`--oneshot` explicit target)
//!   membership matching Portage `_emerge/resolver/output.py:665-700`.
//! - [`compute_keyword_tag`]: `#` / `*` / `~` priority badge via `mortis-store`.
//! - [`compute_rebuild_causes`]: groups `ChangeKind::SlotRebuild` actions by
//!   the upstream sub-slot change(s) that broke their VDB bound `:=` deps.
//! - [`compute_skipped_updates`]: fast post-solve scan during `-u` explaining
//!   why higher visible repo versions were skipped.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use mortis_plan::{KeywordTag, RebuildCause, SkippedUpdate};
use mortis_pms::{Cpn, Cpv, DepAtom, Slot, parse_dep_expr};
use mortis_store::config::PortageConfig;
use mortis_store::use_eval::{KeywordStatus, PkgMeta};
use mortis_store::vdb::VdbIndex;
use resolvo::SolvableId;

use crate::intern::SolvableEntry;
use crate::model::{ExclusionTag, GroundedAtom, GroundedExpr, ground_dep_expr};
use crate::provider::{CandidateMeta, PortageProvider, SolveOutput};
use crate::sets::{ExpandedSet, SetExpansionCache, expand_set, selected_only_atoms};
use crate::updates::{ScopedUpdates, rewrite_dep_atom, rewrite_dep_expr};

const MAX_CANDIDATE_DETAILS: usize = 5;

/// Matches packages against `@system`, `@profile`, `@world_sets`, `@selected`,
/// and explicit non-`--oneshot` CLI targets (Portage `_emerge/resolver/output.py:check_system_world`).
#[derive(Debug)]
pub(crate) struct WorldMatcher {
    system_by_cpn: HashMap<Cpn, Vec<DepAtom>>,
    profile_by_cpn: HashMap<Cpn, Vec<DepAtom>>,
    world_sets_by_cpn: HashMap<Cpn, Vec<(String, DepAtom)>>,
    /// `@world_sets` entries that failed to expand (e.g. plugin failure): used
    /// to fail closed when a blocker attempts to auto-uninstall an installed
    /// package (D-02).
    world_set_errors: Vec<(String, String)>,
    selected_by_cpn: HashMap<Cpn, Vec<DepAtom>>,
    explicit_by_cpn: HashMap<Cpn, Vec<DepAtom>>,
    oneshot: bool,
}

impl WorldMatcher {
    /// Builds a matcher from loaded Portage sets (`@system`, `@profile`,
    /// `@world_sets`, `@selected`), sharing `set_cache` with `Engine`'s active
    /// `set_expander` so plugin-backed `@world_sets` are expanded once and
    /// plugin errors fail closed on blocker uninstall checks (D-02).
    pub(crate) fn from_config(
        config: &PortageConfig,
        updates: &ScopedUpdates,
        vdb: &VdbIndex,
        oneshot: bool,
        set_cache: &mut SetExpansionCache<'_>,
    ) -> Self {
        let sets = &config.sets;
        let mut system_by_cpn: HashMap<Cpn, Vec<DepAtom>> = HashMap::new();
        for raw in &sets.system {
            if let Ok(atom) = raw.parse::<DepAtom>() {
                let atom = rewrite_dep_atom(updates.for_repo(atom.repo.as_deref()), &atom);
                system_by_cpn
                    .entry(atom.cpn.clone())
                    .or_default()
                    .push(atom);
            }
        }
        let mut profile_by_cpn: HashMap<Cpn, Vec<DepAtom>> = HashMap::new();
        for raw in &sets.profile {
            if let Ok(atom) = raw.parse::<DepAtom>() {
                let atom = rewrite_dep_atom(updates.for_repo(atom.repo.as_deref()), &atom);
                profile_by_cpn
                    .entry(atom.cpn.clone())
                    .or_default()
                    .push(atom);
            }
        }
        let mut world_sets_by_cpn: HashMap<Cpn, Vec<(String, DepAtom)>> = HashMap::new();
        let mut world_set_errors: Vec<(String, String)> = Vec::new();
        if !sets.world_sets.is_empty() {
            for set_name in &sets.world_sets {
                let clean_name = set_name.trim().trim_start_matches('@');
                if clean_name.is_empty() {
                    continue;
                }
                let mut visited = HashSet::new();
                let mut expanded = ExpandedSet::default();
                match expand_set(
                    config,
                    vdb,
                    clean_name,
                    &mut visited,
                    set_cache,
                    false,
                    &mut expanded,
                ) {
                    Ok(()) => {
                        for atom in expanded.atoms {
                            world_sets_by_cpn
                                .entry(atom.cpn.clone())
                                .or_default()
                                .push((clean_name.to_owned(), atom));
                        }
                    }
                    Err(err) => {
                        world_set_errors.push((clean_name.to_owned(), err.format_flat()));
                    }
                }
            }
        }
        let mut selected_by_cpn: HashMap<Cpn, Vec<DepAtom>> = HashMap::new();
        for raw in selected_only_atoms(config) {
            if let Ok(atom) = raw.parse::<DepAtom>() {
                let atom = rewrite_dep_atom(updates.for_repo(atom.repo.as_deref()), &atom);
                selected_by_cpn
                    .entry(atom.cpn.clone())
                    .or_default()
                    .push(atom);
            }
        }
        Self {
            system_by_cpn,
            profile_by_cpn,
            world_sets_by_cpn,
            world_set_errors,
            selected_by_cpn,
            explicit_by_cpn: HashMap::new(),
            oneshot,
        }
    }

    /// Registers an explicit CLI target atom (used for `in_world` when `!oneshot`).
    pub(crate) fn push_explicit(&mut self, atom: DepAtom) {
        self.explicit_by_cpn
            .entry(atom.cpn.clone())
            .or_default()
            .push(atom);
    }

    /// Returns `true` if `(cpv, slot, repo)` belongs to `@system`.
    pub(crate) fn is_in_system(&self, cpv: &Cpv, slot: &Slot, repo: Option<&str>) -> bool {
        self.system_by_cpn
            .get(&cpv.cpn())
            .is_some_and(|atoms| atoms.iter().any(|a| a.matches_pkg(cpv, Some(slot), repo)))
    }

    /// Returns the owning protected set label (`@system`, `@profile`,
    /// `@<world_set> (@world)`, or `@selected (@world)`) if `(cpv, slot, repo)`
    /// is protected against blocker-induced auto-uninstall, or fails closed if
    /// any `@world_sets` entry failed to expand (D-02).
    pub(crate) fn protected_set_label(
        &self,
        cpv: &Cpv,
        slot: &Slot,
        repo: Option<&str>,
    ) -> Option<String> {
        self.protected_set_label_unless_superseded(cpv, slot, repo, std::iter::empty())
    }

    /// Like [`Self::protected_set_label`], but treats a matching protected-set
    /// atom as superseded (not blocking auto-uninstall of an obsolete slot)
    /// when at least one surviving candidate in `others` also satisfies that
    /// exact atom (e.g. unslotted `@world` `sys-devel/gcc` satisfied by `gcc:14`
    /// or `gcc:15` while `gcc:13` is soft-blocked).
    pub(crate) fn protected_set_label_unless_superseded<'a>(
        &self,
        cpv: &Cpv,
        slot: &Slot,
        repo: Option<&str>,
        others: impl IntoIterator<Item = (&'a Cpv, &'a Slot, Option<&'a str>)> + Clone,
    ) -> Option<String> {
        if let Some(label) = self.known_protected_set_label(cpv, slot, repo, others) {
            return Some(label);
        }
        if let Some((set_name, err)) = self.world_set_errors.first() {
            return Some(format!(
                "unverified @world_sets entry '@{set_name}' ({err})"
            ));
        }
        None
    }

    fn known_protected_set_label<'a>(
        &self,
        cpv: &Cpv,
        slot: &Slot,
        repo: Option<&str>,
        others: impl IntoIterator<Item = (&'a Cpv, &'a Slot, Option<&'a str>)> + Clone,
    ) -> Option<String> {
        let cpn = cpv.cpn();
        let unsuperseded = |a: &DepAtom| {
            a.matches_pkg(cpv, Some(slot), repo)
                && !others
                    .clone()
                    .into_iter()
                    .any(|(ocpv, oslot, orepo)| a.matches_pkg(ocpv, Some(oslot), orepo))
        };
        if self
            .system_by_cpn
            .get(&cpn)
            .is_some_and(|atoms| atoms.iter().any(unsuperseded))
        {
            return Some("@system".to_owned());
        }
        if self
            .profile_by_cpn
            .get(&cpn)
            .is_some_and(|atoms| atoms.iter().any(unsuperseded))
        {
            return Some("@profile".to_owned());
        }
        if let Some((set_name, _)) = self
            .world_sets_by_cpn
            .get(&cpn)
            .and_then(|atoms| atoms.iter().find(|(_, a)| unsuperseded(a)))
        {
            return Some(format!("@{set_name} (@world)"));
        }
        if self
            .selected_by_cpn
            .get(&cpn)
            .is_some_and(|atoms| atoms.iter().any(unsuperseded))
        {
            return Some("@selected (@world)".to_owned());
        }
        None
    }

    /// Returns `true` if `(cpv, slot, repo)` belongs to `@world` or (when
    /// `!oneshot`) matches an explicit CLI target.
    pub(crate) fn is_in_world(&self, cpv: &Cpv, slot: &Slot, repo: Option<&str>) -> bool {
        if self
            .known_protected_set_label(cpv, slot, repo, std::iter::empty())
            .is_some()
        {
            return true;
        }
        !self.oneshot
            && self
                .explicit_by_cpn
                .get(&cpv.cpn())
                .is_some_and(|atoms| atoms.iter().any(|a| a.matches_pkg(cpv, Some(slot), repo)))
    }
}

/// Computes Portage's priority keyword/unmask badge (`#` -> `*` -> `~` -> none)
/// for a mergeable solvable.
pub(crate) fn compute_keyword_tag(
    provider: &PortageProvider<'_>,
    entry: &SolvableEntry,
) -> Option<KeywordTag> {
    let data = provider.data();
    let status = match *entry {
        SolvableEntry::Ebuild { repo_idx, .. } => {
            let pkg = &data.repos.packages[repo_idx];
            provider.evaluator().keyword_status(&PkgMeta::from(pkg))
        }
        SolvableEntry::Binpkg { binpkg_idx, .. } => {
            let pkg = &data.binpkgs.packages[binpkg_idx];
            let (eff_cpv, eff_slot) = provider.updates().effective_binpkg_cpv_slot(pkg);
            if pkg.keywords.is_empty()
                && let Some(eb) = data
                    .repos
                    .find(
                        &eff_cpv,
                        (!pkg.repo.is_empty()).then_some(pkg.repo.as_str()),
                    )
                    .or_else(|| data.repos.find(&eff_cpv, None))
            {
                provider.evaluator().keyword_status(&PkgMeta::from(eb))
            } else {
                let mut pm = PkgMeta::from(pkg);
                pm.cpv = &eff_cpv;
                pm.slot = &eff_slot;
                provider.evaluator().keyword_status(&pm)
            }
        }
        SolvableEntry::Vdb { .. } | SolvableEntry::AnyOfBranch { .. } => return None,
    };
    match status {
        KeywordStatus::Accepted => None,
        KeywordStatus::Testing => Some(KeywordTag::Testing),
        KeywordStatus::MissingKeyword => Some(KeywordTag::MissingKeyword),
        KeywordStatus::Unmasked => Some(KeywordTag::Unmasked),
    }
}

/// Groups every `ChangeKind::SlotRebuild` action by the upstream sub-slot
/// change(s) that invalidated its installed VDB bound `:=` dependency.
pub(crate) fn compute_rebuild_causes(
    provider: &PortageProvider<'_>,
    solved: &SolveOutput,
    solved_by_slot: &HashMap<(Cpn, String), (SolvableId, SolvableEntry, &CandidateMeta)>,
) -> Vec<RebuildCause> {
    if solved.subslot_rebuilds.is_empty() {
        return Vec::new();
    }
    let mut grouped: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
    let solved_subslots: HashMap<(Cpn, String), String> = solved_by_slot
        .iter()
        .map(|(k, (_, _, m))| (k.clone(), m.slot.effective_subslot().to_owned()))
        .collect();

    for key in &solved.subslot_rebuilds {
        let Some((_, _, rebuilt_meta)) = solved_by_slot.get(key) else {
            continue;
        };
        let Some(vdb_idx) = provider.canonical_vdb_idx_for_slot(&key.0, &key.1) else {
            continue;
        };
        let Some(binding_idxs) = provider.vdb_bindings_by_idx.get(&vdb_idx) else {
            continue;
        };
        let rebuilt_cpv = rebuilt_meta.cpv.to_string();
        for &bi in binding_idxs {
            let b = &provider.subslot_bindings[bi];
            if !b.is_broken(&solved_subslots) {
                continue;
            }
            for dep in b.all_deps() {
                let Some((_, _, dep_meta)) =
                    solved_by_slot.get(&(dep.dep_cpn.clone(), dep.dep_slot.clone()))
                else {
                    continue;
                };
                let new_ss = dep_meta.slot.effective_subslot();
                if new_ss != dep.bound_subslot {
                    let trigger_slot = format!("{}/{new_ss}", dep_meta.slot.slot);
                    grouped
                        .entry((dep_meta.cpv.to_string(), trigger_slot))
                        .or_default()
                        .insert(rebuilt_cpv.clone());
                }
            }
        }
    }

    grouped
        .into_iter()
        .map(|((trigger_cpv, trigger_slot), rebuilt)| RebuildCause {
            trigger_cpv,
            trigger_slot,
            rebuilt: rebuilt.into_iter().collect(),
        })
        .collect()
}

/// Post-solve `-u` diagnostic pass: identifies installed/updated slots where a
/// higher visible repo version existed but could not be selected, and pins down
/// the failing dependency, blocker, or reverse constraint.
pub(crate) fn compute_skipped_updates(
    provider: &PortageProvider<'_>,
    solved: &SolveOutput,
    solved_by_slot: &HashMap<(Cpn, String), (SolvableId, SolvableEntry, &CandidateMeta)>,
    sorted_slots: &[(Cpn, String)],
) -> Vec<SkippedUpdate> {
    if !provider.request.update || provider.request.usepkgonly {
        return Vec::new();
    }
    let data = provider.data();

    let explicit_atoms: Vec<DepAtom> = provider
        .request
        .targets
        .iter()
        .map(|t| t.trim())
        .filter(|t| !t.is_empty() && !t.starts_with('@'))
        .filter_map(|t| provider.parse_target_atom(t).ok())
        .collect();

    let mut solved_by_cpn: HashMap<&Cpn, Vec<&CandidateMeta>> = HashMap::new();
    for ((cpn, _), (_, _, meta)) in solved_by_slot {
        solved_by_cpn.entry(cpn).or_default().push(*meta);
    }

    let mut out = Vec::new();
    for key in sorted_slots {
        let (_, _, cur_meta) = &solved_by_slot[key];
        let in_upgrade_scope = if cur_meta.is_vdb {
            cur_meta.upgrade_ver_preferred
        } else {
            provider.request.deep || provider.root_target_slots.contains(key)
        };
        if !in_upgrade_scope {
            continue;
        }
        let Some(repo_idxs) = data.repos.by_cpn.get(&key.0) else {
            continue;
        };

        let mut best_skipped: Option<(usize, std::rc::Rc<CandidateMeta>)> = None;
        for &ri in repo_idxs {
            let pkg = &data.repos.packages[ri];
            if pkg.slot.slot != key.1 || pkg.cpv.version <= cur_meta.cpv.version {
                continue;
            }
            let cm = provider.cached_repo_meta(ri);
            if cm.excluded.is_some() {
                continue;
            }
            if !cur_meta.is_vdb
                && explicit_atoms.iter().any(|a| {
                    a.cpn == key.0 && !a.matches_pkg(&pkg.cpv, Some(&pkg.slot), Some(&pkg.repo))
                })
            {
                continue;
            }
            let better = best_skipped.as_ref().is_none_or(|(_, bm)| {
                cm.cpv
                    .version
                    .cmp(&bm.cpv.version)
                    .then_with(|| cm.repo_priority.cmp(&bm.repo_priority))
                    .then_with(|| bm.repo.cmp(&cm.repo))
                    .is_gt()
            });
            if better {
                best_skipped = Some((ri, cm));
            }
        }

        let Some((cand_ri, cand_meta)) = best_skipped else {
            continue;
        };
        let diagnosis = diagnose_skipped_candidate(
            provider,
            solved,
            solved_by_slot,
            &solved_by_cpn,
            cur_meta,
            cand_ri,
            &cand_meta,
        );
        out.push(SkippedUpdate {
            cp_slot: format!("{}:{}", key.0, key.1),
            selected: cur_meta.cpv.to_string(),
            skipped: cand_meta.cpv.to_string(),
            reason: diagnosis.reason,
            required_atom: diagnosis.required_atom,
            candidates: diagnosis.candidates,
        });
    }
    out
}

struct SkipDiagnosis {
    reason: String,
    required_atom: Option<String>,
    candidates: Vec<String>,
}

fn diagnose_skipped_candidate(
    provider: &PortageProvider<'_>,
    solved: &SolveOutput,
    solved_by_slot: &HashMap<(Cpn, String), (SolvableId, SolvableEntry, &CandidateMeta)>,
    solved_by_cpn: &HashMap<&Cpn, Vec<&CandidateMeta>>,
    cur_meta: &CandidateMeta,
    cand_ri: usize,
    cand_meta: &CandidateMeta,
) -> SkipDiagnosis {
    let data = provider.data();
    let cand_pkg = &data.repos.packages[cand_ri];

    let mut blocker_hit: Option<SkipDiagnosis> = None;
    let mut conflict_hit: Option<SkipDiagnosis> = None;

    let max_hops = if provider.request.verbose_conflicts {
        3
    } else {
        1
    };

    for raw in [
        &cand_pkg.rdepend,
        &cand_pkg.depend,
        &cand_pkg.bdepend,
        &cand_pkg.idepend,
        &cand_pkg.pdepend,
    ] {
        if raw.trim().is_empty() {
            continue;
        }
        let Ok(mut expr) = parse_dep_expr(raw) else {
            continue;
        };
        rewrite_dep_expr(provider.updates().for_repo(Some(&cand_pkg.repo)), &mut expr);
        let grounded = ground_dep_expr(&expr, &cand_meta.eff_use.enabled);
        for item in &grounded {
            if let Some(diag) = inspect_grounded_expr(
                provider,
                item,
                cand_meta,
                solved_by_cpn,
                &mut blocker_hit,
                &mut conflict_hit,
                max_hops,
            ) {
                return diag;
            }
        }
    }

    if let Some(diag) =
        diagnose_reverse_constraints(provider, solved, solved_by_slot, cur_meta, cand_meta)
    {
        return diag;
    }
    if let Some(diag) = blocker_hit {
        return diag;
    }
    if let Some(diag) = conflict_hit {
        return diag;
    }
    SkipDiagnosis {
        reason: "unsatisfied transitive dependency or slot conflict".to_owned(),
        required_atom: None,
        candidates: Vec::new(),
    }
}

fn inspect_grounded_expr(
    provider: &PortageProvider<'_>,
    expr: &GroundedExpr,
    cand_meta: &CandidateMeta,
    solved_by_cpn: &HashMap<&Cpn, Vec<&CandidateMeta>>,
    blocker_hit: &mut Option<SkipDiagnosis>,
    conflict_hit: &mut Option<SkipDiagnosis>,
    hops_left: u8,
) -> Option<SkipDiagnosis> {
    match expr {
        GroundedExpr::AllOf(items) => {
            for item in items {
                if let Some(d) = inspect_grounded_expr(
                    provider,
                    item,
                    cand_meta,
                    solved_by_cpn,
                    blocker_hit,
                    conflict_hit,
                    hops_left,
                ) {
                    return Some(d);
                }
            }
            None
        }
        GroundedExpr::Atom(atom) => inspect_single_atom(
            provider,
            atom,
            cand_meta,
            solved_by_cpn,
            blocker_hit,
            conflict_hit,
            hops_left,
        ),
        GroundedExpr::AnyOf(branches) => {
            // If any branch has all positive atoms satisfied or satisfiable by visible
            // repo packages, the AnyOf itself isn't immediately blocked.
            let mut first_failure: Option<SkipDiagnosis> = None;
            for branch in branches {
                let mut b_blk = None;
                let mut b_conf = None;
                let fail = inspect_grounded_expr(
                    provider,
                    branch,
                    cand_meta,
                    solved_by_cpn,
                    &mut b_blk,
                    &mut b_conf,
                    0,
                );
                if fail.is_none() && b_blk.is_none() {
                    return None;
                }
                if first_failure.is_none() {
                    first_failure = fail.or(b_blk);
                }
            }
            first_failure
        }
    }
}

fn inspect_single_atom(
    provider: &PortageProvider<'_>,
    atom: &GroundedAtom,
    cand_meta: &CandidateMeta,
    solved_by_cpn: &HashMap<&Cpn, Vec<&CandidateMeta>>,
    blocker_hit: &mut Option<SkipDiagnosis>,
    conflict_hit: &mut Option<SkipDiagnosis>,
    hops_left: u8,
) -> Option<SkipDiagnosis> {
    if provider.is_grounded_provided(atom) {
        return None;
    }
    if atom.blocker.is_blocker() {
        if blocker_hit.is_none()
            && let Some(cands) = solved_by_cpn.get(&atom.cpn)
            && let Some(hit) = cands.iter().find(|m| {
                !(m.cpv.cpn() == cand_meta.cpv.cpn() && m.slot.slot == cand_meta.slot.slot)
                    && m.matches_atom(atom)
            })
        {
            *blocker_hit = Some(SkipDiagnosis {
                reason: "blocked by selected package".to_owned(),
                required_atom: Some(atom.to_string()),
                candidates: vec![format!("conflicts with {}", hit.cpv)],
            });
        }
        return None;
    }

    if solved_by_cpn
        .get(&atom.cpn)
        .is_some_and(|list| list.iter().any(|m| m.matches_atom(atom)))
    {
        return None;
    }

    // Not satisfied by solved universe: inspect repo candidates for `atom`.
    let data = provider.data();
    let mut visible_match: Option<(usize, std::rc::Rc<CandidateMeta>)> = None;
    let mut rejected: Vec<(mortis_pms::Version, String)> = Vec::new();

    if let Some(idxs) = data.repos.by_cpn.get(&atom.cpn) {
        for &ri in idxs {
            let p = &data.repos.packages[ri];
            if !atom.matches_cpv(&p.cpv)
                || !atom.matches_slot(&p.slot)
                || !atom.matches_repo(Some(&p.repo))
            {
                continue;
            }
            let m = provider.cached_repo_meta(ri);
            if let Some(tag) = &m.excluded {
                let arch = data.config.var("ARCH");
                rejected.push((
                    p.cpv.version.clone(),
                    format!(
                        "{}::{} (masked by: {})",
                        p.cpv,
                        p.repo,
                        format_short_exclusion(tag, arch)
                    ),
                ));
            } else if !atom.matches_use(&m.eff_use.iuse_effective, &m.eff_use.enabled) {
                rejected.push((
                    p.cpv.version.clone(),
                    format!("{}::{} (USE mismatch)", p.cpv, p.repo),
                ));
            } else if visible_match
                .as_ref()
                .is_none_or(|(_, bm)| p.cpv.version > bm.cpv.version)
            {
                visible_match = Some((ri, m));
            }
        }
    }

    if let Some((dep_ri, dep_meta)) = visible_match {
        // A visible repo candidate satisfies `atom` — inspect 1 hop deeper or record conflict.
        if hops_left > 0 {
            let dep_pkg = &data.repos.packages[dep_ri];
            for raw in [&dep_pkg.rdepend, &dep_pkg.depend, &dep_pkg.bdepend] {
                if raw.trim().is_empty() {
                    continue;
                }
                if let Ok(mut sub_expr) = parse_dep_expr(raw) {
                    rewrite_dep_expr(
                        provider.updates().for_repo(Some(&dep_pkg.repo)),
                        &mut sub_expr,
                    );
                    let sub_g = ground_dep_expr(&sub_expr, &dep_meta.eff_use.enabled);
                    let mut sub_blk = None;
                    let mut sub_conf = None;
                    for sub in &sub_g {
                        if let Some(sub_diag) = inspect_grounded_expr(
                            provider,
                            sub,
                            &dep_meta,
                            solved_by_cpn,
                            &mut sub_blk,
                            &mut sub_conf,
                            hops_left - 1,
                        ) {
                            let mut cands = vec![format!(
                                "via {}::{} requiring {}",
                                dep_pkg.cpv,
                                dep_pkg.repo,
                                sub_diag.required_atom.as_deref().unwrap_or("dependency")
                            )];
                            cands.extend(sub_diag.candidates);
                            return Some(SkipDiagnosis {
                                reason: sub_diag.reason,
                                required_atom: Some(atom.to_string()),
                                candidates: cands,
                            });
                        }
                    }
                }
            }
        }
        if conflict_hit.is_none()
            && let Some(selected) = solved_by_cpn.get(&atom.cpn).and_then(|v| v.first())
        {
            *conflict_hit = Some(SkipDiagnosis {
                reason: "conflicts with selected version".to_owned(),
                required_atom: Some(atom.to_string()),
                candidates: vec![format!("selected {} does not satisfy {atom}", selected.cpv)],
            });
        }
        return None;
    }

    // No visible repo candidate satisfies `atom`: crisp root cause!
    rejected.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let mut details: Vec<String> = Vec::new();
    for (_, text) in rejected {
        if !details.contains(&text) {
            details.push(text);
        }
    }
    if !provider.request.verbose_conflicts && details.len() > MAX_CANDIDATE_DETAILS {
        let omitted = details.len() - MAX_CANDIDATE_DETAILS;
        details.truncate(MAX_CANDIDATE_DETAILS);
        details.push(format!(
            "... and {omitted} more (use --verbose-conflicts to display all)"
        ));
    }
    if details.is_empty() {
        details.push("no matching ebuild in repositories".to_owned());
    }
    Some(SkipDiagnosis {
        reason: "unsatisfied dependency".to_owned(),
        required_atom: Some(atom.to_string()),
        candidates: details,
    })
}

fn finish_reverse_diag(
    verbose: bool,
    mut hits: Vec<(String, String, String)>,
) -> Option<SkipDiagnosis> {
    if hits.is_empty() {
        return None;
    }
    hits.sort();
    hits.dedup();
    let (reason, first_atom, first_cand) = hits.remove(0);
    let mut candidates = vec![first_cand];
    if verbose {
        for (_, atom, cand) in hits {
            if atom == first_atom {
                candidates.push(cand);
            } else {
                candidates.push(format!("{cand} ({atom})"));
            }
        }
    } else if !hits.is_empty() {
        candidates.push(format!(
            "... and {} more (use --verbose-conflicts to display all)",
            hits.len()
        ));
    }
    Some(SkipDiagnosis {
        reason,
        required_atom: Some(first_atom),
        candidates,
    })
}

fn diagnose_reverse_constraints(
    provider: &PortageProvider<'_>,
    solved: &SolveOutput,
    solved_by_slot: &HashMap<(Cpn, String), (SolvableId, SolvableEntry, &CandidateMeta)>,
    cur_meta: &CandidateMeta,
    cand_meta: &CandidateMeta,
) -> Option<SkipDiagnosis> {
    let data = provider.data();
    let cand_cpn = cand_meta.cpv.cpn();
    let verbose = provider.request.verbose_conflicts;

    // 1. Check installed VDB bound sub-slot holdbacks (e.g. orphaned VDB pinning old sub-slot).
    let mut hypothetical_subslots: HashMap<(Cpn, String), String> = solved_by_slot
        .iter()
        .map(|(k, (_, _, m))| (k.clone(), m.slot.effective_subslot().to_owned()))
        .collect();
    hypothetical_subslots.insert(
        (cand_cpn.clone(), cand_meta.slot.slot.clone()),
        cand_meta.slot.effective_subslot().to_owned(),
    );
    let mut subslot_hits = Vec::new();
    for b in &provider.subslot_bindings {
        let Some(dep) = b.all_deps().find(|d| {
            d.dep_cpn == cand_cpn
                && d.dep_slot == cand_meta.slot.slot
                && d.bound_subslot != cand_meta.slot.effective_subslot()
        }) else {
            continue;
        };
        if !b.is_broken(&hypothetical_subslots) {
            continue;
        }
        let owner_key = (b.vdb_cpn.clone(), b.vdb_slot.clone());
        if let Some((_, _, owner_meta)) = solved_by_slot.get(&owner_key)
            && owner_meta.is_vdb
        {
            let vdb = &data.vdb.packages[b.vdb_idx];
            subslot_hits.push((
                "held back by installed sub-slot dependency".to_owned(),
                format!("{}:{}/{}=", dep.dep_cpn, dep.dep_slot, dep.bound_subslot),
                format!("installed {} binds sub-slot {}", vdb.cpv, dep.bound_subslot),
            ));
        }
    }
    if let Some(diag) = finish_reverse_diag(verbose, subslot_hits) {
        return Some(diag);
    }

    // 2. Check resolved deps of selected actions pinning below `cand_meta` or blocking it.
    let mut rev_hits = Vec::new();
    for (sid, deps) in &solved.resolved_deps {
        let Some(owner) = solved.metas.get(sid) else {
            continue;
        };
        if owner.is_vdb {
            continue;
        }
        if owner.cpv.cpn() == cand_cpn && owner.slot.slot == cand_meta.slot.slot {
            continue;
        }
        let owner_label = owner.cpv.to_string();
        for (_, atom) in deps {
            if let Some(hit) =
                check_reverse_atom(atom, &cand_cpn, &owner_label, false, cur_meta, cand_meta)
            {
                rev_hits.push(hit);
            }
        }
    }

    // 3. Check installed VDB packages that stayed installed and declare a
    //    version upper bound or blocker rejecting `cand_meta`.
    let cand_pkg_names: Vec<String> = provider
        .updates()
        .reverse_move_aliases(&cand_cpn)
        .into_iter()
        .map(|c| c.package)
        .collect();
    for (_, _, owner) in solved_by_slot.values() {
        if !owner.is_vdb {
            continue;
        }
        if owner.cpv.cpn() == cand_cpn && owner.slot.slot == cand_meta.slot.slot {
            continue;
        }
        let Some(vdb_idx) = provider.canonical_vdb_idx_for_slot(&owner.cpv.cpn(), &owner.slot.slot)
        else {
            continue;
        };
        let vdb = &data.vdb.packages[vdb_idx];
        let owner_label = vdb.cpv.to_string();
        let live_sub = provider.dynamic_vdb_deps(vdb_idx);
        let (rdepend, idepend, pdepend) = match &live_sub {
            Some(sub) => (
                sub.rdepend.as_str(),
                sub.idepend.as_str(),
                sub.pdepend.as_str(),
            ),
            None => (
                vdb.rdepend.as_str(),
                vdb.idepend.as_str(),
                vdb.pdepend.as_str(),
            ),
        };
        let vdb_repo = (!vdb.repo.is_empty()).then_some(vdb.repo.as_str());
        let vdb_updates = provider.updates().for_repo(vdb_repo);
        for raw in [rdepend, idepend, pdepend] {
            if !cand_pkg_names.iter().any(|pkg| raw.contains(pkg.as_str())) {
                continue;
            }
            let Ok(mut expr) = parse_dep_expr(raw) else {
                continue;
            };
            rewrite_dep_expr(vdb_updates, &mut expr);
            let grounded = ground_dep_expr(&expr, &owner.eff_use.enabled);
            collect_vdb_reverse_constraints(
                &grounded,
                &owner_label,
                &cand_cpn,
                cur_meta,
                cand_meta,
                &mut rev_hits,
            );
        }
    }
    finish_reverse_diag(verbose, rev_hits)
}

fn collect_vdb_reverse_constraints(
    exprs: &[GroundedExpr],
    owner_label: &str,
    cand_cpn: &Cpn,
    cur_meta: &CandidateMeta,
    cand_meta: &CandidateMeta,
    out: &mut Vec<(String, String, String)>,
) {
    for expr in exprs {
        match expr {
            GroundedExpr::AllOf(v) => {
                collect_vdb_reverse_constraints(v, owner_label, cand_cpn, cur_meta, cand_meta, out);
            }
            GroundedExpr::Atom(atom) => {
                if let Some(hit) =
                    check_reverse_atom(atom, cand_cpn, owner_label, true, cur_meta, cand_meta)
                {
                    out.push(hit);
                }
            }
            GroundedExpr::AnyOf(_) => {}
        }
    }
}

fn check_reverse_atom(
    atom: &GroundedAtom,
    cand_cpn: &Cpn,
    owner_label: &str,
    from_vdb: bool,
    cur_meta: &CandidateMeta,
    cand_meta: &CandidateMeta,
) -> Option<(String, String, String)> {
    if atom.cpn != *cand_cpn {
        return None;
    }
    let scope = if from_vdb { "installed " } else { "" };
    if atom.blocker.is_blocker() {
        if cand_meta.matches_atom(atom) {
            return Some((
                if from_vdb {
                    "blocked by installed package"
                } else {
                    "blocked by selected package"
                }
                .to_owned(),
                atom.to_string(),
                format!("declared by {scope}{owner_label}"),
            ));
        }
    } else if cur_meta.matches_atom(atom) && !cand_meta.matches_atom(atom) {
        return Some((
            if from_vdb {
                "held back by installed dependency constraint"
            } else {
                "held back by dependency constraint"
            }
            .to_owned(),
            atom.to_string(),
            format!("required by {scope}{owner_label}"),
        ));
    }
    None
}

fn format_short_exclusion(tag: &ExclusionTag, arch: Option<&str>) -> String {
    match tag {
        ExclusionTag::Keyword { missing } => {
            if missing.iter().any(|k| k == "**") {
                return "missing keyword".to_owned();
            }
            if let Some(arch) = arch.filter(|a| !a.is_empty()) {
                let tilde = format!("~{arch}");
                if missing.iter().any(|k| k == &tilde) {
                    return format!("{tilde} keyword");
                }
                if missing.iter().any(|k| k == arch) {
                    return format!("{arch} keyword");
                }
            }
            format!("{} keyword", missing.join(", "))
        }
        ExclusionTag::Masked { atom } => format!("package.mask ({atom})"),
        ExclusionTag::License { missing } => format!("{} license", missing.join(", ")),
        ExclusionTag::Properties { missing } => format!("PROPERTIES ({})", missing.join(", ")),
        ExclusionTag::Restrict { missing } => format!("RESTRICT ({})", missing.join(", ")),
        ExclusionTag::RequiredUse { expr } => format!("REQUIRED_USE ({expr})"),
        ExclusionTag::BrootUnsatisfied {
            dep_class, expr, ..
        } => format!("missing BROOT {dep_class} ({expr})"),
        ExclusionTag::BinpkgUseMismatch { flags } => {
            format!("binpkg USE mismatch ({})", flags.join(", "))
        }
        ExclusionTag::BinpkgChangedDeps => "binpkg changed deps".to_owned(),
        ExclusionTag::ChostMismatch { chost, .. } => format!("incompatible CHOST ({chost})"),
        ExclusionTag::UsepkgOnly => "--usepkgonly".to_owned(),
        ExclusionTag::CliExclude { pattern } => format!("--exclude '{pattern}'"),
        ExclusionTag::BinpkgExcluded { reason } => reason.clone(),
        ExclusionTag::ForceRebuild { why } => (*why).to_owned(),
        ExclusionTag::InvalidMetadata { detail } => detail.clone(),
    }
}
