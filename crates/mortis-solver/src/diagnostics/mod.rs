//! Post-solve Phase 2.1 diagnostics and Portage metadata enrichment:
//! - [`WorldMatcher`]: `@system` / `@world` (+ non-`--oneshot` explicit target)
//!   membership matching Portage `_emerge/resolver/output.py:665-700`.
//! - [`compute_keyword_tag`]: `#` / `*` / `~` priority badge via `mortis-store`.
//! - [`compute_rebuild_causes`]: groups `ChangeKind::SlotRebuild` actions by
//!   the upstream sub-slot change(s) that broke their VDB bound `:=` deps.
//! - [`compute_skipped_updates`]: fast post-solve scan during `-u` explaining
//!   why higher visible repo versions were skipped.

mod skipped;

pub(crate) use skipped::compute_skipped_updates;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use mortis_plan::{KeywordTag, RebuildCause};
use mortis_pms::{Cpn, Cpv, DepAtom, Slot};
use mortis_store::config::PortageConfig;
use mortis_store::use_eval::{KeywordStatus, PkgMeta};
use mortis_store::vdb::VdbIndex;
use resolvo::SolvableId;

use crate::intern::SolvableEntry;
use crate::provider::{CandidateMeta, PortageProvider, SolveOutput};
use crate::sets::{ExpandedSet, SetExpansionCache, expand_set, selected_only_atoms};
use crate::updates::ScopedUpdates;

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
                let atom = updates.rewrite_root_atom(vdb, &atom);
                system_by_cpn
                    .entry(atom.cpn.clone())
                    .or_default()
                    .push(atom);
            }
        }
        let mut profile_by_cpn: HashMap<Cpn, Vec<DepAtom>> = HashMap::new();
        for raw in &sets.profile {
            if let Ok(atom) = raw.parse::<DepAtom>() {
                let atom = updates.rewrite_root_atom(vdb, &atom);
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
                let atom = updates.rewrite_root_atom(vdb, &atom);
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
    let data = provider.universe();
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
                // Same-slot sub-slot change, or a newly selected higher-version
                // main slot under `--rebuild-if-new-slot=y` (`[rR]` onto `:2`).
                let same_slot = solved_by_slot
                    .get(&(dep.dep_cpn.clone(), dep.dep_slot.clone()))
                    .filter(|(_, _, m)| m.slot.effective_subslot() != dep.bound_subslot);
                let new_slots = dep
                    .higher_slots
                    .iter()
                    .filter_map(|ns| solved_by_slot.get(&(dep.dep_cpn.clone(), ns.clone())));
                for (_, _, dep_meta) in same_slot.into_iter().chain(new_slots) {
                    let trigger_slot = format!(
                        "{}/{}",
                        dep_meta.slot.slot,
                        dep_meta.slot.effective_subslot()
                    );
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
