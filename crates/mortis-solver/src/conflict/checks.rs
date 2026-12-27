//! Shared `zz-mortis` formatting helpers, cross-atom USE contradiction
//! detection, and conjunctive same-slot conflict detection.

use std::collections::{BTreeMap, BTreeSet};

use mortis_plan::{ConfigChange, ConfigFixHint, UseContradiction};
use mortis_pms::{Cpn, Cpv, PackagePattern, Slot, SlotDep};
use resolvo::NameId;

use super::gaps::PlannedFix;
use crate::model::{ExclusionTag, GroundedAtom};
use crate::provider::PortageProvider;

pub(super) const FILE_ACCEPT_KEYWORDS: &str = "/etc/portage/package.accept_keywords/zz-mortis";
pub(super) const FILE_UNMASK: &str = "/etc/portage/package.unmask/zz-mortis";
pub(super) const FILE_LICENSE: &str = "/etc/portage/package.license/zz-mortis";
pub(super) const FILE_USE: &str = "/etc/portage/package.use/zz-mortis";

pub(super) fn use_fix_target_spec(
    provider: &PortageProvider<'_>,
    name: NameId,
    atom: &GroundedAtom,
) -> String {
    if atom.op.is_some()
        && let Some(cpv) = provider.best_candidate_ignoring_use(name, atom)
    {
        return format!("={cpv}");
    }
    if let Some(slot) = atom.slot.as_ref().and_then(SlotDep::slot) {
        return format!("{}:{slot}", atom.cpn);
    }
    atom.cpn.to_string()
}

pub(super) fn use_fix_target_spec_for_cpv(atom: &GroundedAtom, cpv: &Cpv) -> String {
    if atom.op.is_some() {
        return format!("={cpv}");
    }
    if let Some(slot) = atom.slot.as_ref().and_then(SlotDep::slot) {
        return format!("{}:{slot}", atom.cpn);
    }
    atom.cpn.to_string()
}

pub(super) fn keyword_fix_note(
    missing: &[String],
    host_arch: Option<&str>,
    is_wildcard: bool,
) -> String {
    if is_wildcard {
        if missing.iter().any(|k| k == "**") {
            "live / unkeyworded ebuild".to_owned()
        } else if let Some(arch) = host_arch {
            format!("no {arch} keyword (available: {})", missing.join(", "))
        } else {
            "unkeyworded for host architecture".to_owned()
        }
    } else {
        let (kw, _) = ExclusionTag::host_keyword_for(missing, host_arch);
        format!("accept {kw} keyword")
    }
}

pub(super) fn config_fix_from_change(change: &ConfigChange) -> ConfigFixHint {
    match change {
        ConfigChange::Unmask { atom, reason } => ConfigFixHint {
            file: FILE_UNMASK.to_owned(),
            line: atom.clone(),
            note: reason.clone(),
        },
        ConfigChange::Keyword {
            atom,
            keyword,
            reason,
        } => ConfigFixHint {
            file: FILE_ACCEPT_KEYWORDS.to_owned(),
            line: format!("{atom} {keyword}"),
            note: reason.clone(),
        },
        ConfigChange::License {
            atom,
            licenses,
            reason,
        } => ConfigFixHint {
            file: FILE_LICENSE.to_owned(),
            line: format!("{atom} {}", licenses.join(" ")),
            note: reason.clone(),
        },
        ConfigChange::Use {
            atom,
            flags,
            reason,
        } => ConfigFixHint {
            file: FILE_USE.to_owned(),
            line: format!("{atom} {}", flags.join(" ")),
            note: reason.clone(),
        },
    }
}

pub(super) fn hint_from_change(change: &ConfigChange) -> String {
    match change {
        ConfigChange::Unmask { atom, reason } => match reason {
            Some(r) => format!("Add '{atom}' to {FILE_UNMASK} ({r})"),
            None => format!("Add '{atom}' to {FILE_UNMASK}"),
        },
        ConfigChange::Keyword { atom, keyword, .. } => {
            format!("Add '{atom} {keyword}' to {FILE_ACCEPT_KEYWORDS}")
        }
        ConfigChange::License { atom, licenses, .. } => format!(
            "Add '{atom} {}' to {FILE_LICENSE} (or accept in ACCEPT_LICENSE)",
            licenses.join(" ")
        ),
        ConfigChange::Use {
            atom,
            flags,
            reason,
        } => {
            let joined = flags.join(" ");
            match reason {
                Some(r) => format!("Add '{atom} {joined}' to {FILE_USE} ({r})"),
                None => format!("Add '{atom} {joined}' to {FILE_USE}"),
            }
        }
    }
}

/// Checks for candidate-level USE contradictions across normalized `Use`
/// entries (including distinct atom strings targeting the same CPV and
/// locked USE-dep polarities from sibling conjuncts).
pub(super) fn detect_cross_atom_use_contradiction(
    provider: &PortageProvider<'_>,
    fixes: &[PlannedFix],
    locked_use_constraints: &[(Cpv, String, bool)],
    normalized: &[ConfigChange],
) -> Option<UseContradiction> {
    let mut locked_state: BTreeMap<(&Cpv, &str), bool> = BTreeMap::new();
    for (cpv, flag, req_val) in locked_use_constraints {
        if let Some(&prev) = locked_state.get(&(cpv, flag.as_str())) {
            if prev != *req_val {
                return Some(UseContradiction {
                    atom: format!("={cpv}"),
                    flag: flag.clone(),
                });
            }
        } else {
            locked_state.insert((cpv, flag.as_str()), *req_val);
        }
    }

    let use_entries: Vec<(Option<PackagePattern>, &Vec<String>)> = normalized
        .iter()
        .filter_map(|c| match c {
            ConfigChange::Use { atom, flags, .. } => {
                Some((atom.parse::<PackagePattern>().ok(), flags))
            }
            _ => None,
        })
        .collect();
    if use_entries.is_empty() {
        return None;
    }

    let mut cpvs: BTreeSet<Cpv> = BTreeSet::new();
    for f in fixes {
        if matches!(f.change, ConfigChange::Use { .. })
            && let Some(cpv) = &f.target_cpv
        {
            cpvs.insert(cpv.clone());
        }
    }
    for (cpv, _, _) in locked_use_constraints {
        cpvs.insert(cpv.clone());
    }

    let data = provider.data();
    for cpv in &cpvs {
        let mut contexts: Vec<(Option<&Slot>, Option<&str>)> =
            all_candidates_for_cpn(data, &cpv.cpn())
                .filter(|(c, _, _)| *c == cpv)
                .map(|(_, s, r)| (Some(s), r))
                .collect();
        if contexts.is_empty() {
            contexts.push((None, None));
        }

        for (slot, repo) in contexts {
            let mut enabled: BTreeSet<&str> = BTreeSet::new();
            let mut disabled: BTreeSet<&str> = BTreeSet::new();
            for (l_cpv, flag, req_val) in locked_use_constraints {
                if l_cpv == cpv {
                    if *req_val {
                        enabled.insert(flag.as_str());
                    } else {
                        disabled.insert(flag.as_str());
                    }
                }
            }
            for (pat_opt, flags) in &use_entries {
                let matches = pat_opt
                    .as_ref()
                    .is_some_and(|pat| pat.matches_pkg(cpv, slot, repo));
                if !matches {
                    continue;
                }
                for flag in *flags {
                    if let Some(bare) = flag.strip_prefix('-') {
                        disabled.insert(bare);
                    } else {
                        enabled.insert(flag.strip_prefix('+').unwrap_or(flag.as_str()));
                    }
                }
            }
            if let Some(conflict) = enabled.intersection(&disabled).next() {
                return Some(UseContradiction {
                    atom: format!("={cpv}"),
                    flag: (*conflict).to_owned(),
                });
            }
        }
    }
    None
}

/// Detects guaranteed conjunctive same-slot conflicts when two or more active
/// positive conjunctive atoms are each confined to the same `(Cpn, Slot)` yet
/// share zero candidates matching all of their `(cpv, slot, repo)` constraints.
pub(super) fn detect_conjunctive_slot_conflict(
    provider: &PortageProvider<'_>,
    atoms: &[GroundedAtom],
) -> Option<String> {
    if atoms.len() < 2 {
        return None;
    }
    let data = provider.data();
    let mut by_slot: BTreeMap<(Cpn, String), Vec<&GroundedAtom>> = BTreeMap::new();

    for atom in atoms {
        if atom.blocker.is_blocker() || provider.is_grounded_provided(atom) {
            continue;
        }
        let mut matched_slots: BTreeSet<String> = BTreeSet::new();
        for (cpv, slot, repo) in all_candidates_for_cpn(data, &atom.cpn) {
            if atom.matches_cpv(cpv) && atom.matches_slot(slot) && atom.matches_repo(repo) {
                matched_slots.insert(slot.slot.clone());
            }
        }
        if matched_slots.len() == 1 {
            let slot = matched_slots.into_iter().next().unwrap();
            by_slot
                .entry((atom.cpn.clone(), slot))
                .or_default()
                .push(atom);
        }
    }

    for ((cpn, slot), group) in by_slot {
        if group.len() < 2 {
            continue;
        }
        let has_common = all_candidates_for_cpn(data, &cpn).any(|(cpv, s, repo)| {
            s.slot == slot
                && group
                    .iter()
                    .all(|a| a.matches_cpv(cpv) && a.matches_slot(s) && a.matches_repo(repo))
        });
        if !has_common {
            let labels: Vec<String> = group
                .iter()
                .map(ToString::to_string)
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            return Some(format!(
                "Conflicting constraints on {cpn}:{slot}: {} cannot be satisfied simultaneously",
                labels.join(" and ")
            ));
        }
    }
    None
}

fn all_candidates_for_cpn<'a>(
    data: &'a crate::provider::SolverData,
    cpn: &Cpn,
) -> impl Iterator<Item = (&'a Cpv, &'a Slot, Option<&'a str>)> {
    let vdb_it = data
        .vdb
        .by_cpn
        .get(cpn)
        .into_iter()
        .flat_map(|idxs| idxs.iter())
        .map(|&vi| {
            let p = &data.vdb.packages[vi];
            (
                &p.cpv,
                &p.slot,
                (!p.repo.is_empty()).then_some(p.repo.as_str()),
            )
        });
    let repo_it = data
        .repos
        .by_cpn
        .get(cpn)
        .into_iter()
        .flat_map(|idxs| idxs.iter())
        .map(|&ri| {
            let p = &data.repos.packages[ri];
            (&p.cpv, &p.slot, Some(p.repo.as_str()))
        });
    let bin_it = data
        .binpkgs
        .by_cpn
        .get(cpn)
        .into_iter()
        .flat_map(|idxs| idxs.iter())
        .map(|&bi| {
            let p = &data.binpkgs.packages[bi];
            (
                &p.cpv,
                &p.slot,
                (!p.repo.is_empty()).then_some(p.repo.as_str()),
            )
        });
    vdb_it.chain(repo_it).chain(bin_it)
}
