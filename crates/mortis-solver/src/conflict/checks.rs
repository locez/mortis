//! Shared `zz-mortis` formatting helpers, cross-atom USE contradiction
//! detection, and conjunctive same-slot conflict detection.

use std::collections::{BTreeMap, BTreeSet};

use mortis_plan::{ConfigChange, ConfigFixHint, EffectiveAutounmaskPolicy, UseContradiction};
use mortis_pms::{Cpn, Cpv, PackagePattern, Slot, SlotDep};
use mortis_store::use_eval::PkgMeta;
use resolvo::NameId;

use super::gaps::PlannedFix;
use super::license::check_license_with_extra;
use crate::model::{ExclusionTag, GroundedAtom};
use crate::provider::PortageProvider;

pub(super) const FILE_ACCEPT_KEYWORDS: &str = "/etc/portage/package.accept_keywords/zz-mortis";
pub(super) const FILE_UNMASK: &str = "/etc/portage/package.unmask/zz-mortis";
pub(super) const FILE_LICENSE: &str = "/etc/portage/package.license/zz-mortis";
pub(super) const FILE_USE: &str = "/etc/portage/package.use/zz-mortis";

/// Post-normalization verification failure on merged `ConfigChange::Use` edits (D-11).
#[derive(Debug, Clone)]
pub(super) struct MergedUseViolation {
    pub(super) is_license: bool,
    pub(super) withheld_license: bool,
    pub(super) is_masked_attr: bool,
    pub(super) hint: String,
    pub(super) withheld_atom: Option<(String, Vec<String>)>,
}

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

/// Computes the base atom for a proposed autounmask entry on `(cpv, slot)`:
/// - `unrestricted == false` (default): exact `"={cpv}"`.
/// - `unrestricted == true` (`--autounmask-unrestricted-atoms=y`): mirrors
///   Portage `depgraph._display_autounmask` (`check_if_latest`, `SOLVE-06`):
///   `">={cpv}"` if latest overall, `">={cpv}:{slot}"` if latest in slot,
///   else `"={cpv}"` (checking visibility iff `check_visibility == true`).
pub(super) fn autounmask_base_atom(
    provider: &PortageProvider<'_>,
    cpv: &Cpv,
    slot: &Slot,
    unrestricted: bool,
    check_visibility: bool,
) -> String {
    if !unrestricted {
        return format!("={cpv}");
    }
    let cpn = cpv.cpn();
    let mut is_latest = true;
    let mut is_latest_in_slot = true;
    let data = provider.universe();

    let mut check_other =
        |other_ver: &mortis_pms::Version, other_slot: &str, visible: bool| -> bool {
            if check_visibility && !visible {
                return true;
            }
            if other_ver > &cpv.version {
                is_latest = false;
                if other_slot == slot.slot {
                    is_latest_in_slot = false;
                    return false;
                }
            }
            true
        };

    let mut still_latest_in_slot = true;
    for &vi in provider.vdb_indices_for_cpn(&cpn) {
        let m = provider.cached_vdb_meta(vi);
        if !check_other(&m.cpv.version, &m.slot.slot, m.excluded.is_none()) {
            still_latest_in_slot = false;
            break;
        }
    }
    if still_latest_in_slot
        && !provider.request.binpkg.usepkgonly
        && let Some(idxs) = data.repos.by_cpn.get(&cpn)
    {
        for &ri in idxs {
            let p = &data.repos.packages[ri];
            let visible = if check_visibility {
                provider.cached_repo_meta(ri).excluded.is_none()
            } else {
                true
            };
            if !check_other(&p.cpv.version, &p.slot.slot, visible) {
                still_latest_in_slot = false;
                break;
            }
        }
    }
    if still_latest_in_slot && provider.binpkgs_enabled() {
        for &bi in provider.binpkg_indices_for_cpn(&cpn) {
            let p = &data.binpkgs.packages[bi];
            if p.is_remote && !provider.remote_binpkgs_enabled() {
                continue;
            }
            let m = provider.cached_binpkg_meta(bi);
            if !check_other(&m.cpv.version, &m.slot.slot, m.excluded.is_none()) {
                break;
            }
        }
    }

    if is_latest {
        format!(">={cpv}")
    } else if is_latest_in_slot {
        format!(">={cpv}:{}", slot.slot)
    } else {
        format!("={cpv}")
    }
}

/// Formats an explanatory hint when a safety policy flag blocks an autounmask
/// category (matching Portage's `--autounmask*` guard behavior).
pub(super) fn policy_withheld_hint(
    kind: &str,
    atom_cpv: &str,
    detail: Option<&str>,
    flag: &str,
    target_file: &str,
) -> String {
    match detail {
        Some(d) => format!(
            "{kind} for {atom_cpv} ({d}) was withheld by {flag}; configure {target_file} manually"
        ),
        None => {
            format!(
                "{kind} for {atom_cpv} was withheld by {flag}; configure {target_file} manually"
            )
        }
    }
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

    for cpv in &cpvs {
        let mut contexts: Vec<(Option<Slot>, Option<String>)> =
            all_candidates_for_cpn(provider, &cpv.cpn())
                .into_iter()
                .filter(|(c, _, _)| c == cpv)
                .map(|(_, s, r)| (Some(s), r))
                .collect();
        if contexts.is_empty() {
            contexts.push((None, None));
        }

        for (slot, repo) in &contexts {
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
                    .is_some_and(|pat| pat.matches_pkg(cpv, slot.as_ref(), repo.as_deref()));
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

/// D-11: Applies all merged `ConfigChange::Use` edits from `normalized` to each
/// affected repository candidate's `eff_use.enabled` and re-verifies
/// `REQUIRED_USE`, `LICENSE` (respecting `--autounmask-license=n`),
/// `PROPERTIES`, and `RESTRICT` so `--autounmask-write` never writes a merged
/// `package.use` rule that is guaranteed UNSAT on the next solve.
pub(super) fn verify_merged_use_changes(
    provider: &PortageProvider<'_>,
    fixes: &[PlannedFix],
    normalized: &[ConfigChange],
    policy: EffectiveAutounmaskPolicy,
) -> Option<MergedUseViolation> {
    let use_entries: Vec<(PackagePattern, &Vec<String>)> = normalized
        .iter()
        .filter_map(|c| match c {
            ConfigChange::Use { atom, flags, .. } => {
                Some((atom.parse::<PackagePattern>().ok()?, flags))
            }
            _ => None,
        })
        .collect();
    if use_entries.is_empty() {
        return None;
    }

    let lic_entries: Vec<(PackagePattern, &Vec<String>)> = normalized
        .iter()
        .filter_map(|c| match c {
            ConfigChange::License { atom, licenses, .. } => {
                Some((atom.parse::<PackagePattern>().ok()?, licenses))
            }
            _ => None,
        })
        .collect();

    let mut affected_cpvs: BTreeSet<Cpv> = BTreeSet::new();
    let mut fallback_cpns: BTreeSet<Cpn> = BTreeSet::new();
    for f in fixes {
        if matches!(f.change, ConfigChange::Use { .. })
            && let Some(cpv) = &f.target_cpv
        {
            affected_cpvs.insert(cpv.clone());
        }
    }
    for (pat, _) in &use_entries {
        if let Some(cpn) = pat.cpn() {
            fallback_cpns.insert(cpn.clone());
        }
    }

    let data = provider.universe();
    let evaluator = provider.evaluator();
    let mut checked_repo_idxs: BTreeSet<usize> = BTreeSet::new();
    for cpv in &affected_cpvs {
        if let Some(idxs) = data.repos.by_cpn.get(&cpv.cpn()) {
            for &ri in idxs {
                if data.repos.packages[ri].cpv == *cpv {
                    checked_repo_idxs.insert(ri);
                }
            }
        }
    }
    if checked_repo_idxs.is_empty() {
        for cpn in &fallback_cpns {
            if let Some(idxs) = data.repos.by_cpn.get(cpn) {
                for &ri in idxs {
                    let pkg = &data.repos.packages[ri];
                    if use_entries
                        .iter()
                        .any(|(pat, _)| pat.matches_pkg(&pkg.cpv, Some(&pkg.slot), Some(&pkg.repo)))
                    {
                        checked_repo_idxs.insert(ri);
                    }
                }
            }
        }
    }

    for ri in checked_repo_idxs {
        let pkg = &data.repos.packages[ri];
        let cm = provider.cached_repo_meta(ri);
        let mut post_enabled = cm.eff_use.enabled.clone();
        let mut touched = false;

        for (pat, flags) in &use_entries {
            if !pat.matches_pkg(&pkg.cpv, Some(&pkg.slot), Some(&pkg.repo)) {
                continue;
            }
            touched = true;
            for raw_flag in *flags {
                let (turn_on, bare) = if let Some(b) = raw_flag.strip_prefix('-') {
                    (false, b)
                } else {
                    (
                        true,
                        raw_flag.strip_prefix('+').unwrap_or(raw_flag.as_str()),
                    )
                };
                if !cm.eff_use.iuse_effective.contains(bare) {
                    continue;
                }
                if (turn_on && cm.eff_use.masked.contains(bare))
                    || (!turn_on && cm.eff_use.forced.contains(bare))
                {
                    return Some(MergedUseViolation {
                        is_license: false,
                        withheld_license: false,
                        is_masked_attr: false,
                        hint: format!(
                            "Merged USE changes for ={} cannot toggle forced/masked flag '{bare}'",
                            pkg.cpv
                        ),
                        withheld_atom: None,
                    });
                }
                if turn_on {
                    post_enabled.insert(bare.to_owned());
                } else {
                    post_enabled.remove(bare);
                }
            }
        }
        if !touched {
            continue;
        }

        if !pkg.required_use.trim().is_empty() {
            match pkg.parse_required_use() {
                Ok(req_expr) => {
                    if evaluator
                        .check_required_use(&pkg.eapi, &req_expr, &pkg.required_use, &post_enabled)
                        .is_err()
                    {
                        return Some(MergedUseViolation {
                            is_license: false,
                            withheld_license: false,
                            is_masked_attr: false,
                            hint: format!(
                                "Merged USE changes for ={} violate REQUIRED_USE ({})",
                                pkg.cpv, pkg.required_use
                            ),
                            withheld_atom: None,
                        });
                    }
                }
                Err(_) => {
                    return Some(MergedUseViolation {
                        is_license: false,
                        withheld_license: false,
                        is_masked_attr: false,
                        hint: format!(
                            "Merged USE changes for ={} cannot be verified due to invalid REQUIRED_USE",
                            pkg.cpv
                        ),
                        withheld_atom: None,
                    });
                }
            }
        }

        let pkg_meta = PkgMeta::from(pkg);
        let mut extra_lics = BTreeSet::new();
        for (pat, lics) in &lic_entries {
            if pat.matches_pkg(&pkg.cpv, Some(&pkg.slot), Some(&pkg.repo)) {
                extra_lics.extend(lics.iter().cloned());
            }
        }
        if let Err(missing_lics) =
            check_license_with_extra(evaluator, &pkg_meta, &post_enabled, &extra_lics)
        {
            let joined = missing_lics.join(" ");
            let atom = format!("={}", pkg.cpv);
            let hint = if policy.license_disabled_by_flag {
                format!(
                    "Merged USE changes for {atom} activate unaccepted license(s) ({joined}) withheld by --autounmask-license=n; configure {FILE_LICENSE} or ACCEPT_LICENSE manually"
                )
            } else {
                format!(
                    "Merged USE changes for {atom} activate unaccepted license(s) ({joined}); accept in {FILE_LICENSE} or ACCEPT_LICENSE"
                )
            };
            return Some(MergedUseViolation {
                is_license: true,
                withheld_license: policy.license_disabled_by_flag,
                is_masked_attr: false,
                hint,
                withheld_atom: policy
                    .license_disabled_by_flag
                    .then_some((atom, missing_lics)),
            });
        }

        if let Err(prop) = evaluator.check_properties(&pkg_meta, &post_enabled) {
            return Some(MergedUseViolation {
                is_license: false,
                withheld_license: false,
                is_masked_attr: true,
                hint: format!(
                    "Merged USE changes for ={} activate unaccepted PROPERTIES ({})",
                    pkg.cpv,
                    prop.missing_properties.join(", ")
                ),
                withheld_atom: None,
            });
        }
        if let Err(rest) = evaluator.check_restrict(&pkg_meta, &post_enabled) {
            return Some(MergedUseViolation {
                is_license: false,
                withheld_license: false,
                is_masked_attr: true,
                hint: format!(
                    "Merged USE changes for ={} activate unaccepted RESTRICT ({})",
                    pkg.cpv,
                    rest.missing_restrict.join(", ")
                ),
                withheld_atom: None,
            });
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
    let mut by_slot: BTreeMap<(Cpn, String), Vec<&GroundedAtom>> = BTreeMap::new();

    for atom in atoms {
        if atom.blocker.is_blocker() || provider.is_grounded_provided(atom) {
            continue;
        }
        let mut matched_slots: BTreeSet<String> = BTreeSet::new();
        for (cpv, slot, repo) in all_candidates_for_cpn(provider, &atom.cpn) {
            if atom.matches_cpv(&cpv)
                && atom.matches_slot(&slot)
                && atom.matches_repo(repo.as_deref())
            {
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
        let has_common =
            all_candidates_for_cpn(provider, &cpn)
                .into_iter()
                .any(|(cpv, s, repo)| {
                    s.slot == slot
                        && group.iter().all(|a| {
                            a.matches_cpv(&cpv)
                                && a.matches_slot(&s)
                                && a.matches_repo(repo.as_deref())
                        })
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

fn all_candidates_for_cpn(
    provider: &PortageProvider<'_>,
    cpn: &Cpn,
) -> Vec<(Cpv, Slot, Option<String>)> {
    let data = provider.universe();
    let mut out = Vec::new();
    for &vi in provider.vdb_indices_for_cpn(cpn) {
        let m = provider.cached_vdb_meta(vi);
        out.push((
            m.cpv.clone(),
            m.slot.clone(),
            m.repo_opt().map(str::to_owned),
        ));
    }
    if let Some(idxs) = data.repos.by_cpn.get(cpn) {
        for &ri in idxs {
            let p = &data.repos.packages[ri];
            out.push((p.cpv.clone(), p.slot.clone(), Some(p.repo.clone())));
        }
    }
    for &bi in provider.binpkg_indices_for_cpn(cpn) {
        let m = provider.cached_binpkg_meta(bi);
        out.push((
            m.cpv.clone(),
            m.slot.clone(),
            m.repo_opt().map(str::to_owned),
        ));
    }
    out
}
