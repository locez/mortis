//! Portage-aligned `|| ( ... )` branch ranking and selection for VDB-only
//! `depclean` and `why`, matching modern Portage's
//! `portage/dep/dep_check.py:dep_zapdeps` (`dep_check.py:345-805`).

use std::cmp::Ordering;
use std::collections::HashMap;

use mortis_pms::Cpn;

use crate::depclean::DepcleanCtx;
use crate::model::{GroundedAtom, GroundedExpr};

struct BranchChoice<'a> {
    atoms: Vec<&'a GroundedAtom>,
    all_visible: bool,
    all_in_graph: bool,
    cp_map: HashMap<Cpn, usize>,
}

/// Selects the winning branch's concrete atoms for `|| ( branches... )`
/// against `ctx`'s VDB and currently-kept set, following modern Portage's
/// `dep_zapdeps` cohort ranking:
///
/// - Trivially satisfied by `package.provided` -> `Some(vec![])` (`dep_eval`).
/// - Otherwise filters to branches whose non-blocker, non-provided atoms are
///   all satisfied by installed VDB packages (`preferred_in_graph` cohort),
///   recursively resolving any nested `AllOf`/`AnyOf` expressions.
/// - Ranks the cohort with Portage's pairwise promotion loop
///   (`dep_check.py:762-805`):
///   1. Promote `choice_1` before `choice_2` when intersecting CPNs show a
///      strict version upgrade (`has_upgrade && !has_downgrade`), regardless
///      of `all_in_graph`.
///   2. Otherwise promote `choice_1` before `choice_2` when
///      `choice_1.all_in_graph && !choice_2.all_in_graph`, **unless** doing so
///      would downgrade an intersecting CPN (`!(has_downgrade && !has_upgrade)`).
///
/// Returns `None` when no branch is fully satisfied by installed VDB packages.
pub(crate) fn select_any_of_atoms<'a>(
    ctx: &DepcleanCtx<'_>,
    branches: &'a [GroundedExpr],
) -> Option<Vec<&'a GroundedAtom>> {
    if branches.is_empty()
        || branches
            .iter()
            .any(|branch| expr_satisfied_by_provided(ctx, branch))
    {
        return Some(Vec::new());
    }

    let mut flat_branches = Vec::with_capacity(branches.len());
    flatten_any_of_branches(branches, &mut flat_branches);

    let mut visible_choices: Vec<BranchChoice<'a>> = Vec::with_capacity(flat_branches.len());
    let mut masked_choices: Vec<BranchChoice<'a>> = Vec::new();
    for branch in flat_branches {
        let Some(atoms) = evaluate_expr(ctx, branch) else {
            continue;
        };
        if let Some(choice) = build_choice(ctx, atoms) {
            if choice.all_visible {
                visible_choices.push(choice);
            } else {
                masked_choices.push(choice);
            }
        }
    }

    let mut choices = if !visible_choices.is_empty() {
        visible_choices
    } else if !masked_choices.is_empty() {
        masked_choices
    } else {
        return None;
    };

    rank_choices(ctx, &mut choices);
    Some(choices.swap_remove(0).atoms)
}

/// Flattens direct nested `|| ( ... )` groups (including single-element
/// `( || ( ... ) )` wrappers) matching Portage `use_reduce(..., opconvert=True)`,
/// while preserving multi-element `AllOf` conjunctions containing nested `||`.
fn flatten_any_of_branches<'a>(branches: &'a [GroundedExpr], out: &mut Vec<&'a GroundedExpr>) {
    for branch in branches {
        match branch {
            GroundedExpr::AnyOf(inner) => flatten_any_of_branches(inner, out),
            GroundedExpr::AllOf(items) if items.len() == 1 => {
                flatten_any_of_branches(items, out);
            }
            _ => out.push(branch),
        }
    }
}

/// Returns `true` iff every non-blocker, non-provided atom in `atoms` already
/// resolves via [`DepcleanCtx::pick_best_match`] to an installed package marked
/// kept, so applying `atoms` only records reverse-dependency edges without
/// queueing new packages for expansion.
pub(crate) fn all_selected_already_kept(ctx: &DepcleanCtx<'_>, atoms: &[&GroundedAtom]) -> bool {
    atoms.iter().all(|atom| {
        atom.blocker.is_blocker()
            || ctx.is_provided(atom)
            || ctx
                .pick_best_match(atom)
                .is_some_and(|idx| ctx.is_kept(idx))
    })
}

/// Formats an unsatisfied `|| ( ... )` group for fail-closed diagnostics.
pub(crate) fn format_any_of_expr(branches: &[GroundedExpr]) -> String {
    let parts: Vec<String> = branches.iter().map(format_grounded_expr).collect();
    format!("|| ( {} )", parts.join(" "))
}

fn format_grounded_expr(expr: &GroundedExpr) -> String {
    match expr {
        GroundedExpr::Atom(a) => a.to_string(),
        GroundedExpr::AllOf(items) => {
            let parts: Vec<String> = items.iter().map(format_grounded_expr).collect();
            format!("( {} )", parts.join(" "))
        }
        GroundedExpr::AnyOf(branches) => format_any_of_expr(branches),
    }
}

/// Matches Portage `dep_wordreduce` (with `mydbapi=None`) + `dep_eval`:
/// returns `true` iff `expr` is already satisfied solely by `package.provided`
/// (or is an empty group). Blockers always evaluate to `false`.
fn expr_satisfied_by_provided(ctx: &DepcleanCtx<'_>, expr: &GroundedExpr) -> bool {
    match expr {
        GroundedExpr::Atom(atom) => !atom.blocker.is_blocker() && ctx.is_provided(atom),
        GroundedExpr::AllOf(items) => items.iter().all(|e| expr_satisfied_by_provided(ctx, e)),
        GroundedExpr::AnyOf(branches) => {
            branches.is_empty() || branches.iter().any(|b| expr_satisfied_by_provided(ctx, b))
        }
    }
}

/// Recursively resolves `expr` to its flat list of selected atoms, matching
/// Portage `dep_zapdeps` recursive descent on nested `AllOf`/`AnyOf` lists.
/// Returns `None` if any required subexpression has no VDB-satisfied choice.
fn evaluate_expr<'a>(
    ctx: &DepcleanCtx<'_>,
    expr: &'a GroundedExpr,
) -> Option<Vec<&'a GroundedAtom>> {
    if expr_satisfied_by_provided(ctx, expr) {
        return Some(Vec::new());
    }
    match expr {
        GroundedExpr::Atom(atom) => Some(vec![atom.as_ref()]),
        GroundedExpr::AllOf(items) => {
            let mut atoms = Vec::new();
            for item in items {
                if expr_satisfied_by_provided(ctx, item) {
                    continue;
                }
                atoms.extend(evaluate_expr(ctx, item)?);
            }
            Some(atoms)
        }
        GroundedExpr::AnyOf(branches) => select_any_of_atoms(ctx, branches),
    }
}

/// Evaluates one candidate branch's flat atom list into a [`BranchChoice`],
/// computing `all_in_graph` (`dep_check.py:621-633`) and per-CPN representative
/// VDB indices `cp_map` (`dep_check.py:534-557`, including same-slot multi-atom
/// consistency). Returns `None` if any non-blocker, non-provided atom has no
/// matching installed VDB package.
fn build_choice<'a>(
    ctx: &DepcleanCtx<'_>,
    atoms: Vec<&'a GroundedAtom>,
) -> Option<BranchChoice<'a>> {
    let mut all_visible = true;
    let mut all_in_graph = true;
    let mut slot_atoms: HashMap<(Cpn, String), Vec<&'a GroundedAtom>> = HashMap::new();
    let mut cp_map: HashMap<Cpn, usize> = HashMap::new();

    for &atom in &atoms {
        if atom.blocker.is_blocker() || ctx.is_provided(atom) {
            continue;
        }
        let matches = ctx.matching_vdb_indices(atom);
        let &avail_idx = matches.last()?;
        if !ctx.vdb_visibility(avail_idx).is_anyof_visible() {
            all_visible = false;
        }
        if !matches.iter().any(|&idx| ctx.is_kept(idx)) {
            all_in_graph = false;
        }

        let (avail_cpv, avail_slot) = ctx.effective_vdb_cpv_slot(avail_idx);
        let cp = avail_cpv.cpn();
        let atoms_in_slot = slot_atoms
            .entry((cp.clone(), avail_slot.slot.clone()))
            .or_default();
        atoms_in_slot.push(atom);

        let prev_idx_opt = cp_map.get(&cp).copied();
        let mut all_match_current = false;
        let mut all_match_previous = false;
        if let Some(prev_idx) = prev_idx_opt {
            let (_, prev_slot) = ctx.effective_vdb_cpv_slot(prev_idx);
            if prev_slot.slot == avail_slot.slot {
                all_match_current = atoms_in_slot
                    .iter()
                    .all(|a| ctx.vdb_matches_atom(avail_idx, a));
                all_match_previous = atoms_in_slot
                    .iter()
                    .all(|a| ctx.vdb_matches_atom(prev_idx, a));
                if all_match_previous && !all_match_current {
                    continue;
                }
            }
        }

        let current_higher = prev_idx_opt.is_none_or(|prev_idx| {
            let (prev_cpv, _) = ctx.effective_vdb_cpv_slot(prev_idx);
            avail_cpv.version > prev_cpv.version
        });
        if current_higher || (all_match_current && !all_match_previous) {
            cp_map.insert(cp, avail_idx);
        }
    }

    Some(BranchChoice {
        atoms,
        all_visible,
        all_in_graph,
        cp_map,
    })
}

/// Pairwise promotion over the VDB-available branch cohort, verbatim from
/// Portage `portage/dep/dep_check.py:762-805`.
fn rank_choices(ctx: &DepcleanCtx<'_>, choices: &mut Vec<BranchChoice<'_>>) {
    for idx in 1..choices.len() {
        let mut promote_to = None;
        for j in 0..idx {
            let c1 = &choices[idx];
            let c2 = &choices[j];
            let mut has_upgrade = false;
            let mut has_downgrade = false;
            for (cp, &idx1) in &c1.cp_map {
                if let Some(&idx2) = c2.cp_map.get(cp) {
                    let v1 = &ctx.vdb_pkg(idx1).cpv.version;
                    let v2 = &ctx.vdb_pkg(idx2).cpv.version;
                    match v1.cmp(v2) {
                        Ordering::Greater => has_upgrade = true,
                        Ordering::Less => has_downgrade = true,
                        Ordering::Equal => {}
                    }
                }
            }

            let prefer_upgrade = has_upgrade && !has_downgrade;
            let prefer_in_graph =
                c1.all_in_graph && !c2.all_in_graph && !(has_downgrade && !has_upgrade);
            if prefer_upgrade || prefer_in_graph {
                promote_to = Some(j);
                break;
            }
        }
        if let Some(j) = promote_to {
            let entry = choices.remove(idx);
            choices.insert(j, entry);
        }
    }
}
