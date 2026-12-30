//! `|| ( LicA LicB )` license disjunction analysis and `REQUIRED_USE` flag-flip
//! search with locked-flag constraints.

use std::collections::BTreeSet;

use mortis_plan::LicenseAlternative;
use mortis_pms::{DepExpr, RequiredUseExpr, parse_license, parse_required_use};
use mortis_store::use_eval::{self, EffectiveUse, PkgMeta, UseEvaluator};

/// Structured license gap with deterministic single-branch `|| ( ... )` choice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct LicenseGap {
    pub(super) licenses: Vec<String>,
    pub(super) alternatives: Vec<LicenseAlternative>,
}

struct LicenseEval {
    satisfied: bool,
    needed: Vec<String>,
    choices: Vec<(Vec<String>, Vec<Vec<String>>)>,
}

pub(super) fn format_license_alt_hint(alt: &LicenseAlternative) -> String {
    let chosen = alt.chosen.join(" ");
    let branches: Vec<String> = alt
        .alternatives
        .iter()
        .map(|b| {
            if b.len() == 1 {
                b[0].clone()
            } else {
                format!("({})", b.join(" "))
            }
        })
        .collect();
    format!(
        "License choice for {}: selected '{chosen}' from || ( {} ); accepting a license agrees to its terms (use --autounmask-license=n to require manual selection)",
        alt.atom,
        branches.join(" | ")
    )
}

/// Evaluates `pkg.license` against `evaluator`'s `ACCEPT_LICENSE`,
/// `package.license`, and `license_groups`, choosing ONE deterministic preferred
/// branch for any unsatisfied `|| ( ... )` disjunction (preferring non-EULA /
/// free branches over `@EULA`/non-free, otherwise the first branch).
pub(super) fn analyze_license_gaps(
    evaluator: &UseEvaluator,
    pkg: &PkgMeta<'_>,
    enabled_use: &BTreeSet<String>,
) -> Option<LicenseGap> {
    if pkg.license.trim().is_empty() {
        return None;
    }
    let expr = parse_license(pkg.license).ok()?;
    let mut all_licenses = BTreeSet::new();
    use_eval::collect_license_names(&expr, &mut all_licenses);

    let mut rejected_group_licenses = BTreeSet::new();
    for tok in evaluator.global_accept_license() {
        if let Some(group) = tok.strip_prefix("-@") {
            rejected_group_licenses.extend(evaluator.expand_license_group(group));
        }
    }

    let accepted = evaluator.accepted_licenses_for(pkg, &all_licenses);
    let eula_set = evaluator.expand_license_group("EULA");
    let mut free_set = BTreeSet::new();
    for grp in ["FREE", "OSI-APPROVED", "FSF-APPROVED"] {
        free_set.extend(evaluator.expand_license_group(grp));
    }

    let empty_true = matches!(pkg.eapi.trim(), "0" | "1" | "2" | "3" | "4" | "5" | "6");
    let res = eval_license_ast(
        &expr,
        empty_true,
        enabled_use,
        &accepted,
        &eula_set,
        &rejected_group_licenses,
        &free_set,
    );
    if res.satisfied || res.needed.is_empty() {
        return None;
    }

    let atom = format!("={}", pkg.cpv);
    let alternatives = res
        .choices
        .into_iter()
        .map(|(chosen, alternatives)| LicenseAlternative {
            atom: atom.clone(),
            chosen,
            alternatives,
        })
        .collect();
    Some(LicenseGap {
        licenses: res.needed,
        alternatives,
    })
}

/// Verifies `pkg.license` under `enabled_use` when `extra_accepted` license
/// names (e.g. from already-planned `ConfigChange::License` entries) are added
/// to `evaluator`'s accepted license set (D-11).
pub(super) fn check_license_with_extra(
    evaluator: &UseEvaluator,
    pkg: &PkgMeta<'_>,
    enabled_use: &BTreeSet<String>,
    extra_accepted: &BTreeSet<String>,
) -> Result<(), Vec<String>> {
    if pkg.license.trim().is_empty() {
        return Ok(());
    }
    let Ok(expr) = parse_license(pkg.license) else {
        return Err(vec![format!("invalid LICENSE: {}", pkg.license.trim())]);
    };
    let mut all_licenses = BTreeSet::new();
    use_eval::collect_license_names(&expr, &mut all_licenses);
    let mut accepted = evaluator.accepted_licenses_for(pkg, &all_licenses);
    for tok in extra_accepted {
        if let Some(grp) = tok.strip_prefix('@') {
            accepted.extend(evaluator.expand_license_group(grp));
        } else {
            accepted.insert(tok.clone());
        }
    }
    let empty_true = matches!(pkg.eapi.trim(), "0" | "1" | "2" | "3" | "4" | "5" | "6");
    let empty_set = BTreeSet::new();
    let res = eval_license_ast(
        &expr,
        empty_true,
        enabled_use,
        &accepted,
        &empty_set,
        &empty_set,
        &empty_set,
    );
    if res.satisfied {
        Ok(())
    } else {
        Err(res.needed)
    }
}

fn eval_license_ast(
    expr: &DepExpr<String>,
    empty_groups_always_true: bool,
    enabled_use: &BTreeSet<String>,
    accepted: &BTreeSet<String>,
    eula_set: &BTreeSet<String>,
    rejected_groups: &BTreeSet<String>,
    free_set: &BTreeSet<String>,
) -> LicenseEval {
    eval_license_ast_opt(
        expr,
        empty_groups_always_true,
        enabled_use,
        accepted,
        eula_set,
        rejected_groups,
        free_set,
    )
    .unwrap_or(LicenseEval {
        satisfied: true,
        needed: Vec::new(),
        choices: Vec::new(),
    })
}

fn eval_license_ast_opt(
    expr: &DepExpr<String>,
    empty_groups_always_true: bool,
    enabled_use: &BTreeSet<String>,
    accepted: &BTreeSet<String>,
    eula_set: &BTreeSet<String>,
    rejected_groups: &BTreeSet<String>,
    free_set: &BTreeSet<String>,
) -> Option<LicenseEval> {
    match expr {
        DepExpr::Item(lic) => Some(if accepted.contains(lic) {
            LicenseEval {
                satisfied: true,
                needed: Vec::new(),
                choices: Vec::new(),
            }
        } else {
            LicenseEval {
                satisfied: false,
                needed: vec![lic.clone()],
                choices: Vec::new(),
            }
        }),
        DepExpr::UseCond {
            flag,
            negated,
            body,
        } => {
            if enabled_use.contains(flag) != *negated {
                eval_license_conjunction(
                    body,
                    empty_groups_always_true,
                    enabled_use,
                    accepted,
                    eula_set,
                    rejected_groups,
                    free_set,
                )
            } else {
                // Elide inactive USE conditional so parent `|| ( )` ignores it.
                None
            }
        }
        DepExpr::AllOf(items) => eval_license_conjunction(
            items,
            empty_groups_always_true,
            enabled_use,
            accepted,
            eula_set,
            rejected_groups,
            free_set,
        ),
        DepExpr::AnyOf(items) => {
            let mut flattened = Vec::new();
            flatten_any_of_branches(items, &mut flattened);

            let mut evaluated = Vec::with_capacity(flattened.len());
            for branch in flattened {
                let Some(r) = eval_license_ast_opt(
                    branch,
                    empty_groups_always_true,
                    enabled_use,
                    accepted,
                    eula_set,
                    rejected_groups,
                    free_set,
                ) else {
                    continue;
                };
                if r.satisfied {
                    return Some(LicenseEval {
                        satisfied: true,
                        needed: Vec::new(),
                        choices: Vec::new(),
                    });
                }
                evaluated.push(r);
            }
            if evaluated.is_empty() {
                return Some(
                    if empty_groups_always_true || accepted.contains("__const__/empty-any-of") {
                        LicenseEval {
                            satisfied: true,
                            needed: Vec::new(),
                            choices: Vec::new(),
                        }
                    } else {
                        LicenseEval {
                            satisfied: false,
                            needed: vec!["__const__/empty-any-of".to_owned()],
                            choices: Vec::new(),
                        }
                    },
                );
            }

            let mut unique_branches: Vec<Vec<String>> = Vec::new();
            for r in &evaluated {
                if !unique_branches.contains(&r.needed) {
                    unique_branches.push(r.needed.clone());
                }
            }

            let best_idx = evaluated
                .iter()
                .enumerate()
                .min_by_key(|(idx, r)| {
                    let has_eula = r.needed.iter().any(|l| eula_set.contains(l));
                    let has_rejected = r.needed.iter().any(|l| rejected_groups.contains(l));
                    let has_non_free =
                        !free_set.is_empty() && r.needed.iter().any(|l| !free_set.contains(l));
                    (has_eula, has_rejected, has_non_free, *idx)
                })
                .map(|(idx, _)| idx)
                .unwrap_or(0);

            let best = evaluated.swap_remove(best_idx);
            let mut choices = best.choices;
            if unique_branches.len() >= 2 {
                choices.push((best.needed.clone(), unique_branches));
            }
            Some(LicenseEval {
                satisfied: false,
                needed: best.needed,
                choices,
            })
        }
    }
}

fn eval_license_conjunction(
    items: &[DepExpr<String>],
    empty_groups_always_true: bool,
    enabled_use: &BTreeSet<String>,
    accepted: &BTreeSet<String>,
    eula_set: &BTreeSet<String>,
    rejected_groups: &BTreeSet<String>,
    free_set: &BTreeSet<String>,
) -> Option<LicenseEval> {
    let mut any_active = false;
    let mut needed = BTreeSet::new();
    let mut choices = Vec::new();
    for item in items {
        let Some(r) = eval_license_ast_opt(
            item,
            empty_groups_always_true,
            enabled_use,
            accepted,
            eula_set,
            rejected_groups,
            free_set,
        ) else {
            continue;
        };
        any_active = true;
        needed.extend(r.needed);
        choices.extend(r.choices);
    }
    if !any_active {
        return None;
    }
    let satisfied = needed.is_empty();
    Some(LicenseEval {
        satisfied,
        needed: needed.into_iter().collect(),
        choices,
    })
}

fn flatten_any_of_branches<'a>(items: &'a [DepExpr<String>], out: &mut Vec<&'a DepExpr<String>>) {
    for item in items {
        match item {
            DepExpr::AnyOf(sub) => flatten_any_of_branches(sub, out),
            DepExpr::AllOf(sub) if sub.len() == 1 => {
                if let DepExpr::AnyOf(inner) = &sub[0] {
                    flatten_any_of_branches(inner, out);
                } else {
                    out.push(item);
                }
            }
            other => out.push(other),
        }
    }
}

/// Maximum number of flag flips searched by clause-directed backtracking (D-16).
const MAX_REQUIRED_USE_FLIPS: usize = 4;
/// Hard cap on search states visited per `REQUIRED_USE` expression.
const MAX_REQUIRED_USE_NODES: usize = 1024;

/// Searches for a minimal set of flag flips satisfying `REQUIRED_USE` while
/// leaving forced, masked, and `locked_flags` untouched.
///
/// D-16: uses bounded clause-directed iterative-deepening backtracking that
/// branches only on mutable flags appearing inside currently-unsatisfied
/// `RequiredUseExpr` clauses, avoiding the old 24/12 alphabetical truncation
/// on large real-world `REQUIRED_USE` expressions (`python-single-r1`, `ffmpeg`, `boost`).
pub(super) fn suggest_required_use_fix(
    eapi: &str,
    expr_raw: &str,
    eff_use: &EffectiveUse,
    current_enabled: &BTreeSet<String>,
    locked_flags: &BTreeSet<String>,
) -> Option<Vec<String>> {
    let parsed = parse_required_use(expr_raw).ok()?;
    let empty_true = eapi.parse::<u32>().unwrap_or(0) <= 6;
    if parsed.evaluate(empty_true, &mut |name| current_enabled.contains(name)) {
        return Some(Vec::new());
    }

    let mut all_flags = BTreeSet::new();
    collect_required_use_flags(&parsed, &mut all_flags);
    let mutable: BTreeSet<String> = all_flags
        .into_iter()
        .filter(|f| {
            eff_use.iuse_effective.contains(f)
                && !eff_use.forced.contains(f)
                && !eff_use.masked.contains(f)
                && !locked_flags.contains(f)
        })
        .collect();
    if mutable.is_empty() {
        return None;
    }

    let mut state = current_enabled.clone();
    let mut flipped: BTreeSet<String> = BTreeSet::new();
    let mut nodes_left = MAX_REQUIRED_USE_NODES;

    for max_depth in 1..=MAX_REQUIRED_USE_FLIPS {
        if nodes_left == 0 {
            break;
        }
        let mut path = Vec::new();
        if search_required_use(
            &parsed,
            empty_true,
            &mutable,
            &mut state,
            &mut flipped,
            max_depth,
            &mut nodes_left,
            &mut path,
        ) {
            let mut tokens: Vec<String> = path
                .into_iter()
                .map(|f| {
                    if current_enabled.contains(&f) {
                        format!("-{f}")
                    } else {
                        f
                    }
                })
                .collect();
            tokens.sort_by(|a, b| {
                a.trim_start_matches('-')
                    .cmp(b.trim_start_matches('-'))
                    .then_with(|| a.cmp(b))
            });
            return Some(tokens);
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn search_required_use(
    expr: &RequiredUseExpr,
    empty_true: bool,
    mutable: &BTreeSet<String>,
    state: &mut BTreeSet<String>,
    flipped: &mut BTreeSet<String>,
    depth_left: usize,
    nodes_left: &mut usize,
    path: &mut Vec<String>,
) -> bool {
    let mut cand_flags = BTreeSet::new();
    let satisfied = find_unsatisfied_clause_flags(expr, empty_true, state, &mut cand_flags);
    if satisfied {
        return true;
    }
    if depth_left == 0 || *nodes_left == 0 {
        return false;
    }
    *nodes_left = nodes_left.saturating_sub(1);

    // Order candidate flags deterministically: prefer enabling off-flags over
    // disabling on-flags, then alphabetical.
    let mut choices: Vec<(bool, String)> = cand_flags
        .into_iter()
        .filter(|f| mutable.contains(f) && !flipped.contains(f))
        .map(|f| (state.contains(&f), f))
        .collect();
    if choices.is_empty() {
        return false;
    }
    choices.sort();

    for (was_on, flag) in choices {
        if *nodes_left == 0 {
            break;
        }
        if was_on {
            state.remove(&flag);
        } else {
            state.insert(flag.clone());
        }
        flipped.insert(flag.clone());
        path.push(flag.clone());

        if search_required_use(
            expr,
            empty_true,
            mutable,
            state,
            flipped,
            depth_left - 1,
            nodes_left,
            path,
        ) {
            return true;
        }

        path.pop();
        flipped.remove(&flag);
        if was_on {
            state.insert(flag);
        } else {
            state.remove(&flag);
        }
    }
    false
}

/// Evaluates `expr` against `state`. Returns `true` if satisfied; otherwise
/// populates `out` with the flags appearing in the first unsatisfied clause
/// that could flip its truth value.
fn find_unsatisfied_clause_flags(
    expr: &RequiredUseExpr,
    empty_true: bool,
    state: &BTreeSet<String>,
    out: &mut BTreeSet<String>,
) -> bool {
    eval_unsatisfied_opt(expr, empty_true, state, out).unwrap_or(true)
}

fn eval_unsatisfied_opt(
    expr: &RequiredUseExpr,
    empty_true: bool,
    state: &BTreeSet<String>,
    out: &mut BTreeSet<String>,
) -> Option<bool> {
    match expr {
        RequiredUseExpr::Flag { name, negated } => {
            let ok = state.contains(name) != *negated;
            if !ok {
                out.insert(name.clone());
            }
            Some(ok)
        }
        RequiredUseExpr::AllOf(items) => {
            let mut any_active = false;
            for item in items {
                let mut sub_flags = BTreeSet::new();
                if let Some(ok) = eval_unsatisfied_opt(item, empty_true, state, &mut sub_flags) {
                    any_active = true;
                    if !ok {
                        // Conjunctive clause failed: ANY valid assignment must
                        // touch at least one flag in this failing conjunct.
                        out.extend(sub_flags);
                        return Some(false);
                    }
                }
            }
            any_active.then_some(true)
        }
        RequiredUseExpr::UseCond {
            flag,
            negated,
            body,
        } => {
            if state.contains(flag) == *negated {
                return None;
            }
            for item in body {
                let mut sub_flags = BTreeSet::new();
                if let Some(ok) = eval_unsatisfied_opt(item, empty_true, state, &mut sub_flags)
                    && !ok
                {
                    // Either deactivate the guard flag or fix the failing body clause.
                    out.insert(flag.clone());
                    out.extend(sub_flags);
                    return Some(false);
                }
            }
            // Active `flag? ( ... )` evaluates vacuously `true` if its body
            // contains only inactive conditionals (mortis-pms/src/expr.rs:475,
            // Portage `portage.dep.check_required_use`).
            Some(true)
        }
        RequiredUseExpr::AnyOf(items) => {
            let mut any_active = false;
            let mut sub_flags = BTreeSet::new();
            for item in items {
                match eval_unsatisfied_opt(item, empty_true, state, &mut sub_flags) {
                    Some(true) => return Some(true),
                    Some(false) => any_active = true,
                    None => collect_guard_flag(item, &mut sub_flags),
                }
            }
            if !any_active && empty_true {
                return Some(true);
            }
            out.extend(sub_flags);
            Some(false)
        }
        RequiredUseExpr::ExactlyOneOf(items) => {
            let mut any_active = false;
            let mut true_items: Vec<&RequiredUseExpr> = Vec::new();
            let mut false_flags = BTreeSet::new();
            for item in items {
                match eval_unsatisfied_opt(item, empty_true, state, &mut false_flags) {
                    Some(true) => {
                        any_active = true;
                        true_items.push(item);
                    }
                    Some(false) => any_active = true,
                    None => collect_guard_flag(item, &mut false_flags),
                }
            }
            if !any_active {
                if empty_true {
                    return Some(true);
                }
                out.extend(false_flags);
                return Some(false);
            }
            match true_items.len() {
                1 => Some(true),
                0 => {
                    out.extend(false_flags);
                    Some(false)
                }
                _ => {
                    for ti in true_items {
                        collect_required_use_flags(ti, out);
                    }
                    Some(false)
                }
            }
        }
        RequiredUseExpr::AtMostOneOf(items) => {
            let mut true_items: Vec<&RequiredUseExpr> = Vec::new();
            let mut dummy = BTreeSet::new();
            for item in items {
                if eval_unsatisfied_opt(item, empty_true, state, &mut dummy) == Some(true) {
                    true_items.push(item);
                }
            }
            if true_items.len() <= 1 {
                Some(true)
            } else {
                for ti in true_items {
                    collect_required_use_flags(ti, out);
                }
                Some(false)
            }
        }
    }
}

fn collect_guard_flag(expr: &RequiredUseExpr, out: &mut BTreeSet<String>) {
    if let RequiredUseExpr::UseCond { flag, .. } = expr {
        out.insert(flag.clone());
    }
}

fn collect_required_use_flags(expr: &RequiredUseExpr, out: &mut BTreeSet<String>) {
    match expr {
        RequiredUseExpr::Flag { name, .. } => {
            out.insert(name.clone());
        }
        RequiredUseExpr::AllOf(v)
        | RequiredUseExpr::AnyOf(v)
        | RequiredUseExpr::ExactlyOneOf(v)
        | RequiredUseExpr::AtMostOneOf(v) => {
            for item in v {
                collect_required_use_flags(item, out);
            }
        }
        RequiredUseExpr::UseCond { flag, body, .. } => {
            out.insert(flag.clone());
            for item in body {
                collect_required_use_flags(item, out);
            }
        }
    }
}
