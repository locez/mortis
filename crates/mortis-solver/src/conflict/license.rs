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

/// Searches for a minimal 1- or 2-flag flip satisfying `REQUIRED_USE` while
/// leaving forced, masked, and `locked_flags` untouched.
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

    let mut flags = BTreeSet::new();
    collect_required_use_flags(&parsed, &mut flags);
    let mutable: Vec<String> = flags
        .into_iter()
        .filter(|f| {
            eff_use.iuse_effective.contains(f)
                && !eff_use.forced.contains(f)
                && !eff_use.masked.contains(f)
                && !locked_flags.contains(f)
        })
        .take(24)
        .collect();
    if mutable.is_empty() {
        return None;
    }

    let mut single_fixes: Vec<(bool, String)> = Vec::new();
    for f in &mutable {
        let was_on = current_enabled.contains(f);
        let ok = parsed.evaluate(empty_true, &mut |name| {
            if name == f {
                !was_on
            } else {
                current_enabled.contains(name)
            }
        });
        if ok {
            let token = if was_on { format!("-{f}") } else { f.clone() };
            single_fixes.push((was_on, token));
        }
    }
    if let Some((_, best)) = single_fixes.into_iter().min() {
        return Some(vec![best]);
    }

    if mutable.len() <= 12 {
        for i in 0..mutable.len() {
            for j in (i + 1)..mutable.len() {
                let f1 = &mutable[i];
                let f2 = &mutable[j];
                let on1 = current_enabled.contains(f1);
                let on2 = current_enabled.contains(f2);
                let ok = parsed.evaluate(empty_true, &mut |name| {
                    if name == f1 {
                        !on1
                    } else if name == f2 {
                        !on2
                    } else {
                        current_enabled.contains(name)
                    }
                });
                if ok {
                    let t1 = if on1 { format!("-{f1}") } else { f1.clone() };
                    let t2 = if on2 { format!("-{f2}") } else { f2.clone() };
                    return Some(vec![t1, t2]);
                }
            }
        }
    }
    None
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
