//! `|| ( LicA LicB )` license disjunction analysis and `REQUIRED_USE` flag-flip
//! search with locked-flag constraints.

use std::collections::{BTreeMap, BTreeSet};

use mortis_plan::LicenseAlternative;
use mortis_pms::{DepExpr, PackagePattern, RequiredUseExpr, parse_license, parse_required_use};
use mortis_store::config::PortageConfig;
use mortis_store::use_eval::{EffectiveUse, PkgMeta};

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

/// Evaluates `pkg.license` against `config`'s `ACCEPT_LICENSE`,
/// `package.license`, and `license_groups`, choosing ONE deterministic preferred
/// branch for any unsatisfied `|| ( ... )` disjunction (preferring non-EULA /
/// free branches over `@EULA`/non-free, otherwise the first branch).
pub(super) fn analyze_license_gaps(
    config: &PortageConfig,
    pkg: &PkgMeta<'_>,
    enabled_use: &BTreeSet<String>,
) -> Option<LicenseGap> {
    if pkg.license.trim().is_empty() {
        return None;
    }
    let expr = parse_license(pkg.license).ok()?;
    let mut all_licenses = BTreeSet::new();
    collect_license_names(&expr, &mut all_licenses);

    let global_tokens: Vec<String> = config
        .var("ACCEPT_LICENSE")
        .unwrap_or("* -@EULA")
        .split_whitespace()
        .map(str::to_owned)
        .collect();

    let mut rejected_group_licenses = BTreeSet::new();
    for tok in &global_tokens {
        if let Some(group) = tok.strip_prefix("-@") {
            expand_group_members(group, &config.license_groups, &mut rejected_group_licenses);
        }
    }

    let mut tokens = global_tokens;
    for (pat_raw, rule_tokens) in &config.user_package_license {
        if let Ok(pat) = pat_raw.parse::<PackagePattern>()
            && pat.matches_pkg(pkg.cpv, Some(pkg.slot), pkg.repo)
        {
            tokens.extend(rule_tokens.iter().cloned());
        }
    }

    let mut expanded = Vec::new();
    for tok in &tokens {
        expand_one_license_token(
            tok,
            &config.license_groups,
            &mut BTreeSet::new(),
            &mut expanded,
        );
    }

    let mut accepted = BTreeSet::new();
    for tok in expanded {
        if tok == "*" {
            accepted.extend(all_licenses.iter().cloned());
        } else if tok == "-*" {
            accepted.clear();
        } else if let Some(neg) = tok.strip_prefix('-') {
            accepted.remove(neg);
        } else {
            accepted.insert(tok);
        }
    }

    let mut eula_set = BTreeSet::new();
    expand_group_members("EULA", &config.license_groups, &mut eula_set);
    let mut free_set = BTreeSet::new();
    for grp in ["FREE", "OSI-APPROVED", "FSF-APPROVED"] {
        expand_group_members(grp, &config.license_groups, &mut free_set);
    }

    let res = eval_license_ast(
        &expr,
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
    enabled_use: &BTreeSet<String>,
    accepted: &BTreeSet<String>,
    eula_set: &BTreeSet<String>,
    rejected_groups: &BTreeSet<String>,
    free_set: &BTreeSet<String>,
) -> LicenseEval {
    match expr {
        DepExpr::Item(lic) => {
            if accepted.contains(lic) {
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
            }
        }
        DepExpr::UseCond {
            flag,
            negated,
            body,
        } => {
            if enabled_use.contains(flag) != *negated {
                eval_license_conjunction(
                    body,
                    enabled_use,
                    accepted,
                    eula_set,
                    rejected_groups,
                    free_set,
                )
            } else {
                LicenseEval {
                    satisfied: true,
                    needed: Vec::new(),
                    choices: Vec::new(),
                }
            }
        }
        DepExpr::AllOf(items) => eval_license_conjunction(
            items,
            enabled_use,
            accepted,
            eula_set,
            rejected_groups,
            free_set,
        ),
        DepExpr::AnyOf(items) => {
            let mut flattened = Vec::new();
            flatten_any_of_branches(items, &mut flattened);
            if flattened.is_empty() {
                return LicenseEval {
                    satisfied: true,
                    needed: Vec::new(),
                    choices: Vec::new(),
                };
            }

            let mut evaluated = Vec::with_capacity(flattened.len());
            for branch in flattened {
                let r = eval_license_ast(
                    branch,
                    enabled_use,
                    accepted,
                    eula_set,
                    rejected_groups,
                    free_set,
                );
                if r.satisfied {
                    return LicenseEval {
                        satisfied: true,
                        needed: Vec::new(),
                        choices: Vec::new(),
                    };
                }
                evaluated.push(r);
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
            LicenseEval {
                satisfied: false,
                needed: best.needed,
                choices,
            }
        }
    }
}

fn eval_license_conjunction(
    items: &[DepExpr<String>],
    enabled_use: &BTreeSet<String>,
    accepted: &BTreeSet<String>,
    eula_set: &BTreeSet<String>,
    rejected_groups: &BTreeSet<String>,
    free_set: &BTreeSet<String>,
) -> LicenseEval {
    let mut needed = BTreeSet::new();
    let mut choices = Vec::new();
    for item in items {
        let r = eval_license_ast(
            item,
            enabled_use,
            accepted,
            eula_set,
            rejected_groups,
            free_set,
        );
        needed.extend(r.needed);
        choices.extend(r.choices);
    }
    let satisfied = needed.is_empty();
    LicenseEval {
        satisfied,
        needed: needed.into_iter().collect(),
        choices,
    }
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

fn collect_license_names(expr: &DepExpr<String>, out: &mut BTreeSet<String>) {
    match expr {
        DepExpr::Item(s) => {
            out.insert(s.clone());
        }
        DepExpr::AllOf(items) | DepExpr::AnyOf(items) | DepExpr::UseCond { body: items, .. } => {
            for e in items {
                collect_license_names(e, out);
            }
        }
    }
}

fn expand_group_members(
    group: &str,
    groups: &BTreeMap<String, Vec<String>>,
    out: &mut BTreeSet<String>,
) {
    let mut expanded = Vec::new();
    expand_one_license_token(
        &format!("@{group}"),
        groups,
        &mut BTreeSet::new(),
        &mut expanded,
    );
    for tok in expanded {
        if let Some(neg) = tok.strip_prefix('-') {
            out.remove(neg);
        } else {
            out.insert(tok);
        }
    }
}

fn expand_one_license_token(
    token: &str,
    groups: &BTreeMap<String, Vec<String>>,
    seen: &mut BTreeSet<String>,
    out: &mut Vec<String>,
) {
    let (negated, rest) = match token.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, token),
    };
    let Some(group) = rest.strip_prefix('@') else {
        out.push(token.to_owned());
        return;
    };
    if !seen.insert(group.to_owned()) {
        return;
    }
    if let Some(members) = groups.get(group) {
        for m in members {
            if negated {
                let flipped = match m.strip_prefix('-') {
                    Some(pos) => pos.to_owned(),
                    None => format!("-{m}"),
                };
                expand_one_license_token(&flipped, groups, seen, out);
            } else {
                expand_one_license_token(m, groups, seen, out);
            }
        }
    }
    seen.remove(group);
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
