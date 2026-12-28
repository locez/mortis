//! Indexed rule tables, `USE_EXPAND:` colon expansion, incremental flag
//! stacking, keyword matching, and `LICENSE`/`RESTRICT` expression evaluation.

use std::collections::{BTreeSet, HashMap};

use mortis_pms::{Cpn, DepExpr, PackagePattern, parse_dep_expr, parse_license};

use super::PkgMeta;
use crate::config::PortageConfig;

#[derive(Debug, Clone)]
struct IndexedRule<T> {
    seq: usize,
    pattern: PackagePattern,
    value: T,
}

/// O(1)-lookup rule table partitioned by exact `Cpn` vs wildcard patterns,
/// returning matches in original file/cascade sequence order.
#[derive(Debug, Clone)]
pub(super) struct RuleTable<T> {
    by_cpn: HashMap<Cpn, Vec<IndexedRule<T>>>,
    wildcards: Vec<IndexedRule<T>>,
    next_seq: usize,
}

impl<T> Default for RuleTable<T> {
    fn default() -> Self {
        Self {
            by_cpn: HashMap::new(),
            wildcards: Vec::new(),
            next_seq: 0,
        }
    }
}

impl<T> RuleTable<T> {
    pub(super) fn is_empty(&self) -> bool {
        self.by_cpn.is_empty() && self.wildcards.is_empty()
    }

    pub(super) fn push(&mut self, pattern: PackagePattern, value: T) {
        let seq = self.next_seq;
        self.next_seq += 1;
        let rule = IndexedRule {
            seq,
            pattern,
            value,
        };
        if let Some(cpn) = rule.pattern.cpn() {
            self.by_cpn.entry(cpn.clone()).or_default().push(rule);
        } else {
            self.wildcards.push(rule);
        }
    }

    pub(super) fn matches<'a>(&'a self, pkg: &PkgMeta<'_>) -> Vec<&'a T> {
        let mut hits: Vec<(usize, &'a T)> = Vec::new();
        if let Some(list) = self.by_cpn.get(&pkg.cpv.cpn()) {
            for r in list {
                if r.pattern.matches_pkg(pkg.cpv, Some(pkg.slot), pkg.repo) {
                    hits.push((r.seq, &r.value));
                }
            }
        }
        for r in &self.wildcards {
            if r.pattern.matches_pkg(pkg.cpv, Some(pkg.slot), pkg.repo) {
                hits.push((r.seq, &r.value));
            }
        }
        hits.sort_by_key(|(seq, _)| *seq);
        hits.into_iter().map(|(_, v)| v).collect()
    }
}

#[derive(Debug, Clone)]
pub(super) struct MaskEntry {
    pub(super) negated: bool,
    pub(super) raw: String,
}

/// One cascading `use.{mask|force}` + `package.use.{mask|force}` + stable pair.
#[derive(Debug, Default)]
pub(super) struct UseRuleLayer {
    pub(super) global: Vec<String>,
    pub(super) pkg: RuleTable<Vec<String>>,
    pub(super) stable_global: Vec<String>,
    pub(super) stable_pkg: RuleTable<Vec<String>>,
}

impl UseRuleLayer {
    pub(super) fn extend_from(
        &mut self,
        global: &[String],
        pkg: &[(String, Vec<String>)],
        stable_global: &[String],
        stable_pkg: &[(String, Vec<String>)],
    ) {
        self.global.extend(global.iter().cloned());
        insert_pair_rules(&mut self.pkg, pkg);
        self.stable_global.extend(stable_global.iter().cloned());
        insert_pair_rules(&mut self.stable_pkg, stable_pkg);
    }

    pub(super) fn apply(&self, pkg: &PkgMeta<'_>, stable: bool, out: &mut BTreeSet<String>) {
        apply_simple_incremental(out, self.global.iter().map(String::as_str));
        if stable {
            apply_simple_incremental(out, self.stable_global.iter().map(String::as_str));
        }
        for t in self.pkg.matches(pkg) {
            apply_simple_incremental(out, expand_colon_syntax(t).iter().map(String::as_str));
        }
        if stable {
            for t in self.stable_pkg.matches(pkg) {
                apply_simple_incremental(out, expand_colon_syntax(t).iter().map(String::as_str));
            }
        }
    }
}

#[derive(Debug, Default)]
pub(super) struct UseModifiers {
    pub(super) mask: UseRuleLayer,
    pub(super) force: UseRuleLayer,
}

#[derive(Debug, Default)]
pub(super) struct RepoUseTables {
    pub(super) mods: UseModifiers,
    pub(super) use_stable: Vec<String>,
    pub(super) package_use: RuleTable<Vec<String>>,
    pub(super) package_use_stable: RuleTable<Vec<String>>,
    pub(super) package_mask: RuleTable<MaskEntry>,
    pub(super) package_unmask: RuleTable<String>,
}

pub(super) fn calc_profile_iuse_effective(config: &PortageConfig) -> BTreeSet<String> {
    let split = |k: &str| -> Vec<String> {
        config
            .var(k)
            .map(|s| s.split_whitespace().map(str::to_owned).collect())
            .unwrap_or_default()
    };
    let mut out: BTreeSet<String> = split("IUSE_IMPLICIT").into_iter().collect();
    let implicit: BTreeSet<String> = split("USE_EXPAND_IMPLICIT").into_iter().collect();
    for v in split("USE_EXPAND_UNPREFIXED") {
        if implicit.contains(&v) {
            out.extend(split(&format!("USE_EXPAND_VALUES_{v}")));
        }
    }
    let use_expand: BTreeSet<String> = split("USE_EXPAND").into_iter().collect();
    for v in &implicit {
        if use_expand.contains(v) {
            let prefix = format!("{}_", v.to_ascii_lowercase());
            for x in split(&format!("USE_EXPAND_VALUES_{v}")) {
                out.insert(format!("{prefix}{x}"));
            }
        }
    }
    out
}

pub(super) fn insert_pair_rules(
    table: &mut RuleTable<Vec<String>>,
    rules: &[(String, Vec<String>)],
) {
    for (raw, vals) in rules {
        if let Ok(pat) = raw.parse::<PackagePattern>() {
            table.push(pat, vals.clone());
        }
    }
}

pub(super) fn insert_mask_rules(table: &mut RuleTable<MaskEntry>, rules: &[String]) {
    for raw in rules {
        let (negated, atom_str) = match raw.strip_prefix('-') {
            Some(rest) => (true, rest),
            None => (false, raw.as_str()),
        };
        if let Ok(pat) = atom_str.parse::<PackagePattern>() {
            table.push(
                pat,
                MaskEntry {
                    negated,
                    raw: atom_str.to_owned(),
                },
            );
        }
    }
}

/// Expands Portage `USE_EXPAND: tok1 tok2` colon syntax in `package.use*` token
/// slices (e.g. `["VIDEO_CARDS:", "amdgpu", "-intel"]` ->
/// `["video_cards_amdgpu", "-video_cards_intel"]`).
pub fn expand_colon_syntax(tokens: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(tokens.len());
    let mut prefix: Option<String> = None;
    for tok in tokens {
        if let Some(var) = tok.strip_suffix(':') {
            prefix = Some(format!("{}_", var.to_ascii_lowercase()));
            continue;
        }
        match &prefix {
            Some(p) => {
                if let Some(neg) = tok.strip_prefix('-') {
                    out.push(format!("-{p}{neg}"));
                } else {
                    out.push(format!("{p}{tok}"));
                }
            }
            None => out.push(tok.clone()),
        }
    }
    out
}

pub(super) fn apply_use_tokens(
    flags: &mut BTreeSet<String>,
    tokens: &[String],
    iuse_effective: &BTreeSet<String>,
) {
    for raw in tokens {
        let tok = raw.trim_start_matches('+');
        if tok.is_empty() {
            continue;
        }
        if tok == "-*" {
            flags.clear();
        } else if let Some(neg) = tok.strip_prefix('-') {
            if let Some(prefix) = neg.strip_suffix('*') {
                flags.retain(|f| !f.starts_with(prefix));
            }
            flags.remove(neg);
        } else if let Some(prefix) = tok.strip_suffix('*') {
            for cand in iuse_effective {
                if cand.starts_with(prefix) {
                    flags.insert(cand.clone());
                }
            }
        } else {
            flags.insert(tok.to_owned());
        }
    }
}

pub(super) fn apply_simple_incremental<'a>(
    set: &mut BTreeSet<String>,
    tokens: impl Iterator<Item = &'a str>,
) {
    for tok in tokens {
        if tok == "-*" {
            set.clear();
        } else if let Some(neg) = tok.strip_prefix('-') {
            set.remove(neg);
        } else {
            set.insert(tok.trim_start_matches('+').to_owned());
        }
    }
}

pub(super) fn missing_keywords(pgroups: &BTreeSet<String>, mygroups: &[String]) -> Vec<String> {
    let mut matched = false;
    let mut has_stable = false;
    let mut has_testing = false;
    for gp in mygroups {
        if gp == "*" {
            matched = true;
            break;
        } else if gp == "~*" {
            has_testing = true;
            if pgroups.iter().any(|x| x.starts_with('~')) {
                matched = true;
                break;
            }
        } else if pgroups.contains(gp) {
            matched = true;
            break;
        } else if gp.starts_with('~') {
            has_testing = true;
        } else if !gp.starts_with('-') {
            has_stable = true;
        }
    }
    if !matched
        && ((has_testing && pgroups.contains("~*"))
            || (has_stable && pgroups.contains("*"))
            || pgroups.contains("**"))
    {
        matched = true;
    }
    if matched {
        Vec::new()
    } else if mygroups.is_empty() {
        vec!["**".to_owned()]
    } else {
        mygroups.to_vec()
    }
}

pub(super) fn eval_string_expr(raw: &str, use_flags: &BTreeSet<String>) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    if let Ok(expr) = parse_license(raw) {
        collect_active_strings(&expr, use_flags, &mut out);
    } else if parse_dep_expr(raw).is_err() {
        out.extend(raw.split_whitespace().map(str::to_owned));
    }
    out
}

fn collect_active_strings(
    expr: &DepExpr<String>,
    use_flags: &BTreeSet<String>,
    out: &mut BTreeSet<String>,
) {
    match expr {
        DepExpr::Item(s) => {
            out.insert(s.clone());
        }
        DepExpr::AllOf(items) | DepExpr::AnyOf(items) => {
            for e in items {
                collect_active_strings(e, use_flags, out);
            }
        }
        DepExpr::UseCond {
            flag,
            negated,
            body,
        } => {
            if use_flags.contains(flag) != *negated {
                for e in body {
                    collect_active_strings(e, use_flags, out);
                }
            }
        }
    }
}

/// Collects all license atom names referenced anywhere in a parsed `LICENSE`
/// expression (regardless of USE conditionals).
pub fn collect_license_names(expr: &DepExpr<String>, out: &mut BTreeSet<String>) {
    match expr {
        DepExpr::Item(s) => {
            out.insert(s.clone());
        }
        DepExpr::AnyOf(items) => {
            // Portage pre-reduces EAPI 7+ empty `|| ( )` to `__const__/empty-any-of`,
            // which wildcard `*` in ACCEPT_LICENSE accepts while explicit lists reject.
            out.insert("__const__/empty-any-of".to_owned());
            for e in items {
                collect_license_names(e, out);
            }
        }
        DepExpr::AllOf(items) | DepExpr::UseCond { body: items, .. } => {
            for e in items {
                collect_license_names(e, out);
            }
        }
    }
}

pub(super) fn eval_license_expr(
    expr: &DepExpr<String>,
    empty_groups_always_true: bool,
    use_flags: &BTreeSet<String>,
    accepted: &BTreeSet<String>,
    missing: &mut Vec<String>,
) -> bool {
    eval_license_opt(expr, empty_groups_always_true, use_flags, accepted, missing).unwrap_or(true)
}

fn eval_license_opt(
    expr: &DepExpr<String>,
    empty_groups_always_true: bool,
    use_flags: &BTreeSet<String>,
    accepted: &BTreeSet<String>,
    missing: &mut Vec<String>,
) -> Option<bool> {
    match expr {
        DepExpr::Item(lic) => {
            if accepted.contains(lic) {
                Some(true)
            } else {
                missing.push(lic.clone());
                Some(false)
            }
        }
        DepExpr::AllOf(items) => {
            let mut any_active = false;
            let mut ok = true;
            for e in items {
                if let Some(res) =
                    eval_license_opt(e, empty_groups_always_true, use_flags, accepted, missing)
                {
                    any_active = true;
                    if !res {
                        ok = false;
                    }
                }
            }
            any_active.then_some(ok)
        }
        DepExpr::AnyOf(items) => {
            let mut any_active = false;
            let mut sub_missing = Vec::new();
            for e in items {
                let mut branch = Vec::new();
                if let Some(res) = eval_license_opt(
                    e,
                    empty_groups_always_true,
                    use_flags,
                    accepted,
                    &mut branch,
                ) {
                    any_active = true;
                    if res {
                        return Some(true);
                    }
                    sub_missing.extend(branch);
                }
            }
            if !any_active {
                if empty_groups_always_true || accepted.contains("__const__/empty-any-of") {
                    return Some(true);
                }
                missing.push("__const__/empty-any-of".to_owned());
                return Some(false);
            }
            missing.extend(sub_missing);
            Some(false)
        }
        DepExpr::UseCond {
            flag,
            negated,
            body,
        } => {
            if use_flags.contains(flag) != *negated {
                let mut any_active = false;
                let mut ok = true;
                for e in body {
                    if let Some(res) =
                        eval_license_opt(e, empty_groups_always_true, use_flags, accepted, missing)
                    {
                        any_active = true;
                        if !res {
                            ok = false;
                        }
                    }
                }
                any_active.then_some(ok)
            } else {
                // Inactive USE conditional is elided before evaluating parent `|| ( )`.
                None
            }
        }
    }
}
