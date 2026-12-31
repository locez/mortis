//! Indexed rule tables, `USE_EXPAND:` colon expansion, incremental flag
//! stacking, keyword matching, and `LICENSE`/`RESTRICT` expression evaluation.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap};

use mortis_pms::{
    Cpn, DepExpr, PackagePattern, PatternOptions, VerOp, Version, parse_restrict_or_properties,
    valid_use_flag,
};

use super::PkgMeta;
use super::compile::parse_rule_pattern;
use super::updates::RuleUpdates;
use crate::StoreError;
use crate::cache::RepoPkg;
use crate::config::{INCREMENTALS, PortageConfig};
use crate::packages::BinpkgEntry;
use crate::vdb::VdbPkg;

impl<'a> From<&'a RepoPkg> for PkgMeta<'a> {
    fn from(p: &'a RepoPkg) -> Self {
        Self {
            cpv: &p.cpv,
            slot: &p.slot,
            repo: Some(&p.repo),
            eapi: &p.eapi,
            keywords: &p.keywords,
            iuse: &p.iuse,
            restrict: &p.restrict,
            properties: &p.properties,
            license: &p.license,
            build_id: None,
        }
    }
}

impl<'a> From<&'a VdbPkg> for PkgMeta<'a> {
    fn from(p: &'a VdbPkg) -> Self {
        Self {
            cpv: &p.cpv,
            slot: &p.slot,
            repo: (!p.repo.is_empty()).then_some(p.repo.as_str()),
            eapi: &p.eapi,
            keywords: &p.keywords,
            iuse: &p.iuse,
            restrict: &p.restrict,
            properties: &p.properties,
            license: &p.license,
            build_id: p.build_id,
        }
    }
}

impl<'a> From<&'a BinpkgEntry> for PkgMeta<'a> {
    fn from(p: &'a BinpkgEntry) -> Self {
        Self {
            cpv: &p.cpv,
            slot: &p.slot,
            repo: (!p.repo.is_empty()).then_some(p.repo.as_str()),
            eapi: &p.eapi,
            keywords: &p.keywords,
            iuse: &p.iuse,
            restrict: &p.restrict,
            properties: &p.properties,
            license: &p.license,
            build_id: p.build_id,
        }
    }
}

pub(super) fn stack_env_maps(maps: &[BTreeMap<String, String>]) -> BTreeMap<String, String> {
    let mut stacked = BTreeMap::new();
    for map in maps {
        for (k, v) in map {
            if INCREMENTALS.contains(&k.as_str()) {
                stacked
                    .entry(k.clone())
                    .and_modify(|cur: &mut String| {
                        cur.push(' ');
                        cur.push_str(v);
                    })
                    .or_insert_with(|| v.clone());
            } else {
                stacked.insert(k.clone(), v.clone());
            }
        }
    }
    stacked
}

#[derive(Debug, Clone)]
struct IndexedRule<T> {
    seq: usize,
    pattern: PackagePattern,
    value: T,
}

/// O(1)-lookup rule table partitioned by exact `Cpn` vs wildcard patterns,
/// returning matches in original file/cascade sequence order.
#[derive(Debug, Clone)]
pub(crate) struct RuleTable<T> {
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

    pub(crate) fn push(&mut self, pattern: PackagePattern, value: T) {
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
        self.matches_cpv_with_build_id(pkg.cpv, Some(pkg.slot), pkg.repo, pkg.build_id)
    }

    pub(crate) fn matches_cpv<'a>(
        &'a self,
        cpv: &mortis_pms::Cpv,
        slot: Option<&mortis_pms::Slot>,
        repo: Option<&str>,
    ) -> Vec<&'a T> {
        self.matches_cpv_with_build_id(cpv, slot, repo, None)
    }

    pub(crate) fn matches_cpv_with_build_id<'a>(
        &'a self,
        cpv: &mortis_pms::Cpv,
        slot: Option<&mortis_pms::Slot>,
        repo: Option<&str>,
        build_id: Option<u64>,
    ) -> Vec<&'a T> {
        let mut hits: Vec<&'a IndexedRule<T>> = Vec::new();
        if let Some(list) = self.by_cpn.get(&cpv.cpn()) {
            for r in list {
                if r.pattern
                    .matches_pkg_with_build_id(cpv, slot, repo, build_id)
                {
                    hits.push(r);
                }
            }
        }
        for r in &self.wildcards {
            if r.pattern
                .matches_pkg_with_build_id(cpv, slot, repo, build_id)
            {
                hits.push(r);
            }
        }
        if hits.len() <= 1 {
            return hits.into_iter().map(|r| &r.value).collect();
        }
        // Per Portage `_config/helper.py::ordered_by_atom_specificity` +
        // `dep/__init__.py::best_match_to_list`: iteratively extract the most
        // specific matching rule, then reverse so least-specific applies first
        // and most-specific wins. Using selection extraction avoids any `Ord`
        // transitivity panic when incomparable `<` and `>` ranges coexist.
        let mut ordered_desc: Vec<&'a T> = Vec::with_capacity(hits.len());
        while !hits.is_empty() {
            let mut best_idx = 0usize;
            for idx in 1..hits.len() {
                if is_more_specific(hits[idx], hits[best_idx], &cpv.version) {
                    best_idx = idx;
                }
            }
            ordered_desc.push(&hits.swap_remove(best_idx).value);
        }
        ordered_desc.reverse();
        ordered_desc
    }

    /// Returns an atom string for `pkg` guaranteed not to be shadowed by any
    /// more-specific matching rule in `self` under Portage
    /// `ordered_by_atom_specificity` (`best_match_to_list`). Keeps `base_atom`
    /// unchanged when no matching rule strictly outranks it.
    pub(super) fn non_shadowed_atom(&self, pkg: &PkgMeta<'_>, base_atom: String) -> String {
        let Ok(base_pat) = base_atom.parse::<PackagePattern>() else {
            return base_atom;
        };
        let base_key = (
            specificity_tier(&base_pat),
            pattern_has_repo(&base_pat),
            pattern_has_slot(&base_pat),
        );
        let mut shadowed = false;
        let mut need_slot = false;
        let mut need_repo = false;
        let mut visit = |r: &IndexedRule<T>| {
            if !r
                .pattern
                .matches_pkg_with_build_id(pkg.cpv, Some(pkg.slot), pkg.repo, pkg.build_id)
            {
                return;
            }
            let tier = specificity_tier(&r.pattern);
            let has_repo = pattern_has_repo(&r.pattern);
            let has_slot = pattern_has_slot(&r.pattern);
            if (tier, has_repo, has_slot) > base_key {
                shadowed = true;
            }
            if tier == 6 {
                need_repo |= has_repo;
                need_slot |= has_slot;
            }
        };
        if let Some(list) = self.by_cpn.get(&pkg.cpv.cpn()) {
            for r in list {
                visit(r);
            }
        }
        for r in &self.wildcards {
            visit(r);
        }
        if !shadowed {
            return base_atom;
        }
        let mut out = format!("={}", pkg.cpv);
        if need_slot && !pkg.slot.slot.is_empty() {
            out.push(':');
            out.push_str(&pkg.slot.slot);
        }
        if need_repo && let Some(repo) = pkg.repo.filter(|r| !r.is_empty()) {
            out.push_str("::");
            out.push_str(repo);
        }
        out
    }
}

/// Base Portage `best_match_to_list` specificity tier (higher = more specific):
/// `=cpv` (6) > `~cpv` (5) > `=cpv*` (4) > `cp:slot` / slotted range (3) >
/// `>`/`<`/`>=`/`<=` (2) > `cp` (1) > versioned wildcard (0) >
/// slotted wildcard (-1) > unslotted wildcard (-2).
fn specificity_tier(pat: &PackagePattern) -> i8 {
    match pat {
        PackagePattern::Exact(atom) => {
            let op_val = match atom.op {
                Some(VerOp::Eq) => 6,
                Some(VerOp::Tilde) => 5,
                Some(VerOp::EqGlob) => 4,
                Some(VerOp::Lt | VerOp::Le | VerOp::Ge | VerOp::Gt) => 2,
                None => 1,
            };
            if atom.slot.is_some() {
                op_val.max(3)
            } else {
                op_val
            }
        }
        PackagePattern::Wildcard {
            version_substring,
            slot,
            ..
        } => {
            if version_substring.is_some() {
                0
            } else if slot.is_some() {
                -1
            } else {
                -2
            }
        }
    }
}

/// Secondary specificity rank among wildcard patterns at equal tier:
/// `*/*` (0) < `dev-*/*` (1) < `dev-libs/*` (2) < `dev-libs/foo*` (3).
fn wildcard_specificity(pat: &PackagePattern) -> u8 {
    match pat {
        PackagePattern::Exact(_) => 4,
        PackagePattern::Wildcard {
            category, package, ..
        } => {
            let seg = |s: &str| -> u8 {
                if s == "*" {
                    0
                } else if s.contains('*') {
                    1
                } else {
                    2
                }
            };
            seg(category) + seg(package)
        }
    }
}

fn pattern_has_repo(pat: &PackagePattern) -> bool {
    match pat {
        PackagePattern::Exact(a) => a.repo.is_some(),
        PackagePattern::Wildcard { repo, .. } => repo.is_some(),
    }
}

fn pattern_has_slot(pat: &PackagePattern) -> bool {
    match pat {
        PackagePattern::Exact(a) => a.slot.is_some(),
        PackagePattern::Wildcard { slot, .. } => slot.is_some(),
    }
}

/// Static Portage `ordered_by_atom_specificity` sort key (ascending =
/// least-specific first, most-specific last).
pub(crate) fn pattern_static_specificity_key(pat: &PackagePattern) -> (i8, u8, bool, bool) {
    (
        specificity_tier(pat),
        wildcard_specificity(pat),
        pattern_has_repo(pat),
        pattern_has_slot(pat),
    )
}

/// For tier-2 unslotted range atoms (`>`, `<`, `>=`, `<=`), returns `Some(Greater)`
/// when `cand_ver` is strictly closer to `pkg_ver` than `best_ver`, `Some(Less)`
/// when `best_ver` is strictly closer, and `None` when equal or incomparable
/// (`pkg_ver` strictly between `best_ver` and `cand_ver`).
fn cmp_range_closeness(
    cand_ver: &Version,
    best_ver: &Version,
    pkg_ver: &Version,
) -> Option<Ordering> {
    if cand_ver == best_ver {
        return None;
    }
    if best_ver == pkg_ver {
        return Some(Ordering::Less);
    }
    if cand_ver == pkg_ver {
        return Some(Ordering::Greater);
    }
    let cand_lt = cand_ver < pkg_ver;
    let best_lt = best_ver < pkg_ver;
    match (cand_lt, best_lt) {
        // Both below `pkg_ver`: larger version is closer.
        (true, true) => Some(cand_ver.cmp(best_ver)),
        // Both above `pkg_ver`: smaller version is closer.
        (false, false) => Some(best_ver.cmp(cand_ver)),
        // `pkg_ver` lies strictly between them: fall back to tie-breakers.
        _ => None,
    }
}

fn is_more_specific<T>(cand: &IndexedRule<T>, best: &IndexedRule<T>, pkg_ver: &Version) -> bool {
    let ct = specificity_tier(&cand.pattern);
    let bt = specificity_tier(&best.pattern);
    if ct != bt {
        return ct > bt;
    }
    if ct == 2
        && let (PackagePattern::Exact(ca), PackagePattern::Exact(ba)) =
            (&cand.pattern, &best.pattern)
        && let (Some(cv), Some(bv)) = (&ca.version, &ba.version)
        && let Some(ord) = cmp_range_closeness(cv, bv, pkg_ver)
    {
        return ord == Ordering::Greater;
    }
    let cw = wildcard_specificity(&cand.pattern);
    let bw = wildcard_specificity(&best.pattern);
    if cw != bw {
        return cw > bw;
    }
    let cr = pattern_has_repo(&cand.pattern);
    let br = pattern_has_repo(&best.pattern);
    if cr != br {
        return cr;
    }
    let cs = pattern_has_slot(&cand.pattern);
    let bs = pattern_has_slot(&best.pattern);
    if cs != bs {
        return cs;
    }
    // Equal specificity: later rule (`higher seq`) wins, so select it first
    // before `ordered_desc.reverse()` places it last.
    cand.seq > best.seq
}

/// Strips `::repo` from a raw package atom string while preserving any trailing
/// `[use]` constraint (matching Portage `stack_lists(..., ignore_repo=True)`).
pub(super) fn strip_repo_suffix(atom: &str) -> String {
    if let Some((before, after)) = atom.split_once("::") {
        if let Some(bracket) = after.find('[') {
            format!("{before}{}", &after[bracket..])
        } else {
            before.to_owned()
        }
    } else {
        atom.to_owned()
    }
}

/// Appends `::repo` to `atom` when no repository qualifier is already present
/// (matching Portage `portage.util.append_repo`).
pub(super) fn append_repo_if_missing(atom: &str, repo: &str) -> String {
    if atom.contains("::") || repo.is_empty() {
        return atom.to_owned();
    }
    if let Some(bracket) = atom.find('[') {
        format!("{}::{repo}{}", &atom[..bracket], &atom[bracket..])
    } else {
        format!("{atom}::{repo}")
    }
}

/// Incrementally stacks atom lists (`-atom` cancels exact atom entries,
/// matching repo-qualified atoms when `ignore_repo` is `true` and the removal
/// lacks `::repo`; `-*` clears ONLY when `allow_reset` is `true`), matching
/// Portage `portage.util.stack_lists`.
pub(super) fn stack_atom_lists(
    lists: &[&[String]],
    ignore_repo: bool,
    allow_reset: bool,
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for list in lists {
        for raw in *list {
            if raw == "-*" {
                if allow_reset {
                    out.clear();
                }
            } else if let Some(neg) = raw.strip_prefix('-') {
                if ignore_repo && !neg.contains("::") {
                    out.retain(|existing| strip_repo_suffix(existing) != neg);
                } else {
                    out.retain(|existing| existing != neg);
                }
            } else if !out.iter().any(|existing| existing == raw) {
                out.push(raw.clone());
            }
        }
    }
    out
}

/// One cascading `use.{mask|force}` + `package.use.{mask|force}` + stable pair.
#[derive(Debug, Default)]
pub(super) struct UseRuleLayer {
    pub(super) allow_colon_syntax: bool,
    pub(super) global: Vec<String>,
    pub(super) pkg: RuleTable<Vec<String>>,
    pub(super) stable_global: Vec<String>,
    pub(super) stable_pkg: RuleTable<Vec<String>>,
}

impl UseRuleLayer {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn extend_from(
        &mut self,
        global: &[String],
        pkg: &[(String, Vec<String>)],
        stable_global: &[String],
        stable_pkg: &[(String, Vec<String>)],
        opts: PatternOptions,
        eapi: Option<&str>,
        updates: Option<&RuleUpdates<'_>>,
    ) {
        self.global.extend(global.iter().cloned());
        insert_pair_rules_with_options(&mut self.pkg, pkg, opts, eapi, updates);
        self.stable_global.extend(stable_global.iter().cloned());
        insert_pair_rules_with_options(&mut self.stable_pkg, stable_pkg, opts, eapi, updates);
    }

    pub(super) fn apply(&self, pkg: &PkgMeta<'_>, stable: bool, out: &mut BTreeSet<String>) {
        // Per Portage `UseManager.py:217-231,314-328`: validate every USE flag
        // token (after stripping at most one `-`) against `_get_useflag_re`,
        // rejecting `-*`, `-foo_*`, and `+flag`.
        apply_strict_use_flags(out, self.global.iter().map(String::as_str));
        if stable {
            apply_strict_use_flags(out, self.stable_global.iter().map(String::as_str));
        }
        let apply_pkg = |tokens: &[String], out: &mut BTreeSet<String>| {
            if self.allow_colon_syntax {
                apply_strict_use_flags(out, expand_colon_syntax(tokens).iter().map(String::as_str));
            } else {
                apply_strict_use_flags(out, tokens.iter().map(String::as_str));
            }
        };
        for t in self.pkg.matches(pkg) {
            apply_pkg(t, out);
        }
        if stable {
            for t in self.stable_pkg.matches(pkg) {
                apply_pkg(t, out);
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
    pub(super) make_defaults: BTreeMap<String, String>,
    pub(super) use_stable: Vec<String>,
    pub(super) package_use: RuleTable<Vec<String>>,
    pub(super) package_use_stable: RuleTable<Vec<String>>,
    /// Precomputed effective pre-env `FEATURES` when this repo's
    /// `[direct_masters..., repo]` `profiles/make.defaults` sets `FEATURES`
    /// (`None` when untouched — zero runtime cost on the common path).
    pub(super) pre_env_features: Option<BTreeSet<String>>,
    /// Precomputed lowest-precedence `ALLOW_TEST` fallback from this repo's
    /// `[direct_masters..., repo]` `profiles/make.defaults`.
    pub(super) allow_test: Option<Vec<String>>,
    /// Precomputed effective `USE_EXPAND` when this repo's `make.defaults`
    /// chain sets `USE_EXPAND` (`None` on the common path).
    pub(super) use_expand: Option<Vec<String>>,
    /// Precomputed effective `USE_EXPAND_UNPREFIXED` when this repo's
    /// `make.defaults` chain sets `USE_EXPAND_UNPREFIXED`.
    pub(super) use_expand_unprefixed: Option<Vec<String>>,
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

pub(super) fn insert_pair_rules_with_options(
    table: &mut RuleTable<Vec<String>>,
    rules: &[(String, Vec<String>)],
    opts: PatternOptions,
    eapi: Option<&str>,
    updates: Option<&RuleUpdates<'_>>,
) {
    for (raw, vals) in rules {
        if let Some(pat) = parse_rule_pattern(raw, opts, eapi, updates) {
            table.push(pat, vals.clone());
        }
    }
}

pub(super) fn insert_atom_rules_with_options(
    table: &mut RuleTable<String>,
    rules: &[String],
    opts: PatternOptions,
) {
    for raw in rules {
        if let Ok(pat) = PackagePattern::parse_with_options(raw, opts) {
            table.push(pat, raw.clone());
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

/// Matches Portage `portage/package/ebuild/config.py:2909, 2918`: USE wildcard
/// expansion applies ONLY to `_*`-suffixed tokens (`foo_*` -> prefix `"foo_"`),
/// never arbitrary `foo*` or bare `*`.
fn wildcard_underscore_prefix(tok: &str) -> Option<&str> {
    tok.ends_with("_*").then(|| &tok[..tok.len() - 1])
}

/// Applies strict Portage `UseManager` USE flag tokens (after stripping at most
/// one leading `-`, every flag must match `^[A-Za-z0-9][A-Za-z0-9+_@-]*$`,
/// rejecting `-*`, `-foo_*`, `foo_*`, and `+flag`).
pub(super) fn apply_strict_use_flags<'a>(
    set: &mut BTreeSet<String>,
    tokens: impl Iterator<Item = &'a str>,
) {
    for tok in tokens {
        if let Some(neg) = tok.strip_prefix('-') {
            if valid_use_flag(neg) {
                set.remove(neg);
            }
        } else if valid_use_flag(tok) {
            set.insert(tok.to_owned());
        }
    }
}

pub(super) fn apply_use_tokens(
    flags: &mut BTreeSet<String>,
    tokens: &[String],
    explicit_iuse: &BTreeSet<String>,
) {
    for raw in tokens {
        let tok = raw.trim_start_matches('+');
        if tok.is_empty() {
            continue;
        }
        if tok == "-*" {
            flags.clear();
        } else if let Some(neg) = tok.strip_prefix('-') {
            if let Some(prefix) = wildcard_underscore_prefix(neg) {
                flags.retain(|f| !f.starts_with(prefix));
            }
            flags.remove(neg);
        } else if let Some(prefix) = wildcard_underscore_prefix(tok) {
            // Per Portage `config.py:2918-2933`: expand `prefix_*` against
            // explicit `IUSE` first whenever >= 1 explicit flag matches;
            // otherwise pass the literal `prefix_*` token through for Phase 2
            // `USE_EXPAND` fallback against `iuse_effective \ usemask`.
            let mut matched_explicit = false;
            for cand in explicit_iuse {
                if cand.starts_with(prefix) {
                    matched_explicit = true;
                    flags.insert(cand.clone());
                }
            }
            if !matched_explicit {
                flags.insert(tok.to_owned());
            }
        } else {
            flags.insert(tok.to_owned());
        }
    }
}

pub(crate) fn apply_simple_incremental<'a>(
    set: &mut BTreeSet<String>,
    tokens: impl Iterator<Item = &'a str>,
) {
    for tok in tokens {
        if tok == "-*" {
            set.clear();
        } else if let Some(neg) = tok.strip_prefix('-') {
            if let Some(prefix) = wildcard_underscore_prefix(neg) {
                set.retain(|f| !f.starts_with(prefix));
            } else {
                set.remove(neg);
            }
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

/// Evaluates a PMS `RESTRICT` or `PROPERTIES` expression under `use_flags`.
///
/// Delegates parsing to [`mortis_pms::parse_restrict_or_properties`] (which
/// rejects `|| ( ... )` and malformed expressions per PMS §8.2 without any
/// whitespace-splitting fallback).
pub fn eval_token_expr(
    raw: &str,
    use_flags: &BTreeSet<String>,
) -> Result<BTreeSet<String>, StoreError> {
    if raw.trim().is_empty() {
        return Ok(BTreeSet::new());
    }
    let expr = parse_restrict_or_properties(raw).map_err(|e| StoreError::Parse {
        what: "RESTRICT/PROPERTIES".to_owned(),
        line: None,
        reason: e.to_string(),
    })?;
    let mut out = BTreeSet::new();
    collect_active_tokens(&expr, use_flags, &mut out);
    Ok(out)
}

pub(super) fn eval_string_expr(raw: &str, use_flags: &BTreeSet<String>) -> BTreeSet<String> {
    eval_token_expr(raw, use_flags).unwrap_or_default()
}

fn collect_active_tokens(
    expr: &DepExpr<String>,
    use_flags: &BTreeSet<String>,
    out: &mut BTreeSet<String>,
) {
    match expr {
        DepExpr::Item(s) => {
            out.insert(s.clone());
        }
        DepExpr::AnyOf(_) => unreachable!("parse_restrict_or_properties rejects '||'"),
        DepExpr::AllOf(items) => {
            for e in items {
                collect_active_tokens(e, use_flags, out);
            }
        }
        DepExpr::UseCond {
            flag,
            negated,
            body,
        } => {
            if use_flags.contains(flag) != *negated {
                for e in body {
                    collect_active_tokens(e, use_flags, out);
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
