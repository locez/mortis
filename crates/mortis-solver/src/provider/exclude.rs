//! Single-source-of-truth Portage 3.0.83 package filter matcher for `--exclude`,
//! `--usepkg-exclude`, `--usepkg-include`, `--getbinpkg-exclude`,
//! `--getbinpkg-include`, and `--usepkg-exclude-live`.
//!
//! Matches Portage's `WildcardPackageSet` (`portage/_sets/base.py`),
//! `_emerge/actions.py:binpkg_selection_config` exact-overlap cancellation,
//! `_emerge/depgraph.py` candidate exclusion / VDB exemption rules, and
//! `portage/dbapi/bintree.py` remote-only `--getbinpkg-*` gating, while also
//! supporting versioned atoms (`>=cat/pkg-2.0`, `>=pkg-2.0`), slot atoms
//! (`cat/pkg:3.12`), repo-qualified atoms (`*/*::overlay`, `pkg::overlay`), and
//! category/package globs (`*/*`, `dev-lang/*`, `*/rust`, `app-misc/b*:2`).

use std::collections::{HashMap, HashSet};

use mortis_plan::ResolveRequest;
use mortis_pms::{Cpn, Cpv, DepAtom, PackagePattern, Slot, VerOp, glob_match};
use mortis_store::config::PortageConfig;

use super::PortageProvider;
use crate::model::ExclusionTag;
use crate::target::TargetError;

const SYNTHETIC_CAT: &str = "synthetic-cat";

/// One compiled Portage package filter pattern.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum FilterPattern {
    /// Standard PMS `DepAtom` or `PackagePattern` wildcard (`dev-lang/rust`,
    /// `>=dev-lang/rust-1.85`, `dev-lang/python:3.12`, `*/*`, `*/*::overlay`,
    /// `dev-lang/*:0`, `*/rust`, `=dev-lang/python-*3*`).
    Pattern(PackagePattern),
    /// Versioned atom with a category glob (`>=foo-2.0` / `>=*/foo-2.0` /
    /// `>=dev-*/foo-2.0:0::overlay`), reusing `DepAtom` for PMS version, slot,
    /// and repo parsing.
    VersionedCatWildcard {
        category_glob: String,
        template: DepAtom,
    },
}

impl FilterPattern {
    /// Parses one whitespace-free filter token for CLI flag `flag` (e.g.
    /// `"--exclude"`, `"--usepkg-exclude"`).
    ///
    /// Rejects `@set` tokens (matching Portage 3.0.83 `_emerge/main.py`),
    /// blocker atoms (`!`/`!!`), USE dependency brackets (`[...]`), and
    /// unprefixed versioned atoms (`foo-1.0`, `cat/pkg-1.0`).
    pub(crate) fn parse(raw: &str, flag: &str) -> Result<Self, TargetError> {
        let tok = raw.trim();
        if tok.is_empty() {
            return Err(invalid_filter_err(flag, raw, None));
        }
        if tok.starts_with('@') {
            return Err(invalid_filter_err(
                flag,
                tok,
                Some(format!(
                    "Package sets like '{tok}' are not supported in {flag}; specify package atoms or wildcards"
                )),
            ));
        }
        if tok.starts_with('!') {
            return Err(invalid_filter_err(
                flag,
                tok,
                Some(format!("Blocker atoms are not allowed in {flag}")),
            ));
        }
        if tok.contains('[') || tok.contains(']') {
            return Err(invalid_filter_err(
                flag,
                tok,
                Some(format!("USE dependencies are not allowed in {flag}")),
            ));
        }

        // 1. Direct PMS `DepAtom` or extended `PackagePattern` (`cat/pkg`,
        //    `>=cat/pkg-1.0`, `cat/pkg:slot`, `*/*`, `*/*::overlay`, `dev-lang/*`).
        if let Ok(pat) = tok.parse::<PackagePattern>() {
            if let PackagePattern::Exact(ref atom) = pat
                && (atom.blocker.is_blocker() || !atom.use_deps.is_empty())
            {
                return Err(invalid_filter_err(flag, tok, None));
            }
            return Ok(Self::Pattern(pat));
        }

        // 2. Leading version operator with wildcard or omitted category
        //    (`>=foo-2.0`, `=foo-2.0*`, `>=*/foo-2.0`, `>=dev-*/foo-2.0`, `=foo-*3*`).
        if let Some((op_str, rest)) = split_leading_ver_op(tok) {
            if let Some((cat_glob, pkg_tail)) = rest.split_once('/') {
                if cat_glob.contains('*')
                    && valid_wildcard_segment(cat_glob, b"+_.-")
                    && let Ok(template) =
                        format!("{op_str}{SYNTHETIC_CAT}/{pkg_tail}").parse::<DepAtom>()
                    && !template.blocker.is_blocker()
                    && template.use_deps.is_empty()
                    && template.op.is_some()
                    && template.version.is_some()
                {
                    return Ok(Self::VersionedCatWildcard {
                        category_glob: cat_glob.to_owned(),
                        template,
                    });
                }
            } else {
                // Omitted category: try strict versioned `DepAtom` (`>=foo-2.0`),
                // then version-substring wildcard (`=foo-*3*`).
                if let Ok(template) = format!("{op_str}{SYNTHETIC_CAT}/{rest}").parse::<DepAtom>()
                    && !template.blocker.is_blocker()
                    && template.use_deps.is_empty()
                    && template.op.is_some()
                    && template.version.is_some()
                {
                    return Ok(Self::VersionedCatWildcard {
                        category_glob: "*".to_owned(),
                        template,
                    });
                }
                if op_str == "="
                    && rest.contains('*')
                    && let Ok(pat) = format!("=*/{rest}").parse::<PackagePattern>()
                {
                    return Ok(Self::Pattern(pat));
                }
            }
            return Err(invalid_filter_err(flag, tok, None));
        }

        // 3. Bare (category-less) package name / wildcard (`rust`, `python:3.12`,
        //    `rust::overlay`, `b*`, `b*:2`), implicitly matching `*/<tok>`.
        let before_colon = tok.split(':').next().unwrap_or(tok);
        if !before_colon.contains('/') {
            if !before_colon.contains('*') {
                // Validate strict PMS package name via `DepAtom` so unprefixed
                // versioned strings like `foo-1.0` or `foo-2` are rejected.
                if let Ok(atom) = format!("{SYNTHETIC_CAT}/{tok}").parse::<DepAtom>()
                    && !atom.blocker.is_blocker()
                    && atom.use_deps.is_empty()
                    && atom.op.is_none()
                    && atom.version.is_none()
                {
                    return Ok(Self::Pattern(PackagePattern::Wildcard {
                        category: "*".to_owned(),
                        package: atom.cpn.package,
                        version_substring: None,
                        slot: atom.slot,
                        repo: atom.repo,
                    }));
                }
            } else if let Ok(pat) = format!("*/{tok}").parse::<PackagePattern>() {
                return Ok(Self::Pattern(pat));
            }
        }

        // Provide a crisp hint when the user forgot a version operator prefix.
        let hint = if format!("={tok}").parse::<DepAtom>().is_ok()
            || (!before_colon.contains('/')
                && format!("={SYNTHETIC_CAT}/{tok}").parse::<DepAtom>().is_ok())
        {
            Some(format!(
                "Versioned atoms require an operator prefix (e.g. '={tok}')"
            ))
        } else {
            None
        };
        Err(invalid_filter_err(flag, tok, hint))
    }

    /// Returns the exact [`Cpn`] if this pattern targets one category/package
    /// (enabling O(1) map lookup).
    pub(crate) fn exact_cpn(&self) -> Option<&Cpn> {
        match self {
            Self::Pattern(pat) => pat.cpn(),
            Self::VersionedCatWildcard { .. } => None,
        }
    }

    /// Returns `true` if a package with `(cpv, slot, repo)` matches this pattern.
    pub(crate) fn matches_pkg(&self, cpv: &Cpv, slot: Option<&Slot>, repo: Option<&str>) -> bool {
        match self {
            Self::Pattern(pat) => pat.matches_pkg(cpv, slot, repo),
            Self::VersionedCatWildcard {
                category_glob,
                template,
            } => {
                if !glob_match(category_glob, &cpv.category) || template.cpn.package != cpv.package
                {
                    return false;
                }
                let ver_ok = match (template.op, &template.version) {
                    (None, None) => true,
                    (Some(VerOp::Lt), Some(v)) => cpv.version < *v,
                    (Some(VerOp::Le), Some(v)) => cpv.version <= *v,
                    (Some(VerOp::Eq), Some(v)) => cpv.version == *v,
                    (Some(VerOp::Ge), Some(v)) => cpv.version >= *v,
                    (Some(VerOp::Gt), Some(v)) => cpv.version > *v,
                    (Some(VerOp::Tilde), Some(v)) => cpv.version.matches_tilde(v),
                    (Some(VerOp::EqGlob), Some(v)) => cpv.version.matches_glob(v),
                    _ => false,
                };
                ver_ok
                    && template.matches_repo(repo)
                    && match (&template.slot, slot) {
                        (None, _) => true,
                        (Some(sd), Some(s)) => sd.matches(s),
                        (Some(_), None) => false,
                    }
            }
        }
    }
}

#[derive(Debug, Clone)]
struct CompiledFilter {
    raw: String,
    pattern: FilterPattern,
}

/// Indexed collection of [`FilterPattern`] entries with O(1) exact-CPN lookup
/// plus linear wildcard fallback.
#[derive(Debug, Default, Clone)]
pub(crate) struct FilterSet {
    entries: Vec<CompiledFilter>,
    by_cpn: HashMap<Cpn, Vec<usize>>,
    wildcards: Vec<usize>,
}

impl FilterSet {
    fn from_raw_list(raws: &[String], flag: &str) -> Result<Self, TargetError> {
        let mut entries = Vec::new();
        for raw in raws {
            for tok in raw.split_ascii_whitespace() {
                let pattern = FilterPattern::parse(tok, flag)?;
                entries.push(CompiledFilter {
                    raw: tok.to_owned(),
                    pattern,
                });
            }
        }
        Ok(Self::from_entries(entries))
    }

    fn from_entries(entries: Vec<CompiledFilter>) -> Self {
        let mut by_cpn: HashMap<Cpn, Vec<usize>> = HashMap::new();
        let mut wildcards = Vec::new();
        for (idx, entry) in entries.iter().enumerate() {
            if let Some(cpn) = entry.pattern.exact_cpn() {
                by_cpn.entry(cpn.clone()).or_default().push(idx);
            } else {
                wildcards.push(idx);
            }
        }
        Self {
            entries,
            by_cpn,
            wildcards,
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the original user-supplied pattern string of the first matching
    /// rule, if any.
    pub(crate) fn matches(
        &self,
        cpv: &Cpv,
        slot: Option<&Slot>,
        repo: Option<&str>,
    ) -> Option<&str> {
        if self.entries.is_empty() {
            return None;
        }
        if let Some(idxs) = self.by_cpn.get(&cpv.cpn()) {
            for &idx in idxs {
                let entry = &self.entries[idx];
                if entry.pattern.matches_pkg(cpv, slot, repo) {
                    return Some(entry.raw.as_str());
                }
            }
        }
        for &idx in &self.wildcards {
            let entry = &self.entries[idx];
            if entry.pattern.matches_pkg(cpv, slot, repo) {
                return Some(entry.raw.as_str());
            }
        }
        None
    }
}

/// Per-repository `repos.conf` `usepkg-exclude` / `usepkg-include` filter pair (P-07).
#[derive(Debug, Default, Clone)]
struct RepoBinpkgFilters {
    usepkg_exclude: FilterSet,
    usepkg_include: FilterSet,
}

/// Per-binrepo `binrepos.conf` `getbinpkg-exclude` / `getbinpkg-include`
/// filter pair merged with CLI `--getbinpkg-*` overrides (`PAR-2`,
/// matching Portage `portage/dbapi/bintree.py:1398-1433`).
#[derive(Debug, Default, Clone)]
struct BinrepoFilters {
    getbinpkg_exclude: FilterSet,
    getbinpkg_include: FilterSet,
}

/// Compiled Portage 3.0.83 exclude/include filters for one [`ResolveRequest`].
#[derive(Debug, Default, Clone)]
pub(crate) struct ResolveFilters {
    exclude: FilterSet,
    usepkg_exclude: FilterSet,
    usepkg_include: FilterSet,
    getbinpkg_exclude: FilterSet,
    getbinpkg_include: FilterSet,
    usepkg_exclude_live: bool,
    repo_binpkg: HashMap<String, RepoBinpkgFilters>,
    binrepo_filters: HashMap<String, BinrepoFilters>,
}

impl ResolveFilters {
    /// Parses and validates all exclude/include filter lists on `request`,
    /// cancelling exact-identical overlaps between `--usepkg-exclude` /
    /// `--usepkg-include` and `--getbinpkg-exclude` / `--getbinpkg-include`
    /// with Portage-compatible warnings (`_emerge/actions.py:3119-3212`).
    pub(crate) fn from_request(
        request: &ResolveRequest,
    ) -> Result<(Self, Vec<String>), TargetError> {
        let exclude = FilterSet::from_raw_list(&request.exclude, "--exclude")?;
        let usepkg_exclude = FilterSet::from_raw_list(&request.usepkg_exclude, "--usepkg-exclude")?;
        let usepkg_include = FilterSet::from_raw_list(&request.usepkg_include, "--usepkg-include")?;
        let getbinpkg_exclude =
            FilterSet::from_raw_list(&request.getbinpkg_exclude, "--getbinpkg-exclude")?;
        let getbinpkg_include =
            FilterSet::from_raw_list(&request.getbinpkg_include, "--getbinpkg-include")?;

        let mut warnings = Vec::new();
        let (usepkg_exclude, usepkg_include) = cancel_exact_overlaps(
            usepkg_exclude,
            usepkg_include,
            "--usepkg-exclude",
            "--usepkg-include",
            &mut warnings,
        );
        let (getbinpkg_exclude, getbinpkg_include) = cancel_exact_overlaps(
            getbinpkg_exclude,
            getbinpkg_include,
            "--getbinpkg-exclude",
            "--getbinpkg-include",
            &mut warnings,
        );

        // Portage 3.0.83 `_emerge/main.py:1156-1159` & `depgraph.py:7850`:
        // `--usepkg-exclude-live` defaults to disabled (`false`) unless explicitly enabled.
        let usepkg_exclude_live = request.usepkg_exclude_live.unwrap_or(false);

        Ok((
            Self {
                exclude,
                usepkg_exclude,
                usepkg_include,
                getbinpkg_exclude,
                getbinpkg_include,
                usepkg_exclude_live,
                repo_binpkg: HashMap::new(),
                binrepo_filters: HashMap::new(),
            },
            warnings,
        ))
    }

    /// Attaches per-repository `repos.conf` `usepkg-exclude` / `usepkg-include`
    /// rules (P-07) and per-binrepo `binrepos.conf` `getbinpkg-exclude` /
    /// `getbinpkg-include` rules merged with CLI `--getbinpkg-*` overrides
    /// (`PAR-2`, `portage/dbapi/bintree.py:1398-1433`).
    pub(crate) fn with_repo_config(
        mut self,
        config: &PortageConfig,
        warnings: &mut Vec<String>,
    ) -> Self {
        for repo in &config.repos {
            if repo.usepkg_exclude.is_empty() && repo.usepkg_include.is_empty() {
                continue;
            }
            let excl_flag = format!("repos.conf [{}] usepkg-exclude", repo.name);
            let incl_flag = format!("repos.conf [{}] usepkg-include", repo.name);
            let excl = parse_repo_filter_set(&repo.usepkg_exclude, &excl_flag, warnings);
            let incl = parse_repo_filter_set(&repo.usepkg_include, &incl_flag, warnings);
            let (usepkg_exclude, usepkg_include) =
                cancel_exact_overlaps(excl, incl, &excl_flag, &incl_flag, warnings);
            if usepkg_exclude.is_empty() && usepkg_include.is_empty() {
                continue;
            }
            let entry = RepoBinpkgFilters {
                usepkg_exclude,
                usepkg_include,
            };
            for alias in &repo.aliases {
                self.repo_binpkg.insert(alias.clone(), entry.clone());
            }
            self.repo_binpkg.insert(repo.name.clone(), entry);
        }

        let cli_excl_pats: HashSet<FilterPattern> = self
            .getbinpkg_exclude
            .entries
            .iter()
            .map(|e| e.pattern.clone())
            .collect();
        let cli_incl_pats: HashSet<FilterPattern> = self
            .getbinpkg_include
            .entries
            .iter()
            .map(|e| e.pattern.clone())
            .collect();
        for binrepo in &config.binrepos {
            if binrepo.getbinpkg_exclude.is_empty() && binrepo.getbinpkg_include.is_empty() {
                continue;
            }
            let excl_flag = format!("binrepos.conf [{}] getbinpkg-exclude", binrepo.name);
            let incl_flag = format!("binrepos.conf [{}] getbinpkg-include", binrepo.name);
            let excl = parse_repo_filter_set(&binrepo.getbinpkg_exclude, &excl_flag, warnings);
            let incl = parse_repo_filter_set(&binrepo.getbinpkg_include, &incl_flag, warnings);
            let (repo_excl, repo_incl) =
                cancel_exact_overlaps(excl, incl, &excl_flag, &incl_flag, warnings);

            // Portage `bintree.py:1405-1433`: merge binrepo + CLI lists, then
            // `--getbinpkg-include` overrides binrepo `getbinpkg-exclude` and
            // `--getbinpkg-exclude` overrides binrepo `getbinpkg-include`.
            let mut merged_excl: Vec<CompiledFilter> = repo_excl
                .entries
                .into_iter()
                .filter(|e| !cli_incl_pats.contains(&e.pattern))
                .collect();
            merged_excl.extend(self.getbinpkg_exclude.entries.iter().cloned());

            let mut merged_incl: Vec<CompiledFilter> = repo_incl
                .entries
                .into_iter()
                .filter(|e| !cli_excl_pats.contains(&e.pattern))
                .collect();
            merged_incl.extend(self.getbinpkg_include.entries.iter().cloned());

            self.binrepo_filters.insert(
                binrepo.name.clone(),
                BinrepoFilters {
                    getbinpkg_exclude: FilterSet::from_entries(merged_excl),
                    getbinpkg_include: FilterSet::from_entries(merged_incl),
                },
            );
        }
        self
    }

    /// Returns the matching `--exclude` pattern if `(cpv, slot, repo)` is excluded.
    pub(crate) fn match_exclude(
        &self,
        cpv: &Cpv,
        slot: Option<&Slot>,
        repo: Option<&str>,
    ) -> Option<&str> {
        self.exclude.matches(cpv, slot, repo)
    }

    /// Evaluates CLI filter exclusions for a repository source ebuild.
    pub(crate) fn check_repo_exclusion(
        &self,
        cpv: &Cpv,
        slot: &Slot,
        repo: &str,
    ) -> Option<ExclusionTag> {
        self.exclude
            .matches(cpv, Some(slot), Some(repo))
            .map(|pattern| ExclusionTag::CliExclude {
                pattern: pattern.to_owned(),
            })
    }

    /// Evaluates CLI filter exclusions for a binary package (local or remote),
    /// matching Portage 3.0.83 precedence:
    /// 1. `--exclude` (blocks all merges)
    /// 2. `--getbinpkg-exclude` / `--getbinpkg-include` (remote binpkgs only)
    /// 3. `--usepkg-exclude` / `--usepkg-include` (all binpkgs: `in_exclude || !in_include`)
    /// 4. `--usepkg-exclude-live` (binpkgs with `PROPERTIES=live`)
    pub(crate) fn check_binpkg_exclusion(
        &self,
        cpv: &Cpv,
        slot: &Slot,
        repo: Option<&str>,
        binhost: Option<&str>,
        is_remote: bool,
        is_live: bool,
    ) -> Option<ExclusionTag> {
        if let Some(pattern) = self.exclude.matches(cpv, Some(slot), repo) {
            return Some(ExclusionTag::CliExclude {
                pattern: pattern.to_owned(),
            });
        }
        if is_remote {
            let (g_excl, g_incl) = binhost
                .and_then(|bh| self.binrepo_filters.get(bh))
                .map_or((&self.getbinpkg_exclude, &self.getbinpkg_include), |bf| {
                    (&bf.getbinpkg_exclude, &bf.getbinpkg_include)
                });
            if let Some(pat) = g_excl.matches(cpv, Some(slot), repo) {
                let source = if binhost.is_some_and(|bh| self.binrepo_filters.contains_key(bh))
                    && self
                        .getbinpkg_exclude
                        .matches(cpv, Some(slot), repo)
                        .is_none()
                {
                    format!(
                        "binrepos.conf [{}] getbinpkg-exclude",
                        binhost.unwrap_or("")
                    )
                } else {
                    "--getbinpkg-exclude".to_owned()
                };
                return Some(ExclusionTag::BinpkgExcluded {
                    reason: format!("remote binpkg excluded by {source} '{pat}'"),
                });
            }
            if !g_incl.is_empty() && g_incl.matches(cpv, Some(slot), repo).is_none() {
                let source = if binhost.is_some_and(|bh| self.binrepo_filters.contains_key(bh))
                    && self.getbinpkg_include.is_empty()
                {
                    format!(
                        "binrepos.conf [{}] getbinpkg-include",
                        binhost.unwrap_or("")
                    )
                } else {
                    "--getbinpkg-include".to_owned()
                };
                return Some(ExclusionTag::BinpkgExcluded {
                    reason: format!("remote binpkg not matched by {source}"),
                });
            }
        }
        if let Some(pat) = self.usepkg_exclude.matches(cpv, Some(slot), repo) {
            return Some(ExclusionTag::BinpkgExcluded {
                reason: format!("binpkg excluded by --usepkg-exclude '{pat}'"),
            });
        }
        if !self.usepkg_include.is_empty()
            && self.usepkg_include.matches(cpv, Some(slot), repo).is_none()
        {
            return Some(ExclusionTag::BinpkgExcluded {
                reason: "binpkg not matched by --usepkg-include".to_owned(),
            });
        }
        if let Some(repo_name) = repo.filter(|r| !r.is_empty())
            && let Some(rf) = self.repo_binpkg.get(repo_name)
        {
            if let Some(pat) = rf.usepkg_exclude.matches(cpv, Some(slot), repo) {
                return Some(ExclusionTag::BinpkgExcluded {
                    reason: format!(
                        "binpkg excluded by repos.conf [{repo_name}] usepkg-exclude '{pat}'"
                    ),
                });
            }
            if !rf.usepkg_include.is_empty()
                && rf.usepkg_include.matches(cpv, Some(slot), repo).is_none()
            {
                return Some(ExclusionTag::BinpkgExcluded {
                    reason: format!(
                        "binpkg not matched by repos.conf [{repo_name}] usepkg-include"
                    ),
                });
            }
        }
        if self.usepkg_exclude_live && is_live {
            return Some(ExclusionTag::BinpkgExcluded {
                reason: "live binary package excluded by --usepkg-exclude-live".to_owned(),
            });
        }
        None
    }
}

impl PortageProvider<'_> {
    /// Returns `true` if installed VDB package `vdb_idx` matches `--exclude`
    /// (exempting it from forced rebuilds and upgrade triggers per Portage
    /// `_emerge/depgraph.py:7314-7336, 7919-7930, 8280-8285`).
    pub(crate) fn is_vdb_cli_excluded(&self, vdb_idx: usize) -> bool {
        let vdb = &self.data.vdb.packages[vdb_idx];
        let repo = (!vdb.repo.is_empty()).then_some(vdb.repo.as_str());
        if self
            .filters
            .match_exclude(&vdb.cpv, Some(&vdb.slot), repo)
            .is_some()
        {
            return true;
        }
        let (eff_cpv, eff_slot) = self.updates.effective_vdb_cpv_slot(vdb);
        self.filters
            .match_exclude(&eff_cpv, Some(&eff_slot), repo)
            .is_some()
    }
}

fn parse_repo_filter_set(raws: &[String], flag: &str, warnings: &mut Vec<String>) -> FilterSet {
    let mut entries = Vec::new();
    for raw in raws {
        for tok in raw.split_ascii_whitespace() {
            let norm = if tok == "*" { "*/*" } else { tok };
            match FilterPattern::parse(norm, flag) {
                Ok(pattern) => entries.push(CompiledFilter {
                    raw: tok.to_owned(),
                    pattern,
                }),
                Err(err) => {
                    warnings.push(format!("ignoring {flag} entry '{tok}': {}", err.summary))
                }
            }
        }
    }
    FilterSet::from_entries(entries)
}

/// Extracts accepted `CHOST` regex patterns from `ACCEPT_CHOSTS`, falling back
/// to `[CHOST]` when `ACCEPT_CHOSTS` is unset/empty (Portage `config.py:_accept_chost`).
pub(crate) fn accept_chosts_from_config(config: &PortageConfig) -> Vec<String> {
    if let Some(raw) = config.var("ACCEPT_CHOSTS") {
        let toks: Vec<String> = raw.split_whitespace().map(str::to_owned).collect();
        if !toks.is_empty() {
            return toks;
        }
    }
    if let Some(chost) = config.var("CHOST").map(str::trim).filter(|s| !s.is_empty()) {
        return vec![chost.to_owned()];
    }
    Vec::new()
}

/// Anchored regex matcher for Portage `ACCEPT_CHOSTS` patterns (supporting
/// literals, `.`, `*`, `+`, `?`, `[...]` classes/ranges/negation, `(a|b)`
/// alternations, `\x` escapes, and optional leading `^` / trailing `$`).
pub(crate) fn chost_matches_pattern(chost: &str, pattern: &str) -> bool {
    let trimmed = pattern
        .strip_prefix('^')
        .unwrap_or(pattern)
        .strip_suffix('$')
        .unwrap_or_else(|| pattern.strip_prefix('^').unwrap_or(pattern));
    if trimmed == chost {
        return true;
    }
    let Some(alts) = parse_chost_alts(trimmed.as_bytes()) else {
        return false;
    };
    let mut budget = 4096usize;
    let bytes = chost.as_bytes();
    alts.iter().any(|seq| {
        let refs: Vec<&ChostNode> = seq.iter().collect();
        match_chost_refs(&refs, bytes, &mut budget)
    })
}

#[derive(Debug)]
enum ChostNode {
    Lit(u8),
    Any,
    Class {
        neg: bool,
        ranges: Vec<(u8, u8)>,
    },
    Group(Vec<Vec<ChostNode>>),
    Rep {
        inner: Box<ChostNode>,
        min: usize,
        max: Option<usize>,
    },
}

fn parse_chost_alts(src: &[u8]) -> Option<Vec<Vec<ChostNode>>> {
    let mut pos = 0;
    let alts = parse_chost_alts_at(src, &mut pos, false)?;
    (pos == src.len()).then_some(alts)
}

fn parse_chost_alts_at(src: &[u8], pos: &mut usize, in_group: bool) -> Option<Vec<Vec<ChostNode>>> {
    let mut alts = Vec::new();
    loop {
        let mut seq = Vec::new();
        while *pos < src.len() {
            match src[*pos] {
                b'|' => break,
                b')' if in_group => break,
                b')' => return None,
                b'(' => {
                    *pos += 1;
                    let inner = parse_chost_alts_at(src, pos, true)?;
                    if src.get(*pos) != Some(&b')') {
                        return None;
                    }
                    *pos += 1;
                    seq.push(apply_quantifier(src, pos, ChostNode::Group(inner)));
                }
                b'[' => {
                    *pos += 1;
                    let cls = parse_chost_class(src, pos)?;
                    seq.push(apply_quantifier(src, pos, cls));
                }
                b'.' => {
                    *pos += 1;
                    seq.push(apply_quantifier(src, pos, ChostNode::Any));
                }
                b'\\' => {
                    *pos += 1;
                    let ch = *src.get(*pos)?;
                    *pos += 1;
                    seq.push(apply_quantifier(src, pos, ChostNode::Lit(ch)));
                }
                ch => {
                    *pos += 1;
                    seq.push(apply_quantifier(src, pos, ChostNode::Lit(ch)));
                }
            }
        }
        alts.push(seq);
        if src.get(*pos) == Some(&b'|') {
            *pos += 1;
            continue;
        }
        break;
    }
    Some(alts)
}

fn parse_chost_class(src: &[u8], pos: &mut usize) -> Option<ChostNode> {
    let neg = src.get(*pos) == Some(&b'^');
    if neg {
        *pos += 1;
    }
    let mut ranges = Vec::new();
    let mut first = true;
    while *pos < src.len() {
        let b = src[*pos];
        if b == b']' && !first {
            *pos += 1;
            return Some(ChostNode::Class { neg, ranges });
        }
        first = false;
        let start = if b == b'\\' {
            *pos += 1;
            let esc = *src.get(*pos)?;
            *pos += 1;
            esc
        } else {
            *pos += 1;
            b
        };
        if src.get(*pos) == Some(&b'-') && src.get(*pos + 1).is_some_and(|&n| n != b']') {
            *pos += 1;
            let end = if src[*pos] == b'\\' {
                *pos += 1;
                let esc = *src.get(*pos)?;
                *pos += 1;
                esc
            } else {
                let c = src[*pos];
                *pos += 1;
                c
            };
            ranges.push((start.min(end), start.max(end)));
        } else {
            ranges.push((start, start));
        }
    }
    None
}

fn apply_quantifier(src: &[u8], pos: &mut usize, node: ChostNode) -> ChostNode {
    match src.get(*pos) {
        Some(&b'*') => {
            *pos += 1;
            ChostNode::Rep {
                inner: Box::new(node),
                min: 0,
                max: None,
            }
        }
        Some(&b'+') => {
            *pos += 1;
            ChostNode::Rep {
                inner: Box::new(node),
                min: 1,
                max: None,
            }
        }
        Some(&b'?') => {
            *pos += 1;
            ChostNode::Rep {
                inner: Box::new(node),
                min: 0,
                max: Some(1),
            }
        }
        _ => node,
    }
}

fn match_chost_refs(nodes: &[&ChostNode], s: &[u8], budget: &mut usize) -> bool {
    if *budget == 0 {
        return false;
    }
    *budget -= 1;
    let Some((first, rest)) = nodes.split_first() else {
        return s.is_empty();
    };
    match first {
        ChostNode::Lit(ch) => s.first() == Some(ch) && match_chost_refs(rest, &s[1..], budget),
        ChostNode::Any => !s.is_empty() && match_chost_refs(rest, &s[1..], budget),
        ChostNode::Class { neg, ranges } => {
            let Some(&b) = s.first() else {
                return false;
            };
            let hit = ranges.iter().any(|&(lo, hi)| b >= lo && b <= hi);
            (hit != *neg) && match_chost_refs(rest, &s[1..], budget)
        }
        ChostNode::Group(alts) => alts.iter().any(|alt| {
            let mut combined: Vec<&ChostNode> = Vec::with_capacity(alt.len() + rest.len());
            combined.extend(alt.iter());
            combined.extend(rest.iter());
            match_chost_refs(&combined, s, budget)
        }),
        ChostNode::Rep { inner, min, max } => {
            match_chost_rep_refs(inner, *min, *max, rest, s, 0, budget)
        }
    }
}

fn match_chost_single(node: &ChostNode, s: &[u8], budget: &mut usize) -> Vec<usize> {
    match node {
        ChostNode::Lit(ch) => {
            if s.first() == Some(ch) {
                vec![1]
            } else {
                Vec::new()
            }
        }
        ChostNode::Any => {
            if !s.is_empty() {
                vec![1]
            } else {
                Vec::new()
            }
        }
        ChostNode::Class { neg, ranges } => {
            if let Some(&b) = s.first()
                && (ranges.iter().any(|&(lo, hi)| b >= lo && b <= hi) != *neg)
            {
                vec![1]
            } else {
                Vec::new()
            }
        }
        ChostNode::Group(alts) => {
            let mut consumed = Vec::new();
            for end in 0..=s.len() {
                if alts.iter().any(|alt| {
                    let refs: Vec<&ChostNode> = alt.iter().collect();
                    match_chost_refs(&refs, &s[..end], budget)
                }) {
                    consumed.push(end);
                }
            }
            consumed
        }
        ChostNode::Rep { .. } => Vec::new(),
    }
}

fn match_chost_rep_refs(
    inner: &ChostNode,
    min: usize,
    max: Option<usize>,
    rest: &[&ChostNode],
    s: &[u8],
    count: usize,
    budget: &mut usize,
) -> bool {
    if *budget == 0 {
        return false;
    }
    if count >= min && match_chost_refs(rest, s, budget) {
        return true;
    }
    if max.is_some_and(|m| count >= m) {
        return false;
    }
    for step in match_chost_single(inner, s, budget) {
        if step == 0 {
            continue;
        }
        if match_chost_rep_refs(inner, min, max, rest, &s[step..], count + 1, budget) {
            return true;
        }
    }
    false
}

fn cancel_exact_overlaps(
    excl: FilterSet,
    incl: FilterSet,
    excl_flag: &str,
    incl_flag: &str,
    warnings: &mut Vec<String>,
) -> (FilterSet, FilterSet) {
    if excl.is_empty() || incl.is_empty() {
        return (excl, incl);
    }
    let incl_pats: HashSet<&FilterPattern> = incl.entries.iter().map(|e| &e.pattern).collect();
    let overlapped: HashSet<FilterPattern> = excl
        .entries
        .iter()
        .filter(|e| incl_pats.contains(&e.pattern))
        .map(|e| e.pattern.clone())
        .collect();
    if overlapped.is_empty() {
        return (excl, incl);
    }

    let mut warned = HashSet::new();
    for e in &excl.entries {
        if overlapped.contains(&e.pattern) && warned.insert(e.pattern.clone()) {
            warnings.push(format!(
                "atom '{}' appears in both {excl_flag} and {incl_flag}; ignoring from both",
                e.raw
            ));
        }
    }
    let new_excl: Vec<CompiledFilter> = excl
        .entries
        .into_iter()
        .filter(|e| !overlapped.contains(&e.pattern))
        .collect();
    let new_incl: Vec<CompiledFilter> = incl
        .entries
        .into_iter()
        .filter(|e| !overlapped.contains(&e.pattern))
        .collect();
    (
        FilterSet::from_entries(new_excl),
        FilterSet::from_entries(new_incl),
    )
}

fn split_leading_ver_op(s: &str) -> Option<(&str, &str)> {
    for op in ["<=", ">=", "<", ">", "=", "~"] {
        if let Some(rest) = s.strip_prefix(op) {
            return Some((op, rest));
        }
    }
    None
}

fn valid_wildcard_segment(s: &str, extra: &[u8]) -> bool {
    if s.is_empty() || s.contains("**") {
        return false;
    }
    let mut bytes = s.bytes();
    let first_ok = bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'*'));
    first_ok && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'*' || extra.contains(&b))
}

fn invalid_filter_err(flag: &str, raw: &str, hint: Option<String>) -> TargetError {
    TargetError {
        summary: format!("invalid {flag} atom '{raw}'"),
        explanation: String::new(),
        hints: hint.into_iter().collect(),
    }
}
