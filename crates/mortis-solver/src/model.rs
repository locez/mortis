//! Core grounded dependency model, exclusion reasons, and Portage USE/flag
//! comparison helpers shared by Stage A (SAT) and Stage B (DAG).

use std::collections::{BTreeSet, HashSet};
use std::fmt;

use mortis_pms::{
    Blocker, Cpn, Cpv, DepAtom, DepExpr, Slot, SlotDep, UseDep, UseDepKind, VerOp, Version,
    parse_dep_expr,
};

use crate::updates::{IndexedUpdates, rewrite_dep_expr};

/// Dependency class from PMS/Portage metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum DepClass {
    /// `BDEPEND`: build-host build-time dependency.
    Bdepend,
    /// `DEPEND`: target-root build-time dependency.
    Depend,
    /// `IDEPEND`: install-time dependency (required for BOTH source and binpkg!).
    Idepend,
    /// `RDEPEND`: runtime dependency.
    Rdepend,
    /// `PDEPEND`: post-merge dependency (cycle-breaking hint).
    Pdepend,
}

impl DepClass {
    /// Canonical uppercase PMS variable name (`"RDEPEND"`, `"DEPEND"`, etc.).
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Bdepend => "BDEPEND",
            Self::Depend => "DEPEND",
            Self::Idepend => "IDEPEND",
            Self::Rdepend => "RDEPEND",
            Self::Pdepend => "PDEPEND",
        }
    }
}

/// One USE dependency grounded against the parent's fixed effective USE state.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct GroundedUseDep {
    /// Flag name on the target package.
    pub(crate) flag: String,
    /// Required state on the target (`None` when a conditional imposes no state
    /// constraint, though presence in target `IUSE_EFFECTIVE` is still checked
    /// unless `default` is `Some`).
    pub(crate) required: Option<bool>,
    /// Missing-flag default (`(+)` = `Some(true)`, `(-)` = `Some(false)`).
    pub(crate) default: Option<bool>,
    /// Preserves `!flag?` polarity when `required` is `None` so re-formatting
    /// (e.g. during `--dynamic-deps`) never flips `[!flag?]` into `[flag?]`.
    pub(crate) cond_negated: bool,
}

impl GroundedUseDep {
    /// Grounds a PMS [`UseDep`] against the parent's fixed enabled USE set.
    pub(crate) fn ground(dep: &UseDep, parent_enabled: &BTreeSet<String>) -> Self {
        let parent_on = parent_enabled.contains(&dep.flag);
        let required = dep.required_state(parent_on);
        Self {
            flag: dep.flag.clone(),
            required,
            default: dep.default,
            cond_negated: required.is_none() && dep.kind == UseDepKind::CondDisabled,
        }
    }

    /// Evaluates whether a target candidate with `(iuse_effective, enabled)`
    /// satisfies this grounded USE constraint (PMS §8.2.6.4).
    pub(crate) fn matches(
        &self,
        target_iuse_effective: &BTreeSet<String>,
        target_enabled: &BTreeSet<String>,
    ) -> bool {
        let effective = if target_iuse_effective.contains(&self.flag) {
            target_enabled.contains(&self.flag)
        } else {
            let Some(def) = self.default else {
                return false;
            };
            def
        };
        self.required.is_none_or(|req| effective == req)
    }
}

impl fmt::Display for GroundedUseDep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.required {
            Some(true) => {}
            Some(false) => f.write_str("-")?,
            None => {
                if self.cond_negated {
                    f.write_str("!")?;
                }
            }
        }
        f.write_str(&self.flag)?;
        match self.default {
            Some(true) => f.write_str("(+)")?,
            Some(false) => f.write_str("(-)")?,
            None => {}
        }
        if self.required.is_none() {
            f.write_str("?")?;
        }
        Ok(())
    }
}

/// A [`DepAtom`] with all conditional USE dependencies resolved against its
/// parent's fixed effective USE state.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct GroundedAtom {
    /// Blocker strength (`None`, `Soft`, `Hard`).
    pub(crate) blocker: Blocker,
    /// Version comparison operator.
    pub(crate) op: Option<VerOp>,
    /// Target `category/package`.
    pub(crate) cpn: Cpn,
    /// Target version.
    pub(crate) version: Option<Version>,
    /// Optional slot/subslot constraint.
    pub(crate) slot: Option<SlotDep>,
    /// Optional repository constraint (`::repo`).
    pub(crate) repo: Option<String>,
    /// Grounded USE dependencies.
    pub(crate) use_deps: Vec<GroundedUseDep>,
}

impl GroundedAtom {
    /// Grounds a [`DepAtom`] against the parent's fixed enabled USE set.
    pub(crate) fn from_dep_atom(atom: &DepAtom, parent_enabled: &BTreeSet<String>) -> Self {
        Self {
            blocker: atom.blocker,
            op: atom.op,
            cpn: atom.cpn.clone(),
            version: atom.version.clone(),
            slot: atom.slot.clone(),
            repo: atom.repo.clone(),
            use_deps: atom
                .use_deps
                .iter()
                .map(|u| GroundedUseDep::ground(u, parent_enabled))
                .collect(),
        }
    }

    /// Returns `true` if `cpv` satisfies this atom's category/package/version.
    pub(crate) fn matches_cpv(&self, cpv: &Cpv) -> bool {
        if self.cpn.category != cpv.category || self.cpn.package != cpv.package {
            return false;
        }
        match (self.op, &self.version) {
            (None, None) => true,
            (Some(VerOp::Lt), Some(v)) => cpv.version < *v,
            (Some(VerOp::Le), Some(v)) => cpv.version <= *v,
            (Some(VerOp::Eq), Some(v)) => cpv.version == *v,
            (Some(VerOp::Ge), Some(v)) => cpv.version >= *v,
            (Some(VerOp::Gt), Some(v)) => cpv.version > *v,
            (Some(VerOp::Tilde), Some(v)) => cpv.version.matches_tilde(v),
            (Some(VerOp::EqGlob), Some(v)) => cpv.version.matches_glob(v),
            _ => false,
        }
    }

    /// Returns `true` if `slot` satisfies this atom's slot constraint.
    pub(crate) fn matches_slot(&self, slot: &Slot) -> bool {
        self.slot.as_ref().is_none_or(|sd| sd.matches(slot))
    }

    /// Returns `true` if `repo` satisfies this atom's `::repo` constraint.
    pub(crate) fn matches_repo(&self, repo: Option<&str>) -> bool {
        match (&self.repo, repo) {
            (Some(want), Some(have)) => want == have,
            (Some(_), None) => false,
            (None, _) => true,
        }
    }

    /// Returns `true` if `(iuse_effective, enabled)` satisfies all USE deps.
    pub(crate) fn matches_use(
        &self,
        target_iuse_effective: &BTreeSet<String>,
        target_enabled: &BTreeSet<String>,
    ) -> bool {
        self.use_deps
            .iter()
            .all(|u| u.matches(target_iuse_effective, target_enabled))
    }

    /// Full candidate match (CPV, slot, repo, and USE dependencies).
    pub(crate) fn matches_full(
        &self,
        cpv: &Cpv,
        slot: &Slot,
        repo: Option<&str>,
        target_iuse_effective: &BTreeSet<String>,
        target_enabled: &BTreeSet<String>,
    ) -> bool {
        self.matches_cpv(cpv)
            && self.matches_slot(slot)
            && self.matches_repo(repo)
            && self.matches_use(target_iuse_effective, target_enabled)
    }

    /// Formats constraint details without repeating the `cat/pkg` name (for
    /// `resolvo::Interner::display_version_set`).
    pub(crate) fn display_constraint(&self) -> String {
        let mut out = String::new();
        match self.blocker {
            Blocker::None => {}
            Blocker::Soft => out.push('!'),
            Blocker::Hard => out.push_str("!!"),
        }
        if let (Some(op), Some(ver)) = (self.op, &self.version) {
            match op {
                VerOp::Lt => out.push('<'),
                VerOp::Le => out.push_str("<="),
                VerOp::Eq | VerOp::EqGlob => out.push('='),
                VerOp::Tilde => out.push('~'),
                VerOp::Ge => out.push_str(">="),
                VerOp::Gt => out.push('>'),
            }
            out.push_str(&ver.to_string());
            if op == VerOp::EqGlob {
                out.push('*');
            }
        }
        if let Some(slot) = &self.slot {
            out.push(':');
            out.push_str(&slot.to_string());
        }
        if let Some(repo) = &self.repo {
            out.push_str("::");
            out.push_str(repo);
        }
        if !self.use_deps.is_empty() {
            out.push('[');
            for (i, u) in self.use_deps.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&u.to_string());
            }
            out.push(']');
        }
        if out.is_empty() { "*".to_owned() } else { out }
    }
}

impl fmt::Display for GroundedAtom {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.blocker {
            Blocker::None => {}
            Blocker::Soft => f.write_str("!")?,
            Blocker::Hard => f.write_str("!!")?,
        }
        match self.op {
            None => {}
            Some(VerOp::Lt) => f.write_str("<")?,
            Some(VerOp::Le) => f.write_str("<=")?,
            Some(VerOp::Eq | VerOp::EqGlob) => f.write_str("=")?,
            Some(VerOp::Tilde) => f.write_str("~")?,
            Some(VerOp::Ge) => f.write_str(">=")?,
            Some(VerOp::Gt) => f.write_str(">")?,
        }
        write!(f, "{}", self.cpn)?;
        if let Some(ver) = &self.version {
            write!(f, "-{ver}")?;
            if self.op == Some(VerOp::EqGlob) {
                f.write_str("*")?;
            }
        }
        if let Some(slot) = &self.slot {
            write!(f, ":{slot}")?;
        }
        if let Some(repo) = &self.repo {
            write!(f, "::{repo}")?;
        }
        if !self.use_deps.is_empty() {
            f.write_str("[")?;
            for (i, u) in self.use_deps.iter().enumerate() {
                if i > 0 {
                    f.write_str(",")?;
                }
                write!(f, "{u}")?;
            }
            f.write_str("]")?;
        }
        Ok(())
    }
}

/// Reduced dependency AST with all `UseCond` nodes already evaluated against
/// the parent's fixed effective USE set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum GroundedExpr {
    /// A single grounded atom.
    Atom(Box<GroundedAtom>),
    /// Conjunction of grounded expressions.
    AllOf(Vec<Self>),
    /// Disjunction (`|| ( ... )`) of grounded expressions (len >= 2).
    AnyOf(Vec<Self>),
}

/// Formats a grounded dependency expression back into canonical PMS syntax.
pub(crate) fn format_grounded_expr(expr: &GroundedExpr) -> String {
    match expr {
        GroundedExpr::Atom(atom) => atom.to_string(),
        GroundedExpr::AllOf(items) => {
            let parts: Vec<String> = items.iter().map(format_grounded_expr).collect();
            format!("( {} )", parts.join(" "))
        }
        GroundedExpr::AnyOf(branches) => {
            let parts: Vec<String> = branches.iter().map(format_grounded_expr).collect();
            format!("|| ( {} )", parts.join(" "))
        }
    }
}

/// Evaluates `UseCond` nodes in `expr` against `parent_enabled` and flattens
/// trivial wrappers into a canonical conjunction list (empty `|| ( )` ignored).
pub(crate) fn ground_dep_expr(
    expr: &DepExpr<DepAtom>,
    parent_enabled: &BTreeSet<String>,
) -> Vec<GroundedExpr> {
    let mut out = Vec::new();
    ground_into(expr, parent_enabled, true, &mut out);
    out
}

/// Like [`ground_dep_expr`], enforcing EAPI 7+ `empty_groups_always_true = false`
/// (`portage/dep/__init__.py:804-809`: an `|| ( )` that reduces to 0 active
/// branches emits Portage's `__const__/empty-any-of` unsatisfiable atom).
pub(crate) fn ground_dep_expr_for_eapi(
    expr: &DepExpr<DepAtom>,
    parent_enabled: &BTreeSet<String>,
    eapi: &str,
) -> Vec<GroundedExpr> {
    let empty_groups_always_true = eapi.parse::<u32>().unwrap_or(0) < 7;
    let mut out = Vec::new();
    ground_into(expr, parent_enabled, empty_groups_always_true, &mut out);
    out
}

fn empty_any_of_atom() -> GroundedAtom {
    GroundedAtom {
        blocker: Blocker::None,
        op: None,
        cpn: Cpn {
            category: "__const__".to_owned(),
            package: "empty-any-of".to_owned(),
        },
        version: None,
        slot: None,
        repo: None,
        use_deps: Vec::new(),
    }
}

fn ground_into(
    expr: &DepExpr<DepAtom>,
    parent_enabled: &BTreeSet<String>,
    empty_groups_always_true: bool,
    out: &mut Vec<GroundedExpr>,
) {
    match expr {
        DepExpr::Item(atom) => out.push(GroundedExpr::Atom(Box::new(GroundedAtom::from_dep_atom(
            atom,
            parent_enabled,
        )))),
        DepExpr::AllOf(items) => {
            for item in items {
                ground_into(item, parent_enabled, empty_groups_always_true, out);
            }
        }
        DepExpr::UseCond {
            flag,
            negated,
            body,
        } => {
            if parent_enabled.contains(flag) != *negated {
                for item in body {
                    ground_into(item, parent_enabled, empty_groups_always_true, out);
                }
            }
        }
        DepExpr::AnyOf(branches) => {
            let mut reduced = Vec::new();
            for b in branches {
                let mut flat = Vec::new();
                ground_into(b, parent_enabled, empty_groups_always_true, &mut flat);
                match flat.len() {
                    0 => {}
                    1 => reduced.push(flat.pop().unwrap()),
                    _ => reduced.push(GroundedExpr::AllOf(flat)),
                }
            }
            match reduced.len() {
                0 => {
                    if !empty_groups_always_true {
                        out.push(GroundedExpr::Atom(Box::new(empty_any_of_atom())));
                    }
                }
                1 => match reduced.pop().unwrap() {
                    GroundedExpr::AllOf(v) => out.extend(v),
                    other => out.push(other),
                },
                _ => out.push(GroundedExpr::AnyOf(reduced)),
            }
        }
    }
}

/// Structured reason why a candidate solvable was placed in `Candidates::excluded`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum ExclusionTag {
    /// Masked by `package.mask`.
    Masked {
        /// Matching mask atom text.
        atom: String,
    },
    /// Rejected by `ACCEPT_KEYWORDS` / `package.accept_keywords`.
    Keyword {
        /// Missing/unaccepted keyword tokens.
        missing: Vec<String>,
    },
    /// Rejected by `ACCEPT_LICENSE` / `package.license`.
    License {
        /// Unaccepted license names.
        missing: Vec<String>,
    },
    /// Rejected by `ACCEPT_PROPERTIES` / `package.properties`.
    Properties {
        /// Unaccepted `PROPERTIES` tokens.
        missing: Vec<String>,
    },
    /// Rejected by `ACCEPT_RESTRICT` / `package.accept_restrict`.
    Restrict {
        /// Unaccepted `RESTRICT` tokens.
        missing: Vec<String>,
    },
    /// Cross-root `BDEPEND` or `IDEPEND` is not satisfied in host `BROOT` VDB.
    BrootUnsatisfied {
        /// Dependency class (`"BDEPEND"` or `"IDEPEND"`).
        dep_class: &'static str,
        /// Unsatisfied grounded expression.
        expr: String,
        /// Host `BROOT` path checked.
        broot: String,
    },
    /// Binary package `CHOST` does not match host `ACCEPT_CHOSTS` / `CHOST`.
    ChostMismatch {
        /// Binary package's declared/inherited `CHOST`.
        chost: String,
        /// Host's accepted `CHOST` pattern(s).
        accepted: String,
    },
    /// Binary package USE flags differ from current config under `--binpkg-respect-use`.
    BinpkgUseMismatch {
        /// Flags that differed.
        flags: Vec<String>,
    },
    /// Binary package dependencies differ from the live ebuild under `--binpkg-changed-deps`.
    BinpkgChangedDeps,
    /// Source ebuild excluded under `-G` / `--usepkgonly`.
    UsepkgOnly,
    /// Candidate excluded by CLI `--exclude <ATOM>`.
    CliExclude {
        /// Original `--exclude` pattern text.
        pattern: String,
    },
    /// Binary package excluded by `--usepkg-exclude`, `--usepkg-include`,
    /// `--getbinpkg-exclude`, `--getbinpkg-include`, or `--usepkg-exclude-live`.
    BinpkgExcluded {
        /// Concise reason naming the active binary-package filter option.
        reason: String,
    },
    /// Installed VDB excluded because rebuild was forced (`-e`, explicit target,
    /// `-N`/`-U`, `--changed-slot`, or `@preserved-rebuild`).
    ForceRebuild {
        /// Concise reason.
        why: &'static str,
    },
    /// Unparseable dependency metadata on the candidate.
    InvalidMetadata {
        /// Parse error description.
        detail: String,
    },
}

impl ExclusionTag {
    /// Per Portage `KeywordsManager.getKeywords` (`KeywordsManager.py:128-135`),
    /// incremental keyword stacking removes `-<arch>` tokens before keyword
    /// matching, reducing `KEYWORDS="-amd64"` to `[]` (`missing = ["**"]`,
    /// which autounmask proposes as `**`). Retained for call-site compatibility.
    pub(crate) fn is_explicitly_broken_for_arch(
        _missing: &[String],
        _host_arch: Option<&str>,
    ) -> bool {
        false
    }

    /// Selects the single host-`ARCH`-relevant keyword token to suggest for a
    /// [`ExclusionTag::Keyword`] exclusion (`~<arch>`, `<arch>`, or `**` for
    /// live/unkeyworded or foreign-arch ebuilds).
    pub(crate) fn host_keyword_for(missing: &[String], host_arch: Option<&str>) -> (String, bool) {
        if missing.iter().any(|k| k == "**") {
            return ("**".to_owned(), true);
        }
        if let Some(arch) = host_arch.filter(|a| !a.is_empty()) {
            let tilde = format!("~{arch}");
            if missing.iter().any(|k| k == &tilde) {
                return (tilde, false);
            }
            if missing.iter().any(|k| k == arch) {
                return (arch.to_owned(), false);
            }
            return ("**".to_owned(), true);
        }
        if let [only] = missing {
            return (only.clone(), only == "**");
        }
        ("**".to_owned(), true)
    }

    /// Formats this exclusion tag for human-readable conflict output, filtering
    /// noisy multi-arch keyword lists down to the host `ARCH` when known.
    pub(crate) fn display_for_arch(&self, host_arch: Option<&str>) -> String {
        match self {
            Self::Keyword { missing } => {
                if missing.iter().any(|k| k == "**") {
                    return "missing keyword (**)".to_owned();
                }
                if let Some(arch) = host_arch.filter(|a| !a.is_empty()) {
                    let tilde = format!("~{arch}");
                    if missing.iter().any(|k| k == &tilde) {
                        return format!("missing keyword ({tilde})");
                    }
                    if missing.iter().any(|k| k == arch) {
                        return format!("missing keyword ({arch})");
                    }
                    let neg = format!("-{arch}");
                    if missing.iter().any(|k| k == &neg) {
                        return format!("masked for {arch} ({neg})");
                    }
                    return format!(
                        "missing keyword for {arch} (available: {})",
                        missing.join(", ")
                    );
                }
                format!("missing keyword ({})", missing.join(", "))
            }
            other => other.to_string(),
        }
    }
}

impl fmt::Display for ExclusionTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Masked { atom } => write!(f, "masked by package.mask ({atom})"),
            Self::Keyword { missing } => {
                write!(f, "missing keyword ({})", missing.join(", "))
            }
            Self::License { missing } => {
                write!(f, "unaccepted license ({})", missing.join(", "))
            }
            Self::Properties { missing } => {
                write!(f, "unaccepted PROPERTIES ({})", missing.join(", "))
            }
            Self::Restrict { missing } => {
                write!(f, "unaccepted RESTRICT ({})", missing.join(", "))
            }
            Self::BrootUnsatisfied {
                dep_class,
                expr,
                broot,
            } => {
                write!(
                    f,
                    "missing host BROOT ({broot}) {dep_class} requirement: {expr}"
                )
            }
            Self::ChostMismatch { chost, accepted } => {
                write!(
                    f,
                    "binary package CHOST '{chost}' not accepted (expected: {accepted})"
                )
            }
            Self::BinpkgUseMismatch { flags } => {
                write!(
                    f,
                    "binpkg USE mismatch under --binpkg-respect-use ({})",
                    flags.join(", ")
                )
            }
            Self::BinpkgChangedDeps => f.write_str(
                "binpkg dependencies differ from live ebuild under --binpkg-changed-deps",
            ),
            Self::UsepkgOnly => f.write_str("source ebuild disabled by --usepkgonly"),
            Self::CliExclude { pattern } => write!(f, "excluded by --exclude '{pattern}'"),
            Self::BinpkgExcluded { reason } => f.write_str(reason),
            Self::ForceRebuild { why } => write!(f, "installed package excluded ({why})"),
            Self::InvalidMetadata { detail } => write!(f, "invalid metadata ({detail})"),
        }
    }
}

/// Exact Portage `_reinstall_for_flags` check (`_emerge/depgraph.py:3149-3175`).
///
/// Returns the sorted set of flags triggering a reinstall/mismatch, or empty
/// if flags match.
///
/// - `newuse_mode == true` (`-N` / `--newuse`, or `--binpkg-respect-use` when
///   `--changed-use` is not set): flags added/removed in normalized `IUSE`
///   (excluding `forced_or_masked`) OR enabled-state flips trigger reinstall.
/// - `newuse_mode == false` (`-U` / `--changed-use`): only enabled-state flips
///   on flags present in `IUSE` trigger reinstall.
pub(crate) fn reinstall_for_flags(
    newuse_mode: bool,
    forced_or_masked: &BTreeSet<String>,
    orig_use: &BTreeSet<String>,
    orig_iuse: &BTreeSet<String>,
    cur_use: &BTreeSet<String>,
    cur_iuse: &BTreeSet<String>,
) -> Vec<String> {
    let mut diff = BTreeSet::new();
    let orig_active: BTreeSet<&String> = orig_iuse.intersection(orig_use).collect();
    let cur_active: BTreeSet<&String> = cur_iuse.intersection(cur_use).collect();
    for &f in orig_active.symmetric_difference(&cur_active) {
        diff.insert(f.clone());
    }
    if newuse_mode {
        for f in orig_iuse.symmetric_difference(cur_iuse) {
            if !forced_or_masked.contains(f) {
                diff.insert(f.clone());
            }
        }
    }
    diff.into_iter().collect()
}

/// Evaluates PMS `RESTRICT` or `PROPERTIES` expressions against `enabled`
/// using the authoritative `mortis-store` parser (`eval_token_expr`).
pub(crate) fn eval_token_expr(raw: &str, enabled: &BTreeSet<String>) -> BTreeSet<String> {
    mortis_store::use_eval::eval_token_expr(raw, enabled).unwrap_or_default()
}

/// Exact Portage `_changed_deps` comparison (`_emerge/depgraph.py:3218-3252`),
/// evaluating both built and live ebuild `*DEPEND` strings under the built
/// package's enabled `USE` flags with each side's own `EAPI`
/// (`empty_groups_always_true` for EAPI < 7), stripping bound `:=` slot/subslot
/// info (`strip_slots`) and injected top-level `virtual/libc` providers
/// (`strip_libc_deps`).
pub(crate) fn deps_changed_vs_ebuild(
    dep_pairs: &[(&str, &str)],
    built_eapi: &str,
    ebuild_eapi: &str,
    binpkg_use: &BTreeSet<String>,
    libc_cpns: &HashSet<Cpn>,
    updates: &IndexedUpdates,
) -> bool {
    for &(built_raw, ebuild_raw) in dep_pairs {
        let Ok(mut built_parsed) = parse_dep_expr(built_raw) else {
            return true;
        };
        let Ok(ebuild_parsed) = parse_dep_expr(ebuild_raw) else {
            continue;
        };
        rewrite_dep_expr(updates, &mut built_parsed);
        let built_norm = normalize_changed_deps(&built_parsed, built_eapi, binpkg_use, libc_cpns);
        let ebuild_norm =
            normalize_changed_deps(&ebuild_parsed, ebuild_eapi, binpkg_use, libc_cpns);
        if built_norm != ebuild_norm {
            return true;
        }
    }
    false
}

fn normalize_changed_deps(
    expr: &DepExpr<DepAtom>,
    eapi: &str,
    uselist: &BTreeSet<String>,
    libc_cpns: &HashSet<Cpn>,
) -> Vec<GroundedExpr> {
    let mut reduced = ground_dep_expr_for_eapi(expr, uselist, eapi);
    // Portage `strip_libc_deps`: drop top-level atoms matching installed `virtual/libc` providers.
    if !libc_cpns.is_empty() {
        reduced.retain(|item| !matches!(item, GroundedExpr::Atom(a) if libc_cpns.contains(&a.cpn)));
    }
    normalize_changed_deps_tree(&mut reduced);
    reduced
}

fn normalize_changed_deps_tree(exprs: &mut [GroundedExpr]) {
    for expr in exprs {
        match expr {
            GroundedExpr::Atom(atom) => {
                // Portage `strip_slots`: normalize `:slot=` and `:slot/subslot=` to `:=`.
                if matches!(
                    atom.slot,
                    Some(SlotDep::SlotEqual(_) | SlotDep::SlotSubslotEqual(_, _))
                ) {
                    atom.slot = Some(SlotDep::Equal);
                }
                // Portage `use_reduce`: drop inactive conditional USE deps (`[x?]`, `[!x?]`).
                atom.use_deps.retain(|u| u.required.is_some());
            }
            GroundedExpr::AllOf(inner) | GroundedExpr::AnyOf(inner) => {
                normalize_changed_deps_tree(inner);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deps_changed_vs_ebuild_uses_eapi_aware_empty_any_of_grounding() {
        let use_off = BTreeSet::new();
        let libc = HashSet::new();
        let updates = IndexedUpdates::default();
        let empty_anyof = "|| ( foo? ( dev-libs/a ) )";

        // EAPI 6 treats empty `|| ( )` as true (equivalent to empty deps).
        assert!(!deps_changed_vs_ebuild(
            &[(empty_anyof, "")],
            "6",
            "6",
            &use_off,
            &libc,
            &updates,
        ));
        // EAPI 7+ reduces empty `|| ( )` to `__const__/empty-any-of`, which
        // differs from empty deps (`""`) and from EAPI 6's `[]` reduction.
        assert!(deps_changed_vs_ebuild(
            &[(empty_anyof, "")],
            "7",
            "7",
            &use_off,
            &libc,
            &updates,
        ));
        assert!(deps_changed_vs_ebuild(
            &[(empty_anyof, empty_anyof)],
            "6",
            "7",
            &use_off,
            &libc,
            &updates,
        ));
        // Same empty `|| ( )` in EAPI 7 and EAPI 8 both reduce to
        // `__const__/empty-any-of` and compare equal.
        assert!(!deps_changed_vs_ebuild(
            &[(empty_anyof, empty_anyof)],
            "7",
            "8",
            &use_off,
            &libc,
            &updates,
        ));
    }
}
