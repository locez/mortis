//! Portage configuration, repository, VDB, and `@world` health checks for
//! `mortis doctor`:
//! - Check 1: obsolete / redundant / uninstalled `/etc/portage/package.*` rules
//!   (including `package.license`, `package.env`, and missing `/etc/portage/env/*`)
//! - Check 2: installed orphan VDB packages absent from all configured repos
//! - Check 2B: installed VDB versions removed from repos or currently masked
//! - Check 3: uninstalled `@world` entries

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use mortis_store::cache::{RepoIndex, RepoPkg, UncachedEbuild};
use mortis_store::config::{PortageConfig, parse_logical_lines};
use mortis_store::use_eval::{PkgMeta, UseEvaluator, expand_colon_syntax};
use mortis_store::vdb::{VdbIndex, VdbPkg};

use super::{
    ObsoleteRule, ObsoleteRuleKind, OrphanPackage, StaleInstalledFinding, StaleInstalledReason,
    join_under,
};
use crate::completions::{split_atom_op, split_pf};

const VCS_DIRS: [&str; 8] = [
    "CVS", "RCS", "SCCS", ".svn", ".git", ".hg", "_darcs", ".bzr",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RuleFileKind {
    AcceptKeywords,
    Keywords,
    Use,
    Mask,
    Unmask,
    License,
    Env,
}

impl RuleFileKind {
    const ALL: [Self; 7] = [
        Self::AcceptKeywords,
        Self::Keywords,
        Self::Use,
        Self::Mask,
        Self::Unmask,
        Self::License,
        Self::Env,
    ];

    const fn dir_name(self) -> &'static str {
        match self {
            Self::AcceptKeywords => "package.accept_keywords",
            Self::Keywords => "package.keywords",
            Self::Use => "package.use",
            Self::Mask => "package.mask",
            Self::Unmask => "package.unmask",
            Self::License => "package.license",
            Self::Env => "package.env",
        }
    }
}

/// Pre-built full and baseline [`UseEvaluator`] instances constructed in
/// parallel with repository and VDB loading.
#[derive(Debug)]
pub(super) struct DoctorEvaluators {
    full: UseEvaluator,
    no_user_keywords: UseEvaluator,
    no_user_unmask: UseEvaluator,
    global_accept_keywords: Vec<String>,
    env_accept_keywords: Vec<String>,
    arch: Option<String>,
}

impl DoctorEvaluators {
    pub(super) fn new(config: &PortageConfig) -> Self {
        let full = UseEvaluator::new(config);

        let mut cfg_no_kw = config.clone();
        cfg_no_kw.user_package_keywords.clear();
        let no_user_keywords = UseEvaluator::new(&cfg_no_kw);

        let mut cfg_no_unmask = config.clone();
        cfg_no_unmask.user_package_unmask.clear();
        let no_user_unmask = UseEvaluator::new(&cfg_no_unmask);

        let split_ws = |raw: Option<&str>| -> Vec<String> {
            raw.map(|s| s.split_whitespace().map(str::to_owned).collect())
                .unwrap_or_default()
        };
        let arch = config
            .profiles
            .iter()
            .rev()
            .find_map(|p| p.make_defaults.get("ARCH"))
            .or_else(|| config.vars.get("ARCH"))
            .filter(|s| !s.is_empty())
            .cloned();

        Self {
            full,
            no_user_keywords,
            no_user_unmask,
            global_accept_keywords: split_ws(config.var("ACCEPT_KEYWORDS")),
            env_accept_keywords: split_ws(
                config
                    .env_overrides
                    .get("ACCEPT_KEYWORDS")
                    .map(String::as_str),
            ),
            arch,
        }
    }
}

#[derive(Debug)]
struct ParsedRuleAtom {
    cpn_str: String,
    op: String,
    repo: Option<String>,
    has_slot: bool,
    is_plain_cpn: bool,
}

#[derive(Debug, Default)]
struct AtomMatcherCache {
    by_atom: HashMap<String, UseEvaluator>,
}

impl AtomMatcherCache {
    fn get_or_build(&mut self, atom: &str) -> &UseEvaluator {
        self.by_atom.entry(atom.to_owned()).or_insert_with(|| {
            let mut cfg = PortageConfig::default();
            cfg.user_package_mask.push(atom.to_owned());
            UseEvaluator::new(&cfg)
        })
    }
}

struct RuleLoc<'a> {
    category: &'static str,
    file: &'a str,
    line: usize,
    atom: &'a str,
    zz_mortis: bool,
}

impl RuleLoc<'_> {
    fn to_rule(
        &self,
        kind: ObsoleteRuleKind,
        reason: String,
        stale_flags: Vec<String>,
    ) -> ObsoleteRule {
        ObsoleteRule {
            kind,
            category: self.category,
            file: self.file.to_owned(),
            line: self.line,
            atom: self.atom.to_owned(),
            zz_mortis: self.zz_mortis,
            reason,
            stale_flags,
        }
    }
}

struct RuleCheckCtx<'a> {
    env_dir: &'a Path,
    repos: &'a RepoIndex,
    vdb: &'a VdbIndex,
    evals: &'a DoctorEvaluators,
    matchers: AtomMatcherCache,
}

/// Check 1: scans `<config_root>/etc/portage/package.{accept_keywords,keywords,use,mask,unmask,license,env}`
/// and reports missing packages, dead version pins, redundant keyword/unmask
/// entries, stale `package.use` flags, missing `/etc/portage/env/*` targets,
/// and explicit single-package rules for uninstalled packages.
pub(super) fn check_package_rules(
    config: &PortageConfig,
    repos: &RepoIndex,
    vdb: &VdbIndex,
    evals: &DoctorEvaluators,
) -> (Vec<ObsoleteRule>, Vec<String>) {
    let etc_portage = join_under(&config.config_root, "etc/portage");
    let env_dir = etc_portage.join("env");
    let mut findings = Vec::new();
    let mut warnings = Vec::new();
    let mut ctx = RuleCheckCtx {
        env_dir: &env_dir,
        repos,
        vdb,
        evals,
        matchers: AtomMatcherCache::default(),
    };

    for kind in RuleFileKind::ALL {
        let files = match walk_config_files(&etc_portage.join(kind.dir_name())) {
            Ok(f) => f,
            Err(err) => {
                warnings.push(err);
                continue;
            }
        };
        for file in files {
            let bytes = match fs::read(&file) {
                Ok(b) => b,
                Err(err) => {
                    warnings.push(format!("cannot read {}: {err}", file.display()));
                    continue;
                }
            };
            let text = String::from_utf8_lossy(&bytes);
            let file_display = file.display().to_string();
            let zz_mortis = file.file_name().and_then(|n| n.to_str()) == Some("zz-mortis");

            for (start_line, tokens) in parse_logical_lines_with_lineno(&text) {
                let token_refs: Vec<&str> = tokens.iter().map(String::as_str).collect();
                let loc = RuleLoc {
                    category: kind.dir_name(),
                    file: &file_display,
                    line: start_line,
                    atom: token_refs[0],
                    zz_mortis,
                };
                inspect_rule_line(kind, &loc, &token_refs[1..], &mut ctx, &mut findings);
            }
        }
    }

    (findings, warnings)
}

fn inspect_rule_line(
    kind: RuleFileKind,
    loc: &RuleLoc<'_>,
    rule_args: &[&str],
    ctx: &mut RuleCheckCtx<'_>,
    findings: &mut Vec<ObsoleteRule>,
) {
    let is_negated =
        matches!(kind, RuleFileKind::Mask | RuleFileKind::Unmask) && loc.atom.starts_with('-');
    let effective_atom = if is_negated {
        loc.atom.strip_prefix('-').unwrap_or(loc.atom)
    } else {
        loc.atom
    };
    let Some(parsed) = parse_rule_atom(effective_atom) else {
        if kind == RuleFileKind::Env {
            check_missing_env_files(loc, rule_args, ctx.env_dir, findings);
        }
        return;
    };
    let Some((all_repo, all_uncached, all_vdb)) = lookup_cpn(ctx.repos, ctx.vdb, &parsed.cpn_str)
    else {
        return;
    };

    // 1A: Missing package across all repos and installed VDB.
    if all_repo.is_empty() && all_uncached.is_empty() && all_vdb.is_empty() {
        findings.push(loc.to_rule(
            ObsoleteRuleKind::MissingPackage,
            format!(
                "package '{}' does not exist in any configured repository or VDB",
                parsed.cpn_str
            ),
            Vec::new(),
        ));
        return;
    }

    // Never flag preventive `package.mask` rules for uninstalled packages or dead pins.
    if kind == RuleFileKind::Mask {
        return;
    }

    let (matched_repo, matched_uncached, matched_vdb) = filter_matched(
        effective_atom,
        &parsed,
        all_repo,
        all_uncached,
        all_vdb,
        &mut ctx.matchers,
    );

    // Dead pinned rule (`=ver`, `~ver`, `:slot`, or `::repo`) matching nothing.
    if matched_repo.is_empty() && matched_uncached.is_empty() && matched_vdb.is_empty() {
        let is_pinned =
            matches!(parsed.op.as_str(), "=" | "~") || parsed.repo.is_some() || parsed.has_slot;
        if is_pinned {
            findings.push(loc.to_rule(
                ObsoleteRuleKind::NoMatchingVersion,
                "matches no available ebuild or installed package".to_owned(),
                Vec::new(),
            ));
        }
        return;
    }

    // Kind-specific checks precede `uninstalled_package` to never double-report.
    if kind == RuleFileKind::Env {
        if check_missing_env_files(loc, rule_args, ctx.env_dir, findings) {
            return;
        }
    } else if matched_uncached.is_empty() {
        // Uncached overlay ebuilds lack KEYWORDS/IUSE metadata: skip metadata-only checks.
        let rule_finding = match kind {
            RuleFileKind::AcceptKeywords | RuleFileKind::Keywords => {
                check_redundant_accept_keywords(rule_args, &matched_repo, &matched_vdb, ctx.evals)
                    .map(|reason| {
                        loc.to_rule(
                            ObsoleteRuleKind::RedundantAcceptKeywords,
                            reason,
                            Vec::new(),
                        )
                    })
            }
            RuleFileKind::Unmask => {
                // Negated `-atom` in `package.unmask` removes a profile unmask
                // (re-masking); never flag it as a redundant unmask.
                let redundant = !is_negated
                    && !matched_repo.is_empty()
                    && matched_repo.iter().all(|rp| {
                        ctx.evals
                            .no_user_unmask
                            .check_mask(&PkgMeta::from(*rp))
                            .is_none()
                    });
                redundant.then(|| {
                    loc.to_rule(
                        ObsoleteRuleKind::RedundantUnmask,
                        format!(
                            "no matching ebuild of '{}' is masked by repository, profile, or package.mask",
                            parsed.cpn_str
                        ),
                        Vec::new(),
                    )
                })
            }
            RuleFileKind::Use => {
                let stale = find_stale_use_flags(rule_args, &matched_repo, &matched_vdb, ctx.evals);
                (!stale.is_empty()).then(|| {
                    let reason = if stale.len() == 1 {
                        format!(
                            "USE flag '{}' is not declared in IUSE of any matching ebuild",
                            stale[0]
                        )
                    } else {
                        format!(
                            "USE flags '{}' are not declared in IUSE of any matching ebuild",
                            stale.join("', '")
                        )
                    };
                    loc.to_rule(ObsoleteRuleKind::StaleUseFlag, reason, stale)
                })
            }
            RuleFileKind::License | RuleFileKind::Mask | RuleFileKind::Env => None,
        };
        if let Some(finding) = rule_finding {
            findings.push(finding);
            return;
        }
    }

    // Preventive `-atom` re-mask in `package.unmask` behaves like `package.mask`.
    if kind == RuleFileKind::Unmask && is_negated {
        return;
    }

    // Explicit single-package rule matching repo ebuild(s) but zero installed VDB packages.
    if matched_vdb.is_empty() && (!matched_repo.is_empty() || !matched_uncached.is_empty()) {
        let reason = if parsed.is_plain_cpn {
            format!("package '{}' is not installed", parsed.cpn_str)
        } else {
            format!("no installed package matches '{}'", loc.atom)
        };
        findings.push(loc.to_rule(ObsoleteRuleKind::UninstalledPackage, reason, Vec::new()));
    }
}

fn check_missing_env_files(
    loc: &RuleLoc<'_>,
    rule_args: &[&str],
    env_dir: &Path,
    findings: &mut Vec<ObsoleteRule>,
) -> bool {
    let mut emitted = false;
    let mut seen = HashSet::new();
    for tok in rule_args {
        if !seen.insert(*tok) {
            continue;
        }
        let path = join_under(env_dir, tok);
        let missing = match fs::metadata(&path) {
            Ok(meta) => !meta.is_file(),
            Err(err) => err.kind() == ErrorKind::NotFound,
        };
        if missing {
            findings.push(loc.to_rule(
                ObsoleteRuleKind::MissingEnvFile,
                format!("env file '/etc/portage/env/{tok}' does not exist"),
                Vec::new(),
            ));
            emitted = true;
        }
    }
    emitted
}

fn check_redundant_accept_keywords(
    rule_args: &[&str],
    matched_repo: &[&RepoPkg],
    matched_vdb: &[&VdbPkg],
    evals: &DoctorEvaluators,
) -> Option<String> {
    // Negative keyword overrides (e.g. `-~amd64`, `-*`) restrict rather than
    // accept keywords and must never be flagged as redundant accept rules.
    if rule_args.iter().any(|k| k.starts_with('-')) {
        return None;
    }

    let rule_kws: Vec<String> = rule_args.iter().map(|s| (*s).to_owned()).collect();
    let repo_cpvs: HashSet<String> = matched_repo.iter().map(|p| p.cpv.to_string()).collect();

    let mut checked = 0usize;
    let mut all_baseline_accepted = true;
    let mut any_unlocked = false;

    let mut evaluate = |meta: PkgMeta<'_>| {
        checked += 1;
        if evals.no_user_keywords.check_keywords(&meta).is_err() {
            all_baseline_accepted = false;
            if rule_unlocks_keywords(
                &evals.global_accept_keywords,
                &evals.env_accept_keywords,
                &rule_kws,
                meta.keywords,
            ) {
                any_unlocked = true;
            }
        }
    };

    for rp in matched_repo {
        evaluate(PkgMeta::from(*rp));
    }
    for vp in matched_vdb {
        // Repo metadata is authoritative when the same CPV exists in a repo;
        // skip VDB entries lacking KEYWORDS so minimal VDBs don't look live.
        if !vp.keywords.is_empty() && !repo_cpvs.contains(&vp.cpv.to_string()) {
            evaluate(PkgMeta::from(*vp));
        }
    }

    if checked == 0 || any_unlocked {
        return None;
    }

    Some(if all_baseline_accepted {
        "all matching ebuilds are already keyword-accepted without this rule".to_owned()
    } else {
        "does not unlock any unaccepted matching ebuild on this host".to_owned()
    })
}

fn rule_unlocks_keywords(
    global_accept_keywords: &[String],
    env_accept_keywords: &[String],
    rule_kws: &[String],
    pkg_kws: &[impl ToString],
) -> bool {
    let mut all = global_accept_keywords.to_vec();
    if rule_kws.is_empty() {
        for k in global_accept_keywords {
            if !k.starts_with('~') && !k.starts_with('-') {
                all.push(format!("~{k}"));
            }
        }
    } else {
        all.extend(rule_kws.iter().cloned());
    }
    all.extend(env_accept_keywords.iter().cloned());

    let mut accepted = BTreeSet::new();
    for kw in all {
        if kw == "-*" {
            accepted.clear();
        } else if let Some(neg) = kw.strip_prefix('-') {
            accepted.remove(neg);
        } else {
            accepted.insert(kw);
        }
    }

    let mygroups: Vec<String> = pkg_kws.iter().map(ToString::to_string).collect();
    let mut has_stable = false;
    let mut has_testing = false;
    for gp in &mygroups {
        if gp == "*" {
            return true;
        } else if gp == "~*" {
            has_testing = true;
            if accepted.iter().any(|x| x.starts_with('~')) {
                return true;
            }
        } else if accepted.contains(gp) {
            return true;
        } else if gp.starts_with('~') {
            has_testing = true;
        } else if !gp.starts_with('-') {
            has_stable = true;
        }
    }
    (has_testing && accepted.contains("~*"))
        || (has_stable && accepted.contains("*"))
        || accepted.contains("**")
}

fn find_stale_use_flags(
    rule_args: &[&str],
    matched_repo: &[&RepoPkg],
    matched_vdb: &[&VdbPkg],
    evals: &DoctorEvaluators,
) -> Vec<String> {
    if rule_args.is_empty()
        || (matched_repo.is_empty()
            && matched_vdb
                .iter()
                .all(|v| v.iuse.is_empty() && v.iuse_effective.is_none()))
    {
        return Vec::new();
    }

    let mut known_iuse: HashSet<&str> = evals
        .full
        .profile_iuse_effective()
        .iter()
        .map(String::as_str)
        .collect();
    if let Some(arch) = evals.arch.as_deref() {
        known_iuse.insert(arch);
    }
    for rp in matched_repo {
        known_iuse.extend(rp.iuse.iter().map(|e| e.flag.as_str()));
    }
    for vp in matched_vdb {
        known_iuse.extend(vp.iuse.iter().map(|e| e.flag.as_str()));
        if let Some(eff) = &vp.iuse_effective {
            known_iuse.extend(eff.iter().map(String::as_str));
        }
    }

    let raw_tokens: Vec<String> = rule_args.iter().map(|s| (*s).to_owned()).collect();
    let mut stale = Vec::new();
    let mut seen = HashSet::new();
    for tok in expand_colon_syntax(&raw_tokens) {
        if tok == "-*" || tok == "*" || tok.contains('*') {
            continue;
        }
        let flag = tok.trim_start_matches(['-', '+']);
        if !flag.is_empty() && !known_iuse.contains(flag) && seen.insert(flag.to_owned()) {
            stale.push(flag.to_owned());
        }
    }
    stale
}

fn filter_matched<'a>(
    raw_atom: &str,
    parsed: &ParsedRuleAtom,
    all_repo: Vec<&'a RepoPkg>,
    all_uncached: Vec<&'a UncachedEbuild>,
    all_vdb: Vec<&'a VdbPkg>,
    matchers: &mut AtomMatcherCache,
) -> (Vec<&'a RepoPkg>, Vec<&'a UncachedEbuild>, Vec<&'a VdbPkg>) {
    if parsed.is_plain_cpn {
        return (all_repo, all_uncached, all_vdb);
    }
    let matcher = matchers.get_or_build(raw_atom);
    let repo = all_repo
        .into_iter()
        .filter(|p| matcher.check_mask(&PkgMeta::from(*p)).is_some())
        .collect();
    let vdb = all_vdb
        .into_iter()
        .filter(|p| matcher.check_mask(&PkgMeta::from(*p)).is_some())
        .collect();
    let uncached = all_uncached
        .into_iter()
        .filter(|u| parsed.repo.as_deref().is_none_or(|r| u.repo == r))
        .collect();
    (repo, uncached, vdb)
}

fn lookup_cpn<'a>(
    repos: &'a RepoIndex,
    vdb: &'a VdbIndex,
    cpn_str: &str,
) -> Option<(Vec<&'a RepoPkg>, Vec<&'a UncachedEbuild>, Vec<&'a VdbPkg>)> {
    let cpn = cpn_str.parse().ok()?;
    let repo_pkgs = repos.get(&cpn).collect();
    let uncached = repos
        .uncached_by_cpn
        .get(&cpn)
        .map(|v| v.iter().collect())
        .unwrap_or_default();
    let vdb_pkgs = vdb.get(&cpn).collect();
    Some((repo_pkgs, uncached, vdb_pkgs))
}

fn parse_rule_atom(raw: &str) -> Option<ParsedRuleAtom> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('@') || matches!(trimmed, "*" | "-*") {
        return None;
    }
    let (op, rest) = split_atom_op(trimmed);
    if matches!(op, "!" | "!!") {
        return None;
    }
    let (rest, has_use) = match rest.split_once('[') {
        Some((head, _)) => (head, true),
        None => (rest, false),
    };
    let (rest, repo) = match rest.split_once("::") {
        Some((head, r)) if !r.is_empty() => (head, Some(r.to_owned())),
        Some((head, _)) => (head, None),
        None => (rest, None),
    };
    let (rest, has_slot) = match rest.split_once(':') {
        Some((head, _)) => (head, true),
        None => (rest, false),
    };
    let (cat, pkg_or_pf) = rest.split_once('/')?;
    if cat.is_empty() || pkg_or_pf.is_empty() || pkg_or_pf.contains('/') || cat.contains(['*', '?'])
    {
        return None;
    }

    let pn = if op.is_empty() {
        if pkg_or_pf.contains(['*', '?']) {
            return None;
        }
        pkg_or_pf
    } else if op == "=" && pkg_or_pf.ends_with('*') {
        let stripped = pkg_or_pf.trim_end_matches('*').trim_end_matches('.');
        if let Some((name, _)) = split_pf(stripped) {
            name
        } else if let Some((name, ver)) = pkg_or_pf.rsplit_once('-')
            && ver.starts_with('*')
            && ver.ends_with('*')
            && !name.is_empty()
        {
            name
        } else {
            return None;
        }
    } else {
        split_pf(pkg_or_pf)?.0
    };

    if pn.is_empty() || pn.contains(['*', '?']) {
        return None;
    }
    let is_plain_cpn = op.is_empty() && repo.is_none() && !has_slot && !has_use;
    Some(ParsedRuleAtom {
        cpn_str: format!("{cat}/{pn}"),
        op: op.to_owned(),
        repo,
        has_slot,
        is_plain_cpn,
    })
}

/// Parses logical lines handling `\` line continuations while preserving the
/// 1-based starting line number of each logical entry and stripping `#` comments.
fn parse_logical_lines_with_lineno(text: &str) -> Vec<(usize, Vec<String>)> {
    let mut out = Vec::new();
    let mut buf = String::new();
    let mut start_line: Option<usize> = None;

    for (idx, raw) in text.lines().enumerate() {
        let lineno = idx + 1;
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if start_line.is_none() {
            let trimmed = line.trim_start();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            start_line = Some(lineno);
        }
        let trailing_bs = line.bytes().rev().take_while(|&b| b == b'\\').count();
        let continued = trailing_bs % 2 == 1;
        if continued {
            buf.push_str(&line[..line.len() - 1]);
            buf.push(' ');
            continue;
        }
        buf.push_str(line);
        if let Some(sl) = start_line.take() {
            let tokens: Vec<String> = buf
                .split_whitespace()
                .take_while(|tok| !tok.starts_with('#'))
                .map(str::to_owned)
                .collect();
            if !tokens.is_empty() {
                out.push((sl, tokens));
            }
        }
        buf.clear();
    }

    if let Some(sl) = start_line {
        let tokens: Vec<String> = buf
            .split_whitespace()
            .take_while(|tok| !tok.starts_with('#'))
            .map(str::to_owned)
            .collect();
        if !tokens.is_empty() {
            out.push((sl, tokens));
        }
    }
    out
}

/// Walks a Portage config path (file or directory) in exact Portage
/// `_recursive_file_list` lexicographic DFS order, skipping dotfiles, `*~`
/// backups, VCS directories, and dangling symlinks.
fn walk_config_files(path: &Path) -> Result<Vec<PathBuf>, String> {
    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(format!("cannot access {}: {err}", path.display())),
    };
    if meta.is_file() {
        return Ok(vec![path.to_path_buf()]);
    }
    if !meta.is_dir() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut stack = vec![(path.to_path_buf(), true)];
    while let Some((cur, is_dir)) = stack.pop() {
        if !is_dir {
            out.push(cur);
            continue;
        }
        let entries = match fs::read_dir(&cur) {
            Ok(rd) => rd,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(err) => return Err(format!("cannot read directory {}: {err}", cur.display())),
        };
        let mut children: Vec<(String, PathBuf)> = entries
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                (!name.starts_with('.') && !name.ends_with('~')).then(|| (name, e.path()))
            })
            .collect();
        children.sort_by(|a, b| b.0.cmp(&a.0));
        for (name, child) in children {
            let Ok(st) = fs::metadata(&child) else {
                continue;
            };
            if st.is_dir() {
                if !VCS_DIRS.contains(&name.as_str()) {
                    stack.push((child, true));
                }
            } else if st.is_file() {
                stack.push((child, false));
            }
        }
    }
    Ok(out)
}

/// Check 2: installed VDB packages whose CPN is absent from all configured
/// repositories (`repos.by_cpn` and `repos.uncached_by_cpn`).
pub(super) fn check_orphan_packages(repos: &RepoIndex, vdb: &VdbIndex) -> Vec<OrphanPackage> {
    vdb.packages
        .iter()
        .filter(|pkg| {
            !repos.by_cpn.contains_key(&pkg.cpn) && !repos.uncached_by_cpn.contains_key(&pkg.cpn)
        })
        .map(|pkg| OrphanPackage {
            cpv: pkg.cpv.to_string(),
            slot: pkg.slot.to_string(),
            repo: pkg.repo.clone(),
        })
        .collect()
}

/// Check 2B: installed VDB packages whose CPN still exists in a configured
/// repository, but whose exact installed version was removed from all repos
/// or is currently masked by `package.mask`.
pub(super) fn check_stale_installed(
    repos: &RepoIndex,
    vdb: &VdbIndex,
    evals: &DoctorEvaluators,
) -> Vec<StaleInstalledFinding> {
    let mut findings = Vec::new();
    for pkg in &vdb.packages {
        if !repos.by_cpn.contains_key(&pkg.cpn) && !repos.uncached_by_cpn.contains_key(&pkg.cpn) {
            continue;
        }
        let exact_cached: Vec<&RepoPkg> =
            repos.get(&pkg.cpn).filter(|rp| rp.cpv == pkg.cpv).collect();
        let uncached = repos
            .uncached_by_cpn
            .get(&pkg.cpn)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let exact_uncached = uncached.iter().any(|u| u.cpv == pkg.cpv);

        let (reason, base_detail) = if !exact_cached.is_empty() || exact_uncached {
            let same_uncached = uncached
                .iter()
                .any(|u| u.cpv == pkg.cpv && u.repo == pkg.repo);
            let mask = if let Some(rp) = exact_cached.iter().find(|rp| rp.repo == pkg.repo) {
                evals.full.check_mask(&PkgMeta::from(*rp))
            } else if same_uncached || exact_cached.is_empty() {
                evals.full.check_mask(&PkgMeta::from(pkg))
            } else {
                exact_cached
                    .iter()
                    .map(|rp| evals.full.check_mask(&PkgMeta::from(*rp)))
                    .collect::<Option<Vec<_>>>()
                    .and_then(|mut masks| masks.drain(..).next())
            };
            let Some(mask) = mask else {
                continue;
            };
            (
                StaleInstalledReason::Masked,
                format!("masked by '{}'", mask.atom),
            )
        } else {
            (
                StaleInstalledReason::VersionRemoved,
                "installed version no longer in repos".to_owned(),
            )
        };

        let latest = latest_visible_version(repos, pkg, evals);
        let detail = match &latest {
            Some(ver) => format!("{base_detail} (latest visible: {ver})"),
            None => base_detail,
        };
        findings.push(StaleInstalledFinding {
            cpv: pkg.cpv.to_string(),
            slot: pkg.slot.to_string(),
            repo: pkg.repo.clone(),
            reason,
            detail,
            latest_available: latest,
        });
    }
    findings
}

fn latest_visible_version(
    repos: &RepoIndex,
    pkg: &VdbPkg,
    evals: &DoctorEvaluators,
) -> Option<String> {
    repos
        .get(&pkg.cpn)
        .filter(|rp| rp.slot.slot == pkg.slot.slot)
        .filter(|rp| {
            let meta = PkgMeta::from(*rp);
            evals.full.check_mask(&meta).is_none() && evals.full.check_keywords(&meta).is_ok()
        })
        .max_by(|a, b| a.cpv.version.cmp(&b.cpv.version))
        .map(|rp| rp.cpv.version.as_str().to_owned())
}

/// Check 3: reads `<eroot>/var/lib/portage/world` and `world_sets` and reports
/// entries that are not currently installed in `vdb` (or undefined `@sets`).
pub(super) fn check_world_missing(
    config: &PortageConfig,
    vdb: &VdbIndex,
) -> (Vec<String>, Vec<String>) {
    let mut missing = Vec::new();
    let mut warnings = Vec::new();
    let mut seen = HashSet::new();
    let mut matchers = AtomMatcherCache::default();

    let world_path = join_under(&config.eroot(), "var/lib/portage/world");
    match fs::read_to_string(&world_path) {
        Ok(text) => {
            for tokens in parse_logical_lines(&text) {
                let Some(atom) = tokens.first() else {
                    continue;
                };
                if atom.starts_with('@') || !seen.insert(atom.clone()) {
                    continue;
                }
                if !world_atom_installed(atom, vdb, &mut matchers) {
                    missing.push(atom.clone());
                }
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(err) => warnings.push(format!("cannot read {}: {err}", world_path.display())),
    }

    let world_sets_path = join_under(&config.eroot(), "var/lib/portage/world_sets");
    match fs::read_to_string(&world_sets_path) {
        Ok(text) => {
            let mut audit = WorldAudit {
                config,
                vdb,
                matchers: &mut matchers,
                visited_sets: HashSet::new(),
                seen_missing: &mut seen,
                missing: &mut missing,
            };
            for tokens in parse_logical_lines(&text) {
                if let Some(raw) = tokens.first() {
                    let set_name = raw.trim().trim_start_matches('@');
                    if !set_name.is_empty() {
                        audit.visit_set(set_name);
                    }
                }
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(err) => warnings.push(format!("cannot read {}: {err}", world_sets_path.display())),
    }

    (missing, warnings)
}

struct WorldAudit<'a> {
    config: &'a PortageConfig,
    vdb: &'a VdbIndex,
    matchers: &'a mut AtomMatcherCache,
    visited_sets: HashSet<String>,
    seen_missing: &'a mut HashSet<String>,
    missing: &'a mut Vec<String>,
}

impl WorldAudit<'_> {
    fn visit_set(&mut self, set_name: &str) {
        if !self.visited_sets.insert(set_name.to_owned()) {
            return;
        }
        if let Some(entries) = self.config.sets.custom.get(set_name) {
            for raw in entries {
                let tok = raw.trim();
                if let Some(nested) = tok.strip_prefix('@') {
                    if !nested.is_empty() {
                        self.visit_set(nested);
                    }
                } else if !tok.is_empty()
                    && self.seen_missing.insert(tok.to_owned())
                    && !world_atom_installed(tok, self.vdb, self.matchers)
                {
                    self.missing.push(tok.to_owned());
                }
            }
            return;
        }
        if self.config.sets.configured_sets.contains_key(set_name) {
            return;
        }
        let display = format!("@{set_name}");
        if self.seen_missing.insert(display.clone()) {
            self.missing.push(display);
        }
    }
}

fn world_atom_installed(atom: &str, vdb: &VdbIndex, matchers: &mut AtomMatcherCache) -> bool {
    let Some(parsed) = parse_rule_atom(atom) else {
        return vdb
            .packages
            .iter()
            .any(|p| p.cpn.to_string() == atom || p.cpv.to_string() == atom);
    };
    let Ok(cpn) = parsed.cpn_str.parse() else {
        return false;
    };
    if parsed.is_plain_cpn {
        return vdb.by_cpn.contains_key(&cpn);
    }
    let matcher = matchers.get_or_build(atom);
    vdb.get(&cpn)
        .any(|vp| matcher.check_mask(&PkgMeta::from(vp)).is_some())
}

#[cfg(test)]
#[path = "doctor_checks_tests.rs"]
mod tests;
