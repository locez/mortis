//! Strictly VDB-only (`< 30 ms`) file-list and reverse-owner commands:
//! - `mortis files <pkg>` (replaces `equery f` / `qlist`)
//! - `mortis belongs <path...>` (replaces `equery b` / `qfile`)

use std::collections::HashSet;
use std::io::{self, Write};
use std::path::Path;
use std::time::Instant;

use mortis_solver::SolverConfig;
use mortis_store::contents::{
    ContentsEntry, ContentsKind, FileOwnerMatch, find_file_owners_in_eroot, read_vdb_contents,
};
use mortis_store::fuzzy::suggest_cpns;
use mortis_store::vdb::{VdbShallowIndex, load_vdb_names, load_vdb_pkg};
use serde_json::{Map, Value, json};

use crate::args::{BelongsArgs, FilesArgs, Verbosity};
use crate::completions::{split_atom_op, split_pf};
use crate::default_opts;
use crate::output::Style;
use crate::wiring::load_portage_config;

// ---------------------------------------------------------------------------
// mortis files <pkg>
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct PackageFiles {
    cpv: String,
    entries: Vec<ContentsEntry>,
}

/// Runs `mortis files [OPTIONS] <pkg>` strictly against VDB (`< 10 ms`,
/// never loads repository metadata).
pub(crate) fn run_files(mut args: FilesArgs, cfg: SolverConfig) -> Result<u8, String> {
    let t0 = Instant::now();
    let config = load_portage_config(&cfg)?;
    default_opts::apply_display_defaults(
        &config,
        &mut args.verbosity,
        &mut args.color,
        &args.explicit,
    );

    let eroot = config.eroot();
    let vdb = load_vdb_names(&eroot).map_err(|e| format!("vdb: {e}"))?;
    let packages = resolve_and_read_files(&eroot, &vdb, &args.target)?;
    let elapsed_ms = t0.elapsed().as_millis() as u64;

    if args.json {
        let doc = files_json(&args.target, &packages, elapsed_ms);
        let text = serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?;
        let _ = writeln!(io::stdout().lock(), "{text}");
        return Ok(0);
    }

    let style = Style::for_stdout(args.color);
    let rendered = format_files(&packages, args.verbosity, style);
    let _ = write!(io::stdout().lock(), "{rendered}");
    Ok(0)
}

#[derive(Debug, PartialEq, Eq)]
struct ParsedFilesTarget<'a> {
    exact_version: bool,
    cat: Option<&'a str>,
    name: &'a str,
    slot: Option<&'a str>,
    repo: Option<&'a str>,
}

fn parse_files_target(raw: &str) -> Result<ParsedFilesTarget<'_>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("package target must not be empty".to_owned());
    }
    let (op, rest) = split_atom_op(trimmed);
    if !op.is_empty() && op != "=" {
        return Err(format!(
            "unsupported atom operator '{op}' in '{trimmed}' (use '=cat/pkg-ver', 'cat/pkg', 'cat/pkg:slot', or bare package name)"
        ));
    }
    let rest = rest.split('[').next().unwrap_or(rest);
    let (rest, repo) = match rest.split_once("::") {
        Some((head, r)) => {
            if r.is_empty() {
                return Err(format!(
                    "invalid package target '{trimmed}': empty repository qualifier"
                ));
            }
            (head, Some(r))
        }
        None => (rest, None),
    };
    let (rest, slot) = match rest.split_once(':') {
        Some((head, s)) => {
            let clean = s.trim_end_matches(['=', '*']);
            if clean.is_empty() {
                return Err(format!(
                    "invalid package target '{trimmed}': empty slot qualifier"
                ));
            }
            (head, Some(clean))
        }
        None => (rest, None),
    };

    if rest.is_empty() {
        return Err(format!("invalid package target '{trimmed}'"));
    }

    if let Some((cat, name)) = rest.split_once('/') {
        if cat.is_empty() || name.is_empty() || name.contains('/') {
            return Err(format!("invalid package target '{trimmed}'"));
        }
        Ok(ParsedFilesTarget {
            exact_version: op == "=",
            cat: Some(cat),
            name,
            slot,
            repo,
        })
    } else if op == "=" {
        Err(format!(
            "versioned target '{trimmed}' requires a category (e.g. '=cat/pkg-ver')"
        ))
    } else {
        Ok(ParsedFilesTarget {
            exact_version: false,
            cat: None,
            name: rest,
            slot,
            repo,
        })
    }
}

fn slot_matches(filter: &str, full_slot: &str, base_slot: &str) -> bool {
    if filter.contains('/') {
        full_slot == filter
    } else {
        base_slot == filter
    }
}

fn resolve_and_read_files(
    root: &Path,
    vdb: &VdbShallowIndex,
    raw: &str,
) -> Result<Vec<PackageFiles>, String> {
    let trimmed = raw.trim();
    let parsed = parse_files_target(trimmed)?;

    let matches_qualifiers = |cpv: &_| -> Result<bool, String> {
        if parsed.slot.is_none() && parsed.repo.is_none() {
            return Ok(true);
        }
        if let Some(want_slot) = parsed.slot {
            let Some(pkg) = load_vdb_pkg(root, cpv).map_err(|e| format!("vdb: {e}"))? else {
                return Ok(false);
            };
            if !slot_matches(want_slot, &pkg.slot.to_string(), &pkg.slot.slot) {
                return Ok(false);
            }
            if let Some(want_repo) = parsed.repo {
                return Ok(pkg.repo == want_repo);
            }
            return Ok(true);
        }
        if let Some(want_repo) = parsed.repo {
            let (pkg_repo, _) = vdb.read_repo_and_description(cpv);
            return Ok(pkg_repo == want_repo);
        }
        Ok(true)
    };

    let mut matched = Vec::new();

    if parsed.exact_version {
        let cat = parsed.cat.expect("exact_version requires category");
        let pf = parsed.name;
        for (cpn, cpvs) in &vdb.by_cpn {
            if cpn.category != cat {
                continue;
            }
            for cpv in cpvs {
                if cpv.pf() == pf && matches_qualifiers(cpv)? {
                    matched.push(cpv);
                }
            }
        }
        if matched.is_empty() {
            return Err(format_not_installed_error(vdb, trimmed, Some(cat), pf));
        }
    } else if let Some(cat) = parsed.cat {
        let pkg = parsed.name;
        let found_cpn = vdb
            .by_cpn
            .iter()
            .find(|(cpn, _)| cpn.category == cat && cpn.package == pkg);

        if let Some((cpn, cpvs)) = found_cpn {
            for cpv in cpvs {
                if matches_qualifiers(cpv)? {
                    matched.push(cpv);
                }
            }
            if matched.is_empty() {
                return Err(format_qualifier_mismatch(cpn, cpvs, trimmed));
            }
        } else {
            return Err(format_not_installed_error(vdb, trimmed, Some(cat), pkg));
        }
    } else {
        let pkg = parsed.name;
        let mut cpn_matches: Vec<_> = vdb
            .by_cpn
            .iter()
            .filter(|(cpn, _)| cpn.package == pkg)
            .collect();
        cpn_matches.sort_by(|a, b| a.0.cmp(b.0));

        // When multiple installed categories share a bare package name, narrow
        // by `:slot`/`::repo` first if either qualifier was supplied.
        if cpn_matches.len() > 1 && (parsed.slot.is_some() || parsed.repo.is_some()) {
            let mut narrowed = Vec::new();
            for &(cpn, cpvs) in &cpn_matches {
                let mut any = false;
                for cpv in cpvs {
                    if matches_qualifiers(cpv)? {
                        any = true;
                        break;
                    }
                }
                if any {
                    narrowed.push((cpn, cpvs));
                }
            }
            if !narrowed.is_empty() {
                cpn_matches = narrowed;
            }
        }

        match cpn_matches.len() {
            0 => return Err(format_not_installed_error(vdb, trimmed, None, pkg)),
            1 => {
                let (cpn, cpvs) = cpn_matches[0];
                for cpv in cpvs {
                    if matches_qualifiers(cpv)? {
                        matched.push(cpv);
                    }
                }
                if matched.is_empty() {
                    return Err(format_qualifier_mismatch(cpn, cpvs, trimmed));
                }
            }
            _ => {
                return Err(format_ambiguous_error(trimmed, &cpn_matches));
            }
        }
    }

    matched.sort_by(|a, b| {
        a.cmp(b)
            .then_with(|| a.version.as_str().cmp(b.version.as_str()))
    });

    let mut packages = Vec::with_capacity(matched.len());
    for cpv in matched {
        let entries = read_vdb_contents(root, cpv).map_err(|e| format!("contents: {e}"))?;
        packages.push(PackageFiles {
            cpv: cpv.to_string(),
            entries,
        });
    }
    Ok(packages)
}

fn format_not_installed_error(
    vdb: &VdbShallowIndex,
    trimmed: &str,
    cat: Option<&str>,
    name: &str,
) -> String {
    let mut msg = format!("no installed package matching '{trimmed}'");

    // If the user passed `cat/pkg-ver` without `=`, check whether `=cat/pkg-ver`
    // is actually installed and give a direct hint.
    if let Some(c) = cat {
        if !trimmed.starts_with('=') {
            let exact_installed = vdb
                .by_cpn
                .iter()
                .filter(|(cpn, _)| cpn.category == c)
                .flat_map(|(_, cpvs)| cpvs.iter())
                .any(|cpv| cpv.pf() == name);
            if exact_installed {
                msg.push_str(&format!(
                    "\nhint: versioned atoms require '=' prefix (e.g. '={trimmed}')"
                ));
                return msg;
            }
        }
        // If `=cat/pkg-ver` (or `cat/pkg-ver`) references an installed CPN with
        // different versions, list the installed versions.
        if let Some((pn, _)) = split_pf(name)
            && let Some((cpn, cpvs)) = vdb
                .by_cpn
                .iter()
                .find(|(cpn, _)| cpn.category == c && cpn.package == pn)
        {
            let installed: Vec<String> = cpvs.iter().map(|v| format!("={v}")).collect();
            msg.push_str(&format!(
                "\nhint: installed versions of {cpn}: {}",
                installed.join(", ")
            ));
            return msg;
        }
    }

    // Build fuzzy suggestion query (stripping version suffix when present so
    // `=sys-apps/ripgrp-14.1.1` suggests `sys-apps/ripgrep`).
    let query = match (cat, split_pf(name)) {
        (Some(c), Some((pn, _))) => format!("{c}/{pn}"),
        (Some(c), None) => format!("{c}/{name}"),
        (None, _) => trimmed.to_owned(),
    };
    let hints: Vec<String> = suggest_cpns(&query, vdb.by_cpn.keys(), 3)
        .into_iter()
        .map(ToString::to_string)
        .collect();
    if !hints.is_empty() {
        msg.push_str(&format!("\nhint: did you mean: {}?", hints.join(", ")));
    }
    msg
}

fn format_qualifier_mismatch<Cpn: std::fmt::Display, Cpv: std::fmt::Display>(
    cpn: &Cpn,
    cpvs: &[Cpv],
    trimmed: &str,
) -> String {
    let installed: Vec<String> = cpvs.iter().map(ToString::to_string).collect();
    format!(
        "no installed version of '{cpn}' matching '{trimmed}'\nhint: installed versions: {}",
        installed.join(", ")
    )
}

fn format_ambiguous_error<Cpn: std::fmt::Display, Cpv: std::fmt::Display>(
    trimmed: &str,
    matches: &[(&Cpn, &Vec<Cpv>)],
) -> String {
    let mut msg =
        format!("ambiguous package target '{trimmed}': matches multiple installed packages:");
    for (cpn, cpvs) in matches {
        let versions: Vec<String> = cpvs
            .iter()
            .map(|cpv| {
                let s = cpv.to_string();
                let pf = s.split_once('/').map_or(s.as_str(), |(_, pf)| pf);
                split_pf(pf).map_or_else(|| s.clone(), |(_, v)| v.to_owned())
            })
            .collect();
        msg.push_str(&format!("\n  {cpn} ({})", versions.join(", ")));
    }
    if let Some((first, _)) = matches.first() {
        msg.push_str(&format!(
            "\nhint: specify a category, e.g. 'mortis files {first}'"
        ));
    }
    msg
}

fn kind_str(kind: ContentsKind) -> &'static str {
    match kind {
        ContentsKind::Dir => "dir",
        ContentsKind::Obj => "obj",
        ContentsKind::Sym => "sym",
        ContentsKind::Fif => "fif",
        ContentsKind::Dev => "dev",
    }
}

fn files_json(target: &str, packages: &[PackageFiles], elapsed_ms: u64) -> Value {
    let pkgs: Vec<Value> = packages
        .iter()
        .map(|p| {
            let entries: Vec<Value> = p
                .entries
                .iter()
                .map(|e| {
                    let mut obj = Map::new();
                    obj.insert("kind".into(), json!(kind_str(e.kind)));
                    obj.insert("path".into(), json!(e.path));
                    if let Some(t) = &e.target {
                        obj.insert("target".into(), json!(t));
                    }
                    if let Some(m) = &e.md5 {
                        obj.insert("md5".into(), json!(m));
                    }
                    if let Some(mt) = e.mtime {
                        obj.insert("mtime".into(), json!(mt));
                    }
                    Value::Object(obj)
                })
                .collect();
            json!({
                "cpv": p.cpv,
                "count": entries.len(),
                "entries": entries,
            })
        })
        .collect();
    json!({
        "target": target,
        "packages": pkgs,
        "elapsed_ms": elapsed_ms,
    })
}

fn plural(n: usize, singular: &str, plural: &str) -> String {
    if n == 1 {
        format!("{n} {singular}")
    } else {
        format!("{n} {plural}")
    }
}

fn format_files(packages: &[PackageFiles], verbosity: Verbosity, style: Style) -> String {
    let mut out = String::new();
    if verbosity == Verbosity::Quiet {
        for pkg in packages {
            for e in &pkg.entries {
                out.push_str(&e.path);
                out.push('\n');
            }
        }
        return out;
    }

    for (idx, pkg) in packages.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        let mut files = 0usize;
        let mut dirs = 0usize;
        let mut syms = 0usize;
        let mut special = 0usize;
        for e in &pkg.entries {
            match e.kind {
                ContentsKind::Obj => files += 1,
                ContentsKind::Dir => dirs += 1,
                ContentsKind::Sym => syms += 1,
                ContentsKind::Fif | ContentsKind::Dev => special += 1,
            }
        }
        let summary = if special > 0 {
            format!(
                "({}, {}, {}, {})",
                plural(files, "file", "files"),
                plural(dirs, "dir", "dirs"),
                plural(syms, "symlink", "symlinks"),
                plural(special, "special", "special"),
            )
        } else {
            format!(
                "({}, {}, {})",
                plural(files, "file", "files"),
                plural(dirs, "dir", "dirs"),
                plural(syms, "symlink", "symlinks"),
            )
        };
        out.push_str(&format!(
            "{}  {}  {}\n",
            style.paint("32;1", "*"),
            style.paint("32;1", &pkg.cpv),
            style.paint("2", &summary),
        ));

        for e in &pkg.entries {
            match verbosity {
                Verbosity::Verbose => format_file_entry_verbose(e, style, &mut out),
                Verbosity::Normal => format_file_entry_normal(e, style, &mut out),
                Verbosity::Quiet => unreachable!(),
            }
        }
    }
    out
}

fn format_symlink(path: &str, target: Option<&str>, style: Style) -> String {
    match target {
        Some(target) => format!(
            "{} {} {}",
            style.paint("36", path),
            style.paint("2", "->"),
            style.paint("36", target),
        ),
        None => style.paint("36", path),
    }
}

fn format_file_entry_normal(e: &ContentsEntry, style: Style, out: &mut String) {
    match e.kind {
        ContentsKind::Dir => {
            let display = if e.path == "/" || e.path.ends_with('/') {
                e.path.clone()
            } else {
                format!("{}/", e.path)
            };
            out.push_str(&style.paint("34", &display));
            out.push('\n');
        }
        ContentsKind::Obj => {
            out.push_str(&e.path);
            out.push('\n');
        }
        ContentsKind::Sym => {
            out.push_str(&format_symlink(&e.path, e.target.as_deref(), style));
            out.push('\n');
        }
        ContentsKind::Fif | ContentsKind::Dev => {
            out.push_str(&style.paint("33", &e.path));
            out.push('\n');
        }
    }
}

fn format_file_entry_verbose(e: &ContentsEntry, style: Style, out: &mut String) {
    match e.kind {
        ContentsKind::Dir => {
            out.push_str(&format!(
                "{}  {}\n",
                style.paint("34", "dir"),
                style.paint("34", &e.path),
            ));
        }
        ContentsKind::Obj => {
            if let Some(md5) = &e.md5 {
                out.push_str(&format!(
                    "{}  {}  {}\n",
                    style.paint("2", "obj"),
                    e.path,
                    style.paint("2", &format!("[{md5}]")),
                ));
            } else {
                out.push_str(&format!("{}  {}\n", style.paint("2", "obj"), e.path));
            }
        }
        ContentsKind::Sym => {
            out.push_str(&format!(
                "{}  {}\n",
                style.paint("36", "sym"),
                format_symlink(&e.path, e.target.as_deref(), style),
            ));
        }
        ContentsKind::Fif | ContentsKind::Dev => {
            out.push_str(&format!(
                "{}  {}\n",
                style.paint("33", kind_str(e.kind)),
                style.paint("33", &e.path),
            ));
        }
    }
}

// ---------------------------------------------------------------------------
// mortis belongs <path...>
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct OwnedEntry {
    cpv: String,
    entry: ContentsEntry,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BelongsQueryResult {
    query: String,
    matches: Vec<OwnedEntry>,
}

/// Runs `mortis belongs [OPTIONS] <path...>` strictly against VDB (`< 30 ms`,
/// parallel `CONTENTS` scan, never loads repository metadata).
pub(crate) fn run_belongs(mut args: BelongsArgs, cfg: SolverConfig) -> Result<u8, String> {
    let t0 = Instant::now();
    let config = load_portage_config(&cfg)?;
    default_opts::apply_display_defaults(
        &config,
        &mut args.verbosity,
        &mut args.color,
        &args.explicit,
    );

    let raw_results = find_file_owners_in_eroot(&config.root, &config.eroot(), &args.queries)
        .map_err(|e| format!("vdb: {e}"))?;
    let elapsed_ms = t0.elapsed().as_millis() as u64;

    let results: Vec<BelongsQueryResult> = raw_results
        .into_iter()
        .map(|(query, hits)| BelongsQueryResult {
            query,
            matches: hits
                .into_iter()
                .map(|m: FileOwnerMatch| OwnedEntry {
                    cpv: m.cpv.to_string(),
                    entry: m.entry,
                })
                .collect(),
        })
        .collect();

    let all_matched = !results.is_empty() && results.iter().all(|r| !r.matches.is_empty());
    let exit_code = u8::from(!all_matched);

    if args.json {
        let doc = belongs_json(&results, elapsed_ms);
        let text = serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?;
        let _ = writeln!(io::stdout().lock(), "{text}");
        return Ok(exit_code);
    }

    let style = Style::for_stdout(args.color);
    let rendered = format_belongs(&results, elapsed_ms, args.verbosity, style);
    let _ = write!(io::stdout().lock(), "{rendered}");
    Ok(exit_code)
}

fn belongs_json(results: &[BelongsQueryResult], elapsed_ms: u64) -> Value {
    let queries: Vec<Value> = results
        .iter()
        .map(|r| {
            let matches: Vec<Value> = r
                .matches
                .iter()
                .map(|m| {
                    let mut obj = Map::new();
                    obj.insert("cpv".into(), json!(m.cpv));
                    obj.insert("kind".into(), json!(kind_str(m.entry.kind)));
                    obj.insert("path".into(), json!(m.entry.path));
                    if let Some(t) = &m.entry.target {
                        obj.insert("target".into(), json!(t));
                    }
                    Value::Object(obj)
                })
                .collect();
            json!({
                "query": r.query,
                "matches": matches,
            })
        })
        .collect();
    json!({
        "queries": queries,
        "elapsed_ms": elapsed_ms,
    })
}

fn format_belongs(
    results: &[BelongsQueryResult],
    elapsed_ms: u64,
    verbosity: Verbosity,
    style: Style,
) -> String {
    let mut out = String::new();
    if verbosity == Verbosity::Quiet {
        let mut seen = HashSet::new();
        for r in results {
            for m in &r.matches {
                if seen.insert(m.cpv.as_str()) {
                    out.push_str(&m.cpv);
                    out.push('\n');
                }
            }
        }
        return out;
    }

    let mut total_matches = 0usize;
    for r in results {
        if r.matches.is_empty() {
            out.push_str(&style.paint("33", &format!("No installed package owns '{}'.", r.query)));
            out.push('\n');
            continue;
        }
        total_matches += r.matches.len();
        for m in &r.matches {
            let cpv = style.paint("32;1", &m.cpv);
            let path_part = match m.entry.kind {
                ContentsKind::Dir => style.paint("34", &m.entry.path),
                ContentsKind::Obj => m.entry.path.clone(),
                ContentsKind::Sym => {
                    format_symlink(&m.entry.path, m.entry.target.as_deref(), style)
                }
                ContentsKind::Fif | ContentsKind::Dev => style.paint("33", &m.entry.path),
            };
            if verbosity == Verbosity::Verbose {
                let kind_color = match m.entry.kind {
                    ContentsKind::Dir => "34",
                    ContentsKind::Obj => "2",
                    ContentsKind::Sym => "36",
                    ContentsKind::Fif | ContentsKind::Dev => "33",
                };
                out.push_str(&format!(
                    "{cpv}  {}  {path_part}\n",
                    style.paint(kind_color, kind_str(m.entry.kind)),
                ));
            } else {
                out.push_str(&format!("{cpv}  {path_part}\n"));
            }
        }
    }

    if verbosity == Verbosity::Verbose {
        out.push_str(&format!(
            "\n{}\n",
            style.paint(
                "2",
                &format!(
                    "Found {} across {} in {elapsed_ms} ms (VDB-only)",
                    plural(total_matches, "match", "matches"),
                    plural(results.len(), "query", "queries"),
                ),
            ),
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLAIN: Style = Style::new(false);
    const ANSI: Style = Style::new(true);

    fn sample_entries() -> Vec<ContentsEntry> {
        vec![
            ContentsEntry {
                kind: ContentsKind::Dir,
                path: "/usr/bin".into(),
                md5: None,
                target: None,
                mtime: None,
            },
            ContentsEntry {
                kind: ContentsKind::Obj,
                path: "/usr/bin/rg".into(),
                md5: Some("0123456789abcdef0123456789abcdef".into()),
                target: None,
                mtime: Some(1_700_000_001),
            },
            ContentsEntry {
                kind: ContentsKind::Sym,
                path: "/usr/bin/rg-link".into(),
                md5: None,
                target: Some("rg".into()),
                mtime: Some(1_700_000_002),
            },
        ]
    }

    #[test]
    fn parses_files_targets_with_exact_slot_repo_and_errors() {
        assert_eq!(
            parse_files_target("=sys-apps/ripgrep-14.1.1").unwrap(),
            ParsedFilesTarget {
                exact_version: true,
                cat: Some("sys-apps"),
                name: "ripgrep-14.1.1",
                slot: None,
                repo: None,
            }
        );
        assert_eq!(
            parse_files_target("dev-lang/python:3.12::gentoo").unwrap(),
            ParsedFilesTarget {
                exact_version: false,
                cat: Some("dev-lang"),
                name: "python",
                slot: Some("3.12"),
                repo: Some("gentoo"),
            }
        );
        assert_eq!(
            parse_files_target("ripgrep").unwrap(),
            ParsedFilesTarget {
                exact_version: false,
                cat: None,
                name: "ripgrep",
                slot: None,
                repo: None,
            }
        );
        assert!(parse_files_target("").is_err());
        assert!(parse_files_target("=ripgrep-14.1.1").is_err());
        assert!(parse_files_target(">=sys-apps/ripgrep-14").is_err());
        assert!(parse_files_target("sys-apps/ripgrep:").is_err());
        assert!(parse_files_target("sys-apps/ripgrep::").is_err());
    }

    #[test]
    fn formats_files_in_normal_verbose_quiet_ansi_and_json_modes() {
        let pkgs = vec![PackageFiles {
            cpv: "sys-apps/ripgrep-14.1.1".into(),
            entries: sample_entries(),
        }];

        let normal = format_files(&pkgs, Verbosity::Normal, PLAIN);
        assert_eq!(
            normal,
            concat!(
                "*  sys-apps/ripgrep-14.1.1  (1 file, 1 dir, 1 symlink)\n",
                "/usr/bin/\n",
                "/usr/bin/rg\n",
                "/usr/bin/rg-link -> rg\n",
            )
        );
        assert!(!normal.contains('\x1b'));

        let verbose = format_files(&pkgs, Verbosity::Verbose, PLAIN);
        assert_eq!(
            verbose,
            concat!(
                "*  sys-apps/ripgrep-14.1.1  (1 file, 1 dir, 1 symlink)\n",
                "dir  /usr/bin\n",
                "obj  /usr/bin/rg  [0123456789abcdef0123456789abcdef]\n",
                "sym  /usr/bin/rg-link -> rg\n",
            )
        );

        let quiet = format_files(&pkgs, Verbosity::Quiet, ANSI);
        assert_eq!(quiet, "/usr/bin\n/usr/bin/rg\n/usr/bin/rg-link\n");
        assert!(!quiet.contains('\x1b'));

        let colored = format_files(&pkgs, Verbosity::Normal, ANSI);
        assert!(colored.contains("\x1b[34m/usr/bin/\x1b[0m"), "{colored:?}");
        assert!(
            colored.contains("\x1b[36m/usr/bin/rg-link\x1b[0m"),
            "{colored:?}"
        );

        let doc = files_json("ripgrep", &pkgs, 4);
        assert_eq!(doc["target"], "ripgrep");
        assert_eq!(doc["elapsed_ms"], 4);
        assert_eq!(doc["packages"][0]["count"], 3);
        assert!(doc["packages"][0]["entries"][0].get("md5").is_none());
        assert_eq!(
            doc["packages"][0]["entries"][1]["md5"],
            "0123456789abcdef0123456789abcdef"
        );
        assert_eq!(doc["packages"][0]["entries"][2]["target"], "rg");
    }

    #[test]
    fn formats_belongs_in_normal_verbose_quiet_ansi_and_json_modes() {
        let entries = sample_entries();
        let results = vec![
            BelongsQueryResult {
                query: "rg".into(),
                matches: vec![
                    OwnedEntry {
                        cpv: "sys-apps/ripgrep-14.1.1".into(),
                        entry: entries[1].clone(),
                    },
                    OwnedEntry {
                        cpv: "sys-apps/ripgrep-14.1.1".into(),
                        entry: entries[2].clone(),
                    },
                ],
            },
            BelongsQueryResult {
                query: "/no/such/file".into(),
                matches: Vec::new(),
            },
        ];

        let normal = format_belongs(&results, 7, Verbosity::Normal, PLAIN);
        assert_eq!(
            normal,
            concat!(
                "sys-apps/ripgrep-14.1.1  /usr/bin/rg\n",
                "sys-apps/ripgrep-14.1.1  /usr/bin/rg-link -> rg\n",
                "No installed package owns '/no/such/file'.\n",
            )
        );

        let verbose = format_belongs(&results, 7, Verbosity::Verbose, PLAIN);
        assert!(verbose.contains("sys-apps/ripgrep-14.1.1  obj  /usr/bin/rg\n"));
        assert!(verbose.contains("sys-apps/ripgrep-14.1.1  sym  /usr/bin/rg-link -> rg\n"));
        assert!(verbose.contains("Found 2 matches across 2 queries in 7 ms (VDB-only)\n"));

        // Quiet deduplicates repeated CPVs cleanly with zero ANSI.
        let quiet = format_belongs(&results, 7, Verbosity::Quiet, ANSI);
        assert_eq!(quiet, "sys-apps/ripgrep-14.1.1\n");

        let colored = format_belongs(&results, 7, Verbosity::Normal, ANSI);
        assert!(
            colored.contains("\x1b[32;1msys-apps/ripgrep-14.1.1\x1b[0m"),
            "{colored:?}"
        );
        assert!(colored.contains("\x1b[36mrg\x1b[0m"), "{colored:?}");

        let doc = belongs_json(&results, 7);
        assert_eq!(doc["elapsed_ms"], 7);
        assert_eq!(doc["queries"][0]["matches"][0]["kind"], "obj");
        assert!(doc["queries"][0]["matches"][0].get("target").is_none());
        assert_eq!(doc["queries"][0]["matches"][1]["target"], "rg");
        assert_eq!(doc["queries"][1]["matches"].as_array().unwrap().len(), 0);
    }
}
