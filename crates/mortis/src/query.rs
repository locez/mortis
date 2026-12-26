//! Pure-Rust read-only query subcommands:
//! - `mortis search` / `-s` / `-S`: ranked fuzzy package search (`< 50 ms` on VDB,
//!   parallel md5-cache scan across all repos)
//! - `mortis why`: strictly VDB-only (`< 50 ms`, never calls `load_repos()`)
//!   reverse-dependency tracer up to `@selected`/`@system`/`@profile`/`@<set>`
//! - `mortis show`: instant package card (VDB + repos + binpkgs + `UseEvaluator`,
//!   no SAT solve)

#[path = "query_show.rs"]
mod show;

pub(crate) use show::run_show;

use std::io::{self, Write};
use std::time::Instant;

use mortis_solver::{SolverConfig, WhyChain, WhyReport, WhyTarget, why};
use mortis_store::cache::{RepoIndex, RepoPkg, load_repos_summary};
use mortis_store::config::PortageConfig;
use mortis_store::fuzzy::{MatchTier, match_tier, suggest_cpns};
use mortis_store::packages::{BinpkgIndex, load_binpkgs};
use mortis_store::use_eval::{PkgMeta, UseEvaluator};
use mortis_store::vdb::{VdbShallowIndex, load_vdb, load_vdb_names};
use serde_json::json;

use crate::args::{SearchArgs, SearchScope, Verbosity, WhyArgs};
use crate::default_opts;
use crate::output::{Style, format_plan_error};
use crate::spinner::Spinner;
use crate::wiring::load_portage_config;

// ---------------------------------------------------------------------------
// mortis search / -s / -S
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct SearchHit {
    cpn: String,
    pkg_name: String,
    desc_only: bool,
    tier: u8,
    installed: Vec<String>,
    latest: Option<String>,
    repo: String,
    has_binpkg: bool,
    description: String,
}

/// Runs `mortis search` / `mortis -s` / `mortis -S`.
pub(crate) fn run_search(mut args: SearchArgs, cfg: SolverConfig) -> Result<u8, String> {
    let t0 = Instant::now();
    let config = load_portage_config(&cfg)?;
    default_opts::apply_display_defaults(
        &config,
        &mut args.verbosity,
        &mut args.color,
        &args.explicit,
    );

    let mut spin = Spinner::start(
        "Searching repositories...",
        !args.installed_only && !args.json && args.verbosity != Verbosity::Quiet,
        args.color,
    );
    let (repos, vdb, binpkgs) = if args.installed_only {
        let (vdb_res, bin_res) = std::thread::scope(|s| {
            let hv = s.spawn(|| load_vdb_names(&config.root));
            let hb = s.spawn(|| load_binpkgs(&config));
            (
                hv.join().expect("vdb thread panicked"),
                hb.join().expect("binpkg thread panicked"),
            )
        });
        (
            RepoIndex::default(),
            vdb_res.map_err(|e| format!("vdb: {e}"))?,
            bin_res.map_err(|e| format!("binpkgs: {e}"))?,
        )
    } else {
        let (repos_res, vdb_res, bin_res) = std::thread::scope(|s| {
            let hr = s.spawn(|| load_repos_summary(&config));
            let hv = s.spawn(|| load_vdb_names(&config.root));
            let hb = s.spawn(|| load_binpkgs(&config));
            (
                hr.join().expect("repo thread panicked"),
                hv.join().expect("vdb thread panicked"),
                hb.join().expect("binpkg thread panicked"),
            )
        });
        (
            repos_res.map_err(|e| format!("repos: {e}"))?,
            vdb_res.map_err(|e| format!("vdb: {e}"))?,
            bin_res.map_err(|e| format!("binpkgs: {e}"))?,
        )
    };
    spin.stop();

    let hits = collect_search_hits(&config, &repos, &vdb, &binpkgs, &args);
    let elapsed_ms = t0.elapsed().as_millis() as u64;
    let query_display = args.queries.join(" ");

    if args.json {
        let scope_str = match args.scope {
            SearchScope::NameAndDesc => "name_and_desc",
            SearchScope::NameOnly => "name_only",
        };
        let results: Vec<_> = hits
            .iter()
            .map(|h| {
                json!({
                    "cpn": h.cpn,
                    "installed": h.installed,
                    "latest": h.latest,
                    "repo": h.repo,
                    "binpkg": h.has_binpkg,
                    "description": h.description,
                })
            })
            .collect();
        let doc = json!({
            "query": query_display,
            "scope": scope_str,
            "installed_only": args.installed_only,
            "count": results.len(),
            "elapsed_ms": elapsed_ms,
            "results": results,
        });
        let text = serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?;
        let _ = writeln!(io::stdout().lock(), "{text}");
        return Ok(0);
    }

    let suggestions = if hits.is_empty() && !query_display.is_empty() {
        let candidates = vdb
            .by_cpn
            .keys()
            .chain(repos.by_cpn.keys())
            .chain(repos.uncached_by_cpn.keys());
        suggest_cpns(&query_display, candidates, 3)
            .into_iter()
            .map(ToString::to_string)
            .collect()
    } else {
        Vec::new()
    };

    let default_repo = default_repo_name(&config);
    let style = Style::for_stdout(args.color);
    let rendered = format_search(
        &hits,
        &query_display,
        &default_repo,
        &suggestions,
        elapsed_ms,
        args.verbosity,
        style,
    );
    let _ = write!(io::stdout().lock(), "{rendered}");
    Ok(0)
}

fn default_repo_name(config: &PortageConfig) -> String {
    if !config.main_repo.is_empty() {
        config.main_repo.clone()
    } else {
        config
            .repos
            .first()
            .map(|r| r.name.clone())
            .unwrap_or_default()
    }
}

fn match_search_terms(
    cpn: &str,
    pkg_name: &str,
    description: &str,
    queries: &[String],
    scope: SearchScope,
) -> Option<(bool, u8)> {
    if queries.is_empty() {
        return Some((false, 0));
    }
    let mut any_desc_only = false;
    let mut worst_tier = 0u8;
    for q in queries {
        let name_tier = if q.contains('/') {
            match_tier(cpn, q)
        } else {
            match_tier(pkg_name, q)
                .or_else(|| match_tier(cpn, q).filter(|&t| t != MatchTier::Subsequence))
        };
        if let Some(t) = name_tier {
            worst_tier = worst_tier.max(t.as_u8());
            continue;
        }
        if scope == SearchScope::NameAndDesc && !description.is_empty() {
            // Avoid noisy subsequence matches across prose descriptions.
            if let Some(t) = match_tier(description, q).filter(|&t| t != MatchTier::Subsequence) {
                any_desc_only = true;
                worst_tier = worst_tier.max(t.as_u8());
                continue;
            }
        }
        return None;
    }
    Some((any_desc_only, worst_tier))
}

struct PreparedQuery<'a> {
    raw: &'a str,
    lower: Vec<u8>,
    has_slash: bool,
}

fn contains_ascii_ci(haystack: &str, needle_lower: &[u8]) -> bool {
    let Some(&first) = needle_lower.first() else {
        return true;
    };
    let hb = haystack.as_bytes();
    if needle_lower.len() > hb.len() {
        return false;
    }
    let upper_first = first.to_ascii_uppercase();
    let last_start = hb.len() - needle_lower.len();
    let rest = &needle_lower[1..];
    for i in 0..=last_start {
        let b = hb[i];
        if (b == first || b == upper_first)
            && hb[i + 1..i + 1 + rest.len()]
                .iter()
                .zip(rest)
                .all(|(&h, &n)| h.to_ascii_lowercase() == n)
        {
            return true;
        }
    }
    false
}

fn collect_search_hits(
    config: &PortageConfig,
    repos: &RepoIndex,
    vdb: &VdbShallowIndex,
    binpkgs: &BinpkgIndex,
    args: &SearchArgs,
) -> Vec<SearchHit> {
    let prepared: Vec<PreparedQuery<'_>> = args
        .queries
        .iter()
        .map(|q| PreparedQuery {
            raw: q.as_str(),
            lower: q.bytes().map(|b| b.to_ascii_lowercase()).collect(),
            has_slash: q.contains('/'),
        })
        .collect();

    let mut eval: Option<UseEvaluator> = None;
    let mut hits = Vec::new();
    let mut cpn_buf = String::with_capacity(64);
    let mut unmatched = Vec::with_capacity(prepared.len());

    let mut visit = |cpn| {
        let inst_cpvs = vdb.get(cpn);
        cpn_buf.clear();
        cpn_buf.push_str(&cpn.category);
        cpn_buf.push('/');
        cpn_buf.push_str(&cpn.package);

        let highest_inst = inst_cpvs.last();
        let mut prefilter_vdb_meta: Option<(String, String)> = None;

        // Stage 1: Filter BEFORE mask/keyword evaluation, version sorting, or
        // VDB metadata file reads.
        if !prepared.is_empty() {
            unmatched.clear();
            for (qi, pq) in prepared.iter().enumerate() {
                let name_hit = if pq.has_slash {
                    match_tier(&cpn_buf, pq.raw).is_some()
                } else {
                    match_tier(&cpn.package, pq.raw).is_some()
                        || contains_ascii_ci(&cpn_buf, &pq.lower)
                };
                if !name_hit {
                    if args.scope == SearchScope::NameOnly {
                        return;
                    }
                    unmatched.push(qi);
                }
            }

            if !unmatched.is_empty() {
                let desc_matches_all = |desc: &str| {
                    !desc.is_empty()
                        && unmatched
                            .iter()
                            .all(|&qi| contains_ascii_ci(desc, &prepared[qi].lower))
                };

                let mut saw_repo_pkg = false;
                let mut any_empty_repo_desc = false;
                let mut desc_matched = false;
                let mut prev_desc: Option<&str> = None;
                for rp in repos.get(cpn) {
                    saw_repo_pkg = true;
                    let d = rp.description.as_str();
                    if d.is_empty() {
                        any_empty_repo_desc = true;
                        continue;
                    }
                    if prev_desc == Some(d) {
                        continue;
                    }
                    prev_desc = Some(d);
                    if desc_matches_all(d) {
                        desc_matched = true;
                        break;
                    }
                }

                if !desc_matched {
                    let can_use_vdb_desc = !saw_repo_pkg || any_empty_repo_desc;
                    if can_use_vdb_desc && let Some(cpv) = highest_inst {
                        let meta = vdb.read_repo_and_description(cpv);
                        let ok = desc_matches_all(&meta.1);
                        prefilter_vdb_meta = Some(meta);
                        if !ok {
                            return;
                        }
                    } else {
                        return;
                    }
                }
            }
        }

        // Stage 2: Exact mask/keywords/version selection and final match/rank
        // verification ONLY for surviving candidates.
        let take_vdb_meta = || -> (String, String) {
            prefilter_vdb_meta.unwrap_or_else(|| {
                highest_inst
                    .map(|cpv| vdb.read_repo_and_description(cpv))
                    .unwrap_or_default()
            })
        };

        let mut repo_pkgs: Vec<&RepoPkg> = repos.get(cpn).collect();
        repo_pkgs.sort_by(|a, b| b.cpv.cmp(&a.cpv).then_with(|| a.repo.cmp(&b.repo)));
        let best_repo = if repo_pkgs.is_empty() {
            None
        } else {
            let eval = eval.get_or_insert_with(|| UseEvaluator::new(config));
            repo_pkgs
                .iter()
                .copied()
                .find(|p| {
                    let meta = PkgMeta::from(*p);
                    eval.check_mask(&meta).is_none() && eval.check_keywords(&meta).is_ok()
                })
                .or_else(|| repo_pkgs.first().copied())
        };

        let best_uncached = repos.uncached_by_cpn.get(cpn).and_then(|u| {
            u.iter()
                .max_by(|a, b| a.cpv.cmp(&b.cpv).then_with(|| b.repo.cmp(&a.repo)))
        });

        let (latest, repo, description) = if let Some(rp) = best_repo {
            let desc = if !rp.description.is_empty() {
                rp.description.clone()
            } else if highest_inst.is_some() {
                take_vdb_meta().1
            } else {
                String::new()
            };
            (Some(rp.cpv.version.to_string()), rp.repo.clone(), desc)
        } else if let Some(u) = best_uncached {
            let desc = if highest_inst.is_some() {
                take_vdb_meta().1
            } else {
                String::new()
            };
            (Some(u.cpv.version.to_string()), u.repo.clone(), desc)
        } else if let Some(vp_cpv) = highest_inst {
            let (vdb_repo, vdb_desc) = take_vdb_meta();
            (Some(vp_cpv.version.to_string()), vdb_repo, vdb_desc)
        } else {
            return;
        };

        let Some((desc_only, tier)) = match_search_terms(
            &cpn_buf,
            &cpn.package,
            &description,
            &args.queries,
            args.scope,
        ) else {
            return;
        };

        let installed: Vec<String> = inst_cpvs
            .iter()
            .rev()
            .map(|cpv| cpv.version.to_string())
            .collect();

        hits.push(SearchHit {
            cpn: cpn_buf.clone(),
            pkg_name: cpn.package.clone(),
            desc_only,
            tier,
            installed,
            latest,
            repo,
            has_binpkg: binpkgs.by_cpn.contains_key(cpn),
            description,
        });
    };

    if args.installed_only {
        for cpn in vdb.by_cpn.keys() {
            visit(cpn);
        }
    } else {
        for cpn in repos.by_cpn.keys() {
            visit(cpn);
        }
        for cpn in repos.uncached_by_cpn.keys() {
            if !repos.by_cpn.contains_key(cpn) {
                visit(cpn);
            }
        }
        for cpn in vdb.by_cpn.keys() {
            if !repos.by_cpn.contains_key(cpn) && !repos.uncached_by_cpn.contains_key(cpn) {
                visit(cpn);
            }
        }
    }

    hits.sort_by(|a, b| {
        (a.desc_only, a.tier, a.pkg_name.len(), &a.cpn).cmp(&(
            b.desc_only,
            b.tier,
            b.pkg_name.len(),
            &b.cpn,
        ))
    });
    hits
}

fn format_search(
    hits: &[SearchHit],
    query: &str,
    default_repo: &str,
    suggestions: &[String],
    elapsed_ms: u64,
    verbosity: Verbosity,
    style: Style,
) -> String {
    if verbosity == Verbosity::Quiet {
        let mut out = String::new();
        for h in hits {
            out.push_str(&h.cpn);
            out.push('\n');
        }
        return out;
    }

    let mut out = String::new();
    if hits.is_empty() {
        if query.is_empty() {
            out.push_str("No installed packages found.\n");
        } else {
            out.push_str(&format!("No packages matching '{query}'.\n"));
        }
        if !suggestions.is_empty() {
            out.push_str(&format!(
                "{} did you mean: {}?\n",
                style.paint("36;1", "hint:"),
                suggestions.join(", ")
            ));
        }
        return out;
    }

    for h in hits {
        let star = style.paint("32;1", "*");
        let name_color = if h.installed.is_empty() { "32" } else { "32;1" };
        let mut header = format!("{star}  {}", style.paint(name_color, &h.cpn));
        if !h.repo.is_empty() && h.repo != default_repo {
            header.push_str(&style.paint("2", &format!("::{}", h.repo)));
        }
        match (h.installed.first(), h.latest.as_deref()) {
            (Some(inst), Some(lat)) if inst == lat && h.installed.len() == 1 => {
                header.push_str(&format!(
                    " {}",
                    style.paint("32;1", &format!("[installed {inst}]"))
                ));
            }
            (Some(_), Some(lat)) => {
                let inst_list = h.installed.join(", ");
                header.push_str(&format!(
                    " {} {}",
                    style.paint("32;1", &format!("[installed {inst_list}]")),
                    style.paint("36", &format!("latest {lat}"))
                ));
            }
            (Some(_), None) => {
                let inst_list = h.installed.join(", ");
                header.push_str(&format!(
                    " {}",
                    style.paint("32;1", &format!("[installed {inst_list}]"))
                ));
            }
            (None, Some(lat)) => {
                header.push_str(&format!(" {}", style.paint("36", lat)));
            }
            (None, None) => {}
        }
        if h.has_binpkg {
            header.push_str(&format!(" {}", style.paint("35;1", "[bin]")));
        }
        out.push_str(&header);
        out.push('\n');
        if !h.description.is_empty() {
            let one_line = h.description.lines().next().unwrap_or("").trim();
            if !one_line.is_empty() {
                out.push_str(&format!("     {}\n", style.paint("2", one_line)));
            }
        }
    }

    let noun = if hits.len() == 1 {
        "package"
    } else {
        "packages"
    };
    out.push_str(&format!(
        "\n{}\n",
        style.paint(
            "2",
            &format!("Found {} matching {noun} in {elapsed_ms} ms", hits.len()),
        )
    ));
    out
}

// ---------------------------------------------------------------------------
// mortis why (strictly VDB-only, NEVER loads repos)
// ---------------------------------------------------------------------------

/// Runs `mortis why <pkg>` strictly against `PortageConfig` + VDB (`< 50 ms`).
pub(crate) fn run_why(mut args: WhyArgs, cfg: SolverConfig) -> Result<u8, String> {
    let t0 = Instant::now();
    let config = load_portage_config(&cfg)?;
    default_opts::apply_display_defaults(
        &config,
        &mut args.verbosity,
        &mut args.color,
        &args.explicit,
    );
    let vdb = load_vdb(&config.root).map_err(|e| format!("vdb: {e}"))?;
    let mut report = why(&config, &vdb, &args.target).map_err(format_plan_error)?;
    report.elapsed_ms = t0.elapsed().as_millis() as u64;

    if args.json {
        let text = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
        let _ = writeln!(io::stdout().lock(), "{text}");
        return Ok(0);
    }

    let style = Style::for_stdout(args.color);
    let rendered = format_why(&report, args.verbosity, style);
    let _ = write!(io::stdout().lock(), "{rendered}");
    Ok(0)
}

fn format_why(report: &WhyReport, verbosity: Verbosity, style: Style) -> String {
    let mut out = String::new();
    for w in &report.warnings {
        out.push_str(&format!("{} {w}\n", style.paint("33;1", "!!!")));
    }
    if verbosity == Verbosity::Quiet {
        for t in &report.targets {
            if !t.protected {
                out.push_str(&format!("{}: not in @world\n", t.cpv));
                continue;
            }
            for c in &t.chains {
                let mut parts = vec![t.cpv.clone()];
                for node in &c.nodes {
                    parts.push(node.cpv.clone());
                }
                parts.push(c.root.to_string());
                out.push_str(&parts.join(" <- "));
                out.push('\n');
            }
        }
        return out;
    }

    for (idx, t) in report.targets.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        render_why_target(t, verbosity, style, &mut out);
    }
    out.push_str(&format!(
        "\n{}\n",
        style.paint(
            "2",
            &format!("Checked in {} ms (VDB-only)", report.elapsed_ms),
        )
    ));
    out
}

fn render_why_target(t: &WhyTarget, verbosity: Verbosity, style: Style, out: &mut String) {
    let header_color = if t.protected { "32;1" } else { "33;1" };
    let mut header = style.paint(header_color, &t.cpv);
    if !t.slot.is_empty() {
        header.push_str(&style.paint("2", &format!(":{}", t.slot)));
    }
    if !t.repo.is_empty() {
        header.push_str(&style.paint("2", &format!("::{}", t.repo)));
    }
    out.push_str(&header);
    out.push('\n');
    if !t.description.is_empty() {
        out.push_str(&format!("  {}\n", style.paint("2", &t.description)));
    }
    if !t.protected {
        out.push_str(&format!(
            "  {} Not pulled in by @world (removable via `mortis prune`).\n",
            style.paint("33;1", "->")
        ));
        return;
    }

    let total_chains = t.chains.len();
    for (ci, chain) in t.chains.iter().enumerate() {
        let is_last_chain = ci + 1 == total_chains;
        render_why_chain(chain, is_last_chain, verbosity, style, out);
    }
    if t.truncated {
        out.push_str(&format!(
            "  {}\n",
            style.paint("2", "(additional reverse-dependency chains omitted)")
        ));
    }
}

fn render_why_chain(
    chain: &WhyChain,
    is_last_chain: bool,
    verbosity: Verbosity,
    style: Style,
    out: &mut String,
) {
    if chain.nodes.is_empty() {
        let branch = if is_last_chain { "└─ " } else { "├─ " };
        let root_str = style.paint("36;1", &chain.root.to_string());
        out.push_str(&format!(
            "  {}{root_str} {}\n",
            style.paint("2", branch),
            style.paint("2", &format!("({})", chain.root_atom))
        ));
        return;
    }

    let mut indent = "  ".to_owned();
    for (ni, node) in chain.nodes.iter().enumerate() {
        let branch = if ni == 0 && !is_last_chain {
            "├─ "
        } else {
            "└─ "
        };
        let dep_tag = if verbosity == Verbosity::Verbose {
            node.dep_class
                .as_deref()
                .map(|c| format!(" {}", style.paint("33", &format!("[{c}]"))))
                .unwrap_or_default()
        } else {
            String::new()
        };
        out.push_str(&format!(
            "{indent}{}required by {} {}{dep_tag}\n",
            style.paint("2", branch),
            style.paint("32", &node.cpv),
            style.paint("2", &format!("({})", node.atom))
        ));
        if ni == 0 && !is_last_chain {
            indent.push_str(&style.paint("2", "│  "));
        } else {
            indent.push_str("   ");
        }
    }
    out.push_str(&format!(
        "{indent}{}{} {}\n",
        style.paint("2", "└─ "),
        style.paint("36;1", &chain.root.to_string()),
        style.paint("2", &format!("({})", chain.root_atom))
    ));
}

#[cfg(test)]
mod tests {
    use mortis_solver::{WhyNode, WhyRoot};

    use super::*;

    const PLAIN: Style = Style::new(false);

    #[test]
    fn search_ranks_name_matches_ahead_of_description_and_skips_desc_subsequence() {
        // Name exact -> tier 0, not desc_only.
        assert_eq!(
            match_search_terms(
                "sys-apps/ripgrep",
                "ripgrep",
                "Fast grep replacement",
                &["ripgrep".into()],
                SearchScope::NameAndDesc
            ),
            Some((false, 0))
        );
        // Description substring matches in NameAndDesc, rejected in NameOnly.
        assert_eq!(
            match_search_terms(
                "app-misc/demo",
                "demo",
                "Search tool combining ag and grep",
                &["combining".into()],
                SearchScope::NameAndDesc
            ),
            Some((true, 2))
        );
        assert_eq!(
            match_search_terms(
                "app-misc/demo",
                "demo",
                "Search tool combining ag and grep",
                &["combining".into()],
                SearchScope::NameOnly
            ),
            None
        );
        // Random subsequence in prose description must NOT match.
        assert_eq!(
            match_search_terms(
                "app-misc/demo",
                "demo",
                "Provides image manipulation",
                &["vim".into()],
                SearchScope::NameAndDesc
            ),
            None
        );
    }

    #[test]
    fn formats_search_and_why_in_plain_and_quiet_modes() {
        let hits = vec![SearchHit {
            cpn: "sys-apps/ripgrep".into(),
            pkg_name: "ripgrep".into(),
            desc_only: false,
            tier: 0,
            installed: vec!["14.1.1".into()],
            latest: Some("14.1.1".into()),
            repo: "overlay".into(),
            has_binpkg: true,
            description: "Line-oriented search tool".into(),
        }];
        let s_plain = format_search(&hits, "rip", "gentoo", &[], 12, Verbosity::Normal, PLAIN);
        assert!(
            s_plain.contains("sys-apps/ripgrep::overlay [installed 14.1.1] [bin]"),
            "{s_plain}"
        );
        assert!(s_plain.contains("Line-oriented search tool"), "{s_plain}");
        assert_eq!(
            format_search(&hits, "rip", "gentoo", &[], 12, Verbosity::Quiet, PLAIN),
            "sys-apps/ripgrep\n"
        );

        let report = WhyReport {
            query: "pcre2".into(),
            resolved_atom: "dev-libs/libpcre2".into(),
            targets: vec![WhyTarget {
                cpv: "dev-libs/libpcre2-10.45".into(),
                slot: "0/3".into(),
                repo: "gentoo".into(),
                description: "Perl-compatible regular expression library".into(),
                protected: true,
                direct_roots: Vec::new(),
                chains: vec![WhyChain {
                    root: WhyRoot::Selected,
                    root_atom: "sys-apps/ripgrep".into(),
                    nodes: vec![WhyNode {
                        cpv: "sys-apps/ripgrep-14.1.1".into(),
                        slot: "0".into(),
                        atom: "dev-libs/libpcre2:=".into(),
                        dep_class: Some("RDEPEND".into()),
                    }],
                }],
                truncated: false,
            }],
            warnings: Vec::new(),
            elapsed_ms: 8,
        };
        let w_verb = format_why(&report, Verbosity::Verbose, PLAIN);
        assert!(
            w_verb.contains("dev-libs/libpcre2-10.45:0/3::gentoo"),
            "{w_verb}"
        );
        assert!(
            w_verb.contains("required by sys-apps/ripgrep-14.1.1 (dev-libs/libpcre2:=) [RDEPEND]"),
            "{w_verb}"
        );
        assert!(w_verb.contains("@selected (sys-apps/ripgrep)"), "{w_verb}");
        assert!(w_verb.contains("VDB-only"), "{w_verb}");
    }
}
