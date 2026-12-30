//! Reverse-dependency query handlers for `mortis why`:
//! - Default (`!args.all_packages`): strictly VDB-only (`< 50 ms`, never calls
//!   `load_repos()`), tracing installed reverse-dependency chains to `@world`
//! - Full-repo (`-a` / `--all`, replacing `equery d -a`): parallel scan across
//!   all configured repository ebuilds + installed VDB-only packages.

use std::fmt::Write as _;
use std::io::{self, Write};
use std::time::Instant;

use mortis_solver::{
    SolverConfig, WhyAllDependent, WhyAllEdge, WhyAllReport, WhyChain, WhyReport, WhyTarget, why,
    why_all,
};
use mortis_store::cache::{PortageHydrator, load_repos};
use mortis_store::vdb::load_vdb;

use super::card::default_repo_name;
use crate::args::{Verbosity, WhyArgs};
use crate::default_opts;
use crate::output::{Style, format_plan_error};
use crate::spinner::Spinner;
use crate::startup::join_loader;
use crate::wiring::load_portage_config;

/// Maximum grouped edge summaries shown inline per dependent in Normal mode.
const NORMAL_EDGE_CAP: usize = 2;

/// Maximum dependent rows shown in `mortis why -a` Normal mode before
/// suggesting `-v`.
const NORMAL_WHY_ALL_CAP: usize = 30;

/// Runs `mortis why [OPTIONS] <pkg>` (VDB-only by default; full-repo scan
/// under `-a` / `--all`).
pub(crate) fn run_why(mut args: WhyArgs, cfg: SolverConfig) -> Result<u8, String> {
    let t0 = Instant::now();
    let config = load_portage_config(&cfg)?;
    default_opts::apply_display_defaults(
        &config,
        &mut args.verbosity,
        &mut args.color,
        &args.explicit,
    );

    if args.all_packages {
        return run_why_all(args, config, t0);
    }

    let vdb = load_vdb(&config.eroot()).map_err(|e| format!("vdb: {e}"))?;
    let mut report = why(&config, &vdb, &args.target).map_err(format_plan_error)?;
    report.elapsed_ms = t0.elapsed().as_millis() as u64;

    if args.json {
        let text = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
        let _ = writeln!(io::stdout().lock(), "{text}");
        return Ok(0);
    }

    let rendered = format_why(&report, args.verbosity, Style::for_stdout(args.color));
    let _ = write!(io::stdout().lock(), "{rendered}");
    Ok(0)
}

fn run_why_all(
    args: WhyArgs,
    config: mortis_store::config::PortageConfig,
    t0: Instant,
) -> Result<u8, String> {
    let mut spin = Spinner::start(
        "Scanning repository dependencies...",
        !args.json && args.verbosity != Verbosity::Quiet,
        args.color,
    );
    let eroot = config.eroot();
    let (mut repos, vdb) = std::thread::scope(|s| -> Result<_, String> {
        let hr = s.spawn(|| load_repos(&config));
        let hv = s.spawn(|| load_vdb(&eroot));
        let repos = join_loader(hr, "repo")?.map_err(|e| format!("repos: {e}"))?;
        let vdb = join_loader(hv, "vdb")?.map_err(|e| format!("vdb: {e}"))?;
        Ok((repos, vdb))
    })?;
    if !vdb.by_cpn.is_empty() && repos.has_md5_entries() {
        let vdb_cpns: Vec<_> = vdb.by_cpn.keys().cloned().collect();
        repos.refresh_stale_ebuilds_for_cpns(&config, &vdb_cpns, &PortageHydrator);
    }
    let res = why_all(&config, &repos, &vdb, &args.target).map_err(format_plan_error);
    spin.stop();
    let mut report = res?;
    report.elapsed_ms = t0.elapsed().as_millis() as u64;

    if args.json {
        let text = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
        let _ = writeln!(io::stdout().lock(), "{text}");
        return Ok(0);
    }

    let default_repo = default_repo_name(&config);
    let rendered = format_why_all(
        &report,
        &default_repo,
        args.verbosity,
        Style::for_stdout(args.color),
    );
    let _ = write!(io::stdout().lock(), "{rendered}");
    Ok(0)
}

// ---------------------------------------------------------------------------
// VDB-only `mortis why` rendering
// ---------------------------------------------------------------------------

fn format_why(report: &WhyReport, verbosity: Verbosity, style: Style) -> String {
    let mut out = String::new();
    for w in &report.warnings {
        let _ = writeln!(out, "{} {w}", style.paint("33;1", "!!!"));
    }
    if verbosity == Verbosity::Quiet {
        for t in &report.targets {
            if !t.protected {
                let _ = writeln!(out, "{}: not in @world", t.cpv);
                continue;
            }
            for c in &t.chains {
                let mut parts = vec![t.cpv.clone()];
                parts.extend(c.nodes.iter().map(|n| n.cpv.clone()));
                parts.push(c.root.to_string());
                let _ = writeln!(out, "{}", parts.join(" <- "));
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
    let footer = format!("Checked in {} ms (VDB-only)", report.elapsed_ms);
    let _ = writeln!(out, "\n{}", style.paint("2", &footer));
    out
}

fn render_why_target(t: &WhyTarget, verbosity: Verbosity, style: Style, out: &mut String) {
    out.push_str(&style.paint(if t.protected { "32;1" } else { "33;1" }, &t.cpv));
    if !t.slot.is_empty() {
        out.push_str(&style.paint("2", &format!(":{}", t.slot)));
    }
    if !t.repo.is_empty() {
        out.push_str(&style.paint("2", &format!("::{}", t.repo)));
    }
    out.push('\n');
    if !t.description.is_empty() {
        let _ = writeln!(out, "  {}", style.paint("2", &t.description));
    }
    if !t.protected {
        let _ = writeln!(
            out,
            "  {} Not pulled in by @world (removable via `mortis prune`).",
            style.paint("33;1", "->")
        );
        return;
    }
    for (ci, chain) in t.chains.iter().enumerate() {
        render_why_chain(chain, ci + 1 == t.chains.len(), verbosity, style, out);
    }
    if t.truncated {
        let _ = writeln!(
            out,
            "  {}",
            style.paint("2", "(additional reverse-dependency chains omitted)")
        );
    }
}

fn render_why_chain(
    chain: &WhyChain,
    is_last: bool,
    verbosity: Verbosity,
    style: Style,
    out: &mut String,
) {
    let root = style.paint("36;1", &chain.root.to_string());
    let ratom = style.paint("2", &format!("({})", chain.root_atom));
    if chain.nodes.is_empty() {
        let br = style.paint("2", if is_last { "└─ " } else { "├─ " });
        let _ = writeln!(out, "  {br}{root} {ratom}");
        return;
    }
    let mut indent = "  ".to_owned();
    for (ni, node) in chain.nodes.iter().enumerate() {
        let first_mid = ni == 0 && !is_last;
        let br = style.paint("2", if first_mid { "├─ " } else { "└─ " });
        let dep = (verbosity == Verbosity::Verbose)
            .then_some(node.dep_class.as_deref())
            .flatten()
            .map(|c| format!(" {}", style.paint("33", &format!("[{c}]"))))
            .unwrap_or_default();
        let _ = writeln!(
            out,
            "{indent}{br}required by {} {}{dep}",
            style.paint("32", &node.cpv),
            style.paint("2", &format!("({})", node.atom))
        );
        if first_mid {
            indent.push_str(&style.paint("2", "│  "));
        } else {
            indent.push_str("   ");
        }
    }
    let _ = writeln!(out, "{indent}{}{root} {ratom}", style.paint("2", "└─ "));
}

// ---------------------------------------------------------------------------
// Full-repository `mortis why -a` / `--all` rendering
// ---------------------------------------------------------------------------

fn format_why_all(
    report: &WhyAllReport,
    default_repo: &str,
    verbosity: Verbosity,
    style: Style,
) -> String {
    let mut out = String::new();
    if verbosity == Verbosity::Quiet {
        for dep in &report.dependents {
            let _ = writeln!(out, "{}", dep.cpn);
        }
        return out;
    }

    let status_badge = if report.installed_versions.is_empty() {
        style.paint("2", "[not installed]")
    } else {
        let prefix = format!("{}-", report.target_cpn);
        let versions: Vec<&str> = report
            .installed_versions
            .iter()
            .map(|v| v.strip_prefix(&prefix).unwrap_or(v.as_str()))
            .collect();
        style.paint("32;1", &format!("[installed {}]", versions.join(", ")))
    };

    let _ = writeln!(
        out,
        "{}  {} {status_badge}",
        style.paint("32;1", "*"),
        style.paint("32;1", &report.target_cpn)
    );

    if report.dependents.is_empty() {
        let _ = writeln!(
            out,
            "No packages in configured repositories depend on {}.",
            report.target_cpn
        );
    } else {
        let mut ordered: Vec<&WhyAllDependent> = report.dependents.iter().collect();
        ordered.sort_by(|a, b| {
            b.installed
                .cmp(&a.installed)
                .then_with(|| a.cpn.cmp(&b.cpn))
        });
        let shown = if verbosity == Verbosity::Normal {
            ordered.len().min(NORMAL_WHY_ALL_CAP)
        } else {
            ordered.len()
        };
        for dep in &ordered[..shown] {
            render_why_all_dependent(dep, default_repo, verbosity, style, &mut out);
        }
        if shown < ordered.len() {
            let _ = writeln!(
                out,
                "  {}",
                style.paint(
                    "2",
                    &format!(
                        "... and {} more (use -v to show all)",
                        ordered.len() - shown
                    )
                )
            );
        }
    }

    let installed_count = report.dependents.iter().filter(|d| d.installed).count();
    let noun = if report.dependents.len() == 1 {
        "reverse dependency"
    } else {
        "reverse dependencies"
    };
    let footer = format!(
        "Found {} {noun} ({installed_count} installed) in {} ms",
        report.dependents.len(),
        report.elapsed_ms
    );
    let _ = writeln!(out, "\n{}", style.paint("2", &footer));
    out
}

fn render_why_all_dependent(
    dep: &WhyAllDependent,
    default_repo: &str,
    verbosity: Verbosity,
    style: Style,
    out: &mut String,
) {
    let marker = if dep.installed {
        style.paint("32;1", "[I]")
    } else {
        style.paint("2", "[ ]")
    };
    let cpv_color = if dep.installed { "32;1" } else { "32" };
    let _ = write!(out, "  {marker} {}", style.paint(cpv_color, &dep.cpv));
    if !dep.repo.is_empty() && dep.repo != default_repo {
        out.push_str(&style.paint("2", &format!("::{}", dep.repo)));
    }

    if verbosity == Verbosity::Verbose {
        let ver_noun = if dep.matching_versions == 1 {
            "matching version"
        } else {
            "matching versions"
        };
        let _ = writeln!(
            out,
            " {}",
            style.paint("2", &format!("({} {ver_noun})", dep.matching_versions))
        );
        for edge in &dep.edges {
            render_why_all_edge_verbose(edge, style, out);
        }
    } else {
        let summary = summarize_why_all_edges(&dep.edges);
        if !summary.is_empty() {
            let _ = write!(out, " {}", style.paint("2", &format!("({summary})")));
        }
        out.push('\n');
    }
}

fn render_why_all_edge_verbose(edge: &WhyAllEdge, style: Style, out: &mut String) {
    let cls = style.paint("33", &edge.dep_class);
    if edge.use_conditions.is_empty() {
        let _ = writeln!(out, "      {cls}: {}", edge.atom);
    } else {
        let conds = style.paint("36", &edge.use_conditions.join(" "));
        let _ = writeln!(out, "      {cls}: {conds} {}", edge.atom);
    }
}

fn summarize_why_all_edges(edges: &[WhyAllEdge]) -> String {
    let mut groups: Vec<(Vec<&str>, &[String], &str)> = Vec::new();
    for edge in edges {
        if let Some(existing) = groups.iter_mut().find(|(_, conds, atom)| {
            *conds == edge.use_conditions.as_slice() && *atom == edge.atom.as_str()
        }) {
            if !existing.0.contains(&edge.dep_class.as_str()) {
                existing.0.push(edge.dep_class.as_str());
            }
        } else {
            groups.push((
                vec![edge.dep_class.as_str()],
                edge.use_conditions.as_slice(),
                edge.atom.as_str(),
            ));
        }
    }
    let mut parts: Vec<String> = groups
        .iter()
        .take(NORMAL_EDGE_CAP)
        .map(|(classes, conds, atom)| {
            let cls = classes.join("/");
            if conds.is_empty() {
                format!("{cls}: {atom}")
            } else {
                format!("{cls}: {} {atom}", conds.join(" "))
            }
        })
        .collect();
    if groups.len() > NORMAL_EDGE_CAP {
        parts.push(format!("+{} more", groups.len() - NORMAL_EDGE_CAP));
    }
    parts.join("; ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_why_all_report() -> WhyAllReport {
        WhyAllReport {
            target: "pcre2".into(),
            target_cpn: "dev-libs/pcre2".into(),
            installed_versions: vec!["dev-libs/pcre2-10.45".into()],
            dependents: vec![
                WhyAllDependent {
                    cpn: "net-misc/curl".into(),
                    cpv: "net-misc/curl-8.10.0".into(),
                    repo: "gentoo".into(),
                    installed: false,
                    matching_versions: 1,
                    edges: vec![WhyAllEdge {
                        dep_class: "RDEPEND".into(),
                        atom: ">=dev-libs/pcre2-10.42".into(),
                        use_conditions: vec!["ssl?".into(), "!minimal?".into()],
                    }],
                },
                WhyAllDependent {
                    cpn: "sys-apps/ripgrep".into(),
                    cpv: "sys-apps/ripgrep-14.1.1".into(),
                    repo: "overlay".into(),
                    installed: true,
                    matching_versions: 3,
                    edges: vec![
                        WhyAllEdge {
                            dep_class: "RDEPEND".into(),
                            atom: ">=dev-libs/pcre2-10.40".into(),
                            use_conditions: Vec::new(),
                        },
                        WhyAllEdge {
                            dep_class: "DEPEND".into(),
                            atom: ">=dev-libs/pcre2-10.40".into(),
                            use_conditions: Vec::new(),
                        },
                        WhyAllEdge {
                            dep_class: "BDEPEND".into(),
                            atom: "dev-libs/pcre2".into(),
                            use_conditions: vec!["test?".into()],
                        },
                    ],
                },
            ],
            elapsed_ms: 12,
        }
    }

    #[test]
    fn why_all_renders_normal_verbose_quiet_empty_and_ansi_cleanly() {
        let report = sample_why_all_report();

        let normal = format_why_all(&report, "gentoo", Verbosity::Normal, Style::new(false));
        assert!(!normal.contains('\x1b'));
        assert!(normal.contains("*  dev-libs/pcre2 [installed 10.45]"));
        let rg_line = "  [I] sys-apps/ripgrep-14.1.1::overlay (RDEPEND/DEPEND: >=dev-libs/pcre2-10.40; BDEPEND: test? dev-libs/pcre2)";
        let curl_line =
            "  [ ] net-misc/curl-8.10.0 (RDEPEND: ssl? !minimal? >=dev-libs/pcre2-10.42)";
        assert!(normal.contains(rg_line));
        assert!(normal.contains(curl_line));
        assert!(
            normal.find(rg_line).unwrap() < normal.find(curl_line).unwrap(),
            "installed [I] must precede uninstalled [ ] in Normal mode:\n{normal}"
        );
        assert!(normal.contains("Found 2 reverse dependencies (1 installed) in 12 ms"));

        let verbose = format_why_all(&report, "gentoo", Verbosity::Verbose, Style::new(false));
        let rg_v = "  [I] sys-apps/ripgrep-14.1.1::overlay (3 matching versions)";
        let curl_v = "  [ ] net-misc/curl-8.10.0 (1 matching version)";
        assert!(verbose.contains(rg_v));
        assert!(verbose.contains(curl_v));
        assert!(
            verbose.find(rg_v).unwrap() < verbose.find(curl_v).unwrap(),
            "installed [I] must precede uninstalled [ ] in -v mode:\n{verbose}"
        );
        assert!(verbose.contains("      RDEPEND: >=dev-libs/pcre2-10.40"));
        assert!(verbose.contains("      DEPEND: >=dev-libs/pcre2-10.40"));
        assert!(verbose.contains("      BDEPEND: test? dev-libs/pcre2"));

        let quiet = format_why_all(&report, "gentoo", Verbosity::Quiet, Style::new(false));
        assert_eq!(quiet, "net-misc/curl\nsys-apps/ripgrep\n");

        let colored = format_why_all(&report, "gentoo", Verbosity::Normal, Style::new(true));
        assert!(colored.contains("\x1b[32;1m[I]\x1b[0m"));
        assert!(colored.contains("\x1b[2m[ ]\x1b[0m"));

        let empty = WhyAllReport {
            target: "app-misc/lonely".into(),
            target_cpn: "app-misc/lonely".into(),
            installed_versions: Vec::new(),
            dependents: Vec::new(),
            elapsed_ms: 4,
        };
        let empty_out = format_why_all(&empty, "gentoo", Verbosity::Normal, Style::new(false));
        assert!(empty_out.contains("*  app-misc/lonely [not installed]"));
        assert!(
            empty_out.contains("No packages in configured repositories depend on app-misc/lonely.")
        );
        assert!(empty_out.contains("Found 0 reverse dependencies (0 installed) in 4 ms"));
        assert_eq!(
            format_why_all(&empty, "gentoo", Verbosity::Quiet, Style::new(false)),
            ""
        );
    }

    #[test]
    fn why_all_caps_normal_mode_at_30_with_installed_first_and_never_caps_verbose_or_quiet() {
        let dependents: Vec<WhyAllDependent> = (0..35usize)
            .map(|i| WhyAllDependent {
                cpn: format!("app-misc/pkg-{i:02}"),
                cpv: format!("app-misc/pkg-{i:02}-1.0"),
                repo: "gentoo".into(),
                installed: i >= 33, // last two alphabetically are installed
                matching_versions: 1,
                edges: vec![WhyAllEdge {
                    dep_class: "RDEPEND".into(),
                    atom: "dev-libs/core".into(),
                    use_conditions: Vec::new(),
                }],
            })
            .collect();
        let report = WhyAllReport {
            target: "core".into(),
            target_cpn: "dev-libs/core".into(),
            installed_versions: vec!["dev-libs/core-1.0".into()],
            dependents,
            elapsed_ms: 5,
        };

        let normal = format_why_all(&report, "gentoo", Verbosity::Normal, Style::new(false));
        assert!(normal.contains("  [I] app-misc/pkg-33-1.0"));
        assert!(normal.contains("  [I] app-misc/pkg-34-1.0"));
        assert!(normal.contains("  [ ] app-misc/pkg-27-1.0"));
        assert!(!normal.contains("app-misc/pkg-28-1.0"));
        assert!(normal.contains("  ... and 5 more (use -v to show all)"));
        assert!(normal.contains("Found 35 reverse dependencies (2 installed) in 5 ms"));

        let verbose = format_why_all(&report, "gentoo", Verbosity::Verbose, Style::new(false));
        assert!(verbose.contains("  [ ] app-misc/pkg-32-1.0"));
        assert!(!verbose.contains("use -v to show all"));

        let quiet = format_why_all(&report, "gentoo", Verbosity::Quiet, Style::new(false));
        assert_eq!(quiet.lines().count(), 35);
        assert_eq!(quiet.lines().next(), Some("app-misc/pkg-00"));
        assert_eq!(quiet.lines().last(), Some("app-misc/pkg-34"));
    }
}
