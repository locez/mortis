//! `mortis deps [OPTIONS] <pkg>` forward dependency tree command handler
//! (replacing `equery g`).
//!
//! Loads configured repositories and installed VDB in parallel (skipping
//! binpkg index loading), evaluates effective USE flags via
//! [`mortis_solver::deps_tree`], and renders a clean box-drawing tree,
//! quiet deduplicated CPN list (`-q`), or structured JSON (`--json`).

use std::fmt::Write as _;
use std::io::{self, Write};
use std::time::Instant;

use mortis_solver::{
    DepsTreeNode, DepsTreeOptions, DepsTreeReport, SolverConfig, SolverData, deps_tree,
};
use mortis_store::cache::{PortageHydrator, load_repos};
use mortis_store::packages::BinpkgIndex;
use mortis_store::vdb::load_vdb;

use crate::args::{DepsArgs, Verbosity};
use crate::default_opts;
use crate::output::{Style, format_plan_error};
use crate::query::default_repo_name;
use crate::spinner::Spinner;
use crate::startup::join_loader;
use crate::wiring::load_portage_config;

/// Default tree recursion depth in Normal human mode when `--depth` is omitted.
const DEFAULT_NORMAL_DEPTH: usize = 2;

/// Maximum `|| ( ... )` alternatives shown inline in Normal mode.
const MAX_ANY_OF_ALTS_NORMAL: usize = 3;

/// Computes the effective `(max_depth, default_depth_applied)` pair for
/// `mortis deps`: explicit `--depth` always wins; Normal non-JSON defaults to
/// [`DEFAULT_NORMAL_DEPTH`]; `-v`, `-q`, and `--json` stay unlimited (`None`).
const fn effective_max_depth(
    explicit_depth: Option<usize>,
    json: bool,
    verbosity: Verbosity,
) -> (Option<usize>, bool) {
    if explicit_depth.is_some() {
        (explicit_depth, false)
    } else if !json && matches!(verbosity, Verbosity::Normal) {
        (Some(DEFAULT_NORMAL_DEPTH), true)
    } else {
        (None, false)
    }
}

/// Runs `mortis deps [OPTIONS] <pkg>` to display the forward dependency tree.
pub(crate) fn run_deps(mut args: DepsArgs, cfg: SolverConfig) -> Result<u8, String> {
    let t0 = Instant::now();
    let config = load_portage_config(&cfg)?;
    default_opts::apply_deps_defaults(
        &config,
        &mut args.with_bdeps,
        &mut args.verbosity,
        &mut args.color,
        &args.explicit,
    );

    let mut spin = Spinner::start(
        "Loading repositories...",
        !args.json && args.verbosity != Verbosity::Quiet,
        args.color,
    );
    let eroot = config.eroot();
    let (repos, vdb) = std::thread::scope(|s| -> Result<_, String> {
        let hr = s.spawn(|| load_repos(&config));
        let hv = s.spawn(|| load_vdb(&eroot));
        let repos = join_loader(hr, "repo")?.map_err(|e| format!("repos: {e}"))?;
        let vdb = join_loader(hv, "vdb")?.map_err(|e| format!("vdb: {e}"))?;
        Ok((repos, vdb))
    })?;

    let default_repo = default_repo_name(&config);
    let mut data = SolverData {
        config,
        repos,
        vdb,
        binpkgs: BinpkgIndex::default(),
    };
    let (max_depth, default_depth_applied) =
        effective_max_depth(args.max_depth, args.json, args.verbosity);
    spin.set_message("Building dependency tree...");
    let tree_opts = DepsTreeOptions {
        max_depth,
        with_bdeps: args.with_bdeps,
    };
    let mut res = deps_tree(&data, &args.target, tree_opts).map_err(format_plan_error);
    for _ in 0..4 {
        let Ok(ref rep) = res else {
            break;
        };
        let tree_cpns: Vec<_> = rep
            .flat_cpns
            .iter()
            .filter_map(|s| s.parse().ok())
            .collect();
        let stale =
            data.repos
                .refresh_stale_ebuilds_for_cpns(&data.config, &tree_cpns, &PortageHydrator);
        if !stale.any_updated() {
            break;
        }
        res = deps_tree(&data, &args.target, tree_opts).map_err(format_plan_error);
    }
    spin.stop();
    let mut report = res?;
    report.elapsed_ms = t0.elapsed().as_millis() as u64;

    if args.json {
        let text = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
        let _ = writeln!(io::stdout().lock(), "{text}");
        return Ok(0);
    }

    let rendered = format_deps_tree(
        &report,
        &default_repo,
        args.verbosity,
        default_depth_applied,
        Style::for_stdout(args.color),
    );
    let _ = write!(io::stdout().lock(), "{rendered}");
    Ok(0)
}

fn has_depth_truncated(node: &DepsTreeNode) -> bool {
    node.depth_truncated || node.children.iter().any(has_depth_truncated)
}

fn format_any_of_tag(alts: &[String], verbosity: Verbosity) -> String {
    if alts.is_empty() {
        return "[||]".to_owned();
    }
    if verbosity == Verbosity::Verbose || alts.len() <= MAX_ANY_OF_ALTS_NORMAL {
        return format!("[|| or: {}]", alts.join(", "));
    }
    let shown = alts[..MAX_ANY_OF_ALTS_NORMAL].join(", ");
    let extra = alts.len() - MAX_ANY_OF_ALTS_NORMAL;
    format!("[|| or: {shown}, +{extra} more]")
}

fn format_deps_tree(
    report: &DepsTreeReport,
    default_repo: &str,
    verbosity: Verbosity,
    default_depth_applied: bool,
    style: Style,
) -> String {
    let mut out = String::new();
    if verbosity == Verbosity::Quiet {
        for cpn in &report.flat_cpns {
            let _ = writeln!(out, "{cpn}");
        }
        return out;
    }

    render_node_line(&report.root, default_repo, verbosity, style, &mut out);
    out.push('\n');
    render_children(
        &report.root.children,
        "",
        default_repo,
        verbosity,
        style,
        &mut out,
    );

    let noun = if report.total_unique == 1 {
        "unique package"
    } else {
        "unique packages"
    };
    let mut footer = format!(
        "{} {noun} ({} installed) in {} ms",
        report.total_unique, report.installed_unique, report.elapsed_ms
    );
    if default_depth_applied && has_depth_truncated(&report.root) {
        let _ = write!(
            footer,
            " (depth limited to {DEFAULT_NORMAL_DEPTH}; use --depth N or -v for full tree)"
        );
    }
    let _ = writeln!(out, "\n{}", style.paint("2", &footer));
    out
}

fn render_children(
    children: &[DepsTreeNode],
    prefix: &str,
    default_repo: &str,
    verbosity: Verbosity,
    style: Style,
    out: &mut String,
) {
    let last_idx = children.len().saturating_sub(1);
    for (idx, child) in children.iter().enumerate() {
        let is_last = idx == last_idx;
        let branch = style.paint("2", if is_last { "└── " } else { "├── " });
        out.push_str(prefix);
        out.push_str(&branch);
        render_node_line(child, default_repo, verbosity, style, out);
        out.push('\n');

        if !child.children.is_empty() {
            let next_prefix = if is_last {
                format!("{prefix}    ")
            } else {
                format!("{prefix}{}", style.paint("2", "│   "))
            };
            render_children(
                &child.children,
                &next_prefix,
                default_repo,
                verbosity,
                style,
                out,
            );
        }
    }
}

fn render_node_line(
    node: &DepsTreeNode,
    default_repo: &str,
    verbosity: Verbosity,
    style: Style,
    out: &mut String,
) {
    let (badge, label_color) = if node.unresolved {
        (style.paint("31;1", "[?]"), Some("31"))
    } else if node.installed {
        (style.paint("32;1", "[I]"), Some("32;1"))
    } else if node.masked {
        (style.paint("36", "[ ]"), Some("31"))
    } else if node.testing {
        (style.paint("36", "[ ]"), Some("33"))
    } else {
        (style.paint("36", "[ ]"), None)
    };

    let label = node.cpv.as_deref().unwrap_or(&node.cpn);
    let painted_label = match label_color {
        Some(code) => style.paint(code, label),
        None => label.to_owned(),
    };
    let _ = write!(out, "{badge} {painted_label}");

    if !node.slot.is_empty() && node.slot != "0" {
        out.push_str(&style.paint("2", &format!(":{}", node.slot)));
    }
    if !node.repo.is_empty() && node.repo != default_repo {
        out.push_str(&style.paint("2", &format!("::{}", node.repo)));
    }

    if node.testing {
        let _ = write!(out, " {}", style.paint("33;1", "(~)"));
    }
    if node.masked {
        let _ = write!(out, " {}", style.paint("31;1", "[M]"));
    }
    if node.any_of {
        let tag = format_any_of_tag(&node.any_of_alternatives, verbosity);
        let _ = write!(out, " {}", style.paint("2", &tag));
    }
    if node.already_shown {
        let _ = write!(out, " {}", style.paint("2", "[already shown]"));
    }
    if node.cycle {
        let _ = write!(out, " {}", style.paint("33;1", "[cycle]"));
    }
    if node.depth_truncated {
        let _ = write!(out, " {}", style.paint("2", "[...]"));
    }

    if verbosity == Verbosity::Verbose
        && let Some(dep_class) = &node.dep_class
    {
        let _ = write!(
            out,
            " {} {}",
            style.paint("33", &format!("[{dep_class}]")),
            style.paint("2", &format!("({})", node.atom))
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_node(cpn: &str, cpv: Option<&str>, installed: bool) -> DepsTreeNode {
        DepsTreeNode {
            cpn: cpn.into(),
            cpv: cpv.map(str::to_owned),
            slot: "0".into(),
            repo: "gentoo".into(),
            atom: cpn.into(),
            dep_class: Some("RDEPEND".into()),
            installed,
            already_shown: false,
            cycle: false,
            depth_truncated: false,
            unresolved: cpv.is_none(),
            masked: false,
            testing: false,
            any_of: false,
            any_of_alternatives: Vec::new(),
            children: Vec::new(),
        }
    }

    #[test]
    fn formats_tree_tags_verbose_quiet_and_ansi_cleanly() {
        let mut leaf = mk_node("dev-libs/leaf", Some("dev-libs/leaf-1.0"), true);
        leaf.slot = "0/2".into();

        let mut dep_a = mk_node("dev-libs/dep-a", Some("dev-libs/dep-a-2.0"), true);
        dep_a.children.push(leaf);

        let mut dep_b = mk_node("dev-libs/dep-b", Some("dev-libs/dep-b-1.0"), false);
        dep_b.repo = "overlay".into();
        dep_b.testing = true;
        dep_b.any_of = true;
        dep_b.dep_class = Some("BDEPEND".into());
        dep_b.atom = ">=dev-libs/dep-b-1.0".into();

        let mut dup = mk_node("dev-libs/dep-a", Some("dev-libs/dep-a-2.0"), true);
        dup.already_shown = true;
        dep_b.children.push(dup);

        let mut cyc = mk_node("app-misc/root", Some("app-misc/root-1.0"), false);
        cyc.cycle = true;
        dep_b.children.push(cyc);

        let mut masked = mk_node("dev-libs/masked", Some("dev-libs/masked-1.0"), false);
        masked.masked = true;
        masked.depth_truncated = true;

        let missing = mk_node("dev-libs/missing", None, false);

        let mut root = mk_node("app-misc/root", Some("app-misc/root-1.0"), false);
        root.dep_class = None;
        root.children = vec![dep_a, dep_b, masked, missing];

        let report = DepsTreeReport {
            target: "root".into(),
            root,
            total_unique: 6,
            installed_unique: 2,
            flat_cpns: vec![
                "app-misc/root".into(),
                "dev-libs/dep-a".into(),
                "dev-libs/dep-b".into(),
                "dev-libs/leaf".into(),
                "dev-libs/masked".into(),
                "dev-libs/missing".into(),
            ],
            elapsed_ms: 7,
        };

        let normal = format_deps_tree(
            &report,
            "gentoo",
            Verbosity::Normal,
            false,
            Style::new(false),
        );
        assert!(!normal.contains('\x1b'));
        let expected_lines = [
            "[ ] app-misc/root-1.0",
            "├── [I] dev-libs/dep-a-2.0",
            "│   └── [I] dev-libs/leaf-1.0:0/2",
            "├── [ ] dev-libs/dep-b-1.0::overlay (~) [||]",
            "│   ├── [I] dev-libs/dep-a-2.0 [already shown]",
            "│   └── [ ] app-misc/root-1.0 [cycle]",
            "├── [ ] dev-libs/masked-1.0 [M] [...]",
            "└── [?] dev-libs/missing",
            "",
            "6 unique packages (2 installed) in 7 ms",
        ];
        assert_eq!(normal, format!("{}\n", expected_lines.join("\n")));

        // Default depth applied + truncated node appends the footer hint.
        let normal_hint = format_deps_tree(
            &report,
            "gentoo",
            Verbosity::Normal,
            true,
            Style::new(false),
        );
        assert!(normal_hint.contains(
            "6 unique packages (2 installed) in 7 ms (depth limited to 2; use --depth N or -v for full tree)\n"
        ));

        let verbose = format_deps_tree(
            &report,
            "gentoo",
            Verbosity::Verbose,
            false,
            Style::new(false),
        );
        assert!(verbose.contains(
            "├── [ ] dev-libs/dep-b-1.0::overlay (~) [||] [BDEPEND] (>=dev-libs/dep-b-1.0)"
        ));
        assert!(verbose.contains("└── [?] dev-libs/missing [RDEPEND] (dev-libs/missing)"));

        let quiet = format_deps_tree(
            &report,
            "gentoo",
            Verbosity::Quiet,
            false,
            Style::new(false),
        );
        assert_eq!(
            quiet,
            "app-misc/root\ndev-libs/dep-a\ndev-libs/dep-b\ndev-libs/leaf\ndev-libs/masked\ndev-libs/missing\n"
        );

        let colored = format_deps_tree(
            &report,
            "gentoo",
            Verbosity::Normal,
            false,
            Style::new(true),
        );
        assert!(colored.contains("\x1b[32;1m[I]\x1b[0m"));
        assert!(colored.contains("\x1b[36m[ ]\x1b[0m"));
        assert!(colored.contains("\x1b[31;1m[?]\x1b[0m"));
        assert!(colored.contains("\x1b[33;1m(~)\x1b[0m"));
        assert!(colored.contains("\x1b[31;1m[M]\x1b[0m"));
        assert!(colored.contains("\x1b[33;1m[cycle]\x1b[0m"));
    }

    #[test]
    fn formats_any_of_alternatives_and_default_depth_policy() {
        assert_eq!(
            effective_max_depth(None, false, Verbosity::Normal),
            (Some(2), true)
        );
        assert_eq!(
            effective_max_depth(Some(5), false, Verbosity::Normal),
            (Some(5), false)
        );
        assert_eq!(
            effective_max_depth(None, false, Verbosity::Verbose),
            (None, false)
        );
        assert_eq!(
            effective_max_depth(None, false, Verbosity::Quiet),
            (None, false)
        );
        assert_eq!(
            effective_max_depth(None, true, Verbosity::Normal),
            (None, false)
        );

        assert_eq!(format_any_of_tag(&[], Verbosity::Normal), "[||]");
        let one = vec!["sys-libs/zlib-ng".to_owned()];
        assert_eq!(
            format_any_of_tag(&one, Verbosity::Normal),
            "[|| or: sys-libs/zlib-ng]"
        );
        let five: Vec<String> = ["a", "b", "c", "d", "e"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        assert_eq!(
            format_any_of_tag(&five, Verbosity::Normal),
            "[|| or: a, b, c, +2 more]"
        );
        assert_eq!(
            format_any_of_tag(&five, Verbosity::Verbose),
            "[|| or: a, b, c, d, e]"
        );

        // Non-truncated tree with default_depth_applied=true omits the depth hint.
        let mut root = mk_node("app-misc/flat", Some("app-misc/flat-1.0"), true);
        root.dep_class = None;
        let report = DepsTreeReport {
            target: "flat".into(),
            root,
            total_unique: 1,
            installed_unique: 1,
            flat_cpns: vec!["app-misc/flat".into()],
            elapsed_ms: 2,
        };
        let out = format_deps_tree(
            &report,
            "gentoo",
            Verbosity::Normal,
            true,
            Style::new(false),
        );
        assert!(out.ends_with("1 unique package (1 installed) in 2 ms\n"));
        assert!(!out.contains("depth limited"));
    }
}
