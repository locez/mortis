//! Instant `mortis show <pkg>` package card (VDB + repos + binpkgs +
//! `UseEvaluator`, no SAT solve).

use std::collections::{BTreeMap, HashSet};
use std::io::{self, Write};

use mortis_solver::{SolverConfig, SolverData, canonicalize_target};
use mortis_store::cache::{RepoPkg, UncachedEbuild, load_repos_for_query};
use mortis_store::fuzzy::suggest_cpns;
use mortis_store::packages::{BinpkgEntry, load_binpkgs};
use mortis_store::use_desc::UseDescIndex;
use mortis_store::use_eval::UseEvaluator;
use mortis_store::vdb::{VdbPkg, load_vdb};
use serde_json::{Value, json};

use super::card::{CardUseFlag, PkgCard, build_pkg_card, paint_use_flag, plain_use_flag_text};
use crate::args::{ShowArgs, Verbosity};
use crate::completions::{split_atom_op, split_pf};
use crate::default_opts;
use crate::output::{Style, format_plan_error, human_bytes};
use crate::spinner::Spinner;
use crate::wiring::load_portage_config;
use mortis_store::config::PortageConfig;

struct ShowFilter {
    cat: String,
    pkg: String,
    exact_cpv: Option<String>,
    slot: Option<String>,
    repo: Option<String>,
}

impl ShowFilter {
    fn matches(
        &self,
        cpv: &impl std::fmt::Display,
        slot: Option<(&str, &str)>,
        repo: &str,
    ) -> bool {
        self.exact_cpv
            .as_deref()
            .is_none_or(|e| cpv.to_string() == e)
            && slot.is_none_or(|(full, base)| slot_matches(self.slot.as_deref(), full, base))
            && self.repo.as_deref().is_none_or(|r| repo == r)
    }
}

fn parse_show_filter(canonical: &str) -> Option<ShowFilter> {
    let (op, rest) = split_atom_op(canonical.trim());
    let rest = rest.split('[').next().unwrap_or(rest);
    let (rest, repo) = match rest.split_once("::") {
        Some((h, r)) if !r.is_empty() => (h, Some(r.to_owned())),
        _ => (rest, None),
    };
    let (rest, slot) = match rest.split_once(':') {
        Some((h, s)) => {
            let clean = s.trim_end_matches(['=', '*']);
            (h, (!clean.is_empty()).then(|| clean.to_owned()))
        }
        None => (rest, None),
    };
    let (cat, pkg_or_pf) = rest.split_once('/')?;
    if cat.is_empty() || pkg_or_pf.is_empty() {
        return None;
    }
    if !op.is_empty() {
        let stripped = pkg_or_pf.trim_end_matches('*');
        let (pn, _) = split_pf(stripped)?;
        let exact_cpv =
            (op == "=" && !pkg_or_pf.ends_with('*')).then(|| format!("{cat}/{stripped}"));
        return Some(ShowFilter {
            cat: cat.to_owned(),
            pkg: pn.to_owned(),
            exact_cpv,
            slot,
            repo,
        });
    }
    Some(ShowFilter {
        cat: cat.to_owned(),
        pkg: pkg_or_pf.to_owned(),
        exact_cpv: None,
        slot,
        repo,
    })
}

/// Extracts a targeted `(exact_cpn, bare_name)` pre-filter from a raw CLI
/// `mortis show` target before loading repository metadata.
fn parse_show_query_hint(raw: &str) -> (Option<String>, Option<&str>) {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('@') {
        return (None, None);
    }
    let (op, rest) = split_atom_op(trimmed);
    let rest = rest.split('[').next().unwrap_or(rest);
    let rest = rest.split("::").next().unwrap_or(rest);
    let rest = rest.split(':').next().unwrap_or(rest);
    if rest.is_empty() {
        return (None, None);
    }
    if rest.contains('/') {
        let exact = parse_show_filter(trimmed).map(|f| format!("{}/{}", f.cat, f.pkg));
        (exact, None)
    } else if op.is_empty() {
        (None, Some(rest))
    } else {
        (None, None)
    }
}

/// Replaces any partial `"did you mean:"` hint emitted against a filtered repo
/// index with suggestions computed across the complete repository CPN directory.
fn with_full_suggestions(mut msg: String, suggest: impl FnOnce() -> Vec<String>) -> String {
    if !msg.starts_with("no package matching target ") && !msg.starts_with("invalid package atom ")
    {
        return msg;
    }
    if let Some((head, _)) = msg.rsplit_once("\nhint: did you mean: ") {
        msg.truncate(head.len());
    }
    let hints = suggest();
    if !hints.is_empty() {
        msg.push_str("\nhint: did you mean: ");
        msg.push_str(&hints.join(", "));
        msg.push('?');
    }
    msg
}

fn slot_matches(filter: Option<&str>, slot_str: &str, base_slot: &str) -> bool {
    let Some(want) = filter else {
        return true;
    };
    if want.contains('/') {
        slot_str == want
    } else {
        base_slot == want
    }
}

/// Runs `mortis show <pkg>` (VDB + repos + binpkgs + `UseEvaluator`, no SAT solve).
pub(crate) fn run_show(mut args: ShowArgs, cfg: SolverConfig) -> Result<u8, String> {
    let config = load_portage_config(&cfg)?;
    default_opts::apply_display_defaults(
        &config,
        &mut args.verbosity,
        &mut args.color,
        &args.explicit,
    );
    let (exact_cpn_str, bare_name) = parse_show_query_hint(&args.target);
    let exact_cpn = exact_cpn_str.as_deref().and_then(|s| s.parse().ok());
    let load_use_desc = args.verbosity == Verbosity::Verbose || args.json;

    let mut spin = Spinner::start(
        "Loading repositories...",
        !args.json && args.verbosity != Verbosity::Quiet,
        args.color,
    );
    let (repos_res, vdb_res, bin_res, use_desc) = std::thread::scope(|s| {
        let hr = s.spawn(|| load_repos_for_query(&config, exact_cpn.as_ref(), bare_name));
        let hv = s.spawn(|| load_vdb(&config.root));
        let hb = s.spawn(|| load_binpkgs(&config));
        let hd = load_use_desc.then(|| s.spawn(|| UseDescIndex::load(&config)));
        (
            hr.join().expect("repo loader thread panicked"),
            hv.join().expect("vdb loader thread panicked"),
            hb.join().expect("binpkg loader thread panicked"),
            hd.map(|h| h.join().expect("use_desc loader thread panicked")),
        )
    });
    spin.stop();

    let show_load = repos_res.map_err(|e| format!("repos: {e}"))?;
    let vdb = vdb_res.map_err(|e| format!("vdb: {e}"))?;
    let binpkgs = bin_res.map_err(|e| format!("binpkgs: {e}"))?;
    let all_repo_cpns = show_load.all_cpns;
    let data = SolverData {
        config,
        repos: show_load.index,
        vdb,
        binpkgs,
    };

    let suggest_for = |query: &str| -> Vec<String> {
        let candidates = data
            .vdb
            .by_cpn
            .keys()
            .chain(all_repo_cpns.iter())
            .chain(data.binpkgs.by_cpn.keys())
            .chain(data.repos.by_cpn.keys())
            .chain(data.repos.uncached_by_cpn.keys());
        suggest_cpns(query, candidates, 3)
            .into_iter()
            .map(ToString::to_string)
            .collect()
    };

    let canonical = canonicalize_target(&data, &args.target).map_err(|err| {
        with_full_suggestions(format_plan_error(err), || suggest_for(&args.target))
    })?;
    let filter = parse_show_filter(&canonical)
        .ok_or_else(|| format!("invalid package target '{}'", args.target))?;

    let cpn_opt = data
        .repos
        .by_cpn
        .keys()
        .chain(data.vdb.by_cpn.keys())
        .chain(data.binpkgs.by_cpn.keys())
        .chain(data.repos.uncached_by_cpn.keys())
        .find(|c| c.category == filter.cat && c.package == filter.pkg)
        .cloned();

    let Some(cpn) = cpn_opt else {
        let mut msg = format!("no package matching '{}'", args.target);
        let hints = suggest_for(&args.target);
        if !hints.is_empty() {
            msg.push_str(&format!("\nhint: did you mean: {}?", hints.join(", ")));
        }
        return Err(msg);
    };

    let mut vdb_pkgs: Vec<&VdbPkg> = data
        .vdb
        .get(&cpn)
        .filter(|p| filter.matches(&p.cpv, Some((&p.slot.to_string(), &p.slot.slot)), &p.repo))
        .collect();
    vdb_pkgs.sort_by(|a, b| b.cpv.cmp(&a.cpv));

    let mut repo_pkgs: Vec<&RepoPkg> = data
        .repos
        .get(&cpn)
        .filter(|p| filter.matches(&p.cpv, Some((&p.slot.to_string(), &p.slot.slot)), &p.repo))
        .collect();
    repo_pkgs.sort_by(|a, b| b.cpv.cmp(&a.cpv).then_with(|| a.repo.cmp(&b.repo)));

    let mut uncached: Vec<&UncachedEbuild> = data
        .repos
        .uncached_by_cpn
        .get(&cpn)
        .into_iter()
        .flatten()
        .filter(|u| filter.matches(&u.cpv, None, &u.repo))
        .collect();
    uncached.sort_by(|a, b| b.cpv.cmp(&a.cpv).then_with(|| a.repo.cmp(&b.repo)));

    let mut bin_pkgs: Vec<&BinpkgEntry> = data
        .binpkgs
        .get(&cpn)
        .filter(|p| filter.matches(&p.cpv, Some((&p.slot.to_string(), &p.slot.slot)), &p.repo))
        .collect();
    bin_pkgs.sort_by(|a, b| {
        b.cpv
            .cmp(&a.cpv)
            .then_with(|| a.is_remote.cmp(&b.is_remote))
    });

    if vdb_pkgs.is_empty() && repo_pkgs.is_empty() && uncached.is_empty() && bin_pkgs.is_empty() {
        return Err(format!(
            "no matching version of '{cpn}' for '{}'",
            args.target
        ));
    }

    let eval = UseEvaluator::new(&data.config);
    let card = build_pkg_card(
        &data.config,
        &eval,
        &cpn.to_string(),
        None,
        false,
        &vdb_pkgs,
        &repo_pkgs,
        &uncached,
        &bin_pkgs,
        use_desc.as_ref(),
    );

    if args.json {
        let doc = show_card_json(&card);
        let text = serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?;
        let _ = writeln!(io::stdout().lock(), "{text}");
        return Ok(0);
    }

    let style = Style::for_stdout(args.color);
    let arch = host_arch(&data.config);
    let rendered = format_show(&card, arch.as_deref(), args.verbosity, style);
    let _ = write!(io::stdout().lock(), "{rendered}");
    Ok(0)
}

fn host_arch(config: &PortageConfig) -> Option<String> {
    if let Some(arch) = config.var("ARCH").map(str::trim).filter(|s| !s.is_empty()) {
        return Some(arch.to_owned());
    }
    config.var("ACCEPT_KEYWORDS").and_then(|kws| {
        kws.split_whitespace()
            .find(|k| !k.starts_with('-') && !matches!(*k, "*" | "**" | "~*"))
            .map(|k| k.trim_start_matches('~').to_owned())
    })
}

fn host_keyword_summary(keywords: &str, arch: Option<&str>, is_masked: bool) -> String {
    if is_masked {
        return "masked".to_owned();
    }
    let Some(arch) = arch else {
        return keywords.to_owned();
    };
    let (mut saw_testing, mut saw_masked) = (false, false);
    for kw in keywords.split_whitespace() {
        if kw == arch {
            return "stable".to_owned();
        } else if kw.strip_prefix('~') == Some(arch) {
            saw_testing = true;
        } else if kw.strip_prefix('-') == Some(arch) || kw == "-*" {
            saw_masked = true;
        }
    }
    if saw_testing {
        format!("~{arch}")
    } else if saw_masked {
        "masked".to_owned()
    } else {
        "missing keyword".to_owned()
    }
}

fn show_card_json(card: &PkgCard) -> Value {
    json!({
        "cpn": card.cpn,
        "description": card.description,
        "homepage": card.homepage,
        "license": card.license,
        "installed": card.installed.iter().map(|i| json!({
            "cpv": i.cpv,
            "version": i.version,
            "slot": i.slot,
            "repo": i.repo,
            "size": i.size,
        })).collect::<Vec<_>>(),
        "available": card.available.iter().map(|a| json!({
            "cpv": a.cpv,
            "version": a.version,
            "slot": a.slot,
            "repo": a.repo,
            "keywords": a.keywords,
            "visibility": a.badge.trim(),
            "note": a.note,
            "installed": a.installed,
            "binpkgs": a.binpkgs,
        })).collect::<Vec<_>>(),
        "binpkgs": card.binpkgs.iter().map(|b| json!({
            "cpv": b.cpv,
            "build_id": b.build_id,
            "size": b.size,
            "is_remote": b.is_remote,
            "binhost": b.binhost,
        })).collect::<Vec<_>>(),
        "use_flags": card.use_flags.iter().map(|f| {
            let mut obj = json!({
                "name": f.name,
                "enabled": f.enabled,
                "forced": f.forced,
                "masked": f.masked,
            });
            if let Some(desc) = &f.description {
                obj["description"] = json!(desc);
            }
            obj
        }).collect::<Vec<_>>(),
    })
}

fn format_show(card: &PkgCard, arch: Option<&str>, verbosity: Verbosity, style: Style) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "{} {}\n",
        style.paint("32;1", "*"),
        style.paint("1", &card.cpn)
    ));
    if !card.description.is_empty() {
        out.push_str(&format!(
            "  {}  {}\n",
            style.paint("1", "Description:"),
            card.description
        ));
    }
    if !card.homepage.is_empty() {
        out.push_str(&format!(
            "  {}     {}\n",
            style.paint("1", "Homepage:"),
            style.paint("36", &card.homepage)
        ));
    }
    if !card.license.is_empty() {
        out.push_str(&format!(
            "  {}      {}\n",
            style.paint("1", "License:"),
            card.license
        ));
    }

    if !card.installed.is_empty() {
        let parts: Vec<String> = card
            .installed
            .iter()
            .map(|i| {
                let mut s = style.paint("32;1", &i.version);
                if !i.slot.is_empty() {
                    s.push_str(&style.paint("2", &format!(":{}", i.slot)));
                }
                if !i.repo.is_empty() {
                    s.push_str(&style.paint("2", &format!("::{}", i.repo)));
                }
                if i.size > 0 {
                    s.push_str(&format!(" ({})", human_bytes(i.size)));
                }
                s
            })
            .collect();
        out.push_str(&format!(
            "  {}    {}\n",
            style.paint("1", "Installed:"),
            parts.join(", ")
        ));
    } else {
        out.push_str(&format!(
            "  {}    {}\n",
            style.paint("1", "Installed:"),
            style.paint("2", "no")
        ));
    }

    if !card.available.is_empty() {
        out.push_str(&format!("  {}\n", style.paint("1", "Available:")));
        let verbose = verbosity == Verbosity::Verbose;
        for a in &card.available {
            let badge = format!("[{}]", style.paint(a.badge_color, a.badge));
            let mut line = format!("    {badge} {}", style.paint("32", &a.version));
            if !a.slot.is_empty() {
                line.push_str(&style.paint("2", &format!(":{}", a.slot)));
            }
            if !a.repo.is_empty() {
                line.push_str(&style.paint("2", &format!("::{}", a.repo)));
            }
            let host_kw;
            let kw_text = if verbose {
                a.keywords.as_str()
            } else if a.badge == "?" {
                ""
            } else {
                host_kw = host_keyword_summary(&a.keywords, arch, a.badge == "M");
                host_kw.as_str()
            };
            let hide_kw = !verbose
                && a.note
                    .as_deref()
                    .is_some_and(|n| !kw_text.is_empty() && n.starts_with(kw_text) && n != kw_text);
            let hide_note = !verbose
                && a.note.as_deref() == Some("missing keyword")
                && matches!(kw_text, "missing keyword" | "masked");
            if !kw_text.is_empty() && !hide_kw {
                line.push_str(&format!("  {}", style.paint("2", &format!("({kw_text})"))));
            }
            if let Some(note) = &a.note
                && !hide_note
            {
                line.push_str(&format!(
                    " {}",
                    style.paint(a.badge_color, &format!("[{note}]"))
                ));
            }
            if a.installed {
                line.push_str(&format!(" {}", style.paint("32;1", "[installed]")));
            }
            if !a.binpkgs.is_empty() {
                let mut uniq: Vec<&str> = a.binpkgs.iter().map(String::as_str).collect();
                uniq.sort_unstable();
                uniq.dedup();
                line.push_str(&format!(
                    " {}",
                    style.paint("35;1", &format!("[bin: {}]", uniq.join(", ")))
                ));
            }
            out.push_str(&line);
            out.push('\n');
        }
    }

    if !card.binpkgs.is_empty() {
        let items: Vec<String> = card
            .binpkgs
            .iter()
            .map(|b| {
                let ver = split_pf(b.cpv.split_once('/').map_or(&b.cpv, |(_, pf)| pf))
                    .map_or(b.cpv.as_str(), |(_, v)| v);
                let origin = if b.is_remote {
                    match &b.binhost {
                        Some(h) => format!("remote: {h}"),
                        None => "remote".to_owned(),
                    }
                } else {
                    "local $PKGDIR".to_owned()
                };
                let bid = b.build_id.map(|id| format!("-{id}")).unwrap_or_default();
                let sz = b
                    .size
                    .map(|s| format!(", {}", human_bytes(s)))
                    .unwrap_or_default();
                format!("{}{bid} ({origin}{sz})", style.paint("35", ver))
            })
            .collect();
        out.push_str(&format!(
            "  {}      {}\n",
            style.paint("1", "Binpkgs:"),
            items.join(", ")
        ));
    }

    if !card.use_flags.is_empty() && verbosity != Verbosity::Quiet {
        render_show_use_flags(card, verbosity, style, &mut out);
    }

    out
}

fn render_show_use_flags(card: &PkgCard, verbosity: Verbosity, style: Style, out: &mut String) {
    let mut prefixes: Vec<(String, String)> = card
        .use_expand
        .iter()
        .filter(|v| !v.is_empty())
        .map(|v| {
            (
                format!("{}_", v.to_ascii_lowercase()),
                v.to_ascii_uppercase(),
            )
        })
        .collect();
    prefixes.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
    let hidden: HashSet<String> = card
        .use_expand_hidden
        .iter()
        .map(|v| v.to_ascii_uppercase())
        .collect();

    let mut plain: Vec<(&CardUseFlag, &str)> = Vec::new();
    let mut groups: BTreeMap<&str, Vec<(&CardUseFlag, &str)>> = BTreeMap::new();
    for f in &card.use_flags {
        if let Some((_, var, rest)) = prefixes.iter().find_map(|(pfx, var)| {
            f.name
                .strip_prefix(pfx.as_str())
                .map(|r| (pfx, var.as_str(), r))
        }) {
            groups.entry(var).or_default().push((f, rest));
        } else {
            plain.push((f, f.name.as_str()));
        }
    }

    let verbose = verbosity == Verbosity::Verbose;
    let render_group =
        |header: &str, inline_pad: &str, entries: &[(&CardUseFlag, &str)], out: &mut String| {
            if verbose && entries.iter().any(|(f, _)| f.description.is_some()) {
                out.push_str(&format!("  {}\n", style.paint("1", header)));
                let max_width = entries
                    .iter()
                    .map(|(f, label)| plain_use_flag_text(f, label).len())
                    .max()
                    .unwrap_or(0);
                for &(f, label) in entries {
                    let raw_len = plain_use_flag_text(f, label).len();
                    let painted = paint_use_flag(f, label, style);
                    if let Some(desc) = &f.description {
                        let pad = " ".repeat(max_width - raw_len + 2);
                        out.push_str(&format!("    {painted}{pad}{}\n", style.paint("2", desc)));
                    } else {
                        out.push_str(&format!("    {painted}\n"));
                    }
                }
            } else {
                let rendered: Vec<String> = entries
                    .iter()
                    .map(|&(f, label)| paint_use_flag(f, label, style))
                    .collect();
                out.push_str(&format!(
                    "  {}{inline_pad}{}\n",
                    style.paint("1", header),
                    rendered.join(" ")
                ));
            }
        };

    if !plain.is_empty() {
        render_group("USE:", "          ", &plain, out);
    }
    for (var, entries) in groups {
        if !verbose && hidden.contains(var) {
            continue;
        }
        render_group(&format!("{var}:"), "  ", &entries, out);
    }
}

#[cfg(test)]
mod tests {
    use super::super::card::{CardAvailable, CardBinpkg, CardInstalled};
    use super::*;

    #[test]
    fn formats_show_card_normal_ansi_and_verbose_use_descriptions() {
        let card = PkgCard {
            cpn: "sys-apps/ripgrep".into(),
            repo: "gentoo".into(),
            in_world: false,
            description: "Fast grep".into(),
            homepage: "https://example.invalid".into(),
            license: "MIT".into(),
            installed: vec![CardInstalled {
                cpv: "sys-apps/ripgrep-14.1.1".into(),
                version: "14.1.1".into(),
                slot: "0".into(),
                repo: "gentoo".into(),
                size: 4 * 1024 * 1024,
                use_flags: Vec::new(),
            }],
            available: vec![
                CardAvailable {
                    cpv: "sys-apps/ripgrep-14.1.1".into(),
                    version: "14.1.1".into(),
                    slot: "0".into(),
                    base_slot: "0".into(),
                    repo: "gentoo".into(),
                    keywords: "alpha amd64 arm arm64 ppc64 riscv x86".into(),
                    badge: " ",
                    badge_color: "32",
                    note: None,
                    installed: true,
                    binpkgs: vec!["local".into()],
                },
                CardAvailable {
                    cpv: "sys-apps/ripgrep-14.2.0".into(),
                    version: "14.2.0".into(),
                    slot: "0".into(),
                    base_slot: "0".into(),
                    repo: "gentoo".into(),
                    keywords: "~alpha ~amd64 ~arm64 ~riscv".into(),
                    badge: "~",
                    badge_color: "33;1",
                    note: Some("testing keyword".into()),
                    installed: false,
                    binpkgs: Vec::new(),
                },
                CardAvailable {
                    cpv: "sys-apps/ripgrep-9999".into(),
                    version: "9999".into(),
                    slot: "0".into(),
                    base_slot: "0".into(),
                    repo: "gentoo".into(),
                    keywords: String::new(),
                    badge: "*",
                    badge_color: "31;1",
                    note: Some("missing keyword".into()),
                    installed: false,
                    binpkgs: Vec::new(),
                },
            ],
            binpkgs: vec![CardBinpkg {
                cpv: "sys-apps/ripgrep-14.1.1".into(),
                build_id: Some(1),
                size: Some(2 * 1024 * 1024),
                is_remote: false,
                binhost: None,
            }],
            use_flags: vec![
                CardUseFlag {
                    name: "pcre2".into(),
                    enabled: true,
                    forced: false,
                    masked: false,
                    description: Some("Use libpcre2 for regex matching".into()),
                },
                CardUseFlag {
                    name: "debug".into(),
                    enabled: false,
                    forced: false,
                    masked: true,
                    description: Some("Enable extra debug codepaths".into()),
                },
            ],
            use_expand: Vec::new(),
            use_expand_hidden: Vec::new(),
        };
        let ansi = format_show(&card, Some("amd64"), Verbosity::Normal, Style::new(true));
        assert!(ansi.contains("\x1b[31;1mpcre2\x1b[0m"), "{ansi}");
        assert!(ansi.contains("\x1b[34;1m(-debug)\x1b[0m"), "{ansi}");

        let plain = format_show(&card, Some("amd64"), Verbosity::Normal, Style::new(false));
        assert!(
            plain.contains("[ ] 14.1.1:0::gentoo  (stable) [installed]"),
            "{plain}"
        );
        assert!(!plain.contains("ppc64"), "{plain}");
        assert!(
            plain.contains("[~] 14.2.0:0::gentoo  (~amd64) [testing keyword]"),
            "{plain}"
        );
        assert!(
            plain.contains("[*] 9999:0::gentoo  (missing keyword)\n"),
            "{plain}"
        );
        assert!(!plain.contains("Use libpcre2"), "{plain}");

        let verb = format_show(&card, Some("amd64"), Verbosity::Verbose, Style::new(false));
        assert!(
            verb.contains("(alpha amd64 arm arm64 ppc64 riscv x86)"),
            "{verb}"
        );
        assert!(
            verb.contains("    pcre2     Use libpcre2 for regex matching"),
            "{verb}"
        );
        assert!(
            verb.contains("    (-debug)  Enable extra debug codepaths"),
            "{verb}"
        );

        for (kws, masked, want) in [
            ("alpha amd64 arm64", false, "stable"),
            ("alpha amd64 arm64", true, "masked"),
            ("~alpha ~amd64 ~arm64", false, "~amd64"),
            ("-* x86", false, "masked"),
            ("arm64 riscv", false, "missing keyword"),
            ("", false, "missing keyword"),
        ] {
            assert_eq!(host_keyword_summary(kws, Some("amd64"), masked), want);
        }
    }

    #[test]
    fn parse_show_query_hint_extracts_exact_and_bare_targets() {
        for (input, want_exact, want_bare) in [
            ("sys-apps/ripgrep", Some("sys-apps/ripgrep"), None),
            ("=sys-apps/ripgrep-14.1.1", Some("sys-apps/ripgrep"), None),
            (
                ">=sys-apps/ripgrep-14.0:0/0=::gentoo[pcre2]",
                Some("sys-apps/ripgrep"),
                None,
            ),
            ("=sys-apps/ripgrep-14.1*", Some("sys-apps/ripgrep"), None),
            ("  ripgrep  ", None, Some("ripgrep")),
            ("mortis-bin::locez", None, Some("mortis-bin")),
            ("libpcre2:0/3::gentoo[jit]", None, Some("libpcre2")),
            ("@world", None, None),
            ("=ripgrep-14.1.1", None, None),
        ] {
            let (exact, bare) = parse_show_query_hint(input);
            assert_eq!((exact.as_deref(), bare), (want_exact, want_bare), "{input}");
        }
        assert_eq!(
            with_full_suggestions("ambiguous target 'dbus' matches 2 packages".into(), || {
                vec!["sys-apps/dbus".into()]
            }),
            "ambiguous target 'dbus' matches 2 packages"
        );
        assert_eq!(
            with_full_suggestions(
                "no package matching target 'mortis-bn'\nhint: did you mean: dev-util/orphan?"
                    .into(),
                || vec!["app-portage/mortis-bin".into()],
            ),
            "no package matching target 'mortis-bn'\nhint: did you mean: app-portage/mortis-bin?"
        );
    }
}
