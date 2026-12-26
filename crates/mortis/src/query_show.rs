//! Instant `mortis show <pkg>` package card (VDB + repos + binpkgs +
//! `UseEvaluator`, no SAT solve).

use std::collections::{BTreeMap, HashSet};
use std::io::{self, Write};

use mortis_solver::{SolverConfig, SolverData, canonicalize_target};
use mortis_store::cache::{RepoPkg, UncachedEbuild, load_repos_for_query};
use mortis_store::config::PortageConfig;
use mortis_store::fuzzy::suggest_cpns;
use mortis_store::packages::{BinpkgEntry, load_binpkgs};
use mortis_store::use_eval::{EffectiveUse, KeywordStatus, PkgMeta, UseEvaluator};
use mortis_store::vdb::{VdbPkg, load_vdb};
use serde_json::json;

use crate::args::{ShowArgs, Verbosity};
use crate::completions::{split_atom_op, split_pf};
use crate::default_opts;
use crate::output::{Style, format_plan_error, human_bytes};
use crate::spinner::Spinner;
use crate::wiring::load_portage_config;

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

#[derive(Debug, Clone)]
struct ShowInstalled {
    cpv: String,
    version: String,
    slot: String,
    repo: String,
    size: u64,
}

#[derive(Debug, Clone)]
struct ShowAvailable {
    cpv: String,
    version: String,
    slot: String,
    repo: String,
    keywords: String,
    host_keyword: String,
    badge: &'static str,
    badge_color: &'static str,
    note: Option<String>,
    installed: bool,
    binpkgs: Vec<String>,
}

#[derive(Debug, Clone)]
struct ShowBinpkg {
    cpv: String,
    build_id: Option<u64>,
    size: Option<u64>,
    is_remote: bool,
    binhost: Option<String>,
}

#[derive(Debug, Clone)]
struct ShowUseFlag {
    name: String,
    enabled: bool,
    forced: bool,
    masked: bool,
}

#[derive(Debug, Clone)]
struct ShowCard {
    cpn: String,
    description: String,
    homepage: String,
    license: String,
    installed: Vec<ShowInstalled>,
    available: Vec<ShowAvailable>,
    binpkgs: Vec<ShowBinpkg>,
    use_flags: Vec<ShowUseFlag>,
    use_expand: Vec<String>,
    use_expand_hidden: Vec<String>,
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

    let mut spin = Spinner::start(
        "Loading repositories...",
        !args.json && args.verbosity != Verbosity::Quiet,
        args.color,
    );
    let (repos_res, vdb_res, bin_res) = std::thread::scope(|s| {
        let hr = s.spawn(|| load_repos_for_query(&config, exact_cpn.as_ref(), bare_name));
        let hv = s.spawn(|| load_vdb(&config.root));
        let hb = s.spawn(|| load_binpkgs(&config));
        (
            hr.join().expect("repo loader thread panicked"),
            hv.join().expect("vdb loader thread panicked"),
            hb.join().expect("binpkg loader thread panicked"),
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

    let card = build_show_card(
        &data.config,
        &cpn.to_string(),
        &vdb_pkgs,
        &repo_pkgs,
        &uncached,
        &bin_pkgs,
    );

    if args.json {
        let doc = show_card_json(&card);
        let text = serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?;
        let _ = writeln!(io::stdout().lock(), "{text}");
        return Ok(0);
    }

    let style = Style::for_stdout(args.color);
    let rendered = format_show(&card, args.verbosity, style);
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
    let mut saw_testing = false;
    let mut saw_masked = false;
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

fn build_show_card(
    config: &PortageConfig,
    cpn: &str,
    vdb_pkgs: &[&VdbPkg],
    repo_pkgs: &[&RepoPkg],
    uncached: &[&UncachedEbuild],
    bin_pkgs: &[&BinpkgEntry],
) -> ShowCard {
    let eval = UseEvaluator::new(config);
    let arch = host_arch(config);
    let installed_cpvs: HashSet<String> = vdb_pkgs.iter().map(|v| v.cpv.to_string()).collect();

    let installed: Vec<ShowInstalled> = vdb_pkgs
        .iter()
        .map(|v| ShowInstalled {
            cpv: v.cpv.to_string(),
            version: v.cpv.version.to_string(),
            slot: v.slot.to_string(),
            repo: v.repo.clone(),
            size: v.size,
        })
        .collect();

    let mut available = Vec::with_capacity(repo_pkgs.len() + uncached.len());
    for rp in repo_pkgs {
        let cpv_str = rp.cpv.to_string();
        let meta = PkgMeta::from(*rp);
        let masked = eval.check_mask(&meta);
        let is_masked = masked.is_some();
        let kw_err = eval.check_keywords(&meta).err();
        let kw_status = eval.keyword_status(&meta);
        let (badge, badge_color, note) = if let Some(m) = masked {
            ("M", "31;1", Some(format!("masked by {}", m.atom)))
        } else if let Some(ke) = kw_err {
            if ke.missing_keywords.iter().any(|k| k == "**") {
                ("*", "31;1", Some("missing keyword".to_owned()))
            } else {
                ("~", "33;1", Some("testing keyword".to_owned()))
            }
        } else {
            match kw_status {
                KeywordStatus::Unmasked => ("#", "31;1", Some("unmasked".to_owned())),
                KeywordStatus::MissingKeyword => ("*", "31;1", None),
                KeywordStatus::Testing => ("~", "33;1", None),
                KeywordStatus::Accepted => (" ", "32", None),
            }
        };
        let keywords = rp
            .keywords
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(" ");
        let host_keyword = host_keyword_summary(&keywords, arch.as_deref(), is_masked);
        let matching_bins: Vec<String> = bin_pkgs
            .iter()
            .filter(|b| b.cpv == rp.cpv)
            .map(|b| {
                if b.is_remote {
                    b.binhost.clone().unwrap_or_else(|| "remote".to_owned())
                } else {
                    "local".to_owned()
                }
            })
            .collect();
        available.push(ShowAvailable {
            cpv: cpv_str.clone(),
            version: rp.cpv.version.to_string(),
            slot: rp.slot.to_string(),
            repo: rp.repo.clone(),
            keywords,
            host_keyword,
            badge,
            badge_color,
            note,
            installed: installed_cpvs.contains(&cpv_str),
            binpkgs: matching_bins,
        });
    }
    for u in uncached {
        let cpv_str = u.cpv.to_string();
        available.push(ShowAvailable {
            cpv: cpv_str.clone(),
            version: u.cpv.version.to_string(),
            slot: String::new(),
            repo: u.repo.clone(),
            keywords: String::new(),
            host_keyword: String::new(),
            badge: "?",
            badge_color: "2",
            note: Some("uncached overlay".to_owned()),
            installed: installed_cpvs.contains(&cpv_str),
            binpkgs: Vec::new(),
        });
    }

    let binpkgs: Vec<ShowBinpkg> = bin_pkgs
        .iter()
        .map(|b| ShowBinpkg {
            cpv: b.cpv.to_string(),
            build_id: b.build_id,
            size: b.size,
            is_remote: b.is_remote,
            binhost: b.binhost.clone(),
        })
        .collect();

    let primary_repo = repo_pkgs
        .iter()
        .copied()
        .find(|p| {
            let meta = PkgMeta::from(*p);
            eval.check_mask(&meta).is_none() && eval.check_keywords(&meta).is_ok()
        })
        .or_else(|| repo_pkgs.first().copied());

    let (description, homepage, license, eff_use) = if let Some(rp) = primary_repo {
        let eff = eval.eval_use(&PkgMeta::from(rp));
        let desc = non_empty(
            &rp.description,
            vdb_pkgs.first().map(|v| v.description.as_str()),
        );
        let home = non_empty(&rp.homepage, vdb_pkgs.first().map(|v| v.homepage.as_str()));
        let lic = non_empty(&rp.license, vdb_pkgs.first().map(|v| v.license.as_str()));
        (desc, home, lic, Some(eff))
    } else if let Some(vp) = vdb_pkgs.first().copied() {
        let eff = eval.eval_use(&PkgMeta::from(vp));
        (
            vp.description.clone(),
            vp.homepage.clone(),
            vp.license.clone(),
            Some(eff),
        )
    } else if let Some(bp) = bin_pkgs.first().copied() {
        let eff = eval.eval_use(&PkgMeta::from(bp));
        (String::new(), String::new(), bp.license.clone(), Some(eff))
    } else {
        (String::new(), String::new(), String::new(), None)
    };

    let use_flags = eff_use.map(|eff| build_use_list(&eff)).unwrap_or_default();
    let split_var = |k: &str| -> Vec<String> {
        config
            .var(k)
            .map(|s| s.split_whitespace().map(str::to_owned).collect())
            .unwrap_or_default()
    };

    ShowCard {
        cpn: cpn.to_owned(),
        description,
        homepage,
        license,
        installed,
        available,
        binpkgs,
        use_flags,
        use_expand: split_var("USE_EXPAND"),
        use_expand_hidden: split_var("USE_EXPAND_HIDDEN"),
    }
}

fn non_empty(primary: &str, fallback: Option<&str>) -> String {
    if !primary.trim().is_empty() {
        primary.trim().to_owned()
    } else {
        fallback.unwrap_or("").trim().to_owned()
    }
}

fn build_use_list(eff: &EffectiveUse) -> Vec<ShowUseFlag> {
    let mut flags: Vec<ShowUseFlag> = eff
        .iuse
        .iter()
        .map(|name| ShowUseFlag {
            name: name.clone(),
            enabled: eff.enabled.contains(name),
            forced: eff.forced.contains(name),
            masked: eff.masked.contains(name),
        })
        .collect();
    flags.sort_by(|a, b| {
        (!a.enabled)
            .cmp(&(!b.enabled))
            .then_with(|| a.name.cmp(&b.name))
    });
    flags
}

fn show_card_json(card: &ShowCard) -> serde_json::Value {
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
        "use_flags": card.use_flags.iter().map(|f| json!({
            "name": f.name,
            "enabled": f.enabled,
            "forced": f.forced,
            "masked": f.masked,
        })).collect::<Vec<_>>(),
    })
}

fn format_show(card: &ShowCard, verbosity: Verbosity, style: Style) -> String {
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
            let kw_text = if verbose {
                a.keywords.as_str()
            } else {
                a.host_keyword.as_str()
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

fn render_show_use_flags(card: &ShowCard, verbosity: Verbosity, style: Style, out: &mut String) {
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

    let mut plain: Vec<(&ShowUseFlag, &str)> = Vec::new();
    let mut groups: BTreeMap<&str, Vec<(&ShowUseFlag, &str)>> = BTreeMap::new();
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

    let paint_flag = |(f, label): (&ShowUseFlag, &str)| -> String {
        let raw = if f.enabled {
            label.to_owned()
        } else {
            format!("-{label}")
        };
        let wrapped = if f.forced || f.masked {
            format!("({raw})")
        } else {
            raw
        };
        // Gentoo Portage USE palette: red = enabled, blue = disabled.
        let code = if f.enabled { "31;1" } else { "34;1" };
        style.paint(code, &wrapped)
    };

    if !plain.is_empty() {
        let rendered: Vec<String> = plain.into_iter().map(paint_flag).collect();
        out.push_str(&format!(
            "  {}          {}\n",
            style.paint("1", "USE:"),
            rendered.join(" ")
        ));
    }
    for (var, entries) in groups {
        if verbosity != Verbosity::Verbose && hidden.contains(var) {
            continue;
        }
        let rendered: Vec<String> = entries.into_iter().map(paint_flag).collect();
        out.push_str(&format!(
            "  {}  {}\n",
            style.paint("1", &format!("{var}:")),
            rendered.join(" ")
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_show_card_in_gentoo_ansi_colors() {
        let card = ShowCard {
            cpn: "sys-apps/ripgrep".into(),
            description: "Fast grep".into(),
            homepage: "https://example.invalid".into(),
            license: "MIT".into(),
            installed: vec![ShowInstalled {
                cpv: "sys-apps/ripgrep-14.1.1".into(),
                version: "14.1.1".into(),
                slot: "0".into(),
                repo: "gentoo".into(),
                size: 4 * 1024 * 1024,
            }],
            available: vec![
                ShowAvailable {
                    cpv: "sys-apps/ripgrep-14.1.1".into(),
                    version: "14.1.1".into(),
                    slot: "0".into(),
                    repo: "gentoo".into(),
                    keywords: "alpha amd64 arm arm64 ppc64 riscv x86".into(),
                    host_keyword: "stable".into(),
                    badge: " ",
                    badge_color: "32",
                    note: None,
                    installed: true,
                    binpkgs: vec!["local".into()],
                },
                ShowAvailable {
                    cpv: "sys-apps/ripgrep-14.2.0".into(),
                    version: "14.2.0".into(),
                    slot: "0".into(),
                    repo: "gentoo".into(),
                    keywords: "~alpha ~amd64 ~arm64 ~riscv".into(),
                    host_keyword: "~amd64".into(),
                    badge: "~",
                    badge_color: "33;1",
                    note: Some("testing keyword".into()),
                    installed: false,
                    binpkgs: Vec::new(),
                },
                ShowAvailable {
                    cpv: "sys-apps/ripgrep-9999".into(),
                    version: "9999".into(),
                    slot: "0".into(),
                    repo: "gentoo".into(),
                    keywords: String::new(),
                    host_keyword: "missing keyword".into(),
                    badge: "*",
                    badge_color: "31;1",
                    note: Some("missing keyword".into()),
                    installed: false,
                    binpkgs: Vec::new(),
                },
            ],
            binpkgs: vec![ShowBinpkg {
                cpv: "sys-apps/ripgrep-14.1.1".into(),
                build_id: Some(1),
                size: Some(2 * 1024 * 1024),
                is_remote: false,
                binhost: None,
            }],
            use_flags: vec![
                ShowUseFlag {
                    name: "pcre2".into(),
                    enabled: true,
                    forced: false,
                    masked: false,
                },
                ShowUseFlag {
                    name: "debug".into(),
                    enabled: false,
                    forced: false,
                    masked: true,
                },
            ],
            use_expand: Vec::new(),
            use_expand_hidden: Vec::new(),
        };
        let card_ansi = format_show(&card, Verbosity::Normal, Style::new(true));
        // Gentoo Portage USE palette: red enabled, blue disabled (masked in parens).
        assert!(card_ansi.contains("\x1b[31;1mpcre2\x1b[0m"), "{card_ansi}");
        assert!(
            card_ansi.contains("\x1b[34;1m(-debug)\x1b[0m"),
            "{card_ansi}"
        );

        // Normal mode compacts multi-arch keywords to host-relevant badges without duplication.
        let card_plain = format_show(&card, Verbosity::Normal, Style::new(false));
        assert!(
            card_plain.contains("[ ] 14.1.1:0::gentoo  (stable) [installed]"),
            "{card_plain}"
        );
        assert!(!card_plain.contains("ppc64"), "{card_plain}");
        assert!(
            card_plain.contains("[~] 14.2.0:0::gentoo  (~amd64) [testing keyword]"),
            "{card_plain}"
        );
        assert!(
            card_plain.contains("[*] 9999:0::gentoo  (missing keyword)\n"),
            "missing keyword must not duplicate:\n{card_plain}"
        );

        // `-v` (`Verbosity::Verbose`) shows full raw KEYWORDS list.
        let card_verb = format_show(&card, Verbosity::Verbose, Style::new(false));
        assert!(
            card_verb.contains("(alpha amd64 arm arm64 ppc64 riscv x86)"),
            "{card_verb}"
        );
        assert!(
            card_verb.contains("(~alpha ~amd64 ~arm64 ~riscv)"),
            "{card_verb}"
        );
    }

    #[test]
    fn host_keyword_summary_classifies_stable_testing_masked_and_missing() {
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
