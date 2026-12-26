//! Shared package-card builder and search/slot renderers used by both
//! `mortis show` and `mortis search`.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt::Write as _;

use mortis_store::cache::{RepoPkg, UncachedEbuild};
use mortis_store::config::PortageConfig;
use mortis_store::packages::BinpkgEntry;
use mortis_store::use_desc::UseDescIndex;
use mortis_store::use_eval::{EffectiveUse, KeywordStatus, PkgMeta, UseEvaluator};
use mortis_store::vdb::VdbPkg;
use serde_json::{Value, json};

use crate::args::{SearchArgs, SearchScope, Verbosity};
use crate::completions::{split_atom_op, split_pf};
use crate::output::{Style, human_bytes};

#[derive(Debug, Clone, Default)]
pub(super) struct CardUseFlag {
    pub(super) name: String,
    pub(super) enabled: bool,
    pub(super) forced: bool,
    pub(super) masked: bool,
    pub(super) description: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub(super) struct CardInstalled {
    pub(super) cpv: String,
    pub(super) version: String,
    pub(super) slot: String,
    pub(super) repo: String,
    pub(super) size: u64,
    pub(super) use_flags: Vec<CardUseFlag>,
}

#[derive(Debug, Clone, Default)]
pub(super) struct CardAvailable {
    pub(super) cpv: String,
    pub(super) version: String,
    pub(super) slot: String,
    pub(super) base_slot: String,
    pub(super) repo: String,
    pub(super) keywords: String,
    pub(super) badge: &'static str,
    pub(super) badge_color: &'static str,
    pub(super) note: Option<String>,
    pub(super) installed: bool,
    pub(super) binpkgs: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub(super) struct CardBinpkg {
    pub(super) cpv: String,
    pub(super) build_id: Option<u64>,
    pub(super) size: Option<u64>,
    pub(super) is_remote: bool,
    pub(super) binhost: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct SlotUpgrade {
    pub(super) slot: String,
    pub(super) installed: String,
    pub(super) available: Option<String>,
    pub(super) upgradable: bool,
    pub(super) has_binpkg: bool,
}

#[derive(Debug, Clone, Default)]
pub(super) struct PkgCard {
    pub(super) cpn: String,
    pub(super) repo: String,
    pub(super) in_world: bool,
    pub(super) description: String,
    pub(super) homepage: String,
    pub(super) license: String,
    pub(super) installed: Vec<CardInstalled>,
    pub(super) available: Vec<CardAvailable>,
    pub(super) binpkgs: Vec<CardBinpkg>,
    pub(super) use_flags: Vec<CardUseFlag>,
    pub(super) use_expand: Vec<String>,
    pub(super) use_expand_hidden: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub(super) struct SearchHit {
    pub(super) cpn: String,
    pub(super) pkg_name: String,
    pub(super) desc_only: bool,
    pub(super) tier: u8,
    pub(super) installed: Vec<String>,
    pub(super) latest: Option<String>,
    pub(super) repo: String,
    pub(super) has_binpkg: bool,
    pub(super) description: String,
    pub(super) upgradable: bool,
    pub(super) in_world: bool,
    pub(super) slots: Vec<SlotUpgrade>,
    pub(super) card: Option<PkgCard>,
}

/// Returns the configured main repository name (or the first repo's name).
pub(super) fn default_repo_name(config: &PortageConfig) -> String {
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

/// Extracts `cat/pkg` from a Portage atom line (handling operators, slots,
/// repo qualifiers, and USE dep brackets).
pub(super) fn extract_atom_cpn(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('@') {
        return None;
    }
    let (op, rest) = split_atom_op(trimmed);
    let rest = rest.split('[').next().unwrap_or(rest);
    let rest = rest.split("::").next().unwrap_or(rest);
    let rest = rest.split(':').next().unwrap_or(rest);
    let (cat, pkg_or_pf) = rest.split_once('/')?;
    if cat.is_empty() || pkg_or_pf.is_empty() {
        return None;
    }
    if !op.is_empty() {
        let (pn, _) = split_pf(pkg_or_pf.trim_end_matches('*'))?;
        return Some(format!("{cat}/{pn}"));
    }
    Some(format!("{cat}/{pkg_or_pf}"))
}

/// Returns true when `rp` is neither masked nor missing an accepted keyword.
pub(super) fn is_visible_repo(eval: &UseEvaluator, rp: &RepoPkg) -> bool {
    let meta = PkgMeta::from(rp);
    eval.check_mask(&meta).is_none() && eval.check_keywords(&meta).is_ok()
}

/// Picks the highest visible `RepoPkg` (assuming `repo_pkgs` is sorted descending
/// by CPV), falling back to the first entry when none are visible.
pub(super) fn best_visible_or_first<'a>(
    eval: &UseEvaluator,
    repo_pkgs: &[&'a RepoPkg],
) -> Option<&'a RepoPkg> {
    repo_pkgs
        .iter()
        .copied()
        .find(|p| is_visible_repo(eval, p))
        .or_else(|| repo_pkgs.first().copied())
}

fn hidden_use_prefixes(vars: &[String]) -> Vec<String> {
    vars.iter()
        .filter(|v| !v.is_empty())
        .map(|v| format!("{}_", v.to_ascii_lowercase()))
        .collect()
}

/// Builds a hydrated [`PkgCard`] from VDB, repository, uncached overlay, and
/// binpkg slices plus optional [`UseDescIndex`] descriptions.
#[allow(clippy::too_many_arguments)]
pub(super) fn build_pkg_card(
    config: &PortageConfig,
    eval: &UseEvaluator,
    cpn: &str,
    repo_hint: Option<&str>,
    in_world: bool,
    vdb_pkgs: &[&VdbPkg],
    repo_pkgs: &[&RepoPkg],
    uncached: &[&UncachedEbuild],
    bin_pkgs: &[&BinpkgEntry],
    use_desc: Option<&UseDescIndex>,
) -> PkgCard {
    let installed_cpvs: HashSet<String> = vdb_pkgs.iter().map(|v| v.cpv.to_string()).collect();
    let split_var = |k: &str| -> Vec<String> {
        config
            .var(k)
            .map(|s| s.split_whitespace().map(str::to_owned).collect())
            .unwrap_or_default()
    };
    let use_expand = split_var("USE_EXPAND");
    let use_expand_hidden = split_var("USE_EXPAND_HIDDEN");
    let hidden_prefixes = hidden_use_prefixes(&use_expand_hidden);
    let cpn_parsed = cpn.parse().ok();

    let installed: Vec<CardInstalled> = vdb_pkgs
        .iter()
        .map(|v| CardInstalled {
            cpv: v.cpv.to_string(),
            version: v.cpv.version.to_string(),
            slot: v.slot.to_string(),
            repo: v.repo.clone(),
            size: v.size,
            use_flags: build_vdb_use_flags(v, &hidden_prefixes),
        })
        .collect();

    let mut available = Vec::with_capacity(repo_pkgs.len() + uncached.len());
    for rp in repo_pkgs {
        let cpv_str = rp.cpv.to_string();
        let meta = PkgMeta::from(*rp);
        let (badge, badge_color, note) = classify_visibility(
            eval.check_mask(&meta),
            eval.check_keywords(&meta).err(),
            eval.keyword_status(&meta),
        );
        let keywords = rp
            .keywords
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(" ");
        let matching_bins = bin_pkgs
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
        let exact_inst = vdb_pkgs
            .iter()
            .any(|v| v.cpv == rp.cpv && (v.repo.is_empty() || v.repo == rp.repo));
        let matched_elsewhere = vdb_pkgs.iter().any(|v| {
            v.cpv == rp.cpv && repo_pkgs.iter().any(|r| r.cpv == v.cpv && r.repo == v.repo)
        });
        available.push(CardAvailable {
            cpv: cpv_str.clone(),
            version: rp.cpv.version.to_string(),
            slot: rp.slot.to_string(),
            base_slot: rp.slot.slot.clone(),
            repo: rp.repo.clone(),
            keywords,
            badge,
            badge_color,
            note,
            installed: exact_inst || (!matched_elsewhere && installed_cpvs.contains(&cpv_str)),
            binpkgs: matching_bins,
        });
    }
    for u in uncached {
        let cpv_str = u.cpv.to_string();
        available.push(CardAvailable {
            cpv: cpv_str.clone(),
            version: u.cpv.version.to_string(),
            repo: u.repo.clone(),
            badge: "?",
            badge_color: "2",
            note: Some("uncached overlay".to_owned()),
            installed: installed_cpvs.contains(&cpv_str),
            ..Default::default()
        });
    }

    let binpkgs = bin_pkgs
        .iter()
        .map(|b| CardBinpkg {
            cpv: b.cpv.to_string(),
            build_id: b.build_id,
            size: b.size,
            is_remote: b.is_remote,
            binhost: b.binhost.clone(),
        })
        .collect();

    let first_vdb = vdb_pkgs.first().copied();
    let vdb_str = |f: fn(&VdbPkg) -> &str| first_vdb.map(f);
    let (description, homepage, license, eff_use, fallback_repo) =
        if let Some(rp) = best_visible_or_first(eval, repo_pkgs) {
            (
                non_empty(&rp.description, vdb_str(|v| &v.description)),
                non_empty(&rp.homepage, vdb_str(|v| &v.homepage)),
                non_empty(&rp.license, vdb_str(|v| &v.license)),
                Some(eval.eval_use(&PkgMeta::from(rp))),
                rp.repo.clone(),
            )
        } else if let Some(u) = uncached.first().copied() {
            (
                non_empty("", vdb_str(|v| &v.description)),
                non_empty("", vdb_str(|v| &v.homepage)),
                non_empty("", vdb_str(|v| &v.license)),
                None,
                u.repo.clone(),
            )
        } else if let Some(vp) = first_vdb {
            (
                vp.description.trim().to_owned(),
                vp.homepage.trim().to_owned(),
                vp.license.trim().to_owned(),
                Some(eval.eval_use(&PkgMeta::from(vp))),
                vp.repo.clone(),
            )
        } else if let Some(bp) = bin_pkgs.first().copied() {
            (
                String::new(),
                String::new(),
                bp.license.trim().to_owned(),
                Some(eval.eval_use(&PkgMeta::from(bp))),
                bp.repo.clone(),
            )
        } else {
            Default::default()
        };

    let use_flags = eff_use
        .map(|eff| {
            build_use_list(&eff, &|flag| {
                use_desc.and_then(|idx| idx.describe(cpn_parsed.as_ref(), flag).map(str::to_owned))
            })
        })
        .unwrap_or_default();

    PkgCard {
        cpn: cpn.to_owned(),
        repo: repo_hint
            .filter(|r| !r.is_empty())
            .map(str::to_owned)
            .unwrap_or(fallback_repo),
        in_world,
        description,
        homepage,
        license,
        installed,
        available,
        binpkgs,
        use_flags,
        use_expand,
        use_expand_hidden,
    }
}

fn classify_visibility(
    masked: Option<mortis_store::use_eval::MaskInfo>,
    kw_err: Option<mortis_store::use_eval::KeywordMismatch>,
    kw_status: KeywordStatus,
) -> (&'static str, &'static str, Option<String>) {
    if let Some(m) = masked {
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
    }
}

fn non_empty(primary: &str, fallback: Option<&str>) -> String {
    let p = primary.trim();
    if !p.is_empty() {
        p.to_owned()
    } else {
        fallback.unwrap_or("").trim().to_owned()
    }
}

fn build_use_list(
    eff: &EffectiveUse,
    lookup_desc: &impl Fn(&str) -> Option<String>,
) -> Vec<CardUseFlag> {
    let mut flags: Vec<CardUseFlag> = eff
        .iuse
        .iter()
        .map(|name| CardUseFlag {
            name: name.clone(),
            enabled: eff.enabled.contains(name),
            forced: eff.forced.contains(name),
            masked: eff.masked.contains(name),
            description: lookup_desc(name),
        })
        .collect();
    flags.sort_by(|a, b| {
        (!a.enabled)
            .cmp(&(!b.enabled))
            .then_with(|| a.name.cmp(&b.name))
    });
    flags
}

fn build_vdb_use_flags(vdb: &VdbPkg, hidden_prefixes: &[String]) -> Vec<CardUseFlag> {
    let is_hidden = |flag: &str| hidden_prefixes.iter().any(|pfx| flag.starts_with(pfx));
    let mut names: BTreeSet<&str> = vdb
        .iuse
        .iter()
        .map(|e| e.flag.as_str())
        .filter(|f| !is_hidden(f))
        .collect();
    if names.is_empty() {
        names.extend(
            vdb.use_enabled
                .iter()
                .map(String::as_str)
                .filter(|f| !is_hidden(f)),
        );
    }
    let mut flags: Vec<CardUseFlag> = names
        .into_iter()
        .map(|name| CardUseFlag {
            name: name.to_owned(),
            enabled: vdb.use_enabled.contains(name),
            ..Default::default()
        })
        .collect();
    flags.sort_by(|a, b| {
        (!a.enabled)
            .cmp(&(!b.enabled))
            .then_with(|| a.name.cmp(&b.name))
    });
    flags
}

/// Returns plain (uncolored) display text for a USE flag (`flag`, `-flag`, `(flag)`).
pub(super) fn plain_use_flag_text(f: &CardUseFlag, label: &str) -> String {
    let raw = if f.enabled {
        label.to_owned()
    } else {
        format!("-{label}")
    };
    if f.forced || f.masked {
        format!("({raw})")
    } else {
        raw
    }
}

/// Renders a single USE flag in Gentoo Portage colors (red=enabled, blue=disabled).
pub(super) fn paint_use_flag(f: &CardUseFlag, label: &str, style: Style) -> String {
    let text = plain_use_flag_text(f, label);
    style.paint(if f.enabled { "31;1" } else { "34;1" }, &text)
}

fn first_line(s: &str) -> Option<&str> {
    s.lines().next().map(str::trim).filter(|l| !l.is_empty())
}

/// Renders an eix-style detailed card for `mortis search` (`< 5` hits or `-v`).
pub(super) fn format_search_detailed_card(
    card: &PkgCard,
    default_repo: &str,
    style: Style,
) -> String {
    let mut out = String::new();
    let name_color = if card.installed.is_empty() {
        "32"
    } else {
        "32;1"
    };
    let _ = write!(
        out,
        "{}  {}",
        style.paint("32;1", "*"),
        style.paint(name_color, &card.cpn)
    );
    if !card.repo.is_empty() && card.repo != default_repo {
        out.push_str(&style.paint("2", &format!("::{}", card.repo)));
    }
    if card.in_world {
        let _ = write!(out, "  {}", style.paint("36;1", "[@world]"));
    }
    out.push('\n');

    if let Some(one) = first_line(&card.description) {
        let _ = writeln!(out, "     {}  {one}", style.paint("1", "Description:"));
    }
    if !card.homepage.is_empty() {
        let _ = writeln!(
            out,
            "     {}     {}",
            style.paint("1", "Homepage:"),
            style.paint("36", &card.homepage)
        );
    }
    if !card.license.is_empty() {
        let _ = writeln!(
            out,
            "     {}      {}",
            style.paint("1", "License:"),
            card.license
        );
    }

    for (idx, inst) in card.installed.iter().rev().enumerate() {
        if idx == 0 {
            let _ = write!(out, "     {}    ", style.paint("1", "Installed:"));
        } else {
            out.push_str("                   ");
        }
        out.push_str(&style.paint("32;1", &inst.version));
        if !inst.slot.is_empty() {
            out.push_str(&style.paint("2", &format!(":{}", inst.slot)));
        }
        if !inst.repo.is_empty() {
            out.push_str(&style.paint("2", &format!("::{}", inst.repo)));
        }
        if inst.size > 0 {
            let _ = write!(
                out,
                "  {}",
                style.paint("2", &format!("({})", human_bytes(inst.size)))
            );
        }
        out.push('\n');
        if !inst.use_flags.is_empty() {
            let flags: Vec<String> = inst
                .use_flags
                .iter()
                .map(|f| paint_use_flag(f, &f.name, style))
                .collect();
            let _ = writeln!(
                out,
                "                   {} {}",
                style.paint("1", "USE:"),
                flags.join(" ")
            );
        }
    }

    if !card.available.is_empty() {
        let mut by_slot: BTreeMap<&str, Vec<&CardAvailable>> = BTreeMap::new();
        for a in card.available.iter().rev() {
            let key = if a.base_slot.is_empty() {
                "?"
            } else {
                a.base_slot.as_str()
            };
            by_slot.entry(key).or_default().push(a);
        }
        for (idx, (slot, versions)) in by_slot.into_iter().enumerate() {
            if idx == 0 {
                let _ = write!(out, "     {}    ", style.paint("1", "Available:"));
            } else {
                out.push_str("                   ");
            }
            let rendered: Vec<String> = versions
                .into_iter()
                .map(|a| format_avail_token(a, default_repo, style))
                .collect();
            let _ = writeln!(
                out,
                "{} {}",
                style.paint("2", &format!("slot {slot}:")),
                rendered.join("  ")
            );
        }
    }

    if card.installed.is_empty() && !card.use_flags.is_empty() {
        let hidden = hidden_use_prefixes(&card.use_expand_hidden);
        let flags: Vec<String> = card
            .use_flags
            .iter()
            .filter(|f| !hidden.iter().any(|p| f.name.starts_with(p)))
            .map(|f| paint_use_flag(f, &f.name, style))
            .collect();
        if !flags.is_empty() {
            let _ = writeln!(
                out,
                "     {} {}",
                style.paint("1", "Effective USE:"),
                flags.join(" ")
            );
        }
    }
    out
}

fn format_avail_token(a: &CardAvailable, default_repo: &str, style: Style) -> String {
    let star = if a.installed {
        style.paint("32;1", "*")
    } else {
        String::new()
    };
    let mut tok = match a.badge {
        "M" | "*" => {
            let v = style.paint(if a.installed { "32;1" } else { "31" }, &a.version);
            format!("{star}{}{v}", style.paint("31;1", "[M]"))
        }
        "~" => {
            let v = style.paint(if a.installed { "32;1" } else { "33" }, &a.version);
            format!("{star}{}{v}", style.paint("33;1", "~"))
        }
        "?" if !a.installed => style.paint("2", &format!("?{}", a.version)),
        _ if a.installed => style.paint("32;1", &format!("*{}", a.version)),
        _ => style.paint("32", &a.version),
    };
    if !a.repo.is_empty() && a.repo != default_repo {
        tok.push_str(&style.paint("2", &format!("::{}", a.repo)));
    }
    if !a.binpkgs.is_empty() {
        let _ = write!(tok, " {}", style.paint("35;1", "[bin]"));
    }
    tok
}

/// Renders compact multi-slot installed summary:
/// `3.12.8:3.12 -> 3.12.9 [bin], 3.13.2:3.13 (latest)`.
pub(super) fn render_slot_upgrades_inline(slots: &[SlotUpgrade], style: Style) -> String {
    slots
        .iter()
        .map(|s| {
            let mut item = format!(
                "{}{}",
                style.paint("32;1", &s.installed),
                style.paint("2", &format!(":{}", s.slot))
            );
            if s.upgradable
                && let Some(avail) = &s.available
            {
                let _ = write!(
                    item,
                    " {} {}",
                    style.paint("2", "->"),
                    style.paint("36;1", avail)
                );
            } else if s.available.as_deref() == Some(s.installed.as_str()) {
                let _ = write!(item, " {}", style.paint("2", "(latest)"));
            }
            if s.has_binpkg {
                let _ = write!(item, " {}", style.paint("35;1", "[bin]"));
            }
            item
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn slot_json(s: &SlotUpgrade) -> Value {
    json!({ "slot": s.slot, "installed": s.installed, "available": s.available, "upgradable": s.upgradable, "binpkg": s.has_binpkg })
}

fn use_flag_json(f: &CardUseFlag, full: bool) -> Value {
    if full {
        json!({ "name": f.name, "enabled": f.enabled, "forced": f.forced, "masked": f.masked })
    } else {
        json!({ "name": f.name, "enabled": f.enabled })
    }
}

/// Serializes `mortis search --json` output (backwards-compatible + additive).
pub(super) fn format_search_json(
    hits: &[SearchHit],
    query_display: &str,
    args: &SearchArgs,
    elapsed_ms: u64,
) -> Value {
    let scope = match args.scope {
        SearchScope::NameAndDesc => "name_and_desc",
        SearchScope::NameOnly => "name_only",
    };
    let results: Vec<Value> = hits
        .iter()
        .map(|h| {
            let mut obj = json!({
                "cpn": h.cpn, "installed": h.installed, "latest": h.latest, "repo": h.repo,
                "binpkg": h.has_binpkg, "description": h.description,
                "upgradable": h.upgradable, "in_world": h.in_world,
            });
            if !h.slots.is_empty() {
                obj["slots"] = json!(h.slots.iter().map(slot_json).collect::<Vec<_>>());
            }
            if let Some(c) = &h.card {
                obj["homepage"] = json!(c.homepage);
                obj["license"] = json!(c.license);
                obj["installed_details"] = json!(c.installed.iter().map(|i| json!({
                    "cpv": i.cpv, "version": i.version, "slot": i.slot, "repo": i.repo, "size": i.size,
                    "use_flags": i.use_flags.iter().map(|f| use_flag_json(f, false)).collect::<Vec<_>>(),
                })).collect::<Vec<_>>());
                obj["use_flags"] = json!(c.use_flags.iter().map(|f| use_flag_json(f, true)).collect::<Vec<_>>());
            }
            obj
        })
        .collect();
    json!({
        "query": query_display, "scope": scope, "installed_only": args.installed_only,
        "count": results.len(), "elapsed_ms": elapsed_ms, "results": results,
    })
}

/// Renders `mortis search` human output (quiet, detailed `< 5`/`-v`, or compact).
#[allow(clippy::too_many_arguments)]
pub(super) fn format_search(
    hits: &[SearchHit],
    query: &str,
    default_repo: &str,
    suggestions: &[String],
    elapsed_ms: u64,
    args: &SearchArgs,
    detailed: bool,
    style: Style,
) -> String {
    if args.verbosity == Verbosity::Quiet {
        return hits.iter().map(|h| format!("{}\n", h.cpn)).collect();
    }
    let mut out = String::new();
    if hits.is_empty() {
        if !query.is_empty() {
            let _ = writeln!(out, "No packages matching '{query}'.");
        } else if args.upgradable {
            out.push_str("No upgradable packages found.\n");
        } else if args.installed_only {
            out.push_str("No installed packages found.\n");
        } else {
            out.push_str("No matching packages found.\n");
        }
        if !suggestions.is_empty() {
            let _ = writeln!(
                out,
                "{} did you mean: {}?",
                style.paint("36;1", "hint:"),
                suggestions.join(", ")
            );
        }
        return out;
    }

    if detailed && hits.iter().any(|h| h.card.is_some()) {
        for (idx, h) in hits.iter().enumerate() {
            if idx > 0 {
                out.push('\n');
            }
            if let Some(card) = &h.card {
                out.push_str(&format_search_detailed_card(card, default_repo, style));
            } else {
                render_compact_hit(h, default_repo, style, &mut out);
            }
        }
    } else {
        for h in hits {
            render_compact_hit(h, default_repo, style, &mut out);
        }
    }

    let noun = if hits.len() == 1 {
        "package"
    } else {
        "packages"
    };
    let hint = if !detailed && args.verbosity == Verbosity::Normal && hits.len() >= 5 {
        " (use -v for slots & USE)"
    } else {
        ""
    };
    let _ = writeln!(
        out,
        "\n{}",
        style.paint(
            "2",
            &format!(
                "Found {} matching {noun} in {elapsed_ms} ms{hint}",
                hits.len()
            )
        )
    );
    out
}

fn render_compact_hit(h: &SearchHit, default_repo: &str, style: Style, out: &mut String) {
    let name_color = if h.installed.is_empty() { "32" } else { "32;1" };
    let _ = write!(
        out,
        "{}  {}",
        style.paint("32;1", "*"),
        style.paint(name_color, &h.cpn)
    );
    if !h.repo.is_empty() && h.repo != default_repo {
        out.push_str(&style.paint("2", &format!("::{}", h.repo)));
    }
    if h.slots.len() > 1 {
        let _ = writeln!(
            out,
            "\n     {} {}",
            style.paint("2", "installed:"),
            render_slot_upgrades_inline(&h.slots, style)
        );
    } else {
        if let Some(slot) = h.slots.first()
            && slot.upgradable
            && let Some(avail) = &slot.available
        {
            let _ = write!(
                out,
                "  {} {} {}",
                style.paint("32;1", &slot.installed),
                style.paint("2", "->"),
                style.paint("36;1", avail)
            );
            if slot.has_binpkg {
                let _ = write!(out, " {}", style.paint("35;1", "[bin]"));
            }
        } else {
            if !h.installed.is_empty() {
                let list = h.installed.join(", ");
                let _ = write!(
                    out,
                    " {}",
                    style.paint("32;1", &format!("[installed {list}]"))
                );
                if let Some(lat) = h.latest.as_deref()
                    && (h.installed.len() != 1 || h.installed[0] != lat)
                {
                    let _ = write!(out, " {}", style.paint("36", &format!("latest {lat}")));
                }
            } else if let Some(lat) = h.latest.as_deref() {
                let _ = write!(out, " {}", style.paint("36", lat));
            }
            if h.has_binpkg {
                let _ = write!(out, " {}", style.paint("35;1", "[bin]"));
            }
        }
        out.push('\n');
    }

    if let Some(one) = first_line(&h.description) {
        let _ = writeln!(out, "     {}", style.paint("2", one));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLAIN: Style = Style::new(false);

    #[test]
    fn formats_detailed_card_ansi_uninstalled_and_multislot_inline() {
        let mk_flag = |n: &str, enabled, masked| CardUseFlag {
            name: n.into(),
            enabled,
            masked,
            ..Default::default()
        };
        let mk_avail = |v: &str, badge: &'static str, installed, bin: bool| CardAvailable {
            cpv: format!("sys-apps/ripgrep-{v}"),
            version: v.into(),
            slot: "0".into(),
            base_slot: "0".into(),
            repo: "gentoo".into(),
            badge,
            installed,
            binpkgs: bin.then(|| "local".into()).into_iter().collect(),
            ..Default::default()
        };
        let mut card = PkgCard {
            cpn: "sys-apps/ripgrep".into(),
            repo: "gentoo".into(),
            in_world: true,
            description: "Fast grep".into(),
            homepage: "https://example.invalid".into(),
            license: "MIT".into(),
            installed: vec![CardInstalled {
                cpv: "sys-apps/ripgrep-14.1.1".into(),
                version: "14.1.1".into(),
                slot: "0".into(),
                repo: "gentoo".into(),
                size: 4 * 1024 * 1024,
                use_flags: vec![
                    mk_flag("pcre2", true, false),
                    mk_flag("debug", false, false),
                ],
            }],
            available: vec![
                mk_avail("9999", "*", false, false),
                mk_avail("14.2.0", "~", false, false),
                mk_avail("14.1.1", " ", true, true),
            ],
            use_flags: vec![mk_flag("pcre2", true, false), mk_flag("debug", false, true)],
            ..Default::default()
        };
        let plain = format_search_detailed_card(&card, "gentoo", PLAIN);
        for s in [
            "*  sys-apps/ripgrep  [@world]\n",
            "Installed:    14.1.1:0::gentoo  (4.0 MiB)\n",
            "USE: pcre2 -debug\n",
            "Available:    slot 0: *14.1.1 [bin]  ~14.2.0  [M]9999\n",
        ] {
            assert!(plain.contains(s), "missing {s:?} in:\n{plain}");
        }
        assert!(!plain.contains('\x1b'));

        let ansi = format_search_detailed_card(&card, "gentoo", Style::new(true));
        for s in [
            "\x1b[31;1mpcre2\x1b[0m",
            "\x1b[34;1m-debug\x1b[0m",
            "\x1b[35;1m[bin]\x1b[0m",
            "\x1b[36;1m[@world]\x1b[0m",
        ] {
            assert!(ansi.contains(s), "{ansi}");
        }

        card.installed.clear();
        card.in_world = false;
        card.repo = "locez".into();
        let u = format_search_detailed_card(&card, "gentoo", PLAIN);
        assert!(
            u.contains("*  sys-apps/ripgrep::locez\n")
                && u.contains("Effective USE: pcre2 (-debug)\n"),
            "{u}"
        );

        let slots = [
            SlotUpgrade {
                slot: "3.12".into(),
                installed: "3.12.8".into(),
                available: Some("3.12.9".into()),
                upgradable: true,
                has_binpkg: true,
            },
            SlotUpgrade {
                slot: "3.13".into(),
                installed: "3.13.2".into(),
                available: Some("3.13.2".into()),
                upgradable: false,
                has_binpkg: false,
            },
        ];
        assert_eq!(
            render_slot_upgrades_inline(&slots, PLAIN),
            "3.12.8:3.12 -> 3.12.9 [bin], 3.13.2:3.13 (latest)"
        );

        for (raw, want) in [
            ("sys-apps/ripgrep", Some("sys-apps/ripgrep")),
            ("dev-lang/python:3.12", Some("dev-lang/python")),
            (
                "app-portage/mortis-bin::locez",
                Some("app-portage/mortis-bin"),
            ),
            (
                ">=sys-apps/ripgrep-14.0:0/0=[pcre2]",
                Some("sys-apps/ripgrep"),
            ),
            ("=sys-apps/ripgrep-14.1*", Some("sys-apps/ripgrep")),
            ("@world", None),
        ] {
            assert_eq!(extract_atom_cpn(raw).as_deref(), want, "{raw}");
        }
    }
}
