//! Pure-Rust read-only query subcommands:
//! - `mortis search` / `-s` / `-S` / `-I`: ranked eix-class package search
//!   (`< 50 ms` on VDB, parallel md5-cache / repository snapshot scan, `< 5` auto-expand
//!   multi-slot + effective USE cards, `--installed`/`--upgradable`/`--repo`/
//!   `--overlay`/`--world`/`--use`/`--exact`/`--compact`)
//! - `mortis why`: strictly VDB-only (`< 50 ms`, never calls `load_repos()`)
//!   reverse-dependency tracer up to `@selected`/`@system`/`@profile`/`@<set>`
//! - `mortis show`: instant package card (VDB + repos + binpkgs + `UseEvaluator`,
//!   no SAT solve)

#[path = "query_card.rs"]
mod card;
#[path = "query_show.rs"]
mod show;

pub(crate) use show::run_show;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::io::{self, Write};
use std::time::Instant;

use mortis_solver::{SolverConfig, WhyChain, WhyReport, WhyTarget, why};
use mortis_store::cache::{
    RepoIndex, RepoPkg, UncachedEbuild, load_repos, load_repos_for_cpns, load_repos_summary,
};
use mortis_store::config::PortageConfig;
use mortis_store::fuzzy::{MatchTier, match_tier, suggest_cpns};
use mortis_store::packages::{BinpkgEntry, BinpkgIndex, load_binpkgs};
use mortis_store::use_eval::UseEvaluator;
use mortis_store::vdb::{
    VdbIndex, VdbPkg, VdbShallowIndex, load_vdb, load_vdb_names, load_vdb_pkg,
};

use crate::args::{SearchArgs, SearchScope, Verbosity, WhyArgs};
use crate::default_opts;
use crate::output::{Style, format_plan_error};
use crate::spinner::Spinner;
use crate::wiring::load_portage_config;
use card::{
    SearchHit, SlotUpgrade, best_visible_or_first, build_pkg_card, default_repo_name,
    extract_atom_cpn, format_search, format_search_json, is_visible_repo,
};

// ---------------------------------------------------------------------------
// mortis search / -s / -S / -I
// ---------------------------------------------------------------------------

enum SearchVdb {
    Shallow(VdbShallowIndex),
    Full(VdbIndex),
}

/// Runs `mortis search` / `mortis -s` / `mortis -S` / `mortis -I`.
pub(crate) fn run_search(mut args: SearchArgs, cfg: SolverConfig) -> Result<u8, String> {
    let t0 = Instant::now();
    let config = load_portage_config(&cfg)?;
    default_opts::apply_display_defaults(
        &config,
        &mut args.verbosity,
        &mut args.color,
        &args.explicit,
    );

    let need_full_repos = args.use_flag.is_some();
    let need_repos = need_full_repos
        || !args.installed_only
        || args.upgradable
        || args.repo.is_some()
        || args.overlay_only;
    let need_full_vdb = need_full_repos
        || (args.installed_only && (args.repo.is_some() || args.overlay_only || args.upgradable));

    let mut spin = Spinner::start(
        "Searching repositories...",
        need_repos && !args.json && args.verbosity != Verbosity::Quiet,
        args.color,
    );
    let (repos, vdb, binpkgs) = std::thread::scope(|s| -> Result<_, String> {
        let hr = need_repos.then(|| {
            s.spawn(|| {
                if need_full_repos {
                    load_repos(&config)
                } else {
                    load_repos_summary(&config)
                }
            })
        });
        let hv = s.spawn(|| {
            if need_full_vdb {
                load_vdb(&config.root).map(SearchVdb::Full)
            } else {
                load_vdb_names(&config.root).map(SearchVdb::Shallow)
            }
        });
        let hb = s.spawn(|| load_binpkgs(&config));
        let repos = hr
            .map(|h| h.join().unwrap().map_err(|e| format!("repos: {e}")))
            .transpose()?
            .unwrap_or_default();
        let vdb = hv.join().unwrap().map_err(|e| format!("vdb: {e}"))?;
        let binpkgs = hb.join().unwrap().map_err(|e| format!("binpkgs: {e}"))?;
        Ok((repos, vdb, binpkgs))
    })?;
    spin.stop();

    let default_repo = default_repo_name(&config);
    let world_cpns: HashSet<String> = config
        .sets
        .selected
        .iter()
        .filter_map(|raw| extract_atom_cpn(raw))
        .collect();

    let mut hits = collect_search_hits(
        &config,
        &repos,
        &vdb,
        &binpkgs,
        &default_repo,
        &world_cpns,
        &args,
    );

    let detailed = !args.compact
        && (args.verbosity == Verbosity::Verbose || (!hits.is_empty() && hits.len() < 5));
    if detailed && (args.json || args.verbosity != Verbosity::Quiet) {
        hydrate_detailed_cards(&config, &repos, need_full_repos, &vdb, &binpkgs, &mut hits)?;
    }

    let elapsed_ms = t0.elapsed().as_millis() as u64;
    let query_display = args.queries.join(" ");
    if args.json {
        let doc = format_search_json(&hits, &query_display, &args, elapsed_ms);
        let text = serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?;
        let _ = writeln!(io::stdout().lock(), "{text}");
        return Ok(0);
    }

    let suggestions = if hits.is_empty() && !query_display.is_empty() {
        let rk = repos.by_cpn.keys().chain(repos.uncached_by_cpn.keys());
        let raw = match &vdb {
            SearchVdb::Shallow(s) => suggest_cpns(&query_display, s.by_cpn.keys().chain(rk), 3),
            SearchVdb::Full(f) => suggest_cpns(&query_display, f.by_cpn.keys().chain(rk), 3),
        };
        raw.into_iter().map(ToString::to_string).collect()
    } else {
        Vec::new()
    };

    let rendered = format_search(
        &hits,
        &query_display,
        &default_repo,
        &suggestions,
        elapsed_ms,
        &args,
        detailed,
        Style::for_stdout(args.color),
    );
    let _ = write!(io::stdout().lock(), "{rendered}");
    Ok(0)
}

/// Pure-Rust case-insensitive glob matcher supporting `*` and `?`.
fn glob_match_ci(pattern: &str, text: &str) -> bool {
    let pat: Vec<char> = pattern.chars().map(|c| c.to_ascii_lowercase()).collect();
    let txt: Vec<char> = text.chars().map(|c| c.to_ascii_lowercase()).collect();
    let (mut pi, mut ti, mut star_pi, mut star_ti) = (0, 0, None, 0);
    while ti < txt.len() {
        if pi < pat.len() && (pat[pi] == '?' || pat[pi] == txt[ti]) {
            (pi, ti) = (pi + 1, ti + 1);
        } else if pi < pat.len() && pat[pi] == '*' {
            (star_pi, pi, star_ti) = (Some(pi), pi + 1, ti);
        } else if let Some(sp) = star_pi {
            star_ti += 1;
            (pi, ti) = (sp + 1, star_ti);
        } else {
            return false;
        }
    }
    pat[pi..].iter().all(|&c| c == '*')
}

fn match_exact_term(cpn: &str, pkg_name: &str, query: &str) -> bool {
    let target = if query.contains('/') { cpn } else { pkg_name };
    if query.contains('*') || query.contains('?') {
        glob_match_ci(query, target)
    } else {
        target.eq_ignore_ascii_case(query)
    }
}

fn match_search_terms(
    cpn: &str,
    pkg_name: &str,
    description: &str,
    queries: &[String],
    scope: SearchScope,
    exact: bool,
) -> Option<(bool, u8)> {
    if queries.is_empty() {
        return Some((false, 0));
    }
    if exact {
        return queries
            .iter()
            .all(|q| match_exact_term(cpn, pkg_name, q))
            .then_some((false, 0));
    }
    let (mut any_desc_only, mut worst_tier) = (false, 0u8);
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
        if scope == SearchScope::NameAndDesc
            && !description.is_empty()
            && let Some(t) = match_tier(description, q).filter(|&t| t != MatchTier::Subsequence)
        {
            any_desc_only = true;
            worst_tier = worst_tier.max(t.as_u8());
            continue;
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
    let (upper_first, rest) = (first.to_ascii_uppercase(), &needle_lower[1..]);
    (0..=hb.len() - needle_lower.len()).any(|i| {
        (hb[i] == first || hb[i] == upper_first)
            && hb[i + 1..i + 1 + rest.len()]
                .iter()
                .zip(rest)
                .all(|(&h, &n)| h.to_ascii_lowercase() == n)
    })
}

fn repo_matches_filter(repo: &str, want: Option<&str>, overlay_only: bool, main: &str) -> bool {
    want.is_none_or(|w| repo == w) && (!overlay_only || (!repo.is_empty() && repo != main))
}

fn prefilter_fuzzy<'a>(
    prepared: &[PreparedQuery<'_>],
    unmatched: &mut Vec<usize>,
    cpn: &str,
    pkg_name: &str,
    scope: SearchScope,
    repo_iter: impl Iterator<Item = &'a RepoPkg>,
) -> Option<bool> {
    unmatched.clear();
    for (qi, pq) in prepared.iter().enumerate() {
        let hit = if pq.has_slash {
            match_tier(cpn, pq.raw).is_some()
        } else {
            match_tier(pkg_name, pq.raw).is_some() || contains_ascii_ci(cpn, &pq.lower)
        };
        if !hit {
            if scope == SearchScope::NameOnly {
                return Some(false);
            }
            unmatched.push(qi);
        }
    }
    if unmatched.is_empty() {
        return Some(true);
    }
    let (mut saw_repo, mut empty_desc, mut prev) = (false, false, None::<&str>);
    for rp in repo_iter {
        saw_repo = true;
        let d = rp.description.as_str();
        if d.is_empty() {
            empty_desc = true;
        } else if prev != Some(d) {
            prev = Some(d);
            if unmatched
                .iter()
                .all(|&q| contains_ascii_ci(d, &prepared[q].lower))
            {
                return Some(true);
            }
        }
    }
    if !saw_repo || empty_desc {
        None // caller may fall back to lazy VDB description check
    } else {
        Some(false)
    }
}

fn compute_slot_upgrades(
    vdb_pkgs: &[&VdbPkg],
    repo_pkgs: &[&RepoPkg],
    binpkgs: &BinpkgIndex,
    eval: &UseEvaluator,
) -> Vec<SlotUpgrade> {
    if vdb_pkgs.is_empty() {
        return Vec::new();
    }
    let mut by_slot: BTreeMap<&str, &VdbPkg> = BTreeMap::new();
    for &vp in vdb_pkgs {
        by_slot
            .entry(vp.slot.slot.as_str())
            .and_modify(|cur| {
                if vp.cpv.version > cur.cpv.version {
                    *cur = vp;
                }
            })
            .or_insert(vp);
    }
    let cpn = &vdb_pkgs[0].cpn;
    by_slot
        .into_iter()
        .map(|(base_slot, vp)| {
            let best_vis = repo_pkgs
                .iter()
                .copied()
                .find(|rp| rp.slot.slot == base_slot && is_visible_repo(eval, rp));
            let upgradable = best_vis.is_some_and(|rp| rp.cpv.version > vp.cpv.version);
            let target = if upgradable {
                best_vis.map(|rp| &rp.cpv)
            } else {
                Some(&vp.cpv)
            };
            SlotUpgrade {
                slot: base_slot.to_owned(),
                installed: vp.cpv.version.to_string(),
                available: best_vis.map(|rp| rp.cpv.version.to_string()),
                upgradable,
                has_binpkg: target.is_some_and(|cpv| binpkgs.get(cpn).any(|b| b.cpv == *cpv)),
            }
        })
        .collect()
}

fn collect_search_hits(
    config: &PortageConfig,
    repos: &RepoIndex,
    vdb: &SearchVdb,
    binpkgs: &BinpkgIndex,
    default_repo: &str,
    world_cpns: &HashSet<String>,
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
    let want_use = args
        .use_flag
        .as_deref()
        .map(|f| f.trim().trim_start_matches(['+', '-']));
    let has_repo_filter = args.repo.is_some() || args.overlay_only;
    let repo_ok =
        |r: &str| repo_matches_filter(r, args.repo.as_deref(), args.overlay_only, default_repo);

    let mut eval: Option<UseEvaluator> = None;
    let mut hits = Vec::new();
    let mut cpn_buf = String::with_capacity(64);
    let mut unmatched = Vec::with_capacity(prepared.len());

    let mut visit = |cpn| {
        let (shallow_cpvs, full_vdb_pkgs): (&[_], Vec<&VdbPkg>) = match vdb {
            SearchVdb::Shallow(s) => (s.get(cpn), Vec::new()),
            SearchVdb::Full(f) => {
                let mut list: Vec<&VdbPkg> = f.get(cpn).collect();
                list.sort_by(|a, b| a.cpv.cmp(&b.cpv));
                (&[], list)
            }
        };
        cpn_buf.clear();
        cpn_buf.push_str(&cpn.category);
        cpn_buf.push('/');
        cpn_buf.push_str(&cpn.package);

        let in_world = world_cpns.contains(&cpn_buf);
        if args.world_only && !in_world {
            return;
        }
        let is_installed = !shallow_cpvs.is_empty() || !full_vdb_pkgs.is_empty();
        let mut cached_vdb_meta: Option<(String, String)> = None;
        let read_vdb_meta = || match vdb {
            SearchVdb::Shallow(s) => shallow_cpvs
                .last()
                .map(|cpv| s.read_repo_and_description(cpv))
                .unwrap_or_default(),
            SearchVdb::Full(_) => full_vdb_pkgs
                .last()
                .map(|vp| (vp.repo.clone(), vp.description.clone()))
                .unwrap_or_default(),
        };

        let mut preferred_vdb_repo = None;
        if has_repo_filter && args.installed_only {
            let Some(vp) = full_vdb_pkgs.iter().rev().find(|vp| repo_ok(&vp.repo)) else {
                return;
            };
            preferred_vdb_repo = Some(vp.repo.clone());
        }

        if !prepared.is_empty() {
            if args.exact {
                if !prepared
                    .iter()
                    .all(|pq| match_exact_term(&cpn_buf, &cpn.package, pq.raw))
                {
                    return;
                }
            } else {
                let it = repos
                    .get(cpn)
                    .filter(|rp| !(has_repo_filter && !args.installed_only) || repo_ok(&rp.repo));
                match prefilter_fuzzy(
                    &prepared,
                    &mut unmatched,
                    &cpn_buf,
                    &cpn.package,
                    args.scope,
                    it,
                ) {
                    Some(true) => {}
                    Some(false) => return,
                    None if is_installed => {
                        let d = &cached_vdb_meta.get_or_insert_with(read_vdb_meta).1;
                        if d.is_empty()
                            || !unmatched
                                .iter()
                                .all(|&q| contains_ascii_ci(d, &prepared[q].lower))
                        {
                            return;
                        }
                    }
                    None => return,
                }
            }
        }

        let mut all_repo_pkgs: Vec<&RepoPkg> = repos.get(cpn).collect();
        all_repo_pkgs.sort_by(|a, b| b.cpv.cmp(&a.cpv).then_with(|| a.repo.cmp(&b.repo)));
        let raw_uncached = repos
            .uncached_by_cpn
            .get(cpn)
            .map(Vec::as_slice)
            .unwrap_or(&[]);

        let filtered_rp: Vec<&RepoPkg>;
        let (sel_repo_pkgs, best_uncached): (&[&RepoPkg], Option<&UncachedEbuild>) =
            if has_repo_filter && !args.installed_only {
                filtered_rp = all_repo_pkgs
                    .iter()
                    .copied()
                    .filter(|p| repo_ok(&p.repo))
                    .collect();
                let uc = raw_uncached
                    .iter()
                    .filter(|u| repo_ok(&u.repo))
                    .max_by(|a, b| a.cpv.cmp(&b.cpv).then_with(|| b.repo.cmp(&a.repo)));
                if filtered_rp.is_empty()
                    && uc.is_none()
                    && (!is_installed
                        || !all_repo_pkgs.is_empty()
                        || !raw_uncached.is_empty()
                        || !repo_ok(&cached_vdb_meta.get_or_insert_with(read_vdb_meta).0))
                {
                    return;
                }
                (&filtered_rp, uc)
            } else {
                let uc = raw_uncached
                    .iter()
                    .max_by(|a, b| a.cpv.cmp(&b.cpv).then_with(|| b.repo.cmp(&a.repo)));
                (&all_repo_pkgs, uc)
            };

        if let Some(want) = want_use {
            let ok = full_vdb_pkgs
                .iter()
                .any(|vp| vp.iuse.iter().any(|e| e.flag == want) || vp.use_enabled.contains(want))
                || sel_repo_pkgs
                    .iter()
                    .any(|rp| rp.iuse.iter().any(|e| e.flag == want));
            if !ok {
                return;
            }
        }

        let best_repo = (!sel_repo_pkgs.is_empty())
            .then(|| {
                best_visible_or_first(
                    eval.get_or_insert_with(|| UseEvaluator::new(config)),
                    sel_repo_pkgs,
                )
            })
            .flatten();

        let vdb_desc = |slot: &mut Option<(String, String)>| {
            if is_installed {
                slot.get_or_insert_with(read_vdb_meta).1.clone()
            } else {
                String::new()
            }
        };
        let (latest, mut repo, description) = match (best_repo, best_uncached) {
            (Some(rp), _) => {
                let d = if rp.description.is_empty() {
                    vdb_desc(&mut cached_vdb_meta)
                } else {
                    rp.description.clone()
                };
                (Some(rp.cpv.version.to_string()), rp.repo.clone(), d)
            }
            (None, Some(u)) => (
                Some(u.cpv.version.to_string()),
                u.repo.clone(),
                vdb_desc(&mut cached_vdb_meta),
            ),
            (None, None) if is_installed => {
                let (r, d) = cached_vdb_meta.get_or_insert_with(read_vdb_meta).clone();
                let top = shallow_cpvs
                    .last()
                    .map(|c| c.version.to_string())
                    .or_else(|| full_vdb_pkgs.last().map(|vp| vp.cpv.version.to_string()));
                (top, r, d)
            }
            (None, None) => return,
        };
        if let Some(pref) = preferred_vdb_repo {
            repo = pref;
        }

        let Some((desc_only, tier)) = match_search_terms(
            &cpn_buf,
            &cpn.package,
            &description,
            &args.queries,
            args.scope,
            args.exact,
        ) else {
            return;
        };

        let owned_vdb: Vec<VdbPkg>;
        let need_shallow_slots = !shallow_cpvs.is_empty()
            && (shallow_cpvs.len() > 1
                || best_repo.is_some_and(|rp| {
                    shallow_cpvs
                        .last()
                        .is_some_and(|i| rp.cpv.version > i.version)
                }));
        let vdb_refs: Vec<&VdbPkg> = if !full_vdb_pkgs.is_empty() {
            full_vdb_pkgs
        } else if need_shallow_slots {
            owned_vdb = shallow_cpvs
                .iter()
                .filter_map(|cpv| load_vdb_pkg(&config.root, cpv).ok().flatten())
                .collect();
            owned_vdb.iter().collect()
        } else {
            Vec::new()
        };

        let slots = if vdb_refs.is_empty() {
            Vec::new()
        } else {
            let ev = eval.get_or_insert_with(|| UseEvaluator::new(config));
            compute_slot_upgrades(&vdb_refs, &all_repo_pkgs, binpkgs, ev)
        };
        let upgradable = slots.iter().any(|s| s.upgradable);
        if args.upgradable && !upgradable {
            return;
        }

        let installed = match vdb {
            SearchVdb::Shallow(_) => shallow_cpvs
                .iter()
                .rev()
                .map(|c| c.version.to_string())
                .collect(),
            SearchVdb::Full(_) => vdb_refs
                .iter()
                .rev()
                .map(|vp| vp.cpv.version.to_string())
                .collect(),
        };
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
            upgradable,
            in_world,
            slots,
            card: None,
        });
    };

    if !args.installed_only {
        repos.by_cpn.keys().for_each(&mut visit);
        for cpn in repos.uncached_by_cpn.keys() {
            if !repos.by_cpn.contains_key(cpn) {
                visit(cpn);
            }
        }
    }
    let visit_vdb = |cpn| {
        if args.installed_only
            || (!repos.by_cpn.contains_key(cpn) && !repos.uncached_by_cpn.contains_key(cpn))
        {
            visit(cpn);
        }
    };
    match vdb {
        SearchVdb::Shallow(s) => s.by_cpn.keys().for_each(visit_vdb),
        SearchVdb::Full(f) => f.by_cpn.keys().for_each(visit_vdb),
    }

    if args.queries.is_empty() {
        hits.sort_by(|a, b| a.cpn.cmp(&b.cpn));
    } else {
        hits.sort_by(|a, b| {
            (a.desc_only, a.tier, a.pkg_name.len(), &a.cpn).cmp(&(
                b.desc_only,
                b.tier,
                b.pkg_name.len(),
                &b.cpn,
            ))
        });
    }
    hits
}

/// Hydrates full `RepoPkg` and `VdbPkg` metadata ONLY for matched hits when
/// rendering detailed cards (`1..=4` hits in Normal mode or `-v`).
fn hydrate_detailed_cards(
    config: &PortageConfig,
    existing_repos: &RepoIndex,
    already_full_repos: bool,
    vdb: &SearchVdb,
    binpkgs: &BinpkgIndex,
    hits: &mut [SearchHit],
) -> Result<(), String> {
    if hits.is_empty() {
        return Ok(());
    }
    let matched_cpns: HashSet<_> = hits.iter().filter_map(|h| h.cpn.parse().ok()).collect();
    let (hydrated_repos, loaded_vdb) = std::thread::scope(|s| {
        let hr =
            (!already_full_repos).then(|| s.spawn(|| load_repos_for_cpns(config, &matched_cpns)));
        let hv = s.spawn(|| -> HashMap<String, Vec<VdbPkg>> {
            let SearchVdb::Shallow(shallow) = vdb else {
                return HashMap::new();
            };
            matched_cpns
                .iter()
                .filter_map(|cpn| {
                    let mut pkgs: Vec<_> = shallow
                        .get(cpn)
                        .iter()
                        .filter_map(|cpv| load_vdb_pkg(&config.root, cpv).ok().flatten())
                        .collect();
                    pkgs.sort_by(|a, b| b.cpv.cmp(&a.cpv));
                    (!pkgs.is_empty()).then(|| (cpn.to_string(), pkgs))
                })
                .collect()
        });
        let r = hr
            .map(|h| h.join().unwrap().map_err(|e| format!("repos: {e}")))
            .transpose();
        (r, hv.join().unwrap())
    });
    let hydrated_repos = hydrated_repos?;
    let repos_ref = hydrated_repos.as_ref().unwrap_or(existing_repos);
    let eval = UseEvaluator::new(config);

    for hit in hits.iter_mut() {
        let Ok(cpn) = hit.cpn.parse() else { continue };
        let mut vdb_pkgs: Vec<&VdbPkg> = match vdb {
            SearchVdb::Full(f) => f.get(&cpn).collect(),
            SearchVdb::Shallow(_) => loaded_vdb
                .get(&hit.cpn)
                .map(|v| v.iter().collect())
                .unwrap_or_default(),
        };
        vdb_pkgs.sort_by(|a, b| b.cpv.cmp(&a.cpv));
        let mut repo_pkgs: Vec<&RepoPkg> = repos_ref.get(&cpn).collect();
        repo_pkgs.sort_by(|a, b| b.cpv.cmp(&a.cpv).then_with(|| a.repo.cmp(&b.repo)));
        let mut uncached: Vec<&UncachedEbuild> = repos_ref
            .uncached_by_cpn
            .get(&cpn)
            .into_iter()
            .flatten()
            .collect();
        uncached.sort_by(|a, b| b.cpv.cmp(&a.cpv).then_with(|| a.repo.cmp(&b.repo)));
        let mut bin_pkgs: Vec<&BinpkgEntry> = binpkgs.get(&cpn).collect();
        bin_pkgs.sort_by(|a, b| {
            b.cpv
                .cmp(&a.cpv)
                .then_with(|| a.is_remote.cmp(&b.is_remote))
        });

        if hit.slots.is_empty() && !vdb_pkgs.is_empty() {
            hit.slots = compute_slot_upgrades(&vdb_pkgs, &repo_pkgs, binpkgs, &eval);
            hit.upgradable = hit.slots.iter().any(|s| s.upgradable);
        }
        if hit.upgradable
            && let Some(best) = best_visible_or_first(&eval, &repo_pkgs)
        {
            hit.latest = Some(best.cpv.version.to_string());
        }
        hit.card = Some(build_pkg_card(
            config,
            &eval,
            &hit.cpn,
            Some(&hit.repo),
            hit.in_world,
            &vdb_pkgs,
            &repo_pkgs,
            &uncached,
            &bin_pkgs,
            None,
        ));
    }
    Ok(())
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

    let rendered = format_why(&report, args.verbosity, Style::for_stdout(args.color));
    let _ = write!(io::stdout().lock(), "{rendered}");
    Ok(0)
}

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn search_ranks_name_exact_and_glob_matching() {
        let nd = SearchScope::NameAndDesc;
        let no = SearchScope::NameOnly;
        let run = |cpn, pn, d, q: &str, s| match_search_terms(cpn, pn, d, &[q.into()], s, false);
        assert_eq!(
            run("sys-apps/ripgrep", "ripgrep", "Fast grep", "ripgrep", nd),
            Some((false, 0))
        );
        assert_eq!(
            run(
                "app-misc/demo",
                "demo",
                "Search tool combining ag",
                "combining",
                nd
            ),
            Some((true, 2))
        );
        assert_eq!(
            run(
                "app-misc/demo",
                "demo",
                "Search tool combining ag",
                "combining",
                no
            ),
            None
        );
        assert_eq!(
            run(
                "app-misc/demo",
                "demo",
                "Provides image manipulation",
                "vim",
                nd
            ),
            None
        );
        for (q, want) in [
            ("RIPGREP", true),
            ("rip", false),
            ("rip*", true),
            ("sys-*/rip?rep", true),
            ("dev-*/rip*", false),
        ] {
            assert_eq!(
                match_exact_term("sys-apps/ripgrep", "ripgrep", q),
                want,
                "{q}"
            );
        }
    }
}
