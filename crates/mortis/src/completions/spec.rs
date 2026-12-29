//! Slot (`cat/pkg:<TAB>`), version (`=cat/pkg-<TAB>`), and standalone
//! `--deselect` (`@world`) completion helpers + PMS 3.3 version comparator.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use super::Candidate;
use super::atoms::{
    MAX_ATOMS, dir_subdirs, discover_repo_configs, fuzzy_tier, split_atom_op, split_pf,
    valid_slash_parts,
};

/// Compares two PMS 3.2 version strings per PMS 3.3 (oldest < newest).
pub(crate) fn cmp_pms_version(a: &str, b: &str) -> Ordering {
    let (ca, ra) = split_rev(a);
    let (cb, rb) = split_rev(b);
    let (na, la, sa) = split_version_parts(ca);
    let (nb, lb, sb) = split_version_parts(cb);

    for (idx, (xa, xb)) in na.iter().zip(&nb).enumerate() {
        let ord = if idx == 0 {
            cmp_uint(xa, xb)
        } else if xa.starts_with('0') || xb.starts_with('0') {
            xa.trim_end_matches('0').cmp(xb.trim_end_matches('0'))
        } else {
            cmp_uint(xa, xb)
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    na.len()
        .cmp(&nb.len())
        .then_with(|| la.cmp(&lb))
        .then_with(|| cmp_suffixes(&sa, &sb))
        .then_with(|| ra.cmp(&rb))
}

fn split_rev(v: &str) -> (&str, u64) {
    match v.rsplit_once("-r") {
        Some((head, rev)) if !rev.is_empty() && rev.bytes().all(|b| b.is_ascii_digit()) => {
            (head, rev.parse::<u64>().unwrap_or(0))
        }
        _ => (v, 0),
    }
}

fn split_version_parts(core: &str) -> (Vec<&str>, Option<u8>, Vec<(i8, u64)>) {
    let b = core.as_bytes();
    let mut nums = Vec::new();
    let mut i = 0;
    loop {
        let start = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        nums.push(&core[start..i]);
        if i < b.len() && b[i] == b'.' {
            i += 1;
        } else {
            break;
        }
    }
    let letter = if i < b.len() && b[i].is_ascii_lowercase() {
        let ch = b[i];
        i += 1;
        Some(ch)
    } else {
        None
    };
    let mut suffixes = Vec::new();
    while i < b.len() && b[i] == b'_' {
        let rest = &core[i + 1..];
        let (rank, klen) = if rest.starts_with("alpha") {
            (-4, 5)
        } else if rest.starts_with("beta") {
            (-3, 4)
        } else if rest.starts_with("pre") {
            (-2, 3)
        } else if rest.starts_with("rc") {
            (-1, 2)
        } else if rest.starts_with('p') {
            (1, 1)
        } else {
            break;
        };
        i += 1 + klen;
        let num_start = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        let n = core[num_start..i].parse::<u64>().unwrap_or(0);
        suffixes.push((rank, n));
    }
    (nums, letter, suffixes)
}

fn cmp_uint(a: &str, b: &str) -> Ordering {
    let a = a.trim_start_matches('0');
    let b = b.trim_start_matches('0');
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

fn cmp_suffixes(a: &[(i8, u64)], b: &[(i8, u64)]) -> Ordering {
    let max_len = a.len().max(b.len());
    for i in 0..max_len {
        let sa = a.get(i).copied().unwrap_or((0, 0));
        let sb = b.get(i).copied().unwrap_or((0, 0));
        let ord = sa.0.cmp(&sb.0).then_with(|| sa.1.cmp(&sb.1));
        if ord != Ordering::Equal {
            return ord;
        }
    }
    Ordering::Equal
}

fn cmp_slot_desc(a: &str, b: &str) -> Ordering {
    let (ab, asub) = a.split_once('/').unwrap_or((a, ""));
    let (bb, bsub) = b.split_once('/').unwrap_or((b, ""));
    cmp_pms_version(bb, ab)
        .then_with(|| cmp_pms_version(bsub, asub))
        .then_with(|| b.cmp(a))
}

fn select_slot<'a>(raw: &'a str, slot_pfx: &str) -> &'a str {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "0";
    }
    if slot_pfx.contains('/') {
        trimmed
    } else {
        trimmed.split_once('/').map_or(trimmed, |(base, _)| base)
    }
}

/// Slot completion (`cat/pkg:<TAB>`) against VDB for `mortis prune`.
pub(super) fn complete_vdb_slot(root: &Path, op: &str, cp: &str, slot_pfx: &str) -> Vec<Candidate> {
    let Some((cat, pn)) = cp.split_once('/') else {
        return Vec::new();
    };
    if !valid_slash_parts(cat, pn) {
        return Vec::new();
    }
    let mut by_slot: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (pf, dir) in dir_subdirs(&root.join("var/db/pkg").join(cat)) {
        if pf.contains("-MERGING-") {
            continue;
        }
        let Some((p, ver)) = split_pf(&pf) else {
            continue;
        };
        if p != pn {
            continue;
        }
        let raw_slot = fs::read_to_string(dir.join("SLOT")).unwrap_or_else(|_| "0".into());
        let slot = select_slot(&raw_slot, slot_pfx);
        if slot.starts_with(slot_pfx) {
            by_slot
                .entry(slot.to_owned())
                .or_default()
                .push(ver.to_owned());
        }
    }
    let mut entries: Vec<(String, Vec<String>)> = by_slot.into_iter().collect();
    entries.sort_by(|a, b| cmp_slot_desc(&a.0, &b.0));
    entries
        .into_iter()
        .take(MAX_ATOMS)
        .map(|(slot, mut vers)| {
            vers.sort_by(|a, b| cmp_pms_version(b, a));
            Candidate::new(
                format!("{op}{cp}:{slot}"),
                format!("installed: {}", vers.join(", ")),
            )
        })
        .collect()
}

/// Slot completion (`cat/pkg:<TAB>`) across configured repos + VDB.
pub(super) fn complete_repo_slot(
    repos: &[(String, PathBuf)],
    root: &Path,
    op: &str,
    cp: &str,
    slot_pfx: &str,
) -> Vec<Candidate> {
    let Some((cat, pn)) = cp.split_once('/') else {
        return Vec::new();
    };
    if !valid_slash_parts(cat, pn) {
        return Vec::new();
    }
    let mut installed_slots: BTreeSet<String> = BTreeSet::new();
    for (pf, dir) in dir_subdirs(&root.join("var/db/pkg").join(cat)) {
        if !pf.contains("-MERGING-")
            && split_pf(&pf).is_some_and(|(p, _)| p == pn)
            && let Ok(raw) = fs::read_to_string(dir.join("SLOT"))
        {
            installed_slots.insert(select_slot(&raw, slot_pfx).to_owned());
        }
    }

    let mut by_slot: BTreeMap<String, Option<String>> = BTreeMap::new();
    for (repo_name, repo_loc) in repos {
        let pkg_dir = repo_loc.join(cat).join(pn);
        let Ok(entries) = fs::read_dir(&pkg_dir) else {
            continue;
        };
        let canon_loc = fs::canonicalize(repo_loc).ok();
        for entry in entries.flatten() {
            let Some(fname) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let Some(pf) = fname.strip_suffix(".ebuild") else {
                continue;
            };
            let raw_slot =
                read_repo_slot(root, repo_loc, canon_loc.as_deref(), cat, pf, &entry.path())
                    .unwrap_or_else(|| "0".into());
            let slot = select_slot(&raw_slot, slot_pfx);
            if slot.starts_with(slot_pfx) {
                by_slot
                    .entry(slot.to_owned())
                    .or_insert_with(|| Some(repo_name.clone()));
            }
        }
    }
    for slot in &installed_slots {
        if slot.starts_with(slot_pfx) {
            by_slot.entry(slot.clone()).or_insert(None);
        }
    }

    let mut slots: Vec<(String, Option<String>)> = by_slot.into_iter().collect();
    slots.sort_by(|a, b| cmp_slot_desc(&a.0, &b.0));
    slots
        .into_iter()
        .take(MAX_ATOMS)
        .map(|(slot, repo)| {
            let inst = installed_slots.contains(&slot);
            let desc = match (repo, inst) {
                (Some(r), true) => format!("{r} [installed]"),
                (Some(r), false) => r,
                (None, _) => "installed".to_owned(),
            };
            Candidate::new(format!("{op}{cp}:{slot}"), desc)
        })
        .collect()
}

fn read_repo_slot(
    root: &Path,
    repo_loc: &Path,
    canon_loc: Option<&Path>,
    cat: &str,
    pf: &str,
    ebuild_path: &Path,
) -> Option<String> {
    let md5_path = repo_loc.join("metadata/md5-cache").join(cat).join(pf);
    if let Some(s) = read_cache_slot(&md5_path) {
        return Some(s);
    }
    let dep_base = root.join("var/cache/edb/dep");
    for loc in std::iter::once(repo_loc).chain(canon_loc) {
        let rel = loc.strip_prefix("/").unwrap_or(loc);
        if let Some(s) = read_cache_slot(&dep_base.join(rel).join(cat).join(pf)) {
            return Some(s);
        }
    }
    read_ebuild_slot(ebuild_path)
}

fn read_cache_slot(path: &Path) -> Option<String> {
    let text = fs::read_to_string(path).ok()?;
    for line in text.lines() {
        if let Some(val) = line.strip_prefix("SLOT=") {
            let v = val.trim();
            if !v.is_empty() {
                return Some(v.to_owned());
            }
        }
    }
    None
}

fn read_ebuild_slot(path: &Path) -> Option<String> {
    let text = fs::read_to_string(path).ok()?;
    for line in text.lines().take(60) {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("SLOT=") {
            let raw = rest.split('#').next().unwrap_or("").trim();
            let val = raw.trim_matches('"').trim_matches('\'');
            if !val.is_empty() && !val.contains('$') {
                return Some(val.to_owned());
            }
        }
    }
    None
}

/// Version completion (`=cat/pkg-<TAB>`) against VDB for `mortis prune`.
pub(super) fn complete_vdb_version(
    root: &Path,
    op: &str,
    cat: &str,
    pkg_part: &str,
) -> Vec<Candidate> {
    let mut hits: Vec<(String, String)> = Vec::new();
    for (pf, _) in dir_subdirs(&root.join("var/db/pkg").join(cat)) {
        if pf.contains("-MERGING-") || !pf.starts_with(pkg_part) {
            continue;
        }
        let Some((pn, ver)) = split_pf(&pf) else {
            continue;
        };
        if pkg_part.len() > pn.len()
            && pkg_part.as_bytes()[pn.len()] == b'-'
            && pkg_part.starts_with(pn)
        {
            hits.push((pf.clone(), ver.to_owned()));
        }
    }
    hits.sort_by(|a, b| cmp_pms_version(&b.1, &a.1).then_with(|| a.0.cmp(&b.0)));
    hits.into_iter()
        .take(MAX_ATOMS)
        .map(|(pf, _)| Candidate::new(format!("{op}{cat}/{pf}"), "installed"))
        .collect()
}

/// Version completion (`=cat/pkg-<TAB>`) across configured repos (+ `[installed]`).
pub(super) fn complete_repo_version(
    repos: &[(String, PathBuf)],
    root: &Path,
    op: &str,
    cat: &str,
    pkg_part: &str,
) -> Vec<Candidate> {
    let pn_candidates: Vec<&str> = pkg_part
        .match_indices('-')
        .filter(|&(idx, _)| idx > 0)
        .map(|(idx, _)| &pkg_part[..idx])
        .collect();
    if pn_candidates.is_empty() {
        return Vec::new();
    }
    let mut by_pf: BTreeMap<String, (String, String)> = BTreeMap::new();
    for (repo_name, repo_loc) in repos {
        for &pn in &pn_candidates {
            let pkg_dir = repo_loc.join(cat).join(pn);
            let Ok(entries) = fs::read_dir(&pkg_dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let Some(fname) = entry.file_name().to_str().map(str::to_owned) else {
                    continue;
                };
                let Some(pf) = fname.strip_suffix(".ebuild") else {
                    continue;
                };
                if !pf.starts_with(pkg_part) {
                    continue;
                }
                if let Some((p, ver)) = split_pf(pf)
                    && p == pn
                {
                    by_pf
                        .entry(pf.to_owned())
                        .or_insert_with(|| (ver.to_owned(), repo_name.clone()));
                }
            }
        }
    }
    let vdb_cat = root.join("var/db/pkg").join(cat);
    let mut hits: Vec<(String, String, String)> = by_pf
        .into_iter()
        .map(|(pf, (ver, repo))| (pf, ver, repo))
        .collect();
    hits.sort_by(|a, b| cmp_pms_version(&b.1, &a.1).then_with(|| a.0.cmp(&b.0)));
    hits.into_iter()
        .take(MAX_ATOMS)
        .map(|(pf, _, repo)| {
            let desc = if vdb_cat.join(&pf).is_dir() {
                format!("{repo} [installed]")
            } else {
                repo
            };
            Candidate::new(format!("{op}{cat}/{pf}"), desc)
        })
        .collect()
}

/// Fast `< 0.5 ms` `@world` + `@world_sets` completion for standalone
/// `mortis --deselect <TAB>`.
pub(super) fn complete_world_atoms(root: &Path, cur: &str) -> Vec<Candidate> {
    let mut atoms: BTreeSet<String> = BTreeSet::new();
    if let Ok(text) = fs::read_to_string(root.join("var/lib/portage/world")) {
        for raw in text.lines() {
            let line = raw.trim();
            if !line.is_empty() && !line.starts_with('#') {
                atoms.insert(line.to_owned());
            }
        }
    }
    if let Ok(text) = fs::read_to_string(root.join("var/lib/portage/world_sets")) {
        for raw in text.lines() {
            let line = raw.trim();
            if !line.is_empty() && !line.starts_with('#') {
                let set_tok = if line.starts_with('@') {
                    line.to_owned()
                } else {
                    format!("@{line}")
                };
                atoms.insert(set_tok);
            }
        }
    }
    if atoms.is_empty() {
        return Vec::new();
    }
    if cur.is_empty() {
        return atoms
            .into_iter()
            .take(MAX_ATOMS)
            .map(|a| Candidate::new(a, "@world"))
            .collect();
    }

    let (_, q_raw) = split_atom_op(cur);
    let mut ranked: Vec<(u8, usize, String)> = Vec::new();
    for atom in atoms {
        let tier = match_world_atom(&atom, q_raw);
        if let Some(t) = tier {
            ranked.push((t, atom.len(), atom));
        }
    }
    ranked.sort_by(|a, b| (a.0, a.1, &a.2).cmp(&(b.0, b.1, &b.2)));
    ranked
        .into_iter()
        .take(MAX_ATOMS)
        .map(|(_, _, a)| Candidate::new(a, "@world"))
        .collect()
}

fn match_world_atom(raw: &str, q: &str) -> Option<u8> {
    let (_, rest) = split_atom_op(raw);
    let core = rest.split("::").next().unwrap_or(rest);
    let core = core.split(':').next().unwrap_or(core);
    if let Some((cat_q, pkg_q)) = q.split_once('/') {
        let (cat, pkg) = core.split_once('/')?;
        let pn = split_pf(pkg).map_or(pkg, |(p, _)| p);
        let ct = fuzzy_tier(cat, cat_q)?;
        let pt = if pkg_q.is_empty() {
            0
        } else {
            fuzzy_tier(pn, pkg_q).or_else(|| fuzzy_tier(pkg, pkg_q))?
        };
        return Some(pt.max(ct));
    }
    let pn = core
        .split_once('/')
        .map_or(core, |(_, p)| split_pf(p).map_or(p, |(name, _)| name));
    fuzzy_tier(pn, q).or_else(|| fuzzy_tier(raw, q))
}

/// Dynamic repository name completion for `mortis sync <prefix>`, backed by
/// `mortis_store::config::load_sync_repos` (respecting `--config-root`,
/// `--root`, and `--repo-override` already present on the command line, and
/// suppressing host `/var/db/repos/gentoo` fallback when `config_root != "/"`).
pub(super) fn complete_sync_repos(
    config_root: &Path,
    root: &Path,
    repo_overrides: &[(String, PathBuf)],
    cur: &str,
) -> Vec<Candidate> {
    let (_, repos) = discover_repo_configs(config_root, root, repo_overrides);
    let cur_lower = cur.to_ascii_lowercase();
    let mut out: Vec<Candidate> = repos
        .into_iter()
        .filter(|r| r.name.to_ascii_lowercase().starts_with(&cur_lower))
        .map(|r| {
            let desc = match r.sync_type.as_deref() {
                Some(st) => format!("{st} ({})", r.location.display()),
                None => format!("local ({})", r.location.display()),
            };
            Candidate::new(r.name, desc)
        })
        .collect();
    out.sort_by(|a, b| a.value.cmp(&b.value));
    out
}

/// Dynamic USE flag completion backed by [`mortis_store::use_desc::UseDescIndex`]
/// for `mortis use <flag>` and `mortis search --use <flag>`.
pub(super) fn complete_use_flags(
    config_root: &Path,
    root: &Path,
    repo_overrides: &[(String, PathBuf)],
    cur: &str,
) -> Vec<Candidate> {
    let (main_repo, repos) = discover_repo_configs(config_root, root, repo_overrides);
    let cfg = mortis_store::config::PortageConfig {
        config_root: config_root.to_path_buf(),
        root: root.to_path_buf(),
        main_repo,
        repos,
        ..Default::default()
    };
    let index = mortis_store::use_desc::UseDescIndex::load(&cfg);
    let (sign, raw_prefix) = if let Some(rest) = cur.strip_prefix('-') {
        ("-", rest)
    } else if let Some(rest) = cur.strip_prefix('+') {
        ("+", rest)
    } else {
        ("", cur)
    };
    let prefix_lower = raw_prefix.to_ascii_lowercase();

    if prefix_lower.is_empty() {
        let mut names = BTreeSet::new();
        for repo in &cfg.repos {
            collect_desc_flag_names(&repo.location.join("profiles"), &mut names);
        }
        collect_desc_flag_names(&config_root.join("etc/portage/profile"), &mut names);
        return names
            .into_iter()
            .take(MAX_ATOMS)
            .map(|flag| {
                let desc = index.describe(None, &flag).unwrap_or("USE flag");
                Candidate::new(format!("{sign}{flag}"), desc)
            })
            .collect();
    }

    let mut ranked: Vec<(u8, String, String)> = index
        .search_descriptions(&prefix_lower)
        .into_iter()
        .filter_map(|(flag, desc)| {
            let lower = flag.to_ascii_lowercase();
            let tier = if lower.starts_with(&prefix_lower) {
                0
            } else if lower.contains(&prefix_lower) {
                1
            } else {
                return None;
            };
            Some((tier, flag, desc))
        })
        .collect();
    ranked.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    ranked
        .into_iter()
        .take(MAX_ATOMS)
        .map(|(_, flag, desc)| Candidate::new(format!("{sign}{flag}"), desc))
        .collect()
}

fn collect_desc_flag_names(profile_dir: &Path, out: &mut BTreeSet<String>) {
    let parse_file = |path: &Path, prefix: Option<&str>, out: &mut BTreeSet<String>| {
        let Ok(bytes) = fs::read(path) else {
            return;
        };
        let text = String::from_utf8_lossy(&bytes);
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((lhs, _)) = line.split_once(" - ") {
                let key = lhs.trim();
                if !key.is_empty() {
                    match prefix {
                        Some(p) => {
                            out.insert(format!("{p}_{key}"));
                        }
                        None => {
                            out.insert(key.to_owned());
                        }
                    }
                }
            }
        }
    };
    parse_file(&profile_dir.join("use.desc"), None, out);
    if let Ok(rd) = fs::read_dir(profile_dir.join("desc")) {
        for entry in rd.flatten() {
            let path = entry.path();
            if path.is_file()
                && let Some(fname) = entry.file_name().to_str()
                && let Some(pfx) = fname.strip_suffix(".desc")
                && !pfx.is_empty()
                && !pfx.starts_with('.')
            {
                parse_file(&path, Some(&pfx.to_ascii_lowercase()), out);
            }
        }
    }
}
