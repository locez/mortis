//! Phase-0 pre-evaluation of multi-file `/etc/portage/env/*` chains with
//! variable-flow pruning and Portage `ordered_by_atom_specificity` tier-2
//! range permutation handling, enabling 100% zero-I/O Phase-1 lookup.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use mortis_pms::{Cpn, Cpv, PackagePattern, PatternOptions, Version};

use crate::use_eval::rules::{RuleTable, pattern_static_specificity_key};

use super::super::RepoUpdates;
use super::super::parse::{MAX_CONFIG_FILE_BYTES, is_env_blacklisted, read_regular_file_capped};
use super::super::shell::parse_shell_str_with_dir;
use super::is_global_only_var;

type EnvVarMap = BTreeMap<String, String>;
type EnvChainMaps = Vec<EnvVarMap>;

/// Maximum differing multi-file `/etc/portage/env/*` chains stored in
/// [`crate::config::PortageConfig::env_file_chains`].
const MAX_PRECOMPUTED_ENV_CHAINS: usize = 512;

/// Maximum candidate sequences generated per rule group before evaluating.
const MAX_CANDIDATES_PER_GROUP: usize = 4_096;

/// Maximum `source`/`.` recursion depth when scanning static variable references.
const MAX_SCAN_SOURCE_DEPTH: usize = 16;

/// Pure Phase-1 lookup for a matched sequence of `/etc/portage/env/*` files:
/// returns the Phase-0 pre-evaluated chained maps when `names` (`len >= 2`)
/// match a stored chain (either directly or after projecting out bystander
/// files that do not participate in any cross-file variable flow), otherwise
/// falls back directly to standalone pre-evaluated `env_files` with zero I/O.
pub(crate) fn eval_env_file_sequence(
    names: &[&str],
    env_files: &BTreeMap<String, BTreeMap<String, String>>,
    env_file_chains: &BTreeMap<Vec<String>, Vec<BTreeMap<String, String>>>,
) -> Vec<BTreeMap<String, String>> {
    if names.is_empty() {
        return Vec::new();
    }
    if names.len() >= 2 && !env_file_chains.is_empty() {
        let key: Vec<String> = names.iter().map(|&s| s.to_owned()).collect();
        if let Some(maps) = env_file_chains.get(&key) {
            return maps.clone();
        }
        // Project out bystander files that never participate in any stored chain.
        let participants: BTreeSet<&str> = env_file_chains
            .keys()
            .flat_map(|k| k.iter().map(String::as_str))
            .collect();
        let mut active_indices = Vec::new();
        let mut active_key = Vec::new();
        for (idx, &name) in names.iter().enumerate() {
            if participants.contains(name) {
                active_indices.push(idx);
                active_key.push(name.to_owned());
            }
        }
        if active_key.len() >= 2
            && active_key.len() < names.len()
            && let Some(active_maps) = env_file_chains.get(&active_key)
            && active_maps.len() == active_indices.len()
        {
            let mut out = Vec::with_capacity(names.len());
            let mut active_iter = active_indices
                .into_iter()
                .zip(active_maps.iter())
                .peekable();
            for (idx, &name) in names.iter().enumerate() {
                if active_iter.peek().is_some_and(|&(ai, _)| ai == idx) {
                    let (_, map) = active_iter.next().unwrap();
                    out.push(map.clone());
                } else if let Some(map) = env_files.get(name) {
                    out.push(map.clone());
                }
            }
            return out;
        }
    }
    names
        .iter()
        .filter_map(|n| env_files.get(*n).cloned())
        .collect()
}

/// Phase-0 evaluator for a sequence of `/etc/portage/env/*` files sharing one
/// mutable `expand_map` copy (Portage `config.py:2287-2324`), resolving
/// `source`/`.` directives once during [`crate::config::PortageConfig::load`].
pub(super) fn eval_env_file_sequence_from_sources(
    names: &[&str],
    env_files: &BTreeMap<String, BTreeMap<String, String>>,
    env_file_sources: &BTreeMap<String, (PathBuf, String)>,
    env_expand_map: &BTreeMap<String, String>,
    profile_only_vars: &BTreeSet<String>,
) -> Vec<BTreeMap<String, String>> {
    if names.is_empty() {
        return Vec::new();
    }
    if !names.iter().any(|n| env_file_sources.contains_key(*n)) {
        return names
            .iter()
            .filter_map(|n| env_files.get(*n).cloned())
            .collect();
    }
    let mut expand_map = env_expand_map.clone();
    let mut total_bytes = 0usize;
    let mut out = Vec::with_capacity(names.len());
    for &name in names {
        if let Some((path, text)) = env_file_sources.get(name) {
            if let Ok(mut vars) =
                parse_shell_str_with_dir(text, path, &expand_map, &mut total_bytes)
            {
                for (k, v) in &vars {
                    expand_map.insert(k.clone(), v.clone());
                }
                vars.retain(|k, _| {
                    k != "EPREFIX"
                        && !profile_only_vars.contains(k)
                        && !is_env_blacklisted(k)
                        && !is_global_only_var(k)
                });
                out.push(vars);
            }
        } else if let Some(map) = env_files.get(name) {
            for (k, v) in map {
                expand_map.insert(k.clone(), v.clone());
            }
            out.push(map.clone());
        }
    }
    out
}

/// Phase-0 pre-evaluator for reachable multi-file `/etc/portage/env/*` chains.
///
/// 1. Computes variable read/write flow across all `/etc/portage/env/*` files
///    (including `source`/`.` files) and prunes independent bystander files
///    that neither read nor write any shared `$VAR` before subset enumeration
///    (preventing combinatorial blowup and cap starvation).
/// 2. Permutes tier-2 version-range rules (`<`, `<=`, `>`, `>=`) inside their
///    surrounding rule subsets (and probes tier-2 boundary versions through
///    [`RuleTable`] when > 4 tier-2 rules coexist) so runtime
///    `cmp_range_closeness` orderings always hit.
/// 3. Counts [`MAX_PRECOMPUTED_ENV_CHAINS`] strictly against stored differing
///    chains (`evaluated != standalone`), plus explicit identity overrides for
///    any participant chain containing a stored proper subsequence so
///    bystander projection stays 100% sound.
pub(in crate::config) fn precompute_env_file_chains(
    user_package_env: &[(String, Vec<String>)],
    env_files: &BTreeMap<String, BTreeMap<String, String>>,
    env_file_sources: &BTreeMap<String, (PathBuf, String)>,
    env_expand_map: &BTreeMap<String, String>,
    profile_only_vars: &BTreeSet<String>,
    updates: &RepoUpdates,
) -> BTreeMap<Vec<String>, Vec<BTreeMap<String, String>>> {
    if user_package_env.is_empty() || env_file_sources.is_empty() {
        return BTreeMap::new();
    }
    let participants = find_chain_participants(env_file_sources, env_expand_map);
    if participants.is_empty() {
        return BTreeMap::new();
    }

    let opts = PatternOptions::user_config();
    let mut by_cpn: BTreeMap<Cpn, Vec<EnvRule>> = BTreeMap::new();
    let mut wildcards: Vec<EnvRule> = Vec::new();
    let mut candidate_chains: BTreeSet<Vec<String>> = BTreeSet::new();

    for (seq, (raw, files)) in user_package_env.iter().enumerate() {
        let active_files: Vec<String> = files
            .iter()
            .filter(|f| participants.contains(f.as_str()))
            .cloned()
            .collect();
        if active_files.is_empty() {
            continue;
        }
        let Ok(pat) = PackagePattern::parse_with_options(raw, opts) else {
            continue;
        };
        if active_files.len() >= 2 {
            candidate_chains.insert(active_files.clone());
        }
        let key = pattern_static_specificity_key(&pat);
        if let Some(cpn) = pat.cpn().cloned() {
            let moved = updates.rewrite_cpn(&cpn);
            if moved != cpn {
                by_cpn.entry(moved).or_default().push(EnvRule {
                    seq,
                    key,
                    pat: pat.clone(),
                    files: active_files.clone(),
                });
            }
            by_cpn.entry(cpn).or_default().push(EnvRule {
                seq,
                key,
                pat,
                files: active_files,
            });
        } else {
            wildcards.push(EnvRule {
                seq,
                key,
                pat,
                files: active_files,
            });
        }
    }

    for (cpn, exact_rules) in &by_cpn {
        let mut group: Vec<&EnvRule> = exact_rules.iter().collect();
        for w in &wildcards {
            if wildcard_could_match_cpn(&w.pat, cpn) {
                group.push(w);
            }
        }
        collect_group_chains(Some(cpn), group, &mut candidate_chains);
    }
    if wildcards.len() >= 2 {
        let w_refs: Vec<&EnvRule> = wildcards.iter().collect();
        collect_group_chains(None, w_refs, &mut candidate_chains);
    }

    let mut differing: BTreeMap<Vec<String>, EnvChainMaps> = BTreeMap::new();
    let mut identities: Vec<(Vec<String>, EnvChainMaps)> = Vec::new();
    for chain in candidate_chains {
        if differing.len() >= MAX_PRECOMPUTED_ENV_CHAINS {
            break;
        }
        let name_refs: Vec<&str> = chain.iter().map(String::as_str).collect();
        let evaluated = eval_env_file_sequence_from_sources(
            &name_refs,
            env_files,
            env_file_sources,
            env_expand_map,
            profile_only_vars,
        );
        let standalone: Vec<BTreeMap<String, String>> = chain
            .iter()
            .filter_map(|n| env_files.get(n).cloned())
            .collect();
        if evaluated != standalone {
            differing.insert(chain, evaluated);
        } else {
            identities.push((chain, evaluated));
        }
    }

    // Preserve explicit identity overrides for any longer participant chain
    // containing a stored differing proper subsequence (e.g. `[f1, f2, f3]`
    // where `f2` resets a var written by `f1` before `f3` reads it).
    if !differing.is_empty() {
        let diff_keys: Vec<Vec<String>> = differing.keys().cloned().collect();
        for (chain, maps) in identities {
            if differing.len() >= MAX_PRECOMPUTED_ENV_CHAINS {
                break;
            }
            if diff_keys.iter().any(|sub| is_subsequence(sub, &chain)) {
                differing.insert(chain, maps);
            }
        }
    }

    differing
}

struct EnvRule {
    seq: usize,
    key: (i8, u8, bool, bool),
    pat: PackagePattern,
    files: Vec<String>,
}

/// Returns `true` when `needle` is a strictly shorter order-preserving
/// subsequence of `haystack`.
pub(crate) fn is_subsequence(needle: &[String], haystack: &[String]) -> bool {
    if needle.is_empty() || needle.len() >= haystack.len() {
        return false;
    }
    let mut ni = 0usize;
    for item in haystack {
        if item == &needle[ni] {
            ni += 1;
            if ni == needle.len() {
                return true;
            }
        }
    }
    false
}

fn collect_group_chains(
    cpn: Option<&Cpn>,
    mut group: Vec<&EnvRule>,
    out: &mut BTreeSet<Vec<String>>,
) {
    if group.len() < 2 {
        return;
    }
    group.sort_by_key(|r| (r.key, r.seq));
    let mut emitted = 0usize;

    let mut emit_subset = |rules: &[&EnvRule]| -> bool {
        if emitted >= MAX_CANDIDATES_PER_GROUP {
            return false;
        }
        let mut before_t2 = Vec::new();
        let mut t2 = Vec::new();
        let mut after_t2 = Vec::new();
        for &r in rules {
            match r.key.0.cmp(&2) {
                std::cmp::Ordering::Less => before_t2.push(r),
                std::cmp::Ordering::Equal => t2.push(r),
                std::cmp::Ordering::Greater => after_t2.push(r),
            }
        }
        let push_ordered =
            |t2_ord: &[&EnvRule], out: &mut BTreeSet<Vec<String>>, emitted: &mut usize| {
                let mut chain = Vec::new();
                for r in before_t2.iter().chain(t2_ord.iter()).chain(after_t2.iter()) {
                    chain.extend(r.files.iter().cloned());
                }
                if chain.len() >= 2 && out.insert(chain) {
                    *emitted += 1;
                }
            };
        if t2.len() <= 1 {
            push_ordered(&t2, out, &mut emitted);
        } else if t2.len() <= 4 {
            let mut perm = t2;
            permute_and_visit(&mut perm, 0, &mut |ord| {
                if emitted < MAX_CANDIDATES_PER_GROUP {
                    push_ordered(ord, out, &mut emitted);
                }
            });
        } else {
            push_ordered(&t2, out, &mut emitted);
            let mut rev = t2;
            rev.reverse();
            push_ordered(&rev, out, &mut emitted);
        }
        emitted < MAX_CANDIDATES_PER_GROUP
    };

    let n = group.len();
    if n <= 10 {
        let mut subset = Vec::with_capacity(n);
        for mask in 1usize..(1usize << n) {
            if mask.count_ones() < 2 {
                continue;
            }
            subset.clear();
            for (b, &r) in group.iter().enumerate() {
                if (mask & (1 << b)) != 0 {
                    subset.push(r);
                }
            }
            if !emit_subset(&subset) {
                break;
            }
        }
    } else {
        emit_subset(&group);
        'pairs: for i in 0..n {
            for j in (i + 1)..n {
                if !emit_subset(&[group[i], group[j]]) {
                    break 'pairs;
                }
            }
        }
    }

    // For large groups or > 4 tier-2 range rules on a concrete CPN, also probe
    // RuleTable::matches_cpv at every tier-2 boundary version (and synthetic
    // above/below versions) to capture real `cmp_range_closeness` orderings.
    if let Some(cpn) = cpn
        && group.iter().filter(|r| r.key.0 == 2).count() >= 2
    {
        let mut table = RuleTable::default();
        let mut probe_versions: Vec<Version> = Vec::new();
        for &r in &group {
            table.push(r.pat.clone(), r.files.as_slice());
            if let PackagePattern::Exact(atom) = &r.pat
                && let Some(ver) = &atom.version
            {
                probe_versions.push(ver.clone());
                if let Ok(above) = format!("{ver}.1").parse::<Version>() {
                    probe_versions.push(above);
                }
                if let Ok(below) = format!("{ver}_alpha0").parse::<Version>() {
                    probe_versions.push(below);
                }
            }
        }
        probe_versions.sort();
        probe_versions.dedup();
        for ver in probe_versions {
            let cpv = Cpv {
                category: cpn.category.clone(),
                package: cpn.package.clone(),
                version: ver,
            };
            let mut chain = Vec::new();
            for files in table.matches_cpv(&cpv, None, None) {
                chain.extend(files.iter().cloned());
            }
            if chain.len() >= 2 {
                out.insert(chain);
            }
        }
    }
}

fn permute_and_visit<T>(items: &mut [T], start: usize, visit: &mut impl FnMut(&[T])) {
    if start + 1 >= items.len() {
        visit(items);
        return;
    }
    for i in start..items.len() {
        items.swap(start, i);
        permute_and_visit(items, start + 1, visit);
        items.swap(start, i);
    }
}

fn find_chain_participants(
    env_file_sources: &BTreeMap<String, (PathBuf, String)>,
    env_expand_map: &BTreeMap<String, String>,
) -> BTreeSet<String> {
    let mut writes_by_file: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    let mut reads_by_file: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    let mut dynamic_source_files: BTreeSet<&str> = BTreeSet::new();
    let mut parse_failed_files: BTreeSet<&str> = BTreeSet::new();
    let mut all_writes: BTreeSet<String> = BTreeSet::new();
    let mut all_reads: BTreeSet<String> = BTreeSet::new();
    let mut total_bytes = 0usize;

    for (name, (path, text)) in env_file_sources {
        let mut refs = BTreeSet::new();
        let mut has_dyn_source = false;
        let mut visited_inodes = BTreeSet::new();
        if let Ok(meta) = std::fs::metadata(path) {
            use std::os::unix::fs::MetadataExt;
            visited_inodes.insert((meta.dev(), meta.ino()));
        }
        scan_shell_var_refs(
            text,
            path.parent(),
            0,
            &mut visited_inodes,
            &mut refs,
            &mut has_dyn_source,
        );
        if has_dyn_source {
            dynamic_source_files.insert(name.as_str());
        }
        all_reads.extend(refs.iter().cloned());
        reads_by_file.insert(name.as_str(), refs);

        match parse_shell_str_with_dir(text, path, env_expand_map, &mut total_bytes) {
            Ok(raw_vars) => {
                let keys: BTreeSet<String> = raw_vars.into_keys().collect();
                all_writes.extend(keys.iter().cloned());
                writes_by_file.insert(name.as_str(), keys);
            }
            Err(_) => {
                parse_failed_files.insert(name.as_str());
            }
        }
    }

    let shared: BTreeSet<&str> = all_reads
        .iter()
        .filter(|v| all_writes.contains(*v))
        .map(String::as_str)
        .collect();
    let any_dynamic = !dynamic_source_files.is_empty() || !parse_failed_files.is_empty();

    let mut participants = BTreeSet::new();
    for name in env_file_sources.keys() {
        let n = name.as_str();
        let writes = writes_by_file.get(n);
        let reads = reads_by_file.get(n);
        let participates = dynamic_source_files.contains(n)
            || parse_failed_files.contains(n)
            || (any_dynamic && writes.is_some_and(|w| !w.is_empty()))
            || writes.is_some_and(|w| w.iter().any(|k| shared.contains(k.as_str())))
            || reads.is_some_and(|r| r.iter().any(|k| shared.contains(k.as_str())));
        if participates {
            participants.insert(name.clone());
        }
    }
    participants
}

/// Conservatively extracts `$VAR`/`${VAR}` identifier references from shell
/// config text (skipping single-quoted strings and comments), recursively
/// scanning static `source`/`.` targets and flagging dynamic `source` targets.
fn scan_shell_var_refs(
    text: &str,
    base_dir: Option<&Path>,
    depth: usize,
    visited_inodes: &mut BTreeSet<(u64, u64)>,
    refs: &mut BTreeSet<String>,
    has_dynamic_source: &mut bool,
) {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    let mut in_double = false;
    let mut line_start = true;

    while i < bytes.len() {
        let b = bytes[i];
        if !in_double {
            if b == b'\n' {
                line_start = true;
                i += 1;
                continue;
            }
            if b == b'#' {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            if b == b'\'' {
                line_start = false;
                i += 1;
                while i < bytes.len() && bytes[i] != b'\'' {
                    i += 1;
                }
                if i < bytes.len() {
                    i += 1;
                }
                continue;
            }
            if b == b'"' {
                line_start = false;
                in_double = true;
                i += 1;
                continue;
            }
            if b == b'\\' && i + 1 < bytes.len() {
                line_start = false;
                i += 2;
                continue;
            }
            if line_start && matches!(b, b' ' | b'\t' | b';') {
                i += 1;
                continue;
            }
            if line_start {
                line_start = false;
                if let Some(rest_start) = match_source_keyword(bytes, i) {
                    let mut end = rest_start;
                    while end < bytes.len() && !matches!(bytes[end], b'\n' | b';' | b'#') {
                        end += 1;
                    }
                    let raw_target = text[rest_start..end].trim();
                    let unquoted = raw_target
                        .strip_prefix('"')
                        .and_then(|s| s.strip_suffix('"'))
                        .or_else(|| {
                            raw_target
                                .strip_prefix('\'')
                                .and_then(|s| s.strip_suffix('\''))
                        })
                        .unwrap_or(raw_target);
                    if raw_target.contains('$') {
                        *has_dynamic_source = true;
                    } else if depth < MAX_SCAN_SOURCE_DEPTH
                        && !unquoted.is_empty()
                        && let Some(dir) = base_dir
                    {
                        let p = if Path::new(unquoted).is_absolute() {
                            PathBuf::from(unquoted)
                        } else {
                            dir.join(unquoted)
                        };
                        let what = p.display().to_string();
                        if let Ok(Some(file_bytes)) =
                            read_regular_file_capped(&p, MAX_CONFIG_FILE_BYTES, &what, |dev_ino| {
                                visited_inodes.insert(dev_ino)
                            })
                        {
                            let child = String::from_utf8_lossy(&file_bytes);
                            scan_shell_var_refs(
                                &child,
                                p.parent(),
                                depth + 1,
                                visited_inodes,
                                refs,
                                has_dynamic_source,
                            );
                        }
                    }
                    // Continue scanning `rest_start..end` for any `$VAR` in target.
                    i = rest_start;
                    continue;
                }
            }
            if b == b';' {
                line_start = true;
                i += 1;
                continue;
            }
        } else {
            if b == b'"' {
                in_double = false;
                i += 1;
                continue;
            }
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
        }

        if b == b'$' {
            i += 1;
            if i < bytes.len() && bytes[i] == b'{' {
                i += 1;
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                if i > start && bytes.get(i) == Some(&b'}') {
                    refs.insert(text[start..i].to_owned());
                    i += 1;
                }
            } else if i < bytes.len() && (bytes[i].is_ascii_alphabetic() || bytes[i] == b'_') {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                refs.insert(text[start..i].to_owned());
            }
            continue;
        }
        i += 1;
    }
}

fn match_source_keyword(bytes: &[u8], i: usize) -> Option<usize> {
    if bytes.get(i..i + 6) == Some(b"source")
        && bytes.get(i + 6).is_some_and(|&c| c == b' ' || c == b'\t')
    {
        return Some(i + 7);
    }
    if bytes.get(i) == Some(&b'.') && bytes.get(i + 1).is_some_and(|&c| c == b' ' || c == b'\t') {
        return Some(i + 2);
    }
    None
}

fn wildcard_could_match_cpn(pat: &PackagePattern, cpn: &Cpn) -> bool {
    let PackagePattern::Wildcard {
        category, package, ..
    } = pat
    else {
        return false;
    };
    let probe = Cpv {
        category: cpn.category.clone(),
        package: cpn.package.clone(),
        version: "0".parse().expect("static valid PMS version"),
    };
    PackagePattern::Wildcard {
        category: category.clone(),
        package: package.clone(),
        version_substring: None,
        slot: None,
        repo: None,
    }
    .matches_pkg(&probe, None, None)
}
