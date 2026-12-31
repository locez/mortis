//! Pure-Rust evaluation of Portage `ConfigFileSet`, `CategorySet`, and
//! `multiset = true` dispatch (`portage/_sets/files.py:194-224`,
//! `portage/_sets/dbapi.py:358-429`, `portage/_sets/__init__.py:249-292`).

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use mortis_pms::{Cpn, DepAtom};
use mortis_store::cache::load_configured_categories;
use mortis_store::config::{ConfiguredSet, PortageConfig};
use mortis_store::vdb::VdbIndex;

use crate::target::TargetError;
use crate::updates::ScopedUpdates;

use super::{ExpandedSet, parse_set_bool, resolve_static_file_path, set_error};

const CONFIG_FILE_SUFFIXES: [&str; 4] = ["keywords", "use", "mask", "unmask"];
const DEFAULT_CONFIG_FILE_PATTERN: &str = "sets/package_$suffix";
const DEFAULT_CATEGORY_PATTERN: &str = "$category/*";

/// Outcome of matching a requested set name against native `multiset = true`
/// sections (`ConfigFileSet` and `CategorySet`).
pub(super) enum MultisetMatch {
    /// No native multiset section matched `name`.
    NoMatch,
    /// Matched and expanded natively in pure Rust.
    Expanded,
    /// Matched a known multiset requiring lazy [`SetPluginExpander`] fallback
    /// (e.g. `CategorySet` on `porttree`/`bintree` or uninterpolated `%` paths).
    DelegatePlugin { class: String },
}

pub(super) fn canonical_set_class(class: &str) -> &str {
    class
        .strip_prefix("portage.sets.")
        .or_else(|| class.strip_prefix("portage._sets."))
        .unwrap_or(class)
}

/// Expands a single-set `ConfigFileSet` (`portage/_sets/files.py:194-209`).
/// Returns `Ok(true)` when handled natively, or `Ok(false)` to fall back to
/// `SetPluginExpander` (uninterpolated `%` path).
pub(super) fn expand_config_file_set_single(
    config: &PortageConfig,
    updates: &ScopedUpdates,
    vdb: &VdbIndex,
    name: &str,
    cfg: &ConfiguredSet,
    allow_disk: bool,
    out: &mut ExpandedSet,
) -> Result<bool, TargetError> {
    let raw = cfg
        .fields
        .get("filename")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| set_error(format!("no filename specified for package set '@{name}'")))?;
    if raw.contains('%') {
        return Ok(false);
    }
    if !allow_disk {
        return Err(set_error(format!(
            "package set '@{name}' (ConfigFileSet) requires Phase-0 pre-expansion in ResolveSnapshot::expanded_sets"
        )));
    }
    let resolved = resolve_static_file_path(config, Path::new(raw));
    load_config_file_atoms(&resolved, updates, vdb, out);
    Ok(true)
}

/// Expands a single-set `CategorySet` (`portage/_sets/dbapi.py:387-402`).
/// Returns `Ok(true)` when handled natively (`repository = vartree`), or
/// `Ok(false)` to delegate lazily to `SetPluginExpander` (`porttree`/`bintree`).
#[allow(clippy::too_many_arguments)]
pub(super) fn expand_category_set_single(
    config: &PortageConfig,
    updates: &ScopedUpdates,
    vdb: &VdbIndex,
    name: &str,
    cfg: &ConfiguredSet,
    configured_categories: Option<&BTreeSet<String>>,
    allow_disk: bool,
    out: &mut ExpandedSet,
) -> Result<bool, TargetError> {
    let category = cfg
        .fields
        .get("category")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| set_error(format!("no category given for package set '@{name}'")))?;
    let loaded_cats;
    let configured = match configured_categories {
        Some(cats) => Some(cats),
        None if allow_disk => {
            loaded_cats = load_configured_categories(config).ok().flatten();
            loaded_cats.as_ref()
        }
        None => None,
    };
    if let Some(configured) = configured
        && !configured.contains(category)
    {
        return Err(set_error(format!(
            "invalid category name '{category}' in package set '@{name}'"
        )));
    }
    let repository = parse_category_repository(cfg, name)?;
    let _only_visible = parse_set_bool(cfg, name, "only_visible", true)?;
    if repository == "vartree" {
        push_vartree_category_atoms(updates, vdb, category, out);
        return Ok(true);
    }
    Ok(false)
}

/// Matches `name` against native `multiset = true` sections (`ConfigFileSet`
/// and `CategorySet`) in `config.sets.multiset_configs`.
pub(super) fn try_expand_native_multiset(
    config: &PortageConfig,
    updates: &ScopedUpdates,
    vdb: &VdbIndex,
    name: &str,
    configured_categories: Option<&BTreeSet<String>>,
    allow_disk: bool,
    out: &mut ExpandedSet,
) -> Result<MultisetMatch, TargetError> {
    let mut configured_cats: Option<Option<BTreeSet<String>>> = None;

    for cfg in config.sets.multiset_configs.values() {
        match canonical_set_class(&cfg.class) {
            "files.ConfigFileSet" => {
                let pattern = cfg
                    .fields
                    .get("name_pattern")
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                    .unwrap_or(DEFAULT_CONFIG_FILE_PATTERN);
                if !pattern.contains("$suffix") && !pattern.contains("${suffix}") {
                    continue;
                }
                let matched_suffix = CONFIG_FILE_SUFFIXES.iter().copied().find(|suffix| {
                    pattern
                        .replace("$suffix", suffix)
                        .replace("${suffix}", suffix)
                        == name
                });
                let Some(suffix) = matched_suffix else {
                    continue;
                };
                let dir = match cfg
                    .fields
                    .get("directory")
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                {
                    Some(raw) if raw.contains('%') => {
                        return Ok(MultisetMatch::DelegatePlugin {
                            class: cfg.class.clone(),
                        });
                    }
                    Some(raw) => resolve_static_file_path(config, Path::new(raw)),
                    None => default_etc_portage_dir(config),
                };
                if !allow_disk {
                    return Err(set_error(format!(
                        "package set '@{name}' (ConfigFileSet) requires Phase-0 pre-expansion in ResolveSnapshot::expanded_sets"
                    )));
                }
                load_config_file_atoms(&dir.join(format!("package.{suffix}")), updates, vdb, out);
                return Ok(MultisetMatch::Expanded);
            }
            "dbapi.CategorySet" => {
                let pattern = cfg
                    .fields
                    .get("name_pattern")
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                    .unwrap_or(DEFAULT_CATEGORY_PATTERN);
                let Some(matched_cat) = extract_placeholder_value(pattern, "category", name) else {
                    continue;
                };
                let cats_opt = match configured_categories {
                    Some(cats) => Some(cats),
                    None if allow_disk => configured_cats
                        .get_or_insert_with(|| load_configured_categories(config).ok().flatten())
                        .as_ref(),
                    None => None,
                };
                if !category_allowed_for_multiset(cfg, matched_cat, cats_opt, vdb, updates) {
                    continue;
                }
                let repository = parse_category_repository(cfg, name)?;
                let _only_visible = parse_set_bool(cfg, name, "only_visible", true)?;
                if repository == "vartree" {
                    push_vartree_category_atoms(updates, vdb, matched_cat, out);
                    return Ok(MultisetMatch::Expanded);
                }
                return Ok(MultisetMatch::DelegatePlugin {
                    class: cfg.class.clone(),
                });
            }
            _ => {}
        }
    }
    Ok(MultisetMatch::NoMatch)
}

/// Finds a third-party `multiset = true` plugin class whose `name_pattern`
/// (if declared) matches `name`, allowing lazy fallback to `SetPluginExpander`.
///
/// Built-in multiset classes (`StaticFileSet`, `ConfigFileSet`, `CategorySet`)
/// are handled natively and never trigger plugin spawns for unknown set names.
pub(super) fn find_third_party_multiset_class<'a>(
    config: &'a PortageConfig,
    name: &str,
) -> Option<&'a str> {
    for cfg in config.sets.multiset_configs.values() {
        let canonical = canonical_set_class(&cfg.class);
        if matches!(
            canonical,
            "files.StaticFileSet" | "files.ConfigFileSet" | "dbapi.CategorySet"
        ) {
            continue;
        }
        match cfg
            .fields
            .get("name_pattern")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            Some(pat) => {
                if matches_multiset_pattern(pat, name) {
                    return Some(cfg.class.as_str());
                }
            }
            None => return Some(cfg.class.as_str()),
        }
    }
    None
}

/// Returns `true` when a `SetPluginExpander` error indicates Portage raised
/// `PackageSetNotFound` for `name` (meaning the requested set does not exist).
pub(super) fn is_plugin_set_not_found(detail: &str) -> bool {
    detail.contains("PackageSetNotFound")
}

/// Appends set names generated by `ConfigFileSet` and `CategorySet` multiset
/// sections to `out` (used strictly on the fuzzy `"did you mean?"` error path).
pub(super) fn collect_multiset_known_names(
    config: &PortageConfig,
    configured_categories: Option<&BTreeSet<String>>,
    allow_disk: bool,
    out: &mut BTreeSet<String>,
) {
    let mut configured_cats: Option<Option<BTreeSet<String>>> = None;

    for cfg in config.sets.multiset_configs.values() {
        match canonical_set_class(&cfg.class) {
            "files.ConfigFileSet" => {
                let pattern = cfg
                    .fields
                    .get("name_pattern")
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                    .unwrap_or(DEFAULT_CONFIG_FILE_PATTERN);
                if !pattern.contains("$suffix") && !pattern.contains("${suffix}") {
                    continue;
                }
                for suffix in CONFIG_FILE_SUFFIXES {
                    out.insert(
                        pattern
                            .replace("$suffix", suffix)
                            .replace("${suffix}", suffix),
                    );
                }
            }
            "dbapi.CategorySet" => {
                let pattern = cfg
                    .fields
                    .get("name_pattern")
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                    .unwrap_or(DEFAULT_CATEGORY_PATTERN);
                if !pattern.contains("$category") && !pattern.contains("${category}") {
                    continue;
                }
                let cats_opt = match configured_categories {
                    Some(cats) => Some(cats),
                    None if allow_disk => configured_cats
                        .get_or_insert_with(|| load_configured_categories(config).ok().flatten())
                        .as_ref(),
                    None => None,
                };
                if let Some(raw_cats) = cfg.fields.get("categories") {
                    let listed: Vec<&str> = raw_cats.split_whitespace().collect();
                    if let Some(configured) = cats_opt
                        && listed.iter().any(|c| !configured.contains(*c))
                    {
                        continue;
                    }
                    for cat in listed {
                        out.insert(
                            pattern
                                .replace("$category", cat)
                                .replace("${category}", cat),
                        );
                    }
                } else if let Some(configured) = cats_opt {
                    for cat in configured {
                        out.insert(
                            pattern
                                .replace("$category", cat)
                                .replace("${category}", cat),
                        );
                    }
                }
            }
            _ => {}
        }
    }
}

fn parse_category_repository<'a>(
    cfg: &'a ConfiguredSet,
    set_name: &str,
) -> Result<&'a str, TargetError> {
    let repo = cfg
        .fields
        .get("repository")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or("porttree");
    if matches!(repo, "porttree" | "vartree" | "bintree") {
        Ok(repo)
    } else {
        Err(set_error(format!(
            "invalid repository class '{repo}' in package set '@{set_name}'"
        )))
    }
}

fn category_allowed_for_multiset(
    cfg: &ConfiguredSet,
    cat: &str,
    configured: Option<&BTreeSet<String>>,
    vdb: &VdbIndex,
    updates: &ScopedUpdates,
) -> bool {
    if let Some(raw_cats) = cfg.fields.get("categories") {
        let listed: Vec<&str> = raw_cats.split_whitespace().collect();
        if let Some(allowed) = configured
            && listed.iter().any(|c| !allowed.contains(*c))
        {
            return false;
        }
        return listed.contains(&cat);
    }
    match configured {
        Some(allowed) => allowed.contains(cat),
        None => vdb
            .packages
            .iter()
            .any(|pkg| updates.effective_vdb_cpv_slot(pkg).0.category == cat),
    }
}

fn push_vartree_category_atoms(
    updates: &ScopedUpdates,
    vdb: &VdbIndex,
    category: &str,
    out: &mut ExpandedSet,
) {
    let mut cpns: BTreeSet<Cpn> = BTreeSet::new();
    for pkg in &vdb.packages {
        let (eff_cpv, _) = updates.effective_vdb_cpv_slot(pkg);
        if eff_cpv.category == category {
            cpns.insert(eff_cpv.cpn());
        }
    }
    for cpn in cpns {
        if let Ok(atom) = cpn.to_string().parse::<DepAtom>() {
            out.push_atom(atom);
        }
    }
}

fn default_etc_portage_dir(config: &PortageConfig) -> PathBuf {
    if config.config_root.as_os_str().is_empty() {
        PathBuf::from("/etc/portage")
    } else {
        config.config_root.join("etc/portage")
    }
}

/// Reads atoms from `path` (file or directory) mirroring Portage
/// `KeyListFileLoader(path, ValidAtomValidator)` + `RecursiveFileLoader`:
/// skips dotfiles, backup `*~` files, `CVS` dirs, comments, wildcards,
/// blockers, `::repo` atoms, and non-atom tokens, taking strictly the first
/// whitespace token per line.
fn load_config_file_atoms(
    path: &Path,
    updates: &ScopedUpdates,
    vdb: &VdbIndex,
    out: &mut ExpandedSet,
) {
    let mut files = Vec::new();
    collect_recursive_files(path, &mut files);
    for file in files {
        let Ok(bytes) = fs::read(&file) else {
            continue;
        };
        let text = String::from_utf8_lossy(&bytes);
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let Some(first) = trimmed.split_whitespace().next() else {
                continue;
            };
            if let Ok(atom) = first.parse::<DepAtom>()
                && !atom.blocker.is_blocker()
                && atom.repo.is_none()
            {
                out.push_atom(updates.rewrite_root_atom(vdb, &atom));
            }
        }
    }
}

fn collect_recursive_files(path: &Path, out: &mut Vec<PathBuf>) {
    let Ok(meta) = fs::metadata(path) else {
        return;
    };
    if meta.is_file() {
        out.push(path.to_path_buf());
        return;
    }
    if !meta.is_dir() {
        return;
    }
    let Ok(rd) = fs::read_dir(path) else {
        return;
    };
    let mut entries: Vec<(String, PathBuf)> = rd
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            Some((name, e.path()))
        })
        .collect();
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, child) in entries {
        if name.starts_with('.') || name.ends_with('~') {
            continue;
        }
        let Ok(child_meta) = fs::metadata(&child) else {
            continue;
        };
        if child_meta.is_dir() {
            if name != "CVS" {
                collect_recursive_files(&child, out);
            }
        } else if child_meta.is_file() {
            out.push(child);
        }
    }
}

/// Extracts the non-empty placeholder value when `pattern` contains one or
/// more occurrences of `$var` / `${var}` and `value` matches `pattern`.
fn extract_placeholder_value<'a>(pattern: &str, var: &str, value: &'a str) -> Option<&'a str> {
    let short = format!("${var}");
    let braced = format!("${{{var}}}");
    let first_short = pattern.find(&short);
    let first_braced = pattern.find(&braced);
    let (pos, tok_len) = match (first_short, first_braced) {
        (Some(a), Some(b)) if a <= b => (a, short.len()),
        (Some(_), Some(b)) => (b, braced.len()),
        (Some(a), None) => (a, short.len()),
        (None, Some(b)) => (b, braced.len()),
        (None, None) => return None,
    };
    let prefix = &pattern[..pos];
    let after = &pattern[pos + tok_len..];
    let rest = value.strip_prefix(prefix)?;
    if !after.contains(&short) && !after.contains(&braced) {
        let mid = rest.strip_suffix(after)?;
        return (!mid.is_empty()).then_some(mid);
    }
    // Multiple occurrences of the same placeholder: split on literal suffix
    // after the last occurrence and verify round-trip replacement.
    let tail_lit = after
        .rsplit_once(&braced)
        .map(|(_, s)| s)
        .into_iter()
        .chain(after.rsplit_once(&short).map(|(_, s)| s))
        .min_by_key(|s| s.len())
        .unwrap_or("");
    let body = rest.strip_suffix(tail_lit)?;
    for (idx, _) in body.char_indices().skip(1) {
        let cand = &body[..idx];
        if pattern.replace(&short, cand).replace(&braced, cand) == value {
            return Some(cand);
        }
    }
    None
}

/// Matches `name` against a `sets.conf` `name_pattern` containing `$ident` or
/// `${ident}` placeholders (each matching any non-empty substring).
pub(super) fn matches_multiset_pattern(pattern: &str, name: &str) -> bool {
    let literals = split_pattern_literals(pattern);
    if literals.len() == 1 {
        return literals[0] == name;
    }
    let Some(mut rest) = name.strip_prefix(literals[0]) else {
        return false;
    };
    let last = *literals.last().unwrap();
    rest = match rest.strip_suffix(last) {
        Some(r) => r,
        None => return false,
    };
    if literals.len() == 2 {
        return !rest.is_empty();
    }
    // Match intermediate literals left-to-right requiring >= 1 char per placeholder.
    for lit in &literals[1..literals.len() - 1] {
        let mut chars = rest.chars();
        let Some(first_ch) = chars.next() else {
            return false;
        };
        let search_start = first_ch.len_utf8();
        let Some(rel) = rest[search_start..].find(lit) else {
            return false;
        };
        rest = &rest[search_start + rel + lit.len()..];
    }
    !rest.is_empty()
}

fn split_pattern_literals(pattern: &str) -> Vec<&str> {
    let bytes = pattern.as_bytes();
    let mut parts = Vec::new();
    let mut lit_start = 0;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$' {
            if bytes.get(i + 1) == Some(&b'{')
                && let Some(rel_end) = pattern[i + 2..].find('}')
                && rel_end > 0
                && pattern[i + 2..i + 2 + rel_end]
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            {
                parts.push(&pattern[lit_start..i]);
                i = i + 2 + rel_end + 1;
                lit_start = i;
                continue;
            }
            let start = i + 1;
            let mut end = start;
            while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
                end += 1;
            }
            if end > start {
                parts.push(&pattern[lit_start..i]);
                i = end;
                lit_start = i;
                continue;
            }
        }
        i += 1;
    }
    parts.push(&pattern[lit_start..]);
    parts
}

/// Splits a shell-quoted `sets.conf` value (`files`, `exclude-files`) mirroring
/// Python `shlex.split`.
pub(super) fn split_shell_words(raw: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut in_word = false;
    let mut quote: Option<char> = None;
    let mut chars = raw.chars();

    while let Some(ch) = chars.next() {
        match quote {
            Some('\'') => {
                if ch == '\'' {
                    quote = None;
                } else {
                    cur.push(ch);
                }
            }
            Some('"') => match ch {
                '"' => quote = None,
                '\\' => {
                    if let Some(next) = chars.next() {
                        cur.push(next);
                    }
                }
                _ => cur.push(ch),
            },
            _ => match ch {
                c if c.is_whitespace() => {
                    if in_word {
                        words.push(std::mem::take(&mut cur));
                        in_word = false;
                    }
                }
                '\'' | '"' => {
                    quote = Some(ch);
                    in_word = true;
                }
                '\\' => {
                    if let Some(next) = chars.next() {
                        cur.push(next);
                        in_word = true;
                    }
                }
                _ => {
                    cur.push(ch);
                    in_word = true;
                }
            },
        }
    }
    if in_word {
        words.push(cur);
    }
    words
}

pub(super) fn read_grab_lines(path: &Path) -> Vec<String> {
    let Ok(bytes) = fs::read(path) else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&bytes);
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut toks = Vec::new();
        for tok in trimmed.split_whitespace() {
            if tok.starts_with('#') {
                break;
            }
            toks.push(tok);
        }
        if !toks.is_empty() {
            out.push(toks.join(" "));
        }
    }
    out
}
