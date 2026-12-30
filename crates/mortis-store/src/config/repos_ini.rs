//! Python `SafeConfigParser`-compatible INI `%(key)s` value interpolation
//! shared by `repos.conf`, `binrepos.conf`, and `sets.conf`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use super::with_trailing_slash;

const MAX_INTERP_DEPTH: usize = 10;
const MAX_INTERP_OUTPUT_BYTES: usize = 64 * 1024;
const MAX_INTERP_EXPANSIONS: usize = 256;
const MAX_INTERP_LOOKUP_BYTES: usize = 256 * 1024;

struct InterpBudget {
    remaining_bytes: usize,
    remaining_expansions: usize,
    remaining_lookup_bytes: usize,
    max_key_len: usize,
}

fn push_bounded(out: &mut String, s: &str, remaining: &mut usize) {
    if *remaining == 0 || s.is_empty() {
        return;
    }
    if s.len() <= *remaining {
        out.push_str(s);
        *remaining -= s.len();
        return;
    }
    let mut take = 0;
    for ch in s.chars() {
        let len = ch.len_utf8();
        if take + len > *remaining {
            break;
        }
        take += len;
    }
    out.push_str(&s[..take]);
    *remaining = 0;
}

/// General Python `SafeConfigParser`-compatible INI interpolation supporting
/// arbitrary `%(key)s` references (section -> `[DEFAULT]` -> built-in
/// `ROOT`/`EROOT`/`PORTAGE_CONFIGROOT`/`EPREFIX`) and `%%` -> `%` unescaping,
/// guarded against cyclic keys, exponential DAG expansion, and quadratic
/// unclosed `%(` scanning.
pub(in crate::config) fn interp_ini_value(
    val: &str,
    section: &BTreeMap<String, String>,
    defaults: &BTreeMap<String, String>,
    root: &Path,
    eroot: &Path,
    eprefix: &str,
    config_root: &Path,
) -> String {
    if !val.contains('%') {
        return val.to_owned();
    }
    let root_s = with_trailing_slash(root);
    let eroot_s = with_trailing_slash(eroot);
    let cfg_s = with_trailing_slash(config_root);
    let max_key_len = section
        .keys()
        .chain(defaults.keys())
        .map(String::len)
        .max()
        .unwrap_or(0)
        .max("portage_configroot".len());
    let mut visiting = BTreeSet::new();
    let mut budget = InterpBudget {
        remaining_bytes: MAX_INTERP_OUTPUT_BYTES,
        remaining_expansions: MAX_INTERP_EXPANSIONS,
        remaining_lookup_bytes: MAX_INTERP_LOOKUP_BYTES,
        max_key_len,
    };
    let mut out = String::with_capacity(val.len().min(MAX_INTERP_OUTPUT_BYTES));
    interp_ini_inner(
        val,
        section,
        defaults,
        &root_s,
        &eroot_s,
        eprefix,
        &cfg_s,
        0,
        &mut visiting,
        &mut budget,
        &mut out,
    );
    out
}

#[allow(clippy::too_many_arguments)]
fn interp_ini_inner(
    val: &str,
    section: &BTreeMap<String, String>,
    defaults: &BTreeMap<String, String>,
    root_s: &str,
    eroot_s: &str,
    eprefix: &str,
    cfg_s: &str,
    depth: usize,
    visiting: &mut BTreeSet<String>,
    budget: &mut InterpBudget,
    out: &mut String,
) {
    let bytes = val.as_bytes();
    let mut i = 0;
    // Cache the byte index of the next `")s"` at or after `i + 2` so repeated
    // unclosed `%(` never rescans the remaining tail quadratically.
    let mut next_close: Option<Option<usize>> = None;

    while i < bytes.len() && budget.remaining_bytes > 0 {
        if bytes[i] == b'%' {
            if bytes.get(i + 1) == Some(&b'%') {
                push_bounded(out, "%", &mut budget.remaining_bytes);
                i += 2;
                continue;
            }
            if bytes.get(i + 1) == Some(&b'(') {
                let search_from = i + 2;
                let need_search = match next_close {
                    None => true,
                    Some(Some(pos)) => pos < search_from,
                    Some(None) => false,
                };
                if need_search {
                    next_close = Some(val[search_from..].find(")s").map(|rel| search_from + rel));
                }
                if let Some(Some(end_pos)) = next_close {
                    let key = &val[search_from..end_pos];
                    let after = end_pos + 2;
                    if key.len() <= budget.max_key_len && budget.remaining_lookup_bytes > 0 {
                        budget.remaining_lookup_bytes = budget
                            .remaining_lookup_bytes
                            .saturating_sub(key.len().max(1));
                        let key_lc = key.to_ascii_lowercase();
                        if let Some(raw_ref) =
                            section.get(&key_lc).or_else(|| defaults.get(&key_lc))
                        {
                            if depth < MAX_INTERP_DEPTH
                                && budget.remaining_expansions > 0
                                && visiting.insert(key_lc.clone())
                            {
                                budget.remaining_expansions -= 1;
                                interp_ini_inner(
                                    raw_ref,
                                    section,
                                    defaults,
                                    root_s,
                                    eroot_s,
                                    eprefix,
                                    cfg_s,
                                    depth + 1,
                                    visiting,
                                    budget,
                                    out,
                                );
                                visiting.remove(&key_lc);
                            } else {
                                push_bounded(out, &val[i..after], &mut budget.remaining_bytes);
                            }
                            i = after;
                            continue;
                        }
                        let builtin = match key {
                            "ROOT" => Some((root_s, true)),
                            "EROOT" => Some((eroot_s, true)),
                            "PORTAGE_CONFIGROOT" => Some((cfg_s, true)),
                            "EPREFIX" => Some((eprefix, false)),
                            _ => match key_lc.as_str() {
                                "root" => Some((root_s, true)),
                                "eroot" => Some((eroot_s, true)),
                                "portage_configroot" => Some((cfg_s, true)),
                                "eprefix" => Some((eprefix, false)),
                                _ => None,
                            },
                        };
                        if let Some((rep, has_trailing_slash)) = builtin {
                            push_bounded(out, rep, &mut budget.remaining_bytes);
                            // Preserve `%(EROOT)s/custom` without doubling `/`.
                            i = if has_trailing_slash && bytes.get(after) == Some(&b'/') {
                                after + 1
                            } else {
                                after
                            };
                            continue;
                        }
                    }
                }
            }
        }
        let ch = val[i..].chars().next().unwrap();
        let len = ch.len_utf8();
        push_bounded(out, &val[i..i + len], &mut budget.remaining_bytes);
        i += len;
    }
}
