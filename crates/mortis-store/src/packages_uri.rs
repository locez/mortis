//! Remote binhost `Packages` URI origin validation (`SEC-7`), sanitized cache
//! path construction (`SEC-14`), and `binrepos.conf` per-binrepo
//! `getbinpkg-exclude` / `getbinpkg-include` pattern matching (`PAR-2`).

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

use mortis_pms::{Cpv, PackagePattern, Slot};

use crate::StoreError;
use crate::config::{BinrepoConfig, join_under};

/// Computes Portage's cached remote `Packages` path (`bintree.py:1478-1485`):
/// `<root>/var/cache/edb/binhost/<hostname>/<url_path_lstrip_slash>/Packages`,
/// sanitizing host and path segments so `..`, `.`, `\`, NUL, and control
/// characters can never escape `<root>/var/cache/edb/binhost` (`SEC-14`).
pub fn edb_binhost_packages_path(root: &Path, sync_uri: &str) -> PathBuf {
    let (host, url_path) = split_uri_host_path(sync_uri);
    let mut p = join_under(root, "var/cache/edb/binhost");
    if is_safe_cache_segment(&host) {
        p.push(host);
    }
    for seg in url_path.split(['/', '\\']) {
        if is_safe_cache_segment(seg) {
            p.push(seg);
        }
    }
    p.push("Packages");
    p
}

fn is_safe_cache_segment(seg: &str) -> bool {
    if seg.is_empty()
        || seg == "."
        || seg == ".."
        || seg
            .bytes()
            .any(|b| b < 0x20 || b == 0x7f || b == b'/' || b == b'\\')
    {
        return false;
    }
    let mut comps = Path::new(seg).components();
    matches!(comps.next(), Some(Component::Normal(_))) && comps.next().is_none()
}

fn split_uri_host_path(uri: &str) -> (String, &str) {
    let without_frag = uri.split(['?', '#']).next().unwrap_or(uri);
    let Some((_, after_scheme)) = without_frag.split_once("://") else {
        return (String::new(), without_frag);
    };
    let (authority, path) = match after_scheme.find('/') {
        Some(idx) => (&after_scheme[..idx], &after_scheme[idx..]),
        None => (after_scheme, ""),
    };
    let hostport = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority);
    let host = if let Some(rest) = hostport.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest)
    } else {
        hostport.split(':').next().unwrap_or(hostport)
    };
    (host.to_ascii_lowercase(), path)
}

/// Normalized `(is_https, lowercase_host, effective_port)` HTTP(S) origin.
fn parse_http_origin(uri: &str) -> Option<(bool, String, u16)> {
    if uri.is_empty()
        || uri
            .bytes()
            .any(|b| b < 0x20 || b == 0x7f || b.is_ascii_whitespace())
    {
        return None;
    }
    let (scheme, rest) = uri.split_once("://")?;
    let https = if scheme.eq_ignore_ascii_case("https") {
        true
    } else if scheme.eq_ignore_ascii_case("http") {
        false
    } else {
        return None;
    };
    let default_port = if https { 443 } else { 80 };
    let authority = rest.split(['/', '?', '#']).next()?;
    let hostport = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    if hostport.is_empty() {
        return None;
    }
    let (host, port) = if let Some(after_open) = hostport.strip_prefix('[') {
        let (addr, tail) = after_open.split_once(']')?;
        if addr.is_empty() || addr.contains('[') || addr.contains(']') {
            return None;
        }
        let port = if tail.is_empty() {
            default_port
        } else {
            let p = tail.strip_prefix(':')?;
            p.parse::<u16>().ok()?
        };
        (addr.to_ascii_lowercase(), port)
    } else {
        let (h, p_opt) = match hostport.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (hostport, None),
        };
        if h.is_empty()
            || h.bytes()
                .any(|b| matches!(b, b'[' | b']' | b':' | b'/' | b'\\' | b'@'))
        {
            return None;
        }
        let port = match p_opt {
            Some(p) => p.parse::<u16>().ok()?,
            None => default_port,
        };
        (h.to_ascii_lowercase(), port)
    };
    Some((https, host, port))
}

/// Returns `true` when `a` and `b` are both valid `http`/`https` URIs with the
/// exact same `(scheme, host, port)` origin.
pub fn uris_same_origin(a: &str, b: &str) -> bool {
    match (parse_http_origin(a.trim()), parse_http_origin(b.trim())) {
        (Some(oa), Some(ob)) => oa == ob,
        _ => false,
    }
}

/// Parses a local filesystem binhost `sync-uri` (`file:///abs/path`,
/// `file://localhost/abs/path`, or bare absolute path `/abs/path`) into its
/// normalized [`PathBuf`].
///
/// Rejects non-local `file://remotehost/...` authorities, relative paths, and
/// NUL/control characters so callers can safely read local/mounted binhosts
/// without weakening `SEC-7` HTTP(S) origin validation.
pub fn parse_local_binhost_path(uri: &str) -> Option<PathBuf> {
    let trimmed = uri.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f || b == b'\\') {
        return None;
    }
    let raw_path = if let Some((scheme, rest)) = trimmed.split_once("://") {
        if !scheme.eq_ignore_ascii_case("file") {
            return None;
        }
        if rest.starts_with('/') {
            rest
        } else if let Some(after_host) = rest.strip_prefix("localhost").or_else(|| {
            rest.get(..9)
                .filter(|p| p.eq_ignore_ascii_case("localhost"))
                .map(|_| &rest[9..])
        }) && after_host.starts_with('/')
        {
            after_host
        } else {
            return None;
        }
    } else if trimmed.starts_with('/') {
        trimmed
    } else {
        return None;
    };
    let clean = if raw_path == "/" {
        "/"
    } else {
        raw_path.trim_end_matches('/')
    };
    if clean.is_empty() {
        return None;
    }
    Some(PathBuf::from(clean))
}

/// Validates a remote binhost `Packages` `URI:` header against the binhost's
/// configured `sync-uri` (`SEC-7`):
/// - For HTTP(S) binhosts (or when `sync_uri` is `None`), allows ONLY `http://`
///   and `https://` schemes with a valid authority/host and forbids insecure
///   `https -> http` downgrades.
/// - For local `file://` or bare-path binhosts (`parse_local_binhost_path`),
///   also permits local `file://` or bare-path `URI:` headers (never allowing
///   an HTTP(S) index to redirect to `file://`).
/// - Returns `(normalized_uri, cross_origin)` where `cross_origin` is `true`
///   whenever an HTTP(S) `URI:`'s `(scheme, host, port)` differs from `sync_uri`.
pub fn validate_remote_packages_uri(
    header_uri: &str,
    sync_uri: Option<&str>,
) -> Result<(String, bool), StoreError> {
    let trimmed = header_uri.trim().trim_end_matches('/');
    let bad = |reason: String| StoreError::Parse {
        what: "Packages URI".to_owned(),
        line: None,
        reason,
    };
    if sync_uri.and_then(parse_local_binhost_path).is_some()
        && let Some(local_path) = parse_local_binhost_path(trimmed)
    {
        let normalized = if trimmed.contains("://") {
            format!("file://{}", local_path.display())
        } else {
            local_path.to_string_lossy().into_owned()
        };
        return Ok((normalized, false));
    }
    let Some(header_origin) = parse_http_origin(trimmed) else {
        return Err(bad(format!(
            "unsupported or malformed binhost URI {trimmed:?}: only http:// and https:// schemes are allowed"
        )));
    };
    let cross_origin = if let Some(sync) = sync_uri.map(str::trim).filter(|s| !s.is_empty()) {
        let sync_is_https = sync
            .split_once("://")
            .is_some_and(|(s, _)| s.eq_ignore_ascii_case("https"));
        if sync_is_https && !header_origin.0 {
            return Err(bad(format!(
                "refusing insecure HTTPS-to-HTTP downgrade in Packages URI {trimmed:?}"
            )));
        }
        parse_http_origin(sync).as_ref() != Some(&header_origin)
    } else {
        false
    };
    Ok((trimmed.to_owned(), cross_origin))
}

/// Returns `true` when `raw` is a valid `binrepos.conf` `getbinpkg-exclude` /
/// `getbinpkg-include` atom matching Portage's `_find_bad_atoms(atoms, less_strict=False)`
/// (`portage/repository/config.py`): package names, wildcards, and slot atoms
/// (optionally bare without category), rejecting version operators, blockers,
/// USE dependencies, and `::repo` qualifiers.
pub(crate) fn is_valid_binrepo_filter_atom(raw: &str) -> bool {
    parse_binrepo_filter_pattern(raw).is_some()
}

/// Parses one `binrepos.conf` `getbinpkg-exclude` / `getbinpkg-include` token
/// into a [`PackagePattern`] (normalizing bare package names/wildcards like
/// `foo` or `*` to `*/foo` or `*/*`).
pub fn parse_binrepo_filter_pattern(raw: &str) -> Option<PackagePattern> {
    let tok = raw.trim();
    if tok.is_empty()
        || tok.starts_with(['!', '@', '<', '>', '=', '~'])
        || tok.contains(['[', ']'])
        || tok.contains("::")
    {
        return None;
    }
    let candidate = if tok == "*" {
        "*/*".to_owned()
    } else if !tok.split(':').next().unwrap_or(tok).contains('/') {
        format!("*/{tok}")
    } else {
        tok.to_owned()
    };
    let pat: PackagePattern = candidate.parse().ok()?;
    match &pat {
        PackagePattern::Exact(atom) => {
            if atom.op.is_some()
                || atom.version.is_some()
                || atom.blocker.is_blocker()
                || !atom.use_deps.is_empty()
                || atom.repo.is_some()
            {
                return None;
            }
        }
        PackagePattern::Wildcard {
            version_substring,
            repo,
            ..
        } => {
            if version_substring.is_some() || repo.is_some() {
                return None;
            }
        }
    }
    Some(pat)
}

pub(super) struct BinrepoEntryFilter {
    exclude: Vec<PackagePattern>,
    include: Vec<PackagePattern>,
}

impl BinrepoEntryFilter {
    pub(super) fn from_binrepo(binrepo: &BinrepoConfig) -> Self {
        let mut excl = binrepo.getbinpkg_exclude.clone();
        let mut incl = binrepo.getbinpkg_include.clone();
        if !excl.is_empty() && !incl.is_empty() {
            let inc_set: BTreeSet<&str> = incl.iter().map(String::as_str).collect();
            let ov: BTreeSet<String> = excl
                .iter()
                .filter(|a| inc_set.contains(a.as_str()))
                .cloned()
                .collect();
            if !ov.is_empty() {
                excl.retain(|a| !ov.contains(a));
                incl.retain(|a| !ov.contains(a));
            }
        }
        Self {
            exclude: excl
                .iter()
                .filter_map(|s| parse_binrepo_filter_pattern(s))
                .collect(),
            include: incl
                .iter()
                .filter_map(|s| parse_binrepo_filter_pattern(s))
                .collect(),
        }
    }

    pub(super) fn allows(&self, cpv: &Cpv, slot: &Slot, repo: Option<&str>) -> bool {
        if self
            .exclude
            .iter()
            .any(|p| p.matches_pkg(cpv, Some(slot), repo))
        {
            return false;
        }
        if !self.include.is_empty()
            && !self
                .include
                .iter()
                .any(|p| p.matches_pkg(cpv, Some(slot), repo))
        {
            return false;
        }
        true
    }
}
