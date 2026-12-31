//! Single-pass host path scrubbing, URI/SCP/rsync credential redaction, and
//! deterministic slug helpers for [`super::sanitize_snapshot`].

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::sys::redact::{sanitize_url_for_snapshot, scrub_embedded_urls};
use crate::sys::root_path::normalize_lexical;

use super::super::ResolveSnapshot;

pub(super) fn is_non_empty_eprefix(raw: &str) -> bool {
    !raw.trim().trim_matches('/').is_empty()
}

pub(super) struct PathScrubber {
    raw_paths: bool,
    pub(super) logical_root: &'static str,
    pub(super) logical_eprefix: &'static str,
    pub(super) logical_broot: PathBuf,
    repo_logical_paths: BTreeMap<String, PathBuf>,
    /// `(host_prefix, logical_replacement)` sorted longest-prefix-first.
    replacements: Vec<(String, String)>,
}

impl PathScrubber {
    pub(super) fn from_snapshot(snap: &ResolveSnapshot, raw_paths: bool) -> Self {
        let cfg = &snap.config;
        let cross_root = cfg.is_cross_root() || snap.broot_vdb.is_some();
        let logical_root = if cross_root { "/target-root" } else { "/" };
        let has_eprefix = is_non_empty_eprefix(&cfg.eprefix)
            || cfg
                .vars
                .get("EPREFIX")
                .is_some_and(|v| is_non_empty_eprefix(v))
            || cfg
                .env_overrides
                .get("PORTAGE_OVERRIDE_EPREFIX")
                .is_some_and(|v| is_non_empty_eprefix(v));
        let logical_eprefix = if has_eprefix { "/eprefix" } else { "" };
        let logical_eroot = if logical_eprefix.is_empty() {
            logical_root.to_owned()
        } else if logical_root == "/" {
            logical_eprefix.to_owned()
        } else {
            format!("{logical_root}{logical_eprefix}")
        };
        let logical_broot = if cross_root {
            PathBuf::from("/broot")
        } else if !logical_eprefix.is_empty() {
            PathBuf::from(logical_eprefix)
        } else {
            PathBuf::from("/")
        };

        let mut repo_logical_paths = BTreeMap::new();
        let mut replacements: Vec<(String, String)> = Vec::new();

        let mut push_path = |host: &Path, replacement: String| {
            push_path_prefixes(&mut replacements, host, replacement);
        };

        let mut used_repo_slugs = BTreeSet::new();
        for (idx, repo) in cfg.repos.iter().enumerate() {
            let slug = unique_slug(&repo.name, idx, &mut used_repo_slugs);
            let logical = format!("/repos/{slug}");
            repo_logical_paths.insert(repo.name.clone(), PathBuf::from(&logical));
            push_path(&repo.location, logical);
            if let Some(key_path) = repo.sync_openpgp_key_path.as_deref() {
                push_path(key_path, "<redacted-key-path>".to_owned());
            }
        }

        let mut used_binrepo_slugs = BTreeSet::new();
        for (idx, br) in cfg.binrepos.iter().enumerate() {
            // Allocate slugs unconditionally so indices match `sanitize_config`
            // even when an earlier duplicate-named binrepo has `location: None`.
            let slug = unique_slug(&br.name, idx, &mut used_binrepo_slugs);
            if let Some(loc) = br.location.as_deref() {
                push_path(loc, format!("/binhosts/{slug}"));
            }
        }

        if let Some(gpg) = cfg.gpg_dir.as_deref() {
            push_path(gpg, "<redacted-gpg-dir>".to_owned());
        }
        push_path(&cfg.distdir, "/distfiles".to_owned());
        push_path(&cfg.pkgdir, "/binpkgs".to_owned());
        for (idx, d) in cfg.ro_distdirs.iter().enumerate() {
            push_path(d, format!("/ro-distfiles/{idx}"));
        }
        for (idx, p) in cfg.profiles.iter().enumerate() {
            push_path(&p.path, format!("/profiles/{idx}"));
        }
        for (name, meta) in &cfg.sets.custom_set_meta {
            push_path(
                &meta.path,
                format!("/etc/portage/sets/{}", sanitize_path_segment(name)),
            );
        }
        if let Some(broot) = cfg.broot.as_deref() {
            push_path(broot, logical_broot.to_string_lossy().into_owned());
        }
        // Push composite `EROOT` (`<root>/<eprefix>`) before standalone `root`
        // and `eprefix` so cross-root Prefix paths like
        // `/mnt/arm64/home/alice/gentoo-prefix/etc/ld.so.conf` scrub cleanly
        // into `/target-root/eprefix/etc/ld.so.conf` in a single pass.
        push_path(&cfg.eroot(), logical_eroot.clone());
        if is_non_empty_eprefix(&cfg.eprefix) {
            push_path(Path::new(cfg.eprefix.trim()), "/eprefix".to_owned());
        }
        for map in [
            &cfg.env_overrides,
            &cfg.vars,
            &cfg.make_conf,
            &cfg.make_globals,
        ] {
            for key in ["EPREFIX", "PORTAGE_OVERRIDE_EPREFIX"] {
                if let Some(ep) = map
                    .get(key)
                    .map(|s| s.trim())
                    .filter(|s| is_non_empty_eprefix(s))
                {
                    push_path(Path::new(ep), "/eprefix".to_owned());
                    if normalize_prefix_str(&cfg.root).len() > 1 {
                        let composite = cfg.root.join(ep.trim_matches('/'));
                        push_path(&composite, logical_eroot.clone());
                    }
                }
            }
        }
        push_path(&cfg.root, logical_root.to_owned());
        push_path(&cfg.config_root, "/".to_owned());

        // Also scrub `$HOME` from config maps AND ambient process environment.
        for map in [&cfg.env_overrides, &cfg.vars, &cfg.make_conf] {
            if let Some(home) = map.get("HOME").map(|s| s.trim()).filter(|s| s.len() > 1) {
                push_path(Path::new(home), "/home/redacted".to_owned());
            }
        }
        if !raw_paths
            && let Ok(home) = std::env::var("HOME")
            && home.trim().len() > 1
        {
            push_path(Path::new(home.trim()), "/home/redacted".to_owned());
        }

        // Longest host prefix first so nested paths match before their parent.
        replacements.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
        replacements.dedup_by(|a, b| a.0 == b.0);

        Self {
            raw_paths,
            logical_root,
            logical_eprefix,
            logical_broot,
            repo_logical_paths,
            replacements,
        }
    }

    pub(super) fn repo_location(&self, repo_name: &str) -> Option<PathBuf> {
        self.repo_logical_paths.get(repo_name).cloned()
    }

    pub(super) fn scrub_text(&self, raw: &str) -> String {
        let s = scrub_embedded_urls(raw);
        if self.raw_paths || self.replacements.is_empty() {
            return s;
        }
        self.scrub_paths_single_pass(&s)
    }

    /// Single-pass longest-prefix replacement with strict left & right path
    /// boundaries so placeholders (`/home/redacted`, `/distfiles`) never
    /// cascade into later rules and short prefixes like `HOME=/root` never
    /// corrupt `/usr/lib64/root/libCore.so` or `https://mirror.example/root/gentoo`.
    fn scrub_paths_single_pass(&self, s: &str) -> String {
        let bytes = s.as_bytes();
        let mut out = String::new();
        let mut i = 0usize;
        let mut last_copy = 0usize;

        while i < bytes.len() {
            if is_valid_left_boundary(s, i) {
                let rest = &s[i..];
                if let Some((host, logical)) = self.replacements.iter().find(|(host, _)| {
                    rest.starts_with(host.as_str()) && is_valid_right_boundary(&rest[host.len()..])
                }) {
                    if last_copy == 0 {
                        out.reserve(s.len());
                    }
                    out.push_str(&s[last_copy..i]);
                    let after = &rest[host.len()..];
                    if logical == "/" && after.starts_with('/') {
                        // Avoid collapsing `/host/etc` into `//etc`.
                    } else {
                        out.push_str(logical);
                    }
                    i += host.len();
                    last_copy = i;
                    continue;
                }
            }
            let ch_len = s[i..].chars().next().map_or(1, char::len_utf8);
            i += ch_len;
        }

        if last_copy == 0 {
            return s.to_owned();
        }
        out.push_str(&s[last_copy..]);
        out
    }
}

pub(super) fn scrub_pkg_uri_field(field: &mut String, scrubber: &PathScrubber, raw_paths: bool) {
    if field.is_empty() {
        return;
    }
    let mut out = if !raw_paths {
        scrubber.scrub_text(field)
    } else if field.contains("://") {
        scrub_embedded_urls(field)
    } else {
        return;
    };
    if !raw_paths && has_embedded_file_uri(&out) {
        out = redact_embedded_file_uris(&out);
    }
    *field = out;
}

pub(super) fn sanitize_uri_or_local(
    raw: &str,
    slug: &str,
    scrubber: &PathScrubber,
    raw_paths: bool,
) -> String {
    if let Some(redacted_remote) = redact_scp_or_rsync_uri(raw) {
        return scrubber.scrub_text(&redacted_remote);
    }
    let scrubbed = scrubber.scrub_text(&sanitize_url_for_snapshot(raw));
    if raw_paths {
        return scrubbed;
    }
    let trimmed = scrubbed.trim();
    if trimmed.len() >= 6 && trimmed[..6].eq_ignore_ascii_case("file:/") {
        return format!("file:///redacted-local/{slug}");
    }
    if !trimmed.contains("://")
        && (trimmed.starts_with('/')
            || trimmed.starts_with("./")
            || trimmed.starts_with("../")
            || trimmed.starts_with('~'))
    {
        return format!("/redacted-local/{slug}");
    }
    scrubbed
}

/// Strips `user[:pass]@` credentials from SCP/Git SSH (`user@host:repo`) and
/// rsync daemon (`user@host::module`) specifiers lacking a `scheme://` prefix,
/// restricting `@` splitting to the host/authority prefix prior to `/` so
/// `@` characters inside the path or module name never bypass redaction.
fn redact_scp_or_rsync_uri(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.contains("://")
        || trimmed.starts_with('/')
        || trimmed.starts_with("./")
        || trimmed.starts_with("../")
        || trimmed.starts_with('~')
        || (trimmed.len() >= 5 && trimmed[..5].eq_ignore_ascii_case("file:"))
    {
        return None;
    }
    let pre_slash = trimmed.split('/').next().unwrap_or(trimmed);
    for (at_idx, ch) in pre_slash.char_indices().rev() {
        if ch != '@' || at_idx == 0 {
            continue;
        }
        let before_at = &trimmed[..at_idx];
        if before_at.contains("::") || before_at.chars().any(char::is_whitespace) {
            continue;
        }
        let after_at = &trimmed[at_idx + 1..];
        let host_ok = if let Some(rest_v6) = after_at.strip_prefix('[') {
            rest_v6.find(']').is_some_and(|close| {
                let inner = &rest_v6[..close];
                !inner.is_empty()
                    && !inner.contains('/')
                    && !inner.contains('@')
                    && !inner.chars().any(char::is_whitespace)
                    && after_at[1 + close + 1..].starts_with(':')
            })
        } else {
            after_at.find(':').is_some_and(|colon| {
                let host = &after_at[..colon];
                !host.is_empty()
                    && !host.contains('/')
                    && !host.contains('@')
                    && !host.chars().any(char::is_whitespace)
            })
        };
        if host_ok {
            return Some(after_at.to_owned());
        }
    }
    None
}

fn has_embedded_file_uri(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() < 6 {
        return false;
    }
    bytes
        .windows(6)
        .any(|w| w[4] == b':' && w[5] == b'/' && w[..4].eq_ignore_ascii_case(b"file"))
}

fn redact_embedded_file_uris(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    let mut last_copy = 0usize;

    while i + 6 <= bytes.len() {
        if bytes[i + 4] == b':'
            && bytes[i + 5] == b'/'
            && bytes[i..i + 4].eq_ignore_ascii_case(b"file")
        {
            let left_ok = i == 0
                || (!bytes[i - 1].is_ascii_alphanumeric()
                    && !matches!(bytes[i - 1], b'_' | b'-' | b'.' | b'+'));
            if left_ok {
                let mut end = i + 6;
                while end < bytes.len()
                    && !bytes[end].is_ascii_whitespace()
                    && !matches!(
                        bytes[end],
                        b'"' | b'\'' | b'<' | b'>' | b')' | b'(' | b']' | b'[' | b',' | b';'
                    )
                {
                    end += 1;
                }
                out.push_str(&text[last_copy..i]);
                out.push_str("file:///redacted-local");
                i = end;
                last_copy = end;
                continue;
            }
        }
        i += 1;
    }
    if last_copy == 0 {
        return text.to_owned();
    }
    out.push_str(&text[last_copy..]);
    out
}

fn is_valid_left_boundary(s: &str, pos: usize) -> bool {
    if pos == 0 {
        return true;
    }
    let bytes = s.as_bytes();
    if matches!(
        bytes[pos - 1],
        b' ' | b'\t'
            | b'\n'
            | b'\r'
            | b':'
            | b'='
            | b'\''
            | b'"'
            | b'('
            | b'['
            | b'{'
            | b'<'
            | b','
            | b';'
    ) {
        return true;
    }
    if pos >= 7 && bytes[pos - 7..pos].eq_ignore_ascii_case(b"file://") {
        return pos == 7
            || (!bytes[pos - 8].is_ascii_alphanumeric()
                && !matches!(bytes[pos - 8], b'+' | b'-' | b'.' | b'_'));
    }
    false
}

fn is_valid_right_boundary(after: &str) -> bool {
    after.is_empty()
        || matches!(
            after.as_bytes()[0],
            b'/' | b':'
                | b' '
                | b'\t'
                | b'\n'
                | b'\r'
                | b'\''
                | b'"'
                | b')'
                | b']'
                | b'}'
                | b'>'
                | b','
                | b';'
        )
}

fn push_path_prefixes(replacements: &mut Vec<(String, String)>, host: &Path, replacement: String) {
    let raw_trimmed = host.to_string_lossy().trim().to_owned();
    let raw = normalize_prefix_str(Path::new(&raw_trimmed));
    if raw.len() > 1 {
        replacements.push((raw.clone(), replacement.clone()));
    }
    let lex = normalize_prefix_str(&normalize_lexical(Path::new(&raw_trimmed)));
    if lex.len() > 1 && lex != raw && lex != ".." {
        replacements.push((lex, replacement));
    }
}

fn normalize_prefix_str(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        "/".to_owned()
    } else {
        trimmed.to_owned()
    }
}

pub(super) fn sanitize_path_segment(raw: &str) -> String {
    let s: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if s.is_empty() || s == "." || s == ".." {
        "unnamed".to_owned()
    } else {
        s
    }
}

pub(super) fn unique_slug(raw: &str, idx: usize, used: &mut BTreeSet<String>) -> String {
    let base = sanitize_path_segment(raw);
    if used.insert(base.clone()) {
        return base;
    }
    let mut suffix = idx;
    loop {
        let alt = format!("{base}-{suffix}");
        if used.insert(alt.clone()) {
            return alt;
        }
        suffix = suffix.saturating_add(1);
    }
}
