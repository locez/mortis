//! Canonical URL credential and sensitive query/fragment parameter redaction
//! shared across fetch logs, error messages, and snapshot sanitization.

/// Strips any `userinfo@` segment from `url` so credentials are never logged,
/// included in error messages, or persisted to snapshots.
///
/// Only strips `userinfo@` within the authority component (`scheme://...@host`);
/// `@` characters inside the path, query, or fragment are left untouched.
pub fn redact_url_credentials(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.to_owned();
    };
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    let Some((_, hostport)) = authority.rsplit_once('@') else {
        return url.to_owned();
    };
    format!("{scheme}://{hostport}{}", &rest[auth_end..])
}

/// Sanitizes `url` for snapshot persistence: strips `userinfo@` credentials AND
/// redacts sensitive query and fragment parameter values (case-insensitive).
///
/// Sensitive parameter names include `token`, `key`, `api_key`, `apikey`,
/// `secret`, `pass`, `password`, `passwd`, `auth`, `sig`, `signature`,
/// `access_token`, `private_token`, `session`, `credential`, `x-amz-*`, and
/// compound names ending with those secret suffixes.
pub fn sanitize_url_for_snapshot(url: &str) -> String {
    let stripped = redact_url_credentials(url);
    let (before_frag, frag) = match stripped.split_once('#') {
        Some((b, f)) => (b, Some(f)),
        None => (stripped.as_str(), None),
    };
    let (base, query) = match before_frag.split_once('?') {
        Some((b, q)) => (b, Some(q)),
        None => (before_frag, None),
    };

    let mut out = String::with_capacity(stripped.len());
    out.push_str(base);
    if let Some(q) = query {
        out.push('?');
        redact_kv_segment(q, &mut out);
    }
    if let Some(f) = frag {
        out.push('#');
        if let Some((frag_prefix, frag_query)) = f.split_once('?') {
            redact_kv_segment(frag_prefix, &mut out);
            out.push('?');
            redact_kv_segment(frag_query, &mut out);
        } else {
            redact_kv_segment(f, &mut out);
        }
    }
    out
}

/// Scans free-form text for embedded `scheme://...` URLs and applies
/// [`sanitize_url_for_snapshot`] to each occurrence.
pub fn scrub_embedded_urls(text: &str) -> String {
    if !text.contains("://") {
        return text.to_owned();
    }
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;

    while let Some(rel_sep) = text[cursor..].find("://") {
        let sep_idx = cursor + rel_sep;
        // Walk backwards across valid RFC 3986 scheme bytes: `[A-Za-z][A-Za-z0-9+.-]*`.
        let mut scheme_start = sep_idx;
        while scheme_start > cursor {
            let b = bytes[scheme_start - 1];
            if b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.') {
                scheme_start -= 1;
            } else {
                break;
            }
        }
        let valid_scheme = scheme_start < sep_idx && bytes[scheme_start].is_ascii_alphabetic();
        if !valid_scheme {
            out.push_str(&text[cursor..sep_idx + 3]);
            cursor = sep_idx + 3;
            continue;
        }

        // Advance forward until whitespace or common surrounding delimiters.
        // Semicolons inside query/fragment segments (`?a=1;token=xyz`) remain
        // part of the URL unless followed by whitespace or end-of-string.
        let mut url_end = sep_idx + 3;
        let mut in_query_or_frag = false;
        while url_end < bytes.len() {
            let b = bytes[url_end];
            if b == b'?' || b == b'#' {
                in_query_or_frag = true;
            }
            if b.is_ascii_whitespace()
                || matches!(
                    b,
                    b'"' | b'\'' | b'<' | b'>' | b')' | b'(' | b']' | b'[' | b','
                )
                || (b == b';'
                    && (!in_query_or_frag
                        || bytes
                            .get(url_end + 1)
                            .is_none_or(|nb| nb.is_ascii_whitespace())))
            {
                break;
            }
            url_end += 1;
        }

        out.push_str(&text[cursor..scheme_start]);
        out.push_str(&sanitize_url_for_snapshot(&text[scheme_start..url_end]));
        cursor = url_end;
    }

    out.push_str(&text[cursor..]);
    out
}

fn redact_kv_segment(segment: &str, out: &mut String) {
    let mut start = 0usize;
    for (idx, ch) in segment.char_indices() {
        if ch == '&' || ch == ';' {
            redact_single_kv(&segment[start..idx], out);
            out.push(ch);
            start = idx + ch.len_utf8();
        }
    }
    redact_single_kv(&segment[start..], out);
}

fn redact_single_kv(part: &str, out: &mut String) {
    if let Some((k, _v)) = part.split_once('=') {
        if is_sensitive_param_name(k) {
            out.push_str(k);
            out.push_str("=REDACTED");
        } else {
            out.push_str(part);
        }
    } else {
        out.push_str(part);
    }
}

fn is_sensitive_param_name(raw_key: &str) -> bool {
    let key = raw_key.trim().to_ascii_lowercase();
    if key.is_empty() {
        return false;
    }
    if key.starts_with("x-amz-") || key.starts_with("x-goog-") {
        return true;
    }
    if matches!(
        key.as_str(),
        "token"
            | "key"
            | "api_key"
            | "apikey"
            | "api-key"
            | "secret"
            | "pass"
            | "password"
            | "passwd"
            | "auth"
            | "authorization"
            | "sig"
            | "signature"
            | "access_token"
            | "access-token"
            | "private_token"
            | "private-token"
            | "refresh_token"
            | "id_token"
            | "session"
            | "session_id"
            | "sessionid"
            | "credential"
            | "credentials"
            | "jwt"
            | "bearer"
    ) {
        return true;
    }
    for suffix in [
        "_token",
        "-token",
        "_key",
        "-key",
        "_secret",
        "-secret",
        "_pass",
        "-pass",
        "_password",
        "-password",
        "_passwd",
        "-passwd",
        "_auth",
        "-auth",
        "_sig",
        "-sig",
        "_signature",
        "-signature",
        "_session",
        "-session",
        "_credential",
        "-credential",
        "_credentials",
        "-credentials",
    ] {
        if key.ends_with(suffix) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_url_credentials_strips_only_authority_userinfo() {
        assert_eq!(
            redact_url_credentials("https://alice:topsecret@binhost.example:8443/a/b?k=v"),
            "https://binhost.example:8443/a/b?k=v"
        );
        assert_eq!(
            redact_url_credentials("https://alice%40corp:p@ss@host.example/path"),
            "https://host.example/path"
        );
        assert_eq!(
            redact_url_credentials("http://plain.example/x?a=b@c"),
            "http://plain.example/x?a=b@c"
        );
        assert_eq!(
            redact_url_credentials("not-a-url-user@host"),
            "not-a-url-user@host"
        );
    }

    #[test]
    fn sanitize_url_for_snapshot_strips_userinfo_and_sensitive_query_and_fragment() {
        let raw = "https://bob:pw@cdn.example/pkg.gpkg.tar\
                   ?arch=amd64&token=t1&API_KEY=k2&x-amz-signature=abc&sig=s3&format=gpkg\
                   #access_token=fragtok&page=2";
        assert_eq!(
            sanitize_url_for_snapshot(raw),
            "https://cdn.example/pkg.gpkg.tar\
             ?arch=amd64&token=REDACTED&API_KEY=REDACTED&x-amz-signature=REDACTED&sig=REDACTED&format=gpkg\
             #access_token=REDACTED&page=2"
        );
        // Harmless query and fragment pass through untouched.
        let clean = "https://distfiles.gentoo.org/releases/file.tar.xz?mirror=1#top";
        assert_eq!(sanitize_url_for_snapshot(clean), clean);

        // Semicolon-separated params and fragment `?` query strings are redacted.
        let semi_and_frag =
            "https://m.example/dist?a=1;token=semi_secret#/cb?token=frag_path_secret&ok=1";
        assert_eq!(
            sanitize_url_for_snapshot(semi_and_frag),
            "https://m.example/dist?a=1;token=REDACTED#/cb?token=REDACTED&ok=1"
        );
    }

    #[test]
    fn scrub_embedded_urls_redacts_multiple_urls_in_text() {
        let text = "mirror 'https://u:p@m1.example/a?private_token=xyz' and \
                    http://u2:p2@m2.example:8080/b?X-Amz-Credential=cred&ok=1; \
                    https://m3.example/d?a=1;token=semi_secret#/cb?token=frag_secret;";
        let scrubbed = scrub_embedded_urls(text);
        assert_eq!(
            scrubbed,
            "mirror 'https://m1.example/a?private_token=REDACTED' and \
             http://m2.example:8080/b?X-Amz-Credential=REDACTED&ok=1; \
             https://m3.example/d?a=1;token=REDACTED#/cb?token=REDACTED;"
        );
        assert!(!scrubbed.contains("u:p"));
        assert!(!scrubbed.contains("xyz"));
        assert!(!scrubbed.contains("cred"));
        assert!(!scrubbed.contains("semi_secret"));
        assert!(!scrubbed.contains("frag_secret"));
    }
}
