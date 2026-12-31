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

/// Maximum nested-URL recursion depth when scrubbing query/fragment values.
const MAX_REDACT_DEPTH: usize = 8;

/// Sanitizes `url` for snapshot persistence: strips `userinfo@` credentials AND
/// redacts sensitive query and fragment parameter values (case-insensitive),
/// recursively scrubbing nested `scheme://...` URLs inside non-sensitive values.
///
/// Sensitive parameter names include `token`, `key`, `api_key`, `apikey`,
/// `secret`, `pass`, `password`, `passwd`, `passphrase`, `pwd`, `auth`,
/// `authtoken`, `authorization`, `cookie`, `sig`, `signature`,
/// `access_token`, `private_token`, `session`, `credential`,
/// `awsaccesskeyid`, `x-amz-*`, `x-goog-*`, and compound names ending with
/// those secret suffixes.
pub fn sanitize_url_for_snapshot(url: &str) -> String {
    sanitize_url_for_snapshot_depth(url, 0)
}

fn sanitize_url_for_snapshot_depth(url: &str, depth: usize) -> String {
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
    // Scrub any nested `scheme://...` URLs embedded inside the path portion of
    // `base` (after authority, e.g. `https://proxy/fetch/https://u:p@corp/`).
    if depth < MAX_REDACT_DEPTH
        && let Some((scheme, rest)) = base.split_once("://")
        && let Some(path_rel) = rest.find('/')
        && rest[path_rel..].contains("://")
    {
        out.push_str(scheme);
        out.push_str("://");
        out.push_str(&rest[..path_rel]);
        out.push_str(&scrub_embedded_urls_depth(&rest[path_rel..], depth + 1));
    } else {
        out.push_str(base);
    }
    if let Some(q) = query {
        out.push('?');
        redact_kv_segment(q, &mut out, depth);
    }
    if let Some(f) = frag {
        out.push('#');
        if let Some((frag_prefix, frag_query)) = f.split_once('?') {
            redact_kv_segment(frag_prefix, &mut out, depth);
            out.push('?');
            redact_kv_segment(frag_query, &mut out, depth);
        } else {
            redact_kv_segment(f, &mut out, depth);
        }
    }
    out
}

/// Scans free-form text for embedded `scheme://...` URLs and applies
/// [`sanitize_url_for_snapshot`] to each occurrence.
pub fn scrub_embedded_urls(text: &str) -> String {
    scrub_embedded_urls_depth(text, 0)
}

fn scrub_embedded_urls_depth(text: &str, depth: usize) -> String {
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
        // Narrow forward past leading non-alphabetic scheme chars (e.g. `1.https://`, `-https://`).
        while scheme_start < sep_idx && !bytes[scheme_start].is_ascii_alphabetic() {
            scheme_start += 1;
        }
        let valid_scheme = scheme_start < sep_idx && bytes[scheme_start].is_ascii_alphabetic();
        if !valid_scheme {
            out.push_str(&text[cursor..sep_idx + 3]);
            cursor = sep_idx + 3;
            continue;
        }

        // Advance forward until whitespace or common surrounding delimiters.
        // Only break on `=` outside query/fragment when the RHS immediately
        // starts a new `scheme://` (e.g. Git `url.<from>.insteadOf=<to>`),
        // preserving base64 `=` in passwords and `k=v` path segments.
        // Only break on `;` when it terminates the URL (end-of-string,
        // whitespace, or closing delimiter), preserving RFC 3986 path
        // parameters (`cgit;a=snapshot?api_key=...`) and `;`-separated queries.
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
                || (b == b'=' && !in_query_or_frag && starts_with_scheme_sep(&text[url_end + 1..]))
                || (b == b';'
                    && bytes.get(url_end + 1).is_none_or(|nb| {
                        nb.is_ascii_whitespace()
                            || matches!(nb, b'"' | b'\'' | b'>' | b')' | b']' | b',')
                    }))
            {
                break;
            }
            url_end += 1;
        }

        out.push_str(&text[cursor..scheme_start]);
        out.push_str(&sanitize_url_for_snapshot_depth(
            &text[scheme_start..url_end],
            depth,
        ));
        cursor = url_end;
    }

    out.push_str(&text[cursor..]);
    out
}

fn starts_with_scheme_sep(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || !bytes[0].is_ascii_alphabetic() {
        return false;
    }
    let mut i = 1usize;
    while i < bytes.len()
        && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'+' | b'-' | b'.'))
    {
        i += 1;
    }
    bytes.get(i..i + 3) == Some(b"://")
}

fn redact_kv_segment(segment: &str, out: &mut String, depth: usize) {
    let mut start = 0usize;
    for (idx, ch) in segment.char_indices() {
        if ch == '&' || ch == ';' {
            redact_single_kv(&segment[start..idx], out, depth);
            out.push(ch);
            start = idx + ch.len_utf8();
        }
    }
    redact_single_kv(&segment[start..], out, depth);
}

fn redact_single_kv(part: &str, out: &mut String, depth: usize) {
    if let Some((k, v)) = part.split_once('=')
        && !k.contains("://")
    {
        if is_sensitive_param_name(k) {
            out.push_str(k);
            out.push_str("=REDACTED");
        } else if depth < MAX_REDACT_DEPTH && v.contains("://") {
            out.push_str(k);
            out.push('=');
            out.push_str(&scrub_embedded_urls_depth(v, depth + 1));
        } else {
            out.push_str(part);
        }
    } else if depth < MAX_REDACT_DEPTH && part.contains("://") {
        out.push_str(&scrub_embedded_urls_depth(part, depth + 1));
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
            | "secretkey"
            | "accesskey"
            | "privatekey"
            | "clientsecret"
            | "signingkey"
            | "sessionkey"
            | "awsaccesskeyid"
            | "aws_access_key_id"
            | "aws-access-key-id"
            | "accesskeyid"
            | "access_key_id"
            | "access-key-id"
            | "pass"
            | "password"
            | "passwd"
            | "passphrase"
            | "pass_phrase"
            | "pass-phrase"
            | "pwd"
            | "auth"
            | "authtoken"
            | "authorization"
            | "cookie"
            | "cookies"
            | "sig"
            | "signature"
            | "access_token"
            | "access-token"
            | "accesstoken"
            | "private_token"
            | "private-token"
            | "privatetoken"
            | "refresh_token"
            | "refresh-token"
            | "refreshtoken"
            | "id_token"
            | "id-token"
            | "idtoken"
            | "apitoken"
            | "bearertoken"
            | "csrftoken"
            | "xsrftoken"
            | "sessiontoken"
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
        "_passphrase",
        "-passphrase",
        "_pwd",
        "-pwd",
        "_auth",
        "-auth",
        "_cookie",
        "-cookie",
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

    #[test]
    fn scrub_embedded_urls_handles_prefixed_schemes_nested_urls_git_insteadof_and_extra_params() {
        // Digit/punctuation-prefixed schemes (`1.https://`, `-https://`).
        assert_eq!(
            scrub_embedded_urls(
                "1.https://alice:pw@m.example/a \"-https://bob:s3@m2.example/b?token=t1\""
            ),
            "1.https://m.example/a \"-https://m2.example/b?token=REDACTED\""
        );

        // Git `-c url.<from>.insteadOf=<to>` stops first URL at `=` outside query/fragment.
        let git_opt = "-c url.https://github.com/.insteadOf=https://alice:ghp_secret@corp.example/git?authtoken=at1";
        let scrubbed_git = scrub_embedded_urls(git_opt);
        assert_eq!(
            scrubbed_git,
            "-c url.https://github.com/.insteadOf=https://corp.example/git?authtoken=REDACTED"
        );
        assert!(!scrubbed_git.contains("ghp_secret"));
        assert!(!scrubbed_git.contains("at1"));

        // Nested URL inside non-sensitive query param (`?next=https://...`).
        let nested =
            "https://u1:p1@outer.example/login?next=https://alice:pw@corp.example/cb?token=t1&ok=1";
        let scrubbed_nested = sanitize_url_for_snapshot(nested);
        assert_eq!(
            scrubbed_nested,
            "https://outer.example/login?next=https://corp.example/cb?token=REDACTED&ok=1"
        );
        assert!(!scrubbed_nested.contains("u1:p1"));
        assert!(!scrubbed_nested.contains("alice:pw"));
        assert!(!scrubbed_nested.contains("t1"));

        // Expanded sensitive param names (no-underscore & AWS S3 v2 variants).
        let params = "https://cdn.example/f?AWSAccessKeyId=AKIA123&authtoken=at&passphrase=pp&cookie=ck&pwd=pw&accesstoken=acc&secretkey=sk&safe=yes";
        assert_eq!(
            sanitize_url_for_snapshot(params),
            "https://cdn.example/f?AWSAccessKeyId=REDACTED&authtoken=REDACTED&passphrase=REDACTED&cookie=REDACTED&pwd=REDACTED&accesstoken=REDACTED&secretkey=REDACTED&safe=yes"
        );

        // Red-team Blocker 1: base64 `=` in password, `=` in path, `;` in path.
        assert_eq!(
            scrub_embedded_urls("https://oauth2:dG9rZW4=@gitlab.corp.example/gentoo.git"),
            "https://gitlab.corp.example/gentoo.git"
        );
        assert_eq!(
            scrub_embedded_urls("https://cdn.example/bucket/env=prod/pkg.tar.xz?token=supersecret"),
            "https://cdn.example/bucket/env=prod/pkg.tar.xz?token=REDACTED"
        );
        assert_eq!(
            scrub_embedded_urls("https://git.example/cgit;a=snapshot?api_key=k123"),
            "https://git.example/cgit;a=snapshot?api_key=REDACTED"
        );

        // Red-team SF 3: nested URLs in base path, unkeyed query, unkeyed query with `?token`, and fragment.
        assert_eq!(
            sanitize_url_for_snapshot(
                "https://proxy.example/fetch/https://alice:secret@internal.corp/pkg.tar.xz?token=t1"
            ),
            "https://proxy.example/fetch/https://internal.corp/pkg.tar.xz?token=REDACTED"
        );
        assert_eq!(
            sanitize_url_for_snapshot(
                "https://outer.example/go?https://alice:secret@corp.example/a"
            ),
            "https://outer.example/go?https://corp.example/a"
        );
        assert_eq!(
            sanitize_url_for_snapshot(
                "https://outer.example/go?https://alice:secret@corp.example/a?token=t1"
            ),
            "https://outer.example/go?https://corp.example/a?token=REDACTED"
        );
        assert_eq!(
            sanitize_url_for_snapshot(
                "https://outer.example/go#https://alice:secret@corp.example/a?token=t1"
            ),
            "https://outer.example/go#https://corp.example/a?token=REDACTED"
        );
    }
}
