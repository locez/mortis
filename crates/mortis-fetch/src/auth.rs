//! HTTP Basic authentication helpers (`userinfo@` URLs and `~/.netrc`),
//! RFC 4648 Base64 encoding, and credential redaction for logs and errors.

use std::fmt;
use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use hyper::Uri;
use mortis_store::sys::safe_fs::current_euid;

use crate::land::{O_NOFOLLOW, O_NONBLOCK};

/// Maximum `.netrc` file size read into memory (1 MiB).
const MAX_NETRC_BYTES: u64 = 1024 * 1024;

/// Username/password pair for HTTP Basic authentication.
///
/// `Debug` intentionally redacts both fields so credentials never leak into
/// diagnostic output.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Credentials {
    pub(crate) user: String,
    pub(crate) pass: String,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("user", &"<redacted>")
            .field("pass", &"<redacted>")
            .finish()
    }
}

impl Credentials {
    /// Formats an RFC 7617 `Basic <base64>` header value.
    pub(crate) fn basic_header_value(&self) -> String {
        let mut raw = Vec::with_capacity(self.user.len() + 1 + self.pass.len());
        raw.extend_from_slice(self.user.as_bytes());
        raw.push(b':');
        raw.extend_from_slice(self.pass.as_bytes());
        format!("Basic {}", base64_encode(&raw))
    }
}

/// Extracts `userinfo@` credentials from `uri`, percent-decoding user and
/// password separately so `%3A` inside either component is preserved.
pub(crate) fn credentials_from_uri(uri: &Uri) -> Option<Credentials> {
    let authority = uri.authority()?.as_str();
    let (userinfo, _) = authority.rsplit_once('@')?;
    let (user, pass) = match userinfo.split_once(':') {
        Some((u, p)) => (percent_decode(u), percent_decode(p)),
        None => (percent_decode(userinfo), String::new()),
    };
    Some(Credentials { user, pass })
}

/// Strips any `userinfo@` segment from `url` so credentials are never logged
/// or included in error messages.
pub(crate) fn redact_url(url: &str) -> String {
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

/// Resolves the default `.netrc` path (`$NETRC` if non-empty, else
/// `$HOME/.netrc`).
pub(crate) fn default_netrc_path() -> Option<PathBuf> {
    if let Some(netrc) = std::env::var_os("NETRC").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(netrc));
    }
    let home = std::env::var_os("HOME").filter(|v| !v.is_empty())?;
    Some(PathBuf::from(home).join(".netrc"))
}

/// Looks up credentials for `host` in `path` (defaulting to `~/.netrc` when
/// `None`). Opens with `O_NOFOLLOW | O_NONBLOCK` and refuses files that are
/// not regular files, exceed [`MAX_NETRC_BYTES`], are not owned by the current
/// effective UID, or grant any group/other permission bits (`0600` or stricter).
pub(crate) fn lookup_netrc(host: &str, path: Option<&Path>) -> Option<Credentials> {
    lookup_netrc_for_uid(host, path, current_euid())
}

fn lookup_netrc_for_uid(host: &str, path: Option<&Path>, euid: u32) -> Option<Credentials> {
    let owned;
    let path = match path {
        Some(p) => p,
        None => {
            owned = default_netrc_path()?;
            &owned
        }
    };
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_NETRC_BYTES {
        return None;
    }
    if meta.uid() != euid {
        return None;
    }
    // Enforce `0600` (or stricter, e.g. `0400`): reject any group/other bits.
    if meta.permissions().mode() & 0o077 != 0 {
        return None;
    }
    let mut text = String::new();
    file.take(MAX_NETRC_BYTES).read_to_string(&mut text).ok()?;
    parse_netrc(&text, host)
}

/// Parses `.netrc` text and returns credentials for an explicit
/// `machine <host>` entry. `default` stanzas are intentionally ignored so
/// credentials are never sent automatically to arbitrary hosts.
pub(crate) fn parse_netrc(text: &str, host: &str) -> Option<Credentials> {
    let want = host.trim_start_matches('[').trim_end_matches(']');
    let tokens = tokenize_netrc(text);
    let mut idx = 0;

    enum Section {
        None,
        Machine(bool),
    }

    let mut section = Section::None;
    let mut cur_login: Option<String> = None;
    let mut cur_pass: Option<String> = None;
    let mut matched: Option<Credentials> = None;

    let flush = |section: &Section,
                 login: &mut Option<String>,
                 pass: &mut Option<String>,
                 matched: &mut Option<Credentials>| {
        if let (Some(u), Some(p)) = (login.take(), pass.take()) {
            if matches!(section, Section::Machine(true)) && matched.is_none() {
                *matched = Some(Credentials { user: u, pass: p });
            }
        } else {
            *login = None;
            *pass = None;
        }
    };

    while idx < tokens.len() {
        match tokens[idx].as_str() {
            "machine" => {
                flush(&section, &mut cur_login, &mut cur_pass, &mut matched);
                let Some(name) = tokens.get(idx + 1) else {
                    break;
                };
                let norm = name.trim_start_matches('[').trim_end_matches(']');
                section = Section::Machine(norm.eq_ignore_ascii_case(want));
                idx += 2;
            }
            "default" => {
                // Close any active machine section; ignore `default` credentials.
                flush(&section, &mut cur_login, &mut cur_pass, &mut matched);
                section = Section::None;
                idx += 1;
            }
            "login" => {
                if let Some(val) = tokens.get(idx + 1) {
                    cur_login = Some(val.clone());
                }
                idx += 2;
            }
            "password" => {
                if let Some(val) = tokens.get(idx + 1) {
                    cur_pass = Some(val.clone());
                }
                idx += 2;
            }
            "account" => {
                idx += 2;
            }
            _ => {
                idx += 1;
            }
        }
    }
    flush(&section, &mut cur_login, &mut cur_pass, &mut matched);
    matched
}

/// Tokenizes `.netrc` text, stripping `#` comments (at token boundaries),
/// unescaping `"..."` quoted strings, and skipping `macdef <name>` bodies up
/// to the terminating blank line.
fn tokenize_netrc(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut in_macdef = false;
    for raw_line in text.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if in_macdef {
            if line.trim().is_empty() {
                in_macdef = false;
            }
            continue;
        }
        let mut chars = line.chars().peekable();
        while let Some(&c) = chars.peek() {
            if c.is_ascii_whitespace() {
                chars.next();
                continue;
            }
            if c == '#' {
                break;
            }
            let tok = if c == '"' {
                chars.next();
                let mut s = String::new();
                while let Some(ch) = chars.next() {
                    if ch == '"' {
                        break;
                    }
                    if ch == '\\'
                        && let Some(esc) = chars.next()
                    {
                        s.push(esc);
                        continue;
                    }
                    s.push(ch);
                }
                s
            } else {
                let mut s = String::new();
                while let Some(&ch) = chars.peek() {
                    if ch.is_ascii_whitespace() {
                        break;
                    }
                    s.push(ch);
                    chars.next();
                }
                s
            };
            if tok == "macdef" {
                in_macdef = true;
                break;
            }
            out.push(tok);
        }
    }
    out
}

/// Standard RFC 4648 Base64 encoding (with `=` padding).
pub(crate) fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Percent-decodes an RFC 3986 userinfo component (`%XX` -> byte). Invalid
/// escape sequences are left verbatim.
fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn base64_matches_rfc4648_vectors() {
        let cases = [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
            ("Aladdin:open sesame", "QWxhZGRpbjpvcGVuIHNlc2FtZQ=="),
        ];
        for (plain, encoded) in cases {
            assert_eq!(base64_encode(plain.as_bytes()), encoded, "{plain}");
        }
    }

    #[test]
    fn uri_credentials_decode_and_redact_never_leaks() {
        let uri: Uri = "https://alice%40corp:s%3Aecret@binhost.example:8443/pkg.gpkg.tar?x=1"
            .parse()
            .unwrap();
        let creds = credentials_from_uri(&uri).unwrap();
        assert_eq!(creds.user, "alice@corp");
        assert_eq!(creds.pass, "s:ecret");
        assert_eq!(
            creds.basic_header_value(),
            format!("Basic {}", base64_encode(b"alice@corp:s:ecret"))
        );

        let dbg = format!("{creds:?}");
        assert!(!dbg.contains("alice"));
        assert!(!dbg.contains("ecret"));

        assert_eq!(
            redact_url("https://alice:topsecret@binhost.example:8443/a/b?k=v"),
            "https://binhost.example:8443/a/b?k=v"
        );
        assert_eq!(
            redact_url("http://plain.example/x?a=b@c"),
            "http://plain.example/x?a=b@c"
        );
    }

    #[test]
    fn netrc_parser_handles_machines_default_quotes_comments_and_macdef() {
        let text = r#"
# Private binhost credentials
machine binhost.internal
  login gentoo-bot
  password "super secret \"pass\""
  account ignored

macdef init
  machine fake.example login bad password bad

machine other.example login u2 password p#2
default login fallback password defpass
"#;
        let c1 = parse_netrc(text, "BINHOST.INTERNAL").unwrap();
        assert_eq!(c1.user, "gentoo-bot");
        assert_eq!(c1.pass, r#"super secret "pass""#);

        let c2 = parse_netrc(text, "other.example").unwrap();
        assert_eq!(c2.user, "u2");
        assert_eq!(c2.pass, "p#2");

        // macdef body must not match as a machine stanza, and `default` must
        // NEVER be returned for arbitrary hosts.
        assert!(parse_netrc(text, "fake.example").is_none());
        assert!(parse_netrc(text, "unlisted.example").is_none());

        // `default` appearing before a matching `machine` must neither match
        // nor leak orphan tokens into the subsequent `machine` stanza.
        let before = "default login orphan\nmachine after.example login ok password pw\n";
        assert!(parse_netrc(before, "unlisted.example").is_none());
        let c_after = parse_netrc(before, "after.example").unwrap();
        assert_eq!(c_after.user, "ok");
        assert_eq!(c_after.pass, "pw");
    }

    #[test]
    fn netrc_enforces_0600_permissions() {
        let dir = std::env::temp_dir().join(format!("mortis-netrc-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(".netrc");
        fs::write(&path, "machine priv.example login bob password s3cr3t\n").unwrap();

        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            lookup_netrc("priv.example", Some(&path)).is_none(),
            "world-readable .netrc must be rejected"
        );

        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(
            lookup_netrc("priv.example", Some(&path)).is_none(),
            "group-readable .netrc must be rejected"
        );

        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let creds = lookup_netrc("priv.example", Some(&path)).unwrap();
        assert_eq!(creds.user, "bob");
        assert_eq!(creds.pass, "s3cr3t");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sec11_netrc_rejects_symlinks_foreign_uid_and_fifos() {
        use std::os::unix::fs::symlink;

        let dir = std::env::temp_dir().join(format!("mortis-netrc-sec11-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let real = dir.join("real.netrc");
        fs::write(&real, "machine priv.example login bob password s3cr3t\n").unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o600)).unwrap();

        // 1. Symlink to an otherwise valid 0600 file MUST be rejected (O_NOFOLLOW).
        let link = dir.join("link.netrc");
        symlink(&real, &link).unwrap();
        assert!(
            lookup_netrc("priv.example", Some(&link)).is_none(),
            "symlink .netrc must be rejected via O_NOFOLLOW"
        );

        // 2. Foreign UID owner on a valid 0600 regular file MUST be rejected.
        let my_uid = current_euid();
        assert!(
            lookup_netrc_for_uid("priv.example", Some(&real), my_uid).is_some(),
            "matching euid must succeed"
        );
        assert!(
            lookup_netrc_for_uid("priv.example", Some(&real), my_uid.wrapping_add(1)).is_none(),
            "foreign UID .netrc must be rejected"
        );

        // 3. FIFO must be rejected without blocking (O_NONBLOCK + is_file()).
        let fifo = dir.join("fifo.netrc");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        fs::set_permissions(&fifo, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(
            lookup_netrc("priv.example", Some(&fifo)).is_none(),
            "FIFO .netrc must be rejected without blocking"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
