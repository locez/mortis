//! HTTP proxy configuration (`HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`/`NO_PROXY`)
//! and HTTP/1.1 `CONNECT` tunnel negotiation.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fmt;
use std::net::IpAddr;
use std::time::Duration;

use hyper::Uri;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;

use crate::auth::{credentials_from_uri, redact_url};
use crate::transport::TransportError;

/// Maximum proxy response header size read during `CONNECT` negotiation.
const MAX_CONNECT_HEAD: usize = 16 * 1024;

/// Supported transport scheme for connecting to a proxy server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProxyScheme {
    Http,
    Https,
}

/// Parsed proxy endpoint with optional pre-encoded `Proxy-Authorization` value.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ProxyEndpoint {
    pub(crate) scheme: ProxyScheme,
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) auth_header: Option<String>,
}

impl fmt::Debug for ProxyEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyEndpoint")
            .field("scheme", &self.scheme)
            .field("host", &self.host)
            .field("port", &self.port)
            .field(
                "auth_header",
                &self.auth_header.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

/// Tri-state proxy variable slot distinguishing unset (fall through to next
/// source / `ALL_PROXY`), explicitly disabled (`""`, stop lookup and connect
/// direct), configured URL, and invalid non-UTF-8 value (stop lookup and fail
/// closed rather than silently falling through to uppercase / `make.conf`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
enum ProxySlot {
    #[default]
    Unset,
    Disabled,
    Url(String),
    Invalid,
}

impl ProxySlot {
    fn from_os(val: OsString, lossy_non_utf8: bool) -> Self {
        if val.is_empty() {
            return Self::Disabled;
        }
        match val.into_string() {
            Ok(s) => Self::from_str_val(&s),
            Err(raw) => {
                if lossy_non_utf8 {
                    Self::from_str_val(&raw.to_string_lossy())
                } else {
                    Self::Invalid
                }
            }
        }
    }

    fn from_str_val(val: &str) -> Self {
        let trimmed = val.trim();
        if trimmed.is_empty() {
            Self::Disabled
        } else {
            Self::Url(trimmed.to_owned())
        }
    }
}

/// Snapshot of standard proxy variables (`http_proxy`, `https_proxy`,
/// `all_proxy`, `no_proxy` and uppercase variants) from process environment
/// and/or Portage `make.conf`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProxyConfig {
    http: ProxySlot,
    https: ProxySlot,
    all: ProxySlot,
    no_proxy: ProxySlot,
}

impl ProxyConfig {
    /// Reads `http_proxy`/`HTTP_PROXY`, `https_proxy`/`HTTPS_PROXY`,
    /// `all_proxy`/`ALL_PROXY`, and `no_proxy`/`NO_PROXY` from the process
    /// environment using `std::env::var_os` (lowercase takes precedence over
    /// uppercase; explicit empty lowercase disables proxying and suppresses
    /// uppercase and `ALL_PROXY` fallbacks).
    pub fn from_env() -> Self {
        Self::from_os_lookup(|k| std::env::var_os(k))
    }

    /// Reads proxy settings with process environment taking precedence over
    /// Portage `make.conf` (`env lower -> env upper -> make.conf lower ->
    /// make.conf upper`). Explicit empty values terminate lookup and suppress
    /// lower-precedence sources and `ALL_PROXY` fallbacks.
    pub fn from_env_and_make_conf(make_conf: &BTreeMap<String, String>) -> Self {
        Self::from_env_and_make_conf_with(|k| std::env::var_os(k), make_conf)
    }

    pub(crate) fn from_env_and_make_conf_with(
        env_lookup: impl Fn(&str) -> Option<OsString>,
        make_conf: &BTreeMap<String, String>,
    ) -> Self {
        let pick = |names: &[&str], lossy: bool| -> ProxySlot {
            for &name in names {
                if let Some(v) = env_lookup(name) {
                    return ProxySlot::from_os(v, lossy);
                }
            }
            for &name in names {
                if let Some(v) = make_conf.get(name) {
                    return ProxySlot::from_str_val(v);
                }
            }
            ProxySlot::Unset
        };
        Self {
            http: pick(&["http_proxy", "HTTP_PROXY"], false),
            https: pick(&["https_proxy", "HTTPS_PROXY"], false),
            all: pick(&["all_proxy", "ALL_PROXY"], false),
            no_proxy: pick(&["no_proxy", "NO_PROXY"], true),
        }
    }

    pub(crate) fn from_os_lookup(lookup: impl Fn(&str) -> Option<OsString>) -> Self {
        Self::from_env_and_make_conf_with(lookup, &BTreeMap::new())
    }

    #[cfg(test)]
    pub(crate) fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Self {
        Self::from_os_lookup(|k| lookup(k).map(OsString::from))
    }

    /// Selects and parses the proxy to use for `(target_https, target_host,
    /// target_port)`, honoring `NO_PROXY` and explicit empty-override
    /// disabling (`Disabled` suppresses `ALL_PROXY` fallback).
    pub(crate) fn resolve(
        &self,
        target_https: bool,
        target_host: &str,
        target_port: u16,
    ) -> Result<Option<ProxyEndpoint>, TransportError> {
        if let ProxySlot::Url(no_proxy) = &self.no_proxy
            && no_proxy_matches(no_proxy, target_host, target_port)
        {
            return Ok(None);
        }
        let primary = if target_https {
            &self.https
        } else {
            &self.http
        };
        match primary {
            ProxySlot::Disabled => Ok(None),
            ProxySlot::Url(raw) => parse_proxy_url(raw).map(Some),
            ProxySlot::Invalid => Err(TransportError::Unsupported(
                "proxy environment variable contains invalid UTF-8".into(),
            )),
            ProxySlot::Unset => match &self.all {
                ProxySlot::Url(raw) => parse_proxy_url(raw).map(Some),
                ProxySlot::Invalid => Err(TransportError::Unsupported(
                    "ALL_PROXY environment variable contains invalid UTF-8".into(),
                )),
                ProxySlot::Unset | ProxySlot::Disabled => Ok(None),
            },
        }
    }
}

/// Parses a proxy URL (`http://...`, `https://...`, or bare `host:port`).
pub(crate) fn parse_proxy_url(raw: &str) -> Result<ProxyEndpoint, TransportError> {
    let trimmed = raw.trim();
    let with_scheme = if trimmed.contains("://") {
        trimmed.to_owned()
    } else {
        format!("http://{trimmed}")
    };
    let uri: Uri = with_scheme
        .parse()
        .map_err(|_| TransportError::Unsupported(format!("proxy {}", redact_url(&with_scheme))))?;
    let scheme = match uri.scheme_str() {
        Some(s) if s.eq_ignore_ascii_case("http") => ProxyScheme::Http,
        Some(s) if s.eq_ignore_ascii_case("https") => ProxyScheme::Https,
        _ => {
            return Err(TransportError::Unsupported(format!(
                "proxy {}",
                redact_url(&with_scheme)
            )));
        }
    };
    let authority = uri.authority().ok_or_else(|| {
        TransportError::Unsupported(format!("proxy {}", redact_url(&with_scheme)))
    })?;
    let host = authority
        .host()
        .trim_start_matches('[')
        .trim_end_matches(']');
    if host.is_empty() {
        return Err(TransportError::Unsupported(format!(
            "proxy {}",
            redact_url(&with_scheme)
        )));
    }
    let default_port = match scheme {
        ProxyScheme::Http => 80,
        ProxyScheme::Https => 443,
    };
    let port = authority.port_u16().unwrap_or(default_port);
    let auth_header = credentials_from_uri(&uri).map(|c| c.basic_header_value());
    Ok(ProxyEndpoint {
        scheme,
        host: host.to_owned(),
        port,
        auth_header,
    })
}

/// Evaluates `NO_PROXY` / `no_proxy` rules against `(target_host, target_port)`.
///
/// Supports `*`, exact hostnames/IPs, domain suffixes (`.example.com` and
/// `example.com`), optional `:port` (including bracketed IPv6 `[::1]:8080`),
/// and IPv4/IPv6 CIDR blocks (`10.0.0.0/8`, `::1/128`).
pub(crate) fn no_proxy_matches(list: &str, target_host: &str, target_port: u16) -> bool {
    let target_host = normalize_host(target_host);
    let target_ip = target_host.parse::<IpAddr>().ok();

    for raw in list.split(',') {
        let entry = raw.trim();
        if entry.is_empty() {
            continue;
        }
        if entry == "*" {
            return true;
        }
        if let Some((net_str, prefix_str)) = entry.split_once('/') {
            if let (Some(ip), Ok(net), Ok(prefix)) = (
                target_ip,
                normalize_host(net_str).parse::<IpAddr>(),
                prefix_str.parse::<u8>(),
            ) && cidr_contains(net, prefix, ip)
            {
                return true;
            }
            continue;
        }
        let Some((pattern_host, pattern_port)) = split_host_port(entry) else {
            continue;
        };
        if let Some(p) = pattern_port
            && p != target_port
        {
            continue;
        }
        let pattern_host = normalize_host(pattern_host);
        if pattern_host.is_empty() {
            continue;
        }
        if let (Some(tip), Ok(pip)) = (target_ip, pattern_host.parse::<IpAddr>()) {
            if tip == pip {
                return true;
            }
            continue;
        }
        let suffix = pattern_host.trim_start_matches('.');
        if suffix.is_empty() {
            continue;
        }
        if target_host.eq_ignore_ascii_case(suffix) {
            return true;
        }
        if target_host.len() > suffix.len()
            && target_host.as_bytes()[target_host.len() - suffix.len() - 1] == b'.'
            && target_host[target_host.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
        {
            return true;
        }
    }
    false
}

fn normalize_host(host: &str) -> &str {
    host.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
}

fn split_host_port(entry: &str) -> Option<(&str, Option<u16>)> {
    if let Some(rest) = entry.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        if host.is_empty() {
            return None;
        }
        if after.is_empty() {
            return Some((host, None));
        }
        let port = after.strip_prefix(':')?.parse::<u16>().ok()?;
        return Some((host, Some(port)));
    }
    if entry.contains(']') {
        return None;
    }
    // Bare IPv6 address (contains multiple colons) has no port suffix.
    if entry.bytes().filter(|&b| b == b':').count() == 1 {
        let (host, port_str) = entry.split_once(':')?;
        let port = port_str.parse::<u16>().ok()?;
        return Some((host, Some(port)));
    }
    Some((entry, None))
}

fn cidr_contains(net: IpAddr, prefix: u8, ip: IpAddr) -> bool {
    match (net, ip) {
        (IpAddr::V4(n), IpAddr::V4(a)) if prefix <= 32 => {
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            (u32::from(n) & mask) == (u32::from(a) & mask)
        }
        (IpAddr::V6(n), IpAddr::V6(a)) if prefix <= 128 => {
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            (u128::from(n) & mask) == (u128::from(a) & mask)
        }
        _ => false,
    }
}

/// Formats an HTTP/1.1 `CONNECT host:port` request for tunneling HTTPS through
/// an HTTP proxy.
pub(crate) fn format_connect_request(
    host: &str,
    port: u16,
    user_agent: &str,
    proxy_auth: Option<&str>,
) -> Result<String, TransportError> {
    if host.is_empty()
        || host
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(TransportError::Unsupported(format!("invalid host: {host}")));
    }
    let authority = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let mut req = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: {user_agent}\r\n"
    );
    if let Some(auth) = proxy_auth {
        req.push_str("Proxy-Authorization: ");
        req.push_str(auth);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    Ok(req)
}

/// Parses the response head of an HTTP `CONNECT` request.
pub(crate) fn parse_connect_response(head: &[u8]) -> Result<(), TransportError> {
    let text = std::str::from_utf8(head)
        .map_err(|_| TransportError::Network("invalid UTF-8 in proxy CONNECT response".into()))?;
    let status_line = text
        .split("\r\n")
        .next()
        .ok_or_else(|| TransportError::Network("empty proxy CONNECT response".into()))?;
    let mut parts = status_line.split_ascii_whitespace();
    let version = parts
        .next()
        .ok_or_else(|| TransportError::Network("malformed proxy CONNECT status line".into()))?;
    if !version.starts_with("HTTP/1.") {
        return Err(TransportError::Network(format!(
            "unexpected proxy CONNECT protocol: {version}"
        )));
    }
    let code: u16 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| TransportError::Network("invalid proxy CONNECT status code".into()))?;
    match code {
        200..=299 => Ok(()),
        407 => Err(TransportError::Network(
            "proxy authentication required (HTTP 407)".into(),
        )),
        other => Err(TransportError::Network(format!(
            "proxy CONNECT rejected with HTTP {other}"
        ))),
    }
}

/// Performs HTTP/1.1 `CONNECT` negotiation over `stream`, reading headers
/// byte-by-byte up to `\r\n\r\n` so zero bytes of the tunneled payload are
/// ever over-read.
pub(crate) async fn establish_connect_tunnel<S>(
    stream: &mut S,
    host: &str,
    port: u16,
    user_agent: &str,
    proxy_auth: Option<&str>,
    deadline: Duration,
) -> Result<(), TransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let req = format_connect_request(host, port, user_agent, proxy_auth)?;
    timeout(deadline, async {
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| TransportError::Network(format!("proxy CONNECT write: {e}")))?;
        stream
            .flush()
            .await
            .map_err(|e| TransportError::Network(format!("proxy CONNECT flush: {e}")))?;
        let mut head = Vec::with_capacity(128);
        let mut byte = [0u8; 1];
        loop {
            let n = stream
                .read(&mut byte)
                .await
                .map_err(|e| TransportError::Network(format!("proxy CONNECT read: {e}")))?;
            if n == 0 {
                return Err(TransportError::Network(
                    "proxy closed connection during CONNECT".into(),
                ));
            }
            head.push(byte[0]);
            if head.ends_with(b"\r\n\r\n") {
                break;
            }
            if head.len() >= MAX_CONNECT_HEAD {
                return Err(TransportError::Network(
                    "proxy CONNECT response header exceeded limit".into(),
                ));
            }
        }
        parse_connect_response(&head)
    })
    .await
    .map_err(|_| TransportError::Timeout)?
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn env_precedence_and_all_proxy_fallback() {
        let vars = HashMap::from([
            ("HTTP_PROXY", "http://upper-http:8080"),
            ("http_proxy", "http://lower-http:3128"),
            ("HTTPS_PROXY", "http://u:p@https-proxy:8443"),
            ("NO_PROXY", "localhost,.internal.corp,gentoo.org:443"),
        ]);
        let cfg = ProxyConfig::from_lookup(|k| vars.get(k).map(|v| (*v).to_owned()));

        let p_http = cfg
            .resolve(false, "distfiles.example", 80)
            .unwrap()
            .unwrap();
        assert_eq!(p_http.host, "lower-http");
        assert_eq!(p_http.port, 3128);
        assert!(p_http.auth_header.is_none());

        let p_https = cfg
            .resolve(true, "distfiles.example", 443)
            .unwrap()
            .unwrap();
        assert_eq!(p_https.host, "https-proxy");
        assert_eq!(p_https.port, 8443);
        assert_eq!(p_https.auth_header.as_deref(), Some("Basic dTpw"));
        // Debug formatting must never expose credentials.
        assert!(!format!("{p_https:?}").contains("dTpw"));

        // NO_PROXY bypasses matching hosts/ports.
        assert!(cfg.resolve(false, "localhost", 80).unwrap().is_none());
        assert!(
            cfg.resolve(true, "binhost.internal.corp", 443)
                .unwrap()
                .is_none()
        );
        assert!(cfg.resolve(true, "gentoo.org", 443).unwrap().is_none());
        assert!(
            cfg.resolve(false, "gentoo.org", 80).unwrap().is_some(),
            "different port must still use proxy"
        );

        // ALL_PROXY fallback + bare host:port.
        let all_only =
            ProxyConfig::from_lookup(|k| (k == "ALL_PROXY").then(|| "proxy.local:8080".to_owned()));
        let p = all_only.resolve(true, "example.org", 443).unwrap().unwrap();
        assert_eq!(p.host, "proxy.local");
        assert_eq!(p.port, 8080);
    }

    #[test]
    fn no_proxy_handles_wildcard_suffix_port_ipv6_and_cidr() {
        assert!(no_proxy_matches("*", "anything.example", 443));
        assert!(no_proxy_matches(".example.com", "sub.example.com", 443));
        assert!(no_proxy_matches(".example.com", "example.com", 443));
        assert!(no_proxy_matches("example.com", "sub.example.com", 443));
        assert!(!no_proxy_matches("example.com", "notexample.com", 443));
        assert!(no_proxy_matches("[::1]:8080", "::1", 8080));
        assert!(!no_proxy_matches("[::1]:8080", "::1", 443));
        assert!(no_proxy_matches("::1", "::1", 443));
        assert!(no_proxy_matches("10.0.0.0/8,127.0.0.0/8", "10.23.4.5", 80));
        assert!(!no_proxy_matches("10.0.0.0/8", "11.0.0.1", 80));
    }

    #[test]
    fn unsupported_proxy_scheme_redacts_credentials() {
        let err = parse_proxy_url("socks5://user:topsecret@proxy.example:1080").unwrap_err();
        let msg = err.to_string();
        assert!(!msg.contains("topsecret"), "{msg}");
        assert!(!msg.contains("user"), "{msg}");
    }

    #[test]
    fn connect_request_and_response_framing() {
        let req =
            format_connect_request("binhost.example", 443, "mortis/0.4.0", Some("Basic dTpw"))
                .unwrap();
        assert_eq!(
            req,
            "CONNECT binhost.example:443 HTTP/1.1\r\nHost: binhost.example:443\r\nUser-Agent: mortis/0.4.0\r\nProxy-Authorization: Basic dTpw\r\n\r\n"
        );
        let req_v6 = format_connect_request("::1", 8443, "mortis/0.4.0", None).unwrap();
        assert!(req_v6.starts_with("CONNECT [::1]:8443 HTTP/1.1\r\nHost: [::1]:8443\r\n"));

        assert!(format_connect_request("bad\r\nhost", 443, "mortis/0.4.0", None).is_err());

        assert!(parse_connect_response(b"HTTP/1.1 200 Connection Established\r\n\r\n").is_ok());
        assert!(parse_connect_response(b"HTTP/1.0 200 OK\r\n\r\n").is_ok());
        let err407 =
            parse_connect_response(b"HTTP/1.1 407 Proxy Auth Required\r\n\r\n").unwrap_err();
        assert!(err407.to_string().contains("407"));
        let err403 = parse_connect_response(b"HTTP/1.1 403 Forbidden\r\n\r\n").unwrap_err();
        assert!(err403.to_string().contains("403"));
    }

    #[test]
    fn e2_08_e2_03_e1_01_proxy_empty_override_make_conf_and_non_utf8() {
        use std::os::unix::ffi::OsStringExt;

        // 1. Explicit empty lowercase `http_proxy=""` suppresses `HTTP_PROXY`,
        //    `make.conf`, AND `ALL_PROXY` fallbacks (`E2-08`).
        let make_conf = BTreeMap::from([
            ("http_proxy".into(), "http://conf-http:8080".into()),
            ("https_proxy".into(), "http://conf-https:8443".into()),
            ("all_proxy".into(), "http://conf-all:9000".into()),
            ("no_proxy".into(), "conf-bypass.example".into()),
        ]);
        let env = HashMap::from([
            ("HTTP_PROXY", OsString::from("http://upper-http:8080")),
            ("http_proxy", OsString::from("")),
            ("HTTPS_PROXY", OsString::from("http://upper-https:8443")),
            ("https_proxy", OsString::from("   ")),
            ("ALL_PROXY", OsString::from("http://env-all:9999")),
            ("NO_PROXY", OsString::from("127.0.0.1")),
            ("no_proxy", OsString::from("")),
        ]);
        let cfg = ProxyConfig::from_env_and_make_conf_with(|k| env.get(k).cloned(), &make_conf);
        assert!(cfg.resolve(false, "example.org", 80).unwrap().is_none());
        assert!(cfg.resolve(true, "example.org", 443).unwrap().is_none());
        // `no_proxy=""` cleared `NO_PROXY` and `make.conf` `no_proxy`.
        assert_eq!(cfg.no_proxy, ProxySlot::Disabled);

        // 2. When env is unset, `make.conf` proxies apply (`E2-03`), and explicit
        //    empty `https_proxy=""` in `make.conf` suppresses `all_proxy` for HTTPS
        //    while unset `http_proxy` still uses `all_proxy`.
        let conf_only = ProxyConfig::from_env_and_make_conf_with(|_| None, &make_conf);
        let p_http = conf_only
            .resolve(false, "example.org", 80)
            .unwrap()
            .unwrap();
        assert_eq!(p_http.host, "conf-http");
        assert_eq!(p_http.port, 8080);
        assert!(
            conf_only
                .resolve(false, "conf-bypass.example", 80)
                .unwrap()
                .is_none()
        );

        let conf_mixed = BTreeMap::from([
            ("https_proxy".into(), String::new()),
            ("all_proxy".into(), "http://conf-all:9000".into()),
        ]);
        let mixed = ProxyConfig::from_env_and_make_conf_with(|_| None, &conf_mixed);
        assert_eq!(
            mixed
                .resolve(false, "example.org", 80)
                .unwrap()
                .unwrap()
                .host,
            "conf-all"
        );
        assert!(mixed.resolve(true, "example.org", 443).unwrap().is_none());

        // 3. Process env uppercase `HTTP_PROXY` beats `make.conf` lowercase `http_proxy`.
        let env_upper = HashMap::from([("HTTP_PROXY", OsString::from("http://env-upper:3128"))]);
        let upper_wins =
            ProxyConfig::from_env_and_make_conf_with(|k| env_upper.get(k).cloned(), &make_conf);
        assert_eq!(
            upper_wins
                .resolve(false, "example.org", 80)
                .unwrap()
                .unwrap()
                .host,
            "env-upper"
        );

        // 4. Non-UTF-8 `http_proxy` terminates lookup and fails closed instead of
        //    silently falling through to `HTTP_PROXY` or `ALL_PROXY` (`E1-01`).
        let bad_env = HashMap::from([
            (
                "http_proxy",
                OsString::from_vec(b"http://\xff\xfe:8080".to_vec()),
            ),
            ("HTTP_PROXY", OsString::from("http://upper:8080")),
            ("ALL_PROXY", OsString::from("http://all:8080")),
        ]);
        let bad_cfg = ProxyConfig::from_os_lookup(|k| bad_env.get(k).cloned());
        let err = bad_cfg.resolve(false, "example.org", 80).unwrap_err();
        assert!(
            matches!(err, TransportError::Unsupported(_)),
            "expected Unsupported for non-UTF-8 http_proxy, got {err:?}"
        );
    }

    #[test]
    fn e2_14_malformed_bracketed_ipv6_and_port_entries_do_not_bypass_proxy() {
        for bad in [
            "[::1]:badport",
            "[::1]:99999",
            "[::1]:",
            "[::1]extra",
            "[::1",
            "[]:8080",
            "example.com:badport",
            "example.com:99999",
            "example.com:",
        ] {
            assert!(
                !no_proxy_matches(bad, "::1", 443),
                "malformed NO_PROXY entry {bad:?} must NOT bypass ::1"
            );
            assert!(
                !no_proxy_matches(bad, "example.com", 443),
                "malformed NO_PROXY entry {bad:?} must NOT bypass example.com"
            );
        }
        assert!(no_proxy_matches("[::1]", "::1", 443));
        assert!(no_proxy_matches("[::1]:8443", "::1", 8443));
        assert!(!no_proxy_matches("[::1]:8443", "::1", 443));
        // Valid sibling entry after malformed entry still works.
        assert!(no_proxy_matches(
            "[::1]:badport,example.com",
            "example.com",
            443
        ));
    }
}
