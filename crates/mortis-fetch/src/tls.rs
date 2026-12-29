//! Hardened TLS root certificate store loader (`E2-02`).
//!
//! `rustls-native-certs 0.8.5` treats `SSL_CERT_FILE=""` as an explicit path
//! `Some("")`, skipping platform roots and producing an empty `RootCertStore`.
//! This loader inspects `SSL_CERT_FILE` / `SSL_CERT_DIR` with `var_os`,
//! ignores empty values (falling back to platform roots, matching OpenSSL),
//! and records an explicit diagnostic when a non-empty `SSL_CERT_*` override
//! fails to yield any usable root certificates.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use rustls::RootCertStore;
use rustls_native_certs::CertificateResult;

/// Standard Linux CA bundle locations matching `openssl-probe`.
const PLATFORM_CERT_FILES: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/pki/tls/cacert.pem",
    "/etc/ssl/cert.pem",
    "/opt/etc/ssl/certs/ca-certificates.crt",
    "/etc/ssl/certs/cacert.pem",
];

/// Standard Linux CA certificate directories matching `openssl-probe`.
const PLATFORM_CERT_DIRS: &[&str] = &[
    "/etc/ssl/certs",
    "/etc/pki/tls/certs",
    "/etc/security/certificates",
];

/// Loads TLS root certificates honoring `SSL_CERT_FILE` / `SSL_CERT_DIR`
/// without letting empty values empty the root store.
pub(crate) fn load_root_certs_from_env() -> (RootCertStore, Option<String>) {
    load_root_certs_from_os(
        std::env::var_os("SSL_CERT_FILE").as_deref(),
        std::env::var_os("SSL_CERT_DIR").as_deref(),
    )
}

pub(crate) fn load_root_certs_from_os(
    ssl_cert_file: Option<&OsStr>,
    ssl_cert_dir: Option<&OsStr>,
) -> (RootCertStore, Option<String>) {
    let file = ssl_cert_file.filter(|v| !v.is_empty()).map(PathBuf::from);
    let dirs: Vec<PathBuf> = ssl_cert_dir
        .map(|v| {
            std::env::split_paths(v)
                .filter(|p| !p.as_os_str().is_empty())
                .collect()
        })
        .unwrap_or_default();

    let mut roots = RootCertStore::empty();
    if file.is_some() || !dirs.is_empty() {
        let res = load_from_paths(file.as_deref(), &dirs);
        roots.add_parsable_certificates(res.certs);
        if roots.is_empty() {
            let mut sources = Vec::new();
            if let Some(f) = &file {
                sources.push(format!("SSL_CERT_FILE={}", f.display()));
            }
            if !dirs.is_empty() {
                let joined: Vec<String> = dirs.iter().map(|d| d.display().to_string()).collect();
                sources.push(format!("SSL_CERT_DIR={}", joined.join(":")));
            }
            let detail = if res.errors.is_empty() {
                "no valid PEM certificates found".to_owned()
            } else {
                res.errors
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("; ")
            };
            return (
                roots,
                Some(format!(
                    "TLS root certificate store is empty after loading {}: {detail}",
                    sources.join(", ")
                )),
            );
        }
        return (roots, None);
    }

    // Both SSL_CERT_FILE and SSL_CERT_DIR are unset or empty.
    // When SSL_CERT_FILE is present as `""`, bypass `load_native_certs()`
    // because `rustls-native-certs 0.8.5` does not filter empty `SSL_CERT_FILE`.
    let res = if ssl_cert_file.is_none() {
        rustls_native_certs::load_native_certs()
    } else {
        load_platform_certs_fallback()
    };
    roots.add_parsable_certificates(res.certs);
    (roots, None)
}

fn load_from_paths(file: Option<&Path>, dirs: &[PathBuf]) -> CertificateResult {
    let mut out = if dirs.is_empty() {
        rustls_native_certs::load_certs_from_paths(file, None)
    } else {
        rustls_native_certs::load_certs_from_paths(file, Some(&dirs[0]))
    };
    for extra in dirs.iter().skip(1) {
        let more = rustls_native_certs::load_certs_from_paths(None, Some(extra));
        out.certs.extend(more.certs);
        out.errors.extend(more.errors);
    }
    out
}

fn load_platform_certs_fallback() -> CertificateResult {
    let file = PLATFORM_CERT_FILES
        .iter()
        .map(Path::new)
        .find(|p| p.is_file());
    let dirs: Vec<PathBuf> = PLATFORM_CERT_DIRS
        .iter()
        .map(Path::new)
        .filter(|p| p.is_dir())
        .map(Path::to_path_buf)
        .collect();
    load_from_paths(file, &dirs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_ssl_cert_file_and_dir_fall_back_to_platform_roots() {
        let (baseline, err0) = load_root_certs_from_os(None, None);
        assert!(err0.is_none());
        let (empty_both, err1) =
            load_root_certs_from_os(Some(OsStr::new("")), Some(OsStr::new("")));
        assert!(err1.is_none());
        // On a host with system CA certificates installed, empty SSL_CERT_FILE=""
        // must never empty the RootCertStore.
        if !baseline.is_empty() {
            assert!(
                !empty_both.is_empty(),
                "SSL_CERT_FILE=\"\" must fall back to platform roots"
            );
        }
        let (colons_only, err2) =
            load_root_certs_from_os(Some(OsStr::new("")), Some(OsStr::new(":::")));
        assert!(err2.is_none());
        if !baseline.is_empty() {
            assert!(!colons_only.is_empty());
        }
    }

    #[test]
    fn nonexistent_or_empty_explicit_ssl_cert_file_surfaces_diagnostic() {
        let (roots, diag) = load_root_certs_from_os(
            Some(OsStr::new("/nonexistent/mortis-test-ca-bundle.pem")),
            None,
        );
        assert!(roots.is_empty());
        let msg = diag.expect("must emit explicit diagnostic for missing SSL_CERT_FILE");
        assert!(msg.contains("SSL_CERT_FILE="), "{msg}");
        assert!(msg.contains("mortis-test-ca-bundle.pem"), "{msg}");

        let (roots_empty, diag_empty) =
            load_root_certs_from_os(Some(OsStr::new("/dev/null")), None);
        assert!(roots_empty.is_empty());
        let msg_empty = diag_empty.expect("must emit explicit diagnostic for empty PEM file");
        assert!(
            msg_empty.contains("no valid PEM certificates"),
            "{msg_empty}"
        );
    }
}
