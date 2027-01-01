//! Per-package `PortageConfig` cap/override resolution (`MAKEOPTS`, `NINJAOPTS`,
//! `CMAKE_BUILD_PARALLEL_LEVEL`, `CARGO_BUILD_JOBS`, `PORTAGE_TMPDIR` via
//! `/etc/portage/package.env`), `MEGA`-class classification, and flag parsers.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

use mortis_pms::Cpv;
use mortis_store::config::PortageConfig;

use super::{GIB, MEGA_CHECKREQS_THRESHOLD, MIB};

/// Existing user-configured parallelism caps extracted from `make.conf`,
/// `/etc/portage/package.env`, and process `env_overrides` (never overridden upward).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExistingCaps {
    /// Explicit `-j` cap in `MAKEOPTS`, if any.
    pub make_jobs: Option<usize>,
    /// Raw existing `MAKEOPTS` value (preserving non-`-j` flags like `-l`/`-O`).
    pub raw_makeopts: Option<String>,
    /// True when `MAKEOPTS` was explicitly overridden via process `env_overrides`.
    pub makeopts_from_env: bool,
    /// Explicit `-j` cap in `NINJAOPTS`, if any.
    pub ninja_jobs: Option<usize>,
    /// Raw existing `NINJAOPTS` value (preserving non-`-j` flags).
    pub raw_ninjaopts: Option<String>,
    /// Explicit `CMAKE_BUILD_PARALLEL_LEVEL`, if any.
    pub cmake_jobs: Option<usize>,
    /// Explicit `CARGO_BUILD_JOBS`, if any.
    pub cargo_jobs: Option<usize>,
    /// Explicit `GOMAXPROCS`, if any.
    pub gomaxprocs: Option<usize>,
}

/// Resolves per-package existing parallelism caps from `PortageConfig` in
/// strict Portage precedence order (`env > package.env > make.conf`).
pub fn existing_caps_for_pkg(
    config: &PortageConfig,
    cpv_str: &str,
    slot_str: &str,
    repo: Option<&str>,
) -> ExistingCaps {
    let raw_makeopts = config.resolve_pkg_var("MAKEOPTS", cpv_str, slot_str, repo);
    let raw_ninjaopts = config.resolve_pkg_var("NINJAOPTS", cpv_str, slot_str, repo);
    let cmake_raw = config.resolve_pkg_var("CMAKE_BUILD_PARALLEL_LEVEL", cpv_str, slot_str, repo);
    let cargo_raw = config.resolve_pkg_var("CARGO_BUILD_JOBS", cpv_str, slot_str, repo);
    let go_raw = config.resolve_pkg_var("GOMAXPROCS", cpv_str, slot_str, repo);

    ExistingCaps {
        make_jobs: raw_makeopts.as_deref().and_then(parse_jobs_flag),
        raw_makeopts,
        makeopts_from_env: config.env_overrides.contains_key("MAKEOPTS"),
        ninja_jobs: raw_ninjaopts.as_deref().and_then(parse_jobs_flag),
        raw_ninjaopts,
        cmake_jobs: cmake_raw
            .as_deref()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .filter(|&n| n > 0),
        cargo_jobs: cargo_raw
            .as_deref()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .filter(|&n| n > 0),
        gomaxprocs: go_raw
            .as_deref()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .filter(|&n| n > 0),
    }
}

/// Returns a per-package `PORTAGE_TMPDIR` override from `/etc/portage/package.env`,
/// or `None` when process `env_overrides` sets `PORTAGE_TMPDIR` (Portage
/// `env > pkg`) or no matching `package.env` entry overrides it.
pub fn portage_tmpdir_override(
    config: &PortageConfig,
    cpv_str: &str,
    slot_str: &str,
    repo: Option<&str>,
) -> Option<PathBuf> {
    if config.env_overrides.contains_key("PORTAGE_TMPDIR") {
        return None;
    }
    let mut found: Option<&str> = None;
    for env_map in config.matching_package_env_maps(cpv_str, slot_str, repo) {
        if let Some(val) = env_map.get("PORTAGE_TMPDIR").filter(|s| !s.is_empty()) {
            found = Some(val.as_str());
        }
    }
    found.map(PathBuf::from)
}

/// Resolves effective `SANDBOX_WRITE` for a package by merging process env,
/// `make.conf`, matching `/etc/portage/package.env` entries, and
/// `config.env_overrides` (colon-separated, deduplicated in order) so jobserver
/// FIFO injection never clobbers user paths.
pub fn sandbox_write_for_pkg(
    config: &PortageConfig,
    cpv_str: &str,
    slot_str: &str,
    repo: Option<&str>,
    env_sandbox_write: Option<&str>,
) -> Option<String> {
    sandbox_write_for_pkg_os(
        config,
        cpv_str,
        slot_str,
        repo,
        env_sandbox_write.map(OsStr::new),
    )
    .map(|os| os.to_string_lossy().into_owned())
}

/// Lossless `OsString` variant of [`sandbox_write_for_pkg`] preserving any
/// non-UTF-8 ambient `SANDBOX_WRITE` path bytes (`E1-01`).
pub(crate) fn sandbox_write_for_pkg_os(
    config: &PortageConfig,
    cpv_str: &str,
    slot_str: &str,
    repo: Option<&str>,
    env_sandbox_write: Option<&OsStr>,
) -> Option<OsString> {
    let mut entries: Vec<Vec<u8>> = Vec::new();
    let mut push_bytes = |raw: &[u8]| {
        for part in raw.split(|&b| b == b':') {
            let trimmed = trim_ascii_ws(part);
            if trimmed.is_empty()
                || matches!(trimmed, b"$SANDBOX_WRITE" | b"${SANDBOX_WRITE}")
                || entries.iter().any(|e| e.as_slice() == trimmed)
            {
                continue;
            }
            entries.push(trimmed.to_vec());
        }
    };

    if let Some(val) = env_sandbox_write {
        push_bytes(val.as_bytes());
    }
    if let Some(val) = config.pre_env_var("SANDBOX_WRITE") {
        push_bytes(val.as_bytes());
    }
    for env_map in config.matching_package_env_maps(cpv_str, slot_str, repo) {
        if let Some(val) = env_map.get("SANDBOX_WRITE") {
            push_bytes(val.as_bytes());
        }
    }
    if let Some(val) = config.env_overrides.get("SANDBOX_WRITE") {
        push_bytes(val.as_bytes());
    }

    if entries.is_empty() {
        return None;
    }
    let total_len: usize = entries.iter().map(Vec::len).sum::<usize>() + entries.len() - 1;
    let mut out = Vec::with_capacity(total_len);
    for (idx, item) in entries.iter().enumerate() {
        if idx > 0 {
            out.push(b':');
        }
        out.extend_from_slice(item);
    }
    Some(OsString::from_vec(out))
}

fn trim_ascii_ws(mut s: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = s.split_first() {
        if first.is_ascii_whitespace() {
            s = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = s.split_last() {
        if last.is_ascii_whitespace() {
            s = rest;
        } else {
            break;
        }
    }
    s
}

/// Resolves effective `PORTAGE_TMPDIR` for a package in strict Portage
/// `env > package.env > make.conf` precedence order (`E2-01`).
pub fn portage_tmpdir_for_pkg(
    config: &PortageConfig,
    cpv_str: &str,
    slot_str: &str,
    repo: Option<&str>,
) -> PathBuf {
    config
        .resolve_pkg_var("PORTAGE_TMPDIR", cpv_str, slot_str, repo)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/var/tmp"))
}

/// Returns `true` when `cpv` is a known `MEGA`-class package or declares
/// `CHECKREQS_MEMORY >= 4 GiB`.
pub fn is_mega_package(cpv_str: &str, checkreqs_memory_bytes: Option<u64>) -> bool {
    if checkreqs_memory_bytes.is_some_and(|bytes| bytes >= MEGA_CHECKREQS_THRESHOLD) {
        return true;
    }
    let cp = cpv_str
        .parse::<Cpv>()
        .map(|c| c.cp())
        .unwrap_or_else(|_| cpv_str.to_owned());
    if cp.starts_with("llvm-core/") {
        return true;
    }
    matches!(
        cp.as_str(),
        "sys-devel/llvm"
            | "dev-lang/rust"
            | "sys-devel/gcc"
            | "www-client/chromium"
            | "www-client/firefox"
            | "net-libs/webkit-gtk"
            | "dev-qt/qtwebengine"
            | "app-office/libreoffice"
    )
}

/// Parses a `check-reqs.eclass` `CHECKREQS_MEMORY` value (e.g. `"8G"`,
/// `"4096M"`, `"4096"`, `"1T"`) into bytes.
pub fn parse_checkreqs_memory(raw: &str) -> Option<u64> {
    let s = raw.trim().trim_matches(|c| c == '"' || c == '\'');
    if s.is_empty() {
        return None;
    }
    let last = s.as_bytes()[s.len() - 1];
    let (num_str, mult) = match last {
        b'T' | b't' => (&s[..s.len() - 1], 1024 * GIB),
        b'G' | b'g' => (&s[..s.len() - 1], GIB),
        b'M' | b'm' => (&s[..s.len() - 1], MIB),
        b'K' | b'k' => (&s[..s.len() - 1], 1024),
        b'0'..=b'9' => (s, MIB),
        _ => return None,
    };
    let val: u64 = num_str.trim().parse().ok()?;
    val.checked_mul(mult)
}

/// Static `CHECKREQS_MEMORY` and `CHECKREQS_DISK_BUILD` hints scanned from an ebuild.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CheckreqsSpec {
    /// Parsed `CHECKREQS_MEMORY` in bytes, if statically declared.
    pub memory_bytes: Option<u64>,
    /// Parsed `CHECKREQS_DISK_BUILD` in bytes, if statically declared.
    pub disk_build_bytes: Option<u64>,
}

/// Single-pass ebuild scan extracting static `CHECKREQS_MEMORY=...` and
/// `CHECKREQS_DISK_BUILD=...` hints.
pub fn scan_ebuild_checkreqs(ebuild_path: &Path) -> CheckreqsSpec {
    let Ok(text) = fs::read_to_string(ebuild_path) else {
        return CheckreqsSpec::default();
    };
    let mut spec = CheckreqsSpec::default();
    for line in text.lines() {
        let trimmed = line.trim();
        let stmt = trimmed.strip_prefix("local ").map_or(trimmed, str::trim);
        if let Some(rest) = stmt.strip_prefix("CHECKREQS_MEMORY=") {
            let token = rest.split('#').next().unwrap_or(rest).trim();
            if let Some(bytes) = parse_checkreqs_memory(token) {
                spec.memory_bytes = Some(spec.memory_bytes.map_or(bytes, |p| p.max(bytes)));
            }
        } else if let Some(rest) = stmt.strip_prefix("CHECKREQS_DISK_BUILD=") {
            let token = rest.split('#').next().unwrap_or(rest).trim();
            if let Some(bytes) = parse_checkreqs_memory(token) {
                spec.disk_build_bytes = Some(spec.disk_build_bytes.map_or(bytes, |p| p.max(bytes)));
            }
        }
    }
    spec
}

/// Scans an ebuild file for a simple top-level `CHECKREQS_MEMORY=...` hint.
pub fn scan_ebuild_checkreqs_memory(ebuild_path: &Path) -> Option<u64> {
    scan_ebuild_checkreqs(ebuild_path).memory_bytes
}

/// Extracts an explicit `-jN`, `-j N`, `--jobs=N`, `--jobs N`, or packed short
/// flag (`-kj4`, `-kwj4`, `-kj 4`) value from `MAKEOPTS` or `NINJAOPTS` (last
/// occurrence before `--` wins, matching GNU Make / Ninja; bare `-j` / `--jobs`
/// / `-kj` without a numeric argument clears any earlier cap) (`PAR-10`).
pub fn parse_jobs_flag(flags: &str) -> Option<usize> {
    parse_and_strip_job_tokens(flags, false, false).1
}

/// Strips `-j`, `-jN`, `-j N`, `--jobs`, `--jobs=`, `--jobs=N`, `--jobs N`,
/// and packed short `-j` clusters (`-kj4`, `-kwj4`, `-kj 4`, `-kj`) before `--`
/// from `MAKEOPTS` or `NINJAOPTS` while preserving unrelated flags (`-l`,
/// `--load-average`, `-O`, `-k`, and everything after `--`) (`PAR-10`).
pub fn strip_jobs_flag(flags: &str) -> String {
    strip_jobs_tokens(flags).join(" ")
}

pub(super) fn apply_jobs_flag(existing: Option<&str>, k: usize) -> String {
    let k_flag = format!("-j{k}");
    let Some(raw) = existing.map(str::trim).filter(|s| !s.is_empty()) else {
        return k_flag;
    };
    let mut out = strip_jobs_tokens(raw);
    if let Some(dd_pos) = out.iter().position(|t| t == "--") {
        out.insert(dd_pos, k_flag);
    } else {
        out.push(k_flag);
    }
    out.join(" ")
}

pub(crate) fn strip_jobs_tokens(raw: &str) -> Vec<String> {
    parse_and_strip_job_tokens(raw, false, false).0
}

/// Unified job-flag parser and stripper shared by `MAKEOPTS`/`NINJAOPTS`
/// (`admission/caps.rs`) and `MAKEFLAGS` (`jobserver.rs`) (`PAR-10`).
///
/// Honors `--` option termination, standalone `-j`/`--jobs`, packed short-flag
/// clusters containing `j` (e.g. `-kj4`, `-kwj4`, `-kj 4`, `-kj`, plus Make's
/// dashless first short-flag word `kwj4`/`kj` when `allow_dashless` is `true`),
/// and optional `--jobserver-{auth,fds,style}` stripping when
/// `strip_jobserver_flags` is `true`.
pub(crate) fn parse_and_strip_job_tokens(
    raw: &str,
    allow_dashless: bool,
    strip_jobserver_flags: bool,
) -> (Vec<String>, Option<usize>) {
    let tokens: Vec<&str> = raw.split_whitespace().collect();
    let mut out = Vec::with_capacity(tokens.len());
    let mut found: Option<usize> = None;
    let mut i = 0;
    let mut after_double_dash = false;
    while i < tokens.len() {
        let tok = tokens[i];
        if tok == "--" {
            after_double_dash = true;
            out.push(tok.to_owned());
            i += 1;
            continue;
        }
        if after_double_dash {
            out.push(tok.to_owned());
            i += 1;
            continue;
        }
        if tok == "-j" || tok == "--jobs" {
            if let Some(next) = tokens.get(i + 1)
                && let Ok(n) = next.parse::<usize>()
            {
                found = (n > 0).then_some(n);
                i += 2;
            } else {
                found = None;
                i += 1;
            }
            continue;
        }
        if tok == "--jobs=" {
            found = None;
            i += 1;
            continue;
        }
        if let Some(rest) = tok.strip_prefix("--jobs=")
            && let Ok(n) = rest.parse::<usize>()
        {
            if n > 0 {
                found = Some(n);
            }
            i += 1;
            continue;
        }
        if strip_jobserver_flags {
            if tok == "--jobserver-style" {
                i += if tokens.get(i + 1).is_some() { 2 } else { 1 };
                continue;
            }
            if tok.starts_with("--jobserver-auth=")
                || tok.starts_with("--jobserver-fds=")
                || tok.starts_with("--jobserver-style=")
            {
                i += 1;
                continue;
            }
        }
        if let Some((stripped, after)) = parse_packed_short_j(tok, allow_dashless && i == 0) {
            if !stripped.is_empty() {
                out.push(stripped);
            }
            if !after.is_empty() {
                if let Ok(n) = after.parse::<usize>()
                    && n > 0
                {
                    found = Some(n);
                }
                i += 1;
            } else if let Some(next) = tokens.get(i + 1)
                && let Ok(n) = next.parse::<usize>()
            {
                found = (n > 0).then_some(n);
                i += 2;
            } else {
                found = None;
                i += 1;
            }
            continue;
        }
        out.push(tok.to_owned());
        i += 1;
    }
    (out, found)
}

/// Parses a short-flag token containing `j` (standalone `-j4` or packed `-kj4`,
/// `-kwj4`, `-kj`, or dashless `kwj4`/`kj` when `allow_dashless` is `true`).
/// Returns `Some((remaining_flags_token, inline_digits))`.
fn parse_packed_short_j(tok: &str, allow_dashless: bool) -> Option<(String, &str)> {
    if tok.contains('=') || tok.starts_with("--") {
        return None;
    }
    let (prefix, flags) = if let Some(rest) = tok.strip_prefix('-') {
        ("-", rest)
    } else if allow_dashless
        && tok.bytes().next().is_some_and(|b| b.is_ascii_alphabetic())
        && tok.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        ("", tok)
    } else {
        return None;
    };
    let j_pos = flags.find('j')?;
    let before = &flags[..j_pos];
    let after = &flags[j_pos + 1..];
    if !before.bytes().all(|b| b.is_ascii_alphabetic())
        || !after.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let stripped = if before.is_empty() {
        String::new()
    } else {
        format!("{prefix}{before}")
    };
    Some((stripped, after))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parsers_handle_checkreqs_and_jobs_flags() {
        assert_eq!(parse_checkreqs_memory("\"8G\""), Some(8 * GIB));
        assert_eq!(parse_checkreqs_memory("4096M"), Some(4 * GIB));
        assert_eq!(parse_checkreqs_memory("2048"), Some(2 * GIB));
        assert!(is_mega_package("app-misc/custom-1.0", Some(4 * GIB)));
        assert!(!is_mega_package("app-misc/custom-1.0", Some(GIB)));
        assert_eq!(parse_jobs_flag("--jobs 24 --load-average 28"), Some(24));
        assert_eq!(parse_jobs_flag("-j1"), Some(1));
        assert_eq!(
            strip_jobs_flag("--jobs 24 --load-average 28 -O"),
            "--load-average 28 -O"
        );

        let ebuild = std::env::temp_dir().join(format!(
            "mortis-checkreqs-{}-{:016x}.ebuild",
            std::process::id(),
            mortis_store::sys::safe_fs::random_u64()
        ));
        fs::write(
            &ebuild,
            "CHECKREQS_MEMORY=\"4G\" # mem\n\tlocal CHECKREQS_DISK_BUILD=11G\n",
        )
        .unwrap();
        let spec = scan_ebuild_checkreqs(&ebuild);
        assert_eq!(spec.memory_bytes, Some(4 * GIB));
        assert_eq!(spec.disk_build_bytes, Some(11 * GIB));
        assert_eq!(scan_ebuild_checkreqs_memory(&ebuild), Some(4 * GIB));
        let _ = fs::remove_file(&ebuild);

        let mut cfg = PortageConfig::default();
        cfg.make_conf.insert("GOMAXPROCS".into(), "4".into());
        assert_eq!(
            existing_caps_for_pkg(&cfg, "app-misc/demo-1.0", "0", None).gomaxprocs,
            Some(4)
        );
    }

    #[test]
    fn e2_01_env_overrides_beat_package_env_for_caps_and_tmpdir_and_non_utf8_sandbox_write() {
        let mut cfg = PortageConfig::default();
        cfg.make_conf.insert("MAKEOPTS".into(), "-j12".into());
        cfg.make_conf
            .insert("PORTAGE_TMPDIR".into(), "/conf/tmp".into());
        cfg.user_package_env
            .push(("app-misc/demo".into(), vec!["pkg.conf".into()]));
        cfg.env_files.insert(
            "pkg.conf".into(),
            std::collections::BTreeMap::from([
                ("MAKEOPTS".into(), "-j16".into()),
                ("PORTAGE_TMPDIR".into(), "/penv/tmp".into()),
                ("SANDBOX_WRITE".into(), "/var/cache/pkg".into()),
            ]),
        );

        // Without env_overrides, package.env wins over make.conf.
        let caps_pkg = existing_caps_for_pkg(&cfg, "app-misc/demo-1.0", "0", None);
        assert_eq!(caps_pkg.make_jobs, Some(16));
        assert!(!caps_pkg.makeopts_from_env);
        assert_eq!(
            portage_tmpdir_for_pkg(&cfg, "app-misc/demo-1.0", "0", None),
            PathBuf::from("/penv/tmp")
        );

        // With env_overrides, process env beats package.env (Portage env > pkg > conf).
        cfg.env_overrides.insert("MAKEOPTS".into(), "-j1".into());
        cfg.env_overrides
            .insert("PORTAGE_TMPDIR".into(), "/env/tmp".into());
        let caps_env = existing_caps_for_pkg(&cfg, "app-misc/demo-1.0", "0", None);
        assert_eq!(caps_env.make_jobs, Some(1));
        assert_eq!(caps_env.raw_makeopts.as_deref(), Some("-j1"));
        assert!(caps_env.makeopts_from_env);
        assert_eq!(
            portage_tmpdir_override(&cfg, "app-misc/demo-1.0", "0", None),
            None
        );
        assert_eq!(
            portage_tmpdir_for_pkg(&cfg, "app-misc/demo-1.0", "0", None),
            PathBuf::from("/env/tmp")
        );

        // E1-01: non-UTF-8 ambient SANDBOX_WRITE survives merge with package.env intact.
        let raw = OsString::from_vec(b"/tmp/dir\xff\xfe:/dev/shm".to_vec());
        let merged = sandbox_write_for_pkg_os(&cfg, "app-misc/demo-1.0", "0", None, Some(&raw))
            .expect("non-empty SANDBOX_WRITE");
        assert_eq!(
            merged.as_bytes(),
            b"/tmp/dir\xff\xfe:/dev/shm:/var/cache/pkg"
        );
    }

    #[test]
    fn par10_packed_short_flags_and_double_dash_in_makeopts_and_ninjaopts() {
        use crate::admission::{AdmissionConfig, AdmissionController};
        use crate::jobserver::FifoJobserver;

        // Packed short flags (`-kj4`, `-kwj4`, `-kj 4`, bare `-kj`) and `--` terminator.
        assert_eq!(parse_jobs_flag("-kj4"), Some(4));
        assert_eq!(parse_jobs_flag("-kwj4 -l8"), Some(4));
        assert_eq!(parse_jobs_flag("-kj 6 -Otarget"), Some(6));
        assert_eq!(parse_jobs_flag("-j8 -kj"), None);
        assert_eq!(parse_jobs_flag("-kj4 -- -j16"), Some(4));
        assert_eq!(parse_jobs_flag("-k -- -j16 -kj8"), None);
        assert_eq!(parse_jobs_flag("-Ojob -k0"), None);

        assert_eq!(strip_jobs_flag("-kj4 -l8"), "-k -l8");
        assert_eq!(strip_jobs_flag("-kwj4 -- -j16 -kj8"), "-kw -- -j16 -kj8");
        assert_eq!(strip_jobs_flag("-kj 6 -Otarget"), "-k -Otarget");
        assert_eq!(strip_jobs_flag("-kj -l8"), "-k -l8");
        assert_eq!(strip_jobs_flag("-Ojob -j4"), "-Ojob");

        // `apply_jobs_flag` inserts `-j<k>` BEFORE `--` so Make/Ninja parse it as an option.
        assert_eq!(
            apply_jobs_flag(Some("-kj8 -l12 -- FOO=bar -j99"), 4),
            "-k -l12 -j4 -- FOO=bar -j99"
        );

        // Full `AdmissionController::build_env_os` with `MAKEOPTS="-kj16 -l8"` and
        // FIFO jobserver attaches FIFO and strips `-kj16` -> `-k` (preventing GNU Make
        // "warning: -j16 forced in submake: resetting jobserver mode").
        let mut cfg = PortageConfig::default();
        cfg.make_conf
            .insert("MAKEOPTS".into(), "-kj16 -l8 -- TARGET=all".into());
        cfg.make_conf.insert("NINJAOPTS".into(), "-kj16 -v".into());
        let caps = existing_caps_for_pkg(&cfg, "app-misc/demo-1.0", "0", None);
        assert_eq!(caps.make_jobs, Some(16));
        assert_eq!(caps.ninja_jobs, Some(16));

        let js = FifoJobserver::new(16).unwrap();
        let ctrl = AdmissionController::new(AdmissionConfig::default());
        let env = ctrl.build_env_os(16, Some(16), &caps, Some(&js), None);
        assert!(env.jobserver_fifo.is_some());
        let makeopts = env
            .env_vars
            .iter()
            .find(|(k, _)| k == "MAKEOPTS")
            .map(|(_, v)| v.as_str());
        assert_eq!(makeopts, Some("-k -l8 -- TARGET=all"));
        let ninjaopts = env
            .env_vars
            .iter()
            .find(|(k, _)| k == "NINJAOPTS")
            .map(|(_, v)| v.as_str());
        assert_eq!(ninjaopts, Some("-k -v"));
    }
}
