//! Shared ebuild process-control (`PORTAGE_NICENESS`, `PORTAGE_IONICE_COMMAND`)
//! and `src_test` eligibility helpers (`E2-12`, `E3-06`) used by
//! [`crate::portage_runner`] and [`crate::scheduler`].

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use mortis_merge::pkg_env::{resolve_pkg_features, resolve_pkg_var};
use mortis_pms::{Cpv, IuseEntry, Keyword, Slot, parse_iuse};
use mortis_store::config::PortageConfig;
use mortis_store::use_eval::{PkgMeta, UseEvaluator, eval_token_expr};
use tokio::process::Command;

use crate::safe_fs::read_regular_to_string_nofollow;

/// Upper bound when reading small `build-info/` control files (`S-06`).
pub(crate) const MAX_BUILD_INFO_BYTES: u64 = 1024 * 1024;

/// Parses `PORTAGE_NICENESS` as a signed nice increment (matching Portage
/// `_emerge/actions.py::nice`: `renice -n <priority> <pid>`).
pub(crate) fn parse_portage_niceness(raw: &str) -> Option<i32> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    trimmed.parse::<i32>().ok()
}

/// Computes the clamped target nice priority (`[-20, 19]`) for a child process
/// given a `PORTAGE_NICENESS` delta relative to the current process nice value.
#[allow(unsafe_code)]
pub(crate) fn target_nice_priority(delta: i32) -> Option<libc::c_int> {
    if delta == 0 {
        return None;
    }
    // SAFETY: `getpriority(PRIO_PROCESS, 0)` queries the calling process's
    // current nice value and cannot cause UB.
    let cur = unsafe { libc::getpriority(libc::PRIO_PROCESS, 0) };
    let target = cur.saturating_add(delta).clamp(-20, 19);
    (target != cur).then_some(target)
}

/// Splits a shell-style command string (handling single/double quotes and
/// backslash escapes) matching Python `shlex.split` for `PORTAGE_IONICE_COMMAND`.
pub(crate) fn split_shell_words(input: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            c if c.is_ascii_whitespace() => {
                if in_token {
                    words.push(std::mem::take(&mut cur));
                    in_token = false;
                }
            }
            '\'' => {
                in_token = true;
                for c in chars.by_ref() {
                    if c == '\'' {
                        break;
                    }
                    cur.push(c);
                }
            }
            '"' => {
                in_token = true;
                while let Some(c) = chars.next() {
                    if c == '"' {
                        break;
                    }
                    if c == '\\'
                        && let Some(&next) = chars.peek()
                        && matches!(next, '"' | '\\' | '$' | '`')
                    {
                        cur.push(chars.next().unwrap());
                        continue;
                    }
                    cur.push(c);
                }
            }
            '\\' => {
                in_token = true;
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            }
            other => {
                in_token = true;
                cur.push(other);
            }
        }
    }
    if in_token {
        words.push(cur);
    }
    words
}

/// Expands `${PID}` / `$PID` placeholders in a `PORTAGE_IONICE_COMMAND` string
/// and returns `(program, args)`.
pub(crate) fn parse_ionice_command(raw: &str, pid: u32) -> Option<(String, Vec<String>)> {
    let pid_str = pid.to_string();
    let mut parts = split_shell_words(raw)
        .into_iter()
        .map(|tok| tok.replace("${PID}", &pid_str).replace("$PID", &pid_str));
    let prog = parts.next().filter(|s| !s.is_empty())?;
    Some((prog, parts.collect()))
}

/// Best-effort execution of `PORTAGE_IONICE_COMMAND` against a newly spawned
/// `ebuild` child PID (matching Portage `_emerge/actions.py::ionice`). Never
/// fails or blocks the build if `ionice` is unavailable or denied (`EPERM`).
pub(crate) async fn apply_ionice_best_effort(raw_cmd: &str, pid: u32) {
    let Some((prog, args)) = parse_ionice_command(raw_cmd, pid) else {
        return;
    };
    let mut cmd = Command::new(&prog);
    cmd.args(&args)
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    if let Ok(mut child) = cmd.spawn() {
        let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
    }
}

/// Returns `true` when `RESTRICT` contains `test` for `enabled_use` and is NOT
/// exempted by `ALLOW_TEST` (resolved in Portage `env > pkg > conf` order).
pub(crate) fn restrict_blocks_test(
    config: &PortageConfig,
    cpv_str: &str,
    slot_str: &str,
    repo: Option<&str>,
    restrict: &str,
    properties: &str,
    enabled_use: &BTreeSet<String>,
) -> bool {
    if restrict.trim().is_empty() {
        return false;
    }
    let allow_raw =
        resolve_pkg_var(config, "ALLOW_TEST", cpv_str, slot_str, repo).unwrap_or_default();
    let allow_test: Vec<&str> = allow_raw.split_whitespace().collect();
    if allow_test.contains(&"all") {
        return false;
    }
    let Ok(eff_restrict) = eval_token_expr(restrict, enabled_use) else {
        return false;
    };
    if !eff_restrict.contains("test") {
        return false;
    }
    let eff_props = eval_token_expr(properties, enabled_use).unwrap_or_default();
    let allow_net = eff_props.contains("test_network") && allow_test.contains(&"network");
    let allow_priv = eff_props.contains("test_privileged") && allow_test.contains(&"privileged");
    !allow_net && !allow_priv
}

/// Evaluates whether `src_test` is permitted for a package given its metadata
/// and resolved `PortageConfig` (`E3-06`), preventing `ebuild(1)`'s
/// `EBUILD_FORCE_TEST=1` from forcing `USE+=" test"` when `USE=-test`,
/// `use.mask`, or `RESTRICT=test` disabled tests.
#[allow(clippy::too_many_arguments)]
pub(crate) fn pkg_test_allowed(
    config: &PortageConfig,
    cpv_str: &str,
    slot_str: &str,
    repo: Option<&str>,
    eapi: &str,
    keywords: &[Keyword],
    iuse: &[IuseEntry],
    restrict: &str,
    properties: &str,
    precomputed_use: Option<&BTreeSet<String>>,
) -> bool {
    let has_iuse_test = iuse.iter().any(|e| e.flag == "test");
    if let Some(enabled) = precomputed_use {
        if has_iuse_test && !enabled.contains("test") {
            return false;
        }
        return !restrict_blocks_test(
            config, cpv_str, slot_str, repo, restrict, properties, enabled,
        );
    }

    let Ok(cpv) = cpv_str.parse::<Cpv>() else {
        return true;
    };
    let slot = slot_str.parse::<Slot>().unwrap_or(Slot {
        slot: slot_str.to_owned(),
        subslot: None,
    });
    // Sync effective `env > pkg > conf` FEATURES and ALLOW_TEST into a
    // lightweight config view so `UseEvaluator::eval_use` uses exact Portage
    // precedence while preserving any `package.env` `USE` overrides.
    let mut eff_cfg = config.clone();
    eff_cfg.features = resolve_pkg_features(config, cpv_str, slot_str, repo);
    if let Some(allow_test) = resolve_pkg_var(config, "ALLOW_TEST", cpv_str, slot_str, repo) {
        eff_cfg.vars.insert("ALLOW_TEST".to_owned(), allow_test);
    } else {
        eff_cfg.vars.remove("ALLOW_TEST");
    }
    for env_map in eff_cfg.env_files.values_mut() {
        env_map.remove("FEATURES");
        env_map.remove("ALLOW_TEST");
    }
    let eval = UseEvaluator::new(&eff_cfg);
    let meta = PkgMeta {
        cpv: &cpv,
        slot: &slot,
        repo,
        eapi,
        keywords,
        iuse,
        restrict,
        properties,
        license: "",
    };
    let eff = eval.eval_use(&meta);
    if has_iuse_test && !eff.enabled.contains("test") {
        return false;
    }
    !restrict_blocks_test(
        config,
        cpv_str,
        slot_str,
        repo,
        restrict,
        properties,
        &eff.enabled,
    )
}

/// Lightweight top-level metadata scanned directly from an `.ebuild` file when
/// `PortageBuildRunner::build` is invoked outside `Scheduler`.
pub(crate) struct ScannedEbuildTestMeta {
    pub(crate) eapi: String,
    pub(crate) iuse: Vec<IuseEntry>,
    pub(crate) restrict: String,
    pub(crate) properties: String,
    pub(crate) keywords: Vec<Keyword>,
}

pub(crate) fn scan_ebuild_test_meta(ebuild_path: &Path) -> Option<ScannedEbuildTestMeta> {
    let text = fs::read_to_string(ebuild_path).ok()?;
    let mut eapi = "0".to_owned();
    let mut iuse_raw = String::new();
    let mut restrict = String::new();
    let mut properties = String::new();
    let mut keywords_raw = String::new();

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(v) = extract_shell_var(line, "EAPI") {
            eapi = v;
        } else if let Some((append, v)) = extract_shell_var_or_append(line, "IUSE") {
            if append && !iuse_raw.is_empty() {
                iuse_raw.push(' ');
            } else if !append {
                iuse_raw.clear();
            }
            iuse_raw.push_str(&v);
        } else if let Some((append, v)) = extract_shell_var_or_append(line, "RESTRICT") {
            if append && !restrict.is_empty() {
                restrict.push(' ');
            } else if !append {
                restrict.clear();
            }
            restrict.push_str(&v);
        } else if let Some((append, v)) = extract_shell_var_or_append(line, "PROPERTIES") {
            if append && !properties.is_empty() {
                properties.push(' ');
            } else if !append {
                properties.clear();
            }
            properties.push_str(&v);
        } else if let Some(v) = extract_shell_var(line, "KEYWORDS") {
            keywords_raw = v;
        }
    }

    let iuse = parse_iuse(&iuse_raw).unwrap_or_default();
    let keywords = keywords_raw
        .split_whitespace()
        .filter_map(|t| t.parse::<Keyword>().ok())
        .collect();
    Some(ScannedEbuildTestMeta {
        eapi,
        iuse,
        restrict,
        properties,
        keywords,
    })
}

fn extract_shell_var(line: &str, name: &str) -> Option<String> {
    let rest = line.strip_prefix(name)?.strip_prefix('=')?;
    Some(unquote_shell_rhs(rest))
}

fn extract_shell_var_or_append(line: &str, name: &str) -> Option<(bool, String)> {
    let after = line.strip_prefix(name)?;
    if let Some(rest) = after.strip_prefix("+=") {
        Some((true, unquote_shell_rhs(rest)))
    } else {
        after
            .strip_prefix('=')
            .map(|rest| (false, unquote_shell_rhs(rest)))
    }
}

fn unquote_shell_rhs(raw: &str) -> String {
    let t = raw.trim();
    if let Some(inner) = t.strip_prefix('"')
        && let Some(end) = inner.find('"')
    {
        return inner[..end].to_owned();
    }
    if let Some(inner) = t.strip_prefix('\'')
        && let Some(end) = inner.find('\'')
    {
        return inner[..end].to_owned();
    }
    t.split('#').next().unwrap_or(t).trim().to_owned()
}

/// Backfills `build-info/BUILD_ID` from `$PKGDIR/Packages` when `ebuild package`
/// allocated a multi-instance `BUILD_ID` via `bintree.inject()` without writing
/// `build-info/BUILD_ID` (matching `emerge`'s `EbuildBuild` VDB metadata).
pub(crate) fn backfill_build_id_from_pkgdir(build_info: &Path, pkgdir: &Path, cpv: &str) {
    let bid_path = build_info.join("BUILD_ID");
    if fs::symlink_metadata(&bid_path).is_ok() {
        return;
    }
    let md5 = match read_regular_to_string_nofollow(
        &build_info.join("BINPKGMD5"),
        MAX_BUILD_INFO_BYTES,
    ) {
        Ok(s) if !s.trim().is_empty() => s.trim().to_owned(),
        _ => return,
    };
    let Ok(index) = fs::read_to_string(pkgdir.join("Packages")) else {
        return;
    };
    let pf = cpv.split_once('/').map(|(_, pf)| pf).unwrap_or(cpv);
    for block in index.split("\n\n").skip(1) {
        let (mut b_cpv, mut b_md5, mut b_id, mut b_path) = (None, None, None, None);
        for line in block.lines() {
            if let Some((k, v)) = line.split_once(':') {
                match k.trim() {
                    "CPV" => b_cpv = Some(v.trim()),
                    "MD5" => b_md5 = Some(v.trim()),
                    "BUILD_ID" => b_id = Some(v.trim()),
                    "PATH" => b_path = Some(v.trim()),
                    _ => {}
                }
            }
        }
        if b_cpv == Some(cpv) && b_md5 == Some(md5.as_str()) {
            let resolved = b_id
                .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
                .or_else(|| {
                    let fname = b_path?.rsplit('/').next()?;
                    let stem = fname
                        .strip_suffix(".gpkg.tar")
                        .or_else(|| fname.strip_suffix(".xpak"))?;
                    let rest = stem.strip_prefix(pf)?.strip_prefix('-')?;
                    (!rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit())).then_some(rest)
                });
            if let Some(id) = resolved {
                if let Ok(mut f) = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o644)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                    .open(&bid_path)
                {
                    let _ = writeln!(f, "{id}");
                }
                return;
            }
        }
    }
}
